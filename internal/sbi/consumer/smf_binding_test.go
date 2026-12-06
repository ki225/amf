package consumer

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	Nsmf_PDUSession "github.com/free5gc/openapi/smf/PDUSess"
	"github.com/stretchr/testify/require"
)

const (
	testSmfSetID   = "setha.smfset.5gc.mnc093.mcc208"
	testSmfBinding = "bl=nf-set; nfset=" + testSmfSetID
	testSmfPath    = "/nsmf-pdusession/v1/sm-contexts"
	testSmfRefID   = "0b83673b-6409-471d-aa3d-b52417246760"
)

func startSmfRoutingServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.Protocols = &http.Protocols{}
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func TestRouteExistingSmContextBySmfSet(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis := self.ServedGuamiList
	previousConsumer := consumer
	t.Cleanup(func() { consumer = previousConsumer })
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis })

	for _, tc := range []struct {
		name             string
		primaryStatus    int
		backupHasContext bool
	}{
		{name: "A stops and B receives both operations", backupHasContext: true},
		{name: "A stops and B returns context not found"},
		{name: "application error does not trigger reselection", primaryStatus: http.StatusServiceUnavailable},
		{name: "response lost after dispatch does not trigger reselection", primaryStatus: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type observation struct {
				dest, method, path, binding string
			}
			requests := make(chan observation, 10)
			record := func(dest string, r *http.Request) {
				requests <- observation{dest, r.Method, r.URL.Path, r.Header.Get(smfRoutingBindingHeader)}
			}
			a := startSmfRoutingServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				record("A", r)
				if r.URL.Path == testSmfPath {
					w.Header().Set("Location", "http://"+r.Host+testSmfPath+"/"+testSmfRefID)
					w.Header().Set(smfBindingHeader, testSmfBinding)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte("{}"))
					return
				}
				if tc.primaryStatus < 0 {
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.primaryStatus)
				_, _ = w.Write([]byte(`{"error":{"status":503,"cause":"SYSTEM_FAILURE"}}`))
			})
			b := startSmfRoutingServer(t, func(w http.ResponseWriter, r *http.Request) {
				record("B", r)
				if tc.backupHasContext {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if strings.HasSuffix(r.URL.Path, "/release") {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"status":404,"cause":"CONTEXT_NOT_FOUND"}`))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"status":404,"cause":"CONTEXT_NOT_FOUND"}}`))
			})
			discovery := make(chan url.Values, 3)
			nrf := startSmfRoutingServer(t, func(w http.ResponseWriter, r *http.Request) {
				discovery <- r.URL.Query()
				w.Header().Set("Content-Type", "application/json")
				// The pinned NRF can include other sets and the failed instance.
				_ = json.NewEncoder(w).Encode(models.Nrf_NFDisc_SearchResult{NfInstances: []models.Nrf_NFDisc_NFProfile{
					testSmfRoutingProfile("outside-set", "http://127.0.0.1:1", "setother.smfset.5gc.mnc093.mcc208", 1),
					testSmfRoutingProfile("a", a.URL, testSmfSetID, 1),
					testSmfRoutingProfile("b", b.URL, testSmfSetID, 2),
				}})
			})
			consumer, err := NewConsumer(nil)
			require.NoError(t, err)
			ue := &amf_context.AmfUe{Supi: "imsi-208930000000001"}
			sm := amf_context.NewSmContext(1)
			sm.SetSmfID("a")
			sm.SetSmfUri(a.URL)
			sm.SetSmfDiscoveryURI(nrf.URL)
			sm.SetDnn("internet")
			sm.SetSnssai(models.Snssai{Sst: 1})
			ref, createError, problem, err := consumer.SendCreateSmContextRequest(ue, sm, nil, []byte{1})
			require.NoError(t, err)
			require.Nil(t, createError)
			require.Nil(t, problem)
			require.Equal(t, "urn:uuid:"+testSmfRefID, ref)
			require.Equal(t, testSmfSetID, sm.SmfRoute().SetID)
			sm.SetSmContextRef(ref)
			expectRequest := func(dest, path, binding string) {
				t.Helper()
				select {
				case received := <-requests:
					require.Equal(t, observation{dest, http.MethodPost, path, binding}, received)
					t.Logf("HTTP %s %s %s routing-binding=%q", received.dest, received.method, received.path, received.binding)
				default:
					t.Fatal("expected HTTP request was not received")
				}
			}
			expectDiscovery := func() {
				t.Helper()
				select {
				case query := <-discovery:
					require.Equal(t, testSmfSetID, query.Get("target-nf-set-id"))
					require.Equal(t, "nsmf-pdusession", query.Get("service-names"))
					t.Logf("NRF target-nf-set-id=%s", query.Get("target-nf-set-id"))
				default:
					t.Fatal("expected NRF discovery was not received")
				}
			}
			expectRequest("A", testSmfPath, "")
			t.Logf("HTTP A 201 binding=%q location=%s/%s", testSmfBinding, testSmfPath, testSmfRefID)

			if tc.primaryStatus == 0 {
				a.CloseClientConnections()
				a.Close()
				// Let the HTTP/2 pool observe the shutdown before sending the
				// mutating request. The lost-response case below covers in-flight failures.
				require.Eventually(t, func() bool {
					probe, requestErr := http.NewRequestWithContext(t.Context(), http.MethodHead, a.URL, nil)
					if requestErr != nil {
						return false
					}
					response, requestErr := openapi.CallAPI(Nsmf_PDUSession.NewConfiguration(), probe)
					if response != nil {
						_ = response.Body.Close()
					}
					var opError *net.OpError
					return errors.As(requestErr, &opError) && opError.Op == "dial"
				}, time.Second, 10*time.Millisecond)
			}
			_, updateError, problem, err := consumer.SendUpdateSmContextRequest(
				sm, &models.Smf_PDUSess_SmContextUpdateData{}, nil, nil)
			if tc.primaryStatus != 0 {
				expectRequest("A", testSmfPath+"/"+ref+"/modify", testSmfBinding)
				require.True(t, updateError != nil || problem != nil || err != nil)
				require.Empty(t, discovery)
				require.Empty(t, requests)
				return
			}

			expectDiscovery()
			expectRequest("B", testSmfPath+"/"+ref+"/modify", testSmfBinding)
			require.Nil(t, problem)
			if tc.backupHasContext {
				require.NoError(t, err)
				require.Nil(t, updateError)
				require.Equal(t, "b", sm.SmfID())
			} else {
				require.ErrorContains(t, err, "404")
				require.Equal(t, "a", sm.SmfID())
			}

			releaseError, releaseErr := consumer.SendReleaseSmContextRequest(ue, sm, nil, "", nil)
			if tc.backupHasContext {
				require.NoError(t, releaseErr)
				require.Nil(t, releaseError)
			} else {
				expectDiscovery()
				require.Error(t, releaseErr)
				require.Equal(t, "CONTEXT_NOT_FOUND", releaseError.Cause)
			}
			expectRequest("B", testSmfPath+"/"+ref+"/release", testSmfBinding)
			require.Empty(t, discovery)
			require.Empty(t, requests)
			require.Equal(t, ref, sm.SmContextRef())
		})
	}
}

func testSmfRoutingProfile(id, uri, setID string, priority int32) models.Nrf_NFDisc_NFProfile {
	return models.Nrf_NFDisc_NFProfile{
		NfInstanceId: id,
		NfType:       models.Nrf_NFMgmt_NFType_SMF,
		NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
		NfSetIdList:  []string{setID},
		NfServices: []models.Nrf_NFDisc_NFService{{
			ServiceInstanceId: id + "-pdu",
			ServiceName:       pduSessionService,
			Scheme:            models.UriScheme_HTTP,
			NfServiceStatus:   models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
			ApiPrefix:         uri,
			Priority:          priority,
		}},
	}
}
