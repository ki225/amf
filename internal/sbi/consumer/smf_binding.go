package consumer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/util"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDisc"
	Nsmf_PDUSession "github.com/free5gc/openapi/smf/PDUSess"
)

const (
	smfBindingHeader        = "3gpp-Sbi-Binding"
	smfRoutingBindingHeader = "3gpp-Sbi-Routing-Binding"
	pduSessionService       = models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION
)

var smfSetIDPattern = regexp.MustCompile(`^set[a-z0-9-]*[a-z0-9]\.smfset\.5gc\.(nid[0-9a-f]{11}\.)?mnc[0-9]{3}\.mcc[0-9]{3}$`)

// This consumer supports NF Set binding for the resource created by Nsmf_PDUSession.
func parseSmfSetBinding(values []string) string {
	for _, value := range values {
		for _, indication := range strings.Split(value, ",") {
			var level, setID string
			resourceBinding := true
			for _, param := range strings.Split(indication, ";") {
				name, val, ok := strings.Cut(strings.TrimSpace(param), "=")
				if !ok {
					continue
				}
				switch name {
				case "bl":
					level = val
				case "nfset":
					setID = strings.ToLower(val)
				case "scope":
					resourceBinding = false
				case "servname":
					resourceBinding = resourceBinding && val == string(pduSessionService)
				}
			}
			if resourceBinding && level == "nf-set" && smfSetIDPattern.MatchString(setID) {
				return setID
			}
		}
	}
	return ""
}

type smfBindingKey struct{}

type smfBindingHeaders struct {
	requestSetID  string
	responseSetID string
	dialFailed    bool
}

type smfBindingTransport struct{}

// The generated API omits these common headers. Keep the standard SBI HTTP/2
// clients, including their configured TLS, timeouts and connection pools.
func (smfBindingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	headers, _ := req.Context().Value(smfBindingKey{}).(*smfBindingHeaders)
	cfg := Nsmf_PDUSession.NewConfiguration()
	if headers == nil || headers.requestSetID == "" {
		resp, err := openapi.CallAPI(cfg, req)
		if headers != nil && resp != nil {
			// TS 29.500 5.2.3.2.6 and 6.12.2: read the binding from the producer response.
			headers.responseSetID = parseSmfSetBinding(resp.Header.Values(smfBindingHeader))
		}
		return resp, err
	}

	var gotConn atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { gotConn.Store(true) }}
	req = req.Clone(httptrace.WithClientTrace(req.Context(), trace))
	// TS 29.500 5.2.3.2.5 and 6.12.2: carry the saved binding in subsequent requests.
	req.Header.Set(smfRoutingBindingHeader, "bl=nf-set; nfset="+headers.requestSetID)
	// Keep 3xx responses from silently forwarding the request to an unchecked destination.
	resp, err := openapi.CallAPI(boundSmfHTTPConfig{cfg}, req)
	var opErr *net.OpError
	headers.dialFailed = resp == nil && !gotConn.Load() && errors.As(err, &opErr) && opErr.Op == "dial"
	return resp, err
}

type boundSmfHTTPConfig struct{ *Nsmf_PDUSession.Configuration }

func (boundSmfHTTPConfig) RedirectPolicy() openapi.RedirectPolicy { return openapi.RejectRedirects }

func sendToBoundSmf[T any](s *nsmfService, sm *amf_context.SmContext, ref string,
	send func(context.Context, *Nsmf_PDUSession.APIClient) (T, error),
) (result T, requestErr, setupErr error) {
	route := sm.SmfRoute()
	var empty T
	call := func(target amf_context.SmfRoute) (T, *smfBindingHeaders, error, error) {
		client := s.getPDUSessionClient(target.URI)
		if client == nil {
			return empty, nil, nil, openapi.ReportError("smf not found")
		}
		ctx, _, err := amf_context.GetSelf().GetTokenCtxForNFInstance(
			pduSessionService, models.Nrf_NFMgmt_NFType_SMF, target.ID)
		if err != nil {
			return empty, nil, nil, err
		}
		headers := &smfBindingHeaders{requestSetID: target.SetID}
		response, err := send(context.WithValue(ctx, smfBindingKey{}, headers), client)
		return response, headers, err, nil
	}

	result, headers, requestErr, setupErr := call(route)
	if setupErr != nil {
		return result, requestErr, setupErr
	}
	// TS 23.501 5.21.3.3: in direct communication, the consumer can reselect
	// a producer in the same set. Here a failed dial gates the retry.
	if route.SetID != "" && headers.dialFailed {
		backup, err := s.discoverBoundSmf(sm, route)
		if err != nil {
			return result, fmt.Errorf("SMF %s unreachable (%v): %w", route.ID, requestErr, err), nil
		}
		result, headers, requestErr, setupErr = call(backup)
		if setupErr != nil {
			return result, requestErr, setupErr
		}
		if requestErr == nil {
			sm.ReselectSmf(route, backup, ref)
		}
	}
	return result, requestErr, setupErr
}

func (s *nsmfService) discoverBoundSmf(sm *amf_context.SmContext, route amf_context.SmfRoute) (
	amf_context.SmfRoute, error,
) {
	nrfURI := route.NrfURI
	if nrfURI == "" {
		nrfURI = amf_context.GetSelf().NrfUri
	}
	// TS 29.510 6.2.3.2.3.1: target-nf-set-id constrains discovery to the bound set.
	param := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		ServiceNames:  []models.Nrf_NFMgmt_ServiceName{pduSessionService},
		TargetNfSetId: &route.SetID,
	}
	if dnn := sm.Dnn(); dnn != "" {
		param.Dnn = &dnn
	}
	if route.NrfURI != "" {
		param.Snssais = []models.Snssai{sm.Snssai()}
	}
	result, err := s.consumer.SendSearchNFInstances(nrfURI, models.Nrf_NFMgmt_NFType_SMF,
		models.Nrf_NFMgmt_NFType_AMF, &param)
	if err != nil {
		return amf_context.SmfRoute{}, err
	}
	if result == nil {
		return amf_context.SmfRoute{}, fmt.Errorf("empty NRF response for SMF set %s", route.SetID)
	}
	// TS 29.500 6.12.2: selection stays within the binding. Check membership
	// locally because the deployed NRF may return profiles from outside the set.
	var candidates []models.Nrf_NFDisc_NFProfile
	for _, profile := range result.NfInstances {
		if profile.NfInstanceId == "" || profile.NfInstanceId == route.ID ||
			profile.NfType != models.Nrf_NFMgmt_NFType_SMF ||
			profile.NfStatus != models.Nrf_NFMgmt_NFStatus_REGISTERED ||
			!slices.ContainsFunc(profile.NfSetIdList, func(id string) bool { return strings.EqualFold(id, route.SetID) }) ||
			util.SearchNFServiceUri(&profile, pduSessionService) == route.URI {
			continue
		}
		candidates = append(candidates, profile)
	}
	profile, uri := util.SelectNFService(candidates, pduSessionService)
	if profile == nil {
		return amf_context.SmfRoute{}, fmt.Errorf("no available SMF in set %s", route.SetID)
	}
	route.ID, route.URI = profile.NfInstanceId, uri
	return route, nil
}
