package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// BgpRouteServer is the Connect RPC handler for BgpRouteService. It is a
// thin adapter over bgp.RouteAdvertiser (VPN / unicast),
// bgp.SRPolicyController (SR Policy), bgp.EVPNController, and
// bgp.MUPController. Each is nil when vinberod runs without --bgp-enabled;
// every RPC then fails with FailedPrecondition.
type BgpRouteServer struct {
	advertiser  bgp.RouteAdvertiser
	srPolicy    bgp.SRPolicyController
	evpn        bgp.EVPNController
	mup         bgp.MUPController
	vrfBindings *vrfbgp.Manager
	locators    *locator.Manager
	layout      mupSIDLayout
	opMu        sync.Mutex
	persist     *bgpRoutePersistence
}

func NewBgpRouteServer(advertiser bgp.RouteAdvertiser, srPolicy bgp.SRPolicyController, evpn bgp.EVPNController, mup bgp.MUPController, vrfBindings *vrfbgp.Manager, locators *locator.Manager) *BgpRouteServer {
	return &BgpRouteServer{
		advertiser:  advertiser,
		srPolicy:    srPolicy,
		evpn:        evpn,
		mup:         mup,
		vrfBindings: vrfBindings,
		locators:    locators,
		persist:     newBgpRoutePersistence(),
	}
}

var errBGPDisabled = errors.New("BGP is not enabled; start vinberod with --bgp-enabled")

func (s *BgpRouteServer) BgpAdvertiseVpn(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseVpnRequest],
) (*connect.Response[v1.BgpAdvertiseVpnResponse], error) {
	if s.advertiser == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseVpnResponse{
		Advertised: make([]*v1.BgpVpnRoute, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, r := range req.Msg.Routes {
		if err := s.advertiseOneVpn(ctx, r); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: r.GetPrefix(), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, r)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneVpn(ctx context.Context, r *v1.BgpVpnRoute) error {
	fam, err := bgp.ParseFamily(r.GetFamily())
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	vr := s.buildVPNRoute(fam, r.GetPrefix(), r.GetRd(), r.GetRouteTargets(), r.GetSrv6Sid(), r.GetNextHop(), r.GetColor())
	if err := s.advertiser.Advertise(ctx, vr); err != nil {
		return err
	}
	key := bgp.RouteKey{Family: fam, Prefix: canonicalPrefix(r.GetPrefix()), RD: r.GetRd()}
	rec := netresource.ManagedBgpVpnRoute{
		Family:       fam.String(),
		Prefix:       key.Prefix,
		RD:           r.GetRd(),
		RouteTargets: slices.Clone(r.GetRouteTargets()),
		SRv6SID:      r.GetSrv6Sid(),
		NextHop:      r.GetNextHop(),
		Color:        r.GetColor(),
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.vpn, key, rec); err != nil {
		s.rollbackVPN(ctx, bgp.RouteKey{Family: fam, Prefix: r.GetPrefix(), RD: r.GetRd()}, prev, hadPrev)
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseUnicast(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseUnicastRequest],
) (*connect.Response[v1.BgpAdvertiseUnicastResponse], error) {
	if s.advertiser == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseUnicastResponse{
		Advertised: make([]*v1.BgpUnicastRoute, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, r := range req.Msg.Routes {
		if err := s.advertiseOneUnicast(ctx, r); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: r.GetPrefix(), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, r)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneUnicast(ctx context.Context, r *v1.BgpUnicastRoute) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.advertiser.AdvertiseUnicast(ctx, bgp.UnicastRoute{
		Prefix:  r.GetPrefix(),
		NextHop: r.GetNextHop(),
	}); err != nil {
		return err
	}
	key := canonicalPrefix(r.GetPrefix())
	rec := netresource.ManagedBgpUnicastRoute{Prefix: key, NextHop: r.GetNextHop()}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.unicast, key, rec); err != nil {
		s.rollbackUnicast(ctx, r.GetPrefix(), prev, hadPrev)
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpWithdraw(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawRequest],
) (*connect.Response[v1.BgpWithdrawResponse], error) {
	if s.advertiser == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpWithdrawResponse{
		Withdrawn: make([]*v1.BgpRouteKey, 0),
		Errors:    make([]*v1.OperationError, 0),
	}
	for _, k := range req.Msg.Keys {
		if err := s.withdrawOneRoute(ctx, k); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: k.GetPrefix(), Reason: err.Error()})
			continue
		}
		resp.Withdrawn = append(resp.Withdrawn, k)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneRoute(ctx context.Context, k *v1.BgpRouteKey) error {
	fam, err := bgp.ParseFamily(k.GetFamily())
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	normPrefix := canonicalPrefix(k.GetPrefix())
	if fam == bgp.FamilyIPv4Unicast || fam == bgp.FamilyIPv6Unicast {
		prev, hadPrev, err := persistBgpDelete(s.persist, s.persist.unicast, normPrefix)
		if err != nil {
			return err
		}
		if err := s.advertiser.Withdraw(ctx, bgp.RouteKey{Family: fam, Prefix: k.GetPrefix(), RD: k.GetRd()}); err != nil {
			if hadPrev {
				persistBgpReinsert(s.persist, s.persist.unicast, normPrefix, prev)
			}
			return err
		}
		return nil
	}
	key := bgp.RouteKey{Family: fam, Prefix: normPrefix, RD: k.GetRd()}
	prev, hadPrev, err := persistBgpDelete(s.persist, s.persist.vpn, key)
	if err != nil {
		return err
	}
	if err := s.advertiser.Withdraw(ctx, bgp.RouteKey{Family: fam, Prefix: k.GetPrefix(), RD: k.GetRd()}); err != nil {
		if hadPrev {
			persistBgpReinsert(s.persist, s.persist.vpn, key, prev)
		}
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseSrPolicy(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseSrPolicyRequest],
) (*connect.Response[v1.BgpAdvertiseSrPolicyResponse], error) {
	if s.srPolicy == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseSrPolicyResponse{
		Advertised: make([]*v1.BgpSrPolicy, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, p := range req.Msg.Policies {
		if err := s.advertiseOneSrPolicy(ctx, p); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: srPolicyKeyTrigger(p.GetColor(), p.GetEndpoint(), p.GetDistinguisher()), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, p)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneSrPolicy(ctx context.Context, p *v1.BgpSrPolicy) error {
	policy, err := protoToAdvertiseSRPolicy(p)
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.srPolicy.PushPolicy(ctx, policy); err != nil {
		return err
	}
	key := bgp.SRPolicyKey{Color: policy.Color, Endpoint: policy.Endpoint, Distinguisher: p.GetDistinguisher()}
	rec := netresource.ManagedBgpSrPolicy{
		Color:         policy.Color,
		Endpoint:      policy.Endpoint.String(),
		Distinguisher: p.GetDistinguisher(),
		Preference:    p.GetPreference(),
		Segments:      slices.Clone(p.GetSegments()),
		NextHop:       p.GetNextHop(),
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.srPolicy, key, rec); err != nil {
		s.rollbackSrPolicy(ctx, key, prev, hadPrev)
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpWithdrawSrPolicy(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawSrPolicyRequest],
) (*connect.Response[v1.BgpWithdrawSrPolicyResponse], error) {
	if s.srPolicy == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpWithdrawSrPolicyResponse{
		Withdrawn: make([]*v1.BgpSrPolicyKey, 0),
		Errors:    make([]*v1.OperationError, 0),
	}
	for _, k := range req.Msg.Keys {
		if err := s.withdrawOneSrPolicy(ctx, k); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: srPolicyKeyTrigger(k.GetColor(), k.GetEndpoint(), k.GetDistinguisher()), Reason: err.Error()})
			continue
		}
		resp.Withdrawn = append(resp.Withdrawn, k)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneSrPolicy(ctx context.Context, k *v1.BgpSrPolicyKey) error {
	endpoint, err := netip.ParseAddr(k.GetEndpoint())
	if err != nil {
		return err
	}
	if !endpoint.Is6() {
		return errors.New("endpoint must be IPv6")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	key := bgp.SRPolicyKey{
		Color:         k.GetColor(),
		Endpoint:      endpoint,
		Distinguisher: k.GetDistinguisher(),
	}
	prev, hadPrev, err := persistBgpDelete(s.persist, s.persist.srPolicy, key)
	if err != nil {
		return err
	}
	if err := s.srPolicy.WithdrawPolicy(ctx, key); err != nil {
		if hadPrev {
			persistBgpReinsert(s.persist, s.persist.srPolicy, key, prev)
		}
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseEvpnMac(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnMacRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnMacResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseEvpnMacResponse{
		Advertised: make([]*v1.BgpEvpnMac, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, m := range req.Msg.Macs {
		if err := s.advertiseOneEvpnMac(ctx, m); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnMacTrigger(m.GetRd(), m.GetEthernetTag(), m.GetMac()), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, m)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnMac(ctx context.Context, m *v1.BgpEvpnMac) error {
	route, err := protoToAdvertiseEvpnMac(m)
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.evpn.PushEVPNMac(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNMACKey{RD: route.RD, EthernetTag: route.EthernetTag, MAC: route.MAC}
	rec := netresource.ManagedBgpEvpnMac{
		RD:           route.RD,
		RouteTargets: slices.Clone(m.GetRouteTargets()),
		ESI:          m.GetEsi(),
		EthernetTag:  route.EthernetTag,
		MAC:          route.MAC,
		SID:          route.SRv6SID,
		NextHop:      route.NextHop,
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnMac, key, rec); err != nil {
		s.rollbackEvpnMac(ctx, key, prev, hadPrev)
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnMac(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnMacRequest],
) (*connect.Response[v1.BgpWithdrawEvpnMacResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpWithdrawEvpnMacResponse{
		Withdrawn: make([]*v1.BgpEvpnMacKey, 0),
		Errors:    make([]*v1.OperationError, 0),
	}
	for _, k := range req.Msg.Keys {
		if err := s.withdrawOneEvpnMac(ctx, k); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnMacTrigger(k.GetRd(), k.GetEthernetTag(), k.GetMac()), Reason: err.Error()})
			continue
		}
		resp.Withdrawn = append(resp.Withdrawn, k)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnMac(ctx context.Context, k *v1.BgpEvpnMacKey) error {
	hw, err := net.ParseMAC(k.GetMac())
	if err != nil {
		return fmt.Errorf("invalid MAC: %v", err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	key := bgp.EVPNMACKey{RD: k.GetRd(), EthernetTag: k.GetEthernetTag(), MAC: hw.String()}
	prev, hadPrev, err := persistBgpDelete(s.persist, s.persist.evpnMac, key)
	if err != nil {
		return err
	}
	if err := s.evpn.WithdrawEVPNMac(ctx, key); err != nil {
		if hadPrev {
			persistBgpReinsert(s.persist, s.persist.evpnMac, key, prev)
		}
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseEvpnImet(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnImetRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnImetResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseEvpnImetResponse{
		Advertised: make([]*v1.BgpEvpnImet, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, m := range req.Msg.Imets {
		if err := s.advertiseOneEvpnImet(ctx, m); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnImetTrigger(m.GetRd(), m.GetEthernetTag()), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, m)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnImet(ctx context.Context, m *v1.BgpEvpnImet) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	route := bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeInclusiveMulticast,
		RD:          m.GetRd(),
		RTs:         m.GetRouteTargets(),
		EthernetTag: m.GetEthernetTag(),
		SRv6SID:     m.GetSid(),
		NextHop:     m.GetNextHop(),
	}
	if err := s.evpn.PushEVPNInclusiveMulticast(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNMcastKey{RD: route.RD, EthernetTag: route.EthernetTag}
	rec := netresource.ManagedBgpEvpnImet{
		RD:           route.RD,
		RouteTargets: slices.Clone(m.GetRouteTargets()),
		EthernetTag:  route.EthernetTag,
		SID:          route.SRv6SID,
		NextHop:      route.NextHop,
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnImet, key, rec); err != nil {
		s.rollbackEvpnImet(ctx, key, prev, hadPrev)
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnImet(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnImetRequest],
) (*connect.Response[v1.BgpWithdrawEvpnImetResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpWithdrawEvpnImetResponse{
		Withdrawn: make([]*v1.BgpEvpnImetKey, 0),
		Errors:    make([]*v1.OperationError, 0),
	}
	for _, k := range req.Msg.Keys {
		if err := s.withdrawOneEvpnImet(ctx, k); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnImetTrigger(k.GetRd(), k.GetEthernetTag()), Reason: err.Error()})
			continue
		}
		resp.Withdrawn = append(resp.Withdrawn, k)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnImet(ctx context.Context, k *v1.BgpEvpnImetKey) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	key := bgp.EVPNMcastKey{RD: k.GetRd(), EthernetTag: k.GetEthernetTag()}
	prev, hadPrev, err := persistBgpDelete(s.persist, s.persist.evpnImet, key)
	if err != nil {
		return err
	}
	if err := s.evpn.WithdrawEVPNInclusiveMulticast(ctx, key); err != nil {
		if hadPrev {
			persistBgpReinsert(s.persist, s.persist.evpnImet, key, prev)
		}
		return err
	}
	return nil
}

func evpnMacTrigger(rd string, etag uint32, mac string) string {
	return fmt.Sprintf("rd=%s etag=%d mac=%s", rd, etag, mac)
}

func evpnImetTrigger(rd string, etag uint32) string {
	return fmt.Sprintf("rd=%s etag=%d", rd, etag)
}

func (s *BgpRouteServer) BgpAdvertiseEvpnEs(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnEsRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnEsResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseEvpnEsResponse{
		Advertised: make([]*v1.BgpEvpnEs, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, m := range req.Msg.Segments {
		if err := s.advertiseOneEvpnEs(ctx, m); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnEsTrigger(m.GetRd(), m.GetEsi()), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, m)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnEs(ctx context.Context, m *v1.BgpEvpnEs) error {
	esi, err := bpf.ParseValidESI(m.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	route := bgp.EVPNRoute{
		Type:       bgp.EVPNRouteTypeEthernetSegment,
		RD:         m.GetRd(),
		ESI:        esi,
		ESImportRT: m.GetEsImportRt(),
		NextHop:    m.GetNextHop(),
	}
	if err := s.evpn.PushEVPNEthernetSegment(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNESKey{RD: route.RD, ESI: esi}
	rec := netresource.ManagedBgpEvpnEs{
		RD:         route.RD,
		ESI:        bpf.FormatESI(esi),
		EsImportRT: route.ESImportRT,
		NextHop:    route.NextHop,
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnEs, key, rec); err != nil {
		s.rollbackEvpnEs(ctx, key, prev, hadPrev)
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnEs(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnEsRequest],
) (*connect.Response[v1.BgpWithdrawEvpnEsResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpWithdrawEvpnEsResponse{
		Withdrawn: make([]*v1.BgpEvpnEsKey, 0),
		Errors:    make([]*v1.OperationError, 0),
	}
	for _, k := range req.Msg.Keys {
		if err := s.withdrawOneEvpnEs(ctx, k); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnEsTrigger(k.GetRd(), k.GetEsi()), Reason: err.Error()})
			continue
		}
		resp.Withdrawn = append(resp.Withdrawn, k)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnEs(ctx context.Context, k *v1.BgpEvpnEsKey) error {
	esi, err := bpf.ParseESI(k.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	key := bgp.EVPNESKey{RD: k.GetRd(), ESI: esi}
	prev, hadPrev, err := persistBgpDelete(s.persist, s.persist.evpnEs, key)
	if err != nil {
		return err
	}
	if err := s.evpn.WithdrawEVPNEthernetSegment(ctx, key); err != nil {
		if hadPrev {
			persistBgpReinsert(s.persist, s.persist.evpnEs, key, prev)
		}
		return err
	}
	return nil
}

func evpnEsTrigger(rd, esi string) string {
	return fmt.Sprintf("rd=%s esi=%s", rd, esi)
}

func (s *BgpRouteServer) BgpAdvertiseEvpnAd(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnAdRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnAdResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseEvpnAdResponse{
		Advertised: make([]*v1.BgpEvpnAd, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, m := range req.Msg.Routes {
		if err := s.advertiseOneEvpnAd(ctx, m); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnAdTrigger(m.GetRd(), m.GetEsi(), m.GetEthernetTag()), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, m)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnAd(ctx context.Context, m *v1.BgpEvpnAd) error {
	esi, err := bpf.ParseValidESI(m.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	route := bgp.EVPNRoute{
		Type:         bgp.EVPNRouteTypeEthernetAD,
		RD:           m.GetRd(),
		RTs:          m.GetRouteTargets(),
		ESI:          esi,
		EthernetTag:  m.GetEthernetTag(),
		SRv6SID:      m.GetSid(),
		NextHop:      m.GetNextHop(),
		SingleActive: m.GetSingleActive(),
	}
	if err := s.evpn.PushEVPNEthernetAD(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNADKey{RD: route.RD, ESI: esi, EthernetTag: route.EthernetTag}
	rec := netresource.ManagedBgpEvpnAd{
		RD:           route.RD,
		RouteTargets: slices.Clone(m.GetRouteTargets()),
		ESI:          bpf.FormatESI(esi),
		EthernetTag:  route.EthernetTag,
		SID:          route.SRv6SID,
		NextHop:      route.NextHop,
		SingleActive: route.SingleActive,
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnAd, key, rec); err != nil {
		s.rollbackEvpnAd(ctx, key, prev, hadPrev)
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnAd(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnAdRequest],
) (*connect.Response[v1.BgpWithdrawEvpnAdResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpWithdrawEvpnAdResponse{
		Withdrawn: make([]*v1.BgpEvpnAdKey, 0),
		Errors:    make([]*v1.OperationError, 0),
	}
	for _, k := range req.Msg.Keys {
		if err := s.withdrawOneEvpnAd(ctx, k); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnAdTrigger(k.GetRd(), k.GetEsi(), k.GetEthernetTag()), Reason: err.Error()})
			continue
		}
		resp.Withdrawn = append(resp.Withdrawn, k)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnAd(ctx context.Context, k *v1.BgpEvpnAdKey) error {
	esi, err := bpf.ParseESI(k.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	key := bgp.EVPNADKey{RD: k.GetRd(), ESI: esi, EthernetTag: k.GetEthernetTag()}
	prev, hadPrev, err := persistBgpDelete(s.persist, s.persist.evpnAd, key)
	if err != nil {
		return err
	}
	if err := s.evpn.WithdrawEVPNEthernetAD(ctx, key); err != nil {
		if hadPrev {
			persistBgpReinsert(s.persist, s.persist.evpnAd, key, prev)
		}
		return err
	}
	return nil
}

func evpnAdTrigger(rd, esi string, etag uint32) string {
	return fmt.Sprintf("rd=%s esi=%s etag=%d", rd, esi, etag)
}

func protoToAdvertiseEvpnMac(m *v1.BgpEvpnMac) (bgp.EVPNRoute, error) {
	hw, err := net.ParseMAC(m.GetMac())
	if err != nil {
		return bgp.EVPNRoute{}, fmt.Errorf("invalid MAC %q: %w", m.GetMac(), err)
	}
	var esi [bpf.ESILen]byte
	if m.GetEsi() != "" {
		parsed, err := bpf.ParseValidESI(m.GetEsi())
		if err != nil {
			return bgp.EVPNRoute{}, fmt.Errorf("invalid ESI %q: %w", m.GetEsi(), err)
		}
		esi = parsed
	}
	return bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeMACIP,
		RD:          m.GetRd(),
		RTs:         m.GetRouteTargets(),
		ESI:         esi,
		EthernetTag: m.GetEthernetTag(),
		MAC:         hw.String(),
		SRv6SID:     m.GetSid(),
		NextHop:     m.GetNextHop(),
	}, nil
}

func protoToAdvertiseSRPolicy(p *v1.BgpSrPolicy) (bgp.SRPolicy, error) {
	endpoint, segments, err := parseSRPolicyEndpointSegments(p.GetEndpoint(), p.GetSegments())
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	nh, err := bgp.ValidateIPv6NextHop(p.GetNextHop())
	if err != nil {
		return bgp.SRPolicy{}, fmt.Errorf("next_hop %w", err)
	}
	preference := p.GetPreference()
	if preference == 0 {
		preference = bgp.SRPolicyDefaultPreference
	}
	return bgp.SRPolicy{
		Color:            p.GetColor(),
		Endpoint:         endpoint,
		AdvertiseNextHop: nh,
		Candidates: []bgp.CandidatePath{{
			Origin:        bgp.OriginLocal,
			Distinguisher: p.GetDistinguisher(),
			Preference:    preference,
			SegmentList:   segments,
		}},
	}, nil
}
