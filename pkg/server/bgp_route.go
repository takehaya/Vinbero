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
	advertiser            bgp.RouteAdvertiser
	srPolicy              bgp.SRPolicyController
	evpn                  bgp.EVPNController
	mup                   bgp.MUPController
	vrfBindings           *vrfbgp.Manager
	locators              *locator.Manager
	layout                mupSIDLayout
	opMu                  *sync.Mutex
	persist               *bgpRoutePersistence
	mupConflictCheck      func(mupLocalKey) bool
	srPolicyConflictCheck func(uint32, netip.Addr) bool
	// mupFollowing holds the advertised MUP routes whose route targets
	// follow their binding (FollowBindingRouteTargets). Guarded by opMu.
	mupFollowing mupFollowIndex[bgp.MUPRoute]
	// mupSIDs holds the advertised ISDs and DSDs by their SID
	// (FollowSidFunctions). Guarded by opMu.
	mupSIDs mupSIDIndex[bgp.MUPRoute]
}

func NewBgpRouteServer(advertiser bgp.RouteAdvertiser, srPolicy bgp.SRPolicyController, evpn bgp.EVPNController, mup bgp.MUPController, vrfBindings *vrfbgp.Manager, locators *locator.Manager) *BgpRouteServer {
	return &BgpRouteServer{
		advertiser:   advertiser,
		srPolicy:     srPolicy,
		evpn:         evpn,
		mup:          mup,
		vrfBindings:  vrfBindings,
		locators:     locators,
		opMu:         &sync.Mutex{},
		persist:      newBgpRoutePersistence(),
		mupFollowing: make(mupFollowIndex[bgp.MUPRoute]),
		mupSIDs:      newMupSIDIndex[bgp.MUPRoute](),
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
	rd := canonicalizeRD(s.advertiser, r.GetRd())
	prefix := canonicalPrefix(r.GetPrefix())
	vr := s.buildVPNRoute(fam, prefix, rd, r.GetRouteTargets(), r.GetSrv6Sid(), r.GetNextHop(), r.GetColor())
	if err := s.advertiser.Advertise(ctx, vr); err != nil {
		return err
	}
	key := bgp.RouteKey{Family: fam, Prefix: prefix, RD: rd}
	rec := netresource.ManagedBgpVpnRoute{
		Family:       fam.String(),
		Prefix:       prefix,
		RD:           rd,
		RouteTargets: slices.Clone(r.GetRouteTargets()),
		SRv6SID:      r.GetSrv6Sid(),
		NextHop:      r.GetNextHop(),
		Color:        r.GetColor(),
	}
	matchVPN := func(v netresource.ManagedBgpVpnRoute) bool {
		return v.Family == fam.String() && canonicalPrefix(v.Prefix) == prefix && canonicalizeRD(s.advertiser, v.RD) == rd
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.vpn, key, rec, &s.persist.unrestored.VPN, matchVPN); err != nil {
		if rbErr := s.rollbackVPN(ctx, key, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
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
	prefix := canonicalPrefix(r.GetPrefix())
	if err := s.advertiser.AdvertiseUnicast(ctx, bgp.UnicastRoute{
		Prefix:  prefix,
		NextHop: r.GetNextHop(),
	}); err != nil {
		return err
	}
	rec := netresource.ManagedBgpUnicastRoute{Prefix: prefix, NextHop: r.GetNextHop()}
	matchUni := func(u netresource.ManagedBgpUnicastRoute) bool {
		return canonicalPrefix(u.Prefix) == prefix
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.unicast, prefix, rec, &s.persist.unrestored.Unicast, matchUni); err != nil {
		if rbErr := s.rollbackUnicast(ctx, prefix, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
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

// withdrawnRecord is the outcome of an operator's withdraw after the RPC
// removed its own record of the route, if it had one (removed). The session
// refuses to withdraw a route another producer (the exporter, a plugin)
// holds, and that route stays advertised. With a record, the operator's
// route is what the withdraw asked to remove and it is gone, so that is a
// success, as before. Without one, the operator never advertised the route
// and the withdraw removed nothing: the error says who holds it, instead of
// reporting a withdraw that left the route advertised.
func withdrawnRecord(err error, removed bool) error {
	if removed && errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		return nil
	}
	return err
}

func prefixMismatch(fam bgp.Family, prefix string) bool {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return true
	}
	switch fam {
	case bgp.FamilyVPNv4, bgp.FamilyIPv4Unicast:
		return !p.Addr().Is4()
	case bgp.FamilyVPNv6, bgp.FamilyIPv6Unicast:
		return !p.Addr().Is6() || p.Addr().Is4In6()
	default:
		return false
	}
}

func (s *BgpRouteServer) withdrawOneRoute(ctx context.Context, k *v1.BgpRouteKey) error {
	fam, err := bgp.ParseFamily(k.GetFamily())
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if fam == bgp.FamilyIPv4Unicast || fam == bgp.FamilyIPv6Unicast {
		if k.GetRd() != "" {
			normPrefix := canonicalPrefix(k.GetPrefix())
			rd := canonicalizeRD(s.advertiser, k.GetRd())
			matchVPN := func(v netresource.ManagedBgpVpnRoute) bool {
				return v.Family == fam.String() && canonicalPrefix(v.Prefix) == normPrefix && canonicalizeRD(s.advertiser, v.RD) == rd
			}
			if removed, err := persistBgpDeleteUnrestored(s.persist, &s.persist.unrestored.VPN, matchVPN); err != nil {
				return err
			} else if removed {
				return nil
			}
		}
		return s.withdrawUnicastRouteLocked(ctx, fam, k)
	}
	return s.withdrawVPNRouteLocked(ctx, fam, k)
}

func (s *BgpRouteServer) withdrawUnicastRouteLocked(ctx context.Context, fam bgp.Family, k *v1.BgpRouteKey) error {
	p, err := netip.ParsePrefix(k.GetPrefix())
	if err != nil {
		return fmt.Errorf("invalid prefix %q: %w", k.GetPrefix(), err)
	}
	normPrefix := canonicalPrefix(k.GetPrefix())
	matchUni := func(u netresource.ManagedBgpUnicastRoute) bool {
		return canonicalPrefix(u.Prefix) == normPrefix
	}
	if prefixMismatch(fam, k.GetPrefix()) {
		// Allow clearing an unrestored legacy unicast record whose prefix now
		// fails the family check (e.g. ::ffff:10.0.0.0/120 or an IPv4 prefix
		// persisted under ipv6_unicast), without touching live routes or
		// letting ipv4_unicast remove an unrestored valid IPv6 unicast record.
		if fam == bgp.FamilyIPv6Unicast || p.Addr().Is4In6() {
			if removed, err := persistBgpDeleteUnrestored(s.persist, &s.persist.unrestored.Unicast, matchUni); err != nil {
				return err
			} else if removed {
				return nil
			}
		}
		return fmt.Errorf("prefix %s does not match family %s", k.GetPrefix(), fam)
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.unicast, normPrefix, &s.persist.unrestored.Unicast, matchUni)
	if err != nil {
		return err
	}
	if err := withdrawnRecord(s.advertiser.Withdraw(ctx, bgp.RouteKey{Family: fam, Prefix: normPrefix, RD: k.GetRd()}), hadPrev || len(prevUn) != len(s.persist.unrestored.Unicast)); err != nil {
		if hadPrev || len(prevUn) != len(s.persist.unrestored.Unicast) {
			if rbErr := persistBgpReinsert(s.persist, s.persist.unicast, normPrefix, prev, hadPrev, &s.persist.unrestored.Unicast, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
		}
		return err
	}
	return nil
}

func (s *BgpRouteServer) withdrawVPNRouteLocked(ctx context.Context, fam bgp.Family, k *v1.BgpRouteKey) error {
	normPrefix := canonicalPrefix(k.GetPrefix())
	rd := canonicalizeRD(s.advertiser, k.GetRd())
	key := bgp.RouteKey{Family: fam, Prefix: normPrefix, RD: rd}
	matchVPN := func(v netresource.ManagedBgpVpnRoute) bool {
		return v.Family == fam.String() && canonicalPrefix(v.Prefix) == normPrefix && canonicalizeRD(s.advertiser, v.RD) == rd
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.vpn, key, &s.persist.unrestored.VPN, matchVPN)
	if err != nil {
		return err
	}
	removedUnrestored := len(prevUn) != len(s.persist.unrestored.VPN)
	if err := withdrawnRecord(s.advertiser.Withdraw(ctx, key), hadPrev || removedUnrestored); err != nil {
		// A key whose prefix fails the family check cannot be in the RIB; if
		// we just removed a legacy unrestored record (with no live route),
		// keep the deletion so the operator can clear it via BgpWithdraw.
		if !hadPrev && removedUnrestored && prefixMismatch(fam, normPrefix) && !errors.Is(err, bgp.ErrSessionNotStarted) {
			return nil
		}
		if hadPrev || removedUnrestored {
			if rbErr := persistBgpReinsert(s.persist, s.persist.vpn, key, prev, hadPrev, &s.persist.unrestored.VPN, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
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
	if p.GetDistinguisher() == 0 && s.srPolicyConflictCheck != nil && s.srPolicyConflictCheck(policy.Color, policy.Endpoint) {
		return fmt.Errorf("SR Policy color=%d endpoint=%s (dist=0) is already advertised by SrPolicyService", policy.Color, policy.Endpoint)
	}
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
		SegmentMeta:   segmentMetaToManaged(policy.Candidates[0].SegmentMeta),
		NextHop:       p.GetNextHop(),
		RouteTargets:  addrStrings(policy.Candidates[0].RouteTargets),
	}
	matchPol := func(sp netresource.ManagedBgpSrPolicy) bool {
		return sp.Color == key.Color && canonicalAddr(sp.Endpoint) == key.Endpoint.String() && sp.Distinguisher == key.Distinguisher
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.srPolicy, key, rec, &s.persist.unrestored.SrPolicy, matchPol); err != nil {
		if rbErr := s.rollbackSrPolicy(ctx, key, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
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
	if key.Distinguisher == 0 && s.srPolicyConflictCheck != nil && s.srPolicyConflictCheck(key.Color, key.Endpoint) {
		return fmt.Errorf("SR Policy %s (dist=0) is managed by SrPolicyService; use SrPolicyDelete or SrPolicyUpdate", srPolicyTrigger(key.Color, key.Endpoint.String()))
	}
	matchPol := func(sp netresource.ManagedBgpSrPolicy) bool {
		return sp.Color == key.Color && canonicalAddr(sp.Endpoint) == key.Endpoint.String() && sp.Distinguisher == key.Distinguisher
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.srPolicy, key, &s.persist.unrestored.SrPolicy, matchPol)
	if err != nil {
		return err
	}
	if err := s.srPolicy.WithdrawPolicy(ctx, key); err != nil {
		if hadPrev || len(prevUn) != len(s.persist.unrestored.SrPolicy) {
			if rbErr := persistBgpReinsert(s.persist, s.persist.srPolicy, key, prev, hadPrev, &s.persist.unrestored.SrPolicy, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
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
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnMacTrigger(m.GetRd(), m.GetEthernetTag(), m.GetMac(), m.GetIpAddr()), Reason: err.Error()})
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
	route.RD = canonicalizeRD(s.evpn, route.RD)
	s.populateEvpnMacSIDAttrs(&route)
	if err := s.evpn.PushEVPNMac(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNMACKey{RD: route.RD, EthernetTag: route.EthernetTag, MAC: route.MAC, IPAddr: route.IPAddr}
	rec := netresource.ManagedBgpEvpnMac{
		RD:                 route.RD,
		RouteTargets:       slices.Clone(m.GetRouteTargets()),
		ESI:                m.GetEsi(),
		EthernetTag:        route.EthernetTag,
		MAC:                route.MAC,
		IPAddr:             route.IPAddr,
		SID:                route.SRv6SID,
		L3SID:              route.L3SRv6SID,
		L3RouteTargets:     slices.Clone(m.GetL3RouteTargets()),
		RouterMAC:          route.RouterMAC,
		L3EndpointBehavior: uint16(m.GetL3EndpointBehavior()),
		NextHop:            route.NextHop,
	}
	matchMac := func(em netresource.ManagedBgpEvpnMac) bool {
		hw, err := net.ParseMAC(em.MAC)
		return err == nil && canonicalizeRD(s.evpn, em.RD) == key.RD &&
			em.EthernetTag == key.EthernetTag && hw.String() == key.MAC &&
			canonicalUnmappedAddr(em.IPAddr) == key.IPAddr
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnMac, key, rec, &s.persist.unrestored.EvpnMac, matchMac); err != nil {
		if rbErr := s.rollbackEvpnMac(ctx, key, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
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
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnMacTrigger(k.GetRd(), k.GetEthernetTag(), k.GetMac(), k.GetIpAddr()), Reason: err.Error()})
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
	ipAddr, err := parseOptionalEvpnMacIP(k.GetIpAddr())
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	key := bgp.EVPNMACKey{
		RD:          canonicalizeRD(s.evpn, k.GetRd()),
		EthernetTag: k.GetEthernetTag(),
		MAC:         hw.String(),
		IPAddr:      ipAddr,
	}
	matchMac := func(em netresource.ManagedBgpEvpnMac) bool {
		mhw, err := net.ParseMAC(em.MAC)
		return err == nil && canonicalizeRD(s.evpn, em.RD) == key.RD &&
			em.EthernetTag == key.EthernetTag && mhw.String() == key.MAC &&
			canonicalUnmappedAddr(em.IPAddr) == key.IPAddr
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.evpnMac, key, &s.persist.unrestored.EvpnMac, matchMac)
	if err != nil {
		return err
	}
	if err := withdrawnRecord(s.evpn.WithdrawEVPNMac(ctx, key), hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnMac)); err != nil {
		if hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnMac) {
			if rbErr := persistBgpReinsert(s.persist, s.persist.evpnMac, key, prev, hadPrev, &s.persist.unrestored.EvpnMac, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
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
	rd := canonicalizeRD(s.evpn, m.GetRd())
	st, beh := s.evpnL2SIDAttrs(m.GetSid(), bgp.BehaviorEndDT2MReplaceCSID)
	route := bgp.EVPNRoute{
		Type:             bgp.EVPNRouteTypeInclusiveMulticast,
		RD:               rd,
		RTs:              m.GetRouteTargets(),
		EthernetTag:      m.GetEthernetTag(),
		SRv6SID:          m.GetSid(),
		SIDStructure:     st,
		EndpointBehavior: beh,
		NextHop:          m.GetNextHop(),
	}
	if err := s.evpn.PushEVPNInclusiveMulticast(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNMcastKey{RD: rd, EthernetTag: route.EthernetTag}
	rec := netresource.ManagedBgpEvpnImet{
		RD:           rd,
		RouteTargets: slices.Clone(m.GetRouteTargets()),
		EthernetTag:  route.EthernetTag,
		SID:          route.SRv6SID,
		NextHop:      route.NextHop,
	}
	matchImet := func(im netresource.ManagedBgpEvpnImet) bool {
		return canonicalizeRD(s.evpn, im.RD) == key.RD && im.EthernetTag == key.EthernetTag
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnImet, key, rec, &s.persist.unrestored.EvpnImet, matchImet); err != nil {
		if rbErr := s.rollbackEvpnImet(ctx, key, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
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
	key := bgp.EVPNMcastKey{RD: canonicalizeRD(s.evpn, k.GetRd()), EthernetTag: k.GetEthernetTag()}
	matchImet := func(im netresource.ManagedBgpEvpnImet) bool {
		return canonicalizeRD(s.evpn, im.RD) == key.RD && im.EthernetTag == key.EthernetTag
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.evpnImet, key, &s.persist.unrestored.EvpnImet, matchImet)
	if err != nil {
		return err
	}
	if err := withdrawnRecord(s.evpn.WithdrawEVPNInclusiveMulticast(ctx, key), hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnImet)); err != nil {
		if hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnImet) {
			if rbErr := persistBgpReinsert(s.persist, s.persist.evpnImet, key, prev, hadPrev, &s.persist.unrestored.EvpnImet, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
		}
		return err
	}
	return nil
}

func evpnMacTrigger(rd string, etag uint32, mac, ipAddr string) string {
	if ipAddr != "" {
		return fmt.Sprintf("rd=%s etag=%d mac=%s ip=%s", rd, etag, mac, ipAddr)
	}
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
	rd := canonicalizeRD(s.evpn, m.GetRd())
	route := bgp.EVPNRoute{
		Type:       bgp.EVPNRouteTypeEthernetSegment,
		RD:         rd,
		ESI:        esi,
		ESImportRT: m.GetEsImportRt(),
		NextHop:    m.GetNextHop(),
	}
	if err := s.evpn.PushEVPNEthernetSegment(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNESKey{RD: rd, ESI: esi}
	rec := netresource.ManagedBgpEvpnEs{
		RD:         rd,
		ESI:        bpf.FormatESI(esi),
		EsImportRT: route.ESImportRT,
		NextHop:    route.NextHop,
	}
	matchEs := func(es netresource.ManagedBgpEvpnEs) bool {
		parsed, err := bpf.ParseESI(es.ESI)
		return err == nil && canonicalizeRD(s.evpn, es.RD) == key.RD && parsed == key.ESI
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnEs, key, rec, &s.persist.unrestored.EvpnEs, matchEs); err != nil {
		if rbErr := s.rollbackEvpnEs(ctx, key, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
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
	key := bgp.EVPNESKey{RD: canonicalizeRD(s.evpn, k.GetRd()), ESI: esi}
	matchEs := func(es netresource.ManagedBgpEvpnEs) bool {
		parsed, err := bpf.ParseESI(es.ESI)
		return err == nil && canonicalizeRD(s.evpn, es.RD) == key.RD && parsed == key.ESI
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.evpnEs, key, &s.persist.unrestored.EvpnEs, matchEs)
	if err != nil {
		return err
	}
	if err := withdrawnRecord(s.evpn.WithdrawEVPNEthernetSegment(ctx, key), hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnEs)); err != nil {
		if hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnEs) {
			if rbErr := persistBgpReinsert(s.persist, s.persist.evpnEs, key, prev, hadPrev, &s.persist.unrestored.EvpnEs, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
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
	rd := canonicalizeRD(s.evpn, m.GetRd())
	st, beh := s.evpnL2SIDAttrs(m.GetSid(), bgp.BehaviorEndDT2UReplaceCSID)
	route := bgp.EVPNRoute{
		Type:             bgp.EVPNRouteTypeEthernetAD,
		RD:               rd,
		RTs:              m.GetRouteTargets(),
		ESI:              esi,
		EthernetTag:      m.GetEthernetTag(),
		SRv6SID:          m.GetSid(),
		SIDStructure:     st,
		EndpointBehavior: beh,
		NextHop:          m.GetNextHop(),
		SingleActive:     m.GetSingleActive(),
	}
	if err := s.evpn.PushEVPNEthernetAD(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNADKey{RD: rd, ESI: esi, EthernetTag: route.EthernetTag}
	rec := netresource.ManagedBgpEvpnAd{
		RD:           rd,
		RouteTargets: slices.Clone(m.GetRouteTargets()),
		ESI:          bpf.FormatESI(esi),
		EthernetTag:  route.EthernetTag,
		SID:          route.SRv6SID,
		NextHop:      route.NextHop,
		SingleActive: route.SingleActive,
	}
	matchAd := func(ad netresource.ManagedBgpEvpnAd) bool {
		parsed, err := bpf.ParseESI(ad.ESI)
		return err == nil && canonicalizeRD(s.evpn, ad.RD) == key.RD && parsed == key.ESI && ad.EthernetTag == key.EthernetTag
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnAd, key, rec, &s.persist.unrestored.EvpnAd, matchAd); err != nil {
		if rbErr := s.rollbackEvpnAd(ctx, key, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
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
	key := bgp.EVPNADKey{RD: canonicalizeRD(s.evpn, k.GetRd()), ESI: esi, EthernetTag: k.GetEthernetTag()}
	matchAd := func(ad netresource.ManagedBgpEvpnAd) bool {
		parsed, err := bpf.ParseESI(ad.ESI)
		return err == nil && canonicalizeRD(s.evpn, ad.RD) == key.RD && parsed == key.ESI && ad.EthernetTag == key.EthernetTag
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.evpnAd, key, &s.persist.unrestored.EvpnAd, matchAd)
	if err != nil {
		return err
	}
	if err := withdrawnRecord(s.evpn.WithdrawEVPNEthernetAD(ctx, key), hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnAd)); err != nil {
		if hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnAd) {
			if rbErr := persistBgpReinsert(s.persist, s.persist.evpnAd, key, prev, hadPrev, &s.persist.unrestored.EvpnAd, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
		}
		return err
	}
	return nil
}

func evpnAdTrigger(rd, esi string, etag uint32) string {
	return fmt.Sprintf("rd=%s esi=%s etag=%d", rd, esi, etag)
}

// evpnL2SIDAttrs returns the SID Structure and optional REPLACE-C-SID endpoint
// behavior for an EVPN L2 route's service SID. A receiver takes the
// advertising PE's outer source from the locator length in the structure, and
// assumes /48 without one. End.DT2U and End.DT2M carry no argument, so
// ArgumentLen is 0 as for End.DT4 / End.DT6.
func (s *BgpRouteServer) evpnL2SIDAttrs(sid string, replaceBehavior uint16) (bgp.SIDStructure, uint16) {
	loc, ok := locatorOfSIDString(sid, s.locators)
	if !ok {
		return bgp.SIDStructure{}, 0
	}
	st := bgp.SIDStructure{
		LocatorBlockLen: loc.BlockLen,
		LocatorNodeLen:  loc.NodeLen,
		FunctionLen:     loc.FunctionLen,
	}
	if loc.Behavior == locator.BehaviorReplaceCSID {
		return st, replaceBehavior
	}
	return st, 0
}

func (s *BgpRouteServer) populateEvpnMacSIDAttrs(route *bgp.EVPNRoute) {
	route.SIDStructure, route.EndpointBehavior = s.evpnL2SIDAttrs(route.SRv6SID, bgp.BehaviorEndDT2UReplaceCSID)
	if route.L3SRv6SID == "" {
		return
	}
	loc, ok := locatorOfSIDString(route.L3SRv6SID, s.locators)
	if !ok {
		return
	}
	route.L3SIDStructure = bgp.SIDStructure{
		LocatorBlockLen: loc.BlockLen,
		LocatorNodeLen:  loc.NodeLen,
		FunctionLen:     loc.FunctionLen,
	}
	if route.L3EndpointBehavior != 0 || loc.Behavior != locator.BehaviorReplaceCSID {
		return
	}
	if ip, err := netip.ParseAddr(route.IPAddr); err == nil && ip.Unmap().Is4() {
		route.L3EndpointBehavior = bgp.BehaviorEndDT4ReplaceCSID
		return
	}
	route.L3EndpointBehavior = bgp.BehaviorEndDT6ReplaceCSID
}

func (s *BgpRouteServer) BgpAdvertiseEvpnPrefix(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnPrefixRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnPrefixResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpAdvertiseEvpnPrefixResponse{
		Advertised: make([]*v1.BgpEvpnPrefix, 0),
		Errors:     make([]*v1.OperationError, 0),
	}
	for _, p := range req.Msg.Prefixes {
		if err := s.advertiseOneEvpnPrefix(ctx, p); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnPrefixTrigger(p.GetRd(), p.GetEthernetTag(), p.GetPrefix()), Reason: err.Error()})
			continue
		}
		resp.Advertised = append(resp.Advertised, p)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnPrefix(ctx context.Context, p *v1.BgpEvpnPrefix) error {
	if p.GetEndpointBehavior() > 0xFFFF {
		return fmt.Errorf("endpoint_behavior %d out of uint16 range", p.GetEndpointBehavior())
	}
	route, err := s.buildEvpnPrefixRoute(
		p.GetRd(), p.GetRouteTargets(), p.GetEsi(), p.GetEthernetTag(),
		p.GetPrefix(), p.GetGwIpAddr(), p.GetSid(), p.GetNextHop(),
		p.GetColor(), p.GetRouterMac(), uint16(p.GetEndpointBehavior()),
	)
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	route.RD = canonicalizeRD(s.evpn, route.RD)
	if err := s.evpn.PushEVPNIPPrefix(ctx, route); err != nil {
		return err
	}
	key := bgp.EVPNIPPrefixKey{RD: route.RD, EthernetTag: route.EthernetTag, Prefix: route.Prefix}
	rec := netresource.ManagedBgpEvpnPrefix{
		RD:               route.RD,
		RouteTargets:     slices.Clone(p.GetRouteTargets()),
		ESI:              p.GetEsi(),
		EthernetTag:      route.EthernetTag,
		Prefix:           route.Prefix,
		GWIPAddr:         route.GWIPAddr,
		SID:              route.L3SRv6SID,
		NextHop:          route.NextHop,
		Color:            route.Color,
		RouterMAC:        route.RouterMAC,
		EndpointBehavior: uint16(p.GetEndpointBehavior()),
	}
	matchPrefix := func(ep netresource.ManagedBgpEvpnPrefix) bool {
		return canonicalizeRD(s.evpn, ep.RD) == key.RD && ep.EthernetTag == key.EthernetTag && canonicalPrefix(ep.Prefix) == key.Prefix
	}
	if prev, hadPrev, err := persistBgpUpsert(s.persist, s.persist.evpnPrefix, key, rec, &s.persist.unrestored.EvpnPrefix, matchPrefix); err != nil {
		if rbErr := s.rollbackEvpnPrefix(ctx, key, prev, hadPrev); rbErr != nil {
			return errors.Join(err, rbErr)
		}
		return err
	}
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnPrefix(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnPrefixRequest],
) (*connect.Response[v1.BgpWithdrawEvpnPrefixResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	resp := &v1.BgpWithdrawEvpnPrefixResponse{
		Withdrawn: make([]*v1.BgpEvpnPrefixKey, 0),
		Errors:    make([]*v1.OperationError, 0),
	}
	for _, k := range req.Msg.Keys {
		if err := s.withdrawOneEvpnPrefix(ctx, k); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: evpnPrefixTrigger(k.GetRd(), k.GetEthernetTag(), k.GetPrefix()), Reason: err.Error()})
			continue
		}
		resp.Withdrawn = append(resp.Withdrawn, k)
	}
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnPrefix(ctx context.Context, k *v1.BgpEvpnPrefixKey) error {
	pfx, err := netip.ParsePrefix(k.GetPrefix())
	if err != nil {
		return fmt.Errorf("invalid prefix %q: %w", k.GetPrefix(), err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	key := bgp.EVPNIPPrefixKey{
		RD:          canonicalizeRD(s.evpn, k.GetRd()),
		EthernetTag: k.GetEthernetTag(),
		Prefix:      pfx.Masked().String(),
	}
	matchPrefix := func(ep netresource.ManagedBgpEvpnPrefix) bool {
		return canonicalizeRD(s.evpn, ep.RD) == key.RD && ep.EthernetTag == key.EthernetTag && canonicalPrefix(ep.Prefix) == key.Prefix
	}
	prev, hadPrev, prevUn, err := persistBgpDelete(s.persist, s.persist.evpnPrefix, key, &s.persist.unrestored.EvpnPrefix, matchPrefix)
	if err != nil {
		return err
	}
	if err := withdrawnRecord(s.evpn.WithdrawEVPNIPPrefix(ctx, key), hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnPrefix)); err != nil {
		if hadPrev || len(prevUn) != len(s.persist.unrestored.EvpnPrefix) {
			if rbErr := persistBgpReinsert(s.persist, s.persist.evpnPrefix, key, prev, hadPrev, &s.persist.unrestored.EvpnPrefix, prevUn); rbErr != nil {
				return errors.Join(err, rbErr)
			}
		}
		return err
	}
	return nil
}

func evpnPrefixTrigger(rd string, etag uint32, prefix string) string {
	return fmt.Sprintf("rd=%s etag=%d prefix=%s", rd, etag, prefix)
}

func protoToAdvertiseEvpnMac(m *v1.BgpEvpnMac) (bgp.EVPNRoute, error) {
	if m.GetL3EndpointBehavior() > 0xFFFF {
		return bgp.EVPNRoute{}, fmt.Errorf("l3_endpoint_behavior %d out of uint16 range", m.GetL3EndpointBehavior())
	}
	return advertiseEvpnMacFromFields(
		m.GetRd(), m.GetRouteTargets(), m.GetEsi(), m.GetEthernetTag(),
		m.GetMac(), m.GetIpAddr(), m.GetSid(), m.GetL3Sid(),
		m.GetL3RouteTargets(), m.GetRouterMac(), uint16(m.GetL3EndpointBehavior()), m.GetNextHop(),
	)
}

func protoToAdvertiseSRPolicy(p *v1.BgpSrPolicy) (bgp.SRPolicy, error) {
	meta, err := protoToSegmentMeta(p.GetSegmentMeta(), len(p.GetSegments()))
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	return advertiseSRPolicyFromFields(p.GetColor(), p.GetEndpoint(), p.GetDistinguisher(), p.GetPreference(), p.GetSegments(), meta, p.GetNextHop(), p.GetRouteTargets())
}
