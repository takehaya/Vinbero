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
	mupConflictCheck      func(mupLocalKey, *t2stLengths) bool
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
	items := req.Msg.Routes
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneVpnLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseVpnResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(r *v1.BgpVpnRoute) string { return r.GetPrefix() })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneVpnLocked(ctx context.Context, b *routeBatch, r *v1.BgpVpnRoute) error {
	fam, err := bgp.ParseFamily(r.GetFamily())
	if err != nil {
		return err
	}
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
	persistBgpUpsert(b, s.persist, s.persist.vpn, key, rec, &s.persist.unrestored.VPN, matchVPN, s.rollbackVPN)
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseUnicast(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseUnicastRequest],
) (*connect.Response[v1.BgpAdvertiseUnicastResponse], error) {
	if s.advertiser == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Routes
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneUnicastLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseUnicastResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(r *v1.BgpUnicastRoute) string { return r.GetPrefix() })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneUnicastLocked(ctx context.Context, b *routeBatch, r *v1.BgpUnicastRoute) error {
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
	persistBgpUpsert(b, s.persist, s.persist.unicast, prefix, rec, &s.persist.unrestored.Unicast, matchUni, s.rollbackUnicast)
	return nil
}

func (s *BgpRouteServer) BgpWithdraw(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawRequest],
) (*connect.Response[v1.BgpWithdrawResponse], error) {
	if s.advertiser == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Keys
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneRouteLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(k *v1.BgpRouteKey) string { return k.GetPrefix() })
	return connect.NewResponse(resp), nil
}

// An operator's withdraw succeeds if it removed the operator's record,
// even if another producer now holds the key. Otherwise the operator
// needs to know who holds it.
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

// bgpWithdrawKey is a BgpWithdraw key as the request names it, so that a
// key named twice in one request reports the first entry's result whichever
// record it removes.
type bgpWithdrawKey struct {
	fam        bgp.Family
	prefix, rd string
}

func (s *BgpRouteServer) withdrawOneRouteLocked(ctx context.Context, b *routeBatch, k *v1.BgpRouteKey) error {
	fam, err := bgp.ParseFamily(k.GetFamily())
	if err != nil {
		return err
	}
	if first, ok := b.claim(bgpWithdrawKey{fam, canonicalPrefix(k.GetPrefix()), canonicalizeRD(s.advertiser, k.GetRd())}); !ok {
		b.sameAs(first, nil)
		return nil
	}
	if fam == bgp.FamilyIPv4Unicast || fam == bgp.FamilyIPv6Unicast {
		if k.GetRd() != "" {
			normPrefix := canonicalPrefix(k.GetPrefix())
			rd := canonicalizeRD(s.advertiser, k.GetRd())
			matchVPN := func(v netresource.ManagedBgpVpnRoute) bool {
				return v.Family == fam.String() && canonicalPrefix(v.Prefix) == normPrefix && canonicalizeRD(s.advertiser, v.RD) == rd
			}
			if persistBgpDeleteUnrestored(b, s.persist, &s.persist.unrestored.VPN, matchVPN) {
				return nil
			}
		}
		return s.withdrawUnicastRouteLocked(ctx, b, fam, k)
	}
	return s.withdrawVPNRouteLocked(ctx, b, fam, k)
}

func (s *BgpRouteServer) withdrawUnicastRouteLocked(ctx context.Context, b *routeBatch, fam bgp.Family, k *v1.BgpRouteKey) error {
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
			if persistBgpDeleteUnrestored(b, s.persist, &s.persist.unrestored.Unicast, matchUni) {
				return nil
			}
		}
		return fmt.Errorf("prefix %s does not match family %s", k.GetPrefix(), fam)
	}
	d := persistBgpDelete(b, s.persist, s.persist.unicast, normPrefix, &s.persist.unrestored.Unicast, matchUni)
	withdrawAfterSave(b, d, func(ctx context.Context) error {
		return s.advertiser.Withdraw(ctx, bgp.RouteKey{Family: fam, Prefix: normPrefix, RD: k.GetRd()})
	})
	return nil
}

func (s *BgpRouteServer) withdrawVPNRouteLocked(ctx context.Context, b *routeBatch, fam bgp.Family, k *v1.BgpRouteKey) error {
	normPrefix := canonicalPrefix(k.GetPrefix())
	rd := canonicalizeRD(s.advertiser, k.GetRd())
	key := bgp.RouteKey{Family: fam, Prefix: normPrefix, RD: rd}
	matchVPN := func(v netresource.ManagedBgpVpnRoute) bool {
		return v.Family == fam.String() && canonicalPrefix(v.Prefix) == normPrefix && canonicalizeRD(s.advertiser, v.RD) == rd
	}
	d := persistBgpDelete(b, s.persist, s.persist.vpn, key, &s.persist.unrestored.VPN, matchVPN)
	if d.repeat {
		return nil
	}
	b.after(func(ctx context.Context) error {
		err := withdrawnRecord(s.advertiser.Withdraw(ctx, key), d.changed())
		if err == nil {
			return nil
		}
		// A key whose prefix fails the family check cannot be in the RIB; if
		// we just removed a legacy unrestored record (with no live route),
		// keep the deletion so the operator can clear it via BgpWithdraw.
		if !d.hadPrev && len(d.removed) > 0 && prefixMismatch(fam, normPrefix) && !errors.Is(err, bgp.ErrSessionNotStarted) {
			return nil
		}
		d.reinsert(b)
		return err
	})
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseSrPolicy(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseSrPolicyRequest],
) (*connect.Response[v1.BgpAdvertiseSrPolicyResponse], error) {
	if s.srPolicy == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Policies
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneSrPolicyLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseSrPolicyResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(p *v1.BgpSrPolicy) string {
		return srPolicyKeyTrigger(p.GetColor(), p.GetEndpoint(), p.GetDistinguisher())
	})
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneSrPolicyLocked(ctx context.Context, b *routeBatch, p *v1.BgpSrPolicy) error {
	policy, err := protoToAdvertiseSRPolicy(p)
	if err != nil {
		return err
	}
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
	persistBgpUpsert(b, s.persist, s.persist.srPolicy, key, rec, &s.persist.unrestored.SrPolicy, matchPol, s.rollbackSrPolicy)
	return nil
}

func (s *BgpRouteServer) BgpWithdrawSrPolicy(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawSrPolicyRequest],
) (*connect.Response[v1.BgpWithdrawSrPolicyResponse], error) {
	if s.srPolicy == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Keys
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneSrPolicyLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawSrPolicyResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(k *v1.BgpSrPolicyKey) string {
		return srPolicyKeyTrigger(k.GetColor(), k.GetEndpoint(), k.GetDistinguisher())
	})
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneSrPolicyLocked(ctx context.Context, b *routeBatch, k *v1.BgpSrPolicyKey) error {
	endpoint, err := netip.ParseAddr(k.GetEndpoint())
	if err != nil {
		return err
	}
	if !endpoint.Is6() {
		return errors.New("endpoint must be IPv6")
	}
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
	d := persistBgpDelete(b, s.persist, s.persist.srPolicy, key, &s.persist.unrestored.SrPolicy, matchPol)
	withdrawAfterSave(b, d, func(ctx context.Context) error { return s.srPolicy.WithdrawPolicy(ctx, key) })
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseEvpnMac(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnMacRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnMacResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Macs
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneEvpnMacLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseEvpnMacResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(m *v1.BgpEvpnMac) string {
		return evpnMacTrigger(m.GetRd(), m.GetEthernetTag(), m.GetMac(), m.GetIpAddr())
	})
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnMacLocked(ctx context.Context, b *routeBatch, m *v1.BgpEvpnMac) error {
	route, err := protoToAdvertiseEvpnMac(m)
	if err != nil {
		return err
	}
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
	persistBgpUpsert(b, s.persist, s.persist.evpnMac, key, rec, &s.persist.unrestored.EvpnMac, matchMac, s.rollbackEvpnMac)
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnMac(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnMacRequest],
) (*connect.Response[v1.BgpWithdrawEvpnMacResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Keys
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneEvpnMacLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawEvpnMacResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(k *v1.BgpEvpnMacKey) string {
		return evpnMacTrigger(k.GetRd(), k.GetEthernetTag(), k.GetMac(), k.GetIpAddr())
	})
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnMacLocked(ctx context.Context, b *routeBatch, k *v1.BgpEvpnMacKey) error {
	hw, err := net.ParseMAC(k.GetMac())
	if err != nil {
		return fmt.Errorf("invalid MAC: %v", err)
	}
	ipAddr, err := parseOptionalEvpnMacIP(k.GetIpAddr())
	if err != nil {
		return err
	}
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
	d := persistBgpDelete(b, s.persist, s.persist.evpnMac, key, &s.persist.unrestored.EvpnMac, matchMac)
	withdrawAfterSave(b, d, func(ctx context.Context) error { return s.evpn.WithdrawEVPNMac(ctx, key) })
	return nil
}

func (s *BgpRouteServer) BgpAdvertiseEvpnImet(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnImetRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnImetResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Imets
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneEvpnImetLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseEvpnImetResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(m *v1.BgpEvpnImet) string { return evpnImetTrigger(m.GetRd(), m.GetEthernetTag()) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnImetLocked(ctx context.Context, b *routeBatch, m *v1.BgpEvpnImet) error {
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
	persistBgpUpsert(b, s.persist, s.persist.evpnImet, key, rec, &s.persist.unrestored.EvpnImet, matchImet, s.rollbackEvpnImet)
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnImet(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnImetRequest],
) (*connect.Response[v1.BgpWithdrawEvpnImetResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Keys
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneEvpnImetLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawEvpnImetResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(k *v1.BgpEvpnImetKey) string { return evpnImetTrigger(k.GetRd(), k.GetEthernetTag()) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnImetLocked(ctx context.Context, b *routeBatch, k *v1.BgpEvpnImetKey) error {
	key := bgp.EVPNMcastKey{RD: canonicalizeRD(s.evpn, k.GetRd()), EthernetTag: k.GetEthernetTag()}
	matchImet := func(im netresource.ManagedBgpEvpnImet) bool {
		return canonicalizeRD(s.evpn, im.RD) == key.RD && im.EthernetTag == key.EthernetTag
	}
	d := persistBgpDelete(b, s.persist, s.persist.evpnImet, key, &s.persist.unrestored.EvpnImet, matchImet)
	withdrawAfterSave(b, d, func(ctx context.Context) error { return s.evpn.WithdrawEVPNInclusiveMulticast(ctx, key) })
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
	items := req.Msg.Segments
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneEvpnEsLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseEvpnEsResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(m *v1.BgpEvpnEs) string { return evpnEsTrigger(m.GetRd(), m.GetEsi()) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnEsLocked(ctx context.Context, b *routeBatch, m *v1.BgpEvpnEs) error {
	esi, err := bpf.ParseValidESI(m.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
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
	persistBgpUpsert(b, s.persist, s.persist.evpnEs, key, rec, &s.persist.unrestored.EvpnEs, matchEs, s.rollbackEvpnEs)
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnEs(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnEsRequest],
) (*connect.Response[v1.BgpWithdrawEvpnEsResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Keys
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneEvpnEsLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawEvpnEsResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(k *v1.BgpEvpnEsKey) string { return evpnEsTrigger(k.GetRd(), k.GetEsi()) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnEsLocked(ctx context.Context, b *routeBatch, k *v1.BgpEvpnEsKey) error {
	esi, err := bpf.ParseESI(k.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
	key := bgp.EVPNESKey{RD: canonicalizeRD(s.evpn, k.GetRd()), ESI: esi}
	matchEs := func(es netresource.ManagedBgpEvpnEs) bool {
		parsed, err := bpf.ParseESI(es.ESI)
		return err == nil && canonicalizeRD(s.evpn, es.RD) == key.RD && parsed == key.ESI
	}
	d := persistBgpDelete(b, s.persist, s.persist.evpnEs, key, &s.persist.unrestored.EvpnEs, matchEs)
	withdrawAfterSave(b, d, func(ctx context.Context) error { return s.evpn.WithdrawEVPNEthernetSegment(ctx, key) })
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
	items := req.Msg.Routes
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneEvpnAdLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseEvpnAdResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(m *v1.BgpEvpnAd) string { return evpnAdTrigger(m.GetRd(), m.GetEsi(), m.GetEthernetTag()) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnAdLocked(ctx context.Context, b *routeBatch, m *v1.BgpEvpnAd) error {
	esi, err := bpf.ParseValidESI(m.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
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
	persistBgpUpsert(b, s.persist, s.persist.evpnAd, key, rec, &s.persist.unrestored.EvpnAd, matchAd, s.rollbackEvpnAd)
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnAd(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnAdRequest],
) (*connect.Response[v1.BgpWithdrawEvpnAdResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Keys
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneEvpnAdLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawEvpnAdResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(k *v1.BgpEvpnAdKey) string { return evpnAdTrigger(k.GetRd(), k.GetEsi(), k.GetEthernetTag()) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnAdLocked(ctx context.Context, b *routeBatch, k *v1.BgpEvpnAdKey) error {
	esi, err := bpf.ParseESI(k.GetEsi())
	if err != nil {
		return fmt.Errorf("invalid ESI: %v", err)
	}
	key := bgp.EVPNADKey{RD: canonicalizeRD(s.evpn, k.GetRd()), ESI: esi, EthernetTag: k.GetEthernetTag()}
	matchAd := func(ad netresource.ManagedBgpEvpnAd) bool {
		parsed, err := bpf.ParseESI(ad.ESI)
		return err == nil && canonicalizeRD(s.evpn, ad.RD) == key.RD && parsed == key.ESI && ad.EthernetTag == key.EthernetTag
	}
	d := persistBgpDelete(b, s.persist, s.persist.evpnAd, key, &s.persist.unrestored.EvpnAd, matchAd)
	withdrawAfterSave(b, d, func(ctx context.Context) error { return s.evpn.WithdrawEVPNEthernetAD(ctx, key) })
	return nil
}

func evpnAdTrigger(rd, esi string, etag uint32) string {
	return fmt.Sprintf("rd=%s esi=%s etag=%d", rd, esi, etag)
}

// Operator routes do not install SIDs. Only advertise an argument when
// the matching service prefix is already present, including on replay.
func serviceStructure(sids SidFunctionReader, loc locator.Locator, sid string, behavior uint16) bgp.SIDStructure {
	st := bgp.ServiceSIDStructure(loc)
	if st.ArgumentLen == 0 {
		return st
	}
	reader, ok := sids.(interface {
		GetSidFunctionExact(string) (*bpf.SidFunctionEntry, bool, error)
	})
	if addr, err := netip.ParseAddr(sid); ok && err == nil {
		p := loc.FunctionRange(addr)
		entry, found, err := reader.GetSidFunctionExact(p.String())
		if err == nil && found && entry != nil && matchesService(entry.Action, behavior) {
			if p.Addr() == addr && serviceIndicesMatch(sids, addr, loc, *entry) {
				return st
			}
		}
	}
	st.ArgumentLen = 0
	return st
}

// A more specific entry can use the same action with a different VRF
// or bridge. Verify all four or eight possible REPLACE container indices
// before telling a peer it can compress an operator's SID.
func serviceIndicesMatch(sids SidFunctionReader, addr netip.Addr, loc locator.Locator, entry bpf.SidFunctionEntry) bool {
	width := int(loc.NodeLen) + int(loc.FunctionLen)
	if width != 16 && width != 32 {
		return false
	}
	for i := 0; i < 128/width; i++ {
		hit, err := sids.GetSidFunction(addr.String())
		if err != nil || hit == nil || *hit != entry {
			return false
		}
		addr = addr.Next()
	}
	return true
}

func matchesService(action uint8, behavior uint16) bool {
	switch behavior {
	case bgp.BehaviorEndDT4ReplaceCSID:
		return action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)
	case bgp.BehaviorEndDT6ReplaceCSID:
		return action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6)
	case bgp.BehaviorEndDT46ReplaceCSID:
		return action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46)
	case bgp.BehaviorEndDT2UReplaceCSID:
		return action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2)
	case bgp.BehaviorEndDT2MReplaceCSID:
		return action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M)
	}
	return false
}

func (s *BgpRouteServer) evpnL2SIDAttrs(sid string, replaceBehavior uint16) (bgp.SIDStructure, uint16) {
	loc, ok := locatorOfSIDString(sid, s.locators)
	if !ok {
		return bgp.SIDStructure{}, 0
	}
	st := serviceStructure(s.layout.sids, loc, sid, replaceBehavior)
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
	if route.L3EndpointBehavior == 0 && loc.Behavior == locator.BehaviorReplaceCSID {
		route.L3EndpointBehavior = bgp.BehaviorEndDT6ReplaceCSID
		if ip, err := netip.ParseAddr(route.IPAddr); err == nil && ip.Unmap().Is4() {
			route.L3EndpointBehavior = bgp.BehaviorEndDT4ReplaceCSID
		}
	}
	route.L3SIDStructure = serviceStructure(s.layout.sids, loc, route.L3SRv6SID, route.L3EndpointBehavior)
}

func (s *BgpRouteServer) BgpAdvertiseEvpnPrefix(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseEvpnPrefixRequest],
) (*connect.Response[v1.BgpAdvertiseEvpnPrefixResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Prefixes
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneEvpnPrefixLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseEvpnPrefixResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(p *v1.BgpEvpnPrefix) string {
		return evpnPrefixTrigger(p.GetRd(), p.GetEthernetTag(), p.GetPrefix())
	})
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneEvpnPrefixLocked(ctx context.Context, b *routeBatch, p *v1.BgpEvpnPrefix) error {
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
	persistBgpUpsert(b, s.persist, s.persist.evpnPrefix, key, rec, &s.persist.unrestored.EvpnPrefix, matchPrefix, s.rollbackEvpnPrefix)
	return nil
}

func (s *BgpRouteServer) BgpWithdrawEvpnPrefix(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawEvpnPrefixRequest],
) (*connect.Response[v1.BgpWithdrawEvpnPrefixResponse], error) {
	if s.evpn == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Keys
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneEvpnPrefixLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawEvpnPrefixResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(k *v1.BgpEvpnPrefixKey) string {
		return evpnPrefixTrigger(k.GetRd(), k.GetEthernetTag(), k.GetPrefix())
	})
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneEvpnPrefixLocked(ctx context.Context, b *routeBatch, k *v1.BgpEvpnPrefixKey) error {
	pfx, err := netip.ParsePrefix(k.GetPrefix())
	if err != nil {
		return fmt.Errorf("invalid prefix %q: %w", k.GetPrefix(), err)
	}
	key := bgp.EVPNIPPrefixKey{
		RD:          canonicalizeRD(s.evpn, k.GetRd()),
		EthernetTag: k.GetEthernetTag(),
		Prefix:      canonicalPrefix(pfx.String()),
	}
	matchPrefix := func(ep netresource.ManagedBgpEvpnPrefix) bool {
		return canonicalizeRD(s.evpn, ep.RD) == key.RD && ep.EthernetTag == key.EthernetTag && canonicalPrefix(ep.Prefix) == key.Prefix
	}
	if pfx.Addr().Is4In6() {
		// No RT5 is advertised under a mapped prefix; an earlier version may
		// have saved one, which restore keeps unrestored. Clear that record
		// without asking the session, which refuses the key.
		if persistBgpDeleteUnrestored(b, s.persist, &s.persist.unrestored.EvpnPrefix, matchPrefix) {
			return nil
		}
		return fmt.Errorf("EVPN RT5 prefix %q is IPv4-mapped; use its IPv4 form (for /96 and longer) or the plain IPv6 prefix", k.GetPrefix())
	}
	d := persistBgpDelete(b, s.persist, s.persist.evpnPrefix, key, &s.persist.unrestored.EvpnPrefix, matchPrefix)
	withdrawAfterSave(b, d, func(ctx context.Context) error { return s.evpn.WithdrawEVPNIPPrefix(ctx, key) })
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
