package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// BgpRouteStore persists explicit operator BGP advertisements across restarts.
type BgpRouteStore interface {
	SaveRuntimeBgpRoutes(*netresource.ManagedBgpRoutes) error
}

type rdCanonicalizer interface {
	CanonicalRD(rd string) (string, error)
}

func canonicalizeRD(target any, rd string) string {
	if c, ok := target.(rdCanonicalizer); ok {
		if canon, err := c.CanonicalRD(rd); err == nil {
			return canon
		}
	}
	return rd
}

type bgpRoutePersistence struct {
	store      BgpRouteStore
	vpn        map[bgp.RouteKey]netresource.ManagedBgpVpnRoute
	unicast    map[string]netresource.ManagedBgpUnicastRoute
	srPolicy   map[bgp.SRPolicyKey]netresource.ManagedBgpSrPolicy
	evpnMac    map[bgp.EVPNMACKey]netresource.ManagedBgpEvpnMac
	evpnImet   map[bgp.EVPNMcastKey]netresource.ManagedBgpEvpnImet
	evpnEs     map[bgp.EVPNESKey]netresource.ManagedBgpEvpnEs
	evpnAd     map[bgp.EVPNADKey]netresource.ManagedBgpEvpnAd
	mup        map[mupLocalKey]netresource.ManagedMupRoute
	unrestored netresource.ManagedBgpRoutes
}

func newBgpRoutePersistence() *bgpRoutePersistence {
	return &bgpRoutePersistence{
		vpn:      make(map[bgp.RouteKey]netresource.ManagedBgpVpnRoute),
		unicast:  make(map[string]netresource.ManagedBgpUnicastRoute),
		srPolicy: make(map[bgp.SRPolicyKey]netresource.ManagedBgpSrPolicy),
		evpnMac:  make(map[bgp.EVPNMACKey]netresource.ManagedBgpEvpnMac),
		evpnImet: make(map[bgp.EVPNMcastKey]netresource.ManagedBgpEvpnImet),
		evpnEs:   make(map[bgp.EVPNESKey]netresource.ManagedBgpEvpnEs),
		evpnAd:   make(map[bgp.EVPNADKey]netresource.ManagedBgpEvpnAd),
		mup:      make(map[mupLocalKey]netresource.ManagedMupRoute),
	}
}

func (p *bgpRoutePersistence) snapshot() *netresource.ManagedBgpRoutes {
	out := &netresource.ManagedBgpRoutes{
		VPN:      append(mapValues(p.vpn), p.unrestored.VPN...),
		Unicast:  append(mapValues(p.unicast), p.unrestored.Unicast...),
		SrPolicy: append(mapValues(p.srPolicy), p.unrestored.SrPolicy...),
		EvpnMac:  append(mapValues(p.evpnMac), p.unrestored.EvpnMac...),
		EvpnImet: append(mapValues(p.evpnImet), p.unrestored.EvpnImet...),
		EvpnEs:   append(mapValues(p.evpnEs), p.unrestored.EvpnEs...),
		EvpnAd:   append(mapValues(p.evpnAd), p.unrestored.EvpnAd...),
		Mup:      append(mapValues(p.mup), p.unrestored.Mup...),
	}
	if out.Empty() {
		return nil
	}
	return out
}

func mapValues[K comparable, V any](m map[K]V) []V {
	if len(m) == 0 {
		return nil
	}
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func (p *bgpRoutePersistence) save() error {
	if p.store == nil {
		return nil
	}
	return p.store.SaveRuntimeBgpRoutes(p.snapshot())
}

func filterOut[V any](in []V, match func(V) bool) []V {
	if len(in) == 0 || match == nil {
		return in
	}
	var out []V
	changed := false
	for i, v := range in {
		if match(v) {
			if !changed {
				out = append(out, in[:i]...)
				changed = true
			}
			continue
		}
		if changed {
			out = append(out, v)
		}
	}
	if !changed {
		return in
	}
	return out
}

func persistBgpUpsert[K comparable, V any](p *bgpRoutePersistence, m map[K]V, key K, val V, unrestored *[]V, match func(V) bool) (prev V, hadPrev bool, err error) {
	prev, hadPrev = m[key]
	prevUnrestored := *unrestored
	*unrestored = filterOut(prevUnrestored, match)
	m[key] = val
	if err := p.save(); err != nil {
		*unrestored = prevUnrestored
		if hadPrev {
			m[key] = prev
		} else {
			delete(m, key)
		}
		return prev, hadPrev, err
	}
	return prev, hadPrev, nil
}

func persistBgpDelete[K comparable, V any](p *bgpRoutePersistence, m map[K]V, key K, unrestored *[]V, match func(V) bool) (prev V, hadPrev bool, prevUnrestored []V, err error) {
	prev, hadPrev = m[key]
	prevUnrestored = *unrestored
	nextUnrestored := filterOut(prevUnrestored, match)
	if !hadPrev && len(nextUnrestored) == len(prevUnrestored) {
		return prev, false, prevUnrestored, nil
	}
	delete(m, key)
	*unrestored = nextUnrestored
	if err := p.save(); err != nil {
		if hadPrev {
			m[key] = prev
		}
		*unrestored = prevUnrestored
		return prev, false, prevUnrestored, err
	}
	return prev, hadPrev, prevUnrestored, nil
}

func persistBgpReinsert[K comparable, V any](p *bgpRoutePersistence, m map[K]V, key K, prev V, hadPrev bool, unrestored *[]V, prevUnrestored []V) error {
	if hadPrev {
		m[key] = prev
	}
	*unrestored = prevUnrestored
	if err := p.save(); err != nil {
		return fmt.Errorf("re-persist BGP route after rollback: %w", err)
	}
	return nil
}

func canonicalPrefix(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	return s
}

func canonicalAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

func (s *BgpRouteServer) SetStore(store BgpRouteStore) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.persist.store = store
}

// Restore re-advertises saved operator BGP routes at startup without
// re-writing the state file.
func (s *BgpRouteServer) Restore(ctx context.Context, saved *netresource.ManagedBgpRoutes) error {
	if saved == nil || saved.Empty() {
		return nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var errs []error
	errs = append(errs, s.restoreVPNAndUnicast(ctx, saved)...)
	errs = append(errs, s.restoreSrPolicyAndMup(ctx, saved)...)
	errs = append(errs, s.restoreEVPN(ctx, saved)...)
	return errors.Join(errs...)
}

func (s *BgpRouteServer) restoreVPNAndUnicast(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	if s.advertiser == nil {
		s.persist.unrestored.VPN = append(s.persist.unrestored.VPN, saved.VPN...)
		s.persist.unrestored.Unicast = append(s.persist.unrestored.Unicast, saved.Unicast...)
		return nil
	}
	var errs []error
	for _, r := range saved.VPN {
		fam, err := bgp.ParseFamily(r.Family)
		if err != nil {
			s.persist.unrestored.VPN = append(s.persist.unrestored.VPN, r)
			errs = append(errs, fmt.Errorf("restore bgp vpn %s: %w", r.Prefix, err))
			continue
		}
		rd := canonicalizeRD(s.advertiser, r.RD)
		prefix := canonicalPrefix(r.Prefix)
		vr := s.buildVPNRoute(fam, prefix, rd, r.RouteTargets, r.SRv6SID, r.NextHop, r.Color)
		if err := s.advertiser.Advertise(ctx, vr); err != nil {
			s.persist.unrestored.VPN = append(s.persist.unrestored.VPN, r)
			errs = append(errs, fmt.Errorf("restore bgp vpn %s: %w", r.Prefix, err))
			continue
		}
		r.RD = rd
		r.Prefix = prefix
		s.persist.vpn[bgp.RouteKey{Family: fam, Prefix: prefix, RD: rd}] = r
	}
	for _, r := range saved.Unicast {
		prefix := canonicalPrefix(r.Prefix)
		if err := s.advertiser.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: prefix, NextHop: r.NextHop}); err != nil {
			s.persist.unrestored.Unicast = append(s.persist.unrestored.Unicast, r)
			errs = append(errs, fmt.Errorf("restore bgp unicast %s: %w", r.Prefix, err))
			continue
		}
		r.Prefix = prefix
		s.persist.unicast[prefix] = r
	}
	return errs
}

func (s *BgpRouteServer) restoreSrPolicyAndMup(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	if s.srPolicy == nil {
		s.persist.unrestored.SrPolicy = append(s.persist.unrestored.SrPolicy, saved.SrPolicy...)
	} else {
		for _, r := range saved.SrPolicy {
			pol, err := advertiseSRPolicyFromFields(r.Color, r.Endpoint, r.Distinguisher, r.Preference, r.Segments, r.NextHop)
			if err == nil {
				err = s.srPolicy.PushPolicy(ctx, pol)
			}
			if err != nil {
				s.persist.unrestored.SrPolicy = append(s.persist.unrestored.SrPolicy, r)
				errs = append(errs, fmt.Errorf("restore bgp sr-policy %s: %w", srPolicyKeyTrigger(r.Color, r.Endpoint, r.Distinguisher), err))
				continue
			}
			key := bgp.SRPolicyKey{Color: pol.Color, Endpoint: pol.Endpoint, Distinguisher: r.Distinguisher}
			s.persist.srPolicy[key] = r
		}
	}
	if s.mup == nil {
		s.persist.unrestored.Mup = append(s.persist.unrestored.Mup, saved.Mup...)
	} else {
		for _, r := range saved.Mup {
			mr, err := parseManagedMUPRoute(r)
			if err == nil {
				mr.RD = canonicalizeRD(s.mup, mr.RD)
				mr.RTs = fillMUPExportRTs(mr, s.vrfBindings)
				mr.SIDStructure = fillMUPSIDStructure(mr, s.locators, s.layout)
				err = pushMUPRoute(ctx, s.mup, mr)
			}
			if err != nil {
				s.persist.unrestored.Mup = append(s.persist.unrestored.Mup, r)
				errs = append(errs, fmt.Errorf("restore bgp mup %s: %w", managedMupID(r), err))
				continue
			}
			s.persist.mup[mupKeyFor(mr)] = managedMupFromRoute(mr)
		}
	}
	return errs
}

func (s *BgpRouteServer) restoreEVPN(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	if s.evpn == nil {
		s.persist.unrestored.EvpnMac = append(s.persist.unrestored.EvpnMac, saved.EvpnMac...)
		s.persist.unrestored.EvpnImet = append(s.persist.unrestored.EvpnImet, saved.EvpnImet...)
		s.persist.unrestored.EvpnEs = append(s.persist.unrestored.EvpnEs, saved.EvpnEs...)
		s.persist.unrestored.EvpnAd = append(s.persist.unrestored.EvpnAd, saved.EvpnAd...)
		return nil
	}
	var errs []error
	errs = append(errs, s.restoreEVPNMacAndImet(ctx, saved)...)
	errs = append(errs, s.restoreEVPNEsAndAd(ctx, saved)...)
	return errs
}

func (s *BgpRouteServer) restoreEVPNMacAndImet(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	for _, r := range saved.EvpnMac {
		rd := canonicalizeRD(s.evpn, r.RD)
		route, err := advertiseEvpnMacFromFields(rd, r.RouteTargets, r.ESI, r.EthernetTag, r.MAC, r.SID, r.NextHop)
		if err == nil {
			err = s.evpn.PushEVPNMac(ctx, route)
		}
		if err != nil {
			s.persist.unrestored.EvpnMac = append(s.persist.unrestored.EvpnMac, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-mac %s: %w", evpnMacTrigger(r.RD, r.EthernetTag, r.MAC), err))
			continue
		}
		r.RD = rd
		r.MAC = route.MAC
		s.persist.evpnMac[bgp.EVPNMACKey{RD: rd, EthernetTag: r.EthernetTag, MAC: route.MAC}] = r
	}
	for _, r := range saved.EvpnImet {
		rd := canonicalizeRD(s.evpn, r.RD)
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: rd, RTs: slices.Clone(r.RouteTargets),
			EthernetTag: r.EthernetTag, SRv6SID: r.SID, NextHop: r.NextHop,
		}
		if err := s.evpn.PushEVPNInclusiveMulticast(ctx, route); err != nil {
			s.persist.unrestored.EvpnImet = append(s.persist.unrestored.EvpnImet, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-imet %s: %w", evpnImetTrigger(r.RD, r.EthernetTag), err))
			continue
		}
		r.RD = rd
		s.persist.evpnImet[bgp.EVPNMcastKey{RD: rd, EthernetTag: r.EthernetTag}] = r
	}
	return errs
}

func (s *BgpRouteServer) restoreEVPNEsAndAd(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	for _, r := range saved.EvpnEs {
		esi, err := bpf.ParseValidESI(r.ESI)
		if err != nil {
			s.persist.unrestored.EvpnEs = append(s.persist.unrestored.EvpnEs, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-es %s: %w", evpnEsTrigger(r.RD, r.ESI), err))
			continue
		}
		rd := canonicalizeRD(s.evpn, r.RD)
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetSegment, RD: rd, ESI: esi,
			ESImportRT: r.EsImportRT, NextHop: r.NextHop,
		}
		if err := s.evpn.PushEVPNEthernetSegment(ctx, route); err != nil {
			s.persist.unrestored.EvpnEs = append(s.persist.unrestored.EvpnEs, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-es %s: %w", evpnEsTrigger(r.RD, r.ESI), err))
			continue
		}
		r.RD = rd
		s.persist.evpnEs[bgp.EVPNESKey{RD: rd, ESI: esi}] = r
	}
	for _, r := range saved.EvpnAd {
		esi, err := bpf.ParseValidESI(r.ESI)
		if err != nil {
			s.persist.unrestored.EvpnAd = append(s.persist.unrestored.EvpnAd, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-ad %s: %w", evpnAdTrigger(r.RD, r.ESI, r.EthernetTag), err))
			continue
		}
		rd := canonicalizeRD(s.evpn, r.RD)
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: rd, RTs: slices.Clone(r.RouteTargets),
			ESI: esi, EthernetTag: r.EthernetTag, SRv6SID: r.SID, NextHop: r.NextHop, SingleActive: r.SingleActive,
		}
		if err := s.evpn.PushEVPNEthernetAD(ctx, route); err != nil {
			s.persist.unrestored.EvpnAd = append(s.persist.unrestored.EvpnAd, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-ad %s: %w", evpnAdTrigger(r.RD, r.ESI, r.EthernetTag), err))
			continue
		}
		r.RD = rd
		s.persist.evpnAd[bgp.EVPNADKey{RD: rd, ESI: esi, EthernetTag: r.EthernetTag}] = r
	}
	return errs
}

func (s *BgpRouteServer) buildVPNRoute(fam bgp.Family, prefix, rd string, rts []string, sid, nextHop string, color uint32) bgp.VPNRoute {
	vr := bgp.VPNRoute{
		Family:  fam,
		Prefix:  prefix,
		RD:      rd,
		RTs:     slices.Clone(rts),
		SRv6SID: sid,
		NextHop: nextHop,
		Color:   color,
	}
	vr.SIDStructure = sidStructureFromLocators(vr.SRv6SID, s.locators)
	vr.SIDStructure.ArgumentLen = 0
	return vr
}

func (s *BgpRouteServer) rollbackVPN(ctx context.Context, key bgp.RouteKey, prev netresource.ManagedBgpVpnRoute, hadPrev bool) error {
	if hadPrev {
		if fam, err := bgp.ParseFamily(prev.Family); err == nil {
			return s.advertiser.Advertise(ctx, s.buildVPNRoute(fam, prev.Prefix, prev.RD, prev.RouteTargets, prev.SRv6SID, prev.NextHop, prev.Color))
		}
	}
	return s.advertiser.Withdraw(ctx, key)
}

func (s *BgpRouteServer) rollbackUnicast(ctx context.Context, prefix string, prev netresource.ManagedBgpUnicastRoute, hadPrev bool) error {
	if hadPrev {
		return s.advertiser.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: prev.Prefix, NextHop: prev.NextHop})
	}
	fam := bgp.FamilyIPv6Unicast
	if p, err := netip.ParsePrefix(prefix); err == nil && p.Addr().Is4() {
		fam = bgp.FamilyIPv4Unicast
	}
	return s.advertiser.Withdraw(ctx, bgp.RouteKey{Family: fam, Prefix: prefix})
}

func (s *BgpRouteServer) rollbackSrPolicy(ctx context.Context, key bgp.SRPolicyKey, prev netresource.ManagedBgpSrPolicy, hadPrev bool) error {
	if hadPrev {
		if pol, err := advertiseSRPolicyFromFields(prev.Color, prev.Endpoint, prev.Distinguisher, prev.Preference, prev.Segments, prev.NextHop); err == nil {
			return s.srPolicy.PushPolicy(ctx, pol)
		}
	}
	return s.srPolicy.WithdrawPolicy(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnMac(ctx context.Context, key bgp.EVPNMACKey, prev netresource.ManagedBgpEvpnMac, hadPrev bool) error {
	if hadPrev {
		if route, err := advertiseEvpnMacFromFields(prev.RD, prev.RouteTargets, prev.ESI, prev.EthernetTag, prev.MAC, prev.SID, prev.NextHop); err == nil {
			return s.evpn.PushEVPNMac(ctx, route)
		}
	}
	return s.evpn.WithdrawEVPNMac(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnImet(ctx context.Context, key bgp.EVPNMcastKey, prev netresource.ManagedBgpEvpnImet, hadPrev bool) error {
	if hadPrev {
		return s.evpn.PushEVPNInclusiveMulticast(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: prev.RD, RTs: slices.Clone(prev.RouteTargets),
			EthernetTag: prev.EthernetTag, SRv6SID: prev.SID, NextHop: prev.NextHop,
		})
	}
	return s.evpn.WithdrawEVPNInclusiveMulticast(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnEs(ctx context.Context, key bgp.EVPNESKey, prev netresource.ManagedBgpEvpnEs, hadPrev bool) error {
	if hadPrev {
		if esi, err := bpf.ParseValidESI(prev.ESI); err == nil {
			return s.evpn.PushEVPNEthernetSegment(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetSegment, RD: prev.RD, ESI: esi,
				ESImportRT: prev.EsImportRT, NextHop: prev.NextHop,
			})
		}
	}
	return s.evpn.WithdrawEVPNEthernetSegment(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnAd(ctx context.Context, key bgp.EVPNADKey, prev netresource.ManagedBgpEvpnAd, hadPrev bool) error {
	if hadPrev {
		if esi, err := bpf.ParseValidESI(prev.ESI); err == nil {
			return s.evpn.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetAD, RD: prev.RD, RTs: slices.Clone(prev.RouteTargets),
				ESI: esi, EthernetTag: prev.EthernetTag, SRv6SID: prev.SID, NextHop: prev.NextHop, SingleActive: prev.SingleActive,
			})
		}
	}
	return s.evpn.WithdrawEVPNEthernetAD(ctx, key)
}

func (s *BgpRouteServer) rollbackBgpMup(ctx context.Context, cur bgp.MUPRoute, prev netresource.ManagedMupRoute, hadPrev bool) error {
	if hadPrev {
		if mr, err := parseManagedMUPRoute(prev); err == nil {
			mr.RD = canonicalizeRD(s.mup, mr.RD)
			mr.RTs = fillMUPExportRTs(mr, s.vrfBindings)
			mr.SIDStructure = fillMUPSIDStructure(mr, s.locators, s.layout)
			return pushMUPRoute(ctx, s.mup, mr)
		}
	}
	return withdrawMUPRoute(ctx, s.mup, cur)
}

func advertiseEvpnMacFromFields(rd string, rts []string, esiStr string, ethernetTag uint32, macStr, sid, nextHop string) (bgp.EVPNRoute, error) {
	hw, err := net.ParseMAC(macStr)
	if err != nil {
		return bgp.EVPNRoute{}, fmt.Errorf("invalid MAC %q: %w", macStr, err)
	}
	var esi [bpf.ESILen]byte
	if esiStr != "" {
		parsed, err := bpf.ParseValidESI(esiStr)
		if err != nil {
			return bgp.EVPNRoute{}, fmt.Errorf("invalid ESI %q: %w", esiStr, err)
		}
		esi = parsed
	}
	return bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeMACIP,
		RD:          rd,
		RTs:         slices.Clone(rts),
		ESI:         esi,
		EthernetTag: ethernetTag,
		MAC:         hw.String(),
		SRv6SID:     sid,
		NextHop:     nextHop,
	}, nil
}

func advertiseSRPolicyFromFields(color uint32, endpointStr string, distinguisher, preference uint32, segments []string, nextHop string) (bgp.SRPolicy, error) {
	endpoint, segAddrs, err := parseSRPolicyEndpointSegments(endpointStr, segments)
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	nh, err := bgp.ValidateIPv6NextHop(nextHop)
	if err != nil {
		return bgp.SRPolicy{}, fmt.Errorf("next_hop %w", err)
	}
	if preference == 0 {
		preference = bgp.SRPolicyDefaultPreference
	}
	return bgp.SRPolicy{
		Color:            color,
		Endpoint:         endpoint,
		AdvertiseNextHop: nh,
		Candidates: []bgp.CandidatePath{{
			Origin:        bgp.OriginLocal,
			Distinguisher: distinguisher,
			Preference:    preference,
			SegmentList:   segAddrs,
		}},
	}, nil
}
