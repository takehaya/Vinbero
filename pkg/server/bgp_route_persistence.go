package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// BgpRouteStore persists explicit operator BGP advertisements across restarts.
type BgpRouteStore interface {
	SaveRuntimeBgpRoutes(*netresource.ManagedBgpRoutes) error
}

type bgpRoutePersistence struct {
	mu       sync.Mutex
	store    BgpRouteStore
	vpn      map[bgp.RouteKey]netresource.ManagedBgpVpnRoute
	unicast  map[string]netresource.ManagedBgpUnicastRoute
	srPolicy map[bgp.SRPolicyKey]netresource.ManagedBgpSrPolicy
	evpnMac  map[bgp.EVPNMACKey]netresource.ManagedBgpEvpnMac
	evpnImet map[bgp.EVPNMcastKey]netresource.ManagedBgpEvpnImet
	evpnEs   map[bgp.EVPNESKey]netresource.ManagedBgpEvpnEs
	evpnAd   map[bgp.EVPNADKey]netresource.ManagedBgpEvpnAd
	mup      map[mupLocalKey]netresource.ManagedMupRoute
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

func (p *bgpRoutePersistence) setStore(store BgpRouteStore) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.store = store
}

func (p *bgpRoutePersistence) snapshotLocked() *netresource.ManagedBgpRoutes {
	out := &netresource.ManagedBgpRoutes{
		VPN:      mapValues(p.vpn),
		Unicast:  mapValues(p.unicast),
		SrPolicy: mapValues(p.srPolicy),
		EvpnMac:  mapValues(p.evpnMac),
		EvpnImet: mapValues(p.evpnImet),
		EvpnEs:   mapValues(p.evpnEs),
		EvpnAd:   mapValues(p.evpnAd),
		Mup:      mapValues(p.mup),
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

func (p *bgpRoutePersistence) saveLocked() error {
	if p.store == nil {
		return nil
	}
	return p.store.SaveRuntimeBgpRoutes(p.snapshotLocked())
}

func persistBgpUpsert[K comparable, V any](p *bgpRoutePersistence, m map[K]V, key K, val V) (prev V, hadPrev bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev, hadPrev = m[key]
	m[key] = val
	if err := p.saveLocked(); err != nil {
		if hadPrev {
			m[key] = prev
		} else {
			delete(m, key)
		}
		return prev, hadPrev, err
	}
	return prev, hadPrev, nil
}

func persistBgpDelete[K comparable, V any](p *bgpRoutePersistence, m map[K]V, key K) (prev V, hadPrev bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev, hadPrev = m[key]
	if !hadPrev {
		return prev, false, nil
	}
	delete(m, key)
	if err := p.saveLocked(); err != nil {
		m[key] = prev
		return prev, false, err
	}
	return prev, true, nil
}

func persistBgpReinsert[K comparable, V any](p *bgpRoutePersistence, m map[K]V, key K, prev V) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m[key] = prev
	_ = p.saveLocked()
}

func canonicalPrefix(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	return s
}

func canonicalAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

func maskTEID(teid uint32, teidLen uint8) uint32 {
	if teidLen == 0 {
		return 0
	}
	if teidLen >= 32 {
		return teid
	}
	return teid & (^uint32(0) << (32 - teidLen))
}

// SetStore wires durable persistence for operator BGP advertisements.
func (s *BgpRouteServer) SetStore(store BgpRouteStore) {
	s.persist.setStore(store)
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
		return nil
	}
	var errs []error
	for _, r := range saved.VPN {
		fam, err := bgp.ParseFamily(r.Family)
		if err != nil {
			errs = append(errs, fmt.Errorf("restore bgp vpn %s: %w", r.Prefix, err))
			continue
		}
		vr := s.buildVPNRoute(fam, r.Prefix, r.RD, r.RouteTargets, r.SRv6SID, r.NextHop, r.Color)
		if err := s.advertiser.Advertise(ctx, vr); err != nil {
			errs = append(errs, fmt.Errorf("restore bgp vpn %s: %w", r.Prefix, err))
			continue
		}
		s.persist.mu.Lock()
		s.persist.vpn[bgp.RouteKey{Family: fam, Prefix: canonicalPrefix(r.Prefix), RD: r.RD}] = r
		s.persist.mu.Unlock()
	}
	for _, r := range saved.Unicast {
		if err := s.advertiser.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: r.Prefix, NextHop: r.NextHop}); err != nil {
			errs = append(errs, fmt.Errorf("restore bgp unicast %s: %w", r.Prefix, err))
			continue
		}
		s.persist.mu.Lock()
		s.persist.unicast[canonicalPrefix(r.Prefix)] = r
		s.persist.mu.Unlock()
	}
	return errs
}

func (s *BgpRouteServer) restoreSrPolicyAndMup(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	if s.srPolicy != nil {
		for _, r := range saved.SrPolicy {
			pb := &v1.BgpSrPolicy{
				Color: r.Color, Endpoint: r.Endpoint, Distinguisher: r.Distinguisher,
				Preference: r.Preference, Segments: slices.Clone(r.Segments), NextHop: r.NextHop,
			}
			pol, err := protoToAdvertiseSRPolicy(pb)
			if err != nil {
				errs = append(errs, fmt.Errorf("restore bgp sr-policy %s: %w", srPolicyKeyTrigger(r.Color, r.Endpoint, r.Distinguisher), err))
				continue
			}
			if err := s.srPolicy.PushPolicy(ctx, pol); err != nil {
				errs = append(errs, fmt.Errorf("restore bgp sr-policy %s: %w", srPolicyKeyTrigger(r.Color, r.Endpoint, r.Distinguisher), err))
				continue
			}
			key := bgp.SRPolicyKey{Color: pol.Color, Endpoint: pol.Endpoint, Distinguisher: r.Distinguisher}
			s.persist.mu.Lock()
			s.persist.srPolicy[key] = r
			s.persist.mu.Unlock()
		}
	}
	if s.mup != nil {
		for _, r := range saved.Mup {
			pb := managedMupToProto(r)
			mr, err := parseMUPRoute(pb)
			if err != nil {
				errs = append(errs, fmt.Errorf("restore bgp mup %s: %w", mupRouteID(pb), err))
				continue
			}
			mr.RTs = fillMUPExportRTs(mr, s.vrfBindings)
			mr.SIDStructure = fillMUPSIDStructure(mr, s.locators, s.layout)
			if err := pushMUPRoute(ctx, s.mup, mr); err != nil {
				errs = append(errs, fmt.Errorf("restore bgp mup %s: %w", mupRouteID(pb), err))
				continue
			}
			s.persist.mu.Lock()
			s.persist.mup[mupKeyFor(mr)] = managedMupFromRoute(mr)
			s.persist.mu.Unlock()
		}
	}
	return errs
}

func (s *BgpRouteServer) restoreEVPN(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	if s.evpn == nil {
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
		pb := &v1.BgpEvpnMac{
			Rd: r.RD, RouteTargets: slices.Clone(r.RouteTargets), Esi: r.ESI,
			EthernetTag: r.EthernetTag, Mac: r.MAC, Sid: r.SID, NextHop: r.NextHop,
		}
		route, err := protoToAdvertiseEvpnMac(pb)
		if err == nil {
			err = s.evpn.PushEVPNMac(ctx, route)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("restore bgp evpn-mac %s: %w", evpnMacTrigger(r.RD, r.EthernetTag, r.MAC), err))
			continue
		}
		s.persist.mu.Lock()
		s.persist.evpnMac[bgp.EVPNMACKey{RD: r.RD, EthernetTag: r.EthernetTag, MAC: route.MAC}] = r
		s.persist.mu.Unlock()
	}
	for _, r := range saved.EvpnImet {
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: r.RD, RTs: slices.Clone(r.RouteTargets),
			EthernetTag: r.EthernetTag, SRv6SID: r.SID, NextHop: r.NextHop,
		}
		if err := s.evpn.PushEVPNInclusiveMulticast(ctx, route); err != nil {
			errs = append(errs, fmt.Errorf("restore bgp evpn-imet %s: %w", evpnImetTrigger(r.RD, r.EthernetTag), err))
			continue
		}
		s.persist.mu.Lock()
		s.persist.evpnImet[bgp.EVPNMcastKey{RD: r.RD, EthernetTag: r.EthernetTag}] = r
		s.persist.mu.Unlock()
	}
	return errs
}

func (s *BgpRouteServer) restoreEVPNEsAndAd(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	for _, r := range saved.EvpnEs {
		esi, err := bpf.ParseValidESI(r.ESI)
		if err != nil {
			errs = append(errs, fmt.Errorf("restore bgp evpn-es %s: %w", evpnEsTrigger(r.RD, r.ESI), err))
			continue
		}
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetSegment, RD: r.RD, ESI: esi,
			ESImportRT: r.EsImportRT, NextHop: r.NextHop,
		}
		if err := s.evpn.PushEVPNEthernetSegment(ctx, route); err != nil {
			errs = append(errs, fmt.Errorf("restore bgp evpn-es %s: %w", evpnEsTrigger(r.RD, r.ESI), err))
			continue
		}
		s.persist.mu.Lock()
		s.persist.evpnEs[bgp.EVPNESKey{RD: r.RD, ESI: esi}] = r
		s.persist.mu.Unlock()
	}
	for _, r := range saved.EvpnAd {
		esi, err := bpf.ParseValidESI(r.ESI)
		if err != nil {
			errs = append(errs, fmt.Errorf("restore bgp evpn-ad %s: %w", evpnAdTrigger(r.RD, r.ESI, r.EthernetTag), err))
			continue
		}
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: r.RD, RTs: slices.Clone(r.RouteTargets),
			ESI: esi, EthernetTag: r.EthernetTag, SRv6SID: r.SID, NextHop: r.NextHop, SingleActive: r.SingleActive,
		}
		if err := s.evpn.PushEVPNEthernetAD(ctx, route); err != nil {
			errs = append(errs, fmt.Errorf("restore bgp evpn-ad %s: %w", evpnAdTrigger(r.RD, r.ESI, r.EthernetTag), err))
			continue
		}
		s.persist.mu.Lock()
		s.persist.evpnAd[bgp.EVPNADKey{RD: r.RD, ESI: esi, EthernetTag: r.EthernetTag}] = r
		s.persist.mu.Unlock()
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

func (s *BgpRouteServer) rollbackVPN(ctx context.Context, key bgp.RouteKey, prev netresource.ManagedBgpVpnRoute, hadPrev bool) {
	if hadPrev {
		if fam, err := bgp.ParseFamily(prev.Family); err == nil {
			_ = s.advertiser.Advertise(ctx, s.buildVPNRoute(fam, prev.Prefix, prev.RD, prev.RouteTargets, prev.SRv6SID, prev.NextHop, prev.Color))
			return
		}
	}
	_ = s.advertiser.Withdraw(ctx, key)
}

func (s *BgpRouteServer) rollbackUnicast(ctx context.Context, prefix string, prev netresource.ManagedBgpUnicastRoute, hadPrev bool) {
	if hadPrev {
		_ = s.advertiser.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: prev.Prefix, NextHop: prev.NextHop})
		return
	}
	fam := bgp.FamilyIPv6Unicast
	if p, err := netip.ParsePrefix(prefix); err == nil && p.Addr().Is4() {
		fam = bgp.FamilyIPv4Unicast
	}
	_ = s.advertiser.Withdraw(ctx, bgp.RouteKey{Family: fam, Prefix: prefix})
}

func (s *BgpRouteServer) rollbackSrPolicy(ctx context.Context, key bgp.SRPolicyKey, prev netresource.ManagedBgpSrPolicy, hadPrev bool) {
	if hadPrev {
		pb := &v1.BgpSrPolicy{
			Color: prev.Color, Endpoint: prev.Endpoint, Distinguisher: prev.Distinguisher,
			Preference: prev.Preference, Segments: slices.Clone(prev.Segments), NextHop: prev.NextHop,
		}
		if pol, err := protoToAdvertiseSRPolicy(pb); err == nil {
			_ = s.srPolicy.PushPolicy(ctx, pol)
			return
		}
	}
	_ = s.srPolicy.WithdrawPolicy(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnMac(ctx context.Context, key bgp.EVPNMACKey, prev netresource.ManagedBgpEvpnMac, hadPrev bool) {
	if hadPrev {
		pb := &v1.BgpEvpnMac{
			Rd: prev.RD, RouteTargets: slices.Clone(prev.RouteTargets), Esi: prev.ESI,
			EthernetTag: prev.EthernetTag, Mac: prev.MAC, Sid: prev.SID, NextHop: prev.NextHop,
		}
		if route, err := protoToAdvertiseEvpnMac(pb); err == nil {
			_ = s.evpn.PushEVPNMac(ctx, route)
			return
		}
	}
	_ = s.evpn.WithdrawEVPNMac(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnImet(ctx context.Context, key bgp.EVPNMcastKey, prev netresource.ManagedBgpEvpnImet, hadPrev bool) {
	if hadPrev {
		_ = s.evpn.PushEVPNInclusiveMulticast(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: prev.RD, RTs: slices.Clone(prev.RouteTargets),
			EthernetTag: prev.EthernetTag, SRv6SID: prev.SID, NextHop: prev.NextHop,
		})
		return
	}
	_ = s.evpn.WithdrawEVPNInclusiveMulticast(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnEs(ctx context.Context, key bgp.EVPNESKey, prev netresource.ManagedBgpEvpnEs, hadPrev bool) {
	if hadPrev {
		if esi, err := bpf.ParseValidESI(prev.ESI); err == nil {
			_ = s.evpn.PushEVPNEthernetSegment(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetSegment, RD: prev.RD, ESI: esi,
				ESImportRT: prev.EsImportRT, NextHop: prev.NextHop,
			})
			return
		}
	}
	_ = s.evpn.WithdrawEVPNEthernetSegment(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnAd(ctx context.Context, key bgp.EVPNADKey, prev netresource.ManagedBgpEvpnAd, hadPrev bool) {
	if hadPrev {
		if esi, err := bpf.ParseValidESI(prev.ESI); err == nil {
			_ = s.evpn.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetAD, RD: prev.RD, RTs: slices.Clone(prev.RouteTargets),
				ESI: esi, EthernetTag: prev.EthernetTag, SRv6SID: prev.SID, NextHop: prev.NextHop, SingleActive: prev.SingleActive,
			})
			return
		}
	}
	_ = s.evpn.WithdrawEVPNEthernetAD(ctx, key)
}

func (s *BgpRouteServer) rollbackBgpMup(ctx context.Context, cur bgp.MUPRoute, prev netresource.ManagedMupRoute, hadPrev bool) {
	if hadPrev {
		if mr, err := parseMUPRoute(managedMupToProto(prev)); err == nil {
			mr.RTs = fillMUPExportRTs(mr, s.vrfBindings)
			mr.SIDStructure = fillMUPSIDStructure(mr, s.locators, s.layout)
			_ = pushMUPRoute(ctx, s.mup, mr)
			return
		}
	}
	_ = withdrawMUPRoute(ctx, s.mup, cur)
}
