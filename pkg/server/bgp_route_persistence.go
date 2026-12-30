package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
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
		return rd
	}
	return vpnid.Canonical(rd)
}

type bgpRoutePersistence struct {
	// Under opMu. Only set for a complete save with unique VPN keys.
	revision   netresource.BgpRouteRevision
	mu         sync.RWMutex
	store      BgpRouteStore
	vpn        map[bgp.RouteKey]netresource.ManagedBgpVpnRoute
	unicast    map[string]netresource.ManagedBgpUnicastRoute
	srPolicy   map[bgp.SRPolicyKey]netresource.ManagedBgpSrPolicy
	evpnMac    map[bgp.EVPNMACKey]netresource.ManagedBgpEvpnMac
	evpnImet   map[bgp.EVPNMcastKey]netresource.ManagedBgpEvpnImet
	evpnEs     map[bgp.EVPNESKey]netresource.ManagedBgpEvpnEs
	evpnAd     map[bgp.EVPNADKey]netresource.ManagedBgpEvpnAd
	evpnPrefix map[bgp.EVPNIPPrefixKey]netresource.ManagedBgpEvpnPrefix
	mup        map[mupLocalKey]netresource.ManagedMupRoute
	unrestored netresource.ManagedBgpRoutes
}

func newBgpRoutePersistence() *bgpRoutePersistence {
	return &bgpRoutePersistence{
		vpn:        make(map[bgp.RouteKey]netresource.ManagedBgpVpnRoute),
		unicast:    make(map[string]netresource.ManagedBgpUnicastRoute),
		srPolicy:   make(map[bgp.SRPolicyKey]netresource.ManagedBgpSrPolicy),
		evpnMac:    make(map[bgp.EVPNMACKey]netresource.ManagedBgpEvpnMac),
		evpnImet:   make(map[bgp.EVPNMcastKey]netresource.ManagedBgpEvpnImet),
		evpnEs:     make(map[bgp.EVPNESKey]netresource.ManagedBgpEvpnEs),
		evpnAd:     make(map[bgp.EVPNADKey]netresource.ManagedBgpEvpnAd),
		evpnPrefix: make(map[bgp.EVPNIPPrefixKey]netresource.ManagedBgpEvpnPrefix),
		mup:        make(map[mupLocalKey]netresource.ManagedMupRoute),
	}
}

func (p *bgpRoutePersistence) snapshot() *netresource.ManagedBgpRoutes {
	out := &netresource.ManagedBgpRoutes{
		VPN:        append(mapValues(p.vpn), p.unrestored.VPN...),
		Unicast:    append(mapValues(p.unicast), p.unrestored.Unicast...),
		SrPolicy:   append(mapValues(p.srPolicy), p.unrestored.SrPolicy...),
		EvpnMac:    append(mapValues(p.evpnMac), p.unrestored.EvpnMac...),
		EvpnImet:   append(mapValues(p.evpnImet), p.unrestored.EvpnImet...),
		EvpnEs:     append(mapValues(p.evpnEs), p.unrestored.EvpnEs...),
		EvpnAd:     append(mapValues(p.evpnAd), p.unrestored.EvpnAd...),
		EvpnPrefix: append(mapValues(p.evpnPrefix), p.unrestored.EvpnPrefix...),
		Mup:        append(mapValues(p.mup), p.unrestored.Mup...),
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

func persistRecordRestored[K comparable, V any](p *bgpRoutePersistence, m map[K]V, k K, v V) {
	p.mu.Lock()
	m[k] = v
	p.mu.Unlock()
}

func persistAppendUnrestored[V any](p *bgpRoutePersistence, dst *[]V, vals ...V) {
	if len(vals) == 0 {
		return
	}
	p.mu.Lock()
	*dst = append(*dst, vals...)
	p.mu.Unlock()
}

// persistBgpUpsert sets the record of key in memory for the batch b and
// drops the unrestored records match selects. rollback puts BGP back to prev
// (withdraws key when !hadPrev) when the batch's save fails. The caller
// holds s.opMu.
func persistBgpUpsert[K comparable, V any](b *routeBatch, p *bgpRoutePersistence, m map[K]V, key K, val V, unrestored *[]V, match func(V) bool, rollback func(ctx context.Context, key K, prev V, hadPrev bool) error) {
	p.mu.Lock()
	prev, hadPrev := m[key]
	dropUnrestored(b, &p.mu, unrestored, match)
	m[key] = val
	p.mu.Unlock()
	b.change(func() {
		p.mu.Lock()
		if hadPrev {
			m[key] = prev
		} else {
			delete(m, key)
		}
		p.mu.Unlock()
	}, func(ctx context.Context) error { return rollback(ctx, key, prev, hadPrev) })
}

// bgpDeletion is the record of key a withdraw removed from memory: the live
// one (prev, if hadPrev) and the unrestored ones (removed).
type bgpDeletion[K comparable, V any] struct {
	p          *bgpRoutePersistence
	m          map[K]V
	key        K
	unrestored *[]V
	prev       V
	hadPrev    bool
	removed    []V
	// repeat is set when an earlier entry of the request named key; this
	// one changes nothing, withdraws nothing and reports that entry's
	// result.
	repeat bool
}

func (d bgpDeletion[K, V]) changed() bool { return d.hadPrev || len(d.removed) > 0 }

// reinsert puts the records back after the withdraw failed; the batch saves
// them again.
func (d bgpDeletion[K, V]) reinsert(b *routeBatch) {
	if !d.changed() {
		return
	}
	d.p.mu.Lock()
	if d.hadPrev {
		d.m[d.key] = d.prev
	}
	*d.unrestored = append(*d.unrestored, d.removed...)
	d.p.mu.Unlock()
	if m, ok := d.p.store.(*netresource.ResourceManager); ok {
		d.p.revision = netresource.BgpRouteRevision{}
		b.saveAgain = func() error {
			d.p.mu.RLock()
			snap := d.p.snapshot()
			d.p.mu.RUnlock()
			return m.SaveReinsertedBgpRoutes(snap)
		}
	}
	b.reinserted()
}

// persistBgpDelete removes the record of key, and the unrestored records
// match selects, from memory for the batch b. The caller withdraws the route
// after the save (withdrawAfterSave). The caller holds s.opMu.
func persistBgpDelete[K comparable, V any](b *routeBatch, p *bgpRoutePersistence, m map[K]V, key K, unrestored *[]V, match func(V) bool) bgpDeletion[K, V] {
	d := bgpDeletion[K, V]{p: p, m: m, key: key, unrestored: unrestored}
	if first, ok := b.claim(key); !ok {
		b.sameAs(first, nil)
		d.repeat = true
		return d
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	d.prev, d.hadPrev = m[key]
	d.removed = dropUnrestored(b, &p.mu, unrestored, match)
	if !d.hadPrev {
		return d
	}
	delete(m, key)
	b.change(func() {
		p.mu.Lock()
		m[key] = d.prev
		p.mu.Unlock()
	}, nil)
	return d
}

// withdrawAfterSave withdraws the route of d once the batch saved its
// removal, and puts the records back when the withdraw fails. A route
// another producer holds is a failure only when d removed no record of the
// operator's (withdrawnRecord).
func withdrawAfterSave[K comparable, V any](b *routeBatch, d bgpDeletion[K, V], withdraw func(context.Context) error) {
	if d.repeat {
		return
	}
	b.after(func(ctx context.Context) error {
		if err := withdrawnRecord(withdraw(ctx), d.changed()); err != nil {
			d.reinsert(b)
			return err
		}
		return nil
	})
}

// persistBgpDeleteUnrestored removes the unrestored records match selects
// from memory for the batch b and reports whether there were any.
func persistBgpDeleteUnrestored[V any](b *routeBatch, p *bgpRoutePersistence, unrestored *[]V, match func(V) bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(dropUnrestored(b, &p.mu, unrestored, match)) > 0
}

// saveRoutes saves the records of every route as memory holds them. The
// caller holds s.opMu.
func (s *BgpRouteServer) saveRoutes() error {
	s.persist.revision = netresource.BgpRouteRevision{}
	s.persist.mu.RLock()
	snap := s.persist.snapshot()
	uniqueVPN := len(s.persist.unrestored.VPN) == 0
	store := s.persist.store
	s.persist.mu.RUnlock()
	if store == nil {
		return nil
	}
	if m, ok := store.(*netresource.ResourceManager); ok && uniqueVPN {
		rev, err := m.SaveBgpRouteSnapshot(snap)
		if err == nil {
			s.persist.revision = rev
		}
		return err
	}
	return store.SaveRuntimeBgpRoutes(snap)
}

// saveVpnChange reuses the last ordered snapshot while the store still
// holds it. Custom stores always receive complete snapshots. Caller holds opMu.
func (s *BgpRouteServer) saveVpnChange(route netresource.ManagedBgpVpnRoute, remove bool) error {
	if m, ok := s.persist.store.(*netresource.ResourceManager); ok {
		rev, applied, err := m.SaveBgpVpnChange(s.persist.revision, route, remove)
		if err != nil {
			s.persist.revision = netresource.BgpRouteRevision{}
			return err
		}
		if applied {
			s.persist.revision = rev
			return nil
		}
	}
	return s.saveRoutes()
}

func canonicalPrefix(s string) string {
	// Do not mask a prefix if masking drops IPv4-mapped form (e.g.
	// ::ffff:10.0.0.1/0 -> ::/0), which would hide the address-family mismatch
	// from validation and collide with a real ::/0 route on withdraw.
	if p, err := netip.ParsePrefix(s); err == nil {
		if m := p.Masked(); m.Addr().Is4In6() == p.Addr().Is4In6() {
			return m.String()
		}
	}
	return s
}

func canonicalAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

func canonicalUnmappedAddr(s string) string {
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

func parseOptionalEvpnMacIP(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return "", fmt.Errorf("invalid ip_addr %q: %w", raw, err)
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return "", fmt.Errorf("invalid ip_addr %q: must not be unspecified", raw)
	}
	return ip.String(), nil
}

func (s *BgpRouteServer) SetOpMutex(mu *sync.Mutex) {
	if mu != nil {
		s.opMu = mu
	}
}

func (s *BgpRouteServer) SetStore(store BgpRouteStore) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.persist.mu.Lock()
	s.persist.revision = netresource.BgpRouteRevision{}
	s.persist.store = store
	s.persist.mu.Unlock()
}

func (s *BgpRouteServer) SetMupConflictCheck(fn func(mupLocalKey, *t2stLengths) bool) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mupConflictCheck = fn
}

func (s *BgpRouteServer) SetSrPolicyConflictCheck(fn func(uint32, netip.Addr) bool) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.srPolicyConflictCheck = fn
}

func (s *BgpRouteServer) HasMupRoute(key mupLocalKey, lengths *t2stLengths) bool {
	s.persist.mu.RLock()
	defer s.persist.mu.RUnlock()
	return hasMupRoute(s.mup, s.persist.mup, s.persist.unrestored.Mup, key, lengths)
}

func (s *BgpRouteServer) HasSrPolicy(key bgp.SRPolicyKey) bool {
	s.persist.mu.RLock()
	defer s.persist.mu.RUnlock()
	if _, ok := s.persist.srPolicy[key]; ok {
		return true
	}
	for _, r := range s.persist.unrestored.SrPolicy {
		if r.Color == key.Color && canonicalAddr(r.Endpoint) == key.Endpoint.String() && r.Distinguisher == key.Distinguisher {
			return true
		}
	}
	return false
}

// Restore re-advertises saved operator BGP routes at startup. It writes the
// state file only when it changed how a MUP route is saved: records of one
// key collapsed into one, or a record of an earlier version
// (adoptLegacyMupRouteTargets).
func (s *BgpRouteServer) Restore(ctx context.Context, saved *netresource.ManagedBgpRoutes) error {
	if saved == nil || saved.Empty() {
		return nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.persist.revision = netresource.BgpRouteRevision{}
	var errs []error
	errs = append(errs, s.restoreVPNAndUnicast(ctx, saved)...)
	policyErrs, rewrite := s.restoreSrPolicyAndMup(ctx, saved)
	errs = append(errs, policyErrs...)
	errs = append(errs, s.restoreEVPN(ctx, saved)...)
	if rewrite {
		if err := s.saveRestoredLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// saveRestoredLocked writes the restored routes back when the restore changed
// how they are saved. Caller holds s.opMu.
func (s *BgpRouteServer) saveRestoredLocked() error {
	if err := s.saveRoutes(); err != nil {
		return fmt.Errorf("save restored bgp routes: %w", err)
	}
	return nil
}

func (s *BgpRouteServer) restoreVPNAndUnicast(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	if s.advertiser == nil {
		persistAppendUnrestored(s.persist, &s.persist.unrestored.VPN, saved.VPN...)
		persistAppendUnrestored(s.persist, &s.persist.unrestored.Unicast, saved.Unicast...)
		return nil
	}
	var errs []error
	for _, r := range saved.VPN {
		fam, err := bgp.ParseFamily(r.Family)
		if err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.VPN, r)
			errs = append(errs, fmt.Errorf("restore bgp vpn %s: %w", r.Prefix, err))
			continue
		}
		rd := canonicalizeRD(s.advertiser, r.RD)
		prefix := canonicalPrefix(r.Prefix)
		vr := s.buildVPNRoute(fam, prefix, rd, r.RouteTargets, r.SRv6SID, r.NextHop, r.Color)
		if err := s.advertiser.Advertise(ctx, vr); err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.VPN, r)
			errs = append(errs, fmt.Errorf("restore bgp vpn %s: %w", r.Prefix, err))
			continue
		}
		r.RD = rd
		r.Prefix = prefix
		persistRecordRestored(s.persist, s.persist.vpn, bgp.RouteKey{Family: fam, Prefix: prefix, RD: rd}, r)
	}
	for _, r := range saved.Unicast {
		prefix := canonicalPrefix(r.Prefix)
		if err := s.advertiser.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: prefix, NextHop: r.NextHop}); err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.Unicast, r)
			errs = append(errs, fmt.Errorf("restore bgp unicast %s: %w", r.Prefix, err))
			continue
		}
		r.Prefix = prefix
		persistRecordRestored(s.persist, s.persist.unicast, prefix, r)
	}
	return errs
}

// restoreSrPolicyAndMup also reports whether the MUP records have to be
// saved again (saveRestoredLocked).
func (s *BgpRouteServer) restoreSrPolicyAndMup(ctx context.Context, saved *netresource.ManagedBgpRoutes) ([]error, bool) {
	var errs []error
	if s.srPolicy == nil {
		persistAppendUnrestored(s.persist, &s.persist.unrestored.SrPolicy, saved.SrPolicy...)
	} else {
		for _, r := range saved.SrPolicy {
			meta, err := managedToSegmentMeta(r.SegmentMeta, len(r.Segments))
			var pol bgp.SRPolicy
			if err == nil {
				pol, err = advertiseSRPolicyFromFields(r.Color, r.Endpoint, r.Distinguisher, r.Preference, r.Segments, meta, r.NextHop, r.RouteTargets)
			}
			if err == nil {
				err = s.srPolicy.PushPolicy(ctx, pol)
			}
			if err != nil {
				persistAppendUnrestored(s.persist, &s.persist.unrestored.SrPolicy, r)
				errs = append(errs, fmt.Errorf("restore bgp sr-policy %s: %w", srPolicyKeyTrigger(r.Color, r.Endpoint, r.Distinguisher), err))
				continue
			}
			key := bgp.SRPolicyKey{Color: pol.Color, Endpoint: pol.Endpoint, Distinguisher: r.Distinguisher}
			persistRecordRestored(s.persist, s.persist.srPolicy, key, r)
		}
	}
	mupErrs, rewrite := s.restoreMup(ctx, saved.Mup)
	return append(errs, mupErrs...), rewrite
}

// restoreMup re-advertises the saved MUP routes and reports whether their
// records have to be saved again (saveRestoredLocked).
func (s *BgpRouteServer) restoreMup(ctx context.Context, saved []netresource.ManagedMupRoute) ([]error, bool) {
	if s.mup == nil {
		persistAppendUnrestored(s.persist, &s.persist.unrestored.Mup, saved...)
		return nil, false
	}
	var errs []error
	rewrite := false
	for _, group := range groupSavedMUP(saved, s.mup) {
		i, groupErrs := restoreLastOf(group, func(r netresource.ManagedMupRoute) error {
			return s.restoreOneMup(ctx, r)
		})
		errs = append(errs, groupErrs...)
		if i < 0 {
			continue
		}
		logDroppedMUP(s.layout.logger, group[:i], group[i])
		rewrite = rewrite || i > 0 || isLegacyMupRecordWithRTs(group[i])
	}
	return errs, rewrite
}

// restoreOneMup re-advertises one saved route; one that fails is kept
// unrestored.
func (s *BgpRouteServer) restoreOneMup(ctx context.Context, r netresource.ManagedMupRoute) error {
	mr, err := s.mupRouteFromRecord(r)
	if err == nil {
		err = pushMUPRoute(ctx, s.mup, mr)
	}
	if err != nil {
		persistAppendUnrestored(s.persist, &s.persist.unrestored.Mup, r)
		return fmt.Errorf("restore bgp mup %s: %w", managedMupID(r), err)
	}
	key := mupKeyFor(mr)
	persistRecordRestored(s.persist, s.persist.mup, key, managedMupFromRoute(mr))
	s.recordAdvertisedMupLocked(key, mr)
	return nil
}

// mupRouteFromRecord rebuilds the route a saved BgpAdvertiseMup record
// advertises.
func (s *BgpRouteServer) mupRouteFromRecord(rec netresource.ManagedMupRoute) (bgp.MUPRoute, error) {
	return s.mupRouteFromRecordWith(rec, s.layout)
}

// mupRouteFromRecordWith is mupRouteFromRecord deriving the SID attributes
// with layout.
func (s *BgpRouteServer) mupRouteFromRecordWith(rec netresource.ManagedMupRoute, layout mupSIDLayout) (bgp.MUPRoute, error) {
	mr, err := parseManagedMUPRoute(rec)
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	mr = adoptLegacyMupRouteTargets(rec, mr, s.vrfBindings)
	mr.RD = canonicalizeRD(s.mup, mr.RD)
	mr = resolveMUPRouteTargets(mr, s.vrfBindings)
	return fillMUPSIDAttrs(mr, s.locators, layout), nil
}

func (s *BgpRouteServer) restoreEVPN(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	if s.evpn == nil {
		persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnMac, saved.EvpnMac...)
		persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnImet, saved.EvpnImet...)
		persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnEs, saved.EvpnEs...)
		persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnAd, saved.EvpnAd...)
		persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnPrefix, saved.EvpnPrefix...)
		return nil
	}
	var errs []error
	errs = append(errs, s.restoreEVPNMacAndImet(ctx, saved)...)
	errs = append(errs, s.restoreEVPNEsAndAd(ctx, saved)...)
	errs = append(errs, s.restoreEVPNPrefixes(ctx, saved)...)
	return errs
}

func (s *BgpRouteServer) restoreEVPNPrefixes(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	for _, r := range saved.EvpnPrefix {
		rd := canonicalizeRD(s.evpn, r.RD)
		route, err := s.buildEvpnPrefixRoute(
			rd, r.RouteTargets, r.ESI, r.EthernetTag,
			r.Prefix, r.GWIPAddr, r.SID, r.NextHop,
			r.Color, r.RouterMAC, r.EndpointBehavior,
		)
		if err == nil {
			err = s.evpn.PushEVPNIPPrefix(ctx, route)
		}
		if err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnPrefix, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-prefix %s: %w", evpnPrefixTrigger(r.RD, r.EthernetTag, r.Prefix), err))
			continue
		}
		r.RD = rd
		r.Prefix = route.Prefix
		persistRecordRestored(s.persist, s.persist.evpnPrefix, bgp.EVPNIPPrefixKey{RD: rd, EthernetTag: r.EthernetTag, Prefix: route.Prefix}, r)
	}
	return errs
}

func (s *BgpRouteServer) restoreEVPNMacAndImet(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	for _, r := range saved.EvpnMac {
		rd := canonicalizeRD(s.evpn, r.RD)
		route, err := advertiseEvpnMacFromFields(
			rd, r.RouteTargets, r.ESI, r.EthernetTag, r.MAC, r.IPAddr,
			r.SID, r.L3SID, r.L3RouteTargets, r.RouterMAC, r.L3EndpointBehavior, r.NextHop,
		)
		if err == nil {
			s.populateEvpnMacSIDAttrs(&route)
			err = s.evpn.PushEVPNMac(ctx, route)
		}
		if err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnMac, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-mac %s: %w", evpnMacTrigger(r.RD, r.EthernetTag, r.MAC, r.IPAddr), err))
			continue
		}
		r.RD = rd
		r.MAC = route.MAC
		r.IPAddr = route.IPAddr
		persistRecordRestored(s.persist, s.persist.evpnMac, bgp.EVPNMACKey{RD: rd, EthernetTag: r.EthernetTag, MAC: route.MAC, IPAddr: route.IPAddr}, r)
	}
	for _, r := range saved.EvpnImet {
		rd := canonicalizeRD(s.evpn, r.RD)
		st, beh := s.evpnL2SIDAttrs(r.SID, bgp.BehaviorEndDT2MReplaceCSID)
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: rd, RTs: slices.Clone(r.RouteTargets),
			EthernetTag: r.EthernetTag, SRv6SID: r.SID, SIDStructure: st, EndpointBehavior: beh, NextHop: r.NextHop,
		}
		if err := s.evpn.PushEVPNInclusiveMulticast(ctx, route); err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnImet, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-imet %s: %w", evpnImetTrigger(r.RD, r.EthernetTag), err))
			continue
		}
		r.RD = rd
		persistRecordRestored(s.persist, s.persist.evpnImet, bgp.EVPNMcastKey{RD: rd, EthernetTag: r.EthernetTag}, r)
	}
	return errs
}

func (s *BgpRouteServer) restoreEVPNEsAndAd(ctx context.Context, saved *netresource.ManagedBgpRoutes) []error {
	var errs []error
	for _, r := range saved.EvpnEs {
		esi, err := bpf.ParseValidESI(r.ESI)
		if err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnEs, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-es %s: %w", evpnEsTrigger(r.RD, r.ESI), err))
			continue
		}
		rd := canonicalizeRD(s.evpn, r.RD)
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetSegment, RD: rd, ESI: esi,
			ESImportRT: r.EsImportRT, NextHop: r.NextHop,
		}
		if err := s.evpn.PushEVPNEthernetSegment(ctx, route); err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnEs, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-es %s: %w", evpnEsTrigger(r.RD, r.ESI), err))
			continue
		}
		r.RD = rd
		persistRecordRestored(s.persist, s.persist.evpnEs, bgp.EVPNESKey{RD: rd, ESI: esi}, r)
	}
	for _, r := range saved.EvpnAd {
		esi, err := bpf.ParseValidESI(r.ESI)
		if err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnAd, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-ad %s: %w", evpnAdTrigger(r.RD, r.ESI, r.EthernetTag), err))
			continue
		}
		rd := canonicalizeRD(s.evpn, r.RD)
		st, beh := s.evpnL2SIDAttrs(r.SID, bgp.BehaviorEndDT2UReplaceCSID)
		route := bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: rd, RTs: slices.Clone(r.RouteTargets),
			ESI: esi, EthernetTag: r.EthernetTag, SRv6SID: r.SID, SIDStructure: st, EndpointBehavior: beh,
			NextHop: r.NextHop, SingleActive: r.SingleActive,
		}
		if err := s.evpn.PushEVPNEthernetAD(ctx, route); err != nil {
			persistAppendUnrestored(s.persist, &s.persist.unrestored.EvpnAd, r)
			errs = append(errs, fmt.Errorf("restore bgp evpn-ad %s: %w", evpnAdTrigger(r.RD, r.ESI, r.EthernetTag), err))
			continue
		}
		r.RD = rd
		persistRecordRestored(s.persist, s.persist.evpnAd, bgp.EVPNADKey{RD: rd, ESI: esi, EthernetTag: r.EthernetTag}, r)
	}
	return errs
}

func locatorOfSIDString(sidStr string, locators *locator.Manager) (locator.Locator, bool) {
	if locators == nil || sidStr == "" {
		return locator.Locator{}, false
	}
	sid, err := netip.ParseAddr(sidStr)
	if err != nil {
		return locator.Locator{}, false
	}
	return locators.LocatorOfSID(sid)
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
	if loc, ok := locatorOfSIDString(vr.SRv6SID, s.locators); ok {
		if loc.Behavior == locator.BehaviorReplaceCSID {
			if fam == bgp.FamilyVPNv4 {
				vr.EndpointBehavior = bgp.BehaviorEndDT4ReplaceCSID
			} else if fam == bgp.FamilyVPNv6 {
				vr.EndpointBehavior = bgp.BehaviorEndDT6ReplaceCSID
			}
		}
		vr.SIDStructure = serviceStructure(s.layout.sids, loc, vr.SRv6SID, vr.EndpointBehavior)
	}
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
		if meta, err := managedToSegmentMeta(prev.SegmentMeta, len(prev.Segments)); err == nil {
			if pol, err := advertiseSRPolicyFromFields(prev.Color, prev.Endpoint, prev.Distinguisher, prev.Preference, prev.Segments, meta, prev.NextHop, prev.RouteTargets); err == nil {
				return s.srPolicy.PushPolicy(ctx, pol)
			}
		}
	}
	return s.srPolicy.WithdrawPolicy(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnMac(ctx context.Context, key bgp.EVPNMACKey, prev netresource.ManagedBgpEvpnMac, hadPrev bool) error {
	if hadPrev {
		if route, err := advertiseEvpnMacFromFields(
			prev.RD, prev.RouteTargets, prev.ESI, prev.EthernetTag, prev.MAC, prev.IPAddr,
			prev.SID, prev.L3SID, prev.L3RouteTargets, prev.RouterMAC, prev.L3EndpointBehavior, prev.NextHop,
		); err == nil {
			s.populateEvpnMacSIDAttrs(&route)
			return s.evpn.PushEVPNMac(ctx, route)
		}
	}
	return s.evpn.WithdrawEVPNMac(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnImet(ctx context.Context, key bgp.EVPNMcastKey, prev netresource.ManagedBgpEvpnImet, hadPrev bool) error {
	wdErr := s.evpn.WithdrawEVPNInclusiveMulticast(ctx, key)
	if !hadPrev {
		return wdErr
	}
	st, beh := s.evpnL2SIDAttrs(prev.SID, bgp.BehaviorEndDT2MReplaceCSID)
	pushErr := s.evpn.PushEVPNInclusiveMulticast(ctx, bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: prev.RD, RTs: slices.Clone(prev.RouteTargets),
		EthernetTag: prev.EthernetTag, SRv6SID: prev.SID, SIDStructure: st, EndpointBehavior: beh, NextHop: prev.NextHop,
	})
	return errors.Join(wdErr, pushErr)
}

func (s *BgpRouteServer) rollbackEvpnEs(ctx context.Context, key bgp.EVPNESKey, prev netresource.ManagedBgpEvpnEs, hadPrev bool) error {
	wdErr := s.evpn.WithdrawEVPNEthernetSegment(ctx, key)
	if !hadPrev {
		return wdErr
	}
	esi, err := bpf.ParseValidESI(prev.ESI)
	if err != nil {
		return errors.Join(wdErr, err)
	}
	pushErr := s.evpn.PushEVPNEthernetSegment(ctx, bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetSegment, RD: prev.RD, ESI: esi,
		ESImportRT: prev.EsImportRT, NextHop: prev.NextHop,
	})
	return errors.Join(wdErr, pushErr)
}

func (s *BgpRouteServer) rollbackEvpnAd(ctx context.Context, key bgp.EVPNADKey, prev netresource.ManagedBgpEvpnAd, hadPrev bool) error {
	if hadPrev {
		if esi, err := bpf.ParseValidESI(prev.ESI); err == nil {
			st, beh := s.evpnL2SIDAttrs(prev.SID, bgp.BehaviorEndDT2UReplaceCSID)
			return s.evpn.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetAD, RD: prev.RD, RTs: slices.Clone(prev.RouteTargets),
				ESI: esi, EthernetTag: prev.EthernetTag, SRv6SID: prev.SID, SIDStructure: st, EndpointBehavior: beh,
				NextHop: prev.NextHop, SingleActive: prev.SingleActive,
			})
		}
	}
	return s.evpn.WithdrawEVPNEthernetAD(ctx, key)
}

func (s *BgpRouteServer) rollbackEvpnPrefix(ctx context.Context, key bgp.EVPNIPPrefixKey, prev netresource.ManagedBgpEvpnPrefix, hadPrev bool) error {
	if hadPrev {
		if route, err := s.buildEvpnPrefixRoute(
			prev.RD, prev.RouteTargets, prev.ESI, prev.EthernetTag,
			prev.Prefix, prev.GWIPAddr, prev.SID, prev.NextHop,
			prev.Color, prev.RouterMAC, prev.EndpointBehavior,
		); err == nil {
			return s.evpn.PushEVPNIPPrefix(ctx, route)
		}
	}
	return s.evpn.WithdrawEVPNIPPrefix(ctx, key)
}

func (s *BgpRouteServer) buildEvpnPrefixRoute(
	rd string, rts []string, esiStr string, ethernetTag uint32,
	prefixStr, gwIP, sid, nextHop string,
	color uint32, routerMAC string, endpointBehavior uint16,
) (bgp.EVPNRoute, error) {
	pfx, err := netip.ParsePrefix(prefixStr)
	if err != nil {
		return bgp.EVPNRoute{}, fmt.Errorf("invalid prefix %q: %w", prefixStr, err)
	}
	var esi [bpf.ESILen]byte
	if esiStr != "" {
		parsed, err := bpf.ParseValidESI(esiStr)
		if err != nil {
			return bgp.EVPNRoute{}, fmt.Errorf("invalid ESI %q: %w", esiStr, err)
		}
		esi = parsed
	}
	if routerMAC != "" {
		hw, err := net.ParseMAC(routerMAC)
		if err != nil || len(hw) != 6 {
			return bgp.EVPNRoute{}, fmt.Errorf("invalid router_mac %q: must be 48-bit MAC", routerMAC)
		}
		routerMAC = hw.String()
	}
	route := bgp.EVPNRoute{
		Type:               bgp.EVPNRouteTypeIPPrefix,
		RD:                 rd,
		RTs:                slices.Clone(rts),
		ESI:                esi,
		EthernetTag:        ethernetTag,
		Prefix:             canonicalPrefix(pfx.String()), // the encoder refuses a mapped one
		GWIPAddr:           gwIP,
		L3SRv6SID:          sid,
		L3EndpointBehavior: endpointBehavior,
		NextHop:            nextHop,
		Color:              color,
		RouterMAC:          routerMAC,
	}
	if sid != "" {
		if loc, ok := locatorOfSIDString(sid, s.locators); ok {
			if endpointBehavior == 0 && loc.Behavior == locator.BehaviorReplaceCSID {
				if pfx.Addr().Is4() {
					route.L3EndpointBehavior = bgp.BehaviorEndDT4ReplaceCSID
				} else {
					route.L3EndpointBehavior = bgp.BehaviorEndDT6ReplaceCSID
				}
			}
			route.L3SIDStructure = serviceStructure(s.layout.sids, loc, sid, route.L3EndpointBehavior)
		}
	}
	return route, nil
}

func (s *BgpRouteServer) rollbackBgpMup(ctx context.Context, cur bgp.MUPRoute, prev netresource.ManagedMupRoute, hadPrev bool) error {
	if hadPrev {
		if mr, err := s.mupRouteFromRecord(prev); err == nil {
			if err := pushMUPRoute(ctx, s.mup, mr); err != nil {
				return err
			}
			// The route targets of a route that follows its binding are
			// read again here, so record what went out.
			s.recordAdvertisedMupLocked(mupKeyFor(mr), mr)
			return nil
		}
	}
	return withdrawMUPRoute(ctx, s.mup, cur)
}

func validateEvpnMacIRBFields(ipAddr, l3SID string, l3RTs []string, routerMAC string, l3EndpointBehavior uint16) (string, error) {
	if l3SID != "" && ipAddr == "" {
		return "", errors.New("l3_sid requires ip_addr")
	}
	if l3EndpointBehavior != 0 && l3SID == "" {
		return "", errors.New("l3_endpoint_behavior requires l3_sid")
	}
	for _, rt := range l3RTs {
		if err := vrfbgp.ValidateRouteTarget(rt); err != nil {
			return "", fmt.Errorf("invalid l3_route_target %q: %w", rt, err)
		}
	}
	if routerMAC == "" {
		return "", nil
	}
	rm, err := net.ParseMAC(routerMAC)
	if err != nil || len(rm) != 6 || rm[0]&0x01 != 0 || (rm[0]|rm[1]|rm[2]|rm[3]|rm[4]|rm[5]) == 0 {
		return "", fmt.Errorf("invalid router_mac %q: must be a 48-bit non-zero unicast MAC", routerMAC)
	}
	return rm.String(), nil
}

func advertiseEvpnMacFromFields(
	rd string, rts []string, esiStr string, ethernetTag uint32,
	macStr, ipAddrStr, sid, l3SID string, l3RTs []string, routerMAC string,
	l3EndpointBehavior uint16, nextHop string,
) (bgp.EVPNRoute, error) {
	hw, err := net.ParseMAC(macStr)
	if err != nil {
		return bgp.EVPNRoute{}, fmt.Errorf("invalid MAC %q: %w", macStr, err)
	}
	ipAddr, err := parseOptionalEvpnMacIP(ipAddrStr)
	if err != nil {
		return bgp.EVPNRoute{}, err
	}
	normRouterMAC, err := validateEvpnMacIRBFields(ipAddr, l3SID, l3RTs, routerMAC, l3EndpointBehavior)
	if err != nil {
		return bgp.EVPNRoute{}, err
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
		Type:               bgp.EVPNRouteTypeMACIP,
		RD:                 rd,
		RTs:                slices.Clone(rts),
		L3RTs:              slices.Clone(l3RTs),
		ESI:                esi,
		EthernetTag:        ethernetTag,
		MAC:                hw.String(),
		IPAddr:             ipAddr,
		SRv6SID:            sid,
		L3SRv6SID:          l3SID,
		L3EndpointBehavior: l3EndpointBehavior,
		RouterMAC:          normRouterMAC,
		NextHop:            nextHop,
	}, nil
}

// advertiseSRPolicyFromFields builds the SR Policy BgpAdvertiseSrPolicy
// advertises. Without routeTargets the policy is advertised with
// NO_ADVERTISE (RFC 9830 Section 4.1), which is also what a record an earlier
// release stored becomes on restore.
func advertiseSRPolicyFromFields(color uint32, endpointStr string, distinguisher, preference uint32, segments []string, segmentMeta []bgp.SRPolicySegmentMeta, nextHop string, routeTargets []string) (bgp.SRPolicy, error) {
	endpoint, segAddrs, err := parseSRPolicyEndpointSegments(endpointStr, segments)
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	if len(segmentMeta) > 0 && len(segmentMeta) != len(segAddrs) {
		return bgp.SRPolicy{}, fmt.Errorf("segment_meta length %d does not match segments length %d", len(segmentMeta), len(segAddrs))
	}
	nh, err := bgp.ValidateIPv6NextHop(nextHop)
	if err != nil {
		return bgp.SRPolicy{}, fmt.Errorf("next_hop %w", err)
	}
	rts, err := bgp.ParseSRPolicyRouteTargets(routeTargets)
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	if preference == 0 {
		preference = bgp.SRPolicyDefaultPreference
	}
	pol := bgp.SRPolicy{
		Color:            color,
		Endpoint:         endpoint,
		AdvertiseNextHop: nh,
		Candidates: []bgp.CandidatePath{{
			Origin:        bgp.OriginLocal,
			Distinguisher: distinguisher,
			Preference:    preference,
			SegmentList:   segAddrs,
			SegmentMeta:   segmentMeta,
			RouteTargets:  rts,
		}},
	}
	if len(segmentMeta) > 0 {
		if err := apply.ValidateSRPolicyCandidate(pol.Candidates[0]); err != nil {
			return bgp.SRPolicy{}, err
		}
	}
	return pol, nil
}
