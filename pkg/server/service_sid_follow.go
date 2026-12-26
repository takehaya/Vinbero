package server

import (
	"context"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// setRouteRecordLocked keeps the reverse lookup with the live records,
// including on restore, rollback and a failed withdrawal. Unrestored
// records were never advertised and must not be replayed here. Caller
// holds opMu and p.mu.
func setRouteRecordLocked[K comparable, V any](p *bgpRoutePersistence, m map[K]V, key K, v V, present bool) {
	if old, ok := m[key]; ok {
		p.indexServiceLocked(key, old, false)
	}
	if !present {
		delete(m, key)
		return
	}
	m[key] = v
	p.indexServiceLocked(key, v, true)
}

// The key's concrete type identifies the route family. An IRB MAC can
// follow both its L2 SID and its L3 SID.
func (p *bgpRoutePersistence) indexServiceLocked(key, record any, add bool) {
	var sid, l3 string
	switch r := record.(type) {
	case netresource.ManagedBgpVpnRoute:
		sid = r.SRv6SID
	case netresource.ManagedBgpEvpnMac:
		sid, l3 = r.SID, r.L3SID
	case netresource.ManagedBgpEvpnAd:
		sid = r.SID
	case netresource.ManagedBgpEvpnImet:
		sid = r.SID
	case netresource.ManagedBgpEvpnPrefix:
		sid = r.SID
	default:
		return
	}
	for _, raw := range [...]string{sid, l3} {
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if !add {
			delete(p.byService[addr], key)
			if len(p.byService[addr]) == 0 {
				delete(p.byService, addr)
			}
			continue
		}
		if p.byService == nil {
			p.byService = make(map[netip.Addr]map[any]struct{})
		}
		if p.byService[addr] == nil {
			p.byService[addr] = make(map[any]struct{})
		}
		p.byService[addr][key] = struct{}{}
	}
}

// FollowServiceSID runs when the exporter installs or removes a REPLACE
// service. The address can stay the same while the new key is a /128.
// Refresh only operator advertisements that name it, without changing
// their saved inputs or holding a persistence lock across a BGP call.
func (s *Server) FollowServiceSID(sid netip.Addr) {
	ctx := context.Background()
	s.FollowSidFunctions(ctx, []netip.Prefix{netip.PrefixFrom(sid, 128)})
	r := s.bgpRouteSrv
	r.opMu.Lock()
	defer r.opMu.Unlock()
	for key := range r.persist.byService[sid] {
		if err := r.pushServiceRouteLocked(ctx, key); err != nil && r.layout.logger != nil {
			r.layout.logger.Warn("could not refresh operator route after service SID change",
				zap.String("sid", sid.String()), zap.Any("key", key), zap.Error(err))
		}
	}
}

// opMu serializes the live records with advertisements and withdrawals.
func (s *BgpRouteServer) pushServiceRouteLocked(ctx context.Context, key any) error {
	p := s.persist
	switch k := key.(type) {
	case bgp.RouteKey:
		r := p.vpn[k]
		return s.advertiser.Advertise(ctx, s.buildVPNRoute(k.Family, k.Prefix, k.RD, r.RouteTargets, r.SRv6SID, r.NextHop, r.Color))
	case bgp.EVPNMACKey:
		_, err := s.pushSavedMac(ctx, p.evpnMac[k])
		return err
	case bgp.EVPNMcastKey:
		return s.pushSavedImet(ctx, p.evpnImet[k])
	case bgp.EVPNADKey:
		return s.pushSavedAd(ctx, k, p.evpnAd[k])
	case bgp.EVPNIPPrefixKey:
		_, err := s.pushSavedPrefix(ctx, p.evpnPrefix[k])
		return err
	}
	return nil
}
