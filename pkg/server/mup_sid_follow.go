package server

import (
	"context"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The SID Structure of an ISD and the endpoint behavior of a DSD come from
// the SID function that covers the route's SID (fillMUPSIDAttrs). When a SID
// function is created, deleted or flushed, SidFunctionServer hands the
// changed trigger prefixes to FollowSidFunctions, which derives the ISDs and
// DSDs whose SID one of them covers again and re-advertises those whose
// attributes changed. A route restored before the operator created its SID
// function again (the maps are not pinned) is corrected this way too.

// SidFunctionFollower re-advertises the local routes whose advertisement
// depends on the SID function covering their SID, after the SID functions
// under prefixes changed. *MupServer and *BgpRouteServer satisfy it.
type SidFunctionFollower interface {
	FollowSidFunctions(ctx context.Context, prefixes []netip.Prefix)
}

// mupSIDIndex holds the local ISDs and DSDs by the address of their SID, so
// a SID function change visits the routes of the SIDs it covers and no
// other route. The walk in covered is over the distinct ISD and DSD SIDs:
// one per interwork or direct segment, not one per session.
type mupSIDIndex[V any] struct {
	bySID map[netip.Addr]map[mupLocalKey]V
	sidOf map[mupLocalKey]netip.Addr
}

func newMupSIDIndex[V any]() mupSIDIndex[V] {
	return mupSIDIndex[V]{bySID: map[netip.Addr]map[mupLocalKey]V{}, sidOf: map[mupLocalKey]netip.Addr{}}
}

// mupRouteSID returns the SID of an ISD or DSD whose advertisement depends on
// the SID function covering it.
func mupRouteSID(mr bgp.MUPRoute) (netip.Addr, bool) {
	if mr.Type != bgp.MUPRouteTypeISD && mr.Type != bgp.MUPRouteTypeDSD {
		return netip.Addr{}, false
	}
	sid, err := netip.ParseAddr(mr.SRv6SID)
	if err != nil || !sid.Is6() {
		return netip.Addr{}, false
	}
	return sid, true
}

// set records the route of key, advertised as mr, with v.
func (x mupSIDIndex[V]) set(key mupLocalKey, mr bgp.MUPRoute, v V) {
	x.remove(key)
	sid, ok := mupRouteSID(mr)
	if !ok {
		return
	}
	m := x.bySID[sid]
	if m == nil {
		m = map[mupLocalKey]V{}
		x.bySID[sid] = m
	}
	m[key] = v
	x.sidOf[key] = sid
}

func (x mupSIDIndex[V]) remove(key mupLocalKey) {
	sid, ok := x.sidOf[key]
	if !ok {
		return
	}
	delete(x.sidOf, key)
	delete(x.bySID[sid], key)
	if len(x.bySID[sid]) == 0 {
		delete(x.bySID, sid)
	}
}

// covered returns the routes whose SID one of prefixes contains, with their
// values.
func (x mupSIDIndex[V]) covered(prefixes []netip.Prefix) map[mupLocalKey]V {
	out := map[mupLocalKey]V{}
	if len(prefixes) == 1 && prefixes[0].Bits() == 128 {
		for key, v := range x.bySID[prefixes[0].Addr()] {
			out[key] = v
		}
		return out
	}
	for sid, routes := range x.bySID {
		if !containsAny(prefixes, sid) {
			continue
		}
		for key, v := range routes {
			out[key] = v
		}
	}
	return out
}

func containsAny(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// rederiveMUPSIDAttrs derives mr's SID Structure and endpoint behavior again
// from the SID functions and locators as they are now, and reports whether
// they differ from those mr was advertised with.
func rederiveMUPSIDAttrs(mr bgp.MUPRoute, derive func(bgp.MUPRoute) bgp.MUPRoute) (bgp.MUPRoute, bool) {
	next := mr
	next.SIDStructure = bgp.SIDStructure{}
	next.EndpointBehavior = 0
	next = derive(next)
	return next, next.SIDStructure != mr.SIDStructure || next.EndpointBehavior != mr.EndpointBehavior
}

// quiet returns l without its logger: a follow-up derives every covered
// route again quietly, and derives those that changed once more with the
// logger, so the layout or fallback each of them gets is logged as at its
// first advertisement.
func (l mupSIDLayout) quiet() mupSIDLayout {
	l.logger = zap.NewNop()
	return l
}

func logMUPSIDFollowed(logger *zap.Logger, mr bgp.MUPRoute) {
	if logger == nil {
		return
	}
	logger.Info("MUP route re-advertised with the SID attributes the SID functions and locators give now",
		zap.String("type", mr.Type.String()), zap.String("rd", mr.RD), zap.String("sid", mr.SRv6SID),
		zap.String("structure", formatSIDStructure(mr.SIDStructure)), zap.Uint16("endpoint_behavior", mr.EndpointBehavior))
}

func logMUPSIDFollowFailed(logger *zap.Logger, mr bgp.MUPRoute, err error) {
	if logger == nil {
		return
	}
	logger.Warn("MUP route keeps its SID attributes: re-advertising it after a SID function change failed",
		zap.String("type", mr.Type.String()), zap.String("rd", mr.RD), zap.String("sid", mr.SRv6SID),
		zap.String("structure", formatSIDStructure(mr.SIDStructure)), zap.Uint16("endpoint_behavior", mr.EndpointBehavior),
		zap.Error(err))
}

// FollowSidFunctions re-advertises the ISDs and DSDs of MupService whose SID
// one of prefixes contains, when the SID function covering it now gives them
// another SID Structure or endpoint behavior. A failed push is logged and
// leaves the route as it was.
func (s *MupServer) FollowSidFunctions(ctx context.Context, prefixes []netip.Prefix) {
	if s.advertiser == nil || len(prefixes) == 0 {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	keys := s.sidRoutes.covered(prefixes)
	routes := make(map[mupLocalKey]bgp.MUPRoute, len(keys))
	for key := range keys {
		routes[key] = s.routes[key]
	}
	s.mu.Unlock()
	quiet := s.layout.quiet()
	check := func(mr bgp.MUPRoute) bgp.MUPRoute { return fillMUPSIDAttrs(mr, s.locators, quiet) }
	derive := func(mr bgp.MUPRoute) bgp.MUPRoute { return fillMUPSIDAttrs(mr, s.locators, s.layout) }
	for key, mr := range routes {
		if _, changed := rederiveMUPSIDAttrs(mr, check); !changed {
			continue
		}
		next, _ := rederiveMUPSIDAttrs(mr, derive)
		if err := pushMUPRoute(ctx, s.advertiser, next); err != nil {
			logMUPSIDFollowFailed(s.layout.logger, mr, err)
			continue
		}
		s.mu.Lock()
		s.setRouteLocked(key, next)
		s.mu.Unlock()
		logMUPSIDFollowed(s.layout.logger, next)
	}
}

// FollowSidFunctions re-advertises the ISDs and DSDs of BgpAdvertiseMup whose
// SID one of prefixes contains, when the SID function covering it now gives
// them another SID Structure or endpoint behavior. The route is built again
// from its record (mupRouteFromRecord), as a restart would.
func (s *BgpRouteServer) FollowSidFunctions(ctx context.Context, prefixes []netip.Prefix) {
	if s.mup == nil || len(prefixes) == 0 {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	quiet := s.layout.quiet()
	for key, was := range s.mupSIDs.covered(prefixes) {
		s.persist.mu.RLock()
		rec, ok := s.persist.mup[key]
		s.persist.mu.RUnlock()
		if !ok {
			continue
		}
		next, err := s.mupRouteFromRecordWith(rec, quiet)
		if err != nil || (next.SIDStructure == was.SIDStructure && next.EndpointBehavior == was.EndpointBehavior) {
			continue
		}
		if next, err = s.mupRouteFromRecord(rec); err != nil {
			continue
		}
		if err := pushMUPRoute(ctx, s.mup, next); err != nil {
			logMUPSIDFollowFailed(s.layout.logger, was, err)
			continue
		}
		s.recordAdvertisedMupLocked(key, next)
		logMUPSIDFollowed(s.layout.logger, next)
	}
}

// recordAdvertisedMupLocked notes that the route of key went out as mr.
// Caller holds s.opMu.
func (s *BgpRouteServer) recordAdvertisedMupLocked(key mupLocalKey, mr bgp.MUPRoute) {
	s.mupFollowing.set(key, mr.RTsFromBinding, mr)
	s.mupSIDs.set(key, mr, mr)
}

// FollowSidFunctions has the local MUP routes of both services follow a
// change of the SID functions or locators under prefixes.
func (s *Server) FollowSidFunctions(ctx context.Context, prefixes []netip.Prefix) {
	s.mupSrv.FollowSidFunctions(ctx, prefixes)
	s.bgpRouteSrv.FollowSidFunctions(ctx, prefixes)
}

// FollowSidFunctionPrefixes is FollowSidFunctions for prefixes in text, as
// the SID hold sweep reports the holds it ended. Text that does not parse is
// skipped.
func (s *Server) FollowSidFunctionPrefixes(ctx context.Context, prefixes ...string) {
	if parsed := parseSidPrefixes(prefixes); len(parsed) > 0 {
		s.FollowSidFunctions(ctx, parsed)
	}
}

// parseSidPrefixes parses SID trigger prefixes, written as the maps' parser
// reads them (sidPrefixText), and skips those that do not parse.
func parseSidPrefixes(prefixes []string) []netip.Prefix {
	parsed := make([]netip.Prefix, 0, len(prefixes))
	for _, raw := range prefixes {
		if p, err := netip.ParsePrefix(sidPrefixText(raw)); err == nil {
			parsed = append(parsed, p.Masked())
		}
	}
	return parsed
}
