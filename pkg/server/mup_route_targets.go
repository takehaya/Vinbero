package server

import (
	"context"
	"fmt"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// The route targets of a local MUP route (MupService and BgpAdvertiseMup)
// either come with the request or, when it names none, follow the VRF binding
// of the route's RD: they are that binding's export route targets for the
// route's family, and a binding change re-advertises the route with the new
// ones (FollowBindingRouteTargets). A saved record says which
// (ManagedMupRoute.RouteTargetsFrom) and holds the route targets only when
// they came with the request.
const (
	mupRTsFromRequest = "request"
	mupRTsFromBinding = "binding"
)

// mupBindingExportRTs returns the export route targets the binding of mr's RD
// declares for mr's family. It is nil when no binding has the RD, more than
// one does, or the binding declares none for the family.
func mupBindingExportRTs(mr bgp.MUPRoute, vrfBindings *vrfbgp.Manager) []string {
	if vrfBindings == nil || mr.RD == "" {
		return nil
	}
	fam, ok := mr.Family()
	if !ok {
		return nil
	}
	b, ok := vrfBindings.BindingByRD(mr.RD)
	if !ok {
		return nil
	}
	return b.ExportRTsForFamily(fam)
}

// resolveMUPRouteTargets gives mr the route targets it is advertised with:
// its own when it names any, else those of its binding.
func resolveMUPRouteTargets(mr bgp.MUPRoute, vrfBindings *vrfbgp.Manager) bgp.MUPRoute {
	if len(mr.RTs) > 0 {
		mr.RTsFromBinding = false
		return mr
	}
	mr.RTsFromBinding = true
	mr.RTs = mupBindingExportRTs(mr, vrfBindings)
	return mr
}

// managedMupRouteTargets returns how a record saves mr's route targets.
func managedMupRouteTargets(mr bgp.MUPRoute) ([]string, string) {
	if mr.RTsFromBinding {
		return nil, mupRTsFromBinding
	}
	return slices.Clone(mr.RTs), mupRTsFromRequest
}

// savedMupRouteTargets returns the route targets a saved record names as its
// own. A record of an earlier version does not say where its route targets
// came from: those are returned as saved, and adoptLegacyMupRouteTargets
// decides.
func savedMupRouteTargets(rec netresource.ManagedMupRoute) ([]string, error) {
	switch rec.RouteTargetsFrom {
	case "", mupRTsFromRequest:
		return slices.Clone(rec.RouteTargets), nil
	case mupRTsFromBinding:
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown route_targets_from %q (want %s|%s)", rec.RouteTargetsFrom, mupRTsFromRequest, mupRTsFromBinding)
	}
}

// adoptLegacyMupRouteTargets clears the route targets of mr, parsed from a
// record of an earlier version, when they equal its binding's export route
// targets now: that version saved the binding's route targets in the same
// field as the request's, and a request rarely repeats them. Route targets
// that differ stay the route's own.
func adoptLegacyMupRouteTargets(rec netresource.ManagedMupRoute, mr bgp.MUPRoute, vrfBindings *vrfbgp.Manager) bgp.MUPRoute {
	if rec.RouteTargetsFrom != "" || len(mr.RTs) == 0 {
		return mr
	}
	saved := slices.Sorted(slices.Values(mr.RTs))
	bound := slices.Sorted(slices.Values(mupBindingExportRTs(mr, vrfBindings)))
	if slices.Equal(saved, bound) {
		mr.RTs = nil
	}
	return mr
}

// isLegacyMupRecordWithRTs reports whether a saved record of an earlier
// version holds route targets, so that the restore saves the records again
// with the decision adoptLegacyMupRouteTargets made for it. Without route
// targets the record follows the binding either way.
func isLegacyMupRecordWithRTs(rec netresource.ManagedMupRoute) bool {
	return rec.RouteTargetsFrom == "" && len(rec.RouteTargets) > 0
}

// mupFollowIndex holds the routes whose route targets follow their binding,
// by RD, so a binding change visits only the routes of its RD.
type mupFollowIndex[V any] map[string]map[mupLocalKey]V

func (x mupFollowIndex[V]) set(key mupLocalKey, follows bool, v V) {
	if !follows {
		x.remove(key)
		return
	}
	m := x[key.rd]
	if m == nil {
		m = make(map[mupLocalKey]V)
		x[key.rd] = m
	}
	m[key] = v
}

func (x mupFollowIndex[V]) remove(key mupLocalKey) {
	m := x[key.rd]
	if m == nil {
		return
	}
	delete(m, key)
	if len(m) == 0 {
		delete(x, key.rd)
	}
}

// followMUPRoutes re-advertises each route of routes with its binding's
// export route targets now, when they differ from those it was advertised
// with, and commits each route it re-advertised. A failed push is logged and
// leaves the route as it was.
func followMUPRoutes(ctx context.Context, ctrl bgp.MUPController, vrfBindings *vrfbgp.Manager, logger *zap.Logger, routes map[mupLocalKey]bgp.MUPRoute, commit func(mupLocalKey, bgp.MUPRoute)) {
	for key, mr := range routes {
		next := mr
		next.RTs = mupBindingExportRTs(mr, vrfBindings)
		if slices.Equal(next.RTs, mr.RTs) {
			continue
		}
		if err := pushMUPRoute(ctx, ctrl, next); err != nil {
			if logger != nil {
				logger.Warn("MUP route keeps its route targets: re-advertising it with its binding's failed",
					zap.String("type", mr.Type.String()), zap.String("rd", mr.RD),
					zap.Strings("route_targets", next.RTs), zap.Error(err))
			}
			continue
		}
		commit(key, next)
	}
}

// FollowBindingRouteTargets re-advertises the local MUP routes of rd whose
// route targets follow the binding, after the binding of rd changed.
func (s *MupServer) FollowBindingRouteTargets(ctx context.Context, rd string) {
	if s.advertiser == nil {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	routes := make(map[mupLocalKey]bgp.MUPRoute, len(s.following[rd]))
	for key := range s.following[rd] {
		routes[key] = s.routes[key]
	}
	s.mu.Unlock()
	followMUPRoutes(ctx, s.advertiser, s.vrfBindings, s.layout.logger, routes, func(key mupLocalKey, mr bgp.MUPRoute) {
		s.mu.Lock()
		s.setRouteLocked(key, mr)
		s.mu.Unlock()
	})
}

// setRouteLocked stores the route of key. Caller holds s.mu.
func (s *MupServer) setRouteLocked(key mupLocalKey, mr bgp.MUPRoute) {
	s.routes[key] = mr
	s.following.set(key, mr.RTsFromBinding, struct{}{})
	s.sidRoutes.set(key, mr, struct{}{})
}

// deleteRouteLocked drops the route of key. Caller holds s.mu.
func (s *MupServer) deleteRouteLocked(key mupLocalKey) {
	delete(s.routes, key)
	s.following.remove(key)
	s.sidRoutes.remove(key)
}

// FollowBindingRouteTargets re-advertises the MUP routes BgpAdvertiseMup
// advertised under rd whose route targets follow the binding, after the
// binding of rd changed.
func (s *BgpRouteServer) FollowBindingRouteTargets(ctx context.Context, rd string) {
	if s.mup == nil {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	routes := make(map[mupLocalKey]bgp.MUPRoute, len(s.mupFollowing[rd]))
	for key, mr := range s.mupFollowing[rd] {
		routes[key] = mr
	}
	followMUPRoutes(ctx, s.mup, s.vrfBindings, s.layout.logger, routes, func(key mupLocalKey, mr bgp.MUPRoute) {
		s.mupFollowing.set(key, true, mr)
	})
}
