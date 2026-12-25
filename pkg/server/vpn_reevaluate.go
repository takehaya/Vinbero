package server

import (
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// vpnFamilies are the families the loc-rib replay re-evaluates when the
// import filter changes: the routes placed in the VRFs that import them,
// L3VPN, MUP, and EVPN (RT5 IP Prefix routes).
var vpnFamilies = []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyEVPN}

// vpnImportFilterHook turns the binding manager's import filter changes into
// VPN loc-rib replay requests. The import-RT filter decides a route once,
// when it arrives, and the watch stream never sends it again, so every route
// already received has to be evaluated again whenever the filter changes:
// an added import RT brings in routes that were dropped, a removed RT or
// binding takes out routes no VRF imports any more, the first binding of a
// family ends its default-allow and removing the last one restores it.
// evpn, when not nil, says which VRFs import EVPN routes for the warning at
// the end of the EVPN L3 default. request must not block
// (vpnReplayer.request does not).
func vpnImportFilterHook(request func([]bgp.Family), logger *zap.Logger, evpn evpnImporters) func([]vrfbgp.ImportFilterChange) {
	return func(changes []vrfbgp.ImportFilterChange) {
		var families []bgp.Family
		for _, c := range changes {
			if !slices.Contains(vpnFamilies, c.Family) {
				continue
			}
			families = append(families, c.Family)
			if c.Family == bgp.FamilyEVPN {
				warnEVPNL3DefaultChange(c, logger, evpn)
				continue
			}
			if c.After == vrfbgp.ImportFilterDefaultAllow {
				logger.Warn("no VRF binding declares the family any more; it is default-allow again, and every received route of it is installed",
					zap.String("family", string(c.Family)))
			}
		}
		if len(families) > 0 {
			request(families)
		}
	}
}

// evpnImporters is the part of *vrfbgp.Manager that says which VRFs import
// EVPN routes.
type evpnImporters interface {
	EVPNImporters() (routes bool, bridgeOnly []string)
}

// warnEVPNL3DefaultChange warns when a change of the EVPN import filter ends
// or restores the default of a node without a binding that declares EVPN
// route targets: every received RT5 and host route of an RT2 is installed in
// the global VRF (vrfbgp.Manager.ImportTargetsForEVPNL3). RT2s and RT3s fail
// closed without a bridged binding, so EVPN has no other default. When the
// end leaves no VRF that routes with an EVPN import RT, as when the first
// EVPN binding is that of an L2-only EVI, no RT5 is installed any more: the
// warning says so and names the bridge-only VRFs.
func warnEVPNL3DefaultChange(c vrfbgp.ImportFilterChange, logger *zap.Logger, evpn evpnImporters) {
	before := c.Before == vrfbgp.ImportFilterDefaultAllow
	after := c.After == vrfbgp.ImportFilterDefaultAllow
	switch {
	case before && !after:
		routes, bridgeOnly := true, []string(nil)
		if evpn != nil {
			routes, bridgeOnly = evpn.EVPNImporters()
		}
		if routes {
			logger.Warn("a VRF binding declares EVPN route targets now; the RT5s and RT2 host routes installed in the global VRF move to the VRFs whose import RTs they match, and the others are removed")
			return
		}
		logger.Warn("a VRF binding declares EVPN route targets now, but no VRF that routes has an EVPN import RT "+
			"(a bridge-only VRF, with a bridge facet and neither a device nor ACs, takes no L3 route): "+
			"no RT5 is installed any more, nor an RT2 host route that no symmetric IRB L3 VRF takes by its vpnv4 / vpnv6 import RTs, "+
			"and those in the global VRF are removed; bind an EVPN import RT to the VRF that should take the L3 routes",
			zap.Strings("bridge_only_vrfs", bridgeOnly))
	case !before && after:
		logger.Warn("no VRF binding declares EVPN route targets any more; every received RT5 and RT2 host route is installed in the global VRF again")
	}
}

// TrackedReconciler writes what the BGP applier tracks but has not written
// (implemented by *apply.Applier).
type TrackedReconciler interface {
	ReconcileTracked() error
}

// trackedRetrySetter is the part of *apply.Applier that reports tracked
// writes failing outside ReconcileTracked, so the replayer retries them.
type trackedRetrySetter interface {
	SetTrackedRetry(func())
}

// capacityRetrySetter is the part of *apply.Applier that reports room freed
// while a failed write or a refused route waits for it, so the replayer runs
// the tracked pass, or replays the refused routes' families, at once.
type capacityRetrySetter interface {
	SetCapacityRetry(func([]bgp.Family))
}

// unicastRetrier is the part of *apply.Applier that writes the kernel routes
// of unicast prefixes again after a failure, and reports such failures.
type unicastRetrier interface {
	ReconcileUnicast() error
	SetUnicastRetry(func())
}

// buildReplayers builds the replayer of the loc-rib and the tracked state, and
// the one of the kernel routes, when BGP is on.
func (s *Server) buildReplayers() {
	if s.vpnReplay == nil {
		return
	}
	var tracked func() error
	if s.tracked != nil {
		tracked = s.tracked.ReconcileTracked
	}
	s.replayer = newVPNReplayer(s.vpnReplay, tracked, s.logger)
	if u, ok := s.tracked.(unicastRetrier); ok {
		// It is never asked for a replay, only for its tracked pass.
		s.unicastReplayer = newVPNReplayer(nil, u.ReconcileUnicast, s.logger.Named("unicast"))
	}
}

// evpnReplayRequest is what a widened EVPN import surface (a bridge attach,
// an IRB with ARP/ND suppression, a new EVPN import RT) calls: it asks the
// replayer for an EVPN replay, which runs off the RPC and outside the VRF
// mutation lock, and retries a replay that could not read the loc-rib or
// left a failed write. Nil when BGP is off.
func (s *Server) evpnReplayRequest() func() {
	if s.replayer == nil {
		return nil
	}
	return func() { s.replayer.request([]bgp.Family{bgp.FamilyEVPN}) }
}

// wireRetries has the applier ask the replayers for a pass when a write fails
// outside one, or when freed room may let a waiting write or refused route
// succeed.
func (s *Server) wireRetries() {
	if r, ok := s.tracked.(trackedRetrySetter); ok && s.replayer != nil {
		r.SetTrackedRetry(s.replayer.requestTrackedAfterFailure)
	}
	if r, ok := s.tracked.(capacityRetrySetter); ok && s.replayer != nil {
		r.SetCapacityRetry(s.replayer.requestAfterFree)
	}
	if u, ok := s.tracked.(unicastRetrier); ok && s.unicastReplayer != nil {
		u.SetUnicastRetry(s.unicastReplayer.requestTrackedAfterFailure)
	}
}

// sourceLocatorHooks wraps the locator add and delete with what the BGP
// source locator (bgp.global.source_locator) needs. Every headend entry the
// applier writes takes its encapsulation source from that locator, and the
// locator is often created over RPC after the daemon, and so its BGP
// sessions, are already up:
//
//   - Registering it writes the routes the applier tracks within the RPC:
//     those received while it was missing, and those already written whose
//     source moved with the locator's prefix. It then requests a replay of
//     the EVPN loc-rib, since the tracked pass does not install EVPN routes
//     that waited for the locator. That replay runs the tracked pass again, and the replayer
//     retries what still fails (see vpnReplayer), so a write that fails
//     here converges. The locator stays registered and the RPC succeeds
//     either way.
//   - Deleting it leaves written entries forwarding with the source they
//     have; it logs one warning, and nothing is rewritten until the locator
//     is registered again.
//
// add and del are returned unchanged when BGP or the source locator is not
// configured.
func (s *Server) sourceLocatorHooks(add func(*locator.Locator) error, del func(string, bool) error, requestReplay func([]bgp.Family)) (func(*locator.Locator) error, func(string, bool) error) {
	source := s.cfg.BGP.Global.SourceLocator
	if source == "" || s.tracked == nil || requestReplay == nil || add == nil || del == nil {
		return add, del
	}
	wrappedAdd := func(loc *locator.Locator) error {
		if err := add(loc); err != nil {
			return err
		}
		if loc.Name == source {
			if err := s.tracked.ReconcileTracked(); err != nil {
				s.logger.Warn("tracked writes still failing after the source locator was registered; retrying",
					zap.String("locator", loc.Name), zap.Error(err))
			}
			requestReplay([]bgp.Family{bgp.FamilyEVPN})
		}
		return nil
	}
	wrappedDel := func(name string, force bool) error {
		if err := del(name, force); err != nil {
			return err
		}
		if name == source {
			s.logger.Warn("BGP source locator deleted; installed routes keep their encapsulation source, and routes received from now on are not installed until it is registered again",
				zap.String("locator", name))
		}
		return nil
	}
	return wrappedAdd, wrappedDel
}
