package apply

import (
	"errors"
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
)

// GracefulRestartFamilies are the families whose forwarding state the
// applier keeps across a restart of the daemon (WithGracefulRestart). The
// other families are rebuilt from BGP, as they are without graceful restart:
// their state is removed at boot, and a session lists only these in its
// Graceful Restart Capability, so the peers remove this node's routes of the
// others when its session goes down.
var GracefulRestartFamilies = []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyIPv6Unicast}

// retainedState is the forwarding state an earlier run's applier left in the
// pinned maps and the kernel FIB, kept until SweepRetained.
type retainedState struct {
	// triggers are the VPN trigger entries owned by OwnerBGPVPN(localASN),
	// by destination. Their groups are vpnGroupTable.retainedIDs.
	triggers map[vpnDestKey]struct{}
	// unicast are the prefixes of the kernel routes (fib.Injector.List).
	unicast []netip.Prefix
}

// retainedInventory is what the applier reads at boot to find the VPN
// triggers an earlier run wrote. *bpf.MapOperations satisfies it.
type retainedInventory interface {
	ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
	ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
}

// WithGracefulRestart keeps the forwarding state of the GracefulRestartFamilies
// an earlier run left: the VPN trigger entries and ECMP groups its applier
// wrote, and the kernel routes it installed for unicast routes. Without it
// the applier removes the earlier run's groups and kernel routes at
// construction, and the boot removes the triggers (PurgeBuiltinHeadends). The
// routes BGP delivers again overwrite what they find; SweepRetained removes
// the rest.
func WithGracefulRestart() Option {
	return func(a *Applier) {
		a.retained = &retainedState{triggers: make(map[vpnDestKey]struct{})}
		a.vpnGroups.retain = true
	}
}

// canonicalPrefix renders a prefix the way both the received NLRI and the map
// key compare: masked, in netip's spelling. A prefix that does not parse is
// kept as it is.
func canonicalPrefix(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return s
	}
	return p.Masked().String()
}

// retainEarlierRun records the VPN triggers and kernel routes an earlier run
// left. It runs from NewApplier, before any route arrives. What it cannot
// list is left in place and logged: the sweep does not remove what it does
// not know of.
func (a *Applier) retainEarlierRun(dp dataPlane) {
	inv, ok := dp.(retainedInventory)
	if !ok {
		return
	}
	owner := bpf.OwnerBGPVPN(a.localASN, "")
	for _, f := range []struct {
		family bgp.Family
		list   func() (map[bpf.HeadendID]bpf.OwnerTag, error)
	}{
		{bgp.FamilyVPNv4, inv.ListHeadendV4OwnerIDs},
		{bgp.FamilyVPNv6, inv.ListHeadendV6OwnerIDs},
	} {
		owners, err := f.list()
		if err != nil {
			a.logger.Error("graceful restart: list the VPN triggers an earlier run wrote; those not listed are not swept",
				zap.String("family", string(f.family)), zap.Error(err))
			continue
		}
		for id, o := range owners {
			if o == owner {
				a.retained.triggers[vpnDestKey{vrf: id.VRF, family: f.family, prefix: canonicalPrefix(id.Prefix)}] = struct{}{}
			}
		}
	}
	routes, err := a.fib.List()
	if err != nil {
		a.logger.Error("graceful restart: list the kernel routes an earlier run installed; they are not swept", zap.Error(err))
	}
	for _, r := range routes {
		a.retained.unicast = append(a.retained.unicast, r.Prefix)
	}
	a.logger.Info("graceful restart: keeping the forwarding state of the earlier run until BGP has delivered its routes again",
		zap.Int("vpn_triggers", len(a.retained.triggers)),
		zap.Int("vpn_groups", len(a.vpnGroups.retainedIDs)),
		zap.Int("unicast_routes", len(a.retained.unicast)))
}

// bootListAttempts bounds how often removeEarlierRunUnicast lists the routes.
const bootListAttempts = 5

// removeEarlierRunUnicast removes the kernel routes an earlier run left: it
// was killed, could not remove them at shutdown, or ran with graceful
// restart. It runs from NewApplier without graceful restart, before any route
// arrives. It lists the routes until a listing has none left to remove, since
// a listing can miss routes while another program changes the table, and again
// after one that failed. A route it cannot remove is pending removal, and the
// tracked pass is asked for.
func (a *Applier) removeEarlierRunUnicast() {
	var (
		err     error
		failed  bool
		removed int
	)
	for range bootListAttempts {
		var routes []fib.Route
		if routes, err = a.fib.List(); err != nil {
			continue
		}
		if len(routes) == 0 {
			break
		}
		removed += a.removeListedUnicast(routes, &failed)
	}
	if err != nil {
		a.logger.Error("list the kernel routes an earlier run installed; those not listed are not removed", zap.Error(err))
	}
	if removed > 0 {
		a.logger.Info("removed the unicast routes an earlier run installed", zap.Int("routes", removed))
	}
	a.flushTrackedFailure(&failed)
}

// removeListedUnicast removes routes, returns how many it removed and sets
// failed when one could not be.
func (a *Applier) removeListedUnicast(routes []fib.Route, failed *bool) int {
	a.unicast.mu.Lock()
	defer a.unicast.mu.Unlock()
	removed := 0
	for _, r := range routes {
		if _, alreadyPending := a.unicast.pending[r.Prefix]; alreadyPending {
			continue
		}
		if err := a.removeUnicastLocked(r.Prefix); err != nil {
			*failed = true
			a.logger.Error("remove a unicast route an earlier run installed",
				zap.String("prefix", r.Prefix.String()), zap.Error(err))
			continue
		}
		removed++
	}
	return removed
}

// RetainedSweep is what SweepRetained removed and failed to remove. Unicast
// counts kernel routes of the earlier run only; a route only this run wrote
// and could not remove is the tracked pass's.
type RetainedSweep struct {
	Triggers, Groups, Unicast int
	Failed                    int
}

// SweepRetained removes the forwarding state the earlier run left that this
// run has not written again: the VPN triggers of destinations it does not
// track, then the earlier run's ECMP groups, then the kernel routes of
// prefixes no peer has announced to it. The triggers go first: a trigger still
// in place forwards over its group, and over its own fallback segments once
// the group is gone. A kernel route it cannot remove stays pending, for the
// tracked pass to retry, and so does one of an announced prefix this run could
// not install. Call it once the peers have delivered their
// routes again (their End-of-RIB markers) or the restart time ran out. It runs
// once; later calls, and calls on an applier without WithGracefulRestart, do
// nothing.
func (a *Applier) SweepRetained() (RetainedSweep, error) {
	a.vpnMu.Lock()
	r := a.retained
	a.retained = nil
	if r == nil {
		a.vpnMu.Unlock()
		return RetainedSweep{}, nil
	}
	var out RetainedSweep
	var errs []error
	a.sweepRetainedVPNLocked(r, &out, &errs)
	a.vpnMu.Unlock()
	a.sweepRetainedUnicast(r, &out, &errs)
	return out, errors.Join(errs...)
}

// sweepRetainedUnicast removes the kernel routes of the earlier run's
// prefixes no peer has announced to this run. One it cannot remove is pending,
// and so is an announced one this run could not install; the tracked pass is
// asked for them. Prefixes only this run wrote are not touched.
func (a *Applier) sweepRetainedUnicast(r *retainedState, out *RetainedSweep, errs *[]error) {
	again := false
	for _, p := range r.unicast {
		swept := a.sweepUnicastPrefix(p)
		again = again || swept.again
		switch {
		case swept.err != nil:
			out.Failed++
			*errs = append(*errs, fmt.Errorf("unicast route %s: %w", p, swept.err))
		case swept.removed:
			out.Unicast++
		}
	}
	a.flushTrackedFailure(&again)
}

// unicastSweep is what sweepUnicastPrefix did: removed the route, or failed
// to with err. again asks for a tracked pass.
type unicastSweep struct {
	removed, again bool
	err            error
}

// sweepUnicastPrefix removes the earlier run's route for p, unless a peer
// announces p. An announced prefix whose install failed keeps the earlier
// run's route until the tracked pass has replaced it.
func (a *Applier) sweepUnicastPrefix(p netip.Prefix) unicastSweep {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.paths[p]) > 0 {
		if _, ok := u.installed[p]; ok {
			return unicastSweep{}
		}
		u.pending[p] = struct{}{}
		return unicastSweep{again: true}
	}
	if err := a.removeUnicastLocked(p); err != nil {
		return unicastSweep{again: true, err: err}
	}
	return unicastSweep{removed: true}
}

// sweepRetainedVPNLocked removes the earlier run's triggers this run does not
// track, then its groups. A group whose trigger could not be removed stays,
// so the trigger keeps forwarding over it. Callers hold vpnMu.
func (a *Applier) sweepRetainedVPNLocked(r *retainedState, out *RetainedSweep, errs *[]error) {
	held := make(map[vpnDestKey]struct{}, len(a.vpnGroups.dests))
	inUse := make(map[uint32]struct{}, len(a.vpnGroups.dests))
	for dk, d := range a.vpnGroups.dests {
		held[vpnDestKey{vrf: dk.vrf, family: dk.family, prefix: canonicalPrefix(dk.prefix)}] = struct{}{}
		inUse[d.groupID] = struct{}{}
	}
	stuck := false
	for dk := range r.triggers {
		if _, ok := held[dk]; ok {
			continue
		}
		if err := a.deleteTrigger(dk.vrf, dk.family, dk.prefix); err != nil {
			stuck = true
			out.Failed++
			*errs = append(*errs, fmt.Errorf("VPN trigger vrf %d %s: %w", dk.vrf, dk.prefix, err))
			continue
		}
		out.Triggers++
	}
	if stuck {
		// Which group a trigger names is not recorded, so a trigger that
		// stayed keeps every group: removing the wrong one would send its
		// traffic to the fallback, removing the right one is all it saves.
		a.logger.Warn("graceful restart: some VPN triggers of the earlier run could not be removed; keeping its ECMP groups")
		out.Failed += len(a.vpnGroups.retainedIDs)
		return
	}
	owner := a.vpnGroups.groupOwner()
	for _, id := range a.vpnGroups.retainedIDs {
		if _, ok := inUse[id]; ok {
			continue
		}
		if err := a.vpnGroups.ecmp.DeleteEcmpGroup(id, owner); err != nil {
			out.Failed++
			*errs = append(*errs, fmt.Errorf("ECMP group %d: %w", id, err))
			continue
		}
		out.Groups++
	}
	a.vpnGroups.retainedIDs = nil
}
