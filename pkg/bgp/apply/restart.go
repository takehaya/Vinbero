package apply

import (
	"errors"
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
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
	// unicast are the kernel routes tagged RTPROT_BGP.
	unicast []netip.Prefix
	// swept records that SweepRetained ran. The triggers and groups it could
	// not remove stay in triggers and vpnGroupTable.retainedIDs, and the
	// tracked pass removes them (retrySweepRetainedLocked). The state is
	// dropped once nothing is left.
	swept bool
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
// the applier removes the earlier run's groups at construction, and the boot
// removes the triggers (PurgeBuiltinHeadends). The routes BGP delivers again
// overwrite what they find; SweepRetained removes the rest.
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
// the group is gone. A trigger or group it cannot remove stays recorded, and
// so does a kernel route (pending); the tracked pass is asked for and removes
// them. So is an announced prefix this run could not install. Call it once
// the peers have delivered their routes again (their End-of-RIB markers) or
// the restart time ran out. It runs once; later calls, and calls on an
// applier without WithGracefulRestart, do nothing.
func (a *Applier) SweepRetained() (RetainedSweep, error) {
	a.vpnMu.Lock()
	r := a.retained
	if r == nil || r.swept {
		a.vpnMu.Unlock()
		return RetainedSweep{}, nil
	}
	r.swept = true
	var out RetainedSweep
	var errs []error
	a.sweepRetainedVPNLocked(r, &out, &errs)
	left := out.Failed > 0
	a.flushTrackedFailure(&left)
	a.vpnMu.Unlock()
	a.sweepRetainedUnicast(r, &out, &errs)
	return out, errors.Join(errs...)
}

// retrySweepRetainedLocked removes, from the tracked pass, the earlier run's
// triggers and groups SweepRetained could not, and reports how many are still
// failing. Before SweepRetained has run it does nothing. Callers hold vpnMu.
func (a *Applier) retrySweepRetainedLocked() int {
	r := a.retained
	if r == nil || !r.swept {
		return 0
	}
	var out RetainedSweep
	var errs []error
	a.sweepRetainedVPNLocked(r, &out, &errs)
	if out.Triggers+out.Groups > 0 {
		a.logger.Info("graceful restart: removed VPN state of the earlier run that the sweep could not",
			zap.Int("vpn_triggers", out.Triggers), zap.Int("vpn_groups", out.Groups), zap.Int("failed", out.Failed))
	}
	if err := errors.Join(errs...); err != nil {
		a.logger.Warn("graceful restart: VPN state of the earlier run still could not be removed", zap.Error(err))
	}
	return out.Failed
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
// track, then its groups, and keeps in r and retainedIDs what it could not
// remove. A trigger of a destination this run tracks with a path is this
// run's from then on and is dropped from r; one whose last path went away is
// removed like the others. A group whose trigger could not be removed stays,
// so the trigger keeps forwarding over it. An entry another owner holds by
// now is not the earlier run's any more and is dropped from r. With nothing
// left, the retained state is dropped. Callers hold vpnMu.
func (a *Applier) sweepRetainedVPNLocked(r *retainedState, out *RetainedSweep, errs *[]error) {
	held := make(map[vpnDestKey]struct{}, len(a.vpnGroups.dests))
	inUse := make(map[uint32]struct{}, len(a.vpnGroups.dests))
	for dk, d := range a.vpnGroups.dests {
		inUse[d.groupID] = struct{}{}
		if len(d.paths) > 0 {
			held[vpnDestKey{vrf: dk.vrf, family: dk.family, prefix: canonicalPrefix(dk.prefix)}] = struct{}{}
		}
	}
	for dk := range r.triggers {
		if _, ok := held[dk]; ok {
			delete(r.triggers, dk)
			continue
		}
		err := a.deleteTrigger(dk.vrf, dk.family, dk.prefix)
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			a.logger.Warn("graceful restart: a VPN trigger of the earlier run has another owner by now; leaving it",
				zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Error(err))
			delete(r.triggers, dk)
			continue
		}
		if err != nil {
			out.Failed++
			*errs = append(*errs, fmt.Errorf("VPN trigger vrf %d %s: %w", dk.vrf, dk.prefix, err))
			continue
		}
		delete(r.triggers, dk)
		out.Triggers++
	}
	if len(r.triggers) > 0 {
		// Which group a trigger names is not recorded, so a trigger that
		// stayed keeps every group: removing the wrong one would send its
		// traffic to the fallback, removing the right one is all it saves.
		a.logger.Warn("graceful restart: some VPN triggers of the earlier run could not be removed; keeping its ECMP groups")
		out.Failed += len(a.vpnGroups.retainedIDs)
		return
	}
	owner := a.vpnGroups.groupOwner()
	var kept []uint32
	for _, id := range a.vpnGroups.retainedIDs {
		if _, ok := inUse[id]; ok {
			continue
		}
		err := a.vpnGroups.ecmp.DeleteEcmpGroup(id, owner)
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			a.logger.Warn("graceful restart: an ECMP group of the earlier run has another owner by now; leaving it",
				zap.Uint32("group_id", id), zap.Error(err))
			continue
		}
		if err != nil {
			kept = append(kept, id)
			out.Failed++
			*errs = append(*errs, fmt.Errorf("ECMP group %d: %w", id, err))
			continue
		}
		out.Groups++
	}
	a.vpnGroups.retainedIDs = kept
	if len(kept) == 0 {
		a.retained = nil
	}
}
