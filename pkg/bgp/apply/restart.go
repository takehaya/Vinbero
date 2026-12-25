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

// GracefulRestartFamilies are the built-in families whose forwarding state the
// applier keeps across a restart of the daemon (WithGracefulRestart).
var GracefulRestartFamilies = []bgp.Family{
	bgp.FamilyVPNv4,
	bgp.FamilyVPNv6,
	bgp.FamilyEVPN,
	bgp.FamilySRPolicyIPv6,
	bgp.FamilyMUPIPv4,
	bgp.FamilyMUPIPv6,
	bgp.FamilyIPv4Unicast,
	bgp.FamilyIPv6Unicast,
}

// retainedState is the forwarding state an earlier run's applier left in the
// pinned maps and the kernel FIB, kept until SweepRetained.
type retainedState struct {
	// triggers are the VPN trigger entries owned by OwnerBGPVPN(localASN),
	// by destination. Their groups are vpnGroupTable.retainedIDs. The value
	// records that a failed removal of the trigger already counted as room that
	// may be freed (vpnGroupTable.deleteFailed), as vpnDest.triggerDeleteAsked
	// does for a trigger this run wrote.
	triggers map[vpnDestKey]bool
	// unicast are the prefixes of the kernel routes (fib.Injector.List).
	unicast []netip.Prefix
	// swept records that SweepRetained ran. The triggers and groups it could
	// not remove stay in triggers and vpnGroupTable.retainedIDs, and the
	// tracked pass removes them (retrySweepRetainedLocked). The state is
	// dropped once nothing is left.
	swept bool
	// srPolicyDeferred is true when SweepRetained found retained VPN triggers
	// or groups still present: the SR Policy sweep then keeps the ids the data
	// plane still refers to (sweepSRPolicyAroundRetainedLocked), and the full
	// sweep waits until those triggers and groups are gone.
	srPolicyDeferred bool
}

// retainedInventory is what the applier reads at boot to find the VPN
// triggers an earlier run wrote. *bpf.MapOperations satisfies it.
type retainedInventory interface {
	ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
	ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
}

// triggerInventory is what the applier reads at boot to find the groups the
// triggers left in place name. *bpf.MapOperations satisfies it.
type triggerInventory interface {
	ListHeadendV4IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error)
	ListHeadendV6IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error)
}

var (
	_ retainedInventory = (*bpf.MapOperations)(nil)
	_ triggerInventory  = (*bpf.MapOperations)(nil)
	// Without it removeEarlierRun would silently remove nothing.
	_ srPolicyRefInventory = (*bpf.MapOperations)(nil)
)

// reserveTriggerGroups keeps new groups off the ids the triggers left in place
// name, whoever owns them: the data plane resolves a trigger's group by its id
// alone. An id in the EVPN segment groups' range is kept off their allocator.
// It runs from NewApplier, after the EVPN sweep and before any route arrives.
func (a *Applier) reserveTriggerGroups(dp dataPlane) {
	inv, ok := dp.(triggerInventory)
	if !ok {
		return
	}
	for _, list := range []func() (map[bpf.HeadendID]*bpf.HeadendEntry, error){inv.ListHeadendV4IDs, inv.ListHeadendV6IDs} {
		entries, err := list()
		if err != nil {
			a.logger.Error("list the ECMP groups the triggers name; a new group may take the id of one that is gone", zap.Error(err))
			continue
		}
		for _, e := range entries {
			if e.GroupId >= esGroupIDBase {
				a.evpn.nextGroupID = max(a.evpn.nextGroupID, e.GroupId)
				continue
			}
			a.vpnGroups.reserveID(e.GroupId)
		}
	}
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
		a.retained = &retainedState{triggers: make(map[vpnDestKey]bool)}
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

// retainEarlierRun records the VPN triggers, EVPN state, MUP state, and kernel
// routes an earlier run left. It runs from NewApplier, before any route
// arrives. What it cannot list is left in place and logged: the sweep does not
// remove what it does not know of. The MUP maps are the exception: the
// tracked pass lists them again (retainedMUPState.unlisted).
func (a *Applier) retainEarlierRun(dp dataPlane) {
	if inv, ok := dp.(retainedInventory); ok {
		a.inventoryRetainedVPNTriggers(inv)
	}
	a.retainEarlierEVPN()
	a.retainEarlierMUP(dp)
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

func (a *Applier) inventoryRetainedVPNTriggers(inv retainedInventory) {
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
				a.retained.triggers[vpnDestKey{vrf: id.VRF, family: f.family, prefix: canonicalPrefix(id.Prefix)}] = false
			}
		}
	}
}

// bootListAttempts bounds how often removeEarlierRunUnicast lists the routes.
const bootListAttempts = 5

// removeEarlierRunUnicast removes the kernel routes an earlier run left: it
// was killed, could not remove them at shutdown, or ran with graceful
// restart. It runs from NewApplier without graceful restart, before any route
// arrives. It lists the routes until a listing has none left to remove, since
// a listing can miss routes while another program changes the table, and again
// after one that failed. A route it cannot remove is pending removal, and the
// unicast pass is asked for.
func (a *Applier) removeEarlierRunUnicast() {
	var (
		err     error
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
		removed += a.removeListedUnicast(routes)
	}
	if err != nil {
		a.logger.Error("list the kernel routes an earlier run installed; those not listed are not removed", zap.Error(err))
	}
	if removed > 0 {
		a.logger.Info("removed the unicast routes an earlier run installed", zap.Int("routes", removed))
	}
}

// removeListedUnicast removes routes and returns how many it removed. A route
// already pending removal is skipped so another listing pass does not retry it
// before the unicast pass runs.
func (a *Applier) removeListedUnicast(routes []fib.Route) int {
	a.unicast.mu.Lock()
	defer a.unicast.mu.Unlock()
	removed := 0
	for _, r := range routes {
		if _, alreadyPending := a.unicast.pending[r.Prefix]; alreadyPending {
			continue
		}
		if err := a.removeUnicastLocked(r.Prefix); err != nil {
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
// and could not remove is the unicast pass's.
type RetainedSweep struct {
	Triggers, Groups, Unicast      int
	EVPNFDB, EVPNPeers, EVPNGroups int
	// EVPNSegments counts the Ethernet Segments whose DF and members were
	// kept as the earlier run left them until this sweep (KeepEarlierDF):
	// no End-of-RIB for EVPN ended their hold before.
	EVPNSegments             int
	SRPolicies               int
	MUPDownlinks, MUPUplinks int
	SVINeighbors             int
	Failed                   int
}

// SweepRetained removes the forwarding state the earlier run left that this
// run has not written again, in strict dependency order:
//  1. VPN triggers, then VPN ECMP groups.
//  2. Unreferenced SR Policies (while a retained VPN trigger or group
//     remains, those a headend entry or an ECMP path refers to stay).
//  3. EVPN SVI permanent learned neighbors -> FDB -> 3-range bd_peer +
//     dangling learned FDB -> EVPN ECMP groups, then the end of the
//     Ethernet Segments' kept DF and members (KeepEarlierDF).
//  4. MUP T1ST downlinks -> MUP T2ST uplinks -> unused retained MUP gates.
//  5. Kernel unicast FIB routes.
//
// Call it once the peers have delivered their routes again (their End-of-RIB
// markers) or the restart time ran out. It runs once; later calls, and calls
// on an applier without WithGracefulRestart, do nothing.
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
	vpnClear := len(r.triggers) == 0 && len(a.vpnGroups.retainedIDs) == 0
	if !vpnClear {
		r.srPolicyDeferred = true
		a.logger.Warn("graceful restart: keeping the SR Policies that remaining VPN triggers or groups of the earlier run refer to")
		srRemoved, srFailed, srErrs := a.sweepSRPolicyAroundRetainedLocked()
		out.SRPolicies += srRemoved
		out.Failed += srFailed
		errs = append(errs, srErrs...)
	}
	left := out.Failed > 0
	a.flushTrackedFailure(&left)
	// The earlier run's groups share ecmp_group_map with this run's: a
	// destination whose group did not fit beside them fits now.
	a.flushVPNFreedLocked()
	a.vpnMu.Unlock()
	// The earlier run's entries share sr_policy_map with this run's: a policy
	// whose write did not fit beside them fits now.
	a.srPolicy.notifyRoomFreedIfWaiting()

	if vpnClear {
		srRemoved, srFailed, srErrs := a.srPolicy.sweepRetained(nil)
		a.srPolicy.notifyRoomFreedIfWaiting()
		out.SRPolicies += srRemoved
		out.Failed += srFailed
		errs = append(errs, srErrs...)
		if srFailed > 0 {
			needRetry := true
			a.flushTrackedFailure(&needRetry)
		}
	}

	evpnFailedBefore := out.Failed
	a.evpnMu.Lock()
	waiting := a.sweepRetainedEVPNLocked(&out, &errs)
	evpnLeft := out.Failed > evpnFailedBefore || waiting > 0
	a.flushTrackedFailure(&evpnLeft)
	a.evpnMu.Unlock()
	// After the RT4s the End-of-RIB markers ended were applied; a no-op
	// when an End-of-RIB for EVPN ended the hold already.
	out.EVPNSegments = a.releaseEarlierDF()

	a.mupMu.Lock()
	a.sweepRetainedMUPLocked(&out, &errs)
	a.flushTrackedFailure(&a.mupWriteFailed)
	a.mupMu.Unlock()

	a.sweepRetainedUnicast(r, &out, &errs)
	// What failed of these is pending in the unicast state now.
	r.unicast = nil
	return out, errors.Join(errs...)
}

// sweepDeferredSRPolicyIfReady runs the SR Policy retained sweep once all
// retained VPN triggers and groups are gone, or retries failed SR Policy
// deletes from an earlier sweep. Must be called without vpnMu held.
func (a *Applier) sweepDeferredSRPolicyIfReady() int {
	a.vpnMu.Lock()
	r := a.retained
	if r != nil && (!r.swept || len(r.triggers) > 0 || len(a.vpnGroups.retainedIDs) > 0) {
		// The sweep that keeps the referenced ids runs again only while it
		// has work left: the references could not be read, or a removal
		// failed.
		failed := 0
		if r.swept && a.srPolicy.sweepPendingBesidesKept() {
			removed, f, errs := a.sweepSRPolicyAroundRetainedLocked()
			failed = f
			if removed > 0 {
				a.logger.Info("graceful restart: removed SR Policy state of the earlier run that no VPN entry refers to",
					zap.Int("sr_policies", removed), zap.Int("failed", f))
			}
			if err := errors.Join(errs...); err != nil {
				a.logger.Warn("graceful restart: SR Policy state of the earlier run could not be removed", zap.Error(err))
			}
		}
		a.vpnMu.Unlock()
		// Within the tracked pass: retryFailed, after this, makes the
		// writes the removals made room for, so no other pass is asked for.
		return failed
	}
	if r != nil && r.srPolicyDeferred {
		r.srPolicyDeferred = false
		a.retained = nil
	}
	a.vpnMu.Unlock()

	if !a.srPolicy.hasPendingSweep() {
		return 0
	}
	// Also the removals a start without graceful restart could not make
	// (removeEarlierRun), hence no "graceful restart:" in the messages.
	removed, failed, errs := a.srPolicy.sweepRetained(nil)
	if removed > 0 {
		a.logger.Info("removed SR Policy state of the earlier run",
			zap.Int("sr_policies", removed), zap.Int("failed", failed))
	}
	if err := errors.Join(errs...); err != nil {
		a.logger.Warn("SR Policy state of the earlier run could not be removed", zap.Error(err))
	}
	return failed
}

// sweepSRPolicyAroundRetainedLocked runs the SR Policy sweep while some of the
// earlier run's VPN triggers or groups remain: a destination this run tracks
// that has not written its trigger yet, or a removal that keeps failing, must
// not keep every earlier entry, and garbage collection, off for good. It keeps
// the ids a headend entry or an ECMP path still refers to, so that no
// remaining trigger or group finds its id given to another policy, and their
// entries, except that of a policy this run took back and has no transport
// for, which goes as at the full sweep. It removes the rest. Without a data plane that lists the references it
// does nothing, and the sweep waits for those triggers and groups to be gone;
// when the references cannot be read it counts one failure, for the tracked
// pass to try again. Callers hold vpnMu, so no trigger of the earlier run goes
// meanwhile and has the full sweep run first.
func (a *Applier) sweepSRPolicyAroundRetainedLocked() (removed, failed int, errs []error) {
	inv, ok := a.srPolicy.mapOps.(srPolicyRefInventory)
	if !ok {
		return 0, 0, nil
	}
	refs, err := inv.ReferencedSRPolicyIDs()
	if err != nil {
		return 0, 1, []error{fmt.Errorf("list the SR Policy ids headend entries refer to: %w", err)}
	}
	return a.srPolicy.sweepRetained(refs)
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
// prefixes no peer has announced to this run. One it cannot remove is pending.
// Prefixes only this run wrote are not touched.
func (a *Applier) sweepRetainedUnicast(r *retainedState, out *RetainedSweep, errs *[]error) {
	for _, p := range r.unicast {
		removed, err := a.sweepUnicastPrefix(p)
		switch {
		case err != nil:
			out.Failed++
			*errs = append(*errs, fmt.Errorf("unicast route %s: %w", p, err))
		case removed:
			out.Unicast++
		}
	}
}

// sweepUnicastPrefix removes the earlier run's route for p, unless a peer
// announces p, and reports whether it did. An announced prefix whose install
// failed is pending, and keeps the earlier run's route until the unicast pass
// has replaced it.
func (a *Applier) sweepUnicastPrefix(p netip.Prefix) (bool, error) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.paths[p]) > 0 {
		return false, nil
	}
	err := a.removeUnicastLocked(p)
	return err == nil, err
}

// sweepRetainedVPNLocked removes the earlier run's triggers this run does not
// track, then its groups, and keeps in r and retainedIDs what it could not
// remove (see sweepRetainedTriggerLocked for the triggers of destinations
// this run tracks). A group stays while a trigger of the earlier run may
// still name it and cannot be removed yet, so the trigger keeps forwarding
// over it. An entry another owner holds by now is not the earlier run's any
// more and is dropped from r. With nothing left, the retained state is
// dropped. Callers hold vpnMu.
func (a *Applier) sweepRetainedVPNLocked(r *retainedState, out *RetainedSweep, errs *[]error) {
	dests := make(map[vpnDestKey]*vpnDest, len(a.vpnGroups.dests))
	inUse := make(map[uint32]struct{}, len(a.vpnGroups.dests))
	for dk, d := range a.vpnGroups.dests {
		inUse[d.groupID] = struct{}{}
		dests[vpnDestKey{vrf: dk.vrf, family: dk.family, prefix: canonicalPrefix(dk.prefix)}] = d
	}
	stuck, waiting := false, false
	for dk := range r.triggers {
		switch a.sweepRetainedTriggerLocked(r, dk, dests[dk], out, errs) {
		case triggerStuck:
			stuck = true
		case triggerRetiring:
			waiting = true
		}
	}
	if stuck || waiting {
		// Which group a trigger names is not recorded, so a trigger that
		// stayed keeps every group: removing the wrong one would send its
		// traffic to the fallback, removing the right one is all it saves.
		a.logger.Warn("graceful restart: some VPN triggers of the earlier run could not be removed yet; keeping its ECMP groups")
		if stuck {
			out.Failed += len(a.vpnGroups.retainedIDs)
		}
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
			a.vpnGroups.deleteFailed(err)
			kept = append(kept, id)
			out.Failed++
			*errs = append(*errs, fmt.Errorf("ECMP group %d: %w", id, err))
			continue
		}
		out.Groups++
		a.vpnGroups.freed = true
	}
	a.vpnGroups.retainedIDs = kept
	if len(kept) == 0 && len(r.triggers) == 0 && !r.srPolicyDeferred {
		a.retained = nil
	}
}

// retainedTriggerState is what sweepRetainedTriggerLocked found for one
// trigger of the earlier run.
type retainedTriggerState int

const (
	triggerDone     retainedTriggerState = iota // removed, or not the earlier run's any more
	triggerStuck                                // its removal failed
	triggerRetiring                             // its destination's retirement removes it
	triggerPending                              // its destination writes it again
)

// sweepRetainedTriggerLocked handles the earlier run's trigger at dk, whose
// destination this run tracks as d (nil when it does not). A trigger this
// run wrote again is this run's and is dropped from r. One of a destination
// with paths that has not written it yet stays recorded but holds no group
// back: its new group may not fit beside the earlier ones, and until it is
// written the trigger forwards over its own fallback segments. One of a
// destination whose last path went away is left to the retirement, which
// removes it, and holds the groups back meanwhile. The others are removed.
// Callers hold vpnMu.
func (a *Applier) sweepRetainedTriggerLocked(r *retainedState, dk vpnDestKey, d *vpnDest, out *RetainedSweep, errs *[]error) retainedTriggerState {
	switch {
	case d != nil && d.triggerWritten:
		delete(r.triggers, dk)
		return triggerDone
	case d != nil && !a.triggerStillOursLocked(dk):
		delete(r.triggers, dk)
		return triggerDone
	case d != nil && len(d.paths) > 0:
		return triggerPending
	case d != nil:
		return triggerRetiring
	}
	err := a.deleteTrigger(dk.vrf, dk.family, dk.prefix)
	if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		a.logger.Warn("graceful restart: a VPN trigger of the earlier run has another owner by now; leaving it",
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Error(err))
		delete(r.triggers, dk)
		return triggerDone
	}
	if err != nil {
		if !r.triggers[dk] {
			r.triggers[dk] = a.vpnGroups.deleteFailed(err)
		}
		out.Failed++
		*errs = append(*errs, fmt.Errorf("VPN trigger vrf %d %s: %w", dk.vrf, dk.prefix, err))
		return triggerStuck
	}
	delete(r.triggers, dk)
	out.Triggers++
	a.vpnGroups.freed = true
	return triggerDone
}

// triggerStillOursLocked reports whether the trigger at dk is in place under
// this applier's owner, or may be (the owner could not be read). One that is
// gone, or that another owner holds by now, is no earlier run's trigger, and
// no retirement removes it. Callers hold vpnMu.
func (a *Applier) triggerStillOursLocked(dk vpnDestKey) bool {
	get := a.headend.GetHeadendV4OwnerIn
	if dk.family == bgp.FamilyVPNv6 {
		get = a.headend.GetHeadendV6OwnerIn
	}
	owner, ok, err := get(dk.vrf, dk.prefix)
	if err != nil {
		return true
	}
	return ok && owner == bpf.OwnerBGPVPN(a.localASN, "")
}

// hasRetainedTriggerLocked reports whether the earlier run's trigger at dk is
// still recorded. Callers hold vpnMu.
func (a *Applier) hasRetainedTriggerLocked(dk vpnDestKey) bool {
	if a.retained == nil {
		return false
	}
	_, ok := a.retained.triggers[vpnDestKey{vrf: dk.vrf, family: dk.family, prefix: canonicalPrefix(dk.prefix)}]
	return ok
}

// retainedTriggerUnaskedLocked reports whether the earlier run's trigger at dk
// is still recorded and no failed removal of it has counted as room that may
// be freed yet. Callers hold vpnMu.
func (a *Applier) retainedTriggerUnaskedLocked(dk vpnDestKey) bool {
	if a.retained == nil {
		return false
	}
	asked, ok := a.retained.triggers[vpnDestKey{vrf: dk.vrf, family: dk.family, prefix: canonicalPrefix(dk.prefix)}]
	return ok && !asked
}

// dropRetainedTriggerLocked records that the trigger at dk is gone or this
// run's own, removed or written by this run, and reports whether it was a
// trigger of the earlier run. When that was the last thing the sweep waited
// for, the retained state is dropped, or the tracked pass is asked for to
// remove the earlier groups it held back. Callers hold vpnMu.
func (a *Applier) dropRetainedTriggerLocked(dk vpnDestKey) bool {
	r := a.retained
	if r == nil {
		return false
	}
	k := vpnDestKey{vrf: dk.vrf, family: dk.family, prefix: canonicalPrefix(dk.prefix)}
	if _, ok := r.triggers[k]; !ok {
		return false
	}
	delete(r.triggers, k)
	switch {
	case !r.swept || len(r.triggers) > 0:
	case len(a.vpnGroups.retainedIDs) == 0 && !r.srPolicyDeferred:
		a.retained = nil
	default:
		a.vpnWriteFailed = true
	}
	return true
}
