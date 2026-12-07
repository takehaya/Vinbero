package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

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
}

// retainedInventory is what the applier reads at boot to find the VPN
// triggers an earlier run wrote. *bpf.MapOperations satisfies it.
type retainedInventory interface {
	ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
	ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
}

// unicastHeld is the set of unicast prefixes this run installed, kept only
// under graceful restart so the sweep can tell them from the earlier run's.
// mu is held across a kernel write and its record, by applyUnicast and the
// sweep, so a sweep that runs off the route goroutine (the restart timer)
// cannot remove a route between its install and its record.
type unicastHeld struct {
	mu       sync.Mutex
	prefixes map[netip.Prefix]struct{}
}

// lock takes mu; on a nil set (no graceful restart) it does nothing.
func (u *unicastHeld) lock() func() {
	if u == nil {
		return func() {}
	}
	u.mu.Lock()
	return u.mu.Unlock
}

// setLocked records whether p is installed. Callers hold mu (lock).
func (u *unicastHeld) setLocked(p netip.Prefix, held bool) {
	if u == nil {
		return
	}
	if held {
		u.prefixes[p] = struct{}{}
	} else {
		delete(u.prefixes, p)
	}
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
		a.unicast = &unicastHeld{prefixes: make(map[netip.Prefix]struct{})}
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

// RetainedSweep is what SweepRetained removed and failed to remove.
type RetainedSweep struct {
	Triggers, Groups, Unicast int
	Failed                    int
}

// SweepRetained removes the forwarding state the earlier run left that this
// run has not written again: the VPN triggers of destinations it does not
// track, then the earlier run's ECMP groups, then the kernel routes of
// prefixes it has not installed. The triggers go first: a trigger still in
// place forwards over its group, and over its own fallback segments once the
// group is gone. Call it once the peers have delivered their routes again
// (their End-of-RIB markers) or the restart time ran out. It runs once; later
// calls, and calls on an applier without WithGracefulRestart, do nothing.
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
	unlock := a.unicast.lock()
	defer unlock()
	for _, p := range r.unicast {
		if _, held := a.unicast.prefixes[p]; held {
			continue
		}
		if err := a.fib.Delete(p); err != nil {
			out.Failed++
			errs = append(errs, fmt.Errorf("unicast route %s: %w", p, err))
			continue
		}
		out.Unicast++
	}
	return out, errors.Join(errs...)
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
