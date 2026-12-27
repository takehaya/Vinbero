package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"go.uber.org/zap"
)

// Restored groups are the headends an earlier run of the daemon left under
// the owner of a plugin that declared keyed groups (Store.MarkGroups), one
// group per entry, without sources. A declared group naming one of their
// outputs takes it over (groupTxn.add). They stay until the restart is
// decided (graceful restart's synchronization, or the start itself without
// it), then until the first complete declaration of a replay begun after
// the decision, and never longer than the hold after the decision
// (restoredHold).
//
// The peers deliver their routes again as fast as they can after a restart,
// so that is when a plugin's queue overflows. A lost input says nothing
// about what an earlier run left that the restart had not left open: with
// on_input_loss keep, its cleanup leaves all of it to the bounds above
// (keepsLeftLocked), the headends, the local SIDs (LocalSIDSet.
// ReleaseNotLeftIf) and the EVPN entries (compositionMaps.flushNotLeft)
// alike. What a declaration naming no source had taken over since is given
// back: it is restored again until a declaration takes it over once more.
//
// The outputs a registration keeps from the instance it replaces are held
// the same way, with bounds of their own (outputs_kept.go).

// restoredHoldAfterDecision is the least the hold after the decision is: the
// bound a condemned group waiting for its delivery has (sourceStaleAfter),
// which holds for any SID hold. A longer stale_seconds raises the hold to
// T_stale, and a shorter T_stale does not shorten it (restoredHold).
// restoredRetryEvery paces a removal at the bound that failed.
const (
	restoredHoldAfterDecision = sourceStaleAfter
	restoredRetryEvery        = time.Second
)

// restoredPrefix starts the key of every group the host holds until a
// declaration takes it over. A plugin cannot declare a key starting with NUL
// (checkGroup).
const restoredPrefix = "\x00restored "

func restoredKey(o headendOutput) string {
	return fmt.Sprintf("%s%s %d %s", restoredPrefix, o.af, o.id.VRF, o.id.Prefix)
}

func isRestoredKey(key string) bool { return strings.HasPrefix(key, restoredPrefix) }

// giveBackLeft makes restored groups of the outputs an earlier run left
// that groups naming no source took over since. No entry changes: each
// keeps the value it has.
func (s *groupStore) giveBackLeft() {
	if len(s.left) == 0 {
		return
	}
	given := map[string]*outputGroup{}
	for key, g := range s.groups {
		if isRestoredKey(key) || len(g.sources) > 0 {
			continue
		}
		for o, e := range g.headends {
			if _, ok := s.left[o]; !ok {
				continue
			}
			delete(g.headends, o)
			back := restoredKey(o)
			given[back] = &outputGroup{headends: map[headendOutput]bpf.HeadendEntry{o: e}}
			s.byOutput[o] = back
		}
	}
	maps.Copy(s.groups, given)
}

// restoredState is when the restored groups of a plugin go. Guarded by
// the plugin's mu.
type restoredState struct {
	// kept: the plugin started over state an earlier run left, and kept it.
	kept bool
	// decided: the restart is decided, at epoch (the input epoch then) and
	// at (the time then).
	decided bool
	epoch   uint64
	at      time.Time
}

// restored is the keys of the restored groups, sorted.
func (s *groupStore) restored() []string { return s.heldFor(0) }

// heldFor is the keys of the groups the host holds until a declaration of
// kind ends them, or with zero the restored ones, sorted.
func (s *groupStore) heldFor(kind v1.PluginApplyKind) []string {
	var keys []string
	for _, key := range s.keyed() {
		if isRestoredKey(key) && s.groups[key].endedBy == kind {
			keys = append(keys, key)
		}
	}
	return keys
}

// kept is the keys of the groups the host holds since a registration replaced
// the instance that declared them, sorted.
func (s *groupStore) kept() []string {
	var keys []string
	for key, g := range s.groups {
		if g.endedBy != 0 {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

// keepsAny reports whether kept names any.
func (s *groupStore) keepsAny() bool {
	for _, g := range s.groups {
		if g.endedBy != 0 {
			return true
		}
	}
	return false
}

// keptBy is how the host holds each of the store's outputs for a successor
// registered now. One the store's instance declared starts to wait, for a
// composition if it is the group "", for a GROUPS declaration if it is a keyed
// one, and for unrecorded if no group names it. One that waits already goes on
// as it does.
func (s *groupStore) keptBy(unrecorded v1.PluginApplyKind, now time.Time) func(headendOutput) keptGroup {
	return func(o headendOutput) keptGroup {
		key, ok := s.byOutput[o]
		switch {
		case !ok:
			return keptGroup{unrecorded, now}
		case key == "":
			return keptGroup{v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, now}
		case isRestoredKey(key):
			return s.groups[key].keptGroup
		}
		return keptGroup{v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS, now}
	}
}

// adoptRestored keeps in-scope local SIDs from the persistent inventory for
// in-place adoption (adoptPinned) or make-before-break handover, and when
// adoptGroups is true also turns the owner's in-scope headends into restored
// groups. When adoptGroups is false (e.g. a receiver-only plugin that never
// declared keyed groups), any headends are pruned while in-scope persistent
// local SIDs stay installed until redeclared or expired. On an error the caller
// flushes.
func (p *PluginOps) adoptRestored(ctx context.Context, decided, adoptGroups bool) (int, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	p.clearGroupsLocked()
	p.mu.Unlock()
	var (
		removed int
		err     error
	)
	if adoptGroups {
		removed, err = p.pruneOutOfScopeHeadendsLocked(nil)
		if err != nil {
			return removed, err
		}
	} else {
		p.headend.ForgetApplied(p.owner)
		for _, af := range []AddressFamily{AFv4, AFv6} {
			pruned, perr := p.headend.PruneOwner(p.owner, af)
			removed += pruned
			if perr != nil {
				return removed, perr
			}
		}
	}
	// Load the restored groups before deciding which SIDs can go.
	// A headend in scope can still point to a SID outside it.
	p.headend.ForgetApplied(p.owner)
	p.groups.reset()
	p.groups.groups, p.groups.byOutput, p.groups.left = map[string]*outputGroup{}, map[headendOutput]string{}, map[headendOutput]struct{}{}
	if adoptGroups {
		restored := func(headendOutput) keptGroup { return keptGroup{} }
		if err := p.holdHeadendsLocked(restored, nil); err != nil {
			return removed, err
		}
		for o := range p.groups.byOutput {
			p.groups.left[o] = struct{}{}
		}
	}
	sidRemoved, _, err := p.pruneOutOfScopeLocalSIDsLocked(ctx)
	removed += sidRemoved
	if err != nil {
		return removed, err
	}
	if p.localSIDs != nil {
		if err := p.localSIDs.SweepLeftovers(p.owner); err != nil {
			return removed, err
		}
	}
	if err := p.removeTransientForRestoreLocked(ctx); err != nil {
		return removed, err
	}
	p.mu.Lock()
	p.restoredState.kept = true
	// RestartDecided may have decided between the caller's reading of the
	// decision and this: a decision once made stays.
	if decided && !p.restoredState.decided {
		p.decideRestoredLocked(time.Now())
	}
	p.mu.Unlock()
	if (len(p.groups.groups) > 0 || p.hasUnadoptedSIDs() || p.services.holdsRestoredEVPN(p.owner)) && p.groups.sources != nil {
		p.groups.sources.wake()
	}
	return removed, nil
}

// holdHeadendsLocked wraps every headend entry the maps hold under the owner
// into a group of its own, which the host holds as kept says, and adopts the
// map state into the reconciler. Nothing is written. The store has no groups
// before. Caller holds applyMu.
func (p *PluginOps) holdHeadendsLocked(kept func(headendOutput) keptGroup, snapshot *[2][]HeadendDesired) error {
	p.groups.groups, p.groups.byOutput = map[string]*outputGroup{}, map[headendOutput]string{}
	for _, af := range []AddressFamily{AFv4, AFv6} {
		var held []HeadendDesired
		if snapshot != nil {
			held = snapshot[af]
		} else {
			var err error
			held, err = p.headend.OwnedEntries(p.owner, af)
			if err != nil {
				return err
			}
		}
		for _, e := range held {
			if e.Entry == nil {
				continue
			}
			id, err := headend.Key(af, e)
			if err != nil {
				return err
			}
			o := headendOutput{af: af, id: id}
			key := restoredKey(o)
			p.groups.groups[key] = &outputGroup{headends: map[headendOutput]bpf.HeadendEntry{o: *e.Entry}, keptGroup: kept(o)}
			p.groups.byOutput[o] = key
		}
	}
	// The maps' entries become the reconciler's record, so the replay's
	// declaration writes only what differs from them. A record that cannot
	// be made is an error: the caller flushes.
	stamp, err := p.headend.AdoptHeld(p.owner)
	if err != nil {
		return err
	}
	p.groups.stamp = stamp
	return nil
}

// removeTransientForRestoreLocked removes advertisements and service entries
// before replay while leaving in-scope headends and persistent local SIDs in
// place for adoption. Under graceful restart the EVPN service entries stay
// too, as restored (flushServicesLocked). The caller holds applyMu.
func (p *PluginOps) removeTransientForRestoreLocked(ctx context.Context) error {
	if err := p.withdrawAllLocked(ctx); err != nil {
		return err
	}
	return p.flushServicesLocked()
}

func (p *PluginOps) hasUnadoptedSIDs() bool {
	return p.localSIDs != nil && p.localSIDs.HasUnadopted(p.owner)
}

// undeclaredSIDs is the local SIDs and held drains p has not declared: with
// kept, those of the instance a registration replaced (expireKept), and
// without, those an earlier run left that no instance declared since
// (expireRestored).
func (p *PluginOps) undeclaredSIDs(kept bool) []AllocatedSID {
	if p.localSIDs == nil {
		return nil
	}
	return slices.DeleteFunc(p.localSIDs.unadopted(p.owner), func(got AllocatedSID) bool {
		return got.keptFromReplaced() != kept
	})
}

// decideRestored decides the restart for the plugin's restored groups,
// unadopted local SIDs and restored EVPN entries. It reports whether it
// holds any, which then need a replay begun after the decision.
func (p *PluginOps) decideRestored(now time.Time) bool {
	return p.decideRestoredOwing(now, nil)
}

func (p *PluginOps) decideRestoredOwing(now time.Time, owe func()) bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	held := len(p.groups.restored()) > 0 || p.hasUnadoptedSIDs() ||
		p.services.holdsRestoredEVPN(p.owner) || p.holdsRestoredHeadendsLocked()
	p.decideOwnerHeadendsLocked(now)
	p.mu.Lock()
	if !p.restoredState.decided {
		p.decideRestoredLocked(now)
	}
	wakeGroups := (held || len(p.groups.left) > 0) && p.groups.sources != nil
	wakeHeadends := held && p.wakeRestored != nil
	p.mu.Unlock()
	if held && owe != nil {
		owe()
	}
	if wakeGroups {
		p.groups.sources.wake()
	}
	if wakeHeadends {
		p.wakeRestored()
	}
	return held
}

// decideRestoredLocked: the caller holds p.mu.
func (p *PluginOps) decideRestoredLocked(now time.Time) {
	p.restoredState.decided, p.restoredState.epoch, p.restoredState.at = true, p.inputEpoch, now
}

// leftOutputs is which outputs that the plugin has not declared itself the
// cleanup of a lost input keeps, each until its own bound: restored, what an
// earlier run of the daemon left (keepsLeftLocked), and replaced, what the
// instance this one replaced left (outputs_kept.go).
type leftOutputs struct{ restored, replaced bool }

func (l leftOutputs) any() bool { return l.restored || l.replaced }

// keepsOnCleanupLocked is what a cleanup keeps; a strict one keeps nothing.
// The caller holds applyMu and p.mu.
func (p *PluginOps) keepsOnCleanupLocked(strict bool, now time.Time) leftOutputs {
	if strict || !p.groups.sources.keepsOnLoss() {
		return leftOutputs{}
	}
	return leftOutputs{restored: p.keepsLeftLocked(now), replaced: p.keepsReplaced()}
}

// keepsLeftLocked reports whether the cleanup of a lost input that is not
// strict keeps what an earlier run left: with on_input_loss keep, until the
// bound after the restart's decision. The caller holds applyMu and p.mu.
func (p *PluginOps) keepsLeftLocked(now time.Time) bool {
	st := p.restoredState
	return st.kept && p.groups.sources.keepsOnLoss() &&
		(!st.decided || now.Before(st.at.Add(p.restoredHold())))
}

// restoredSweepDueLocked reports whether an epoch's sweep removes the
// restored groups it did not take over: only one begun after the
// decision. The caller holds p.mu.
func (p *PluginOps) restoredSweepDueLocked(epoch uint64) bool {
	return p.restoredState.decided && epoch > p.restoredState.epoch
}

// heldPastSweep reports whether an epoch's sweep leaves a group the host
// holds: a restored one until a replay begun after the restart's decision
// (sweepRestored), and a kept entry while a composition waits
// or until a composition ends it (outputs_kept.go).
func (s *groupStore) heldPastSweep(key string, sweepRestored, compositionPending bool) bool {
	if !isRestoredKey(key) {
		return false
	}
	switch s.groups[key].endedBy {
	case 0:
		return !sweepRestored
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS:
		return compositionPending
	}
	return true
}

// expireRestored removes the restored groups and restored EVPN entries once
// the hold after the decision is over (restoredHold), whatever the replays
// did. It returns how long until it is due, zero when nothing waits. The time
// is read under applyMu: a wait for another plugin's apply must not move the
// bound.
func (p *PluginOps) expireRestored() time.Duration {
	if p.groups.sources == nil && !p.holdsRestoredHeadends() {
		return 0
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	now := time.Now()
	keys := p.groups.restored()
	unadoptedSIDs := p.groups.sources != nil && len(p.undeclaredSIDs(false)) > 0
	evpn := p.services.holdsRestoredEVPN(p.owner)
	headends := p.holdsRestoredHeadendsLocked()
	p.mu.Lock()
	st, gen := p.restoredState, p.gen
	removes := gen.removesOwnerState()
	p.mu.Unlock()
	if (len(keys) == 0 && !unadoptedSIDs && !evpn && !headends && len(p.groups.left) == 0) || !st.decided {
		return 0
	}
	if !removes {
		if gen == genDeadKept && headends && p.retryReleasingHeadendsLocked() {
			return restoredRetryEvery
		}
		if gen.dead() || gen == genRetired {
			return 0
		}
		// It does not hold the owner yet: the predecessor's headends may
		// still lead to the SIDs.
		return restoredRetryEvery
	}
	releasingRetry := headends && p.retryReleasingHeadendsLocked()
	headends = p.holdsRestoredHeadendsLocked()
	if len(keys) == 0 && !unadoptedSIDs && !evpn && !headends && len(p.groups.left) == 0 {
		return 0
	}
	if wait := st.at.Add(p.restoredHold()).Sub(now); wait > 0 {
		if releasingRetry {
			return min(wait, restoredRetryEvery)
		}
		return wait
	}
	// From here on a lost input keeps none of it (keepsLeftLocked).
	p.groups.left = nil
	if p.sweepExpiredRestoredLocked(keys, unadoptedSIDs, evpn, headends) || releasingRetry {
		return restoredRetryEvery
	}
	return 0
}

func (p *PluginOps) sweepExpiredRestoredLocked(keys []string, unadoptedSIDs, evpn, headends bool) bool {
	retry := false
	if err := p.removeHeldLocked(keys); err != nil {
		p.logger.Warn("could not remove the restored headends at the bound after the restart was decided; retrying",
			zap.Error(err))
		retry = true
	}
	if headends && p.expireRestoredHeadendsLocked() {
		retry = true
	}
	if !retry && unadoptedSIDs {
		retry = p.expireUnadoptedSIDsLocked(func(got AllocatedSID) bool { return !got.keptFromReplaced() })
	}
	if evpn && p.sweepRestoredEVPNLocked() != nil {
		retry = true
	}
	return retry
}

// errRestoredEVPNLeft: restored entries could not all be removed.
var errRestoredEVPNLeft = errors.New("restored EVPN entries are left")

// sweepRestoredEVPNLocked removes the restored EVPN entries no declaration
// took over (compositionMaps.sweepRestoredEVPN). It returns an error while
// some are left, for the caller to try again. The caller holds applyMu.
func (p *PluginOps) sweepRestoredEVPNLocked() error {
	p.serviceEntries = -1
	left, err := p.services.sweepRestoredEVPN(p.owner)
	if err == nil && left {
		err = errRestoredEVPNLeft
	}
	if err != nil {
		p.logger.Warn("could not remove the restored EVPN entries no declaration took over; retrying", zap.Error(err))
	}
	return err
}

// flushServicesLocked removes the owner's service entries. During the
// takeover of a first start under graceful restart (keepRestoredEVPN) the
// EVPN entries of the bridge domains the input policy delegates stay, as
// restored. The caller holds applyMu.
func (p *PluginOps) flushServicesLocked() error {
	if p.services == nil {
		return nil
	}
	p.serviceEntries = -1
	if p.takeoverKeepsEVPN {
		p.mu.Lock()
		p.restoredState.kept = true
		p.mu.Unlock()
		return p.services.holdRestoredEVPN(p.owner, p.delegatesBridgeDomain)
	}
	return p.services.flush(p.owner)
}

// delegatesBridgeDomain reports whether the plugin may write EVPN entries
// of bridge domain bd: it has the EVPN capability and a context of its
// input policy delegates the bridge domain.
func (p *PluginOps) delegatesBridgeDomain(bd uint16) bool {
	if p.policy == nil || !p.caps.Has(wasm.CapEVPN) {
		return false
	}
	for i := range p.policy.contexts {
		if c := p.policy.contexts[i].spec; c.DelegateEvpn && c.BridgeDomain == uint32(bd) {
			return true
		}
	}
	return false
}

// keepRestoredEVPN starts (keep) or ends the takeover of a first start
// under graceful restart, during which the service flushes keep the
// owner's EVPN entries as restored. At its end the sweeper is woken if any
// are held, so they go at the bound even if the restart is already decided.
func (p *PluginOps) keepRestoredEVPN(keep bool) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.takeoverKeepsEVPN = keep
	if !keep && p.groups.sources != nil && p.services.holdsRestoredEVPN(p.owner) {
		p.groups.sources.wake()
	}
}

// expireUnadoptedSIDsLocked releases the local SIDs due names of those p has
// not declared, after the routes to them. It reports whether some are left to
// try again. The caller holds applyMu.
func (p *PluginOps) expireUnadoptedSIDsLocked(due func(AllocatedSID) bool) bool {
	p.mu.Lock()
	cleanupPending := p.inputCleanupPending
	p.mu.Unlock()
	if cleanupPending {
		return true
	}
	if err := p.localSIDs.CatchUp(); err != nil {
		p.logger.Warn("could not catch up local SID inventory before releasing unadopted SIDs; retrying",
			zap.Error(err))
		return true
	}
	drop := p.localSIDs.UnadoptedDropAddresses(p.owner, due)
	if err := p.withdrawAddressesLocked(context.Background(), drop); err != nil {
		p.logger.Warn("could not withdraw routes naming unadopted local SIDs before release; retrying",
			zap.Error(err))
		return true
	}
	if err := p.removeSIDHeadendsLocked(func(got AllocatedSID) bool { _, ok := drop[got.SID]; return ok }); err != nil {
		p.logger.Warn("could not remove headends targeting unadopted local SIDs before release; retrying", zap.Error(err))
		return true
	}
	aborted, err := p.localSIDs.ReleaseUnadoptedIf(p.owner, due, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.inputCleanupPending
	})
	if err != nil {
		p.logger.Warn("could not release the local SIDs that were not declared again within their bound; retrying",
			zap.Error(err))
		return true
	}
	return aborted
}

// markGroupsLocked records, once, that the plugin declares keyed groups,
// before their first apply writes them: a start that finds the mark adopts
// the owner's headends. A failed write is retried at the next apply; until
// then a restart flushes, as without the mark. The caller holds applyMu.
func (p *PluginOps) markGroupsLocked(decl map[string]*v1.PluginGroupReplace) {
	if p.groupsMarked || p.markGroups == nil || len(decl) == 0 {
		return
	}
	if err := p.markGroups(); err != nil {
		p.logger.Warn("could not record that a plugin declares keyed groups; a restart flushes its headends until it is",
			zap.Error(err))
		return
	}
	p.groupsMarked = true
}

// adoptRestored makes the owner's headends p's restored groups when nothing
// of the name ran in this daemon, p has an input policy and the store marks
// it as declaring keyed groups. It reports whether it did; otherwise the
// caller flushes or prunes as before.
func (m *Manager) adoptRestored(ctx context.Context, reg Registration, p *plugin) bool {
	if p.input == nil || p.ops.groups.sources == nil || m.store == nil {
		return false
	}
	marked, err := m.store.GroupsMarked(reg.Name)
	if err != nil {
		m.logger.Warn("could not read whether a plugin declared keyed groups; flushing its state",
			zap.String("plugin", reg.Name), zap.Error(err))
		return false
	}
	hasSIDs := p.ops.hasUnadoptedSIDs() || (m.localSIDs != nil && m.localSIDs.HoldsDraining(p.ops.owner))
	if !marked && !hasSIDs {
		return false
	}
	m.mu.Lock()
	decided := m.restartDecided
	m.mu.Unlock()
	removed, err := p.ops.adoptRestored(ctx, decided, marked)
	if err != nil {
		m.logger.Warn("could not adopt the state of a plugin's earlier run; flushing its state",
			zap.String("plugin", reg.Name), zap.Error(err))
		return false
	}
	p.ops.groupsMarked = marked
	m.logger.Info("adopted the state of a plugin's earlier run",
		zap.String("plugin", reg.Name), zap.Int("restored_groups", len(p.ops.restoredKeys())),
		zap.Bool("has_unadopted_sids", hasSIDs),
		zap.Int("removed_out_of_scope", removed), zap.Bool("restart_decided", decided))
	return true
}

// RestartDecided is graceful restart's decision: every plugin holding
// restored groups or restored EVPN entries is owed a replay, whose complete
// declaration removes those it does not take over, and they go at the latest
// once the hold after the decision is over (restoredHold). A plugin in a
// replay gets another after it.
func (m *Manager) RestartDecided() {
	m.mu.Lock()
	m.restartDecided = true
	plugins := make([]*plugin, 0, len(m.plugins))
	for _, p := range m.plugins {
		plugins = append(plugins, p)
	}
	m.mu.Unlock()
	now := time.Now()
	if m.restoredHeadends.hasAny() {
		m.applyMu.Lock()
		m.restoredHeadends.decideAllLocked(now)
		m.applyMu.Unlock()
	}
	for _, p := range plugins {
		if p.isDead() || !p.ops.decideRestoredOwing(now, p.worker.owe) {
			continue
		}
		m.repaySnapshotDebt(p)
	}
}

// restoredKeys is the keys of the restored groups.
func (p *PluginOps) restoredKeys() []string {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	return p.groups.restored()
}

// restoredHold is how long restored groups, unadopted local SIDs and
// restored EVPN entries stay after the restart is decided: the grace a
// condemned group waits for its delivery (restoredHoldAfterDecision), or the
// plugin's T_stale when its input policy sets a longer one under keep or
// remove, or the test's override. It never shortens the grace. What a
// registration keeps from the instance it replaces has the same hold, from
// that registration on (expireKept).
//
// The tracker is set when the plugin is built and never changes (groupStore.
// sources), and its stale is set once in newSourceTracker, so reading it here
// needs no lock of its own. Every caller holds applyMu, which guards
// restoredHoldOverride.
func (p *PluginOps) restoredHold() time.Duration {
	if p.restoredHoldOverride > 0 {
		return p.restoredHoldOverride
	}
	t := p.groups.sources
	if t == nil || !t.policy.perGroup {
		return restoredHoldAfterDecision
	}
	return max(restoredHoldAfterDecision, t.stale)
}
