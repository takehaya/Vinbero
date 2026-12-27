package cplane

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

func (p *PluginOps) holdInputReplay() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.strictInputs {
		// Only beginInputReplay starts the new batch. A hold must not
		// revive a refused batch still in staged at takeover expiry.
		p.inputReady = false
	}
}

// beginInputReplay starts a replay's input afresh. The worker of a dead
// plugin hands it nothing still queued; a replay that reaches here anyway,
// past a death the worker had not yet seen, changes nothing.
func (p *PluginOps) beginInputReplay() {
	if !p.strictInputs {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen.dead() {
		return
	}
	p.inputEpoch++
	p.inputReady = false
	p.inputReplaying = true
	// A strict failure from here on is a failure of this replay, and
	// cleans up once more (failInputAs).
	p.replayBeganLocked()
	p.inputCleanedStrictly = false
	// A failed cleanup must finish before a replay can authorize new writes.
	// This replay cannot publish then: another is asked for, unless one is
	// asked for already (the cleanup may have failed again after the
	// replay asked for was taken).
	if !p.inputCleanupPending {
		p.inputFault = ""
		p.dropRecoveryRequestLocked()
	} else if !p.inputRecoveryReplay {
		p.replayCannotPublishLocked(time.Now())
	}
	p.open = map[uint64]*applyTxn{}
	p.staged = nil
	p.resetReplayQueueLocked()

	p.startGroupEpochLocked()
}

// finishInputReplay makes the input ready when a replay is published, and
// removes the groups naming a source the replay did not show.
func (p *PluginOps) finishInputReplay() error {
	if !p.strictInputs {
		return nil
	}
	epoch, err := p.markInputReady()
	if err != nil || p.groups.sources == nil {
		return err
	}
	return p.removeUnshownSources(epoch)
}

// A registration waiting for the same apply lock needs to know that the
// worker finished its input, even if it has yet to prune missing sources.
func (p *PluginOps) markInputReady() (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A refused replay no longer protects its staged composition at expiry.
	p.inputReplaying = false
	if p.inputFault != "" || p.inputCleanupPending {
		return 0, fmt.Errorf("input incomplete: %s", p.inputFault)
	}
	if t := p.groups.sources; t != nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.overflowed || t.replayLost {
			return 0, errors.New("input replay invalidated before readiness")
		}
	}
	if p.published {
		p.numberStagedLocked()
	}
	p.inputReady = true
	p.inputCleanedStrictly = false
	if p.groups.sources == nil {
		p.noteRecoveredLocked(time.Now())
	}
	return p.inputEpoch, nil
}

// publishInputLocked rechecks readiness and publishes the tracker under
// the same locks. A loss can invalidate the epoch while the worker waits
// for applyMu, even before markInputLost runs. A clean handoff leaves the
// judgment to the successor. The caller holds applyMu.
func (p *PluginOps) publishInputLocked(epoch uint64) (unshown []string, gen uint64, open bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.groups.sources
	t.mu.Lock()
	defer t.mu.Unlock()
	if !p.inputReady || p.inputEpoch != epoch || t.overflowed || t.replayLost {
		// The loss reaches markInputLost only later. Until then nothing
		// may be applied from the replay that was not published.
		p.inputReady = false
		return nil, 0, false, errors.New("input replay invalidated before publication")
	}
	p.noteRecoveredLocked(time.Now())
	unshown, gen, open = t.publishLocked(p.groups.groups)
	return unshown, gen, open, nil
}

// noteInputLoss marks the input lost to a dropped event (the queue's or
// the hold's): under keep or remove the cleanup owed spares the groups
// naming a source, which the tracker judges per source (sources.go).
func (p *PluginOps) noteInputLoss() { p.markInputLost(false) }

// noteStrictInputLoss marks the input lost in a way that leaves no source
// judgeable (tracker overflow, unidentified drop, late escalation): every
// group is removed.
func (p *PluginOps) noteStrictInputLoss() { p.markInputLost(true) }

// failedAfterStopLocked reports whether an input loss or failure reached a
// dead or retired generation, whose input state is final: the fault stays
// what it died of, and no cleanup becomes owed, since nothing would pay one
// any more (a death has its own, a retired owner is its successor's). It
// only makes a takeover unclean, so that the successor, or a registration
// over state a failed unregistration left, flushes. A caller's own look at
// the state (isDead) may be out of date by now; this one is not, as every
// move takes p.mu too. The caller holds p.mu.
func (p *PluginOps) failedAfterStopLocked() bool {
	if !p.gen.dead() && !p.gen.fenced() {
		return false
	}
	p.handoffUnclean = true
	return true
}

func (p *PluginOps) markInputLost(strict bool) {
	p.mu.Lock()
	if !p.strictInputs || p.failedAfterStopLocked() {
		p.mu.Unlock()
		return
	}
	// Without per-group handling every loss is strict.
	p.inputCleanupStrict = p.inputCleanupStrict || strict || !p.perGroup()
	p.inputReady = false
	p.inputReplaying = false
	p.keepPublicationsOnTrap = false
	p.keepPoliciesOnTrap = false
	p.inputFault = "delivery queue lost input"
	p.askRecoveryNowLocked()
	p.endRecoveredRunLocked()
	p.inputCleanupPending = true
	p.inputEpoch++
	p.pending = nil

	p.staged = nil
	p.open = map[uint64]*applyTxn{}
	p.startGroupEpochLocked()
	p.mu.Unlock()
	// Arm the sweeper so the owed cleanup runs off the BGP watch goroutine
	// even if no batch enters the worker (e.g. a failing or backing-off replay).
	p.groups.sources.armCleanupNow()
}

// inputRecoveryAsk is the replay an input failure asks for.
type inputRecoveryAsk int

const (
	// recoverByRestart: none; the restart that follows replays the input.
	// A replay asked for before stays asked for.
	recoverByRestart inputRecoveryAsk = iota
	// recoverNow: a replay as soon as the owed cleanup is done.
	recoverNow
	// recoverAfterWait: a replay after the wait of a run of strict
	// failures (input_recovery.go).
	recoverAfterWait
)

// failInput fails the input for a fault that means the host cannot present
// a correct input (malformed input, INPUT_INCOMPLETE): every output is
// removed, and the input is replayed after a wait (input_recovery.go).
// Manager.failInputStrictly also logs the failure and schedules the
// replay.
func (p *PluginOps) failInput(reason string) error {
	return p.failInputAs(reason, true, recoverAfterWait)
}

// failInputSparing fails the input for a trap: under keep or remove the
// outputs that name no source are removed, and the groups naming one are
// affected from now (sourceTracker.affectAll) and restated by the restart's
// replay. Strict also removes those groups. A recoverable trap alone
// leaves the registration's SR Policy set in place in all three modes.
func (p *PluginOps) failInputSparing(reason string) error {
	p.mu.Lock()
	p.trapPending = p.strictInputs
	p.mu.Unlock()
	if !p.perGroup() {
		return p.failInputAs(reason, true, recoverByRestart)
	}
	if p.strictInputs {
		p.groups.sources.affectAll()
	}
	return p.failInputAs(reason, false, recoverNow)
}

// failInputAs also runs on a dead plugin, whose worker reports what was
// queued before the death as dropped instead of handing it over.
func (p *PluginOps) failInputAs(reason string, strict bool, ask inputRecoveryAsk) error {
	if !p.strictInputs {
		return nil
	}
	if reason == "" {
		// The fault is what holds the input until a replay after it
		// (markInputReady): it must not be empty.
		reason = "input failed without a reason"
	}
	p.applyMu.Lock()
	p.mu.Lock()
	if p.failedAfterStopLocked() {
		p.mu.Unlock()
		p.applyMu.Unlock()
		return nil
	}
	// A strict cleanup since the replay began removed every output, and
	// none was written since: this failure owes no cleanup. The later
	// batches of a replay that failed, and the live events after it, fail
	// again one by one; each would otherwise read both headend maps under
	// the apply lock all plugins share.
	cleaned := p.inputCleanedStrictly && !p.inputCleanupPending
	p.inputCleanupStrict = p.inputCleanupStrict || strict
	p.inputReady = false
	p.inputReplaying = false

	// A second trap can arrive while the first trap's cleanup retries.
	// Only actual loss wins over the standing publication in that case.
	p.keepPublicationsOnTrap = p.publications != nil && ask != recoverAfterWait && (!p.inputCleanupPending || p.keepPublicationsOnTrap)
	p.keepPoliciesOnTrap = (p.mapSweeper != nil || p.policySweeper != nil) && ask != recoverAfterWait && !p.inputCleanupPending
	p.inputFault = reason
	switch ask {
	case recoverNow:
		p.askRecoveryNowLocked()
		p.endRecoveredRunLocked()
	case recoverByRestart:
		p.endRecoveredRunLocked()
	case recoverAfterWait:
		p.askRecoveryAfterStrictFailureLocked(reason, time.Now())
	}
	if cleaned {
		p.inputCleanupStrict = false
	} else {
		p.inputCleanupPending = true
	}
	p.inputEpoch++
	p.open = map[uint64]*applyTxn{}
	p.pending = nil
	p.staged = nil
	p.startGroupEpochLocked()
	strict = p.inputCleanupStrict || cleaned
	p.mu.Unlock()
	if strict {
		p.groups.sources.inputFailedStrictly()
	}
	p.applyMu.Unlock()
	if cleaned {
		return nil
	}
	return p.cleanupInput()
}

// cleanupInput runs the owed input cleanup. A plugin that died since the
// caller saw it running owes the removal of everything instead.
func (p *PluginOps) cleanupInput() error {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.generation() == genDeadRemoving {
		return p.cleanupDeadLocked()
	}
	return p.cleanupInputLocked()
}

// retryInputCleanup retries an owed or failed input cleanup: one that
// succeeded on another goroutine since is not run again, as its replay may
// be applying by now.
func (p *PluginOps) retryInputCleanup() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.generation() == genDeadRemoving {
		// The dead plugin's cleanup, which ends the dead generation once
		// it succeeded.
		_ = p.cleanupDeadLocked()
		return
	}
	cleanupToken := p.groups.sources.cleanupToken()
	p.mu.Lock()
	owed := p.inputCleanupPending
	p.mu.Unlock()
	if owed {
		_ = p.cleanupInputLocked()
		return
	}
	p.groups.sources.noteCleanup(time.Now(), cleanupToken, nil)
}

// releasesSIDs decides, right before the release, whether a cleanup
// releases the owner's local SIDs. A sparing cleanup whose loss turned
// strict while it ran leaves them to the strict cleanup it now owes, which
// removes every headend first: local SIDs go last on every strict removal.
func (p *PluginOps) releasesSIDs(strict bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strict || !p.inputCleanupStrict
}

// cleanupInputLocked removes the outputs an input failure leaves stale.
// The caller holds applyMu.
func (p *PluginOps) cleanupInputLocked() error {
	cleanupToken := p.groups.sources.cleanupToken()
	p.mu.Lock()
	// Only the holder, or a dead plugin's ops that owe the removal
	// (cleanupDead), remove the owner's state. One that does not hold the
	// owner yet leaves the cleanup owed (inputCleanupPending) to the
	// handover's end; retired ops handed the owner off. With applyMu held,
	// no move changes this meanwhile.
	removes := p.gen.removesOwnerState()
	// A dead plugin's cleanup removes everything (cleanupDead).
	strict := p.inputCleanupStrict || p.gen.fenced()
	keepPublications := p.keepPublicationsOnTrap && !p.gen.fenced()
	keepPolicies := p.keepPoliciesOnTrap && !p.gen.fenced()
	// What an earlier run or the replaced instance left goes at the bounds
	// of its own instead (groups_restored.go, outputs_kept.go).
	left := p.keepsOnCleanupLocked(strict, time.Now())
	p.mu.Unlock()
	if !removes {
		// Owed to the handover's end, or to the successor; not to the
		// sweeper.
		p.groups.sources.noteCleanup(time.Now(), cleanupToken, nil)
		return nil
	}
	p.invalidatePublications(keepPublications)
	delete(p.headendHolds, p.owner)
	var errs []error
	// Forgotten even if the withdrawal fails part way: what it left is
	// withdrawn by the retry, and nothing may advertise from the
	// declaration meanwhile.
	if err := p.withdrawAllLocked(context.Background()); err != nil {
		errs = append(errs, err)
	}
	if !keepPolicies {
		if err := p.flushPoliciesLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := p.flushServicesNotLeftLocked(left); err != nil {
		errs = append(errs, err)
	}
	p.discardForwardingLocked()
	// An incomplete input cannot keep forwarding stale traffic while withdrawal
	// retries. Keep advertising failures and their leases visible independently.
	strict, errs = p.pruneAndReleaseSIDsLocked(strict, left, errs)
	if !keepPolicies && len(errs) == 0 {
		if err := p.flushMapsLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if strict || !left.replaced {
		p.keptRoutes, p.keptServices = nil, nil
	}
	err := errors.Join(errs...)
	p.mu.Lock()
	// A strict loss that arrived while a sparing cleanup ran is still
	// owed: this cleanup kept the groups naming a source.
	again := p.inputCleanupStrict && !strict || keepPolicies && !p.keepPoliciesOnTrap || keepPublications && !p.keepPublicationsOnTrap
	p.inputCleanupPending = err != nil || again
	if err == nil && strict {
		p.inputCleanupStrict = false
		p.inputCleanedStrictly = !keepPolicies && !keepPublications
	}
	p.mu.Unlock()
	owed := err
	if again && owed == nil {
		owed = errStrictCleanupOwed
	}
	p.groups.sources.noteCleanup(time.Now(), cleanupToken, owed)
	if left.any() {
		// What the cleanup gave back is removed at the bound by the
		// sweeper, which may have found nothing left to wait for before.
		p.groups.sources.wake()
	}
	return err
}

// pruneAndReleaseSIDsLocked removes headends and releases local SIDs once
// headend removal succeeds. If a sparing cleanup is promoted to strict while
// pruning or while waiting on LocalSIDSet.opMu, ReleaseOwnerIf aborts without
// removing SIDs and this immediately runs the strict headend prune before
// releasing local SIDs. left is what the sparing cleanup keeps of what the
// plugin did not declare; a promoted one removes the service entries it kept,
// too. The caller holds applyMu.
func (p *PluginOps) pruneAndReleaseSIDsLocked(strict bool, left leftOutputs, errs []error) (bool, []error) {
	errs = append(errs, p.pruneHeadendsExceptLocked(strict, left.restored)...)
	if len(errs) == 0 && p.localSIDs != nil && left.replaced {
		// A SID may have been confirmed before the headend naming it.
		if err := p.removeSIDHeadendsLocked(func(got AllocatedSID) bool {
			if left.restored {
				return !got.leftByEarlierRun()
			}
			return !got.keptFromReplaced()
		}); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 && p.localSIDs != nil {
		release := p.localSIDs.ReleaseOwnerIf
		switch {
		case left.restored:
			release = p.localSIDs.ReleaseNotLeftIf
		case left.replaced:
			release = p.localSIDs.ReleaseNotAwaitedIf
		}
		if err := release(p.owner, func() bool { return p.releasesSIDs(strict) }); err != nil {
			errs = append(errs, err)
		}
	}
	if strict || p.releasesSIDs(false) {
		return strict, errs
	}
	// Promoted to strict while sparing cleanup ran or waited on LocalSIDSet.opMu:
	// remove all remaining headends first, then release local SIDs.
	if left.any() {
		if err := p.services.flush(p.owner); err != nil {
			errs = append(errs, err)
		}
	}
	errs = append(errs, p.pruneHeadendsExceptLocked(true, false)...)
	if len(errs) == 0 && p.localSIDs != nil {
		if err := p.localSIDs.ReleaseOwner(p.owner); err != nil {
			errs = append(errs, err)
		}
	}
	return true, errs
}

// flushServicesNotLeftLocked removes the owner's MUP uplinks and EVPN
// entries except those still waiting for a declaration. The caller holds applyMu.
func (p *PluginOps) flushServicesNotLeftLocked(left leftOutputs) error {
	switch {
	case left.replaced && len(p.keptServices) > 0:
		return p.services.selectServices(p.owner, compositionDesired{}, nil, func(key serviceOutput, _ bool) bool {
			_, kept := p.keptServices[key]
			return kept
		}, left.restored)
	case left.restored:
		return p.services.flushNotLeft(p.owner)
	}
	return p.services.flush(p.owner)
}

// errStrictCleanupOwed is why a successful sparing cleanup leaves the
// cleanup owed: a strict loss arrived while it ran.
var errStrictCleanupOwed = errors.New("a strict input loss arrived during the cleanup")

// pruneHeadendsExceptLocked removes the owner's headends but those of the
// groups naming a source and those still held under KEEP. The restored
// flag includes entries left by an earlier run. The groups it removes
// leave the store and the tracker whether or not the prune succeeded:
// they are owed removal while the cleanup is pending,
// and a full apply of the store must not write them back. The caller
// holds applyMu.
func (p *PluginOps) pruneHeadendsExceptLocked(strict, restored bool) []error {
	var keep map[string]bool
	if !strict {
		if restored {
			p.groups.giveBackLeft()
		}
		keep = p.groups.sparedByCleanup(restored)
	}
	var errs []error
	if len(keep) == 0 {
		for _, af := range []AddressFamily{AFv4, AFv6} {
			if _, err := p.headend.PruneOwner(p.owner, af); err != nil {
				errs = append(errs, err)
			}
		}
		p.groups.reset()
		p.groups.unsure = len(errs) > 0
		return errs
	}
	if p.groups.stamp != 0 && p.trySparingDeltaLocked(keep) {
		p.groups.unsure = false
		return nil
	}
	// Fallback when records are out of sync (stamp == 0 after a prior failure)
	// or the delta failed: prune each family independently so a persistent
	// failure in one family cannot block pruning the other.
	p.headend.ForgetApplied(p.owner)
	// A failed lookup blocks only the family whose kept entries are
	// in doubt. Unkept entries can be pruned without checking them.
	p.groups.limitRecheck(keep)
	if err := p.recheckRemovedLocked(); err != nil {
		errs = append(errs, err)
	}
	want := recordedHeadendsOf(p.groups.groups, keep)
	for _, af := range []AddressFamily{AFv4, AFv6} {
		if len(p.groups.unchecked[af]) > 0 {
			continue
		}
		if _, err := p.headend.ApplySet(p.owner, af, desiredHeadends(want[af]), -1); err != nil {
			errs = append(errs, err)
		}
	}
	p.headend.ForgetApplied(p.owner)
	p.groups.keepOnly(keep)
	p.groups.unsure = len(errs) > 0
	return errs
}

func (p *PluginOps) trySparingDeltaLocked(keep map[string]bool) bool {
	var replaces []groupReplace
	for key := range p.groups.groups {
		if !keep[key] {
			replaces = append(replaces, groupReplace{key: key})
		}
	}
	sort.Slice(replaces, func(i, j int) bool { return replaces[i].key < replaces[j].key })
	txn, err := p.groups.begin(replaces)
	if err != nil {
		return false
	}
	_, stamp, err := p.headend.ApplyDelta(p.owner, p.groups.stamp, txn.changes, -1, txn.full)
	if err != nil {
		return false
	}
	txn.commit(stamp)
	return true
}

// InputState reports host-enforced readiness, independent of guest diagnostics.
func (p *PluginOps) InputState() (bool, string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inputReady, p.inputFault, p.inputCleanupPending
}

// A replay started before cleanup completed cannot authorize writes. Request a
// fresh barrier once the cleanup of a lost input, a trap or a strict input
// failure is done; after a strict failure, not before its wait is over
// (input_recovery.go).
func (p *PluginOps) takeInputRecoveryReplay() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.inputRecoveryReplay || p.inputCleanupPending || !p.recoveryDueLocked(time.Now()) {
		return false
	}
	p.dropRecoveryRequestLocked()
	return true
}

// inputRecoveryPending includes replay debt still waiting for cleanup to finish.
func (p *PluginOps) inputRecoveryPending() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inputRecoveryReplay
}
