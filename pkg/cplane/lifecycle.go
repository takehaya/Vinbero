package cplane

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"
)

// ErrStoppedBeforeTakeover is a registration whose new instance failed
// before it took the owner over from its predecessor: the plugin is
// stopped, as one past the restart limit is, and the registration did not
// take effect.
var ErrStoppedBeforeTakeover = errors.New("plugin stopped before it took over")

// generationState is a generation's life: one *plugin, one PluginOps, one
// worker, from the registration that builds it until a successor or an
// unregistration takes its owner over. Whether the generation is dead, is
// fenced (applies nothing the plugin declares), or holds the owner is read
// from it. The cleanup the owner owes survives the generation.
//
// A registration makes its new generation current before it has retired
// the one it replaces: events route to the new one while the old one may
// still be inside its last call. Only one of them may write the owner's
// state, so the new one holds the owner only once the registration has
// taken over or pruned what the old one left (its handover). Until then it
// publishes nothing, starts no snapshot and removes nothing: an input
// failure leaves the cleanup owed, and a death removes nothing while the
// predecessor may still write.
type generationState uint8

const (
	// genHolds: running, holding the owner. Ops built outside a
	// registration start here.
	genHolds generationState = iota
	// genTakingOver: current, but the predecessor may still write.
	genTakingOver
	// genHandingOver: the registration's handover writes through these ops.
	genHandingOver
	// genDiedTakingOver: died before the handover. Fenced; removes nothing.
	// The registration decides, once the predecessor is retired, whether a
	// removal is owed; without an input policy it is then all there is of
	// the plugin and is kept dead as a holder is (genDeadKept), the
	// predecessor's last outputs installed as far as its grants cover them.
	genDiedTakingOver
	// genDiedHandingOver: died while the handover ran. Not fenced, since the
	// handover writes through these ops; it dies as the holder once the
	// handover ends.
	genDiedHandingOver
	// genDeadKept: a holder without an input policy died. Its state stays
	// for inspection and follows binding edits.
	genDeadKept
	// genDeadRemoving: a holder with an input policy died. Fenced, and the
	// removal of the owner's state is owed until it succeeds.
	genDeadRemoving
	// genDeadRemoved: that removal succeeded.
	genDeadRemoved
	// genRetired: a successor or an unregistration took the owner over, or
	// the generation was torn down.
	genRetired
	// genRemovalFailed: an unregistration could not remove the state. Back
	// in the registry, stopped, for the operator to retry.
	genRemovalFailed
)

var generationMoves = map[generationState][]generationState{
	genHolds:           {genDeadKept, genDeadRemoving, genRetired},
	genTakingOver:      {genHandingOver, genDiedTakingOver, genRetired},
	genHandingOver:     {genHolds, genDiedHandingOver, genRetired},
	genDiedTakingOver:  {genDeadRemoving, genDeadKept, genRetired},
	genDiedHandingOver: {genDeadKept, genDeadRemoving, genRetired},
	genDeadKept:        {genRetired},
	genDeadRemoving:    {genDeadRemoved, genRetired},
	genDeadRemoved:     {genRetired},
	genRetired:         {genRemovalFailed},
	genRemovalFailed:   {genRetired},
}

// dead: the plugin no longer runs.
func (s generationState) dead() bool {
	switch s {
	case genDiedTakingOver, genDiedHandingOver, genDeadKept, genDeadRemoving, genDeadRemoved, genRemovalFailed:
		return true
	}
	return false
}

// fenced: nothing the plugin declares is applied through these ops, and
// no host operation writes the owner's state through them but the removal
// a dead plugin owes.
func (s generationState) fenced() bool {
	switch s {
	case genDiedTakingOver, genDeadRemoving, genDeadRemoved, genRetired, genRemovalFailed:
		return true
	}
	return false
}

// followsBindings: a binding edit is applied through these ops now. Only
// the holder and a dead generation that keeps its state follow one; a
// generation taking over or handing over leaves it owed (rule 3d).
func (s generationState) followsBindings() bool {
	return s == genHolds || s == genDeadKept
}

// removesOwnerState: the input cleanup may remove the owner's state now.
// A generation that does not hold the owner yet leaves it owed.
func (s generationState) removesOwnerState() bool {
	return s == genHolds || s == genDeadRemoving
}

// moveLocked moves the generation to state to and reports whether that is
// a move the table allows; any other changes nothing. It is the only
// writer of the state. The caller holds p.mu; a move into a fenced state
// also holds applyMu, so a fenced state is seen only once no apply runs.
func (p *PluginOps) moveLocked(to generationState) bool {
	p.genMu.Lock()
	defer p.genMu.Unlock()
	for _, next := range generationMoves[p.gen] {
		if next == to {
			p.gen = to
			return true
		}
	}
	return false
}

// generation reads the state. Its lock is a leaf, so any caller may.
// Plugins built by hand in tests may have no ops; they hold.
func (p *PluginOps) generation() generationState {
	if p == nil {
		return genHolds
	}
	p.genMu.Lock()
	defer p.genMu.Unlock()
	return p.gen
}

// isDead reports whether the plugin no longer runs.
func (p *plugin) isDead() bool {
	return p.ops.generation().dead()
}

// deathOutcome is what a death mark did.
type deathOutcome uint8

const (
	// deathNone: already dead, retired or removed; nothing moved.
	deathNone deathOutcome = iota
	// deathRecorded: a generation that does not hold the owner died.
	deathRecorded
	// deathOfHolder: the holder died; the manager withdraws what was
	// advertised for its SIDs and runs the removal it owes.
	deathOfHolder
)

// die records the generation's death, once. One taking over is fenced and
// removes nothing; one the handover runs into is recorded unfenced, without
// waiting for applyMu, which the handover holds while it writes; a holder
// is fenced if it has an input policy, and then owes the removal. fault,
// unless empty, is the cause a holder with an input policy shows as its
// input fault from then on. It is recorded in the same step, so that a loss
// landing while the death waits for applyMu does not replace it. The input
// closes before that wait: what waits for applyMu too (a group repair)
// writes nothing more.
func (p *PluginOps) die(fault string) deathOutcome {
	p.mu.Lock()
	switch p.gen {
	case genHandingOver:
		p.moveLocked(genDiedHandingOver)
		p.mu.Unlock()
		return deathRecorded
	case genTakingOver, genHolds:
		p.inputReady = false
	default:
		p.mu.Unlock()
		return deathNone
	}
	p.mu.Unlock()

	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	switch p.gen { // read again: it may have moved without applyMu held
	case genTakingOver:
		p.fenceLocked()
		p.moveLocked(genDiedTakingOver)
		return deathRecorded
	case genHandingOver:
		p.moveLocked(genDiedHandingOver)
		return deathRecorded
	case genHolds:
		p.dieAsHolderLocked(fault)
		return deathOfHolder
	}
	return deathNone
}

// dieAsHolderLocked is the holder's death, of fault unless empty. The
// caller holds applyMu and p.mu.
func (p *PluginOps) dieAsHolderLocked(fault string) {
	if !p.strictInputs {
		p.moveLocked(genDeadKept)
		return
	}
	p.fenceLocked()
	if fault != "" {
		p.inputFault = fault
	}
	p.oweRemovalLocked()
}

// oweRemovalLocked moves the generation to genDeadRemoving, where the
// removal of the owner's state is owed. It shows as cleanup pending from
// then on, which also keeps the sweeper from releasing a restored local SID
// ahead of the headends. The caller holds applyMu and p.mu.
func (p *PluginOps) oweRemovalLocked() bool {
	if !p.moveLocked(genDeadRemoving) {
		return false
	}
	p.cleanup, p.removeAllGroups = cleanupFull, true
	return true
}

// beginHandover starts the registration's handover into these ops, unless
// the generation died while taking over: then it reports false.
func (p *PluginOps) beginHandover() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.moveLocked(genHandingOver)
}

// endHandover ends the handover: the generation holds the owner, or, if
// it died meanwhile, dies as the holder. A generation the handover tore
// down (a failed prune) is retired, and nothing more happens.
func (p *PluginOps) endHandover() deathOutcome {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	switch p.gen {
	case genHandingOver:
		p.moveLocked(genHolds)
	case genDiedHandingOver:
		p.dieAsHolderLocked("")
		return deathOfHolder
	}
	return deathNone
}

// owesInputCleanup reports whether an input failure while the generation
// did not hold the owner left the cleanup owed.
func (p *PluginOps) owesInputCleanup() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.strictInputs && p.cleanup != cleanupNone
}

// owesRemoval makes the removal of the owner's state owed by a generation
// that died while taking over, once its predecessor is retired: it is all
// there is of the plugin. Only a plugin with an input policy removes its
// state when it dies; without one it keeps it, dead as a holder without
// one is (genDeadKept), and follows binding edits from then on.
func (p *PluginOps) owesRemoval() bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.strictInputs {
		if p.gen == genDiedTakingOver {
			p.moveLocked(genDeadKept)
		}
		return false
	}
	return p.oweRemovalLocked()
}

// A cleanup belongs to the owner. While attached it is guarded by the
// generation's mu. Only a successful removal can discharge it. A trap
// spares the standing MAP, SR Policy and publication sets.
type cleanupDebt uint8

const (
	cleanupNone cleanupDebt = iota
	cleanupSpare
	cleanupFull
)

// Take the debt before the first fallible adoption. An identified input
// drop in the incoming generation can still spare unaffected groups at
// endHandover. A predecessor's debt covers all of its groups.
func (m *Manager) takeCleanup(p, old *plugin) {
	debt := m.detachedCleanup[p.name]
	delete(m.detachedCleanup, p.name)
	if old != nil {
		old.ops.mu.Lock()
		debt = max(debt, old.ops.cleanup)
		old.ops.mu.Unlock()
	}
	if debt != cleanupNone {
		p.ops.mu.Lock()
		p.ops.cleanup, p.ops.removeAllGroups = max(p.ops.cleanup, debt), true
		p.ops.mu.Unlock()
	}
}

func (p *PluginOps) handoverCleanup() cleanupDebt {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.removeAllGroups {
		return cleanupNone
	}
	return p.cleanup
}

// handOver takes the owner over into p once its predecessor is retired:
// the old groups, or a prune of what p's grants no longer cover. A p that
// died while taking over gets no handover; one that dies while it runs
// dies as the holder once it is done. A cleanup an input failure left owed
// meanwhile runs once p holds the owner.
func (m *Manager) handOver(ctx context.Context, reg Registration, p, old *plugin, preserveInput bool) error {
	m.takeCleanup(p, old)
	if err := m.takeMaps(p); err != nil {
		return m.failPrune(ctx, reg, p, 0, err)
	}
	m.publications.take(p)
	if err := m.takePolicies(p); err != nil {
		return m.failPrune(ctx, reg, p, 0, err)
	}
	if !p.ops.beginHandover() {
		return m.diedTakingOver(ctx, reg, p)
	}
	err := m.takeOverOwnerState(ctx, reg, p, old, preserveInput)
	if debt := p.ops.handoverCleanup(); err == nil && debt != cleanupNone {
		err = m.flushPendingOwner(ctx, reg, p, debt)
	}
	if err == nil {
		if pruneErr := m.pruneMaps(p); pruneErr != nil {
			err = m.failPrune(ctx, reg, p, 0, pruneErr)
		}
	}
	m.endHandover(ctx, p)
	return err
}

// endHandover ends the handover into p and applies what it ends with.
func (m *Manager) endHandover(ctx context.Context, p *plugin) {
	if p.ops.endHandover() == deathOfHolder {
		m.afterHolderDeath(p)
	} else if p.ops.generation() == genHolds && p.ops.owesInputCleanup() {
		if err := p.ops.cleanupInput(); err != nil {
			m.logger.Warn("input cleanup pending", zap.String("plugin", p.name), zap.Error(err))
		}
	}
	m.reconcileOwedBindings(ctx, p)
}

// reconcileOwedBindings applies a binding edit that arrived while p did
// not follow bindings, once it does.
func (m *Manager) reconcileOwedBindings(ctx context.Context, p *plugin) {
	if !p.ops.edits.pending() {
		return
	}
	if _, err := p.ops.reconcileRouteEdits(ctx); err != nil {
		m.logger.Error("could not re-derive what a plugin advertises after a VRF binding changed",
			zap.String("plugin", p.name), zap.Error(err))
	}
}

// endRegistration ends a registration's window if the registration did
// not: only a panic leaves it open. The generation is then dead, never a
// holder half taken over. One still taking over dies as one that never
// held the owner: the predecessor, if the registration had not torn it
// down yet (unstopped), is torn down here, so nothing keeps writing
// outside the registry, and the removal the handover would have decided
// follows (rule 3e). One the handover ran into dies as the holder.
func (m *Manager) endRegistration(ctx context.Context, p, unstopped *plugin) {
	switch p.ops.generation() {
	case genTakingOver, genDiedTakingOver:
		m.markPluginDead(p)
		if unstopped != nil {
			m.teardown(ctx, unstopped)
		}
		m.finishDiedTakingOver(p)
	case genHandingOver, genDiedHandingOver:
		m.markPluginDead(p)
		m.endHandover(ctx, p)
	}
}

// diedTakingOver ends a registration whose new generation died while it
// took over. What the handover would have removed goes all the same: the
// whole owner's state with an input policy (finishDiedTakingOver), and
// without one what the new grants no longer cover, so that a narrowed
// registration is in force although its plugin is stopped. The
// registration is persisted, as a failed prune's is, so a restart restores
// the grants asked for, and it reports the stop; the caller commits its
// claims, which the stopped plugin holds. A removal that failed leaves the
// plugin recorded as unrestored until it is registered again or unregistered,
// even if a retry succeeds meanwhile. Kept as a holder, p also takes
// over what old declared to advertise, less what p may not, and a binding
// edit old or p left owed, as after a takeover.
func (m *Manager) diedTakingOver(ctx context.Context, reg Registration, p *plugin) error {
	m.finishDiedTakingOver(p)
	if p.ops.generation() == genDeadKept {
		if removed, err := p.ops.pruneOutOfScope(ctx, false, p.worker); err != nil {
			return m.failPrune(ctx, reg, p, removed, err)
		} else if removed > 0 {
			m.logger.Info("removed the state outside a stopped plugin's new capabilities or scope",
				zap.String("plugin", reg.Name), zap.Int("removed", removed))
		}
		if p.ops.headendSweeper != nil {
			m.settleRestartDecision(p)
		}
		m.reconcileOwedBindings(ctx, p)
	}
	if p.ops.generation() != genDeadRemoving {
		if err := m.pruneMaps(p); err != nil {
			return m.failPrune(ctx, reg, p, 0, err)
		}
	}
	if err := m.store.Save(reg); err != nil {
		m.logger.Error("could not persist the registration of a plugin that stopped before it took over",
			zap.String("plugin", reg.Name), zap.Error(err))
	}
	if p.ops.generation() == genDeadRemoving {
		// The removal failed and waits for its retry: the slots its
		// entries point at stay reserved, as a failed prune's do.
		m.recordStopped(reg, errors.New("the removal of the state of a plugin that stopped before it took over is pending"))
	} else {
		m.clearUnrestored(reg.Name)
	}
	return fmt.Errorf("cplane: plugin %q: %w; it failed before the previous instance's state was taken over",
		reg.Name, ErrStoppedBeforeTakeover)
}

// finishDiedTakingOver runs where the handover would have, once the
// predecessor is retired, for a generation that died while taking over.
// With an input policy it owes the removal of the owner's state, the
// predecessor's last writes included, which the host runs now and retries
// on the worker's timer. Without one, the predecessor's last outputs stay
// installed, as far as the handover leaves them, as a dead plugin's do,
// and the operator is told.
func (m *Manager) finishDiedTakingOver(p *plugin) {
	// It adopts no groups: what the source handoff kept for that goes.
	p.ops.groups.sources.adopt(nil)
	if p.ops.generation() != genDiedTakingOver {
		return
	}
	m.notifyPluginClaimsOffline(p.name)
	if p.ops.owesRemoval() {
		_ = p.ops.cleanupDead()
		return
	}
	m.logger.Error("a replacing control-plane plugin stopped before it took over; "+
		"the previous instance's outputs stay installed, as far as its grants cover them, "+
		"until the plugin is replaced or unregistered",
		zap.String("plugin", p.name))
}
