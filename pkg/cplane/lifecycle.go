package cplane

import (
	"context"

	"go.uber.org/zap"
)

// generationState is where one generation of a plugin (one *plugin, one
// PluginOps, one worker) stands in its registration. It is guarded by
// Manager.mu and changed only through moveLocked.
//
// A registration makes its new generation current before it has retired
// the one it replaces: events route to the new one while the old one may
// still be inside its last call. Only one of them may write the owner's
// state, so the new one holds the owner only once the registration has
// taken over or pruned what the old one left (its handover). Until then it
// starts no snapshot, and a death is handled for what it is: a generation
// that never held the owner removes nothing while its predecessor may still
// write.
type generationState uint8

const (
	// genHolds: the generation holds the owner. It runs, or, when dead,
	// owes the removal of the owner's state if it has an input policy.
	genHolds generationState = iota
	// genTakingOver: current, but its predecessor may still write. It
	// publishes nothing and writes nothing of the owner's.
	genTakingOver
	// genHandingOver: the registration is taking the owner over into it.
	genHandingOver
	// genDiedTakingOver: it died while taking over. Its ops are fenced; it
	// removes nothing until the registration, once the predecessor is
	// retired, decides instead of a handover.
	genDiedTakingOver
	// genDiedHandingOver: it died while the handover ran into it. The
	// handover finishes, and it then dies as the owner's holder.
	genDiedHandingOver
	// genRemovalFailed: an unregistration could not remove its state. It
	// is back in the registry, stopped, for the operator to retry.
	genRemovalFailed
)

var generationMoves = map[generationState][]generationState{
	genHolds:           {genTakingOver, genRemovalFailed},
	genTakingOver:      {genHandingOver, genDiedTakingOver, genHolds},
	genHandingOver:     {genHolds, genDiedHandingOver},
	genDiedTakingOver:  {genHolds},
	genDiedHandingOver: {genHolds},
}

// moveLocked moves p to state to and reports whether that move is one a
// generation may make. A move it may not make changes nothing. The caller
// holds m.mu.
func (p *plugin) moveLocked(to generationState) bool {
	for _, next := range generationMoves[p.state] {
		if next == to {
			p.state = to
			return true
		}
	}
	return false
}

// beginHandover starts the registration's handover into p, unless p died
// while taking over: then it reports false, and the registration removes
// or keeps the owner's state as for a dead plugin instead.
func (m *Manager) beginHandover(p *plugin) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return p.moveLocked(genHandingOver)
}

// endHandover makes p the owner's holder once the handover into it is done,
// and reports whether it died meanwhile, in which case it now dies as the
// holder.
func (m *Manager) endHandover(p *plugin) (died bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	died = p.state == genDiedHandingOver
	p.moveLocked(genHolds)
	return died
}

// handOver takes the owner over into p once its predecessor is retired:
// the old groups, or a prune of what p's grants no longer cover. A p that
// died while taking over gets no handover; one that dies while it runs
// dies as the holder once it is done.
func (m *Manager) handOver(ctx context.Context, reg Registration, p, old *plugin, preserveInput bool) error {
	if !m.beginHandover(p) {
		m.finishDiedTakingOver(p)
		return nil
	}
	err := m.takeOverOwnerState(ctx, reg, p, old, preserveInput)
	if m.endHandover(p) && err == nil {
		m.markPluginDead(p)
	}
	return err
}

// endRegistrationLocked ends a registration's window on any exit, so that
// no generation is left publishing nothing for ever, and reports a death
// the handover recorded but did not get to apply (it panicked), which the
// caller then applies. The caller holds m.mu.
func (p *plugin) endRegistrationLocked() (died bool) {
	died = p.state == genDiedHandingOver
	if p.state != genHolds && p.state != genDiedTakingOver && p.state != genRemovalFailed {
		p.moveLocked(genHolds)
	}
	return died
}

// diesTakingOver handles the death of a generation that does not hold the
// owner yet, and reports whether it did. One taking over is fenced at once
// and removes nothing: its predecessor may still write. One the handover is
// running into dies once the handover is done.
func (m *Manager) diesTakingOver(p *plugin) bool {
	m.mu.Lock()
	switch p.state {
	case genTakingOver:
		p.moveLocked(genDiedTakingOver)
	case genHandingOver:
		p.moveLocked(genDiedHandingOver)
		m.mu.Unlock()
		return true
	default:
		m.mu.Unlock()
		return false
	}
	m.mu.Unlock()
	p.ops.fenceTakingOver()
	m.mu.Lock()
	p.dead = true
	m.mu.Unlock()
	return true
}

// finishDiedTakingOver runs where the handover would have, once the
// predecessor is retired, for a generation that died while taking over.
// With an input policy it owes the removal of the owner's state, the
// predecessor's last writes included, which the host runs now and retries
// on the worker's timer. Without one, the predecessor's last outputs stay
// installed, as a dead plugin's do, and the operator is told.
func (m *Manager) finishDiedTakingOver(p *plugin) {
	m.mu.Lock()
	p.moveLocked(genHolds)
	m.mu.Unlock()
	m.notifyPluginClaimsOffline(p.name)
	if p.reg.Input != nil {
		p.ops.oweDeadRemoval()
		_ = p.ops.cleanupDead()
		return
	}
	m.logger.Error("a replacing control-plane plugin stopped before it took over; "+
		"the previous instance's outputs stay installed, no longer updated, "+
		"until the plugin is replaced or unregistered",
		zap.String("plugin", p.name))
}
