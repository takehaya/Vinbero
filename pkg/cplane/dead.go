package cplane

import "go.uber.org/zap"

// A plugin with an input policy that the host stops (markPluginDead) leaves
// nothing behind. Its forwarding follows an input nobody reads any more, so
// what it holds would go stale with the network, and no plugin is left to
// correct it. At the mark its ops are retired, as at a handoff, so nothing
// the stopped instance declared or is still declaring is applied; then the
// host removes everything the owner holds, the way an input loss does
// (cleanupInput), and retries on the worker's timer until that succeeded.
// A registration or an unregistration under the name takes the owner over:
// it retires the ops again, which ends this cleanup, and flushes.
//
// Nothing of this is persisted. A daemon that stops while the cleanup is
// pending restores the registration at its next start, and that
// registration, strict like every input-policy one, flushes the owner
// before the plugin's replay.

// fenceDead retires the ops of a plugin with an input policy that was
// marked dead and makes the removal of its owner's state theirs. A plugin
// without an input policy is left as it is: its state stays for
// inspection, and follows binding edits as before.
func (p *PluginOps) fenceDead() {
	if !p.strictInputs {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.retired {
		return // already handed over
	}
	p.retireLocked()
	p.deadCleanup = true
}

// fenceTakingOver retires the ops of a generation that died before it
// held the owner, whatever its input policy: it never held the owner, so
// there is nothing of its own to keep writable for inspection, and its
// predecessor's state must not be written through it. It owes no removal
// yet (oweDeadRemoval).
func (p *PluginOps) fenceTakingOver() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.retired {
		p.retireLocked()
	}
}

// oweDeadRemoval makes the removal of the owner's state this generation's,
// once a generation that died before it held the owner is all there is of
// the plugin: its predecessor is retired. Only a plugin with an input
// policy removes its state when it dies.
func (p *PluginOps) oweDeadRemoval() {
	if !p.strictInputs {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deadCleanup = true
}

// cleanupDead removes what a dead plugin's owner holds, if that is still
// owed. A failure is logged once and shown as cleanup pending until a
// retry succeeds.
func (p *PluginOps) cleanupDead() error {
	p.mu.Lock()
	owed := p.deadCleanup
	p.mu.Unlock()
	if !owed {
		return nil
	}
	if err := p.cleanupInput(); err != nil {
		p.mu.Lock()
		said := p.deadCleanupFailed
		p.deadCleanupFailed = true
		p.mu.Unlock()
		if !said {
			p.logger.Error("could not remove the state of a stopped plugin; retrying until it succeeds",
				zap.Error(err))
		}
		return err
	}
	p.finishDeadCleanup()
	return nil
}

// finishDeadCleanup runs once the removal fully succeeded, as Flush ends
// the groups states only when it succeeded. What the output state said
// about the stopped instance's groups no longer applies, and the owner's
// leases go with its state, as in Flush.
func (p *PluginOps) finishDeadCleanup() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	if !p.deadCleanup {
		p.mu.Unlock()
		return // taken over meanwhile; the new owner flushes
	}
	p.deadCleanup = false
	p.clearGroupsLocked()
	p.endGroupStateLocked()
	p.outputFailure = ""
	p.mu.Unlock()
	if p.leases != nil {
		p.leases.ReleaseOwner(p.owner)
	}
	p.logger.Info("removed the state of a stopped plugin")
}

// deadStateFate is what happens to a stopped plugin's state, for the log
// line that reports it stopped.
func deadStateFate(reg Registration) string {
	if reg.Input != nil {
		return "the host removes its data-plane state"
	}
	return "its data-plane state is left in place for inspection"
}
