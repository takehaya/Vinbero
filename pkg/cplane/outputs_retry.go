package cplane

import (
	"github.com/takehaya/vinbero/pkg/bpf"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// Save only work a successor can retry against its own scope. A GROUPS
// declaration depends on the original source handles and is replayed instead.
// Called with applyMu and mu held, before the retirement fence.
func (p *PluginOps) saveRetiredSetsLocked() {
	for _, kind := range []v1.PluginApplyKind{v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION} {
		for _, t := range []*applyTxn{p.pending[kind], p.retrying[kind]} {
			if t == nil || t.seq < p.lastDesired[kind] || t.seq <= p.lastApplied[kind] || t.seq < p.clearOrder.Load() {
				continue
			}
			if p.retiredSets == nil {
				p.retiredSets = map[v1.PluginApplyKind]*applyTxn{}
			}
			p.retiredSets[kind] = t
			break
		}
	}
}

func inheritedSet(t *applyTxn, now time.Time) *applyTxn {
	copy := *t
	if copy.inherited.IsZero() {
		copy.inherited = now
	}
	return &copy
}

// A retry keeps its original order and deadline, even across a second
// registration. A staged declaration will receive a later order at Publish.
// The caller holds applyMu and the old instance has retired.
func (p *PluginOps) inheritWorkLocked(old *PluginOps, now time.Time) {
	if p.forward != nil {
		p.forward.txn = inheritedSet(p.forward.txn, now)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for kind, held := range old.retiredSets {
		t := inheritedSet(held, now)
		if p.inheritedExpired(t) || p.lastDesired[kind] > t.seq {
			continue
		}
		if p.pending == nil {
			p.pending = map[v1.PluginApplyKind]*applyTxn{}
		}
		t.inputEpoch = p.inputEpoch
		p.pending[kind] = t
		if p.inheritedRetry.IsZero() || t.inherited.Before(p.inheritedRetry) {
			p.inheritedRetry = t.inherited
		}
	}
	for _, t := range p.staged {
		delete(p.pending, t.kind)
	}
}

// The new replay supersedes this instance's refusals. Only inherited
// ones have an independent lifetime. Called with applyMu and mu held.
func (p *PluginOps) resetReplayQueueLocked() {
	for k, t := range p.pending {
		if t.inherited.IsZero() {
			delete(p.pending, k)
			continue
		}
		next := *t
		next.inputEpoch = p.inputEpoch
		p.pending[k] = &next
	}
}

func (p *PluginOps) inheritedExpired(t *applyTxn) bool {
	return !t.inherited.IsZero() && !time.Now().Before(t.inherited.Add(p.restoredHold()))
}

func (p *PluginOps) inheritedGoal() bool {
	return p.forward != nil && !p.forward.txn.inherited.IsZero()
}

// An accepted set ends every old route hold, even if BGP refused an
// update. A predecessor's retry cannot confirm anything for its successor.
func (p *PluginOps) routeHoldsForLocked(t *applyTxn) {
	p.keptRoutes = nil
	if t.inherited.IsZero() {
		return
	}
	p.keptRoutes = outputHolds[string]{}
	// Omitted routes may still be on the wire if a withdrawal fails.
	if p.advertise != nil {
		for _, r := range p.advertise.LiveRoutes(p.owner) {
			p.keptRoutes[r.holdKey()] = t.inherited
		}
	}
	for _, r := range p.advertiseDecl {
		p.keptRoutes[r.holdKey()] = t.inherited
	}
}

// Stop inherited work before looking for declarations that protect entries.
// A successful retry may have written new keys since takeover, including
// partial writes missing from the group record. The full apply after an
// uncertain write also removes those. Always retry a failed cleanup.
func (p *PluginOps) expireWorkLocked(b *keptBounds) error {
	if !p.inheritedRetry.IsZero() && b.passed(p.inheritedRetry) {
		p.mu.Lock()
		p.inheritedRetry = time.Time{}
		for k, t := range p.pending {
			if t.inherited.IsZero() {
				continue
			}
			if b.passed(t.inherited) {
				delete(p.pending, k)
				continue
			}
			if p.inheritedRetry.IsZero() || t.inherited.Before(p.inheritedRetry) {
				p.inheritedRetry = t.inherited
			}
		}
		p.mu.Unlock()
	}
	if !p.inheritedGoal() || !b.passed(p.forward.txn.inherited) {
		return nil
	}
	p.forwardPending.Store(false)
	since := p.forward.txn.inherited
	// Include writes that reached the maps after takeover. Expire them
	// through the same per-entry match checks as the original inventory.
	if g := p.groups.groups[""]; g != nil {
		p.groups.install("", nil)
		for o, e := range g.headends {
			p.groups.install(restoredKey(o), &outputGroup{headends: map[headendOutput]bpf.HeadendEntry{o: e}, keptGroup: keptGroup{v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, since}})
		}
	}
	if p.groups.unsure && p.groups.unsureCompositionSeq == p.forward.txn.seq {
		if err := p.applyHeadendGroups(nil); err != nil {
			return err
		}
	}
	if p.forward.desired.serviceCount > 0 {
		if p.keptServices == nil {
			p.keptServices = outputHolds[serviceOutput]{}
		}
		err := p.services.selectServices(p.owner, compositionDesired{}, func(k serviceOutput, _ bool) bool {
			if _, ok := p.keptServices[k]; !ok {
				p.keptServices[k] = since
			}
			return true
		}, false)
		if err != nil {
			return err
		}
		p.serviceEntries = -1
	}
	p.forward = nil
	return nil
}

func (p *PluginOps) forwardSince(now time.Time) time.Time {
	if p.inheritedGoal() {
		return p.forward.txn.inherited
	}
	return now
}

// A retry may have installed or partly written the inherited composition.
// Only a declaration from this generation can start a fresh hold.
func (p *PluginOps) groupDeadlinesLocked(now time.Time) func(headendOutput) keptGroup {
	base := p.groups.keptBy(p.unrecordedEndedBy(), now)
	if !p.inheritedGoal() {
		return base
	}
	since := p.forwardSince(now)
	return func(o headendOutput) keptGroup {
		if key, ok := p.groups.byOutput[o]; key == "" && (ok || p.groups.unsureCompositionSeq == p.forward.txn.seq) {
			return keptGroup{v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, since}
		}
		return base(o)
	}
}
