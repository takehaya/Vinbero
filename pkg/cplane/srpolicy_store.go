package cplane

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"go.uber.org/zap"
)

// The manager owns this index under applyMu. Only a handover or a completed
// unregister changes the set of owners, also under registerMu.
type policyBook struct {
	writer  SRPolicyWriter
	pool    int
	store   *Store
	syncDir func(string) error
	owners  map[string]*policyState
	ids     map[uint32]string
}

func (p *PluginOps) policyState() *policyState {
	if p.policies == nil {
		return nil
	}
	return p.policies.owners[p.policyName]
}

type policySnapshot struct {
	Distinguisher uint32
	Candidates    srSet
	// A restart during a hold can leave the union of the earlier and
	// current declarations. A smaller quota still invalidates that set.
	HoldQuota int `json:",omitempty"`
}

func (s *Store) policyPath(name string) string { return filepath.Join(s.dir, name+".srpolicy") }

func (p *PluginOps) savePoliciesLocked(s *policyState, snapshot srSet) error {
	store := p.policies.store
	if store == nil || (s.uncertain == nil && maps.EqualFunc(snapshot, s.saved, srCandidate.equal)) {
		return nil
	}
	snap := policySnapshot{Distinguisher: s.id, Candidates: snapshot}
	if q := p.quotas.MaxSRPolicyCandidates; q > 0 && len(snapshot) > q {
		snap.HoldQuota = q
	}
	body, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if err = replaceFile(store.policyPath(p.policyName), body); err != nil {
		return err
	}
	if err = p.policies.syncDir(store.dir); err != nil {
		// A rename is visible even if the directory sync failed. Keep
		// retrying even if a withdrawal restores the last confirmed set.
		// Track only the latest replacement, never a history of changes.
		if changed := s.unsavedKeys(snapshot); len(changed) != 0 {
			s.uncertain = changed
		}
		return err
	}
	s.uncertain = nil
	s.saved = maps.Clone(snapshot)
	return nil
}

func (p *PluginOps) loadPoliciesLocked(s *policyState, retain bool) error {
	store := p.policies.store
	if store == nil {
		return nil
	}
	raw, err := os.ReadFile(store.policyPath(p.policyName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var snap policySnapshot
	if err = json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	s.id = snap.Distinguisher
	s.saved = snap.Candidates
	if !retain {
		return nil
	}
	if q := p.quotas.MaxSRPolicyCandidates; len(s.saved) > maxPolicySnapshotKeys || (q >= 0 && len(s.saved) > q && (snap.HoldQuota <= 0 || snap.HoldQuota > q)) {
		return fmt.Errorf("stored set exceeds candidate quota %d", q)
	}
	for k, c := range s.saved {
		if !c.valid() || k != c.key() || !p.guard.scope.allowsCandidate(c) {
			return fmt.Errorf("invalid or ungranted stored candidate %q", k)
		}
	}
	s.held = maps.Clone(s.saved)
	return nil
}

func (b *policyBook) forget(name string) {
	if s := b.owners[name]; s != nil {
		delete(b.ids, s.id)
		delete(b.owners, name)
	}
}

func (p *PluginOps) newPolicyStateLocked(retain bool) *policyState {
	b := p.policies
	if b.owners == nil {
		b.owners = make(map[string]*policyState)
		b.ids = make(map[uint32]string)
		if b.pool == 0 {
			b.pool = 256
		}
	}
	s := &policyState{installed: make(srSet)}
	if err := p.loadPoliciesLocked(s, retain); err != nil {
		p.logger.Warn("skipping stored SR Policy candidates", zap.Error(err))
	}
	if s.id == 0 {
		s.id = crc32.ChecksumIEEE([]byte(p.policyName))
	}
	for s.id == 0 || b.ids[s.id] != "" {
		s.id++
	}
	b.ids[s.id] = p.policyName
	b.owners[p.policyName] = s
	return s
}

// Called after teardown, never while building the replacement. Keep the
// owner's accepted declaration across traps. Revocation also prunes
// deferred values, so a later widening cannot bring them back.
func (m *Manager) takePolicies(p *plugin) error {
	ops := p.ops
	granted := ops.caps.Has(wasm.CapSRPolicy)
	if !granted && m.policies.owners[p.name] == nil {
		return nil
	}
	retain := p.firstStart && m.awaitsRestartDecision()
	defer m.settleRestartDecision(p)
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if !granted {
		if err := ops.flushPoliciesLocked(); err != nil {
			return err
		}
		m.policies.forget(p.name)
		return nil
	}
	s := ops.policyState()
	if s == nil {
		s = ops.newPolicyStateLocked(retain)
	}
	outside := func(_ string, c srCandidate) bool { return !ops.guard.scope.allowsCandidate(c) }
	maps.DeleteFunc(s.declared, outside)
	maps.DeleteFunc(s.held, outside)
	ops.mu.Lock()
	ops.policySweeper = startSweeper(func() time.Time { return dueAt(ops.retryPolicies) })
	if len(s.declared) > 0 {
		if s.inherited.IsZero() {
			s.inherited = time.Now()
		}
		ops.policySweeper.wake()
	}
	if len(s.held) > 0 {
		ops.policyReplay = p.worker
		p.worker.trackLive.Store(true)
	}
	flushPolicies, allGroups := ops.cleanup == cleanupFull, ops.removeAllGroups
	ops.mu.Unlock()
	switch {
	case flushPolicies && allGroups:
		return nil // flushPendingOwner withdraws these before any retry
	case flushPolicies:
		// An identified drop defers group cleanup until after handover.
		// Still enforce the narrower grant before registration succeeds.
		_ = ops.flushPoliciesLocked()
	default:
		ops.reconcilePoliciesLocked(s)
	}
	for _, c := range s.installed {
		if !ops.guard.scope.allowsCandidate(c) {
			return fmt.Errorf("could not withdraw %s outside new scope", c.key())
		}
	}
	return nil
}
