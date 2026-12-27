package cplane

import (
	"fmt"
	"slices"
	"time"

	"go.uber.org/zap"
)

type mapBook struct {
	registry MapRegistry
	owners   map[string]*mapOwner
}

func (p *PluginOps) mapOwner() *mapOwner {
	if p.mapBook == nil {
		return nil
	}
	return p.mapBook.owners[p.policyName]
}

// registerMu serializes reservations. Never wait for the predecessor's
// applyMu while building the new guest.
func (m *Manager) bindMaps(r *Registration) (func(), error) {
	var fresh []string
	rollback := func() {
		for _, id := range fresh {
			if err := m.mapBook.registry.ReleaseMap(r.Name, id); err != nil {
				m.logger.Error("release unused map", zap.Error(err))
				m.mu.Lock()
				running := m.plugins[r.Name] != nil
				m.mu.Unlock()
				if !running && !m.isUnrestored(r.Name) {
					m.recordUnrestored(Registration{Name: r.Name, Scope: mapScope(m.mapBook.registry.OwnerMaps(r.Name))}, err)
				}
			}
		}
	}
	if len(r.Scope.Maps) == 0 {
		return rollback, nil
	}
	r.mapHandles = map[string]PluginMap{}
	for _, id := range r.Scope.Maps {
		h, acquired, err := m.mapBook.registry.BindMap(r.Name, id)
		if err != nil {
			rollback()
			return nil, err
		}
		r.mapHandles[id] = h
		if acquired {
			fresh = append(fresh, id)
		}
	}
	return rollback, nil
}

// Recover pins even for a registration that failed to restore. The name,
// not a running guest, owns the tables until cleanup succeeds.
func (b *mapBook) adopt(name string, ids []string, retain bool) (*mapOwner, error) {
	if b.owners == nil {
		b.owners = map[string]*mapOwner{}
	}
	s := b.owners[name]
	if s == nil {
		order, err := b.registry.LoadMapOrder(name)
		if err != nil {
			return nil, err
		}
		s = &mapOwner{tables: map[string]*mapState{}, saved: order}
		b.owners[name] = s
	}
	if len(s.saved.Names) > 0 {
		// A crash or a narrower grant can leave only some bindings.
		var first []string
		for _, id := range s.saved.Names {
			if slices.Contains(ids, id) {
				first = append(first, id)
			}
		}
		ids = append(first, ids...)
	}
	for _, id := range ids {
		if s.tables[id] != nil {
			continue
		}
		h, _, err := b.registry.BindMap(name, id)
		if err != nil {
			return nil, err
		}
		live, err := h.Snapshot()
		if err != nil {
			return nil, err
		}
		row := &mapState{table: h, current: live}
		if retain {
			row.held = live
		}
		s.tables[id] = row
		s.order = append(s.order, id)
	}
	return s, nil
}

func (b *mapBook) release(name string, keep map[string]PluginMap) error {
	s := b.owners[name]
	if s == nil {
		return nil
	}
	for i := len(s.order) - 1; i >= 0; i-- {
		id := s.order[i]
		if keep[id] != nil {
			continue
		}
		if err := b.registry.ReleaseMap(name, id); err != nil {
			return err
		}
		delete(s.tables, id)
		s.order = slices.Delete(s.order, i, i+1)
	}
	if len(s.order) == 0 {
		if err := b.registry.SaveMapOrder(name, MapOrder{}); err != nil {
			return err
		}
		delete(b.owners, name)
	}
	return nil
}

func (m *Manager) takeMaps(p *plugin) error {
	b, ops := &m.mapBook, p.ops
	// The registry also holds pins left by an upgrade whose rollback
	// failed, even when neither running registration has a map grant.
	if b.registry == nil {
		return nil
	}
	ids := b.registry.OwnerMaps(p.name)
	if len(ids) == 0 {
		return nil
	}
	// The registration may already have started when reading a pin
	// failed. A retry is still the first adoption of the map contents.
	previous := b.owners[p.name]
	first := previous == nil || !previous.adopted
	retain := first && m.awaitsRestartDecision()
	defer m.settleRestartDecision(p)
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	s, err := b.adopt(p.name, append(slices.Clone(p.reg.Scope.Maps), ids...), retain)
	if err != nil {
		return err
	}
	held := 0
	for id, t := range s.tables {
		if ops.mapHandles[id] == nil {
			continue
		}
		// Without a restart hold, let the first declaration replace the
		// pinned entries immediately. Until then bound silence as on upgrade.
		if first && !retain {
			t.declared = t.current
		}
		if len(t.declared) > 0 && t.inherited.IsZero() {
			t.inherited = time.Now()
		}
		held += len(t.held)
	}
	if q := ops.quotas.MaxMapEntries; retain && q >= 0 && held > q && (s.saved.Quota <= 0 || s.saved.Quota > q) {
		for _, t := range s.tables {
			t.held, t.clean = nil, false
		}
		held = 0
		s.reducing = true
	}
	s.adopted = true
	if len(ops.mapHandles) == 0 {
		return nil
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if held > 0 {
		ops.mapReplay = p.worker
		p.worker.trackLive.Store(true)
	}
	ops.mapSweeper = startSweeper(ops.sweepMaps)
	ops.mapSweeper.wake()
	return nil
}

// Only revoke a binding once the old forwarding entries have been
// pruned. On failure the old map and its owner stay available for retry.
func (m *Manager) pruneMaps(p *plugin) error {
	if m.mapBook.owners[p.name] == nil {
		return nil
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	ops := p.ops
	s := ops.mapOwner()
	ops.mu.Lock()
	clearing := ops.cleanup == cleanupFull
	ops.mu.Unlock()
	for id, t := range s.tables {
		if ops.mapHandles[id] == nil {
			t.declared, t.held, t.clean = nil, nil, false
		} else if clearing {
			// Leave surviving bindings to flushMapsLocked after dispatch.
			t.clean = true
		}
	}
	if err := ops.reconcileMapsLocked(s); err != nil && len(s.tables) != len(ops.mapHandles) {
		return err
	}
	return m.mapBook.release(p.name, ops.mapHandles)
}

func (p *PluginOps) sweepMaps() time.Time {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	s := p.mapOwner()
	if s == nil {
		return time.Time{}
	}
	p.mu.Lock()
	state, gen := p.restoredState, p.gen
	clearing := p.cleanup == cleanupFull
	p.mu.Unlock()
	if clearing {
		// The input cleanup retries the removal after dispatch is gone.
		return time.Time{}
	}
	if !gen.followsBindings() {
		switch gen {
		case genTakingOver, genHandingOver, genDiedTakingOver, genDiedHandingOver:
			return time.Now().Add(restoredRetryEvery)
		}
		return time.Time{}
	}
	now := time.Now()
	var next time.Time
	due := func(at time.Time) bool {
		if !at.After(now) {
			return true
		}
		if next.IsZero() || at.Before(next) {
			next = at
		}
		return false
	}
	grace := restoredHoldAfterDecision
	if p.restoredHoldOverride > 0 {
		grace = p.restoredHoldOverride
	}
	changed := false
	for _, t := range s.tables {
		if !t.inherited.IsZero() && due(t.inherited.Add(p.restoredHold())) {
			t.inherited = time.Time{}
			t.declared, t.clean = nil, false
			changed = true
		}
		if len(t.held) > 0 && state.decided && due(state.at.Add(grace)) {
			t.held, t.clean = nil, false
			changed = true
		}
	}
	if changed || !s.retry.IsZero() && due(s.retry) {
		_ = p.reconcileMapsLocked(s)
	}
	return next
}

func (m *Manager) releaseMaps(name string) error {
	if m.mapBook.registry == nil {
		return nil
	}
	if m.mapBook.owners[name] != nil {
		m.applyMu.Lock()
		err := m.mapBook.release(name, nil)
		m.applyMu.Unlock()
		if err != nil {
			return fmt.Errorf("release controller maps: %w", err)
		}
	}
	// An upgrade that failed before handover may have failed to undo
	// a new reservation. No guest has written through that binding.
	for _, id := range m.mapBook.registry.OwnerMaps(name) {
		if err := m.mapBook.registry.ReleaseMap(name, id); err != nil {
			return fmt.Errorf("release unused map: %w", err)
		}
	}
	return nil
}
