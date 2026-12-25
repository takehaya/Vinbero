package apply

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"go.uber.org/zap"
)

// SRPolicyIDStore persists {color, endpoint} -> policy_id mappings across
// daemon restarts (satisfied by *netresource.ResourceManager).
type SRPolicyIDStore interface {
	SRPolicyIDs() map[string]uint32
	SaveSRPolicyIDs(map[string]uint32) error
}

// srPolicyInventory lists every policy_id currently present in sr_policy_map.
// *bpf.MapOperations satisfies it.
type srPolicyInventory interface {
	ListSRPolicyIDs() ([]uint32, error)
}

func formatPolicyKey(k policyKey) string {
	return strconv.FormatUint(uint64(k.color), 10) + "/" + k.endpoint.Unmap().String()
}

func parsePolicyKey(s string) (policyKey, bool) {
	colorStr, epStr, ok := strings.Cut(s, "/")
	if !ok {
		return policyKey{}, false
	}
	color, err := strconv.ParseUint(colorStr, 10, 32)
	if err != nil {
		return policyKey{}, false
	}
	ep, err := netip.ParseAddr(epStr)
	if err != nil {
		return policyKey{}, false
	}
	ep = ep.Unmap()
	if !ep.Is6() {
		return policyKey{}, false
	}
	return policyKey{color: uint32(color), endpoint: ep}, true
}

// srPolicyPersister asynchronously persists sr_policy_ids snapshots on a
// dedicated background worker via a 1-slot buffered notification channel so
// BGP receive callbacks never acquire ResourceManager.mu synchronously.
type srPolicyPersister struct {
	store    SRPolicyIDStore
	snapshot func() map[string]uint32
	logger   *zap.Logger
	notify   chan struct{}
	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

func newSRPolicyPersister(store SRPolicyIDStore, snapshot func() map[string]uint32, logger *zap.Logger) *srPolicyPersister {
	p := &srPolicyPersister{
		store:    store,
		snapshot: snapshot,
		logger:   logger,
		notify:   make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	go p.run()
	return p
}

func (p *srPolicyPersister) trigger() {
	if p == nil {
		return
	}
	select {
	case p.notify <- struct{}{}:
	default:
	}
}

func (p *srPolicyPersister) run() {
	defer close(p.doneCh)
	for {
		select {
		case <-p.notify:
			p.flush()
		case <-p.stopCh:
			p.flush()
			return
		}
	}
}

func (p *srPolicyPersister) flush() {
	snap := p.snapshot()
	if err := p.store.SaveSRPolicyIDs(snap); err != nil {
		p.logger.Warn("persist SR Policy IDs", zap.Error(err))
	}
}

func (p *srPolicyPersister) stop() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	<-p.doneCh
}

// initGracefulRestart loads persisted {color, endpoint} -> policy_id mappings
// (when retain is true), inventories surviving sr_policy_map IDs, raises nextID
// above every surviving/saved ID, and starts the async persistence worker when
// store is non-nil. Runs once in NewApplier before any route arrives.
func (t *srPolicyTable) initGracefulRestart(store SRPolicyIDStore, retain bool) {
	t.mu.Lock()
	if retain {
		t.retaining = true
		t.retainedIDs = make(map[policyKey]uint32)
		t.retainedMapIDs = make(map[uint32]struct{})
		t.loadSavedIDsLocked(store)
		t.inventoryRetainedMapIDsLocked()
		t.logger.Info("graceful restart: retaining SR Policy IDs until sweep",
			zap.Int("saved_ids", len(t.retainedIDs)),
			zap.Int("map_ids", len(t.retainedMapIDs)),
			zap.Uint32("next_id", t.nextID))
	}
	if store != nil && t.persister == nil {
		t.persister = newSRPolicyPersister(store, t.snapshotIDs, t.logger)
	}
	t.mu.Unlock()
}

func (t *srPolicyTable) loadSavedIDsLocked(store SRPolicyIDStore) {
	if store == nil {
		return
	}
	usedIDs := make(map[uint32]struct{})
	for rawKey, id := range store.SRPolicyIDs() {
		if id == 0 {
			continue
		}
		if _, dup := usedIDs[id]; dup {
			t.logger.Warn("graceful restart: duplicate saved SR Policy ID ignored",
				zap.String("key", rawKey), zap.Uint32("policy_id", id))
			continue
		}
		k, ok := parsePolicyKey(rawKey)
		if !ok {
			t.logger.Warn("graceful restart: invalid saved SR Policy key ignored",
				zap.String("key", rawKey))
			continue
		}
		usedIDs[id] = struct{}{}
		t.retainedIDs[k] = id
		if id > t.nextID {
			t.nextID = id
		}
	}
}

func (t *srPolicyTable) inventoryRetainedMapIDsLocked() {
	inv, ok := t.mapOps.(srPolicyInventory)
	if !ok {
		return
	}
	ids, err := inv.ListSRPolicyIDs()
	if err != nil {
		t.logger.Warn("graceful restart: list sr_policy_map IDs; unreferenced entries may remain", zap.Error(err))
		return
	}
	for _, id := range ids {
		if id == 0 {
			continue
		}
		t.retainedMapIDs[id] = struct{}{}
		if id > t.nextID {
			t.nextID = id
		}
	}
}

func (t *srPolicyTable) markDirty() {
	if t.persister != nil {
		t.persister.trigger()
	}
}

func (t *srPolicyTable) snapshotIDs() map[string]uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]uint32, len(t.byKey)+len(t.retainedIDs))
	for k, id := range t.retainedIDs {
		if id != 0 {
			out[formatPolicyKey(k)] = id
		}
	}
	for k, st := range t.byKey {
		if st.id != 0 {
			out[formatPolicyKey(k)] = st.id
		}
	}
	return out
}

func (t *srPolicyTable) close() {
	t.mu.Lock()
	p := t.persister
	t.persister = nil
	t.mu.Unlock()
	p.stop()
}

// sweepRetained ends SR Policy retention, garbage-collects unreferenced empty
// states, and deletes every earlier-run sr_policy_map entry no active policy
// uses. Must only be called AFTER all earlier-run VPN triggers and groups are
// gone so no surviving headend trigger still points at a deleted policy_id.
func (t *srPolicyTable) sweepRetained() (removed, failed int, errs []error) {
	t.mu.Lock()
	if !t.retaining && len(t.retainedMapIDs) == 0 && len(t.retainedIDs) == 0 {
		t.mu.Unlock()
		return 0, 0, nil
	}
	t.retaining = false
	for _, id := range t.retainedIDs {
		if id != 0 {
			t.retainedMapIDs[id] = struct{}{}
		}
	}
	clear(t.retainedIDs)

	keyByID := make(map[uint32]policyKey, len(t.byKey))
	for k, st := range t.byKey {
		if st.id != 0 {
			keyByID[st.id] = k
		}
	}
	for id := range t.retainedMapIDs {
		k, adopted := keyByID[id]
		if adopted && t.byKey[k].installed != nil {
			delete(t.retainedMapIDs, id)
			continue
		}
		if err := t.mapOps.DeleteSRPolicy(id); err != nil {
			t.logger.Error("graceful restart: delete stale sr_policy_map entry",
				zap.Uint32("policy_id", id), zap.Error(err))
			failed++
			errs = append(errs, fmt.Errorf("SR Policy %d: %w", id, err))
			continue
		}
		delete(t.retainedMapIDs, id)
		t.freed = true
		removed++
	}

	// Reap policies that stayed alive only because t.retaining was true,
	// skipping any whose stale map entry failed to delete above so its id
	// is never recycled before DeleteSRPolicy succeeds.
	for k, st := range t.byKey {
		if _, pending := t.retainedMapIDs[st.id]; pending {
			continue
		}
		t.gc(k, st)
	}
	p := t.persister
	t.mu.Unlock()
	p.trigger()
	return removed, failed, errs
}

// notifyRoomFreedIfWaiting fires the room-freed hook when an entry was
// removed outside the tracked pass (by SweepRetained) while a key waits for a
// write or a removal that failed. Must be called without t.mu held.
func (t *srPolicyTable) notifyRoomFreedIfWaiting() {
	t.mu.Lock()
	freed := t.takeRoomFreedLocked()
	t.mu.Unlock()
	t.notifyRoomFreed(freed)
}

func (t *srPolicyTable) hasPendingSweep() bool {
	t.mu.Lock()
	pending := t.retaining || len(t.retainedMapIDs) > 0 || len(t.retainedIDs) > 0
	t.mu.Unlock()
	return pending
}
