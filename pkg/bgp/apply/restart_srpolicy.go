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

// srPolicyRefInventory adds the policy_ids the headend triggers and ECMP
// paths refer to. *bpf.MapOperations satisfies it.
type srPolicyRefInventory interface {
	srPolicyInventory
	ReferencedSRPolicyIDs() (map[uint32]struct{}, error)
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
		t.earlierMaxID = t.nextID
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

// removeEarlierRun removes, on a start without graceful restart, the
// sr_policy_map entries an earlier run left. Their policy ids were numbered
// in memory and no {color, endpoint} of this run gets them back (allocation
// resumes above them), so with pinned maps each restart would otherwise leave
// one entry per policy until the map is full. It runs in NewApplier after the
// boot purge removed the earlier run's triggers and the applier removed its
// ECMP groups, before any route arrives. An entry a headend trigger or an
// ECMP path still refers to is in use and stays. A removal that fails is
// retried by the tracked pass (sweepRetained, through retainedMapIDs), and so
// is the whole removal when the maps could not be read (retryEarlierRun).
func (t *srPolicyTable) removeEarlierRun() {
	if _, ok := t.mapOps.(srPolicyRefInventory); !ok {
		return
	}
	read, failed := t.removeEarlierEntries()
	if !read {
		t.mu.Lock()
		t.earlierPending = true
		t.mu.Unlock()
	}
	t.notifyWriteFailed(!read || failed > 0)
}

// retryEarlierRun runs removeEarlierEntries again from the tracked pass while
// the maps could not be read for it. It reports 1 while they still cannot,
// and otherwise the removals that failed: the sweep that retries them
// (through retainedMapIDs) has already run in this pass, so the pass must
// count them to be asked for again.
func (t *srPolicyTable) retryEarlierRun() int {
	t.mu.Lock()
	pending := t.earlierPending
	t.mu.Unlock()
	if !pending {
		return 0
	}
	read, failed := t.removeEarlierEntries()
	if !read {
		return 1
	}
	t.mu.Lock()
	t.earlierPending = false
	t.mu.Unlock()
	return failed
}

// removeEarlierEntries deletes every sr_policy_map entry that no policy of
// this run owns and no headend trigger or ECMP path refers to. A reference
// written after the references were read is to a policy of this run (it took
// its id under t.mu), so it is owned. It reports whether the maps could be
// read, and how many removals failed.
func (t *srPolicyTable) removeEarlierEntries() (read bool, failed int) {
	inv := t.mapOps.(srPolicyRefInventory)
	ids, err := inv.ListSRPolicyIDs()
	if err != nil {
		t.logger.Warn("list sr_policy_map entries of the earlier run; retrying", zap.Error(err))
		return false, 0
	}
	refs, err := inv.ReferencedSRPolicyIDs()
	t.mu.Lock()
	if err != nil {
		// What is in use is unknown: remove nothing, and allocate above
		// what is there.
		t.raiseNextIDLocked(ids, nil)
		t.mu.Unlock()
		t.logger.Warn("list the SR Policy ids headend entries refer to; earlier sr_policy_map entries stay, retrying", zap.Error(err))
		return false, 0
	}
	// Allocation stays above every id found, removed or not, also when
	// reading the highest id in use failed in newSRPolicyTable.
	t.raiseNextIDLocked(ids, refs)
	removed, kept, failed := t.removeUnreferencedLocked(ids, refs)
	t.mu.Unlock()
	if removed+kept+failed > 0 {
		t.logger.Info("removed sr_policy_map entries of the earlier run",
			zap.Int("removed", removed), zap.Int("in_use", kept), zap.Int("failed", failed))
	}
	return true, failed
}

// raiseNextIDLocked makes the allocator hand out ids above every id in ids
// and refs. Caller holds t.mu.
func (t *srPolicyTable) raiseNextIDLocked(ids []uint32, refs map[uint32]struct{}) {
	for _, id := range ids {
		t.nextID = max(t.nextID, id)
	}
	for id := range refs {
		t.nextID = max(t.nextID, id)
	}
}

// removeUnreferencedLocked deletes the ids that no policy of this run owns
// and refs does not hold, and keeps the ones whose delete failed for the
// retry. Caller holds t.mu.
func (t *srPolicyTable) removeUnreferencedLocked(ids []uint32, refs map[uint32]struct{}) (removed, kept, failed int) {
	owned := make(map[uint32]struct{}, len(t.byKey))
	for _, st := range t.byKey {
		owned[st.id] = struct{}{}
	}
	for _, id := range ids {
		if _, mine := owned[id]; mine || id == 0 {
			continue
		}
		if _, used := refs[id]; used {
			kept++
			continue
		}
		if err := t.mapOps.DeleteSRPolicy(id); err != nil {
			t.logEarlierFailureLocked(id, "delete sr_policy_map entry of the earlier run", err)
			if t.retainedMapIDs == nil {
				t.retainedMapIDs = make(map[uint32]struct{})
			}
			t.retainedMapIDs[id] = struct{}{}
			failed++
			continue
		}
		removed++
	}
	return removed, kept, failed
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
// uses, except the ids in keep. Called with a nil keep only once all
// earlier-run VPN triggers and groups are gone, so that no surviving headend
// trigger still points at a deleted policy_id. While some remain, keep holds
// the ids the data plane still refers to: those stay, with their ids (kept),
// until a sweep with a nil keep.
func (t *srPolicyTable) sweepRetained(keep map[uint32]struct{}) (removed, failed int, errs []error) {
	t.mu.Lock()
	if !t.retaining && len(t.retainedMapIDs) == 0 && len(t.retainedIDs) == 0 && len(t.kept) == 0 {
		t.mu.Unlock()
		return 0, 0, nil
	}
	t.retaining = false
	t.keepEarlierLocked(keep)
	// As at any sweep, a policy received from now on gets a new id: a kept
	// one stays with the trigger that names it.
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
		// The entry of a policy this run took back and has no transport
		// for goes, as it would at a sweep after the triggers; its id stays
		// kept.
		if _, kept := t.kept[id]; kept && !adopted {
			continue
		}
		if err := t.mapOps.DeleteSRPolicy(id); err != nil {
			t.logEarlierFailureLocked(id, "graceful restart: delete stale sr_policy_map entry", err)
			failed++
			errs = append(errs, fmt.Errorf("SR Policy %d: %w", id, err))
			continue
		}
		delete(t.retainedMapIDs, id)
		t.freed = true
		removed++
	}
	for id := range t.earlierFailures {
		if _, pending := t.retainedMapIDs[id]; !pending {
			delete(t.earlierFailures, id)
		}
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
	pending := t.retaining || len(t.retainedMapIDs) > 0 || len(t.retainedIDs) > 0 || len(t.kept) > 0
	t.mu.Unlock()
	return pending
}

// keepEarlierLocked records as kept the ids of keep the earlier run may have
// used; a nil keep keeps none. Caller holds t.mu.
func (t *srPolicyTable) keepEarlierLocked(keep map[uint32]struct{}) {
	t.kept = nil
	for id := range keep {
		if id == 0 || id > t.earlierMaxID {
			continue
		}
		if t.kept == nil {
			t.kept = make(map[uint32]struct{})
		}
		t.kept[id] = struct{}{}
	}
}

// logEarlierFailureLocked logs a failed removal of the earlier-run entry id
// once while it fails the same way. Caller holds t.mu.
func (t *srPolicyTable) logEarlierFailureLocked(id uint32, msg string, err error) {
	if t.earlierFailures == nil {
		t.earlierFailures = make(map[uint32]failureNote)
	}
	note := t.earlierFailures[id]
	note.log(t.logger, msg, err, zap.Uint32("policy_id", id))
	t.earlierFailures[id] = note
}

// sweepPendingBesidesKept reports whether a sweep with a keep set still has
// work: retention not ended yet, or an earlier-run entry it has to remove,
// one not kept or one a policy of this run took back without writing it,
// whose removal failed. It looks at the entries left of the earlier run,
// and at the policies only while one of those is kept. Caller does not hold t.mu.
func (t *srPolicyTable) sweepPendingBesidesKept() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.retaining || len(t.retainedIDs) > 0 {
		return true
	}
	var owned map[uint32]struct{}
	for id := range t.retainedMapIDs {
		if _, kept := t.kept[id]; !kept {
			return true
		}
		if owned == nil {
			owned = make(map[uint32]struct{}, len(t.byKey))
			for _, st := range t.byKey {
				owned[st.id] = struct{}{}
			}
		}
		if _, mine := owned[id]; mine {
			return true
		}
	}
	return false
}
