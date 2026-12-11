package cplane

import (
	"fmt"
	"sort"

	"github.com/takehaya/vinbero/pkg/bpf"
)

func (l *LocalSIDSet) enablePersistence(store *Store) error {
	if store == nil {
		return nil
	}
	records, err := store.sids.load()
	if err != nil {
		return err
	}
	alloc, ok := l.alloc.(PersistentSIDAllocator)
	if !ok && (l.alloc != nil || len(records) > 0) {
		return fmt.Errorf("local SID inventory requires a persistent allocator")
	}
	if err := ReserveStoredLocalSIDs(store, alloc); err != nil {
		return err
	}
	l.inventory, l.persistentAlloc = store.sids, alloc
	for _, r := range records {
		if l.live[r.Owner] == nil {
			l.live[r.Owner] = make(map[string]AllocatedSID)
		}
		prefixLen, st := layoutFromLocator(r.Locator, r.ArgumentLen)
		l.live[r.Owner][r.Name] = AllocatedSID{
			Name: r.Name, SID: r.SID, Locator: r.Locator.Name, Structure: st, slot: r.Slot,
			auxRaw: append([]byte(nil), r.AuxRaw...), decapVRF: r.DecapVRF,
			argumentLen: r.ArgumentLen, prefixLen: prefixLen,
			reservation: r.reservation(), stranded: true, recoverOwnerless: true,
			fromInventory: true,
		}
	}
	// Before any plugin registers, so before anything can remove a
	// recorded SID.
	l.stampInventory()
	return nil
}

func (l *LocalSIDSet) inventoryRecords(skipOwner bpf.OwnerTag, skipName string) []sidRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	var records []sidRecord
	for owner, held := range l.live {
		for name, got := range held {
			if owner == skipOwner && name == skipName {
				continue
			}
			records = append(records, recordOf(owner, got))
		}
	}
	return records
}

func recordOf(owner bpf.OwnerTag, got AllocatedSID) sidRecord {
	return sidRecord{
		Owner: owner, Name: got.Name, SID: got.SID, Locator: got.reservation.Locator,
		Function: got.reservation.Function, Slot: got.slot,
		AuxRaw: got.auxRaw, DecapVRF: got.decapVRF, ArgumentLen: got.argumentLen,
	}
}

// Keep the candidate in memory even if saving fails: rename may already have
// happened. A retry persists the allocation before installing its entry.
func (l *LocalSIDSet) saveSID(owner bpf.OwnerTag, got AllocatedSID) error {
	l.mu.Lock()
	if l.live[owner] == nil {
		l.live[owner] = make(map[string]AllocatedSID)
	}
	l.live[owner][got.Name] = got
	l.mu.Unlock()
	return l.inventory.save(l.inventoryRecords("", ""))
}

func (l *LocalSIDSet) applyPersistentEntry(owner bpf.OwnerTag, name string, want LocalSID) (AllocatedSID, bool, error) {
	if _, _, err := resolveLocalSIDLayout(l.alloc, want); err != nil {
		return AllocatedSID{}, false, err
	}
	l.mu.Lock()
	got, held := l.live[owner][name]
	l.mu.Unlock()
	if held && got.Locator != want.Locator {
		if err := l.removePersistent(owner, got); err != nil {
			return AllocatedSID{}, false, err
		}
		held = false
	}
	if l.persistentAlloc == nil {
		return AllocatedSID{}, false, fmt.Errorf("local SID inventory requires a persistent allocator")
	}
	sid, reservation, err := l.reserveSID(owner, sidReservationKey(owner, name), want)
	if err != nil {
		return AllocatedSID{}, false, fmt.Errorf("local sid %q: reserve: %w", name, err)
	}
	if err := checkLocatorArgumentLen(name, reservation.Locator, want.ArgumentLen); err != nil {
		if !held {
			l.persistentAlloc.ReleaseReservedSID(reservation.Key)
		}
		return AllocatedSID{}, false, err
	}
	prefixLen, st := layoutFromLocator(reservation.Locator, want.ArgumentLen)
	if held && got.matches(want) {
		return got, true, nil
	}
	if held && got.fromInventory {
		// After a restart: keep what the earlier run installed when it is
		// exactly what this declaration asks for (adoptPinned).
		adopted, ok, err := l.adoptPinned(owner, got, want, sid, prefixLen, st)
		if err != nil || ok {
			return adopted, ok, err
		}
	}
	if held && got.SID == sid && got.prefixLen == prefixLen {
		// Only the slot or the aux bytes changed: keep the entry (updateInPlace).
		if updated, ok, err := l.updateInPlace(owner, got, want); err != nil || ok {
			return updated, ok, err
		}
	}
	if err := l.clearForInstall(owner, want, got, held, formatSIDPrefix(sid, prefixLen), reservation.Key); err != nil {
		return AllocatedSID{}, false, err
	}
	pending := AllocatedSID{
		Name: name, SID: sid, Locator: want.Locator, Structure: st,
		slot: want.Slot, auxRaw: append([]byte(nil), want.AuxRaw...), decapVRF: want.DecapVRF,
		argumentLen: want.ArgumentLen, prefixLen: prefixLen,
		reservation: reservation, stranded: true,
	}
	if err := l.saveSID(owner, pending); err != nil {
		return AllocatedSID{}, false, err
	}
	pending.recoverOwnerless = true
	l.mu.Lock()
	l.live[owner][name] = pending
	l.mu.Unlock()

	auxIndex, err := l.install(owner, sid, prefixLen, want)
	if err != nil {
		return AllocatedSID{}, false, err
	}
	installed := pending
	installed.auxIndex = auxIndex
	installed.stranded = false
	installed.recoverOwnerless = false
	l.mu.Lock()
	l.live[owner][name] = installed
	l.mu.Unlock()
	_ = l.changed(installed.decapVRF, nil)
	return installed, held, nil
}

// clearForInstall makes room to install a SID at target. For a name not
// held yet it checks that target is free, giving the reservation back when
// it is not. For a held one it checks that a moved prefix is free, or that
// no hold of another identity covers the same prefix, then removes the
// current entry, withdrawing the routes that name it first.
func (l *LocalSIDSet) clearForInstall(owner bpf.OwnerTag, want LocalSID, got AllocatedSID, held bool, target, reservationKey string) error {
	if !held {
		if err := l.checkSIDAvailable(owner, want, target); err != nil {
			l.persistentAlloc.ReleaseReservedSID(reservationKey)
			return err
		}
		return nil
	}
	if err := l.checkReinstall(owner, want, got, target); err != nil {
		return err
	}
	if err := l.prepareSIDRemoval(owner, got); err != nil {
		return err
	}
	return l.removePersistentEntry(owner, got)
}

func (l *LocalSIDSet) applyPersistent(owner bpf.OwnerTag, byName map[string]LocalSID, names []string) ([]AllocatedSID, ApplyResult, error) {
	var res ApplyResult
	l.mu.Lock()
	var stale []AllocatedSID
	for name, got := range l.live[owner] {
		if _, ok := byName[name]; !ok {
			stale = append(stale, got)
		}
	}
	l.mu.Unlock()
	sort.Slice(stale, func(i, j int) bool { return stale[i].Name < stale[j].Name })
	for _, got := range stale {
		if err := l.removePersistent(owner, got); err != nil {
			return nil, res, err
		}
		res.Pruned++
	}
	sort.Strings(names)
	out := make([]AllocatedSID, 0, len(names))
	for _, name := range names {
		installed, updated, err := l.applyPersistentEntry(owner, name, byName[name])
		if err != nil {
			return nil, res, err
		}
		out = append(out, installed)
		if updated {
			res.Updated++
		} else {
			res.Created++
		}
	}
	return out, res, nil
}

// The daemon supplies an exact lookup; embedders implementing only the
// original SIDFunctionOps surface retain the full-snapshot fallback.
type exactSIDFunctionOps interface {
	GetSidFunctionExact(string) (*bpf.SidFunctionEntry, bool, error)
}

func (l *LocalSIDSet) exactSIDEntry(prefix string) (*bpf.SidFunctionEntry, bool, error) {
	if exact, ok := l.sids.(exactSIDFunctionOps); ok {
		return exact.GetSidFunctionExact(prefix)
	}
	entries, err := l.sids.ListSidFunctions()
	if err != nil {
		return nil, false, err
	}
	entry, exists := entries[prefix]
	return entry, exists, nil
}

// checkSIDAvailable checks, before anything is removed, that want's SID
// can be installed at prefix (R16p-4). A hold there decides first, as the
// install will: the plugin's own held key is free to take back, and a hold
// of another identity at prefix or covering it refuses. Otherwise an owned
// or present key refuses. A decap VRF that does not resolve is left to the
// install, which keeps a new SID's reservation for a retry.
func (l *LocalSIDSet) checkSIDAvailable(owner bpf.OwnerTag, want LocalSID, prefix string) error {
	if h, ok := l.sids.(sidHoldOps); ok {
		id, _ := l.identityOf(owner, want.Name, want.DecapVRF)
		own, err := h.SidHeldForInstall(prefix, owner, id)
		if err != nil {
			return fmt.Errorf("local sid %s: %w", prefix, err)
		}
		if own {
			return nil
		}
	}
	_, owned, err := l.sids.GetSidFunctionOwner(prefix)
	if err != nil {
		return err
	}
	if owned {
		return fmt.Errorf("local sid %s is already owned: %w", prefix, bpf.ErrEntryOwnerMismatch)
	}
	_, exists, err := l.exactSIDEntry(prefix)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("local sid %s is already present: %w", prefix, bpf.ErrEntryOwnerMismatch)
	}
	return nil
}

func (l *LocalSIDSet) removePersistentEntry(owner bpf.OwnerTag, got AllocatedSID) error {
	if l.sids == nil {
		return fmt.Errorf("local sid %q: SID maps unavailable for cleanup", got.Name)
	}
	prefix := got.dispatchPrefix()
	actual, owned, err := l.sids.GetSidFunctionOwner(prefix)
	if err != nil {
		return err
	}
	if owned && actual != owner {
		return fmt.Errorf("local sid %q at %s: %w", got.Name, prefix, bpf.ErrEntryOwnerMismatch)
	}
	if !owned {
		if l.ownHeldKey(owner, got) {
			// Removed already: a removal held it and stopped before the
			// inventory dropped the record (R16p-3). The install takes it back.
			return nil
		}
		entry, exists, err := l.exactSIDEntry(prefix)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		// Only a durable install attempt can identify ownerless state.
		if entry == nil || !got.recoverOwnerless {
			return fmt.Errorf("local sid %q: %w", got.Name, bpf.ErrEntryOwnerMismatch)
		}
		plain := *entry
		plain.AuxIndex = 0
		if plain != (bpf.SidFunctionEntry{Action: uint8(got.slot)}) {
			return fmt.Errorf("local sid %q: unowned dispatch differs from inventory", got.Name)
		}
	}
	// The map layer checks ownership again, resolves the exact entry and
	// removes its grant before freeing aux. Do not walk the map again here
	// or attempt grant cleanup with a separately observed, possibly stale index.
	if err := l.sids.DeleteSidFunction(prefix, owner); err != nil {
		return fmt.Errorf("local sid %q: remove %s: %w", got.Name, prefix, err)
	}
	return nil
}

func (l *LocalSIDSet) removePersistent(owner bpf.OwnerTag, got AllocatedSID) error {
	if err := l.prepareSIDRemoval(owner, got); err != nil {
		return err
	}
	if err := l.removePersistentEntry(owner, got); err != nil {
		return err
	}
	if err := l.inventory.save(l.inventoryRecords(owner, got.Name)); err != nil {
		return err
	}
	l.persistentAlloc.ReleaseReservedSID(got.reservation.Key)
	l.mu.Lock()
	delete(l.live[owner], got.Name)
	l.mu.Unlock()
	return nil
}

// prepareSIDRemoval marks got unconfirmed, so DecapSID stops answering with
// it, and runs the change hook while its dispatch entry is still in place:
// routes naming the SID are withdrawn while it still forwards. If the hook
// fails (a withdrawal did not go through), got is put back as it was and the
// hook runs again so whatever it did withdraw is advertised again; the caller
// then leaves the dispatch entry alone and returns the error, and the next
// reconcile tries again.
func (l *LocalSIDSet) prepareSIDRemoval(owner bpf.OwnerTag, got AllocatedSID) error {
	unconfirmed := got
	unconfirmed.stranded = true
	l.mu.Lock()
	l.live[owner][got.Name] = unconfirmed
	l.mu.Unlock()
	if err := l.changed(got.decapVRF, nil); err != nil && got.decapVRF != "" {
		l.mu.Lock()
		l.live[owner][got.Name] = got
		l.mu.Unlock()
		_ = l.changed(got.decapVRF, nil)
		return fmt.Errorf("local sid %q: withdraw routes before removal: %w", got.Name, err)
	}
	unconfirmed.auxIndex = 0
	l.mu.Lock()
	l.live[owner][got.Name] = unconfirmed
	l.mu.Unlock()
	return nil
}

func (l *LocalSIDSet) inventoryScopes() map[string]Scope {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]Scope)
	if l.inventory == nil {
		return out
	}
	for owner, held := range l.live {
		plugin, _, _ := bpf.ParsePluginOwnerTag(string(owner))
		scope := Scope{}
		for _, got := range held {
			scope.Locators = append(scope.Locators, got.Locator)
			scope.EndpointSlots = append(scope.EndpointSlots, got.slot)
			if got.decapVRF != "" {
				scope.VRFs = append(scope.VRFs, got.decapVRF)
			}
		}
		out[plugin.Bundle] = scope
	}
	return out
}

// PruneExcept only retires removed names; retained records are not declarations
// to reinstall. Restore-time scope pruning can therefore complete while a kept
// SID is still waiting for its locator or VRF to be registered.
func (l *LocalSIDSet) PruneExcept(owner bpf.OwnerTag, keep []LocalSID) (ApplyResult, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	var res ApplyResult
	names := make(map[string]bool, len(keep))
	for _, s := range keep {
		names[s.Name] = true
	}
	l.mu.Lock()
	var stale []AllocatedSID
	for name, got := range l.live[owner] {
		if !names[name] {
			stale = append(stale, got)
		}
	}
	l.mu.Unlock()
	sort.Slice(stale, func(i, j int) bool { return stale[i].Name < stale[j].Name })
	for _, got := range stale {
		remove := l.remove
		if l.inventory != nil {
			remove = l.removePersistent
		}
		if err := remove(owner, got); err != nil {
			return res, err
		}
		l.mu.Lock()
		delete(l.live[owner], got.Name)
		l.mu.Unlock()
		res.Pruned++
	}
	return res, nil
}

// SweepLeftovers removes any pinned SID entries owned by owner that are not in
// the live/inventory set (l.live[owner]).
func (l *LocalSIDSet) SweepLeftovers(owner bpf.OwnerTag) error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	return l.sweepLeftovers(owner)
}

// HasUnadopted reports whether owner still holds any local SID loaded from the
// persistent inventory that this daemon run has not adopted or replaced.
func (l *LocalSIDSet) HasUnadopted(owner bpf.OwnerTag) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, got := range l.live[owner] {
		if got.fromInventory {
			return true
		}
	}
	return false
}

// ReleaseUnadoptedIf removes every local SID under owner that came from an
// earlier daemon run's inventory and was never adopted or replaced in this
// run, as long as allow returns true after opMu is acquired and before each
// removal. Adopted or newly declared SIDs under owner stay untouched. Reports
// aborted=true when allow returned false.
func (l *LocalSIDSet) ReleaseUnadoptedIf(owner bpf.OwnerTag, allow func() bool) (bool, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if allow != nil && !allow() {
		return true, nil
	}
	l.mu.Lock()
	var stale []AllocatedSID
	for _, got := range l.live[owner] {
		if got.fromInventory {
			stale = append(stale, got)
		}
	}
	l.mu.Unlock()
	if len(stale) == 0 {
		return false, nil
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i].Name < stale[j].Name })
	remove := l.remove
	if l.inventory != nil {
		remove = l.removePersistent
	}
	var firstErr error
	for _, got := range stale {
		if allow != nil && !allow() {
			return true, firstErr
		}
		if err := remove(owner, got); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		l.mu.Lock()
		delete(l.live[owner], got.Name)
		l.mu.Unlock()
	}
	return false, firstErr
}
