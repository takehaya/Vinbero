package cplane

import (
	"fmt"
	"math"
	"sort"
	"time"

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
		prefixLen, st := layoutFromLocator(r.Locator, r.ArgumentLen)
		got := AllocatedSID{
			Name: r.Name, SID: r.SID, Locator: r.Locator.Name, Structure: st, slot: r.Slot,
			auxRaw: append([]byte(nil), r.AuxRaw...), decapVRF: r.DecapVRF,
			argumentLen: r.ArgumentLen, prefixLen: prefixLen,
			reservation: r.reservation(), stranded: true, recoverOwnerless: true,
			fromInventory: true, generation: r.Generation,
		}
		// Until the owner's routes are applied again, its drains do not
		// take an empty route set as no route naming them.
		l.awaitReplay[r.Owner] = true
		if r.Draining {
			// The drain resumes in its stored phase: a held one stays held
			// until its name's SID installs; a draining one keeps its
			// deadline.
			got.drain = drainState{phase: drainDraining, deadline: time.Unix(r.DrainDeadline, 0)}
			if r.DrainPhase == drainHeld.String() {
				got.drain = drainState{phase: drainHeld}
			}
			l.draining[r.Owner] = append(l.draining[r.Owner], got)
			continue
		}
		if l.live[r.Owner] == nil {
			l.live[r.Owner] = make(map[string]AllocatedSID)
		}
		l.live[r.Owner][r.Name] = got
	}
	return nil
}

// inventoryRecords is every record, current and draining, except the
// current SID of skipOwner's skipName.
func (l *LocalSIDSet) inventoryRecords(skipOwner bpf.OwnerTag, skipName string) []sidRecord {
	return l.inventoryRecordsExcept(func(owner bpf.OwnerTag, got AllocatedSID, draining bool) bool {
		return !draining && owner == skipOwner && got.Name == skipName
	})
}

// inventoryRecordsExcept is every record, current and draining, that skip
// does not name.
func (l *LocalSIDSet) inventoryRecordsExcept(skip func(owner bpf.OwnerTag, got AllocatedSID, draining bool) bool) []sidRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	var records []sidRecord
	for owner, held := range l.live {
		for _, got := range held {
			if !skip(owner, got, false) {
				records = append(records, recordOf(owner, got))
			}
		}
	}
	for owner, drains := range l.draining {
		for _, got := range drains {
			if !skip(owner, got, true) {
				r := recordOf(owner, got)
				r.Draining, r.DrainDeadline = true, max(got.drain.deadline.Unix(), 1)
				r.DrainPhase = got.drain.phase.stored().String()
				records = append(records, r)
			}
		}
	}
	return records
}

func recordOf(owner bpf.OwnerTag, got AllocatedSID) sidRecord {
	return sidRecord{
		Owner: owner, Name: got.Name, SID: got.SID, Locator: got.reservation.Locator,
		Function: got.reservation.Function, Slot: got.slot,
		AuxRaw: got.auxRaw, DecapVRF: got.decapVRF, ArgumentLen: got.argumentLen,
		Generation: got.generation,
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
	// floor is the lowest generation a new reservation may take: past the
	// current SID's even when moveAddress removes its record first, so a
	// name's generations only grow while it has a record.
	var floor uint32
	if held && got.movesAddress(want) {
		if got.generation == math.MaxUint32 {
			return AllocatedSID{}, false, fmt.Errorf("local sid %q: no generation left to move to", name)
		}
		floor = got.generation + 1
		installed, done, kept, err := l.moveAddress(owner, got, want)
		if err != nil || done {
			return installed, done, err
		}
		held = kept
	}
	if l.persistentAlloc == nil {
		return AllocatedSID{}, false, fmt.Errorf("local SID inventory requires a persistent allocator")
	}
	key, generation, err := l.reservationFor(owner, name, got, held, floor)
	if err != nil {
		return AllocatedSID{}, false, err
	}
	sid, reservation, err := l.persistentAlloc.AllocateReservedSID(key, want.Locator)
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
	if err := l.clearForInstall(owner, got, held, formatSIDPrefix(sid, prefixLen), reservation.Key); err != nil {
		return AllocatedSID{}, false, err
	}
	pending := AllocatedSID{
		Name: name, SID: sid, Locator: want.Locator, Structure: st,
		slot: want.Slot, auxRaw: append([]byte(nil), want.AuxRaw...), decapVRF: want.DecapVRF,
		argumentLen: want.ArgumentLen, prefixLen: prefixLen,
		reservation: reservation, stranded: true, generation: generation,
	}
	if err := l.saveSID(owner, pending); err != nil {
		return AllocatedSID{}, false, err
	}
	pending.recoverOwnerless = true
	l.mu.Lock()
	l.live[owner][name] = pending
	l.mu.Unlock()

	auxIndex, err := l.install(owner, sid, prefixLen, want, generation)
	if err != nil {
		return AllocatedSID{}, false, err
	}
	installed := pending
	installed.auxIndex = auxIndex
	installed.stranded = false
	installed.recoverOwnerless = false
	l.setInstalled(owner, installed)
	_ = l.changed(installed.decapVRF, nil)
	return installed, held, nil
}

// moveAddress handles a declaration that moves got to another address. A
// SID that still serves is handed over (localsid_drain.go): done is true.
// Otherwise one on another locator is removed first, as before (held false),
// and the caller installs the declaration.
func (l *LocalSIDSet) moveAddress(owner bpf.OwnerTag, got AllocatedSID, want LocalSID) (installed AllocatedSID, done, held bool, err error) {
	installed, done, err = l.handoverIfServing(owner, got, want)
	if err != nil || done {
		return installed, done, true, err
	}
	if got.Locator == want.Locator {
		return AllocatedSID{}, false, true, nil
	}
	if err := l.removePersistent(owner, got); err != nil {
		return AllocatedSID{}, false, false, err
	}
	return AllocatedSID{}, false, false, nil
}

// clearForInstall makes room to install a SID at target. For a name not
// held yet it checks that target is free, giving the reservation back when
// it is not. For a held one it checks that a moved prefix is free, then
// removes the current entry, withdrawing the routes that name it first.
func (l *LocalSIDSet) clearForInstall(owner bpf.OwnerTag, got AllocatedSID, held bool, target, reservationKey string) error {
	if !held {
		if err := l.checkSIDAvailable(target); err != nil {
			l.persistentAlloc.ReleaseReservedSID(reservationKey)
			return err
		}
		return nil
	}
	if target != got.dispatchPrefix() {
		if err := l.checkSIDAvailable(target); err != nil {
			return err
		}
	}
	if err := l.prepareSIDRemoval(owner, got); err != nil {
		return err
	}
	return l.removePersistentEntry(owner, got)
}

func (l *LocalSIDSet) applyPersistent(owner bpf.OwnerTag, byName map[string]LocalSID, names []string) ([]AllocatedSID, ApplyResult, error) {
	var res ApplyResult
	// A drain held for a name no longer declared may go, whether or not the
	// name still has a current record (a restart after its removal), and
	// whatever fails later in this apply.
	l.settleUndeclared(owner, byName)
	if err := l.adoptRestoredDrains(owner); err != nil {
		return nil, res, err
	}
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

func (l *LocalSIDSet) checkSIDAvailable(prefix string) error {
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
			scope.add(got)
		}
		for _, got := range l.draining[owner] {
			scope.add(got)
		}
		out[plugin.Bundle] = scope
	}
	for owner, drains := range l.draining {
		if _, seen := l.live[owner]; seen {
			continue
		}
		plugin, _, _ := bpf.ParsePluginOwnerTag(string(owner))
		scope := Scope{}
		for _, got := range drains {
			scope.add(got)
		}
		out[plugin.Bundle] = scope
	}
	return out
}

// add widens the scope to cover one inventory SID.
func (s *Scope) add(got AllocatedSID) {
	s.Locators = append(s.Locators, got.Locator)
	s.EndpointSlots = append(s.EndpointSlots, got.slot)
	if got.decapVRF != "" {
		s.VRFs = append(s.VRFs, got.decapVRF)
	}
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
