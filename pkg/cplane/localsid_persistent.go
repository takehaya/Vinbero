package cplane

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"go.uber.org/zap"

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
		prefixLen, st := r.desired().layoutFromLocator(r.Locator)
		got := AllocatedSID{
			Name: r.Name, SID: r.SID, Locator: r.Locator.Name, Structure: st, slot: r.Slot,
			auxRaw: append([]byte(nil), r.AuxRaw...), decapVRF: r.DecapVRF,
			argumentLen: r.ArgumentLen, csidFlavor: r.CSIDFlavor, prefixLen: prefixLen,
			reservation: r.reservation(), stranded: true, recoverOwnerless: true,
			fromInventory: true, restored: true, generation: r.Generation,
		}
		// Until the owner's routes are applied again, its drains do not
		// take an empty route set as no route naming them.
		l.awaitReplay[r.Owner] = true
		l.onDisk[got.reservation.Key] = true
		l.raiseGenerationLocked(r.Owner, r.Name, max(r.Generation, r.HighGeneration))
		if r.Draining {
			// The drain resumes in its stored phase: a held one stays held
			// until its name's SID installs; a draining one keeps its
			// deadline, but never one further away than a new drain's, which
			// a clock set wrong when it was written could have given it.
			deadline := time.Unix(r.DrainDeadline, 0)
			if latest := l.now().Add(drainDeadline); deadline.After(latest) {
				deadline = latest
			}
			got.drain = drainState{phase: drainDraining, deadline: deadline}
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
	// Before any plugin registers, so before anything can remove a
	// recorded SID.
	l.stampInventory()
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
				r.DrainPhase = got.drain.stored().String()
				records = append(records, r)
			}
		}
	}
	l.keepHighGenerationsLocked(records)
	return records
}

// keepHighGenerationsLocked puts on the records of each name the highest
// generation the name has had -- in memory, including a record these
// records leave out -- when none of these records holds it, so the
// inventory keeps it while any record of the name is left. Caller holds
// l.mu.
func (l *LocalSIDSet) keepHighGenerationsLocked(records []sidRecord) {
	high := l.newestRecordsLocked()
	for owner, names := range l.highGen {
		ownerHigh := high[owner]
		for name, g := range names {
			if _, present := ownerHigh[name]; !present {
				delete(names, name)
				continue
			}
			ownerHigh[name] = max(ownerHigh[name], g)
		}
		if len(names) == 0 {
			delete(l.highGen, owner)
		}
	}
	written := make(map[bpf.OwnerTag]map[string]uint32)
	for _, r := range records {
		if written[r.Owner] == nil {
			written[r.Owner] = make(map[string]uint32)
		}
		written[r.Owner][r.Name] = max(written[r.Owner][r.Name], r.Generation)
	}
	for i := range records {
		r := &records[i]
		if h := high[r.Owner][r.Name]; h > written[r.Owner][r.Name] {
			r.HighGeneration = h
		}
	}
}

func recordOf(owner bpf.OwnerTag, got AllocatedSID) sidRecord {
	return sidRecord{
		Owner: owner, Name: got.Name, SID: got.SID, Locator: got.reservation.Locator,
		Function: got.reservation.Function, Slot: got.slot,
		AuxRaw: got.auxRaw, DecapVRF: got.decapVRF, ArgumentLen: got.argumentLen, CSIDFlavor: got.csidFlavor,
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
	return l.write(l.inventoryRecords("", ""))
}

func (l *LocalSIDSet) applyPersistentEntry(owner bpf.OwnerTag, name string, want LocalSID) (AllocatedSID, bool, error) {
	if _, _, err := resolveLocalSIDLayout(l.alloc, want); err != nil {
		return AllocatedSID{}, false, err
	}
	l.mu.Lock()
	got, held := l.live[owner][name]
	l.mu.Unlock()
	held, retiring, err := l.retiresIdentity(owner, got, want, held)
	if err != nil {
		return AllocatedSID{}, false, err
	}
	// A current SID on another locator whose entry moveAddress removed
	// keeps its record until the write that records the new one, which
	// gives its reservation back (write): the name never loses its
	// generation, and a failed write loses no reservation.
	if held && got.movesAddress(want) {
		installed, done, kept, err := l.moveAddress(owner, got, want)
		if err != nil || done {
			return installed, done, err
		}
		held = kept
	}
	if l.persistentAlloc == nil {
		return AllocatedSID{}, false, fmt.Errorf("local SID inventory requires a persistent allocator")
	}
	key, generation, err := l.reservationFor(owner, name, got, held)
	if err != nil {
		return AllocatedSID{}, false, err
	}
	sid, reservation, err := l.reserveSID(owner, key, want, generation)
	if err != nil {
		return AllocatedSID{}, false, fmt.Errorf("local sid %q: reserve: %w", name, err)
	}
	if err := want.checkLocator(reservation.Locator); err != nil {
		if !held {
			l.persistentAlloc.ReleaseReservedSID(reservation.Key)
		}
		return AllocatedSID{}, false, err
	}
	prefixLen, st := want.layoutFromLocator(reservation.Locator)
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
	if err := l.clearForInstall(owner, want, got, held, formatSIDPrefix(sid, prefixLen), reservation.Key, generation); err != nil {
		return AllocatedSID{}, false, err
	}
	if err := l.retireFor(owner, got, retiring, reservation.Key); err != nil {
		return AllocatedSID{}, false, err
	}
	installed, err := l.installRecorded(owner, want, AllocatedSID{
		Name: name, SID: sid, Locator: want.Locator, Structure: st,
		slot: want.Slot, auxRaw: append([]byte(nil), want.AuxRaw...), decapVRF: want.DecapVRF,
		argumentLen: want.ArgumentLen, csidFlavor: want.CSIDFlavor, prefixLen: prefixLen,
		reservation: reservation, stranded: true, generation: generation,
		restored: got.leftAt(sid),
	})
	if err != nil {
		return AllocatedSID{}, false, err
	}
	l.notifyChangedVRFs(held || retiring, got.decapVRF, installed.decapVRF)
	return installed, held || retiring, nil
}

// installRecorded records pending, then installs want at its address and
// records it installed. A failure leaves pending recorded, for the next
// declaration to install.
func (l *LocalSIDSet) installRecorded(owner bpf.OwnerTag, want LocalSID, pending AllocatedSID) (AllocatedSID, error) {
	if err := l.saveSID(owner, pending); err != nil {
		return AllocatedSID{}, err
	}
	pending.recoverOwnerless = true
	l.mu.Lock()
	l.live[owner][pending.Name] = pending
	l.mu.Unlock()

	auxIndex, err := l.install(owner, pending.SID, pending.prefixLen, want, pending.generation)
	if err != nil {
		return AllocatedSID{}, err
	}
	installed := pending
	installed.auxIndex = auxIndex
	installed.stranded = false
	installed.recoverOwnerless = false
	if err := l.setInstalled(owner, installed); err != nil {
		return AllocatedSID{}, err
	}
	return installed, nil
}

// retiresIdentity decides, for a declaration of got's name that is not
// already what got is, whether got no longer carries the identity its
// record resolves to now (identityMoved). Such a SID is neither adopted,
// updated nor installed again at its address, where it would serve another
// VRF under the address peers still route to the old one, and where its
// removal would hold the address from its own name: the name moves to a
// new generation's address as if it held nothing (held false), and got is
// removed only once that address is reserved and free (retireFor). Its record
// and reservation stay until the write that records the new SID.
func (l *LocalSIDSet) retiresIdentity(owner bpf.OwnerTag, got AllocatedSID, want LocalSID, held bool) (stillHeld, retiring bool, err error) {
	if !held || got.matches(want) {
		return held, false, nil
	}
	moved, err := l.identityMoved(owner, got)
	if err != nil || !moved {
		return held, false, err
	}
	return false, true, nil
}

// retireFor removes got when it is retiring (retiresIdentity), once the
// new generation's address under key is reserved and free, withdrawing the
// routes that name it first. A failure gives that reservation back and
// leaves got recorded.
func (l *LocalSIDSet) retireFor(owner bpf.OwnerTag, got AllocatedSID, retiring bool, key string) error {
	if !retiring {
		return nil
	}
	err := l.prepareSIDRemoval(owner, got)
	if err == nil {
		err = l.removePersistentEntry(owner, got)
	}
	if err != nil {
		l.persistentAlloc.ReleaseReservedSID(key)
		return err
	}
	l.logger.Info("a local SID no longer carries the identity it was installed for; its name moves to a new address",
		zap.String("owner", string(owner)), zap.String("name", got.Name), zap.String("sid", got.SID.String()),
		zap.String("decap_vrf", got.decapVRF))
	return nil
}

func (l *LocalSIDSet) notifyChangedVRFs(held bool, oldVRF, newVRF string) {
	_ = l.changed(newVRF, nil)
	if held && oldVRF != "" && oldVRF != newVRF {
		_ = l.changed(oldVRF, nil)
	}
}

// moveAddress handles a declaration that moves got to another address. A
// SID that still serves is handed over (localsid_drain.go): done is true.
// Otherwise one on another locator has its entry removed first, as before
// (held false), and the caller installs the declaration; its record and
// reservation stay until the caller's write replaces the record, so a
// failure before that keeps the name's generation.
func (l *LocalSIDSet) moveAddress(owner bpf.OwnerTag, got AllocatedSID, want LocalSID) (installed AllocatedSID, done, held bool, err error) {
	installed, done, err = l.handoverIfServing(owner, got, want)
	if err != nil || done {
		return installed, done, true, err
	}
	if got.Locator == want.Locator && got.decapVRF == want.DecapVRF {
		return AllocatedSID{}, false, true, nil
	}
	if err := l.prepareSIDRemoval(owner, got); err != nil {
		return AllocatedSID{}, false, false, err
	}
	if err := l.removePersistentEntry(owner, got); err != nil {
		return AllocatedSID{}, false, false, err
	}
	return AllocatedSID{}, false, false, nil
}

// clearForInstall makes room to install a SID at target. For a name not
// held yet it checks that target is free, giving the reservation back when
// it is not. For a held one it checks that a moved prefix is free, or that
// no hold of another identity covers the same prefix, then removes the
// current entry, withdrawing the routes that name it first.
func (l *LocalSIDSet) clearForInstall(owner bpf.OwnerTag, want LocalSID, got AllocatedSID, held bool, target, reservationKey string, generation uint32) error {
	if !held {
		if err := l.checkSIDAvailable(owner, want, target, generation); err != nil {
			l.persistentAlloc.ReleaseReservedSID(reservationKey)
			return err
		}
		return nil
	}
	if err := l.checkReinstall(owner, want, got, target, generation); err != nil {
		return err
	}
	if err := l.prepareSIDRemoval(owner, got); err != nil {
		return err
	}
	return l.removePersistentEntry(owner, got)
}

// applyPersistent applies one declaration to the persistent set. A failure
// refuses the declaration, but does not stop the restored SIDs it declares
// unchanged from being adopted: once a drain, a removal or a name fails,
// each later name only takes back what an earlier run installed for it
// (adoptUnchanged), so one SID that cannot be applied leaves no other
// without its grant. The error of every failure is returned.
func (l *LocalSIDSet) applyPersistent(owner bpf.OwnerTag, byName map[string]LocalSID, names []string) ([]AllocatedSID, ApplyResult, error) {
	var res ApplyResult
	failed, err := l.adoptRestoredDrains(owner)
	if err != nil {
		return nil, res, errors.Join(failed, err)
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
		// A write that failed for an earlier removal stops the rest.
		if err := l.catchUp(); err != nil {
			return nil, res, errors.Join(failed, err)
		}
		if err := l.removePersistent(owner, got); err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		res.Pruned++
	}
	sort.Strings(names)
	out := make([]AllocatedSID, 0, len(names))
	for _, name := range names {
		if failed != nil {
			if err := l.adoptUnchanged(owner, name, byName[name]); err != nil {
				failed = errors.Join(failed, err)
			}
			continue
		}
		installed, updated, err := l.applyPersistentEntry(owner, name, byName[name])
		if err != nil {
			failed = err
			continue
		}
		out = append(out, installed)
		if updated {
			res.Updated++
		} else {
			res.Created++
		}
	}
	if failed != nil {
		return nil, res, failed
	}
	return out, res, nil
}

// adoptUnchanged adopts name's SID restored from the inventory when want
// declares exactly what it records and its pinned entry is as recorded
// (adoptPinned): the entry keeps serving and gets its grant back. Anything
// else -- a changed declaration, a SID confirmed in this run, an entry that
// differs -- is left as it is for the next declaration.
func (l *LocalSIDSet) adoptUnchanged(owner bpf.OwnerTag, name string, want LocalSID) error {
	l.mu.Lock()
	got, held := l.live[owner][name]
	l.mu.Unlock()
	if !held || !got.fromInventory || !got.sameDeclaration(want) || l.persistentAlloc == nil {
		return nil
	}
	if err := l.catchUp(); err != nil {
		return err
	}
	sid, reservation, err := l.reserveSID(owner, got.reservation.Key, want, got.generation)
	if err != nil {
		return fmt.Errorf("local sid %q: reserve: %w", name, err)
	}
	prefixLen, st := want.layoutFromLocator(reservation.Locator)
	_, _, err = l.adoptPinned(owner, got, want, sid, prefixLen, st)
	return err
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
func (l *LocalSIDSet) checkSIDAvailable(owner bpf.OwnerTag, want LocalSID, prefix string, generation uint32) error {
	if h, ok := l.sids.(sidHoldOps); ok {
		id, _ := l.identityOf(owner, want.Name, want.DecapVRF, generation)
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
		// Another owner installed a SID at the recorded address (an
		// operator's trigger_prefix, made while the record's own entry
		// was gone). Nothing of got is there, and that SID is not got's
		// to remove: an install of got's name moves to a new address
		// (identityMoved).
		l.logger.Warn("a local SID's recorded address holds another owner's SID; leaving it",
			zap.String("owner", string(owner)), zap.String("name", got.Name), zap.String("prefix", prefix),
			zap.String("entry_owner", string(actual)))
		return nil
	}
	if !owned {
		entry, exists, err := l.exactSIDEntry(prefix)
		if err != nil {
			return err
		}
		if !exists || (entry != nil && bpf.IsHeldSidEntry(*entry)) {
			// Removed already. A held key is the marker a removal left:
			// it held the SID and stopped before the inventory dropped the
			// record (R16p-3). Nothing of got is left there whoever the
			// hold is for, so it is not resolved against got's decap VRF,
			// which may be gone by now; an install there meets the hold
			// itself, and takes back only its own.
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
	return l.writeDropping(l.inventoryRecords(owner, got.Name), func() {
		l.raiseGenerationLocked(owner, got.Name, got.generation)
		delete(l.live[owner], got.Name)
		l.trimHighGenLocked(owner, got.Name)
	})
}

// removePersistentSettling removes got and settles any held drains of got.Name
// in the same atomic inventory write, so a write failure leaves both untouched
// for the next retry.
func (l *LocalSIDSet) removePersistentSettling(owner bpf.OwnerTag, got AllocatedSID) error {
	if err := l.prepareSIDRemoval(owner, got); err != nil {
		return err
	}
	if err := l.removePersistentEntry(owner, got); err != nil {
		return err
	}
	to := l.settlements(owner, map[string]bool{got.Name: true})
	records := l.inventoryRecords(owner, got.Name)
	for i := range records {
		r := &records[i]
		next, ok := to[drainKey{r.Name, r.Generation}]
		if !ok || !r.Draining || r.Owner != owner {
			continue
		}
		r.DrainDeadline = max(next.deadline.Unix(), 1)
		r.DrainPhase = next.stored().String()
	}
	var ended []string
	if err := l.writeDropping(records, func() {
		l.raiseGenerationLocked(owner, got.Name, got.generation)
		delete(l.live[owner], got.Name)
		l.trimHighGenLocked(owner, got.Name)
		ended = l.applyDrainsLocked(owner, to)
	}); err != nil {
		return err
	}
	l.notifyEndedDrains(owner, ended, "")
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
	if err := l.catchUp(); err != nil {
		return res, err
	}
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

// MarkAwaitingRedeclare makes every current SID and held drain of owner wait
// to be declared again, so that a new instance that never does it does not
// keep them: since is when the registration that replaced the instance that
// declared them kept them, or zero for what an earlier run left. One that
// waits already keeps the start it has.
func (l *LocalSIDSet) MarkAwaitingRedeclare(owner bpf.OwnerTag, since time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	wait := func(got *AllocatedSID) {
		if !got.unadopted() {
			got.keptSince = since
		}
		got.awaitingRedeclare = true
	}
	for name, got := range l.live[owner] {
		wait(&got)
		l.live[owner][name] = got
	}
	for i := range l.draining[owner] {
		if got := &l.draining[owner][i]; got.drain.phase == drainHeld {
			wait(got)
		}
	}
}

// HasUnadopted reports whether owner still holds any local SID or held drain
// loaded from the persistent inventory or preserved across a strict-input
// replacement that has not yet been redeclared or replaced.
func (l *LocalSIDSet) HasUnadopted(owner bpf.OwnerTag) bool {
	return len(l.unadopted(owner)) > 0
}

// unadopted returns owner's local SIDs and held drains that the running
// instance has not declared.
func (l *LocalSIDSet) unadopted(owner bpf.OwnerTag) []AllocatedSID {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []AllocatedSID
	for _, got := range l.live[owner] {
		if got.unadopted() {
			out = append(out, got)
		}
	}
	for _, got := range l.draining[owner] {
		if got.drain.phase == drainHeld && got.unadopted() {
			out = append(out, got)
		}
	}
	return out
}

// UnadoptedDropAddresses returns the addresses of owner's unadopted live SIDs
// that due names, which ReleaseUnadoptedIf would remove, but for those also
// held by a live SID that stays or an owned draining SID of owner.
func (l *LocalSIDSet) UnadoptedDropAddresses(owner bpf.OwnerTag, due func(AllocatedSID) bool) map[netip.Addr]struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	drop := make(map[netip.Addr]struct{})
	kept := make(map[netip.Addr]struct{})
	for _, got := range l.live[owner] {
		if got.unadopted() && due(got) {
			drop[got.SID] = struct{}{}
		} else if !got.stranded {
			kept[got.SID] = struct{}{}
		}
	}
	for _, got := range l.draining[owner] {
		if !got.stranded && got.drain.phase.owned() {
			kept[got.SID] = struct{}{}
		}
	}
	for sid := range kept {
		delete(drop, sid)
	}
	return drop
}

// ReleaseUnadoptedIf removes every local SID under owner that came from an
// earlier daemon run's inventory or a strict-input replacement and was never
// redeclared or replaced, if due names it, as long as allow returns true after
// opMu is acquired and before each removal. Reports aborted=true when allow
// returned false.
func (l *LocalSIDSet) ReleaseUnadoptedIf(owner bpf.OwnerTag, due func(AllocatedSID) bool, allow func() bool) (bool, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if allow != nil && !allow() {
		return true, nil
	}
	if err := l.catchUp(); err != nil {
		return false, err
	}
	l.mu.Lock()
	var stale []AllocatedSID
	for _, got := range l.live[owner] {
		if got.unadopted() && due(got) {
			stale = append(stale, got)
		}
	}
	l.mu.Unlock()
	sort.Slice(stale, func(i, j int) bool { return stale[i].Name < stale[j].Name })
	remove := l.remove
	if l.inventory != nil {
		remove = l.removePersistentSettling
	}
	var firstErr error
	for _, got := range stale {
		if allow != nil && !allow() {
			return true, firstErr
		}
		if err := l.catchUp(); err != nil {
			return false, errors.Join(firstErr, err)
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
	if l.inventory != nil && (allow == nil || allow()) {
		if err := l.settleOrphanHeldDrainsLocked(owner, due); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	return false, firstErr
}

// settleOrphanHeldDrainsLocked transitions the unadopted held drains due names
// whose name has no live record left to draining, which bounds their lifetime
// when a replacement instance never commits LOCAL_SID. Caller holds opMu.
func (l *LocalSIDSet) settleOrphanHeldDrainsLocked(owner bpf.OwnerTag, due func(AllocatedSID) bool) error {
	l.mu.Lock()
	orphanHeld := make(map[string]bool)
	for _, got := range l.draining[owner] {
		if got.drain.phase != drainHeld || !got.unadopted() || !due(got) {
			continue
		}
		if _, hasLive := l.live[owner][got.Name]; !hasLive {
			orphanHeld[got.Name] = true
		}
	}
	l.mu.Unlock()
	if len(orphanHeld) == 0 {
		return nil
	}
	if err := l.catchUp(); err != nil {
		return err
	}
	to := l.settlements(owner, orphanHeld)
	if len(to) == 0 {
		return nil
	}
	if err := l.writePhases(owner, to); err != nil {
		return fmt.Errorf("record that orphaned held local SIDs now drain: %w", err)
	}
	l.mu.Lock()
	ended := l.applyDrainsLocked(owner, to)
	l.mu.Unlock()
	l.notifyEndedDrains(owner, ended, "")
	return nil
}
