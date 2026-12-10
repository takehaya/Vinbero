package cplane

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// A redeclaration that moves a local SID to another address -- another
// locator or another argument length -- is a handover rather than a
// replacement. The new SID is installed at a fresh address under a new
// generation of the name and reported to the plugin; the old one keeps its
// entry, its binding and the routes naming it, and drains. It is removed
// only once no route of its owner has named it for drainGrace and the change
// hook has run without it, or after drainDeadline, when the routes still
// naming it are withdrawn first. No installed entry changes binding under a
// live address, so a peer still sending on old routes reaches what those
// routes were advertised for until they are gone.
//
// The daemon keeps this bookkeeping, not the plugin: a plugin only declares
// the binding it wants under a name, never a draining SID.
const (
	// drainGrace is how long a draining SID stays installed after the last
	// route naming it went, so withdrawals can reach the peers first.
	drainGrace = 30 * time.Second
	// drainDeadline bounds a drain whose routes never move.
	drainDeadline = 10 * time.Minute
)

// errHandoverEntryChanged refuses a handover whose old entry no longer holds
// what its record says: the routes kept for it would not reach that binding.
var errHandoverEntryChanged = errors.New("local sid: the entry being handed over no longer matches its record")

// movesAddress reports whether want asks for a SID at another address than
// got: another locator, or another argument length (a different prefix).
func (a AllocatedSID) movesAddress(want LocalSID) bool {
	return a.Locator != want.Locator || a.argumentLen != want.ArgumentLen
}

// declaration is the declaration a SID was installed for.
func (a AllocatedSID) declaration() LocalSID {
	return LocalSID{
		Name: a.Name, Locator: a.Locator, Slot: a.slot, AuxRaw: append([]byte(nil), a.auxRaw...),
		DecapVRF: a.decapVRF, ArgumentLen: a.argumentLen,
	}
}

// handoverCandidate reports whether got still serves exactly what its record
// says, so its routes may be kept while it drains. A SID confirmed in this
// run is checked against the live dispatch entry; one restored from the
// inventory and not yet confirmed, against the pinned entry and aux
// (pinnedAsDeclared). Anything else -- a stranded install, an entry that
// changed -- serves nothing, and is replaced as before.
func (l *LocalSIDSet) handoverCandidate(owner bpf.OwnerTag, got AllocatedSID) (bool, error) {
	if l.inventory == nil || l.sids == nil {
		return false, nil
	}
	if got.fromInventory {
		reader, ok := l.sids.(pinnedAuxReader)
		if !ok {
			return false, nil
		}
		_, ok, err := l.pinnedAsDeclared(reader, owner, got.dispatchPrefix(), got.declaration())
		return ok, err
	}
	if got.stranded {
		return false, nil
	}
	return l.verifyLiveDispatch(owner, got)
}

// checkDrainQuota refuses a declaration that would leave the owner holding
// more SIDs than quota, counting draining ones, and more than it holds now:
// a handover adds a draining SID next to the new one. A declaration that does
// not grow what the owner holds is never refused for its drains, so cleanup
// goes through even under a lowered quota. Only a SID that will really be
// handed over (handoverCandidate) counts as one; a failed read counts it.
func (l *LocalSIDSet) checkDrainQuota(owner bpf.OwnerTag, desired []LocalSID, quota int) error {
	limit, bounded := limitOf(quota)
	if !bounded || l.inventory == nil {
		return nil
	}
	l.mu.Lock()
	var moving []AllocatedSID
	for _, want := range desired {
		if got, held := l.live[owner][want.Name]; held && got.movesAddress(want) {
			moving = append(moving, got)
		}
	}
	drains, holding := len(l.draining[owner]), len(l.live[owner])+len(l.draining[owner])
	l.mu.Unlock()
	handovers := 0
	for _, got := range moving {
		if ok, err := l.handoverCandidate(owner, got); ok || err != nil {
			handovers++
		}
	}
	total := len(desired) + drains + handovers
	if total > limit && total > holding {
		return &QuotaError{What: "local SIDs, counting those draining", Declared: total, Quota: limit}
	}
	return nil
}

// nextGeneration is the generation a new SID for name takes: 0 when the name
// holds nothing, current or draining, and one past the highest otherwise, so
// a draining SID's reservation is never reused.
func (l *LocalSIDSet) nextGeneration(owner bpf.OwnerTag, name string) (uint32, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var highest uint32
	seen := false
	if got, held := l.live[owner][name]; held {
		highest, seen = got.generation, true
	}
	for _, got := range l.draining[owner] {
		if got.Name == name && (!seen || got.generation > highest) {
			highest, seen = got.generation, true
		}
	}
	if !seen {
		return 0, nil
	}
	if highest == math.MaxUint32 {
		return 0, fmt.Errorf("local sid %q: no generation left to hand over to", name)
	}
	return highest + 1, nil
}

// reservationFor is the reservation key and generation a declaration of name
// allocates under: the current SID's own, or a fresh one at floor or above.
func (l *LocalSIDSet) reservationFor(owner bpf.OwnerTag, name string, got AllocatedSID, held bool, floor uint32) (string, uint32, error) {
	if held {
		return got.reservation.Key, got.generation, nil
	}
	generation, err := l.nextGeneration(owner, name)
	if err != nil {
		return "", 0, err
	}
	generation = max(generation, floor)
	return generationReservationKey(owner, name, generation), generation, nil
}

// handoverIfServing hands got over to want when got still serves (ok true).
// ok is false, with nothing changed, when got serves nothing and is replaced
// as before. A failed read refuses the declaration: the routes were kept for
// it (unchangedAddresses), so it must not be replaced under them.
func (l *LocalSIDSet) handoverIfServing(owner bpf.OwnerTag, got AllocatedSID, want LocalSID) (AllocatedSID, bool, error) {
	serving, err := l.handoverCandidate(owner, got)
	if err != nil {
		return AllocatedSID{}, false, fmt.Errorf("local sid %q: check the entry being handed over: %w", want.Name, err)
	}
	if !serving {
		return AllocatedSID{}, false, nil
	}
	installed, err := l.handover(owner, got, want)
	return installed, err == nil, err
}

// handover installs want at a fresh address and moves got to draining. got
// is held while the new entry is not installed, and settles (draining, with
// its deadline) in the same step that records the new one as installed.
// Every failure before the new entry is recorded leaves got current and
// serving; a failed inventory write leaves memory equal to what it tried to
// write, since the rename may have happened, so got stays held and the next
// declaration installs the new SID.
func (l *LocalSIDSet) handover(owner bpf.OwnerTag, got AllocatedSID, want LocalSID) (AllocatedSID, error) {
	if got.fromInventory {
		adopted, ok, err := l.adoptPinned(owner, got, got.declaration(), got.SID, got.prefixLen, got.Structure)
		if err != nil {
			return AllocatedSID{}, err
		}
		if !ok {
			return AllocatedSID{}, fmt.Errorf("local sid %q at %s: %w", got.Name, got.dispatchPrefix(), errHandoverEntryChanged)
		}
		got = adopted
	}
	pending, err := l.reserveHandover(owner, got, want)
	if err != nil {
		return AllocatedSID{}, err
	}
	old := got
	old.drain = drainState{phase: drainHeld}
	l.mu.Lock()
	l.draining[owner] = append(l.draining[owner], old)
	l.live[owner][want.Name] = pending
	l.mu.Unlock()
	if err := l.inventory.save(l.inventoryRecords("", "")); err != nil {
		return AllocatedSID{}, err
	}
	pending.recoverOwnerless = true
	l.mu.Lock()
	l.live[owner][want.Name] = pending
	l.mu.Unlock()

	auxIndex, err := l.install(owner, pending.SID, pending.prefixLen, want, pending.generation)
	if err != nil {
		if errors.Is(err, errInstallEntryStranded) {
			return AllocatedSID{}, err
		}
		return AllocatedSID{}, l.undoHandover(owner, got, pending, err)
	}
	installed := pending
	installed.auxIndex = auxIndex
	installed.stranded, installed.recoverOwnerless = false, false
	l.setInstalled(owner, installed)
	_ = l.changed(installed.decapVRF, nil)
	l.logger.Info("handed a local SID over to a new address; the old one drains",
		zap.String("owner", string(owner)), zap.String("name", want.Name),
		zap.String("old_sid", got.SID.String()), zap.String("sid", installed.SID.String()))
	return installed, nil
}

// reserveHandover allocates the new generation's address and checks that it
// can take want's entry. On failure it gives back only what it reserved.
func (l *LocalSIDSet) reserveHandover(owner bpf.OwnerTag, got AllocatedSID, want LocalSID) (AllocatedSID, error) {
	if l.persistentAlloc == nil {
		return AllocatedSID{}, fmt.Errorf("local SID inventory requires a persistent allocator")
	}
	generation, err := l.nextGeneration(owner, want.Name)
	if err != nil {
		return AllocatedSID{}, err
	}
	key := generationReservationKey(owner, want.Name, generation)
	sid, reservation, err := l.persistentAlloc.AllocateReservedSID(key, want.Locator)
	if err != nil {
		return AllocatedSID{}, fmt.Errorf("local sid %q: reserve: %w", want.Name, err)
	}
	if l.holdsAddress(owner, sid) {
		// A fresh key cannot name a held address; refuse rather than
		// release a reservation some record still needs.
		return AllocatedSID{}, fmt.Errorf("local sid %q: reservation %q returned held address %s", want.Name, key, sid)
	}
	if err := checkLocatorArgumentLen(want.Name, reservation.Locator, want.ArgumentLen); err != nil {
		l.persistentAlloc.ReleaseReservedSID(key)
		return AllocatedSID{}, err
	}
	prefixLen, st := layoutFromLocator(reservation.Locator, want.ArgumentLen)
	if err := l.checkSIDAvailable(formatSIDPrefix(sid, prefixLen)); err != nil {
		l.persistentAlloc.ReleaseReservedSID(key)
		return AllocatedSID{}, err
	}
	return AllocatedSID{
		Name: want.Name, SID: sid, Locator: want.Locator, Structure: st,
		slot: want.Slot, auxRaw: append([]byte(nil), want.AuxRaw...), decapVRF: want.DecapVRF,
		argumentLen: want.ArgumentLen, prefixLen: prefixLen,
		reservation: reservation, stranded: true, generation: generation,
	}, nil
}

// holdsAddress reports whether any record of the owner holds sid.
func (l *LocalSIDSet) holdsAddress(owner bpf.OwnerTag, sid netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, got := range l.live[owner] {
		if got.SID == sid {
			return true
		}
	}
	for _, got := range l.draining[owner] {
		if got.SID == sid {
			return true
		}
	}
	return false
}

// undoHandover puts got back as current after the new install failed and
// gives the new reservation back once the inventory no longer names it. If
// that write fails, memory keeps what it tried to undo: the next
// declaration installs the new SID.
func (l *LocalSIDSet) undoHandover(owner bpf.OwnerTag, got, pending AllocatedSID, cause error) error {
	l.mu.Lock()
	l.live[owner][got.Name] = got
	l.removeDrainLocked(owner, got.Name, got.generation)
	l.mu.Unlock()
	if err := l.inventory.save(l.inventoryRecords("", "")); err != nil {
		redo := got
		redo.drain = drainState{phase: drainHeld}
		l.mu.Lock()
		l.draining[owner] = append(l.draining[owner], redo)
		l.live[owner][got.Name] = pending
		l.mu.Unlock()
		return errors.Join(cause, err)
	}
	l.persistentAlloc.ReleaseReservedSID(pending.reservation.Key)
	return cause
}

// removeDrainLocked drops one draining SID from memory. Caller holds l.mu.
func (l *LocalSIDSet) removeDrainLocked(owner bpf.OwnerTag, name string, generation uint32) {
	drains := l.draining[owner]
	for i, got := range drains {
		if got.Name == name && got.generation == generation {
			l.draining[owner] = append(drains[:i:i], drains[i+1:]...)
			break
		}
	}
	if len(l.draining[owner]) == 0 {
		delete(l.draining, owner)
	}
}

// updateDrain applies fn to one draining SID under l.mu.
func (l *LocalSIDSet) updateDrain(owner bpf.OwnerTag, name string, generation uint32, fn func(*AllocatedSID)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.draining[owner] {
		if got := &l.draining[owner][i]; got.Name == name && got.generation == generation {
			fn(got)
			return
		}
	}
}

// setInstalled records installed as its name's current SID and, in the same
// critical section, settles the held drains of the name (evSettled), so
// DecapSID never answers both. The settled phases are written at once;
// see saveSettled.
func (l *LocalSIDSet) setInstalled(owner bpf.OwnerTag, installed AllocatedSID) {
	l.mu.Lock()
	l.live[owner][installed.Name] = installed
	settled := l.settleNameLocked(owner, installed.Name, l.now())
	l.mu.Unlock()
	if settled {
		l.saveSettled(owner, installed.Name)
	}
}

// settleUndeclared settles the held drains of every name declared is
// without: nothing will install for that name.
func (l *LocalSIDSet) settleUndeclared(owner bpf.OwnerTag, declared map[string]LocalSID) {
	l.mu.Lock()
	now := l.now()
	settled, names := false, make(map[string]bool)
	for _, got := range l.draining[owner] {
		if _, ok := declared[got.Name]; !ok {
			names[got.Name] = true
		}
	}
	for name := range names {
		settled = l.settleNameLocked(owner, name, now) || settled
	}
	l.mu.Unlock()
	if settled {
		l.saveSettled(owner, "")
	}
}

// settleNameLocked feeds evSettled to the draining SIDs of name and reports
// whether one left held. Caller holds l.mu.
func (l *LocalSIDSet) settleNameLocked(owner bpf.OwnerTag, name string, now time.Time) bool {
	settled := false
	for i := range l.draining[owner] {
		got := &l.draining[owner][i]
		if got.Name != name {
			continue
		}
		next, _ := got.drain.next(drainEvent{kind: evSettled, now: now})
		settled = settled || next.phase != got.drain.phase
		got.drain = next
	}
	return settled
}

// saveSettled writes drains that left held. A failed write is logged, not
// returned: what settled them has happened. The inventory then still says
// held, which only keeps the old SID longer -- a restart holds it until the
// name's SID installs again -- and the next write records the change.
func (l *LocalSIDSet) saveSettled(owner bpf.OwnerTag, name string) {
	if err := l.inventory.save(l.inventoryRecords("", "")); err != nil {
		l.logger.Warn("could not record that a local SID's old address now drains; the inventory keeps it held",
			zap.String("owner", string(owner)), zap.String("name", name), zap.Error(err))
	}
}

// drainsOf returns a copy of owner's draining SIDs, oldest first.
func (l *LocalSIDSet) drainsOf(owner bpf.OwnerTag) []AllocatedSID {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]AllocatedSID(nil), l.draining[owner]...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].generation < out[j].generation
	})
	return out
}

// HoldsDraining reports whether owner still has SIDs draining.
func (l *LocalSIDSet) HoldsDraining(owner bpf.OwnerTag) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.draining[owner]) > 0
}

// adoptRestoredDrains confirms, at the owner's first reconcile after a
// restart, each draining SID restored from the inventory against its own
// record: one pinned as recorded keeps serving its routes and gets its grant
// back; one whose entry differs is removed (only an entry of this owner).
func (l *LocalSIDSet) adoptRestoredDrains(owner bpf.OwnerTag) error {
	for _, got := range l.drainsOf(owner) {
		if !got.fromInventory || got.drain.phase == drainRemoving {
			continue
		}
		ok, auxIndex, err := l.pinnedDrain(owner, got)
		if err != nil {
			return fmt.Errorf("local sid %q: read the draining entry an earlier run installed: %w", got.Name, err)
		}
		if !ok {
			if err := l.forceDrain(owner, got); err != nil {
				return err
			}
			continue
		}
		if err := l.grantAdopted(got.declaration(), auxIndex); err != nil {
			return err
		}
		l.updateDrain(owner, got.Name, got.generation, func(d *AllocatedSID) {
			d.auxIndex = auxIndex
			d.stranded, d.recoverOwnerless, d.fromInventory = false, false, false
		})
	}
	return nil
}

func (l *LocalSIDSet) pinnedDrain(owner bpf.OwnerTag, got AllocatedSID) (bool, uint32, error) {
	reader, readable := l.sids.(pinnedAuxReader)
	if !readable {
		return false, 0, nil
	}
	auxIndex, ok, err := l.pinnedAsDeclared(reader, owner, got.dispatchPrefix(), got.declaration())
	return ok, auxIndex, err
}

// removeDraining deletes the entry of a draining SID in phase removing,
// then its record, then gives its reservation back. A failure leaves it
// removing and still reserved, and the drain loop retries; the current SID
// of its name is untouched.
func (l *LocalSIDSet) removeDraining(owner bpf.OwnerTag, got AllocatedSID) error {
	if err := l.removePersistentEntry(owner, got); err != nil {
		return err
	}
	records := l.inventoryRecordsExcept(func(o bpf.OwnerTag, r AllocatedSID, draining bool) bool {
		return draining && o == owner && r.Name == got.Name && r.generation == got.generation
	})
	if err := l.inventory.save(records); err != nil {
		return err
	}
	l.persistentAlloc.ReleaseReservedSID(got.reservation.Key)
	l.mu.Lock()
	l.removeDrainLocked(owner, got.Name, got.generation)
	l.mu.Unlock()
	l.logger.Info("removed a drained local SID",
		zap.String("owner", string(owner)), zap.String("name", got.Name), zap.String("sid", got.SID.String()))
	return nil
}

// releaseDraining removes every draining SID of owner, for unregistering.
func (l *LocalSIDSet) releaseDraining(owner bpf.OwnerTag) error {
	var firstErr error
	for _, got := range l.drainsOf(owner) {
		if err := l.forceDrain(owner, got); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// MarkRoutesReplayed records that owner's routes have been applied in this
// run: from then on an empty route set means no route names its drains.
func (l *LocalSIDSet) MarkRoutesReplayed(owner bpf.OwnerTag) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.awaitReplay, owner)
}

// drainStep advances owner's draining SIDs to now (evTick). named reports
// whether a route of the owner names an address. reresolve is true when a
// SID no longer owned is still named: the caller re-resolves the owner's
// routes, which drops those naming it.
func (l *LocalSIDSet) drainStep(owner bpf.OwnerTag, now time.Time, named func(netip.Addr) bool) (bool, error) {
	l.mu.Lock()
	replayed := !l.awaitReplay[owner]
	l.mu.Unlock()
	return l.drainStepAs(owner, now, named, replayed)
}

// drainStepAs is drainStep with replayed given: whether an empty route set
// from named means that no route names a SID.
func (l *LocalSIDSet) drainStepAs(owner bpf.OwnerTag, now time.Time, named func(netip.Addr) bool, replayed bool) (bool, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	reresolve := false
	var errs []error
	for _, got := range l.drainsOf(owner) {
		again, err := l.stepDrain(owner, got, drainEvent{
			kind: evTick, now: now, named: named(got.SID),
			replayed: replayed && !got.fromInventory, decap: got.decapVRF != "",
		})
		reresolve = reresolve || again
		if err != nil {
			errs = append(errs, err)
		}
	}
	return reresolve, errors.Join(errs...)
}

// forceDrain removes a draining SID whatever its phase (evForce): for
// unregistering, a narrowed scope, or a restart that found its entry
// changed. A decap SID is hidden from DecapSID while the change hook runs
// first; if the hook fails, nothing is removed. Called with opMu held.
func (l *LocalSIDSet) forceDrain(owner bpf.OwnerTag, got AllocatedSID) error {
	_, err := l.stepDrain(owner, got, drainEvent{kind: evForce, now: l.now(), decap: got.decapVRF != ""})
	return err
}

// stepDrain feeds ev to one draining SID and carries out the action the
// transition asks for. Called with opMu held.
func (l *LocalSIDSet) stepDrain(owner bpf.OwnerTag, got AllocatedSID, ev drainEvent) (bool, error) {
	next, act := got.drain.next(ev)
	if next.phase == drainExpired && got.drain.phase != drainExpired {
		l.logger.Warn("a draining local SID is still named by routes it no longer owns; withdrawing them",
			zap.String("owner", string(owner)), zap.String("name", got.Name), zap.String("sid", got.SID.String()),
			zap.Time("deadline", got.drain.deadline))
	}
	got.drain = next
	l.setDrain(owner, got)
	switch act {
	case actHook:
		return false, l.runDrainHook(owner, got, ev.now)
	case actRemove:
		return false, l.removeDraining(owner, got)
	case actReresolve:
		return true, nil
	}
	return false, nil
}

// runDrainHook runs the change hook for a SID in phase hiding, so
// auto-advertise re-resolves without it, and feeds the result back. A
// failure returns it to the phase it left, running the hook again if it was
// held, so whatever the failed hook withdrew is advertised again (as
// prepareSIDRemoval does for a current SID).
func (l *LocalSIDSet) runDrainHook(owner bpf.OwnerTag, got AllocatedSID, now time.Time) error {
	hookErr := l.changed(got.decapVRF, nil)
	ev := drainEvent{kind: evHookOK, now: now}
	if hookErr != nil {
		ev.kind = evHookFailed
	}
	next, act := got.drain.next(ev)
	got.drain = next
	l.setDrain(owner, got)
	switch act {
	case actRehook:
		_ = l.changed(got.decapVRF, nil)
	case actRemove:
		return l.removeDraining(owner, got)
	}
	if hookErr != nil {
		return fmt.Errorf("local sid %q: re-resolve before removal: %w", got.Name, hookErr)
	}
	return nil
}

// setDrain stores got's drain state.
func (l *LocalSIDSet) setDrain(owner bpf.OwnerTag, got AllocatedSID) {
	l.updateDrain(owner, got.Name, got.generation, func(d *AllocatedSID) { d.drain = got.drain })
}

// DrainingOwners returns the owners that hold draining SIDs.
func (l *LocalSIDSet) DrainingOwners() []bpf.OwnerTag {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]bpf.OwnerTag, 0, len(l.draining))
	for owner := range l.draining {
		out = append(out, owner)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// DrainWithoutRoutes advances the draining SIDs of an owner no running
// plugin holds -- one whose plugin was not restored -- so their deadline
// still ends them. The empty route set it passes is never taken to mean
// that no route names a SID (a plugin may be starting meanwhile), so only
// the deadline retires one. A held SID stays held: its name has no
// installed SID.
func (l *LocalSIDSet) DrainWithoutRoutes(owner bpf.OwnerTag, now time.Time) error {
	_, err := l.drainStepAs(owner, now, func(netip.Addr) bool { return false }, false)
	return err
}

// RetryRemovals retries the removal of owner's drains already removing,
// and advances nothing else: for a plugin being unregistered whose removal
// failed part way.
func (l *LocalSIDSet) RetryRemovals(owner bpf.OwnerTag, now time.Time) error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	var errs []error
	for _, got := range l.drainsOf(owner) {
		if got.drain.phase != drainRemoving {
			continue
		}
		if _, err := l.stepDrain(owner, got, drainEvent{kind: evTick, now: now}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// pruneDraining removes the draining SIDs of owner that keep rejects (a
// narrowed scope), returning how many it removed. The caller has withdrawn
// the routes naming them.
func (l *LocalSIDSet) pruneDraining(owner bpf.OwnerTag, drop map[netip.Addr]struct{}) (int, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	removed := 0
	for _, got := range l.drainsOf(owner) {
		if _, gone := drop[got.SID]; !gone {
			continue
		}
		if err := l.forceDrain(owner, got); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// DrainingSIDs returns owner's draining SIDs in declaration form with their
// addresses, for scope checks.
func (l *LocalSIDSet) drainingDeclarations(owner bpf.OwnerTag) map[netip.Addr]LocalSID {
	out := make(map[netip.Addr]LocalSID)
	for _, got := range l.drainsOf(owner) {
		out[got.SID] = got.declaration()
	}
	return out
}
