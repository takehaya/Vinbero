package cplane

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// A redeclaration that moves a local SID to another address -- another
// locator, argument length or CSID flavor -- is a handover rather than a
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
// got: another locator, another argument length or CSID flavor, or
// another decap VRF (H-2: a fresh address keeps the old binding's VRF grant
// isolated while draining).
func (a AllocatedSID) movesAddress(want LocalSID) bool {
	return a.Locator != want.Locator || a.argumentLen != want.ArgumentLen || a.csidFlavor != want.CSIDFlavor || a.decapVRF != want.DecapVRF
}

// declaration is the declaration a SID was installed for.
func (a AllocatedSID) declaration() LocalSID {
	return LocalSID{
		Name: a.Name, Locator: a.Locator, Slot: a.slot, AuxRaw: append([]byte(nil), a.auxRaw...),
		DecapVRF: a.decapVRF, ArgumentLen: a.argumentLen, CSIDFlavor: a.csidFlavor,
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
		_, ok, err := l.pinnedAsDeclared(reader, owner, got.dispatchPrefix(), got.declaration(), got.generation)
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
// has no record, current or draining -- in memory, which covers what the
// inventory may hold (localsid_write.go) -- and otherwise one past the
// highest generation the name has had since it last had none: those in
// memory, and those of records dropped since (highGen, raised as
// removePersistent or undoHandover drops one), which the inventory stores
// on the name's records once none of them holds it (HighGeneration). So no
// generation, reservation key or install identity of a name repeats while
// any record of the name is left.
func (l *LocalSIDSet) nextGeneration(owner bpf.OwnerTag, name string) (uint32, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	newest, seen := l.newestRecordsLocked()[owner][name]
	if !seen {
		// Nothing of the name is left: it starts again.
		delete(l.highGen[owner], name)
		return 0, nil
	}
	highest := max(l.highGen[owner][name], newest)
	if highest == math.MaxUint32 {
		return 0, fmt.Errorf("local sid %q: no generation left to hand over to", name)
	}
	return highest + 1, nil
}

// newestRecordsLocked is, per owner and name, the highest generation among
// the records in memory. Caller holds l.mu.
func (l *LocalSIDSet) newestRecordsLocked() map[bpf.OwnerTag]map[string]uint32 {
	out := make(map[bpf.OwnerTag]map[string]uint32)
	note := func(owner bpf.OwnerTag, got AllocatedSID) {
		if out[owner] == nil {
			out[owner] = make(map[string]uint32)
		}
		if g, ok := out[owner][got.Name]; !ok || got.generation > g {
			out[owner][got.Name] = got.generation
		}
	}
	for owner, held := range l.live {
		for _, got := range held {
			note(owner, got)
		}
	}
	for owner, drains := range l.draining {
		for _, got := range drains {
			note(owner, got)
		}
	}
	return out
}

// raiseGenerationLocked records that name has had generation g. Caller
// holds l.mu.
func (l *LocalSIDSet) raiseGenerationLocked(owner bpf.OwnerTag, name string, g uint32) {
	if l.highGen[owner] == nil {
		l.highGen[owner] = make(map[string]uint32)
	}
	l.highGen[owner][name] = max(l.highGen[owner][name], g)
}

// trimHighGenLocked drops the generation watermark for (owner, name) once no
// current or draining record remains for it in memory. Caller holds l.mu.
func (l *LocalSIDSet) trimHighGenLocked(owner bpf.OwnerTag, name string) {
	if _, live := l.live[owner][name]; live {
		return
	}
	for _, d := range l.draining[owner] {
		if d.Name == name {
			return
		}
	}
	delete(l.highGen[owner], name)
	if len(l.highGen[owner]) == 0 {
		delete(l.highGen, owner)
	}
}

// reservationFor is the reservation key and generation a declaration of name
// allocates under: the current SID's own, or a fresh one past every record
// the name still has.
func (l *LocalSIDSet) reservationFor(owner bpf.OwnerTag, name string, got AllocatedSID, held bool) (string, uint32, error) {
	if held {
		return got.reservation.Key, got.generation, nil
	}
	generation, err := l.nextGeneration(owner, name)
	if err != nil {
		return "", 0, err
	}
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
	if err := l.write(l.inventoryRecords("", "")); err != nil {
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
	if err := l.setInstalled(owner, installed); err != nil {
		return AllocatedSID{}, err
	}
	// setInstalled ran the hook for got's VRF, which got stopped answering.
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
	sid, reservation, err := l.reserveSID(owner, key, want, generation)
	if err != nil {
		return AllocatedSID{}, fmt.Errorf("local sid %q: reserve: %w", want.Name, err)
	}
	if l.holdsAddress(owner, sid) {
		// A fresh key cannot name a held address; refuse rather than
		// release a reservation some record still needs.
		return AllocatedSID{}, fmt.Errorf("local sid %q: reservation %q returned held address %s", want.Name, key, sid)
	}
	if err := want.checkLocator(reservation.Locator); err != nil {
		l.persistentAlloc.ReleaseReservedSID(key)
		return AllocatedSID{}, err
	}
	prefixLen, st := want.layoutFromLocator(reservation.Locator)
	if err := l.checkSIDAvailable(owner, want, formatSIDPrefix(sid, prefixLen), generation); err != nil {
		l.persistentAlloc.ReleaseReservedSID(key)
		return AllocatedSID{}, err
	}
	return AllocatedSID{
		Name: want.Name, SID: sid, Locator: want.Locator, Structure: st,
		slot: want.Slot, auxRaw: append([]byte(nil), want.AuxRaw...), decapVRF: want.DecapVRF,
		argumentLen: want.ArgumentLen, csidFlavor: want.CSIDFlavor, prefixLen: prefixLen,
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

// undoHandover puts got back as current after the new install failed; the
// write that drops the new record gives its reservation back (write). If
// that write fails, memory keeps what it tried to undo: the next
// declaration installs the new SID.
func (l *LocalSIDSet) undoHandover(owner bpf.OwnerTag, got, pending AllocatedSID, cause error) error {
	l.mu.Lock()
	// pending may have been installed before the rollback: its generation
	// is never taken again while the name has a record (D14).
	l.raiseGenerationLocked(owner, got.Name, pending.generation)
	l.live[owner][got.Name] = got
	l.removeDrainLocked(owner, got.Name, got.generation)
	l.mu.Unlock()
	if err := l.write(l.inventoryRecords("", "")); err != nil {
		redo := got
		redo.drain = drainState{phase: drainHeld}
		l.mu.Lock()
		l.draining[owner] = append(l.draining[owner], redo)
		l.live[owner][got.Name] = pending
		l.mu.Unlock()
		return errors.Join(cause, err)
	}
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

// setInstalled records installed as its name's current SID and settles the
// held drains of the name (evSettled), so DecapSID never answers both. The
// settled phases are written first: if that write fails, installed is not
// recorded -- the name's current SID stays the one not yet confirmed, which
// DecapSID does not answer -- the drains stay held, and the error makes the
// declaration retried.
func (l *LocalSIDSet) setInstalled(owner bpf.OwnerTag, installed AllocatedSID) error {
	to := l.settlements(owner, map[string]bool{installed.Name: true})
	if len(to) > 0 {
		if err := l.writePhases(owner, to); err != nil {
			return fmt.Errorf("local sid %q: record that its old address now drains: %w", installed.Name, err)
		}
	}
	l.mu.Lock()
	l.live[owner][installed.Name] = installed
	l.installs.Add(1)
	ended := l.applyDrainsLocked(owner, to)
	l.mu.Unlock()
	// The caller runs the hook for installed's own VRF.
	l.notifyEndedDrains(owner, ended, installed.decapVRF)
	return nil
}

// SettleReleased settles the held drains of every name desired does not
// declare: nothing will install for that name. A commit calls it first,
// before anything that can refuse the commit, so a released name's drain
// leaves held even when the rest of the commit fails. The settled phases
// are written first; if that write fails they stay held, and the error
// refuses the commit so it is retried.
func (l *LocalSIDSet) SettleReleased(owner bpf.OwnerTag, desired []LocalSID) error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	// No catchUp: its only action is its own write, a whole snapshot.
	return l.settleReleasedLocked(owner, desired)
}

func (l *LocalSIDSet) settleReleasedLocked(owner bpf.OwnerTag, desired []LocalSID) error {
	if l.inventory == nil {
		return nil
	}
	declared := make(map[string]bool, len(desired))
	for _, want := range desired {
		declared[want.Name] = true
	}
	released := make(map[string]bool)
	for _, got := range l.drainsOf(owner) {
		if !declared[got.Name] {
			released[got.Name] = true
		}
	}
	to := l.settlements(owner, released)
	if len(to) == 0 {
		return nil
	}
	if err := l.writePhases(owner, to); err != nil {
		return fmt.Errorf("record that the old addresses of released local SIDs now drain: %w", err)
	}
	l.mu.Lock()
	ended := l.applyDrainsLocked(owner, to)
	l.mu.Unlock()
	l.notifyEndedDrains(owner, ended, "")
	return nil
}

// settlements is the state evSettled moves each held drain of names to.
func (l *LocalSIDSet) settlements(owner bpf.OwnerTag, names map[string]bool) map[drainKey]drainState {
	now := l.now()
	to := make(map[drainKey]drainState)
	for _, got := range l.drainsOf(owner) {
		if !names[got.Name] {
			continue
		}
		if next, _ := got.drain.next(drainEvent{kind: evSettled, now: now}); next != got.drain {
			to[drainKey{got.Name, got.generation}] = next
		}
	}
	return to
}

// applyDrainsLocked gives owner's drains in to their new state, once it is
// written. It returns the decap VRFs of the drains DecapSID answered and no
// longer does, for notifyEndedDrains. Caller holds l.mu.
func (l *LocalSIDSet) applyDrainsLocked(owner bpf.OwnerTag, to map[drainKey]drainState) []string {
	var ended []string
	for i := range l.draining[owner] {
		got := &l.draining[owner][i]
		next, ok := to[drainKey{got.Name, got.generation}]
		if !ok {
			continue
		}
		if got.decapVRF != "" && !got.stranded && got.drain.phase.answers() && !next.phase.answers() {
			ended = append(ended, got.decapVRF)
		}
		got.drain = next
		got.declaredAgain()
	}
	return ended
}

// notifyEndedDrains runs the change hook for each VRF a drain stopped or
// started answering in, except skip, whose hook the caller runs: the VRF is
// resolved again with what DecapSID answers now. A hook that fails is run
// again by the drain loop (retryRehooks). Caller does not hold l.mu.
func (l *LocalSIDSet) notifyEndedDrains(owner bpf.OwnerTag, vrfs []string, skip string) {
	slices.Sort(vrfs)
	for _, vrf := range slices.Compact(vrfs) {
		if vrf == skip {
			continue
		}
		if err := l.changed(vrf, nil); err != nil {
			l.setRehook(owner, vrf, true)
		}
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
// A drain that fails keeps its record, as restored, and the others are
// still confirmed: failed joins their errors. err is a write-back that
// failed (catchUp), after which nothing may act.
func (l *LocalSIDSet) adoptRestoredDrains(owner bpf.OwnerTag) (failed, err error) {
	for _, got := range l.drainsOf(owner) {
		if !got.fromInventory || got.drain.phase == drainRemoving {
			continue
		}
		if err := l.catchUp(); err != nil {
			return failed, err
		}
		if err := l.adoptRestoredDrain(owner, got); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed, nil
}

// adoptRestoredDrain confirms one draining SID restored from the inventory
// (adoptRestoredDrains).
func (l *LocalSIDSet) adoptRestoredDrain(owner bpf.OwnerTag, got AllocatedSID) error {
	ok, auxIndex, err := l.pinnedDrain(owner, got)
	if err != nil {
		return fmt.Errorf("local sid %q: read the draining entry an earlier run installed: %w", got.Name, err)
	}
	if !ok {
		// Keep the reservation until PeerRoutesHeldUntil passes so peers
		// holding stale graceful-restart routes cannot collide with a new
		// SID allocated at the same address.
		if l.now().Before(l.peerRoutesHeldUntil) {
			return nil
		}
		return l.forceDrain(owner, got)
	}
	if err := l.grantAdopted(got.declaration(), auxIndex); err != nil {
		return err
	}
	l.updateDrain(owner, got.Name, got.generation, func(d *AllocatedSID) {
		d.auxIndex = auxIndex
		d.stranded, d.recoverOwnerless, d.fromInventory = false, false, false
		l.installs.Add(1)
	})
	if got.drain.phase.answers() && got.decapVRF != "" {
		// A held drain answers DecapSID again from here on.
		l.notifyEndedDrains(owner, []string{got.decapVRF}, "")
	}
	return nil
}

func (l *LocalSIDSet) pinnedDrain(owner bpf.OwnerTag, got AllocatedSID) (bool, uint32, error) {
	reader, readable := l.sids.(pinnedAuxReader)
	if !readable {
		return false, 0, nil
	}
	auxIndex, ok, err := l.pinnedAsDeclared(reader, owner, got.dispatchPrefix(), got.declaration(), got.generation)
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
	// A drain is never its name's newest record but when the current one
	// was removed first, which raised highGen already.
	if err := l.writeDropping(records, func() {
		l.removeDrainLocked(owner, got.Name, got.generation)
		l.trimHighGenLocked(owner, got.Name)
	}); err != nil {
		return err
	}
	l.logger.Info("removed a drained local SID",
		zap.String("owner", string(owner)), zap.String("name", got.Name), zap.String("sid", got.SID.String()))
	return nil
}

func (l *LocalSIDSet) releaseDraining(owner bpf.OwnerTag) error {
	return l.releaseDrainingIf(owner, nil, nil)
}

// releaseDrainingIf removes every draining SID of owner while allow (when
// non-nil) continues to return true. The ones keep names, if any, stay
// (ReleaseNotLeftIf, ReleaseNotAwaitedIf).
func (l *LocalSIDSet) releaseDrainingIf(owner bpf.OwnerTag, allow func() bool, keep func(AllocatedSID) bool) error {
	var firstErr error
	if keep != nil {
		l.awaitDrains(owner, keep)
	}
	for _, got := range l.drainsOf(owner) {
		if allow != nil && !allow() {
			break
		}
		if keep != nil && keep(got) {
			continue
		}
		// A write that failed for an earlier drain stops the rest.
		if err := l.catchUp(); err != nil {
			return errors.Join(firstErr, err)
		}
		if err := l.forceDrain(owner, got); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// awaitDrains makes owner's held drains keep names wait for their name's
// declaration again: without it expireRestored lets them drain.
func (l *LocalSIDSet) awaitDrains(owner bpf.OwnerTag, keep func(AllocatedSID) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.draining[owner] {
		if got := &l.draining[owner][i]; got.drain.phase == drainHeld && keep(*got) {
			got.awaitingRedeclare = true
		}
	}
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
	return l.drainWithHeadends(owner, now, named, nil)
}

// drainWithHeadends is drainStep for a plugin which can still hold a
// headend targeting a SID already in its grace period.
func (l *LocalSIDSet) drainWithHeadends(owner bpf.OwnerTag, now time.Time, named func(netip.Addr) bool, beforeRemove func(netip.Addr) error) (bool, error) {
	l.mu.Lock()
	replayed := !l.awaitReplay[owner]
	l.mu.Unlock()
	return l.drainStepAs(owner, now, named, replayed, beforeRemove)
}

// sampleNow returns the later of floor and l.now(), so delays from lock
// contention or withdrawal hooks advance the clock without overriding a
// synthetic future timestamp passed by a test.
func (l *LocalSIDSet) sampleNow(floor time.Time) time.Time {
	if cur := l.now(); cur.After(floor) {
		return cur
	}
	return floor
}

// drainStepAs is drainStep with replayed given: whether an empty route set
// from named means that no route names a SID.
func (l *LocalSIDSet) drainStepAs(owner bpf.OwnerTag, now time.Time, named func(netip.Addr) bool, replayed bool, beforeRemove func(netip.Addr) error) (bool, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if err := l.catchUp(); err != nil {
		return false, err
	}
	reresolve := false
	var errs []error
	if err := l.retryRehooks(owner); err != nil {
		errs = append(errs, err)
	}
	now = l.sampleNow(now)
	if !now.Before(l.peerRoutesHeldUntil) {
		if err := l.removeRestoredWithoutEntryLocked(owner); err != nil {
			errs = append(errs, err)
		}
	}
	for _, got := range l.drainsOf(owner) {
		now = l.sampleNow(now)
		ev := drainEvent{
			kind: evTick, now: now, named: named(got.SID),
			replayed: replayed && !got.fromInventory, decap: got.decapVRF != "",
			peerHeld: got.restored && now.Before(l.peerRoutesHeldUntil),
		}
		if _, action := got.drain.next(ev); action == actRemove && beforeRemove != nil {
			if err := beforeRemove(got.SID); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		again, err := l.stepDrain(owner, got, ev)
		reresolve = reresolve || again
		if err != nil {
			errs = append(errs, err)
		}
		// A write that failed in this step stops the rest, and nothing
		// is re-resolved: no route is withdrawn while the inventory may
		// be past memory.
		if err := l.catchUp(); err != nil {
			return false, errors.Join(append(errs, err)...)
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
	got, act := l.transition(owner, got, ev)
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

// transition moves got by ev. No event it is fed changes what is stored --
// only a settle does, and settles are written by setInstalled and
// settleReleasedLocked -- so memory takes the new state at once.
func (l *LocalSIDSet) transition(owner bpf.OwnerTag, got AllocatedSID, ev drainEvent) (AllocatedSID, drainAction) {
	next, act := got.drain.next(ev)
	if next.phase == drainExpired && got.drain.phase != drainExpired {
		l.logger.Warn("a draining local SID is still named by routes it no longer owns; withdrawing them",
			zap.String("owner", string(owner)), zap.String("name", got.Name), zap.String("sid", got.SID.String()),
			zap.Time("deadline", got.drain.deadline))
	}
	got.drain = next
	l.setDrain(owner, got)
	return got, act
}

// runDrainHook runs the change hook for a SID in phase hiding, so
// auto-advertise re-resolves without it, and feeds the result back. A
// failure returns it to the phase it left, running the hook again if it was
// held, so whatever the failed hook withdrew is advertised again (as
// prepareSIDRemoval does for a current SID). Hiding and removing on the way
// out of held are stored as held, so a forced removal writes nothing until
// its record goes after its entry.
func (l *LocalSIDSet) runDrainHook(owner bpf.OwnerTag, got AllocatedSID, now time.Time) error {
	hookErr := l.changed(got.decapVRF, nil)
	ev := drainEvent{kind: evHookOK, now: l.sampleNow(now)}
	if hookErr != nil {
		ev.kind = evHookFailed
	}
	got, act := l.transition(owner, got, ev)
	switch act {
	case actRehook:
		if err := l.changed(got.decapVRF, nil); err != nil {
			l.setRehook(owner, got.decapVRF, true)
			hookErr = errors.Join(hookErr, fmt.Errorf("advertise it again: %w", err))
		}
	case actRemove:
		return l.removeDraining(owner, got)
	}
	if hookErr != nil {
		return fmt.Errorf("local sid %q: re-resolve before removal: %w", got.Name, hookErr)
	}
	return nil
}

// setRehook records whether the change hook for owner's decap VRF must
// run again.
func (l *LocalSIDSet) setRehook(owner bpf.OwnerTag, vrf string, pending bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !pending {
		delete(l.rehook[owner], vrf)
		return
	}
	if l.rehook == nil {
		l.rehook = make(map[bpf.OwnerTag]map[string]bool)
	}
	if l.rehook[owner] == nil {
		l.rehook[owner] = make(map[string]bool)
	}
	l.rehook[owner][vrf] = true
}

// retryRehooks runs again each change hook of owner's that failed after a
// held drain changed what DecapSID answers (rehook), until it succeeds.
func (l *LocalSIDSet) retryRehooks(owner bpf.OwnerTag) error {
	l.mu.Lock()
	vrfs := make([]string, 0, len(l.rehook[owner]))
	for vrf := range l.rehook[owner] {
		vrfs = append(vrfs, vrf)
	}
	l.mu.Unlock()
	sort.Strings(vrfs)
	var errs []error
	for _, vrf := range vrfs {
		if err := l.changed(vrf, nil); err != nil {
			errs = append(errs, fmt.Errorf("local sid: resolve VRF %q again after a failed change hook: %w", vrf, err))
			continue
		}
		l.setRehook(owner, vrf, false)
	}
	return errors.Join(errs...)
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
//
// First, a drain restored from the inventory whose entry is not pinned as
// recorded is removed, as the owner's first reconcile would remove it: it
// serves nothing, and a held one would otherwise keep its record and its
// reservation for as long as the owner does not run.
func (l *LocalSIDSet) DrainWithoutRoutes(owner bpf.OwnerTag, now time.Time) error {
	gone := l.removeRestoredWithoutEntry(owner)
	_, err := l.drainStepAs(owner, now, func(netip.Addr) bool { return false }, false, nil)
	return errors.Join(gone, err)
}

// RestoredEntryPresent reports whether a drain restored from the inventory
// still has its recorded pinned entry in the map layer (or cannot be inspected
// here). False means removeRestoredWithoutEntry will remove it at the peer
// route horizon regardless of phase.
func (l *LocalSIDSet) RestoredEntryPresent(owner bpf.OwnerTag, got AllocatedSID) bool {
	if !got.fromInventory {
		return true
	}
	if _, readable := l.sids.(pinnedAuxReader); !readable {
		return true
	}
	ok, _, err := l.pinnedDrain(owner, got)
	return err != nil || ok
}

// removeRestoredWithoutEntry removes owner's drains restored from the
// inventory whose entry is not pinned as recorded, when the entries can be
// read at all.
func (l *LocalSIDSet) removeRestoredWithoutEntry(owner bpf.OwnerTag) error {
	if _, readable := l.sids.(pinnedAuxReader); !readable {
		return nil
	}
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if err := l.catchUp(); err != nil {
		return err
	}
	return l.removeRestoredWithoutEntryLocked(owner)
}

func (l *LocalSIDSet) removeRestoredWithoutEntryLocked(owner bpf.OwnerTag) error {
	if _, readable := l.sids.(pinnedAuxReader); !readable {
		return nil
	}
	var errs []error
	for _, got := range l.drainsOf(owner) {
		if !got.fromInventory || got.drain.phase == drainRemoving {
			continue
		}
		if err := l.catchUp(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		ok, _, err := l.pinnedDrain(owner, got)
		if err != nil {
			errs = append(errs, fmt.Errorf("local sid %q: read the draining entry an earlier run installed: %w", got.Name, err))
			continue
		}
		if ok {
			continue
		}
		if err := l.forceDrain(owner, got); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RetryRemovals retries the removal of owner's drains already removing,
// and advances nothing else: for a plugin being unregistered whose removal
// failed part way.
func (l *LocalSIDSet) RetryRemovals(owner bpf.OwnerTag, now time.Time) error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if err := l.catchUp(); err != nil {
		return err
	}
	var errs []error
	for _, got := range l.drainsOf(owner) {
		if got.drain.phase != drainRemoving {
			continue
		}
		if err := l.catchUp(); err != nil {
			return errors.Join(append(errs, err)...)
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
	if err := l.catchUp(); err != nil {
		return 0, err
	}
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
