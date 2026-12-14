package cplane

import (
	"fmt"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Every inventory write goes through write. Two rules hang on it.
//
// A reservation is given back only once no record the inventory may still
// hold names it: after a successful write that leaves it out. A failed write
// may still have reached the disk (a rename whose directory sync failed), so
// what it held counts as on disk until a later write succeeds. A failed
// write that dropped a record therefore never loses that record's
// reservation, and the next successful write gives it back, without a
// restart.
//
// Once a write failed, the inventory may hold something memory does not
// until a write succeeds (behind). Nothing acts meanwhile: every operation
// first writes memory back (catchUp) and refuses if that fails. A crash
// during a write -- before it returns, or before the write-back after it
// failed -- leaves either the old or the new snapshot. The only stored
// change of a drain is a settle, written only once its durable trigger
// holds (its name's SID installed and pinned, or a set without the name
// committed), so both are states a restart may resume from. A forced
// removal writes nothing until the record goes after the entry; a crash in
// between leaves a held record serving nothing, which the owner's first
// reconcile or unregistering removes (unregistering removes the plugin
// from the store only after its SIDs).
//
// Memory holds, for each name, a generation at least as high as any record
// of it the inventory may hold: every write records what memory holds, a
// removal drops a record from memory only after its write succeeded, and
// the one record memory drops first -- a current SID replaced at another
// address -- is replaced by a higher generation. So nextGeneration, which
// counts memory, starts a name again at generation 0 only when no record
// of it is left anywhere; until then it continues past the highest
// generation the name has had (highGen), which the inventory keeps on the
// name's draining records.

// write saves records as the whole inventory and, once that succeeded,
// gives back every reservation no longer recorded.
func (l *LocalSIDSet) write(records []sidRecord) error {
	return l.writeDropping(records, nil)
}

// writeDropping is write for a removal, whose records leave out the record
// it removes: once the write succeeded, dropLocked takes that record out of
// memory, under l.mu, before any reservation goes back, so no reservation
// given back is still named in memory.
func (l *LocalSIDSet) writeDropping(records []sidRecord, dropLocked func()) error {
	err := l.inventory.save(records)
	l.mu.Lock()
	if err != nil {
		for _, r := range records {
			l.onDisk[r.reservation().Key] = true
		}
		l.behind = true
		l.mu.Unlock()
		return err
	}
	l.behind = false
	if dropLocked != nil {
		dropLocked()
	}
	kept := make(map[string]bool, len(records))
	for _, r := range records {
		kept[r.reservation().Key] = true
	}
	var released []string
	for key := range l.onDisk {
		if !kept[key] {
			released = append(released, key)
		}
	}
	l.onDisk = kept
	l.mu.Unlock()
	for _, key := range released {
		l.persistentAlloc.ReleaseReservedSID(key)
	}
	return nil
}

// CatchUp is catchUp for a caller about to act around the local SID set --
// withdrawing the routes naming its SIDs -- before it calls into the set.
func (l *LocalSIDSet) CatchUp() error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	return l.catchUp()
}

// catchUp writes the inventory as memory holds it when a write failed since
// the last one that succeeded, so nothing acts while the inventory may be
// past memory. Called with opMu held, before anything else.
func (l *LocalSIDSet) catchUp() error {
	if l.inventory == nil {
		return nil
	}
	l.mu.Lock()
	behind := l.behind
	l.mu.Unlock()
	if !behind {
		return nil
	}
	if err := l.write(l.inventoryRecords("", "")); err != nil {
		return fmt.Errorf("local SID inventory: write back what this run holds after a failed write: %w", err)
	}
	return nil
}

// drainKey names one draining SID.
type drainKey struct {
	name       string
	generation uint32
}

// writePhases writes the inventory as memory holds it but with owner's
// drains in to at their new state, before memory takes it: a stored phase
// is on disk before anything acts on it. If the write fails, the inventory
// is written back as memory holds it, so a write that reached the disk
// before failing does not leave it past memory; memory stays where it was.
func (l *LocalSIDSet) writePhases(owner bpf.OwnerTag, to map[drainKey]drainState) error {
	records := l.inventoryRecordsExcept(func(bpf.OwnerTag, AllocatedSID, bool) bool { return false })
	for i := range records {
		r := &records[i]
		next, ok := to[drainKey{r.Name, r.Generation}]
		if !ok || !r.Draining || r.Owner != owner {
			continue
		}
		r.DrainDeadline = max(next.deadline.Unix(), 1)
		r.DrainPhase = next.stored().String()
	}
	err := l.write(records)
	if err == nil {
		return nil
	}
	if back := l.write(l.inventoryRecords("", "")); back != nil {
		l.logger.Warn("could not write the inventory back after a failed write; it may hold a drain past what this run does",
			zap.String("owner", string(owner)), zap.Error(back))
	}
	return err
}
