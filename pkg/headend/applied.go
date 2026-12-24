package headend

import (
	"errors"
	"fmt"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// DefaultFullApplyInterval is how long a Reconciler applies an owner's
// declarations of one family as diffs against its record before it applies
// one in full again.
//
// A full apply reads what the owner holds from the maps and rewrites every
// declared entry, so it is what repairs an entry changed behind the
// reconciler's back: deleted or rewritten with another tool, or written
// under the owner's tag by something that does not go through the
// reconciler. A diff cannot see those. The interval bounds how long such a
// change survives an owner that keeps declaring.
const DefaultFullApplyInterval = 30 * time.Second

// appliedSet is what the reconciler knows one owner holds in one family
// because its own successful apply left it there.
type appliedSet struct {
	// entries are the entries the owner's last successful apply left, by
	// key, as written. Nil when only the count is known: counting a family
	// for the quota yields its keys, not values to diff against.
	entries map[ID]bpf.HeadendEntry
	held    int
	// readAt is when the maps were last read for this family, by a full
	// apply or a count. A diff does not move it.
	readAt time.Time
}

// fresh reports whether the record may stand in for reading the maps.
func (s *appliedSet) fresh(now time.Time, every time.Duration) bool {
	return s != nil && every > 0 && now.Sub(s.readAt) < every
}

// ownerApplied is one owner's records, by family, and the stamp of their
// current state.
type ownerApplied struct {
	sets  [2]*appliedSet
	stamp Stamp
}

// SetFullApplyInterval sets how long an owner's declarations are applied as
// diffs before one is applied in full again. Zero or less applies every
// declaration in full, which reads and rewrites the owner's whole set each
// time.
func (r *Reconciler) SetFullApplyInterval(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fullEvery = d
}

// ForgetApplied drops what the reconciler has recorded of owner's applies,
// so the owner's next declaration in each family is applied in full against
// the maps.
func (r *Reconciler) ForgetApplied(owner bpf.OwnerTag) {
	unlock := r.lockOwner(owner)
	defer unlock()
	r.forget(owner, AFv4, AFv6)
}

func (r *Reconciler) clock() (time.Time, time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now(), r.fullEvery
}

// record returns owner's record of one family, or nil. The caller holds
// the owner's lock, which is what keeps the record itself from changing.
func (r *Reconciler) record(owner bpf.OwnerTag, af Family) *appliedSet {
	if af != AFv4 && af != AFv6 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if recs := r.applied[owner]; recs != nil {
		return recs.sets[af]
	}
	return nil
}

func (r *Reconciler) setRecord(owner bpf.OwnerTag, af Family, rec *appliedSet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	recs := r.applied[owner]
	if recs == nil {
		recs = &ownerApplied{}
		r.applied[owner] = recs
	}
	recs.sets[af] = rec
	recs.stamp = r.nextStampLocked()
}

// nextStampLocked returns a stamp no state of any owner's records has had.
// The caller holds r.mu.
func (r *Reconciler) nextStampLocked() Stamp {
	r.stamps++
	return r.stamps
}

// stamp returns the stamp of owner's records, zero when it has none.
func (r *Reconciler) stamp(owner bpf.OwnerTag) Stamp {
	r.mu.Lock()
	defer r.mu.Unlock()
	if recs := r.applied[owner]; recs != nil {
		return recs.stamp
	}
	return 0
}

// touch gives owner's records a new stamp after they were changed in
// place, and returns it. The caller holds the owner's lock.
func (r *Reconciler) touch(owner bpf.OwnerTag) Stamp {
	r.mu.Lock()
	defer r.mu.Unlock()
	recs := r.applied[owner]
	if recs == nil {
		return 0
	}
	recs.stamp = r.nextStampLocked()
	return recs.stamp
}

// forget drops owner's records of the given families. Every change to what
// an owner holds that does not go through a set apply calls it, so a record
// never describes entries that have since moved.
func (r *Reconciler) forget(owner bpf.OwnerTag, afs ...Family) {
	r.mu.Lock()
	defer r.mu.Unlock()
	recs := r.applied[owner]
	if recs == nil {
		return
	}
	for _, af := range afs {
		if af == AFv4 || af == AFv6 {
			recs.sets[af] = nil
		}
	}
	recs.stamp = r.nextStampLocked()
	if recs.sets[AFv4] == nil && recs.sets[AFv6] == nil {
		delete(r.applied, owner)
	}
}

// heldFor counts a family the apply does not declare from a fresh record,
// and otherwise from the maps, keeping the count for the next apply.
func (r *Reconciler) heldFor(owner bpf.OwnerTag, now time.Time, every time.Duration) heldCount {
	return func(af Family) (int, error) {
		if rec := r.record(owner, af); rec.fresh(now, every) {
			return rec.held, nil
		}
		held, err := ownedIDs(r.maps, owner, af)
		if err != nil {
			return 0, err
		}
		r.setRecord(owner, af, &appliedSet{held: len(held), readAt: now})
		return len(held), nil
	}
}

// applyRecorded applies sets for owner, each family as a diff against its
// record when the record is fresh and in full otherwise, and records the
// result. The caller holds the owner's lock.
//
// A failure before the maps change leaves the records as they were. One
// after drops the records of the declared families: the apply is not a
// transaction, so how far it got is known only by reading the maps, which
// the next apply then does in full.
func (r *Reconciler) applyRecorded(owner bpf.OwnerTag, sets []familySet, quota int) (Result, bool, error) {
	now, every := r.clock()
	for i := range sets {
		if rec := r.record(owner, sets[i].af); rec.fresh(now, every) && rec.entries != nil {
			sets[i].base = rec
		}
	}
	res, touched, err := applyFamilySets(r.maps, r.leases, owner, sets, quota, r.heldFor(owner, now, every))
	if err != nil {
		if touched {
			for _, x := range sets {
				r.forget(owner, x.af)
			}
		}
		return res, touched, err
	}
	for i := range sets {
		r.setRecord(owner, sets[i].af, sets[i].recordAfter(now))
	}
	return res, false, nil
}

// recordAfter is the record a successful apply of x leaves: the declared
// set. A full apply starts a new one, read from the maps at now; a diff
// updates its base in place and keeps the time the maps were last read.
func (x *familySet) recordAfter(now time.Time) *appliedSet {
	if x.base == nil {
		entries := make(map[ID]bpf.HeadendEntry, len(x.keys))
		for _, key := range x.keys {
			entries[key] = *x.byID[key]
		}
		return &appliedSet{entries: entries, held: len(entries), readAt: now}
	}
	for _, key := range x.stale {
		delete(x.base.entries, key)
	}
	for _, key := range x.write {
		x.base.entries[key] = *x.byID[key]
	}
	x.base.held = len(x.base.entries)
	return x.base
}

// ErrUnsoundRecord: the owner reserves a key without an entry, so what the
// maps hold cannot become its record.
var ErrUnsoundRecord = errors.New("owner reserves keys without entries")

// AdoptHeld makes what the maps hold under owner the reconciler's record of
// the owner's applies, leasing every key, as a full apply that declared
// exactly that would, but without writing. It returns the record's stamp,
// for ApplyDelta: a later declaration then writes only what differs. It is
// for an owner whose entries an earlier run of the daemon wrote. A key the
// owner reserves without an entry makes the record unsound: it returns
// ErrUnsoundRecord. On an error nothing is recorded or leased.
func (r *Reconciler) AdoptHeld(owner bpf.OwnerTag) (Stamp, error) {
	if owner == "" {
		return 0, bpf.ErrEmptyOwner
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	r.forget(owner, AFv4, AFv6)
	now, _ := r.clock()
	var (
		recs  [2]*appliedSet
		taken [2][]string
	)
	release := func() {
		for _, af := range []Family{AFv4, AFv6} {
			releaseAll(r.leases, af, taken[af], owner)
		}
	}
	for _, af := range []Family{AFv4, AFv6} {
		held, err := OwnedEntries(r.maps, owner, af)
		if err != nil {
			release()
			return 0, err
		}
		reserved, err := ownedIDs(r.maps, owner, af)
		if err != nil {
			release()
			return 0, err
		}
		if len(reserved) != len(held) {
			release()
			return 0, fmt.Errorf("adopt %s: %w: %d keys reserved, %d entries", af, ErrUnsoundRecord, len(reserved), len(held))
		}
		entries := make(map[ID]bpf.HeadendEntry, len(held))
		ids := make([]ID, 0, len(held))
		for _, d := range held {
			id, err := Key(af, d)
			if err != nil || d.Entry == nil {
				release()
				return 0, fmt.Errorf("adopt %s entry %q: %w", af, d.TriggerPrefix, errors.Join(err, errNilEntry(d.Entry)))
			}
			entries[id] = *d.Entry
			ids = append(ids, id)
		}
		if r.leases != nil {
			taken[af], err = r.leases.AcquireAll(af.leaseKind(), leaseKeys(ids), owner)
			if err != nil {
				release()
				return 0, err
			}
		}
		recs[af] = &appliedSet{entries: entries, held: len(entries), readAt: now}
	}
	for _, af := range []Family{AFv4, AFv6} {
		r.setRecord(owner, af, recs[af])
	}
	return r.stamp(owner), nil
}

func errNilEntry(e *bpf.HeadendEntry) error {
	if e == nil {
		return errors.New("no entry")
	}
	return nil
}
