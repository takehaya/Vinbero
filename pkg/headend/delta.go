package headend

import (
	"errors"
	"fmt"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// Stamp names one state of an owner's records. Every change to the
// records -- an apply of either kind, a forget, a write or delete outside
// a set -- gives the owner a stamp no earlier state had, and an owner with
// no records has none (zero).
type Stamp uint64

// Change is one entry of a delta: Desired is created or overwritten, or,
// with Remove, the entry at its VRF and trigger prefix is deleted (Entry is
// then ignored).
type Change struct {
	Family  Family
	Desired Desired
	Remove  bool
}

// ApplyDelta applies changes to the owner's entries as a diff against the
// records the caller's last apply left, and returns the stamp of the
// records it leaves.
//
// since is the stamp the caller's last successful ApplyDelta returned. The
// caller vouches that changes turn the set it applied then into the set it
// wants now. The delta is applied only when that holds for the reconciler
// too: since is the owner's current stamp, so nothing else has changed the
// records, and both families' records are fresh enough to stand in for the
// maps. Otherwise full is applied instead, both families, exactly as
// ApplySets applies them -- which is also how the full apply that repairs
// changes made behind the reconciler's back still runs at least once per
// full-apply interval. full returns the owner's whole desired set after the
// changes.
//
// A delta is validated, counted against quota and checked for ownership as
// a whole before anything is written. It removes before it writes, in
// sorted order per family. Like ApplySets it is not a transaction: a
// failure after the maps began to change drops the owner's records, so the
// next apply reads the maps in full, and the returned stamp is zero. A
// refusal before anything was written -- a bad change, the quota, another
// owner's key or lease, a failed owner lookup -- leaves the records as
// they were and returns since: the caller's set is still what it applied
// then, so its next apply is a delta again when since was good for one.
// ChangedMaps tells the two failures apart.
func (r *Reconciler) ApplyDelta(owner bpf.OwnerTag, since Stamp, changes []Change, quota int, full func() (v4, v6 []Desired)) (Result, Stamp, error) {
	if owner == "" {
		return Result{}, 0, bpf.ErrEmptyOwner
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	recs, ok := r.deltaBase(owner, since)
	if !ok {
		v4, v6 := full()
		res, touched, err := r.applyRecorded(owner, []familySet{{af: AFv4, desired: v4, group: true}, {af: AFv6, desired: v6, group: true}}, quota)
		switch {
		case err != nil && touched:
			return res, 0, &changedMapsError{err}
		case err != nil:
			return res, since, err
		}
		return res, r.stamp(owner), nil
	}
	d := deltaApply{ops: r.maps, leases: r.leases, owner: owner, recs: recs}
	if err := d.prepare(changes); err != nil {
		return Result{}, since, err
	}
	if err := d.checkQuota(quota); err != nil {
		return Result{}, since, err
	}
	if d.empty() {
		return Result{Unchanged: d.unchanged}, since, nil
	}
	res, touched, err := d.apply()
	if err != nil {
		if touched {
			r.forget(owner, AFv4, AFv6)
			return res, 0, &changedMapsError{err}
		}
		return res, since, err
	}
	return res, r.touch(owner), nil
}

// changedMapsError is the failure of an ApplyDelta after the maps began
// to change. It reads as the failure itself.
type changedMapsError struct{ err error }

func (e *changedMapsError) Error() string { return e.err.Error() }
func (e *changedMapsError) Unwrap() error { return e.err }

// ChangedMaps reports whether err is the failure of an ApplyDelta that
// had begun to change the maps: what the owner holds is then known only
// by reading them. Any other failure of ApplyDelta wrote nothing.
func ChangedMaps(err error) bool {
	var changed *changedMapsError
	return errors.As(err, &changed)
}

// deltaBase returns the owner's records when a delta since the given stamp
// may be applied against them.
func (r *Reconciler) deltaBase(owner bpf.OwnerTag, since Stamp) ([2]*appliedSet, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [2]*appliedSet
	recs := r.applied[owner]
	if since == 0 || recs == nil || recs.stamp != since {
		return out, false
	}
	now := r.now()
	for _, af := range []Family{AFv4, AFv6} {
		rec := recs.sets[af]
		if !rec.fresh(now, r.fullEvery) || rec.entries == nil {
			return out, false
		}
		out[af] = rec
	}
	return out, true
}

// deltaApply is one ApplyDelta: the records it diffs against and, per
// family, the entries it writes and removes, in sorted order.
type deltaApply struct {
	ops    MapOps
	leases *ownership.Leases
	owner  bpf.OwnerTag
	recs   [2]*appliedSet
	write  [2][]ID
	values [2]map[ID]*bpf.HeadendEntry
	remove [2][]ID
	// unchanged counts written entries the record already held as is.
	unchanged int
}

func (d *deltaApply) empty() bool {
	return len(d.write[AFv4])+len(d.write[AFv6])+len(d.remove[AFv4])+len(d.remove[AFv6]) == 0
}

// prepare validates the changes and keeps, per family, the writes that
// change the record and the removals of entries the record holds.
func (d *deltaApply) prepare(changes []Change) error {
	var named [2]map[ID]bool
	for _, c := range changes {
		if c.Family != AFv4 && c.Family != AFv6 {
			return fmt.Errorf("invalid headend family %d", c.Family)
		}
		key, err := d.changeKey(c)
		if err != nil {
			return err
		}
		if named[c.Family] == nil {
			named[c.Family] = map[ID]bool{}
		}
		if named[c.Family][key] {
			return fmt.Errorf("apply %s delta: %q named twice", c.Family, key)
		}
		named[c.Family][key] = true
		d.plan(c, key)
	}
	for _, af := range []Family{AFv4, AFv6} {
		sortIDs(d.write[af])
		sortIDs(d.remove[af])
	}
	return nil
}

// changeKey is the canonical key of a change, refusing what ApplySets
// refuses: a malformed prefix, a missing entry, a VRF the maps cannot hold.
func (d *deltaApply) changeKey(c Change) (ID, error) {
	prefix, err := canonicalPrefix(c.Family, c.Desired.TriggerPrefix)
	if err != nil {
		return ID{}, err
	}
	key := ID{VRF: c.Desired.VRF, Prefix: prefix}
	if !c.Remove && c.Desired.Entry == nil {
		return ID{}, fmt.Errorf("apply %s delta: nil entry for %q", c.Family, c.Desired.TriggerPrefix)
	}
	if key.VRF != vrf.GlobalVRFID && !holdsVRFs(d.ops) {
		return ID{}, fmt.Errorf("apply %s delta: %s: %w", c.Family, key, ErrGlobalVRFOnly)
	}
	return key, nil
}

func (d *deltaApply) plan(c Change, key ID) {
	old, held := d.recs[c.Family].entries[key]
	if c.Remove {
		if held {
			d.remove[c.Family] = append(d.remove[c.Family], key)
		}
		return
	}
	if held && old == *c.Desired.Entry {
		d.unchanged++
		return
	}
	if d.values[c.Family] == nil {
		d.values[c.Family] = map[ID]*bpf.HeadendEntry{}
	}
	d.values[c.Family][key] = c.Desired.Entry
	d.write[c.Family] = append(d.write[c.Family], key)
}

// checkQuota refuses an owner total after the delta above quota, or a
// family above its map's capacity.
func (d *deltaApply) checkQuota(quota int) error {
	// A lower limit must not prevent the owner from shedding entries.
	if len(d.write[AFv4])+len(d.write[AFv6]) == 0 && !d.empty() {
		return nil
	}
	total := 0
	for _, af := range []Family{AFv4, AFv6} {
		rec := d.recs[af]
		n := len(rec.entries) - len(d.remove[af])
		for _, key := range d.write[af] {
			if _, ok := rec.entries[key]; !ok {
				n++
			}
		}
		if err := enforceCapacity(d.ops, af, n); err != nil {
			return err
		}
		total += n
	}
	if quota < 0 {
		return nil
	}
	return enforceEntryQuota(total, quota)
}

// apply checks ownership and takes leases for the writes, then removes and
// writes, updating the records in place as each map operation succeeds.
// touched reports a failure after the maps began to change.
func (d *deltaApply) apply() (res Result, touched bool, err error) {
	if err := d.checkOwnership(); err != nil {
		return res, false, err
	}
	if err := d.takeLeases(); err != nil {
		return res, false, err
	}
	res.Unchanged = d.unchanged
	for _, af := range []Family{AFv4, AFv6} {
		if err := d.removeFamily(af, &res); err != nil {
			d.releaseUnwritten()
			return res, true, err
		}
	}
	for _, af := range []Family{AFv4, AFv6} {
		if err := d.writeFamily(af, &res); err != nil {
			d.releaseUnwritten()
			return res, true, err
		}
	}
	return res, false, nil
}

func (d *deltaApply) checkOwnership() error {
	sets := make([]familySet, 0, 2)
	for _, af := range []Family{AFv4, AFv6} {
		if len(d.write[af]) > 0 {
			sets = append(sets, familySet{af: af, write: d.write[af]})
		}
	}
	return checkSetOwnership(d.ops, d.leases, d.owner, sets)
}

// takeLeases leases every key the delta writes. On failure it releases
// what it took.
func (d *deltaApply) takeLeases() error {
	if d.leases == nil {
		return nil
	}
	var taken [2][]string
	for _, af := range []Family{AFv4, AFv6} {
		if len(d.write[af]) == 0 {
			continue
		}
		keys, err := d.leases.AcquireAll(af.leaseKind(), leaseKeys(d.write[af]), d.owner)
		if err != nil {
			for _, done := range []Family{AFv4, AFv6} {
				releaseAll(d.leases, done, taken[done], d.owner)
			}
			return err
		}
		taken[af] = keys
	}
	return nil
}

// releaseUnwritten frees, after a failure, the leases on keys the delta
// was to write and the owner holds no entry for, so a lease never outlives
// the entry it was taken for. A key written before the failure is in the
// record and keeps its lease.
func (d *deltaApply) releaseUnwritten() {
	if d.leases == nil {
		return
	}
	for _, af := range []Family{AFv4, AFv6} {
		for _, key := range d.write[af] {
			if _, held := d.recs[af].entries[key]; !held {
				d.leases.Release(af.leaseKind(), leaseKey(key), d.owner)
			}
		}
	}
}

func (d *deltaApply) removeFamily(af Family, res *Result) error {
	rec := d.recs[af]
	for _, key := range d.remove[af] {
		if err := deleteHeadend(d.ops, af, key, d.owner); err != nil {
			return fmt.Errorf("apply %s delta: remove %q: %w", af, key, err)
		}
		if d.leases != nil {
			d.leases.Release(af.leaseKind(), leaseKey(key), d.owner)
		}
		delete(rec.entries, key)
		rec.held = len(rec.entries)
		res.Pruned++
	}
	return nil
}

func (d *deltaApply) writeFamily(af Family, res *Result) error {
	rec := d.recs[af]
	for _, key := range d.write[af] {
		value := d.values[af][key]
		if err := createHeadend(d.ops, af, key, value, d.owner); err != nil {
			return fmt.Errorf("apply %s delta: write %q: %w", af, key, err)
		}
		if _, ok := rec.entries[key]; ok {
			res.Updated++
		} else {
			res.Created++
		}
		rec.entries[key] = *value
		rec.held = len(rec.entries)
	}
	return nil
}

// Gone reports which of ids the owner no longer holds in family af: no
// entry, or another owner's. It is for a caller whose ApplyDelta failed
// after the maps began to change, to learn which of the removals it asked
// for took effect without reading the owner's whole set. It costs one
// owner lookup per key.
func (r *Reconciler) Gone(owner bpf.OwnerTag, af Family, ids []ID) (map[ID]bool, error) {
	if owner == "" {
		return nil, bpf.ErrEmptyOwner
	}
	if af != AFv4 && af != AFv6 {
		return nil, fmt.Errorf("invalid headend family %d", af)
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	gone := make(map[ID]bool, len(ids))
	for _, id := range ids {
		prefix, err := canonicalPrefix(af, id.Prefix)
		if err != nil {
			return nil, err
		}
		key := ID{VRF: id.VRF, Prefix: prefix}
		holder, found, err := getOwner(r.maps, af, key)
		if err != nil {
			return nil, fmt.Errorf("read %s owner of %q: %w", af, key, err)
		}
		if !found || holder != owner {
			gone[id] = true
		}
	}
	return gone, nil
}
