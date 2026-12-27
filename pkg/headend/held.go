package headend

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
)

func isPolicyRefusal(err error) bool {
	var over *ownership.QuotaError
	return errors.As(err, &over) || errors.Is(err, bpf.ErrEntryOwnerMismatch) || errors.Is(err, ownership.ErrLeaseHeld)
}

func isPurePolicyRefusal(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := joined.Unwrap()
		if len(parts) == 0 {
			return false
		}
		for _, part := range parts {
			if part != nil && !isPurePolicyRefusal(part) {
				return false
			}
		}
		return true
	}
	return isPolicyRefusal(err)
}

// LeaseHeld records and leases the entries an earlier run left under owner in
// family af, dropping any reconciler diff record for the family.
func (r *Reconciler) LeaseHeld(owner bpf.OwnerTag, af Family, held []Desired) (map[ID]bpf.HeadendEntry, error) {
	if owner == "" {
		return nil, bpf.ErrEmptyOwner
	}
	if af != AFv4 && af != AFv6 {
		return nil, fmt.Errorf("invalid headend family %d", af)
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	r.forget(owner, af)
	entries := make(map[ID]bpf.HeadendEntry, len(held))
	ids := make([]ID, 0, len(held))
	for _, d := range held {
		if d.Entry == nil {
			return nil, fmt.Errorf("adopt %s entry %q: no entry", af, d.TriggerPrefix)
		}
		id, err := Key(af, d)
		if err != nil {
			return nil, fmt.Errorf("adopt %s entry %q: %w", af, d.TriggerPrefix, err)
		}
		entries[id] = *d.Entry
		ids = append(ids, id)
	}
	if r.leases != nil && len(ids) > 0 {
		if _, err := r.leases.AcquireAll(af.leaseKind(), leaseKeys(ids), owner); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// ApplyOutsideHeld reconciles desired while held entries stay untouched in the
// map. Declared keys inside held are returned in waiting without map writes;
// keys outside held are written, updated or deleted against live in place.
// dirtyLive tracks live keys whose last write or delete failed so their leases
// stay held and later applies retry them. Work scales only with desired and
// live, never with held.
func (r *Reconciler) ApplyOutsideHeld(
	owner bpf.OwnerTag, af Family, held, live map[ID]bpf.HeadendEntry, dirtyLive map[ID]bool,
	desired []Desired, otherDeclared int, otherHeld bool, quota int,
) (map[ID]bpf.HeadendEntry, Result, bool, error) {
	if owner == "" {
		return nil, Result{}, false, bpf.ErrEmptyOwner
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	now, every := r.clock()
	r.forget(owner, af)

	var present [2]bool
	set := familySet{af: af, desired: desired}
	if err := prepareFamilySet(r.maps, &set, &present); err != nil {
		return nil, Result{}, false, err
	}
	waiting := make(map[ID]bpf.HeadendEntry)
	nextLive := make(map[ID]*bpf.HeadendEntry)
	var liveKeys []ID
	for _, key := range set.keys {
		entry := set.byID[key]
		if _, isHeld := held[key]; isHeld {
			waiting[key] = *entry
			continue
		}
		nextLive[key] = entry
		liveKeys = append(liveKeys, key)
	}
	err := r.checkOutsideHeldLimits(owner, af, now, every, len(held)+len(nextLive), len(set.keys), otherDeclared, otherHeld, quota)
	write := planLiveWrites(live, dirtyLive, nextLive, liveKeys)
	stale := undeclared(live, nextLive)
	if err == nil {
		err = r.checkHeldAndLiveOwnership(owner, af, waiting, write)
	}
	if err == nil && r.leases != nil && len(liveKeys) > 0 {
		_, err = r.leases.AcquireAll(af.leaseKind(), leaseKeys(liveKeys), owner)
	}
	if err != nil {
		res, dirty, perr := r.pruneRefusedLive(owner, af, live, dirtyLive, stale, err)
		return nil, res, dirty, perr
	}
	res, dirty, err := r.applyLiveDiff(owner, af, live, dirtyLive, nextLive, stale, write, liveKeys)
	if err != nil {
		return nil, res, dirty, err
	}
	res.Unchanged = len(set.keys) - len(write)
	return waiting, res, false, nil
}

func (r *Reconciler) checkOutsideHeldLimits(
	owner bpf.OwnerTag, af Family, now time.Time, every time.Duration,
	inMap, declared, otherDeclared int, otherHeld bool, quota int,
) error {
	if err := enforceCapacity(r.maps, af, inMap); err != nil || quota < 0 {
		return err
	}
	other := otherDeclared
	if !otherHeld {
		otherAF := AFv6
		if af == AFv6 {
			otherAF = AFv4
		}
		var err error
		other, err = r.heldFor(owner, now, every)(otherAF)
		if err != nil {
			return err
		}
	}
	return enforceEntryQuota(declared+other, quota)
}

func planLiveWrites(live map[ID]bpf.HeadendEntry, dirtyLive map[ID]bool, nextLive map[ID]*bpf.HeadendEntry, keys []ID) []ID {
	var write []ID
	for _, key := range keys {
		if old, ok := live[key]; !ok || dirtyLive[key] || old != *nextLive[key] {
			write = append(write, key)
		}
	}
	sortIDs(write)
	return write
}

func (r *Reconciler) checkHeldAndLiveOwnership(owner bpf.OwnerTag, af Family, waiting map[ID]bpf.HeadendEntry, write []ID) error {
	if r.leases != nil {
		for key := range waiting {
			if holder, ok := r.leases.HolderOf(af.leaseKind(), leaseKey(key)); ok && holder != owner {
				return &ownership.LeaseError{Kind: af.leaseKind(), Key: leaseKey(key), Holder: holder}
			}
		}
	}
	if len(write) == 0 {
		return nil
	}
	return checkSetOwnership(r.maps, r.leases, owner, []familySet{{af: af, write: write}})
}

func (r *Reconciler) pruneRefusedLive(
	owner bpf.OwnerTag, af Family, live map[ID]bpf.HeadendEntry, dirtyLive map[ID]bool, stale []ID, refusal error,
) (Result, bool, error) {
	if !isPolicyRefusal(refusal) {
		return Result{}, false, refusal
	}
	var res Result
	if len(stale) == 0 {
		return res, false, refusal
	}
	derr := r.deleteLiveKeys(owner, af, live, dirtyLive, stale, &res)
	return res, derr != nil, errors.Join(refusal, derr)
}

func (r *Reconciler) deleteLiveKeys(
	owner bpf.OwnerTag, af Family, live map[ID]bpf.HeadendEntry, dirtyLive map[ID]bool, stale []ID, res *Result,
) error {
	for _, key := range stale {
		if err := deleteHeadend(r.maps, af, key, owner); err != nil {
			if dirtyLive != nil {
				dirtyLive[key] = true
			}
			return fmt.Errorf("apply %s set: prune %q: %w", af, key, err)
		}
		if r.leases != nil {
			r.leases.Release(af.leaseKind(), leaseKey(key), owner)
		}
		delete(live, key)
		delete(dirtyLive, key)
		res.Pruned++
	}
	return nil
}

func (r *Reconciler) applyLiveDiff(
	owner bpf.OwnerTag, af Family, live map[ID]bpf.HeadendEntry, dirtyLive map[ID]bool,
	nextLive map[ID]*bpf.HeadendEntry, stale, write, liveKeys []ID,
) (Result, bool, error) {
	var res Result
	if err := r.deleteLiveKeys(owner, af, live, dirtyLive, stale, &res); err != nil {
		r.releaseUnwrittenLive(owner, af, live, liveKeys)
		return res, true, err
	}
	for i, key := range write {
		_, existed := live[key]
		if err := createHeadend(r.maps, af, key, nextLive[key], owner); err != nil {
			if existed && dirtyLive != nil {
				dirtyLive[key] = true
			}
			r.releaseUnwrittenLive(owner, af, live, write[i:])
			return res, existed, fmt.Errorf("apply %s set: write %q: %w", af, key, err)
		}
		if existed {
			res.Updated++
		} else {
			res.Created++
		}
		live[key] = *nextLive[key]
		delete(dirtyLive, key)
	}
	return res, false, nil
}

func (r *Reconciler) releaseUnwrittenLive(owner bpf.OwnerTag, af Family, live map[ID]bpf.HeadendEntry, keys []ID) {
	if r.leases == nil {
		return
	}
	for _, key := range keys {
		if _, ok := live[key]; !ok {
			r.leases.Release(af.leaseKind(), leaseKey(key), owner)
		}
	}
}

// ReleaseHeld ends the hold of family af by diffing desired against held and
// live once (or against the maps in full when dirty is true). Validation errors
// return released=false, retryable=false; pure policy refusals end the hold
// with retryable=false; map read/write/delete errors return retryable=true.
func (r *Reconciler) ReleaseHeld(
	owner bpf.OwnerTag, af Family, held, live map[ID]bpf.HeadendEntry,
	dirty bool, desired []Desired, otherDeclared int, otherHeld bool, quota int,
) (res Result, released, retryable bool, err error) {
	if owner == "" {
		return Result{}, false, false, bpf.ErrEmptyOwner
	}
	unlock := r.lockOwner(owner)
	defer unlock()

	var present [2]bool
	probe := familySet{af: af, desired: desired}
	if err := prepareFamilySet(r.maps, &probe, &present); err != nil {
		return Result{}, false, false, err
	}
	now, every := r.clock()
	countOther := r.heldFor(owner, now, every)
	if otherHeld {
		countOther = func(Family) (int, error) { return otherDeclared, nil }
	}
	merged := make(map[ID]bpf.HeadendEntry, len(held)+len(live))
	maps.Copy(merged, held)
	maps.Copy(merged, live)
	var base *appliedSet
	if dirty {
		r.releaseLostMergedLeases(owner, af, merged)
	} else {
		base = &appliedSet{entries: merged, held: len(merged), readAt: now}
	}
	sets := []familySet{{af: af, desired: desired, base: base}}
	res, touched, err := applyFamilySets(r.maps, r.leases, owner, sets, quota, countOther)
	if !dirty && errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		r.releaseLostMergedLeases(owner, af, merged)
		if touched {
			res, err = r.retryReleaseFromMaps(owner, af, desired, quota, countOther, res)
			if err == nil {
				r.forget(owner, af)
				return res, true, false, nil
			}
		}
	}
	if err != nil {
		r.forget(owner, af)
		pure := isPurePolicyRefusal(err)
		return res, true, !pure, err
	}
	r.setRecord(owner, af, sets[0].recordAfter(now))
	return res, true, false, nil
}

// ApplyReleaseRetry applies desired against the maps for a release retry,
// reporting retryable=false on validation or pure policy refusals.
func (r *Reconciler) ApplyReleaseRetry(owner bpf.OwnerTag, af Family, desired []Desired, quota int) (Result, bool, error) {
	if owner == "" {
		return Result{}, false, bpf.ErrEmptyOwner
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	var present [2]bool
	probe := familySet{af: af, desired: desired}
	if err := prepareFamilySet(r.maps, &probe, &present); err != nil {
		return Result{}, false, err
	}
	res, _, err := r.applyRecorded(owner, []familySet{{af: af, desired: desired}}, quota)
	if err != nil {
		return res, !isPurePolicyRefusal(err), err
	}
	return res, false, nil
}

func (r *Reconciler) releaseLostMergedLeases(owner bpf.OwnerTag, af Family, merged map[ID]bpf.HeadendEntry) {
	if r.leases == nil || len(merged) == 0 {
		return
	}
	owned, err := ownedIDs(r.maps, owner, af)
	if err != nil {
		return
	}
	for id := range merged {
		if _, ok := owned[id]; !ok {
			r.leases.Release(af.leaseKind(), leaseKey(id), owner)
		}
	}
}

func (r *Reconciler) retryReleaseFromMaps(
	owner bpf.OwnerTag, af Family, desired []Desired, quota int, countOther heldCount, prev Result,
) (Result, error) {
	sets := []familySet{{af: af, desired: desired}}
	res, _, err := applyFamilySets(r.maps, r.leases, owner, sets, quota, countOther)
	res.Pruned += prev.Pruned
	return res, err
}
