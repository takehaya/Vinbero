package bpf

import (
	"fmt"
	"slices"
	"time"

	"go.uber.org/zap"
)

// AuxReleaseGrace is how long an aux index stays allocated, with its aux
// intact, after the dispatch entry that referred to it was replaced, held or
// removed, or after its plugin freed it. A packet copies the entry when it is dispatched and reads
// the aux through the copied index later in the same XDP run; the index must
// not be zeroed, freed or reused under it.
var AuxReleaseGrace = time.Second

// auxRelease is an aux index waiting for its release. It is owned as builtin
// until then; a plugin's index is handed over when the plugin frees it.
type auxRelease struct {
	idx     uint32
	prefix  string // the SID that referred to it, for the log ("": unknown)
	due     time.Time
	inPlace bool // its SID was changed in place: never released early
	failed  bool // a try failed and was logged
}

// releaseAuxLater queues idx, which the entry at key no longer refers to,
// for ReleaseDueAux. Plugin-owned indices are left alone: they wait for
// PluginAuxFree or PluginAuxPurge. The release reads the entries first, so an
// index that one still refers to may be queued too and is kept (H15). The
// caller holds sidLifecycle.
func (m *MapOperations) releaseAuxLater(key *LpmKeyV6, idx uint32, inPlace bool) {
	if idx == 0 || m.auxAlloc.OwnerOf(idx) != AuxOwnerBuiltin {
		return
	}
	m.queueAuxRelease(auxRelease{
		idx: idx, prefix: lpmKeyV6ToString(key), due: m.sidNow().Add(AuxReleaseGrace), inPlace: inPlace})
}

// queueAuxRelease queues r, in place of an earlier release of the same index.
func (m *MapOperations) queueAuxRelease(r auxRelease) {
	m.auxReleases = slices.DeleteFunc(m.auxReleases, func(q auxRelease) bool {
		if q.idx == r.idx {
			r.inPlace = r.inPlace || q.inPlace
		}
		return q.idx == r.idx
	})
	m.auxReleases = append(m.auxReleases, r)
}

// discardAux releases idx, which no packet was dispatched with, at once. A
// failure leaves it queued. The caller holds sidLifecycle.
func (m *MapOperations) discardAux(key *LpmKeyV6, idx uint32) {
	m.releaseAuxLater(key, idx, false)
	m.releaseQueuedAux(func(r auxRelease) bool { return r.idx == idx })
}

// ReleaseDueAux releases the queued aux indices whose grace period has
// passed and returns how many it freed. One that cannot be released is
// logged once and tried again by the next call. vinberod calls it every
// AuxReleaseGrace; what a stop leaves is queued
// again by CollectUnreferencedBuiltinAux at the next start.
func (m *MapOperations) ReleaseDueAux() int {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	now := m.sidNow()
	return m.releaseQueuedAux(func(r auxRelease) bool { return !r.due.After(now) })
}

// makeAuxRoom releases the index that has waited longest before its time
// when no index is free, so that SIDs replaced or removed a moment ago do
// not make a create fail. The index of a SID changed in place always gets
// its time: that SID promises to lose no packet. An in-place change does not
// use this: it fails and keeps the old binding. The caller holds
// sidLifecycle.
func (m *MapOperations) makeAuxRoom() {
	for m.auxAlloc.full() {
		taken := false
		m.releaseQueuedAux(func(r auxRelease) bool {
			take := !taken && !r.inPlace && !r.failed
			taken = taken || take
			return take
		})
		if !taken {
			return
		}
	}
}

// releaseQueuedAux tries to release the queued indices take selects. Those
// that fail keep their place in the queue.
func (m *MapOperations) releaseQueuedAux(take func(auxRelease) bool) (freed int) {
	var kept, taken []auxRelease
	for _, r := range m.auxReleases {
		if take(r) {
			taken = append(taken, r)
		} else {
			kept = append(kept, r)
		}
	}
	if len(taken) == 0 {
		return 0
	}
	refs, scanErr := m.auxReferences()
	var failed []auxRelease
	for _, r := range taken {
		err := scanErr
		if err == nil {
			if _, used := refs[r.idx]; used {
				continue // the removal of that entry queues it again
			}
			err = m.releaseAux(r.idx)
		}
		if err == nil {
			freed++
			continue
		}
		if !r.failed {
			m.sidLog().Warn("aux index of a changed or removed SID not released; trying again",
				zap.Uint32("aux_index", r.idx), zap.String("prefix", r.prefix), zap.Error(err))
			r.failed = true
		}
		failed = append(failed, r)
	}
	m.auxReleases = append(failed, kept...)
	return freed
}

// withdrawGrant deletes the decap-VRF grant of entry, which is being removed
// from key; its owner row is still there. The SID of an operator has no
// grant, but in pinned maps of a version that freed plugin aux under its
// SIDs it can share its index with a SID that has one: that grant is not
// touched. The caller holds sidLifecycle.
func (m *MapOperations) withdrawGrant(key *LpmKeyV6, entry SidFunctionEntry) error {
	if entry.AuxIndex == 0 {
		return nil
	}
	if owner, owned, err := m.sidFunctionOwners.Lookup(key); err != nil {
		return err
	} else if owned && owner == OwnerRPC {
		return nil
	}
	return m.DeleteEndtVRFGrant(uint32(entry.AuxIndex))
}

// releaseAux frees an unreferenced builtin index, its decap-VRF grant first:
// an index is never free with a grant.
func (m *MapOperations) releaseAux(idx uint32) error {
	if err := m.DeleteEndtVRFGrant(idx); err != nil {
		return fmt.Errorf("withdraw its decap-VRF grant: %w", err)
	}
	m.freeBuiltinAux(idx)
	return nil
}
