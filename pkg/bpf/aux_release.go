package bpf

import (
	"slices"
	"time"

	"go.uber.org/zap"
)

// AuxReleaseGrace is how long a SID's superseded aux index stays allocated,
// with its aux and grant intact, after UpdateSidFunctionInPlace switched the
// dispatch entry away from it. A packet copies the entry when it is
// dispatched and reads the aux and the grant through the copied index later
// in the same XDP run; the index must not be freed or reused under it.
var AuxReleaseGrace = time.Second

// auxRelease is a builtin aux index waiting for ReleaseDueAux: the old index
// of an in-place change until AuxReleaseGrace has passed, or an index whose
// release failed. It stays allocated, and so cannot go to another SID, until
// it is released.
type auxRelease struct {
	idx    uint32
	key    *LpmKeyV6 // the SID that referred to it (nil: not known)
	due    time.Time
	logged releaseStep // the step whose failure was last logged
}

// releaseStep is the step of a release that failed. A release is logged
// again only when it fails at another step: its error text can change
// from one try to the next while the cause stays the same.
type releaseStep int

const (
	_                    releaseStep = iota // nothing logged yet
	releaseStepScan                         // reading sid_function_map
	releaseStepGrantDrop                    // withdrawing the decap-VRF grant
	releaseStepClear                        // clearing the data and owner
)

// releaseAuxAt queues idx, which the entry at key referred to, for
// ReleaseDueAux once due has come. Only builtin indices are queued: a
// plugin's index is released by PluginAuxFree, a reserved one by a start,
// and neither has a grant. The caller holds sidLifecycle.
func (m *MapOperations) releaseAuxAt(key *LpmKeyV6, idx uint32, due time.Time) {
	if idx == 0 || m.auxAlloc.OwnerOf(idx) != AuxOwnerBuiltin {
		return
	}
	var k *LpmKeyV6
	if key != nil {
		copied := *key
		k = &copied
	}
	m.auxReleases = append(m.auxReleases, auxRelease{idx: idx, key: k, due: due})
}

// releaseAux releases idx, which the entry at key referred to, at once
// unless the entry now at key refers to it (H15). A builtin index belongs
// to the one entry it was allocated for, so that entry decides, in a few
// lookups whatever the size of the map, as a deletion's does; a scan of
// every entry is left to ReleaseDueAux, once per call. One that cannot be
// released is logged and stays queued for ReleaseDueAux. The caller holds
// sidLifecycle.
func (m *MapOperations) releaseAux(key *LpmKeyV6, idx uint32) {
	m.releaseAuxAt(key, idx, m.sidNow())
	var taken, kept []auxRelease
	for _, r := range m.auxReleases {
		if r.idx == idx {
			taken = append(taken, r)
		} else {
			kept = append(kept, r)
		}
	}
	if len(taken) == 0 {
		return
	}
	if key != nil && m.auxReferencedAt(key, idx) {
		m.auxReleases = kept // left to that entry, whose removal frees it
		return
	}
	for i := range taken {
		if m.tryReleaseAux(&taken[i]) {
			break // freed: the other rows of idx are done with it
		}
		kept = append(kept, taken[i])
	}
	m.auxReleases = kept
}

// releaseReplacedAux releases idx, which the entry at key referred to until
// an upsert put another index in its place, at once. A builtin index is
// handed to one entry only, and a start reserves one that several entries
// of an earlier version refer to (RecoverAuxIndices), so no other entry
// refers to it; unlike releaseAux this adds no count of every entry's
// references to the upsert. Only a builtin index is released, grant first.
// A record of idx already queued (from an earlier release that failed)
// goes, so that it cannot free the index after it was handed out again. A
// release whose grant cannot be withdrawn is logged and queued for
// ReleaseDueAux. The caller holds sidLifecycle.
func (m *MapOperations) releaseReplacedAux(key *LpmKeyV6, idx uint32) {
	if m.auxAlloc.OwnerOf(idx) != AuxOwnerBuiltin {
		return
	}
	m.auxReleases = slices.DeleteFunc(m.auxReleases, func(r auxRelease) bool { return r.idx == idx })
	copied := *key
	r := auxRelease{idx: idx, key: &copied}
	if !m.tryReleaseAux(&r) {
		m.auxReleases = append(m.auxReleases, r)
	}
}

// ReleaseDueAux releases the queued aux indices whose time has come and
// returns how many it released. An index an entry refers to after all
// (H15) is left to that entry, whose removal frees it. One that cannot be
// released is logged once, with the SID that referred to it, and tried
// again when due. After a read of sid_function_map failed, it also
// frees the builtin indices that no entry refers to and none of this queue
// holds (CollectUnreferencedBuiltinAux): the failed read may have kept one
// that nothing else would free. vinberod calls it every AuxReleaseTick
// until it stops; what a stop leaves is freed by
// CollectUnreferencedBuiltinAux at the next start.
func (m *MapOperations) ReleaseDueAux() int {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	now := m.sidNow()
	n := m.releaseQueuedAux(func(r auxRelease) bool { return !r.due.After(now) })
	if m.auxCollectPending {
		k, err := m.collectUnreferencedAuxLocked(nil)
		switch {
		case err == nil:
			n += k
			m.auxCollectLogged = false
		case !m.auxCollectLogged:
			m.auxCollectLogged = true
			m.sidLog().Warn("aux indices no SID refers to not collected; trying again", zap.Error(err))
		}
	}
	return n
}

// AuxReleaseTick is how often vinberod calls ReleaseDueAux: a tenth of
// AuxReleaseGrace, so that an index is freed at most a tenth of the grace
// period after it is due, not up to a whole one.
func AuxReleaseTick() time.Duration { return AuxReleaseGrace / 10 }

// releaseQueuedAux tries to release the queued indices take selects and
// returns how many it released. The caller holds sidLifecycle.
func (m *MapOperations) releaseQueuedAux(take func(auxRelease) bool) int {
	var taken, kept []auxRelease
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
	refs, err := m.auxReferenceCounts()
	released := 0
	for _, r := range taken {
		switch {
		case err != nil:
			m.logFailedRelease(&r, releaseStepScan, err)
		case refs[r.idx] > 0:
			continue
		case m.tryReleaseAux(&r):
			released++
			continue
		}
		kept = append(kept, r)
	}
	m.auxReleases = kept
	return released
}

// tryReleaseAux withdraws the decap-VRF grant of r's index and then frees
// it: an index is never free with a grant. It reports whether that worked.
func (m *MapOperations) tryReleaseAux(r *auxRelease) bool {
	if err := m.DeleteEndtVRFGrant(r.idx); err != nil {
		m.logFailedRelease(r, releaseStepGrantDrop, err)
		return false
	}
	if err := m.freeBuiltinAux(r.idx); err != nil {
		// A persistent array write failure must not trigger a full
		// SID reference scan on every timer tick.
		r.due = m.sidNow().Add(time.Second)
		m.logFailedRelease(r, releaseStepClear, err)
		return false
	}
	return true
}

// logFailedRelease logs a failure of r at step unless r last logged a
// failure at that step: a retry that keeps failing at one step logs once,
// whatever its errors say, and one that fails at another step logs that.
func (m *MapOperations) logFailedRelease(r *auxRelease, step releaseStep, err error) {
	if step == r.logged {
		return
	}
	r.logged = step
	prefix := ""
	if r.key != nil {
		prefix = lpmKeyV6ToString(r.key)
	}
	m.sidLog().Warn("aux index of a changed or removed SID not released; trying again",
		zap.Uint32("aux_index", r.idx), zap.String("prefix", prefix), zap.Error(err))
}
