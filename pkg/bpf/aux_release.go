package bpf

import (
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
// release failed. It stays allocated until then.
type auxRelease struct {
	idx    uint32
	key    LpmKeyV6 // the SID that referred to it
	due    time.Time
	failed bool // a try failed and was logged
}

// releaseAuxAt queues idx, which the entry at key referred to, for
// ReleaseDueAux once due has come. The caller holds sidLifecycle.
func (m *MapOperations) releaseAuxAt(key *LpmKeyV6, idx uint32, due time.Time) {
	if idx != 0 {
		m.auxReleases = append(m.auxReleases, auxRelease{idx: idx, key: *key, due: due})
	}
}

// releaseAux releases idx, which the entry at key referred to and no entry
// refers to now. One that cannot be released is logged and queued for
// ReleaseDueAux to try again. The caller holds sidLifecycle.
func (m *MapOperations) releaseAux(key *LpmKeyV6, idx uint32) {
	if idx == 0 {
		return
	}
	r := auxRelease{idx: idx, key: *key}
	if !m.tryReleaseAux(&r) {
		m.auxReleases = append(m.auxReleases, r)
	}
}

// ReleaseDueAux releases the queued aux indices whose time has come and
// returns how many it released. An index an entry refers to after all
// (H15) is left to that entry, whose removal frees it. One that cannot be
// released is logged once, with the SID that referred to it, and tried
// again by the next call. vinberod calls it every AuxReleaseGrace until it
// stops; what a stop leaves is freed by CollectUnreferencedBuiltinAux at
// the next start.
func (m *MapOperations) ReleaseDueAux() int {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	now := m.sidNow()
	var due, kept []auxRelease
	for _, r := range m.auxReleases {
		if r.due.After(now) {
			kept = append(kept, r)
		} else {
			due = append(due, r)
		}
	}
	if len(due) == 0 {
		return 0
	}
	refs, err := m.auxReferenceCounts()
	released := 0
	for _, r := range due {
		switch {
		case err != nil:
			m.logFailedRelease(&r, err)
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
		m.logFailedRelease(r, err)
		return false
	}
	m.freeBuiltinAux(r.idx)
	return true
}

// logFailedRelease logs the first failure to release r.
func (m *MapOperations) logFailedRelease(r *auxRelease, err error) {
	if r.failed {
		return
	}
	r.failed = true
	m.sidLog().Warn("aux index of a changed or removed SID not released; trying again",
		zap.Uint32("aux_index", r.idx), zap.String("prefix", lpmKeyV6ToString(&r.key)), zap.Error(err))
}
