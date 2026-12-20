package bpf

import (
	"fmt"
	"slices"
	"time"

	"go.uber.org/zap"
)

// AuxReleaseGrace is how long a builtin aux index stays allocated, with its
// aux intact, after the dispatch entry that referred to it was replaced,
// held or removed. A packet copies the entry when it is dispatched and reads
// the aux through the copied index later in the same XDP run; the index must
// not be zeroed, freed or reused under it.
var AuxReleaseGrace = time.Second

// auxRelease is a builtin aux index waiting for its release.
type auxRelease struct {
	idx    uint32
	prefix string // the SID that referred to it, for the log
	due    time.Time
	failed bool // a try failed and was logged
}

// releaseAuxLater queues idx, which the entry at key no longer refers to,
// for ReleaseDueAux. Plugin-owned indices are left alone: their lifecycle
// belongs to the PluginAux RPCs. The caller holds sidLifecycle.
func (m *MapOperations) releaseAuxLater(key *LpmKeyV6, idx uint32) {
	if idx == 0 || m.auxAlloc.OwnerOf(idx) != AuxOwnerBuiltin {
		return
	}
	m.auxReleases = slices.DeleteFunc(m.auxReleases, func(r auxRelease) bool { return r.idx == idx })
	m.auxReleases = append(m.auxReleases,
		auxRelease{idx: idx, prefix: lpmKeyV6ToString(key), due: m.sidNow().Add(AuxReleaseGrace)})
}

// ReleaseDueAux releases the queued aux indices whose grace period has
// passed and returns how many it freed. One that cannot be released is
// logged once and tried again by the next call. vinberod calls it every
// AuxReleaseGrace; what a stop leaves is freed by
// CollectUnreferencedBuiltinAux at the next start.
func (m *MapOperations) ReleaseDueAux() int {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	now := m.sidNow()
	due := 0
	for due < len(m.auxReleases) && !m.auxReleases[due].due.After(now) { // queued in order of due
		due++
	}
	return m.releaseQueuedAux(due)
}

// makeAuxRoom releases the index that has waited longest before its time
// when no index is free, so that SIDs removed a moment ago do not make a
// create fail. An in-place change does not use it: it fails and keeps the old
// binding. The caller holds sidLifecycle.
func (m *MapOperations) makeAuxRoom() {
	for len(m.auxReleases) > 0 && m.auxAlloc.full() {
		waiting := len(m.auxReleases)
		if m.releaseQueuedAux(1); len(m.auxReleases) == waiting {
			return // it cannot be released now
		}
	}
}

// releaseQueuedAux tries to release the first n queued indices. Those that
// fail keep their place in the queue.
func (m *MapOperations) releaseQueuedAux(n int) (freed int) {
	if n == 0 {
		return 0
	}
	refs, scanErr := m.auxReferences()
	var kept []auxRelease
	for _, r := range m.auxReleases[:n] {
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
		kept = append(kept, r)
	}
	m.auxReleases = append(kept, m.auxReleases[n:]...)
	return freed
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
