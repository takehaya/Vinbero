package bpf

import (
	"errors"
	"fmt"

	"go.uber.org/zap"
)

// ErrNotInPlace reports that UpdateSidFunctionInPlace found no entry it may
// change in place: the prefix has no exact entry, or the entry has no owner
// row. Nothing was changed. An owner row naming someone else is
// ErrEntryOwnerMismatch.
var ErrNotInPlace = errors.New("sid function: no entry to change in place")

// inPlaceSteps are the map writes of an in-place change. MapOperations
// implements them on the real maps (mapInPlaceSteps); tests replace them to
// fail at each step.
type inPlaceSteps interface {
	// newAux allocates a builtin aux index and writes aux there, freeing
	// the index again if the write fails.
	newAux(entry *SidFunctionEntry, aux *SidAuxEntry) error
	putGrant(idx, ifindex uint32) error
	putEntry(entry *SidFunctionEntry) error
	// release queues the old index for its release, grant first, after
	// AuxReleaseGrace; discard releases a new index the entry was not
	// switched to at once. Both keep an index an entry refers to after all
	// (H15), and keep trying a release that fails.
	release(idx uint32)
	discard(idx uint32)
}

// changeInPlace makes the in-place change of UpdateSidFunctionInPlace in
// order: new aux, its grant, the entry switch, then the release of the old
// index. Before the switch, a failure releases the new index instead.
func changeInPlace(s inPlaceSteps, oldIdx uint32, slot uint8, aux *SidAuxEntry, grantIfindex uint32) (uint32, error) {
	entry := &SidFunctionEntry{Action: slot}
	if aux != nil {
		if err := s.newAux(entry, aux); err != nil {
			return 0, err
		}
	}
	newIdx := uint32(entry.AuxIndex)
	if grantIfindex != 0 {
		if err := s.putGrant(newIdx, grantIfindex); err != nil {
			s.discard(newIdx)
			return 0, err
		}
	}
	if err := s.putEntry(entry); err != nil {
		s.discard(newIdx)
		return 0, fmt.Errorf("failed to put SID function entry: %w", err)
	}
	if oldIdx != newIdx {
		s.release(oldIdx)
	}
	return newIdx, nil
}

// UpdateSidFunctionInPlace gives an existing SID a new slot and aux without
// removing it, so every packet is dispatched with the old binding or the new
// one and never finds the SID missing. The new aux is written at a new index
// and, for a decap SID (grantIfindex non-zero), the grant for that index is
// written next; only then is the dispatch entry replaced under the same key,
// which readers see as one change (on an older kernel with a full map, a
// delete and a write, putLPM). The old index is released after
// AuxReleaseGrace by ReleaseDueAux, which vinberod calls on a timer. An index
// left allocated by a stop is freed by CollectUnreferencedBuiltinAux at the
// next start. It returns the new aux index (0 when aux is nil).
func (m *MapOperations) UpdateSidFunctionInPlace(triggerPrefix string, owner OwnerTag, slot uint8, aux *SidAuxEntry, grantIfindex uint32) (uint32, error) {
	key, err := buildLpmKeyV6(triggerPrefix)
	if err != nil {
		return 0, fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	owned, err := checkEntryOwner(m.sidFunctionOwners, key, owner)
	if err != nil {
		return 0, err
	}
	old, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		return 0, err
	}
	if !owned || !exists || old == heldSidEntry { // a held key is taken back by an install
		return 0, fmt.Errorf("%w: %s", ErrNotInPlace, triggerPrefix)
	}
	return changeInPlace(mapInPlaceSteps{m: m, key: key}, uint32(old.AuxIndex), slot, aux, grantIfindex)
}

type mapInPlaceSteps struct {
	m   *MapOperations
	key *LpmKeyV6
}

func (s mapInPlaceSteps) newAux(entry *SidFunctionEntry, aux *SidAuxEntry) error {
	return s.m.allocAndPutBuiltinAux(s.key, entry, aux)
}

func (s mapInPlaceSteps) putGrant(idx, ifindex uint32) error {
	return s.m.PutEndtVRFGrant(idx, ifindex)
}

func (s mapInPlaceSteps) putEntry(entry *SidFunctionEntry) error {
	return s.m.putSidEntry(s.key, entry)
}

func (s mapInPlaceSteps) release(idx uint32) {
	s.m.releaseAuxAt(s.key, idx, s.m.sidNow().Add(AuxReleaseGrace))
}

func (s mapInPlaceSteps) discard(idx uint32) { s.m.releaseAux(s.key, idx) }

// freeBuiltinAux zeroes sid_aux_map[idx] and frees the index, in one
// critical section of the allocator, if it is builtin. The caller has
// checked that no entry refers to it and that it has no grant.
func (m *MapOperations) freeBuiltinAux(idx uint32) error {
	return m.auxAlloc.WithOwnerLocked(idx, AuxOwnerBuiltin, func() error {
		var zero SidAuxEntry
		if err := m.objs.SidAuxMap.Put(idx, &zero); err != nil {
			return fmt.Errorf("clear builtin aux %d: %w", idx, err)
		}
		return m.auxAlloc.freeOwnerLocked(idx)
	})
}

// CollectUnreferencedBuiltinAux frees the builtin-owned aux indices that no
// sid_function_map entry refers to, and returns how many it freed. Only
// CreateSidFunction and UpdateSidFunctionInPlace allocate them, always for
// an entry, so an unreferenced one is left over from a stop or a failure
// between allocating it and switching or releasing it: the old index of an
// in-place change waits for its grace period in memory only. Plugin-owned
// indices (PluginAuxAlloc) are left alone: they may be held without an
// entry; so are reserved ones. An index whose grant cannot be deleted is
// logged and queued for ReleaseDueAux, and a scan that fails is made again
// by ReleaseDueAux. Call it at start, after RecoverAuxIndices and before
// anything writes a SID.
func (m *MapOperations) CollectUnreferencedBuiltinAux() (int, error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	log := newRecoveryLog(m.sidLog())
	defer log.finish()
	n, err := m.collectUnreferencedAuxLocked(log)
	// The caller logs this failure; ReleaseDueAux logs only a later one.
	m.auxCollectLogged = err != nil
	return n, err
}

// collectUnreferencedAuxLocked is CollectUnreferencedBuiltinAux. It skips
// the indices already queued, such as the old index of an in-place change
// still in its grace period. If the scan fails, auxCollectPending makes
// ReleaseDueAux try again. The caller holds sidLifecycle.
func (m *MapOperations) collectUnreferencedAuxLocked(log *recoveryLog) (int, error) {
	refs, err := m.auxReferenceCounts()
	if err != nil {
		m.auxCollectPending = true
		return 0, err
	}
	m.auxCollectPending = false
	queued := make(map[uint32]bool, len(m.auxReleases))
	for _, r := range m.auxReleases {
		queued[r.idx] = true
	}
	freed := 0
	for _, info := range m.ListAuxByOwner("", 0, false) {
		if info.Owner != AuxOwnerBuiltin || refs[info.Index] > 0 || queued[info.Index] {
			continue
		}
		// Grant first, as everywhere: an index is never free with a grant.
		r := auxRelease{idx: info.Index}
		if !m.tryReleaseAux(&r) {
			m.auxReleases = append(m.auxReleases, r)
			continue
		}
		if log != nil {
			log.warn("released unreferenced built-in aux reservation", zap.Uint32("aux_index", info.Index))
		}
		freed++
	}
	return freed, nil
}
