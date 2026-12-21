package bpf

import (
	"errors"
	"fmt"
	"time"
)

// AuxReleaseGrace is how long a SID's superseded aux index stays allocated,
// with its aux and grant intact, after UpdateSidFunctionInPlace switched the
// dispatch entry away from it. A packet copies the entry when it is
// dispatched and reads the aux and the grant through the copied index later
// in the same XDP run; the index must not be freed or reused under it.
var AuxReleaseGrace = time.Second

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
	deleteGrant(idx uint32) error
	// referenced reads the live entry: does it refer to idx? A failed
	// read counts as yes.
	referenced(idx uint32) bool
	freeAux(idx uint32)
	after(d time.Duration, fn func())
}

// changeInPlace makes the in-place change of UpdateSidFunctionInPlace in
// order: new aux, its grant, the entry switch, then the release of the old
// index after AuxReleaseGrace. Before the switch, a failure undoes what was
// written; an index whose grant cannot be deleted stays allocated (and
// unreferenced) rather than be handed out with a stale grant.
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
			undoInPlaceAux(s, newIdx, false)
			return 0, err
		}
	}
	if err := s.putEntry(entry); err != nil {
		undoInPlaceAux(s, newIdx, grantIfindex != 0)
		return 0, fmt.Errorf("failed to put SID function entry: %w", err)
	}
	if oldIdx != 0 && oldIdx != newIdx {
		s.after(AuxReleaseGrace, func() { undoInPlaceAux(s, oldIdx, true) })
	}
	return newIdx, nil
}

// undoInPlaceAux releases an aux index that no entry refers to any more:
// its grant first (granted), then the index. The live entry is read first
// (H15): an index it still refers to is kept.
func undoInPlaceAux(s inPlaceSteps, idx uint32, granted bool) {
	if idx == 0 || s.referenced(idx) {
		return
	}
	if granted && s.deleteGrant(idx) != nil {
		return
	}
	s.freeAux(idx)
}

// UpdateSidFunctionInPlace gives an existing SID a new slot and aux without
// removing it, so every packet is dispatched with the old binding or the new
// one and never finds the SID missing. The new aux is written at a new index
// and, for a decap SID (grantIfindex non-zero), the grant for that index is
// written next; only then is the dispatch entry replaced under the same key,
// which readers see as one change. The old index is released after
// AuxReleaseGrace. An index left allocated by a failure or a stop is freed
// by CollectUnreferencedBuiltinAux at the next start. It returns the new aux
// index (0 when aux is nil).
func (m *MapOperations) UpdateSidFunctionInPlace(triggerPrefix string, owner OwnerTag, slot uint8, aux *SidAuxEntry, grantIfindex uint32) (uint32, error) {
	// Around the switch to the new policy too: the aux write notifies before
	// the data plane can reach it (allocAndPutBuiltinAux).
	defer m.encapWriting(sidPolicyDst(&SidFunctionEntry{Action: slot}, aux)...)()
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
	return s.m.objs.SidFunctionMap.Put(s.key, entry)
}

func (s mapInPlaceSteps) deleteGrant(idx uint32) error { return s.m.DeleteEndtVRFGrant(idx) }

func (s mapInPlaceSteps) referenced(idx uint32) bool { return s.m.auxReferencedAt(s.key, idx) }

func (s mapInPlaceSteps) freeAux(idx uint32) { s.m.freeBuiltinAux(idx) }

func (s mapInPlaceSteps) after(d time.Duration, fn func()) { time.AfterFunc(d, fn) }

func (m *MapOperations) freeBuiltinAux(idx uint32) {
	_ = m.auxAlloc.WithOwnerLocked(idx, AuxOwnerBuiltin, func() error {
		var zero SidAuxEntry
		_ = m.objs.SidAuxMap.Put(idx, &zero)
		m.auxAlloc.freeOwnerLocked(idx)
		return nil
	})
}

// CollectUnreferencedBuiltinAux frees the builtin-owned aux indices that no
// sid_function_map entry refers to, and returns how many it freed. Only
// CreateSidFunction and UpdateSidFunctionInPlace allocate them, always for
// an entry, so an unreferenced one is left over from a stop or a failure
// between allocating it and switching or releasing it. Plugin-owned indices
// (PluginAuxAlloc) are left alone: they may be held without an entry. An
// index whose grant cannot be deleted stays allocated. Call it at start,
// after RecoverAuxIndices and before anything writes a SID.
func (m *MapOperations) CollectUnreferencedBuiltinAux() (int, error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	referenced := make(map[uint32]bool)
	var key LpmKeyV6
	var entry SidFunctionEntry
	iter := m.objs.SidFunctionMap.Iterate()
	for iter.Next(&key, &entry) {
		referenced[uint32(entry.AuxIndex)] = true
	}
	if err := iter.Err(); err != nil {
		return 0, fmt.Errorf("scan SID function map: %w", err)
	}
	freed := 0
	for _, info := range m.ListAuxByOwner("", 0, false) {
		if info.Owner != AuxOwnerBuiltin || referenced[info.Index] {
			continue
		}
		// Grant first, as everywhere: an index is never free with a grant.
		if m.DeleteEndtVRFGrant(info.Index) != nil {
			continue
		}
		m.freeBuiltinAux(info.Index)
		freed++
	}
	return freed, nil
}
