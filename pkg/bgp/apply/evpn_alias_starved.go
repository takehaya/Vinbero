package apply

import (
	"bytes"
	"cmp"
	"maps"
	"slices"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// esStarvation records the segments that found no room to be aliased, so that
// the release of an ES peer index or a segment table slot reconciles them
// again instead of leaving them on per-PE forwarding until one of their routes
// changes. Its zero value is ready for use. Guarded by evpnMu.
//
// The sets hold only segments with members: a reconcile that finds none
// forgets the segment. So they are bounded by the per-EVI A-D table
// (maxTrackedEviADs).
type esStarvation struct {
	// byBD holds, per bridge domain, the segments that found its Ethernet
	// Segment peer range full; table those refused at maxTrackedESDest.
	byBD  map[uint16]map[[bpf.ESILen]byte]struct{}
	table map[esDestKey]struct{}
	// freed holds the bridge domains a segment that left freed an ES peer
	// index in while segments of it waited; slotFreed that a segment left
	// while others were refused at maxTrackedESDest.
	freed     map[uint16]struct{}
	slotFreed bool
	// retrying is set while retryStarvedESLocked runs, so the reconciles
	// it makes do not start it again. retried is the segment it is
	// reconciling.
	retrying bool
	retried  esDestKey
}

// starved reports whether dk is recorded as having found no room.
func (s *esStarvation) starved(dk esDestKey) bool {
	if _, ok := s.table[dk]; ok {
		return true
	}
	_, ok := s.byBD[dk.bdID][dk.esi]
	return ok
}

// starveRange records that dk found its bridge domain's ES peer range full.
// It reports whether dk was not recorded so before, for the caller to log.
func (s *esStarvation) starveRange(dk esDestKey) bool {
	delete(s.table, dk)
	if _, ok := s.byBD[dk.bdID][dk.esi]; ok {
		return false
	}
	if s.byBD == nil {
		s.byBD = make(map[uint16]map[[bpf.ESILen]byte]struct{})
	}
	if s.byBD[dk.bdID] == nil {
		s.byBD[dk.bdID] = make(map[[bpf.ESILen]byte]struct{})
	}
	s.byBD[dk.bdID][dk.esi] = struct{}{}
	return true
}

// starveTable records that dk was refused at maxTrackedESDest. It reports
// whether dk was not recorded so before, for the caller to log.
func (s *esStarvation) starveTable(dk esDestKey) bool {
	s.forgetRange(dk)
	if _, ok := s.table[dk]; ok {
		return false
	}
	if s.table == nil {
		s.table = make(map[esDestKey]struct{})
	}
	s.table[dk] = struct{}{}
	return true
}

// isRetried reports whether dk is the segment retryStarvedESLocked is
// reconciling, which looks for room again although it is recorded.
func (s *esStarvation) isRetried(dk esDestKey) bool {
	return s.retrying && s.retried == dk
}

// forget drops dk from both sets: it was aliased, or has no members.
func (s *esStarvation) forget(dk esDestKey) {
	delete(s.table, dk)
	s.forgetRange(dk)
}

func (s *esStarvation) forgetRange(dk esDestKey) {
	esis, ok := s.byBD[dk.bdID]
	if !ok {
		return
	}
	delete(esis, dk.esi)
	if len(esis) == 0 {
		delete(s.byBD, dk.bdID)
	}
}

// released records that a segment of bdID gave up an ES peer index (index)
// or a segment table slot (slot), so that the segments waiting for either
// are retried.
func (s *esStarvation) released(bdID uint16, index, slot bool) {
	if index && len(s.byBD[bdID]) > 0 {
		if s.freed == nil {
			s.freed = make(map[uint16]struct{})
		}
		s.freed[bdID] = struct{}{}
	}
	if slot && len(s.table) > 0 {
		s.slotFreed = true
	}
}

// releaseESDestLocked forgets a dest whose programmed state is gone and
// returns its group id. Caller holds evpnMu.
func (a *Applier) releaseESDestLocked(dk esDestKey, d *esDest) {
	delete(a.evpn.esDests, dk)
	a.evpn.freeGroupIDs = append(a.evpn.freeGroupIDs, d.groupID)
}

// retryStarvedESLocked reconciles again the segments that found no room: those
// of the bridge domains a segment that left freed an ES peer index in, and,
// when a segment left the table, those refused at maxTrackedESDest. It
// reports false when one of those reconciles failed. Caller holds evpnMu.
//
// A walk stops at the first segment that does not take room (retryDone), so
// one segment that leaves costs the reconcile of the segment that takes its
// place plus one, and a sort of the waiting segments of the bridge domain
// (for the table bound, of all of them: at most one per {bridge domain, ESI}
// of the per-EVI A-D table, maxTrackedEviADs). The table walk also goes on
// past the segments whose range has filled since they were refused, each
// one reconcile; that needs an index taken without a slot, which only a
// peer an operator placed in the range does.
func (a *Applier) retryStarvedESLocked() bool {
	s := &a.evpn.esStarved
	if s.retrying {
		return true
	}
	s.retrying = true
	defer func() { s.retrying = false }()
	ok := true
	// A reconcile in a walk can let another segment leave and ask for one
	// more round; each leave forgets a segment, so the rounds end.
	for len(s.freed) > 0 || s.slotFreed {
		for _, bd := range slices.Sorted(maps.Keys(s.freed)) {
			delete(s.freed, bd)
			ok = a.retryStarvedRangeLocked(bd) && ok
		}
		if s.slotFreed {
			s.slotFreed = false
			ok = a.retryStarvedTableLocked() && ok
		}
	}
	return ok
}

// retryDone reports whether the walk that just reconciled dk should stop:
// dk did not take room and still wants it -- refused again (in the range walk
// by its range or the table, in the table walk by the table), or pending for
// a failure or the source locator. A pending segment keeps its claim on what was released,
// and hands it on when it leaves esPending, whether it took the room, was
// refused or left (recordESOutcome). A segment that took room, left, or was
// refused only by its bridge domain's range in the table walk lets the walk
// go on.
func (a *Applier) retryDone(dk esDestKey, inTable bool) bool {
	if _, took := a.evpn.esDests[dk]; took {
		return false
	}
	if _, pending := a.evpn.esPending[dk]; pending {
		return true
	}
	if inTable {
		_, again := a.evpn.esStarved.table[dk]
		return again
	}
	return a.evpn.esStarved.starved(dk)
}

// retryStarvedRangeLocked gives the free ES peer indexes of bdID to the
// segments that found its range full, in ESI order. Caller holds evpnMu.
func (a *Applier) retryStarvedRangeLocked(bdID uint16) bool {
	s := &a.evpn.esStarved
	esis := slices.SortedFunc(maps.Keys(s.byBD[bdID]), func(x, y [bpf.ESILen]byte) int {
		return bytes.Compare(x[:], y[:])
	})
	ok := true
	for _, esi := range esis {
		dk := esDestKey{bdID: bdID, esi: esi}
		s.retried = dk
		ok = a.reconcileESKey(dk) && ok
		if a.retryDone(dk, false) {
			break
		}
	}
	return ok
}

// retryStarvedTableLocked gives the free segment table slots to the segments
// refused at maxTrackedESDest, in key order. Caller holds evpnMu.
func (a *Applier) retryStarvedTableLocked() bool {
	s := &a.evpn.esStarved
	keys := slices.SortedFunc(maps.Keys(s.table), func(x, y esDestKey) int {
		return cmp.Or(cmp.Compare(x.bdID, y.bdID), bytes.Compare(x.esi[:], y.esi[:]))
	})
	ok := true
	for _, dk := range keys {
		s.retried = dk
		ok = a.reconcileESKey(dk) && ok
		if a.retryDone(dk, true) {
			break
		}
	}
	return ok
}
