package bpf

import (
	"testing"
)

// The learned remote MACs behind the freed slots go with one call, and the
// MACs behind a slot still owed (seeded here as a call that could not finish
// would leave it) go with the next call, whatever slots it is given, and with
// a create at a free index.
func TestDeleteLearnedRemoteFdbBehindRetriesOwedSlots(t *testing.T) {
	objs, err := ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := NewMapOperations(objs)
	put := func(bd uint16, last byte, e FdbEntry) FdbKey {
		t.Helper()
		k := FdbKey{BdId: bd, Mac: [6]byte{0x02, 0, 0, 0, 0, last}}
		e.BdId = bd
		if err := objs.FdbMap.Put(&k, &e); err != nil {
			t.Fatal(err)
		}
		return k
	}
	has := func(k FdbKey) bool {
		var e FdbEntry
		return objs.FdbMap.Lookup(&k, &e) == nil
	}
	freed := put(100, 1, FdbEntry{IsRemote: 1, PeerIndex: 3})
	owed := put(100, 2, FdbEntry{IsRemote: 1, PeerIndex: 4})
	kept := put(100, 3, FdbEntry{IsRemote: 1, PeerIndex: 5})
	static := put(100, 4, FdbEntry{IsRemote: 1, IsStatic: 1, PeerIndex: 3})

	m.oweLearned(BdPeerKey{BdId: 100, Index: 4}) // a call before could not finish slot 4
	n, err := m.DeleteLearnedRemoteFdbBehind(map[BdPeerKey]struct{}{{BdId: 100, Index: 3}: {}})
	if err != nil || n != 2 {
		t.Fatalf("removed %d, %v; want the entries behind slots 3 and 4", n, err)
	}
	if has(freed) || has(owed) {
		t.Error("an entry behind a freed or an owed slot is still there")
	}
	if !has(kept) || !has(static) {
		t.Error("an entry behind a slot that stays, or a static one, was removed")
	}
	if len(m.learnedOwed) != 0 {
		t.Errorf("still owed: %v", m.learnedOwed)
	}
	if n, err := m.DeleteLearnedRemoteFdbBehind(nil); err != nil || n != 0 {
		t.Errorf("a call with nothing owed removed %d, %v", n, err)
	}

	// A create at a free index removes what is still owed first.
	again := put(100, 5, FdbEntry{IsRemote: 1, PeerIndex: UnicastPeerIndexBase})
	m.oweLearned(BdPeerKey{BdId: 100, Index: UnicastPeerIndexBase})
	e := &HeadendEntry{Mode: 1, NumSegments: 1, Flags: HeadendFlagFloodExclude}
	e.Segments[0] = [IPv6AddrLen]byte{0xfc, 15: 9}
	idx, err := m.CreateBdPeerAtFreeIndexOwned(100, e, [ESILen]byte{}, [IPv6AddrLen]byte{0xfd, 15: 9}, true, OwnerBGPEVPN(65000))
	if err != nil || idx != UnicastPeerIndexBase {
		t.Fatalf("create at %d, %v; want the owed slot %d", idx, err, UnicastPeerIndexBase)
	}
	if has(again) {
		t.Error("the slot was handed out with a MAC learned behind its earlier peer still there")
	}

	// The search for a free index skips a slot still owed.
	m.oweLearned(BdPeerKey{BdId: 300, Index: 0})
	if got := m.FindFreeBdPeerIndex(300); got == 0 {
		t.Error("a slot still owed was offered as free")
	}

	// A slot owed again while a walk runs stays owed after it.
	k := BdPeerKey{BdId: 100, Index: 7}
	m.oweLearned(k)
	want := m.owedLearnedIn(100, FloodPeerRange)
	m.oweLearned(k) // another delete frees the slot again during the walk
	if _, err := m.deleteLearnedOwed(want); err != nil {
		t.Fatal(err)
	}
	if _, owed := m.owedLearnedIn(100, FloodPeerRange)[k]; !owed {
		t.Error("a walk forgot a slot owed again while it ran")
	}
}

// A slot the operator's delete frees is owed at once: a create that takes it
// before the delete's caller has walked the FDB removes the MACs learned
// behind its earlier peer first.
func TestDeletedOperatorSlotIsCleanedBeforeItIsHandedOut(t *testing.T) {
	objs, err := ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := NewMapOperations(objs)
	flood := func(last byte) *HeadendEntry {
		e := &HeadendEntry{Mode: 1, NumSegments: 1}
		e.Segments[0] = [IPv6AddrLen]byte{0xfc, 15: last}
		return e
	}
	idx, _, err := m.CreateOperatorBdPeer(100, flood(1), [ESILen]byte{}, [IPv6AddrLen]byte{0xfd, 15: 1})
	if err != nil {
		t.Fatal(err)
	}
	k := FdbKey{BdId: 100, Mac: [6]byte{0x02, 0, 0, 0, 0, 1}}
	if err := objs.FdbMap.Put(&k, &FdbEntry{BdId: 100, IsRemote: 1, PeerIndex: idx}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.DeleteBdPeer(100, idx); err != nil {
		t.Fatal(err)
	}
	// Another writer takes the slot before the delete's caller walks.
	got, err := m.CreateBdPeerAtFreeIndexOwned(100, flood(2), [ESILen]byte{}, [IPv6AddrLen]byte{}, false, OwnerBGPEVPN(65000))
	if err != nil || got != idx {
		t.Fatalf("create at %d, %v; want the freed slot %d", got, err, idx)
	}
	var e FdbEntry
	if objs.FdbMap.Lookup(&k, &e) == nil {
		t.Errorf("slot %d was handed out with a MAC learned behind its earlier peer still there", idx)
	}
}

// Owing only the slots that held something: deleting an empty slot owes
// nothing. A create takes an owed slot only when no other slot of its range
// is free, rather than leave its peer out, and a walk that removed learned
// MACs asks for the bridge FDB replay.
func TestLearnedOwedSlotsAreTakenLast(t *testing.T) {
	objs, err := ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := NewMapOperations(objs)
	if _, err := m.DeleteBdPeer(100, 5); err != nil {
		t.Fatal(err)
	}
	if owed := m.owedLearnedIn(100, FloodPeerRange); len(owed) != 0 {
		t.Fatalf("deleting an empty slot owed %v", owed)
	}
	replays := 0
	m.SetLearnedRemovedHook(func() { replays++ })
	flood := func(last byte) *HeadendEntry {
		e := &HeadendEntry{Mode: 1, NumSegments: 1}
		e.Segments[0] = [IPv6AddrLen]byte{0xfc, 14: 1, 15: last}
		return e
	}
	for i := range uint16(MaxBumNexthops) {
		if err := m.CreateBdPeer(100, i, flood(byte(i)), [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []uint16{7, 9} {
		if _, err := m.DeleteBdPeer(100, i); err != nil {
			t.Fatal(err)
		}
	}
	m.learnedOwedMu.Lock()
	delete(m.learnedOwed, BdPeerKey{BdId: 100, Index: 9}) // a walk removed what was behind 9
	m.learnedOwedMu.Unlock()

	// The create's own walk is left out, as when it fails.
	create := func() uint16 {
		t.Helper()
		m.bdPeerLifecycle.Lock()
		defer m.bdPeerLifecycle.Unlock()
		idx, err := m.createBdPeerAtFreeIndexLocked(100, flood(99), [ESILen]byte{}, [IPv6AddrLen]byte{}, false, OwnerRPC)
		if err != nil {
			t.Fatal(err)
		}
		return idx
	}
	if got := create(); got != 9 {
		t.Errorf("first create at %d, want 9: the slot no MAC may point at goes first", got)
	}
	if got := create(); got != 7 {
		t.Errorf("second create at %d, want the owed slot 7, the only one free", got)
	}

	k := FdbKey{BdId: 100, Mac: [6]byte{0x02, 0, 0, 0, 0, 7}}
	if err := objs.FdbMap.Put(&k, &FdbEntry{BdId: 100, IsRemote: 1, PeerIndex: 7}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.DeleteLearnedRemoteFdbBehind(nil); err != nil {
		t.Fatal(err)
	}
	if replays != 1 {
		t.Errorf("a walk that removed a learned MAC asked for %d bridge replays, want 1", replays)
	}
	if owed := m.owedLearnedIn(100, FloodPeerRange); len(owed) != 0 {
		t.Errorf("still owed after the walk: %v", owed)
	}
}

func TestOwedLearnedInOnlyProbesTheRequestedRange(t *testing.T) {
	m := &MapOperations{}
	first := BdPeerKey{BdId: 100, Index: UnicastPeerRange.Base}
	last := BdPeerKey{BdId: 100, Index: UnicastPeerRange.End() - 1}
	for _, k := range []BdPeerKey{first, last, {BdId: 100, Index: 0}, {BdId: 101, Index: first.Index}} {
		m.oweLearned(k)
	}
	got := m.owedLearnedIn(100, UnicastPeerRange)
	if len(got) != 2 || got[first] != m.learnedOwed[first] || got[last] != m.learnedOwed[last] {
		t.Fatalf("owed unicast slots of BD 100 = %v", got)
	}
}
