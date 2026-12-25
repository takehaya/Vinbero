package cplane

import (
	"errors"
	"fmt"
	"testing"
)

// grantOf is the VRF ifindex granted to the aux index of sid, and whether
// there is one.
func (f *fakeGrantOps) grantOf(sid AllocatedSID) (uint32, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ifindex, ok := f.grants[sid.auxIndex]
	return ifindex, ok && sid.auxIndex != 0
}

// withoutVRF resolves as decapResolver does, but not gone.
func withoutVRF(gone string) func(string) (uint32, error) {
	return func(name string) (uint32, error) {
		if name == gone {
			return 0, fmt.Errorf("unknown vrf %q", name)
		}
		return decapResolver(name)
	}
}

// After a restart one restored SID cannot be applied: its locator is gone
// from the configuration. The declaration is refused for it, but the SID
// declared unchanged after it in name order is adopted: its pinned entry
// keeps serving and gets its decap grant back, so its VRF's traffic is
// not dropped while the plugin keeps declaring the failing one.
func TestRestoredSIDsAreAdoptedPastOneThatFails(t *testing.T) {
	f := newHandoverFixture(t)
	want := []LocalSID{
		{Name: "a", Locator: "second", Slot: 34},
		{Name: "z", Locator: "main", Slot: 33, AuxRaw: []byte{1, 2}, DecapVRF: "tenant-b"},
	}
	z := byName(f.apply(want), "z")

	f.start() // the configuration no longer has the second locator
	if _, _, err := f.set.Apply(ownerA, want, unlimited); err == nil {
		t.Fatal("a declaration naming a locator that is gone was accepted")
	}
	if ifindex, ok := f.grants.grantOf(z); !ok || ifindex != 43 {
		t.Fatalf("grant of the later SID = %d %v, want tenant-b's 43", ifindex, ok)
	}
	if sid, _, ok := f.set.DecapSID(ownerA, "tenant-b"); !ok || sid != z.SID {
		t.Fatalf("DecapSID(tenant-b) = %s %v, want the adopted %s", sid, ok, z.SID)
	}
}

// A restored drain whose grant cannot be written does not stop the SIDs
// the declaration keeps from being adopted. The declaration is refused for
// the drain, and the next one confirms it.
func TestRestoredSIDsAreAdoptedPastADrainThatFails(t *testing.T) {
	f := newHandoverFixture(t)
	other := LocalSID{Name: "z", Locator: "main", Slot: 35, AuxRaw: []byte{3}, DecapVRF: "tenant-b"}
	f.apply([]LocalSID{decapSelf("main", 33), other})
	moved := decapSelf("main", 33)
	moved.DecapVRF = "tenant-b"
	got := f.apply([]LocalSID{moved, other})
	if !f.set.HoldsDraining(ownerA) {
		t.Fatal("the move to tenant-b left no drain")
	}
	drain := f.set.drainsOf(ownerA)[0]

	f.restart()
	// The drain's grant is the first written after the restart.
	f.grants.putErr = errors.New("grant map full")
	puts := 0
	f.grants.putHook = func() {
		if puts++; puts == 2 {
			f.grants.mu.Lock()
			f.grants.putErr = nil
			f.grants.mu.Unlock()
		}
	}
	if _, _, err := f.set.Apply(ownerA, []LocalSID{moved, other}, unlimited); err == nil {
		t.Fatal("a declaration whose drain could not be granted was accepted")
	}
	for _, name := range []string{"self", "z"} {
		if ifindex, ok := f.grants.grantOf(byName(got, name)); !ok || ifindex != 43 {
			t.Errorf("grant of %q = %d %v, want tenant-b's 43", name, ifindex, ok)
		}
	}
	if _, _, err := f.set.Apply(ownerA, []LocalSID{moved, other}, unlimited); err != nil {
		t.Fatalf("declaring again: %v", err)
	}
	if ifindex, ok := f.grants.grantOf(drain); !ok || ifindex != 42 {
		t.Errorf("grant of the drain = %d %v, want tenant-a's 42", ifindex, ok)
	}
}

// A declaration drops two names, and the inventory write that drops the
// first fails. The second is not removed while the inventory is behind
// what the maps hold.
func TestStaleSIDsStopAtAFailedInventoryWrite(t *testing.T) {
	f := newHandoverFixture(t)
	keep := LocalSID{Name: "c", Locator: "main", Slot: 35}
	got := f.apply([]LocalSID{{Name: "a", Locator: "main", Slot: 33}, {Name: "b", Locator: "main", Slot: 34}, keep})
	f.store.sids.write = scriptedInventoryWrites("fail", "fail")
	if _, err := f.tryApply(keep); err == nil {
		t.Fatal("a declaration whose removal could not be recorded was accepted")
	}
	if _, ok := f.maps.entryFor(byName(got, "b").dispatchPrefix()); !ok {
		t.Fatal("a removal ran while the inventory was behind")
	}
}

// A plugin drops a decap SID while removals hold: the entry is replaced by
// the held marker, but the inventory write that drops the record fails.
// The VRF the SID decapped into is deleted before the removal is tried
// again. The retry finds the held marker, counts the SID as removed and
// drops the record, without resolving the VRF that is gone.
func TestHeldSIDIsRemovedAgainAfterItsVRFWent(t *testing.T) {
	objs := holdObjects(t)
	m := holdMapOps(t, objs, true)
	store := newTestStore(t)
	vrfUp := true
	resolve := func(string) (uint32, error) {
		if vrfUp {
			return 7, nil
		}
		return 0, errors.New("no VRF")
	}
	set := persistentSet(t, store, inventoryAllocator(t), m, m, resolve)
	got, _, err := set.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 33, DecapVRF: "blue"}}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	prefix := got[0].dispatchPrefix()
	store.sids.write = scriptedInventoryWrites("fail")
	if _, _, err := set.Apply(ownerA, nil, unlimited); err == nil {
		t.Fatal("the removal reported success although its record was not dropped")
	}
	if !heldKeys(t, m)[prefix] {
		t.Fatal("the removal did not hold the SID")
	}

	vrfUp = false
	if _, _, err := set.Apply(ownerA, nil, unlimited); err != nil {
		t.Fatalf("removing the held SID again: %v", err)
	}
	if set.HasUnadopted(ownerA) || len(set.inventoryRecords("", "")) != 0 {
		t.Errorf("the record outlives the removal: %+v", set.inventoryRecords("", ""))
	}
	if !heldKeys(t, m)[prefix] {
		t.Error("the hold ended with the record")
	}
}
