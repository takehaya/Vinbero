package cplane

import (
	"errors"
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/sidhold"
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

// vrfObject is the VRF a decap VRF name resolves to in one daemon run.
type vrfObject struct {
	ifindex, id uint32
	saved       bool
}

// vrfRun is one daemon run over the shared maps m and store: a fresh
// allocator, a fresh grant map (grants are not pinned), and a resolver
// that answers vrf for every name.
func vrfRun(t *testing.T, store *Store, m *bpf.MapOperations, vrf vrfObject) (*LocalSIDSet, *fakeGrantOps) {
	t.Helper()
	grants := newFakeGrantOps()
	set := NewLocalSIDSet(inventoryAllocator(t), m, grants, func(string) (DecapVRF, error) {
		return DecapVRF{Ifindex: vrf.ifindex, ID: vrf.id, Saved: vrf.saved}, nil
	})
	if err := set.enablePersistence(reopenInventory(t, store)); err != nil {
		t.Fatal(err)
	}
	return set, grants
}

// A SID decaps into tenant-a. Across a restart tenant-a is deleted and made
// again under its name, as another VRF (another vrf_id). The plugin
// declares the SID again, unchanged or with another slot. The pinned entry
// is not adopted into the new VRF, where traffic peers still send to the
// old address on stale routes would land: the name moves to a new
// generation's address, decapping into the new VRF, and the old address is
// held for the old identity when removals hold, and gone otherwise.
func TestRestoredSIDOfARecreatedVRFMovesToANewAddress(t *testing.T) {
	objs := holdObjects(t)
	for _, tc := range []struct {
		name string
		hold bool
		slot uint32
	}{
		{"unchanged", false, 33},
		{"unchanged, held", true, 33},
		{"new slot", false, 34},
		{"new slot, held", true, 34},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := holdMapOps(t, objs, true)
			if !tc.hold {
				m.SetSidHoldTime(0)
			}
			store := newTestStore(t)
			decl := LocalSID{Name: "x", Locator: "main", Slot: 33, AuxRaw: []byte{1}, DecapVRF: "tenant-a"}
			first, _ := vrfRun(t, store, m, vrfObject{ifindex: 7, id: 1, saved: true})
			before, _, err := first.Apply(ownerA, []LocalSID{decl}, unlimited)
			if err != nil {
				t.Fatal(err)
			}
			old := before[0].dispatchPrefix()
			t.Cleanup(func() { _ = first.ReleaseOwner(ownerA) })

			next, grants := vrfRun(t, store, m, vrfObject{ifindex: 8, id: 2, saved: true})
			t.Cleanup(func() { _ = next.ReleaseOwner(ownerA) })
			decl.Slot = tc.slot
			got, _, err := next.Apply(ownerA, []LocalSID{decl}, unlimited)
			if err != nil {
				t.Fatalf("declaring the SID again: %v", err)
			}
			if got[0].SID == before[0].SID || got[0].generation != 1 {
				t.Fatalf("got %s generation %d, want a new generation's address, not %s", got[0].SID, got[0].generation, before[0].SID)
			}
			if ifindex, ok := grants.grantOf(got[0]); !ok || ifindex != 8 {
				t.Errorf("grant of the new SID = %d %v, want the new VRF's 8", ifindex, ok)
			}
			if e, ok, err := m.GetSidFunctionExact(got[0].dispatchPrefix()); err != nil || !ok || e.Action != uint8(tc.slot) {
				t.Errorf("new entry: %+v %v %v", e, ok, err)
			}
			e, ok, err := m.GetSidFunctionExact(old)
			if err != nil || ok != tc.hold || (ok && !bpf.IsHeldSidEntry(*e)) {
				t.Errorf("old address: %+v %v %v, want held %v", e, ok, err, tc.hold)
			}
			if n := len(next.inventoryRecords("", "")); n != 1 {
				t.Errorf("%d records, want the new one only", n)
			}
		})
	}
}

// A SID installed while its VRF's vrf_id was not saved has an unknown
// identity. After a restart, under holds, the plugin moves it to another
// slot: removing and installing it again at its address would hold the
// address from the plugin itself, so the name moves to a new address.
func TestRestoredSIDOfAnUnknownIdentityMovesToANewAddress(t *testing.T) {
	objs := holdObjects(t)
	m := holdMapOps(t, objs, true)
	store := newTestStore(t)
	decl := LocalSID{Name: "x", Locator: "main", Slot: 33, AuxRaw: []byte{1}, DecapVRF: "tenant-a"}
	first, _ := vrfRun(t, store, m, vrfObject{ifindex: 7, id: 1})
	before, _, err := first.Apply(ownerA, []LocalSID{decl}, unlimited)
	if err != nil {
		t.Fatal(err)
	}

	next, _ := vrfRun(t, store, m, vrfObject{ifindex: 7, id: 1, saved: true})
	decl.Slot = 34
	got, _, err := next.Apply(ownerA, []LocalSID{decl}, unlimited)
	if err != nil {
		t.Fatalf("moving the SID to another slot: %v", err)
	}
	if got[0].SID == before[0].SID {
		t.Fatalf("got %s again, want a new address", got[0].SID)
	}
	if err := next.ReleaseOwner(ownerA); err != nil {
		t.Errorf("unregistering: %v", err)
	}
}

// A plugin moved its SID from tenant-a to tenant-b, and the old SID was
// still draining when the daemon restarted. tenant-a is deleted before the
// plugin declares again. The drain cannot be granted into a VRF that is
// gone, so it is not adopted -- it is removed once peers no longer hold
// routes from before the restart -- and the declaration succeeds.
func TestRestoredDrainIntoAGoneVRFDoesNotFailTheDeclaration(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{decapSelf("main", 33)})
	moved := decapSelf("main", 33)
	moved.DecapVRF = "tenant-b"
	f.apply([]LocalSID{moved})
	if !f.set.HoldsDraining(ownerA) {
		t.Fatal("the move to tenant-b left no drain")
	}

	f.restart()
	f.resolve = withoutVRF("tenant-a")
	if _, err := f.tryApply(moved); err != nil {
		t.Fatalf("declaring after the drain's VRF went: %v", err)
	}
	if f.set.HoldsDraining(ownerA) {
		t.Error("the drain into the VRF that went is kept")
	}
}

// A restored SID decaps into tenant-a, which is deleted before the plugin
// declares again, now into tenant-b. The old SID cannot serve its routes
// into a VRF that is gone, so it is not handed over: it is removed and
// the name moves to a new address in tenant-b.
func TestRestoredSIDOfAGoneVRFIsNotHandedOver(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})

	f.restart()
	f.resolve = withoutVRF("tenant-a")
	moved := decapSelf("main", 33)
	moved.DecapVRF = "tenant-b"
	got, err := f.tryApply(moved)
	if err != nil {
		t.Fatalf("moving the SID to tenant-b: %v", err)
	}
	if got[0].SID == before[0].SID || f.set.HoldsDraining(ownerA) {
		t.Errorf("got %s, draining %v; want a new address and no drain", got[0].SID, f.set.HoldsDraining(ownerA))
	}
	if _, ok := f.maps.entryFor(before[0].dispatchPrefix()); ok {
		t.Error("the old SID's entry is still installed")
	}
}

// While a restored SID's entry is gone (pinned maps off, so a restart
// keeps only the inventory and its reservations), an operator creates a
// SID with trigger_prefix at the recorded address. The plugin's
// declaration does not touch the operator's SID: the name moves to a new
// address, the SID after it in name order is still installed, and the
// plugin can unregister, all with the operator's SID left as it was.
func TestRestoredSIDLeavesAnOperatorSIDAtItsAddress(t *testing.T) {
	f := newRestartFixture(t)
	want := []LocalSID{{Name: "a", Locator: "main", Slot: 33}, {Name: "z", Locator: "main", Slot: 34}}
	before := f.apply(want)
	for _, got := range before {
		if err := f.maps.DeleteSidFunction(got.dispatchPrefix(), ownerA); err != nil {
			t.Fatal(err)
		}
	}
	f.start()
	operator := &bpf.SidFunctionEntry{Action: 1}
	recorded := byName(before, "a").dispatchPrefix()
	if err := f.maps.CreateSidFunctionAs(recorded, operator, nil, bpf.OwnerRPC, sidhold.Operator("aa")); err != nil {
		t.Fatal(err)
	}

	got, _, err := f.set.Apply(ownerA, want, unlimited)
	if err != nil {
		t.Fatalf("declaring with an operator SID at a recorded address: %v", err)
	}
	if a := byName(got, "a"); a.SID == byName(before, "a").SID || a.generation != 1 {
		t.Errorf("a = %s generation %d, want a new generation's address", a.SID, a.generation)
	}
	if _, ok := f.maps.entryFor(byName(got, "z").dispatchPrefix()); !ok {
		t.Error("the later SID was not installed")
	}
	if err := f.set.ReleaseOwner(ownerA); err != nil {
		t.Fatalf("unregistering: %v", err)
	}
	if e, ok := f.maps.entryFor(recorded); !ok || *e != *operator {
		t.Errorf("operator SID after unregistering: %+v %v", e, ok)
	}
}

// The plugin unregisters before declaring again: its record at the
// address the operator's SID took is dropped, and that SID is left.
func TestUnregisterLeavesAnOperatorSIDAtARecordedAddress(t *testing.T) {
	f := newRestartFixture(t)
	before := f.apply([]LocalSID{{Name: "a", Locator: "main", Slot: 33}})
	recorded := before[0].dispatchPrefix()
	if err := f.maps.DeleteSidFunction(recorded, ownerA); err != nil {
		t.Fatal(err)
	}
	f.start()
	operator := &bpf.SidFunctionEntry{Action: 1}
	if err := f.maps.CreateSidFunctionAs(recorded, operator, nil, bpf.OwnerRPC, sidhold.Operator("aa")); err != nil {
		t.Fatal(err)
	}
	if err := f.set.ReleaseOwner(ownerA); err != nil {
		t.Fatalf("unregistering: %v", err)
	}
	if n := len(f.set.inventoryRecords("", "")); n != 0 {
		t.Errorf("%d records left", n)
	}
	if e, ok := f.maps.entryFor(recorded); !ok || *e != *operator {
		t.Errorf("operator SID after unregistering: %+v %v", e, ok)
	}
}
