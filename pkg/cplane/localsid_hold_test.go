package cplane

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

var otherID = sidhold.Operator("aa")

// holdMapOps loads the maps with identity rows and a hold time, as a daemon
// with settings.sid_hold_time_sec set does. Without rows, it is a daemon
// from before the holds, which installs SIDs without them.
func holdMapOps(t *testing.T, objs *bpf.BpfObjects, rows bool) *bpf.MapOperations {
	t.Helper()
	m := bpf.NewMapOperations(objs)
	if err := m.RecoverAuxIndices(); err != nil {
		t.Fatal(err)
	}
	if !rows {
		return m
	}
	m.SetSidHoldTime(time.Minute)
	if err := m.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.CloseSidIdentities() })
	return m
}

func holdObjects(t *testing.T) *bpf.BpfObjects {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root to load the BPF maps")
	}
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	return objs
}

// holdForOther leaves prefix held for an operator SID.
func holdForOther(t *testing.T, m *bpf.MapOperations, prefix string) {
	t.Helper()
	if err := m.CreateSidFunctionAs(prefix, &bpf.SidFunctionEntry{Action: 1}, nil, bpf.OwnerRPC, otherID); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteSidFunction(prefix, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
}

func heldKeys(t *testing.T, m *bpf.MapOperations) map[string]bool {
	t.Helper()
	holds, err := m.ListSidHolds()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, h := range holds {
		out[h.Prefix] = true
	}
	return out
}

func noDecap(string) (uint32, error) { return 0, errors.New("no VRF") }

var (
	fn1 = netip.MustParseAddr("fd00:1:1:1::")
	fn2 = netip.MustParseAddr("fd00:1:1:2::")
)

// R16p-1, R16p-2: a plugin SID, persistent or not, skips an address held
// for another identity and gets the next function, with no error.
func TestLocalSIDSkipsAnAddressHeldForAnother(t *testing.T) {
	forBothSets(t, func(t *testing.T, persistent bool) {
		objs := holdObjects(t)
		m := holdMapOps(t, objs, true)
		holdForOther(t, m, "fd00:1:1:1::/128")
		set := NewLocalSIDSet(inventoryAllocator(t), m, m, byIfindex(noDecap))
		if persistent {
			set = persistentSet(t, newTestStore(t), inventoryAllocator(t), m, m, noDecap)
		}
		got, _, err := set.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 33}}, unlimited)
		if err != nil || len(got) != 1 || got[0].SID != fn2 {
			t.Fatalf("persistent=%v: got %+v %v, want %v with no error", persistent, got, err, fn2)
		}
		if !heldKeys(t, m)["fd00:1:1:1::/128"] {
			t.Errorf("persistent=%v: the other identity's hold is gone", persistent)
		}
	})
}

// forBothSets runs f for a tracker without and with the SID inventory.
func forBothSets(t *testing.T, f func(t *testing.T, persistent bool)) {
	for _, persistent := range []bool{false, true} {
		name := "plain"
		if persistent {
			name = "persistent"
		}
		t.Run(name, func(t *testing.T) { f(t, persistent) })
	}
}

// R16p-4: a plugin that removed its SID declares it again after a restart;
// the allocator, starting over, hands it its own held address, which it
// takes back with no error. Its hold ends.
func TestLocalSIDTakesItsHeldAddressBackAfterARestart(t *testing.T) {
	objs := holdObjects(t)
	m := holdMapOps(t, objs, true)
	store := newTestStore(t)
	want := []LocalSID{{Name: "x", Locator: "main", Slot: 33}}
	first := persistentSet(t, store, inventoryAllocator(t), m, m, noDecap)
	if got, _, err := first.Apply(ownerA, want, unlimited); err != nil || got[0].SID != fn1 {
		t.Fatalf("first run: %+v %v", got, err)
	}
	if _, _, err := first.Apply(ownerA, nil, unlimited); err != nil {
		t.Fatal(err)
	}
	if !heldKeys(t, m)["fd00:1:1:1::/128"] {
		t.Fatal("the removal did not hold the SID")
	}

	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), m, m, noDecap)
	got, _, err := next.Apply(ownerA, want, unlimited)
	if err != nil || got[0].SID != fn1 {
		t.Fatalf("after the restart: got %+v %v, want %v taken back", got, err, fn1)
	}
	if heldKeys(t, m)["fd00:1:1:1::/128"] {
		t.Error("the hold outlives the take-back")
	}
}

// R16p-3: a removal held the SID and the daemon stopped before the
// inventory dropped its record. The record's reservation keeps its
// address, and the redeclaration takes the held key back.
func TestLocalSIDRecordTakesItsHeldKeyBack(t *testing.T) {
	objs := holdObjects(t)
	m := holdMapOps(t, objs, true)
	store := newTestStore(t)
	want := []LocalSID{{Name: "x", Locator: "main", Slot: 33}}
	first := persistentSet(t, store, inventoryAllocator(t), m, m, noDecap)
	got, _, err := first.Apply(ownerA, want, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	prefix := got[0].dispatchPrefix()
	if err := m.DeleteSidFunction(prefix, ownerA); err != nil {
		t.Fatal(err)
	}

	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), m, m, noDecap)
	again, _, err := next.Apply(ownerA, want, unlimited)
	if err != nil || again[0].SID != got[0].SID {
		t.Fatalf("after the restart: got %+v %v, want %v", again, err, got[0].SID)
	}
	if heldKeys(t, m)[prefix] {
		t.Error("the hold outlives the take-back")
	}
	if e, ok, err := m.GetSidFunctionExact(prefix); err != nil || !ok || e.Action != 33 {
		t.Errorf("entry after the take-back: %+v %v %v", e, ok, err)
	}
}

// R16p-4: a SID whose argument length changes moves to a shorter prefix.
// Under a hold of another identity covering the new prefix, the move is
// refused before the current SID is removed, which keeps serving.
func TestLocalSIDMoveUnderAHoldKeepsTheSID(t *testing.T) {
	forBothSets(t, func(t *testing.T, persistent bool) {
		objs := holdObjects(t)
		m := holdMapOps(t, objs, true)
		set := NewLocalSIDSet(inventoryAllocator(t), m, m, byIfindex(noDecap))
		if persistent {
			set = persistentSet(t, newTestStore(t), inventoryAllocator(t), m, m, noDecap)
		}
		got, _, err := set.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 33}}, unlimited)
		if err != nil || got[0].SID != fn1 {
			t.Fatalf("persistent=%v: %+v %v", persistent, got, err)
		}
		holdForOther(t, m, "fd00:1:1::/48")

		_, _, err = set.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 33, ArgumentLen: 16}}, unlimited)
		if !errors.Is(err, bpf.ErrSIDHeld) {
			t.Errorf("persistent=%v: move got %v, want the hold's refusal", persistent, err)
		}
		if e, ok, err := m.GetSidFunctionExact("fd00:1:1:1::/128"); err != nil || !ok || e.Action != 33 {
			t.Errorf("persistent=%v: the current SID after the refused move: %+v %v %v", persistent, e, ok, err)
		}
	})
}

// R15p and the restart that adopts a group-declaring plugin: an earlier
// version installed the SID with no identity row. The start gives it the
// plugin's row, so the plugin's removal of its SIDs at that restart
// (ReleaseOwner, from removeAllButHeadendsLocked) holds it for the plugin.
// Within that run the replay gets the next function (a released function
// comes last); after the next restart, within the hold time, the plugin
// takes the held address back. Without the row the hold names no one and
// the plugin is kept off its own address.
func TestLocalSIDStampedAtStartIsTakenBack(t *testing.T) {
	objs := holdObjects(t)
	store := newTestStore(t)
	want := []LocalSID{{Name: "x", Locator: "main", Slot: 33}}
	old := holdMapOps(t, objs, false)
	first := persistentSet(t, store, inventoryAllocator(t), old, old, noDecap)
	got, _, err := first.Apply(ownerA, want, unlimited)
	if err != nil || got[0].SID != fn1 {
		t.Fatalf("earlier version: %+v %v", got, err)
	}

	m := holdMapOps(t, objs, true)
	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), m, m, noDecap)
	if err := next.ReleaseOwner(ownerA); err != nil {
		t.Fatal(err)
	}
	if !heldKeys(t, m)[got[0].dispatchPrefix()] {
		t.Fatal("the removal did not hold the SID")
	}

	last := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), m, m, noDecap)
	again, _, err := last.Apply(ownerA, want, unlimited)
	if err != nil || again[0].SID != fn1 {
		t.Fatalf("after the next restart: got %+v %v, want %v taken back", again, err, fn1)
	}
}

// R16p-4, same prefix: after a restart a plugin changes the slot of a SID
// that is not adopted, so it is removed and installed again at the same
// prefix. Under a hold of another identity covering it, the change is
// refused before the current SID is removed, which keeps serving.
func TestLocalSIDReinstallUnderAHoldKeepsTheSID(t *testing.T) {
	objs := holdObjects(t)
	m := holdMapOps(t, objs, true)
	store := newTestStore(t)
	first := persistentSet(t, store, inventoryAllocator(t), m, m, noDecap)
	got, _, err := first.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 33}}, unlimited)
	if err != nil || got[0].SID != fn1 {
		t.Fatalf("first run: %+v %v", got, err)
	}
	holdForOther(t, m, "fd00:1:1::/48")

	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), m, m, noDecap)
	_, _, err = next.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 34}}, unlimited)
	if !errors.Is(err, bpf.ErrSIDHeld) {
		t.Errorf("reinstall got %v, want the hold's refusal", err)
	}
	if e, ok, err := m.GetSidFunctionExact("fd00:1:1:1::/128"); err != nil || !ok || e.Action != 33 {
		t.Errorf("the current SID after the refused reinstall: %+v %v %v", e, ok, err)
	}
}

// A SID that decaps into a VRF is to be installed again, and its VRF does
// not resolve now: the change is refused before the current SID is
// removed, since the install would fail on the same resolve.
func TestLocalSIDReinstallWithAnUnresolvedVRFKeepsTheSID(t *testing.T) {
	objs := holdObjects(t)
	m := holdMapOps(t, objs, true)
	store := newTestStore(t)
	resolves := func(string) (uint32, error) { return 7, nil }
	first := persistentSet(t, store, inventoryAllocator(t), m, m, resolves)
	got, _, err := first.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 33, DecapVRF: "blue"}}, unlimited)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	prefix := got[0].dispatchPrefix()

	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), m, m, noDecap)
	if _, _, err := next.Apply(ownerA, []LocalSID{{Name: "x", Locator: "main", Slot: 34, DecapVRF: "blue"}}, unlimited); err == nil {
		t.Fatal("reinstall with an unresolved VRF succeeded")
	}
	if e, ok, err := m.GetSidFunctionExact(prefix); err != nil || !ok || e.Action != 33 {
		t.Errorf("the current SID after the refused reinstall: %+v %v %v", e, ok, err)
	}
}
