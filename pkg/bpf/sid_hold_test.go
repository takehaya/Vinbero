package bpf

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

var (
	idA      = sidhold.Operator("aa")
	idB      = sidhold.Operator("bb")
	idVRF    = sidhold.VRF(sidhold.VRFRef{Name: "blue", ID: 3, Saved: true}, actionEnd)
	holdTime = time.Minute
	holdNow  = time.Unix(1_000_000, 0)
)

// holdOps loads a collection (capacity 0: the default) with its identity
// rows and the given hold time, on a fixed clock.
func holdOps(t *testing.T, hold time.Duration, capacity int) *MapOperations {
	t.Helper()
	var cfg *config.Config
	if capacity > 0 {
		cfg = &config.Config{Setting: config.SettingConfig{Entries: config.EntriesConfig{
			SidFunction: config.EntryCapacityConfig{Capacity: capacity},
		}}}
	}
	objs, err := ReadCollection(nil, cfg)
	if err != nil {
		t.Fatalf("Failed to load BPF objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := NewMapOperations(objs)
	if err := m.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.CloseSidIdentities() })
	m.sidHoldTime = hold
	m.sidClock = func() time.Time { return holdNow }
	return m
}

func createAs(m *MapOperations, prefix string, owner OwnerTag, id sidhold.Identity) error {
	return m.CreateSidFunctionAs(prefix, &SidFunctionEntry{Action: actionEnd}, nil, owner, id)
}

func mustCreateAs(t *testing.T, m *MapOperations, prefix string, owner OwnerTag, id sidhold.Identity) {
	t.Helper()
	if err := createAs(m, prefix, owner, id); err != nil {
		t.Fatalf("create %s for %s: %v", prefix, id, err)
	}
}

func mustKey(t *testing.T, prefix string) *LpmKeyV6 {
	t.Helper()
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// rows reports the entry, the owner row and the identity row at prefix.
func rows(t *testing.T, m *MapOperations, prefix string) (entry SidFunctionEntry, hasEntry bool, owner OwnerTag, id sidhold.Identity, hasRow bool) {
	t.Helper()
	key := mustKey(t, prefix)
	entry, hasEntry, err := m.exactSidFunctionEntry(key)
	if err != nil {
		t.Fatal(err)
	}
	if owner, _, err = m.sidFunctionOwners.Lookup(key); err != nil {
		t.Fatal(err)
	}
	row, hasRow, err := m.sidIdentRow(key)
	if err != nil {
		t.Fatal(err)
	}
	return entry, hasEntry, owner, row.identity(), hasRow
}

func wantHeld(t *testing.T, err error, identity sidhold.Identity) {
	t.Helper()
	var held *SIDHeldError
	if !errors.As(err, &held) || !errors.Is(err, ErrSIDHeld) {
		t.Fatalf("got %v, want SIDHeldError", err)
	}
	if held.Identity != identity {
		t.Errorf("held for %q, want %q", held.Identity, identity)
	}
}

// H1, H2, H9: a removal with a hold time leaves the held marker, which no
// action dispatches, drops the owner row, keeps the identity row and frees
// the builtin aux; a forced removal holds the same way.
func TestSidHold_RemovalLeavesTheHeldMarker(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p, q = "fd00:1:4::1/128", "fd00:1:4::2/128"
	nh := nexthopBytes(t, "fe80::1")
	if err := m.CreateSidFunctionAs(p, &SidFunctionEntry{Action: actionEndX}, NewSidAuxNexthop(nh), OwnerRPC, idA); err != nil {
		t.Fatal(err)
	}
	aux := auxIndexOf(t, m, p)
	mustCreateAs(t, m, q, OwnerBuiltin, idVRF)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := m.ForceDeleteSidFunction(q); err != nil {
		t.Fatal(err)
	}
	for prefix, id := range map[string]sidhold.Identity{p: idA, q: idVRF} {
		entry, ok, owner, got, hasRow := rows(t, m, prefix)
		if !ok || entry != heldSidEntry || entry.Action != 0 {
			t.Errorf("%s: entry %+v (%v), want the held marker", prefix, entry, ok)
		}
		if owner != "" || !hasRow || got != id {
			t.Errorf("%s: owner %q, identity %q (%v), want no owner row and %q", prefix, owner, got, hasRow, id)
		}
		if until := m.sidHolds[*mustKey(t, prefix)]; !until.Equal(holdNow.Add(holdTime)) {
			t.Errorf("%s: held until %v", prefix, until)
		}
	}
	if m.auxAlloc.OwnerOf(uint32(aux)) != "" {
		t.Errorf("aux %d still allocated after the removal", aux)
	}
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Errorf("removing a held key again: %v", err)
	}
}

// H3, H4, and sidhold.Unknown: a live key without a row is unknown, and
// once removed it is held from everyone; an Unknown row takes nothing back,
// not even for Unknown.
func TestSidHold_UnknownIsHeldFromEveryone(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p, q = "fd00:1:4::11/128", "fd00:1:4::12/128"
	if err := m.CreateSidFunction(p, &SidFunctionEntry{Action: actionEnd}, nil, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, hasRow := rows(t, m, p); hasRow {
		t.Fatal("an install naming no identity wrote a row")
	}
	mustCreateAs(t, m, q, OwnerBuiltin, sidhold.Unknown)
	for _, prefix := range []string{p, q} {
		if err := m.ForceDeleteSidFunction(prefix); err != nil {
			t.Fatal(err)
		}
	}
	wantHeld(t, createAs(m, p, OwnerRPC, idA), "")
	wantHeld(t, createAs(m, q, OwnerBuiltin, sidhold.Unknown), "")
}

// H5, H11: at start, rows without an entry and the owner row of a held key
// are deleted, and every held key starts a full hold; with a zero hold time
// a held key found at start is ended.
func TestSidHold_StartClearsRowsAndRestartsHolds(t *testing.T) {
	for _, hold := range []time.Duration{holdTime, 0} {
		m := holdOps(t, hold, 0)
		const held, orphan, live = "fd00:1:4::21/128", "fd00:1:4::22/128", "fd00:1:4::23/128"
		mustCreateAs(t, m, held, OwnerRPC, idA)
		mustCreateAs(t, m, live, OwnerRPC, idB)
		k := mustKey(t, held)
		if err := m.objs.SidFunctionMap.Put(k, &heldSidEntry); err != nil { // a crash after the marker
			t.Fatal(err)
		}
		row, _ := sidIdentRowFor(OwnerRPC, idB)
		if err := m.sidIdents.Put(mustKey(t, orphan), &row); err != nil {
			t.Fatal(err)
		}
		if err := m.sidFunctionOwners.Put(mustKey(t, orphan), OwnerRPC); err != nil {
			t.Fatal(err)
		}
		holds, stale, err := m.RecoverSidHolds()
		wantHolds := 1
		if hold == 0 {
			wantHolds = 0 // ended, not held
		}
		if err != nil || holds != wantHolds || stale != 3 {
			t.Fatalf("hold %v: holds %d (want %d), stale %d, %v", hold, holds, wantHolds, stale, err)
		}
		if _, ok, owner, _, hasRow := rows(t, m, orphan); ok || owner != "" || hasRow {
			t.Errorf("hold %v: rows of %s stay", hold, orphan)
		}
		entry, ok, owner, _, hasRow := rows(t, m, held)
		switch {
		case hold > 0 && (!ok || entry != heldSidEntry || owner != "" || !hasRow || !m.sidHolds[*k].Equal(holdNow.Add(hold))):
			t.Errorf("held key after start: %+v %v %q %v %v", entry, ok, owner, hasRow, m.sidHolds[*k])
		case hold == 0 && (ok || hasRow):
			t.Errorf("zero hold: the held key stays (%v, row %v)", ok, hasRow)
		}
		if _, ok, owner, id, _ := rows(t, m, live); !ok || owner != OwnerRPC || id != idB {
			t.Errorf("hold %v: the live key lost its rows", hold)
		}
	}
}

// H6, H14: a new key's rows go again when its entry cannot be written, and
// the error of a full map counts live, held and stale rows, naming the
// release command only when keys are held.
func TestSidHold_FailedNewKeyLeavesNoRows(t *testing.T) {
	const capacity = 32
	m := holdOps(t, holdTime, capacity)
	for i := 1; i <= capacity; i++ { // filled by another writer: no rows
		if err := m.objs.SidFunctionMap.Put(mustKey(t, fmt.Sprintf("fd00:1:5::%x/128", i)), &SidFunctionEntry{Action: actionEnd}); err != nil {
			t.Fatal(err)
		}
	}
	row, _ := sidIdentRowFor(OwnerRPC, idB)
	if err := m.sidIdents.Put(mustKey(t, "fd00:1:6::ff/128"), &row); err != nil { // left by a crash
		t.Fatal(err)
	}
	const p = "fd00:1:6::1/128"
	err := createAs(m, p, OwnerRPC, idA)
	if err == nil || !strings.Contains(err.Error(), "32 live, 0 held, 1 stale rows") || strings.Contains(err.Error(), "release") {
		t.Fatalf("install into a full map: %v", err)
	}
	if _, _, owner, _, hasRow := rows(t, m, p); owner != "" || hasRow {
		t.Errorf("rows of the failed install stay: owner %q, identity row %v", owner, hasRow)
	}
	if err := m.objs.SidFunctionMap.Put(mustKey(t, "fd00:1:5::1/128"), &heldSidEntry); err != nil {
		t.Fatal(err)
	}
	if err := createAs(m, p, OwnerRPC, idA); err == nil || !strings.Contains(err.Error(), "31 live, 1 held") || !strings.Contains(err.Error(), "vinbero sid hold release") {
		t.Errorf("install into a full map with a held key: %v", err)
	}
}

// H6: an identity that is not printable ASCII is refused before anything is
// written; one too long for a row is stored as its kind and a SHA-256.
func TestSidHold_IdentityRows(t *testing.T) {
	m := holdOps(t, 0, 0)
	const p, q = "fd00:1:6::11/128", "fd00:1:6::12/128"
	if err := createAs(m, p, OwnerRPC, sidhold.Identity("rpc:\xe9")); !errors.Is(err, ErrBadSIDIdentity) {
		t.Fatalf("non-ASCII identity: %v", err)
	}
	if _, ok, owner, _, hasRow := rows(t, m, p); ok || owner != "" || hasRow {
		t.Error("a refused identity wrote something")
	}
	long := sidhold.Plugin("plugin:v1:bundle=b", strings.Repeat("n", 200), sidhold.VRFRef{}, 0)
	mustCreateAs(t, m, q, OwnerRPC, long)
	_, _, _, got, _ := rows(t, m, q)
	if !strings.HasPrefix(string(got), "plugin:sha256:") || len(got) >= sidIdentBytes {
		t.Errorf("long identity stored as %q", got)
	}
	// A kind too long to keep is replaced, so the digest is never cut.
	longKind := strings.Repeat("k", sidIdentBytes)
	r1, _ := sidIdentRowFor(OwnerRPC, sidhold.Identity(longKind+":a"))
	r2, _ := sidIdentRowFor(OwnerRPC, sidhold.Identity(longKind+":b"))
	if r1 == r2 || !strings.HasPrefix(string(r1.identity()), "long:sha256:") {
		t.Errorf("long kinds: %q, %q", r1.identity(), r2.identity())
	}
}

// H7: a held key is taken back by the same owner tag and identity only;
// a held key of another identity covering a new key refuses it, one
// inside it does not.
func TestSidHold_TakeBack(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:7::1/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	err := createAs(m, p, OwnerRPC, idB)
	wantHeld(t, err, idA)
	if !strings.Contains(err.Error(), "vinbero sid hold release "+p) {
		t.Errorf("refusal does not name the release command: %v", err)
	}
	wantHeld(t, createAs(m, p, OwnerBuiltin, idA), idA)
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if entry, _, owner, id, _ := rows(t, m, p); entry == heldSidEntry || owner != OwnerRPC || id != idA {
		t.Errorf("after the take-back: %+v %q %q", entry, owner, id)
	}
	if _, held := m.sidHolds[*mustKey(t, p)]; held {
		t.Error("the take-back left a deadline")
	}

	const outer, inner = "fd00:1:8::/64", "fd00:1:8::1/128"
	mustCreateAs(t, m, outer, OwnerRPC, idA)
	if err := m.DeleteSidFunction(outer, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	wantHeld(t, createAs(m, inner, OwnerRPC, idB), idA)
	mustCreateAs(t, m, inner, OwnerRPC, idA)

	const small, big = "fd00:1:9::1/128", "fd00:1:9::/64"
	mustCreateAs(t, m, small, OwnerRPC, idA)
	if err := m.DeleteSidFunction(small, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	mustCreateAs(t, m, big, OwnerRPC, idB)
}

// H8, H13: with a hold time a live key changes identity from operator to
// operator only, its row replaced; any other change is refused. With a zero
// hold time nothing refuses on rows, and a removal deletes the row.
func TestSidHold_IdentityChangeAtALiveKey(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p, q = "fd00:1:a::1/128", "fd00:1:a::2/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	mustCreateAs(t, m, p, OwnerRPC, idA) // upsert
	mustCreateAs(t, m, p, OwnerRPC, idB)
	if _, _, _, id, _ := rows(t, m, p); id != idB {
		t.Errorf("operator change left identity %q", id)
	}
	mustCreateAs(t, m, q, OwnerBuiltin, idVRF)
	other := sidhold.VRF(sidhold.VRFRef{Name: "red", ID: 4, Saved: true}, actionEnd)
	wantHeld(t, createAs(m, q, OwnerBuiltin, other), idVRF)

	m.sidHoldTime = 0
	mustCreateAs(t, m, q, OwnerBuiltin, other)
	if _, _, _, id, _ := rows(t, m, q); id != other {
		t.Errorf("zero hold: identity %q, want %q", id, other)
	}
	if err := m.DeleteSidFunction(q, OwnerBuiltin); err != nil {
		t.Fatal(err)
	}
	if _, ok, owner, _, hasRow := rows(t, m, q); ok || owner != "" || hasRow {
		t.Error("zero hold: a removal left something")
	}
}

// An operator's re-create of its live SID under another identity deletes the
// old row first; when the entry write then fails, the old SID stays live and
// gets its row back, so its removal holds it for the old identity, which can
// install over the hold.
func TestSidHold_FailedIdentityChangeKeepsTheLiveRow(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:a::3/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	m.sidPutFault = func(*SidFunctionEntry) error { return unix.ENOMEM }
	err := m.CreateSidFunctionAs(p, &SidFunctionEntry{Action: actionEndX}, nil, OwnerRPC, idB)
	m.sidPutFault = nil
	if err == nil {
		t.Fatal("the create succeeded through a failed entry write")
	}
	if entry, ok, owner, id, hasRow := rows(t, m, p); !ok || entry.Action != actionEnd || owner != OwnerRPC || !hasRow || id != idA {
		t.Fatalf("entry %+v (%v), owner %q, row %v naming %q: want the old SID with its row", entry, ok, owner, hasRow, id)
	}
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	wantHeld(t, createAs(m, p, OwnerRPC, idB), idA)
	mustCreateAs(t, m, p, OwnerRPC, idA)
}

// H13, H14: with a zero hold time a row that cannot be written does not
// fail the install, and the SID is unknown; with a hold time it fails a
// new key's install, but not one over the caller's live key.
func TestSidHold_FullIdentityMap(t *testing.T) {
	const capacity = 32
	m := holdOps(t, 0, capacity)
	row, _ := sidIdentRowFor(OwnerRPC, idB)
	for i := 1; i <= capacity; i++ {
		if err := m.sidIdents.Put(mustKey(t, fmt.Sprintf("fd00:1:b::%x/128", i)), &row); err != nil {
			t.Fatal(err)
		}
	}
	const p = "fd00:1:c::1/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if _, ok, _, _, hasRow := rows(t, m, p); !ok || hasRow {
		t.Errorf("installed %v, row %v: want installed without a row", ok, hasRow)
	}
	// With a hold time, a full identity map fails a new key's create (H14)
	// but not a create over the caller's own live key, whose row is written
	// behind the entry: that SID is logged and left unknown, held from
	// everyone once removed.
	m.sidHoldTime = holdTime
	if err := createAs(m, "fd00:1:c::2/128", OwnerRPC, idA); err == nil || !strings.Contains(err.Error(), "SID identity") {
		t.Errorf("new key, identity map full: %v", err)
	}
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if _, ok, _, _, hasRow := rows(t, m, p); !ok || hasRow {
		t.Errorf("own live key: installed %v, row %v: want installed without a row", ok, hasRow)
	}
}

// H10: the end of a hold deletes the held marker and the row; a key taken
// back is not ended, and its row stays.
func TestSidHold_Release(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p, q = "fd00:1:d::1/128", "fd00:1:d::2/128"
	for _, prefix := range []string{p, q} {
		mustCreateAs(t, m, prefix, OwnerRPC, idA)
		if err := m.DeleteSidFunction(prefix, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	holds, err := m.ListSidHolds()
	if err != nil || len(holds) != 2 || holds[0].Identity != idA || holds[0].Owner != OwnerRPC || !holds[0].Until.Equal(holdNow.Add(holdTime)) {
		t.Fatalf("ListSidHolds: %+v, %v", holds, err)
	}
	if err := m.ReleaseSidHold(p); err != nil {
		t.Fatal(err)
	}
	if _, ok, _, _, hasRow := rows(t, m, p); ok || hasRow {
		t.Error("released key stays")
	}
	if err := m.ReleaseSidHold(p); !errors.Is(err, ErrSIDNotHeld) {
		t.Errorf("releasing a free key: %v", err)
	}
	mustCreateAs(t, m, q, OwnerRPC, idA) // taken back
	m.sidHolds[*mustKey(t, q)] = holdNow
	if err := m.endSidHoldLocked(mustKey(t, q)); err != nil {
		t.Fatal(err)
	}
	if entry, ok, _, id, _ := rows(t, m, q); !ok || entry == heldSidEntry || id != idA {
		t.Error("the end of a hold removed a key taken back")
	}
	mustCreateAs(t, m, p, OwnerRPC, idB)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if n, err := m.ReleaseAllSidHolds(); err != nil || n != 1 {
		t.Errorf("ReleaseAllSidHolds: %d, %v", n, err)
	}
}

// H12: in full maps, removals, take-backs and same-identity upserts still
// succeed.
func TestSidHold_FullMapsNeedNoFreeSlot(t *testing.T) {
	const capacity = 32
	m := holdOps(t, holdTime, capacity)
	for i := 1; i <= capacity; i++ {
		mustCreateAs(t, m, fmt.Sprintf("fd00:1:e::%x/128", i), OwnerRPC, sidhold.Operator(fmt.Sprintf("%02x", i)))
	}
	const p = "fd00:1:e::1/128"
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatalf("removal: %v", err)
	}
	mustCreateAs(t, m, p, OwnerRPC, sidhold.Operator("01"))
	mustCreateAs(t, m, p, OwnerRPC, sidhold.Operator("01"))

	// A SID with builtin aux data: its removal frees the aux index, so its
	// take-back finds one (a create allocates its aux index as on main).
	const q = "fd00:1:e::2/128"
	nh := nexthopBytes(t, "fe80::1")
	withAux := func() error {
		return m.CreateSidFunctionAs(q, &SidFunctionEntry{Action: actionEndX}, NewSidAuxNexthop(nh), OwnerRPC, sidhold.Operator("02"))
	}
	if err := withAux(); err != nil {
		t.Fatalf("upsert with aux: %v", err)
	}
	if err := m.DeleteSidFunction(q, OwnerRPC); err != nil {
		t.Fatalf("removal with aux: %v", err)
	}
	if err := withAux(); err != nil {
		t.Fatalf("take-back with aux: %v", err)
	}
}

// A held key is not changed in place: the install takes it back.
func TestSidHold_InPlaceSkipsAHeldKey(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:f::1/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := m.sidFunctionOwners.Put(mustKey(t, p), OwnerRPC); err != nil { // its delete failed
		t.Fatal(err)
	}
	if _, err := m.UpdateSidFunctionInPlace(p, OwnerRPC, 0, nil, 0); !errors.Is(err, ErrNotInPlace) {
		t.Errorf("in place over a held key: %v", err)
	}
	// Another owner is refused as by any held key, not by that owner row.
	if err := createAs(m, p, OwnerBuiltin, idB); !errors.Is(err, ErrSIDHeld) {
		t.Errorf("another owner at a held key with an owner row left: %v, want ErrSIDHeld", err)
	}
	// That owner row goes with the hold: the next owner is not refused.
	if err := m.ReleaseSidHold(p); err != nil {
		t.Fatal(err)
	}
	mustCreateAs(t, m, p, OwnerBuiltin, idB)
}

// The identity rows are pinned and reopened; reopened at another capacity
// they are copied.
func TestSidHold_IdentitiesArePinned(t *testing.T) {
	dir := requireBpffs(t)
	m := holdOps(t, 0, 0)
	if err := m.CloseSidIdentities(); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenSidIdentities(dir, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	const p = "fd00:1:10::1/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	_ = m.CloseSidIdentities()
	for _, capacity := range []int{0, 64} {
		n := holdOps(t, 0, capacity)
		_ = n.CloseSidIdentities()
		if err := n.OpenSidIdentities(dir, zap.NewNop()); err != nil {
			t.Fatal(err)
		}
		if row, ok, err := n.sidIdentRow(mustKey(t, p)); err != nil || !ok || row.identity() != idA {
			t.Errorf("capacity %d: row %q (%v, %v)", capacity, row.identity(), ok, err)
		}
		if got := n.sidIdents.MaxEntries(); got != n.objs.SidFunctionMap.MaxEntries() {
			t.Errorf("capacity %d: %d rows", capacity, got)
		}
		_ = n.CloseSidIdentities()
	}
}

// Every create path writes its rows before the entry, so a row that cannot
// be written leaves a live entry as it was. On main the owner row came
// after the entry, and its failure deleted the entry. Both create paths,
// with a zero hold time and with one.
func TestSidHold_FailedRowWriteKeepsTheLiveEntry(t *testing.T) {
	const capacity = 32
	for _, hold := range []time.Duration{0, holdTime} {
		m := holdOps(t, hold, capacity)
		for i := 1; i <= capacity; i++ { // the owner map is full
			if err := m.sidFunctionOwners.Put(mustKey(t, fmt.Sprintf("fd00:1:11::%x/128", i)), OwnerBuiltin); err != nil {
				t.Fatal(err)
			}
		}
		const p = "fd00:1:12::1/128"
		live := SidFunctionEntry{Action: actionEndX, AuxIndex: 7}
		if err := m.objs.SidFunctionMap.Put(mustKey(t, p), &live); err != nil { // no owner row
			t.Fatal(err)
		}
		if err := createAs(m, p, OwnerRPC, idA); err == nil {
			t.Fatalf("hold %v: install with a full owner map succeeded", hold)
		}
		idx, err := m.AllocPluginAux("plugin:v1:x:1")
		if err != nil {
			t.Fatal(err)
		}
		if err := m.CreateSidFunctionWithAuxIndexAs(p, &SidFunctionEntry{Action: actionEnd, AuxIndex: uint16(idx)}, "plugin:v1:x:1", OwnerRPC, idA); err == nil {
			t.Fatalf("hold %v: install with an aux index and a full owner map succeeded", hold)
		}
		if entry, ok, owner, _, hasRow := rows(t, m, p); !ok || entry != live || owner != "" || hasRow {
			t.Errorf("hold %v: entry %+v (%v), owner %q, row %v: want the live entry unchanged", hold, entry, ok, owner, hasRow)
		}
	}
}

// A row left by a crash at a key with no entry never names the SID created
// there next: it is deleted before the create writes, with or without a
// hold time and whether or not the create names an identity.
func TestSidHold_StaleRowNeverNamesANewSID(t *testing.T) {
	for _, hold := range []time.Duration{0, holdTime} {
		m := holdOps(t, hold, 0)
		const p = "fd00:1:13::1/128"
		row, _ := sidIdentRowFor(OwnerRPC, idB)
		if err := m.sidIdents.Put(mustKey(t, p), &row); err != nil {
			t.Fatal(err)
		}
		mustCreateAs(t, m, p, OwnerRPC, idA)
		if _, _, _, id, _ := rows(t, m, p); id != idA {
			t.Errorf("hold %v: the new SID is named %q", hold, id)
		}
		const q = "fd00:1:13::2/128" // an install naming no identity leaves the key unknown
		if err := m.sidIdents.Put(mustKey(t, q), &row); err != nil {
			t.Fatal(err)
		}
		if err := m.CreateSidFunction(q, &SidFunctionEntry{Action: actionEnd}, nil, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, hasRow := rows(t, m, q); hasRow {
			t.Errorf("hold %v: a stale row names a SID that named no identity", hold)
		}
	}
}

// H15, the exact sequence: a create over a live entry without an owner row
// writes its entry and then cannot write the owner row (the owner map is
// full), and the put-back of the old entry fails too. The new entry stays
// live, so its aux index stays allocated with its data and a packet is
// handled by it (End.X keeps the SRH; the old End with PSP strips it).
func TestSidHold_FailedPutBackKeepsTheNewEntrysAux(t *testing.T) {
	const capacity = 32
	for _, hold := range []time.Duration{0, holdTime} {
		m := holdOps(t, hold, capacity)
		for i := 1; i <= capacity; i++ {
			if err := m.sidFunctionOwners.Put(mustKey(t, fmt.Sprintf("fd00:1:14::%x/128", i)), OwnerBuiltin); err != nil {
				t.Fatal(err)
			}
		}
		const p = "fd00:1:100::8/128"
		old := SidFunctionEntry{Action: actionEnd, Flavor: flavorPSP}
		if err := m.objs.SidFunctionMap.Put(mustKey(t, p), &old); err != nil { // no owner row
			t.Fatal(err)
		}
		m.sidPutFault = func(e *SidFunctionEntry) error {
			if *e == old {
				return errors.New("injected put-back failure")
			}
			return nil
		}
		aux := NewSidAuxNexthop(nexthopBytes(t, "fd00:1:1::99"))
		err := m.CreateSidFunctionAs(p, &SidFunctionEntry{Action: actionEndX}, aux, OwnerRPC, idA)
		if err == nil || !strings.Contains(err.Error(), "the new entry stays without an owner row") {
			t.Fatalf("hold %v: create: %v", hold, err)
		}
		m.sidPutFault = nil
		entry, ok, owner, _, _ := rows(t, m, p)
		if !ok || entry.Action != actionEndX || entry.AuxIndex == 0 || owner != "" {
			t.Fatalf("hold %v: entry %+v (%v), owner %q: want the new entry, unowned", hold, entry, ok, owner)
		}
		idx := uint32(entry.AuxIndex)
		allocated := false
		for _, info := range m.ListAuxByOwner("", 0, false) {
			allocated = allocated || (info.Index == idx && info.Owner == AuxOwnerBuiltin)
		}
		var got SidAuxEntry
		if err := m.objs.SidAuxMap.Lookup(idx, &got); err != nil || !allocated || !reflect.DeepEqual(&got, aux) {
			t.Errorf("hold %v: aux %d allocated %v, data kept %v (%v)", hold, idx, allocated, reflect.DeepEqual(&got, aux), err)
		}
		if next, err := m.AllocPluginAux("plugin:v1:x:1"); err != nil || next == idx {
			t.Errorf("hold %v: the next allocation got %d (%v), the live entry's index", hold, next, err)
		}
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:100::8"),
			[]net.IP{net.ParseIP("fd00:1:100::9"), net.ParseIP("fd00:1:100::8")}, 1)
		if err != nil {
			t.Fatal(err)
		}
		opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1500), Repeat: 1}
		ret, err := m.objs.VinberoMain.Run(&opts)
		if err != nil || ret != XDP_PASS {
			t.Fatalf("hold %v: run = %d, %v", hold, ret, err)
		}
		if out := opts.DataOut[:len(pkt)]; out[ethHeaderLen+6] != 43 { // IPv6 next header: SRH kept
			t.Errorf("hold %v: next header %d: the packet was not handled by the new End.X entry", hold, out[ethHeaderLen+6])
		}
		verifyDAAndSL(t, opts.DataOut, "fd00:1:100::9", 1)
	}
}

// A resize copy that cannot read the old rows to the end reports it (on
// that error OpenSidIdentities returns before it unpins them).
func TestSidHold_CopyReportsAFailedScan(t *testing.T) {
	m := holdOps(t, 0, 0)
	spec := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: m.sidIdents.KeySize(), ValueSize: m.sidIdents.ValueSize(), MaxEntries: 4}
	from, err := ebpf.NewMap(spec)
	if err != nil {
		t.Fatal(err)
	}
	row, _ := sidIdentRowFor(OwnerRPC, idA)
	if err := from.Put(mustKey(t, "fd00:1:15::1/128"), &row); err != nil {
		t.Fatal(err)
	}
	_ = from.Close() // every read of it fails
	if _, err := copySidIdents(from, m.sidIdents); err == nil {
		t.Error("a scan of a map that cannot be read reported no error")
	}
}

// H7 for a covering hold: a held /64 refuses an install inside it that its
// row does not name before the owner row at the new key is looked at, so a
// stale owner row there (F10) never hides ErrSIDHeld. The install the /64's
// row names then meets that owner row as on main.
func TestSidHold_CoveringHoldBeforeTheOwnerRow(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const covering, inside = "fd00:1:16::/64", "fd00:1:16::1/128"
	mustCreateAs(t, m, covering, OwnerRPC, idA)
	if err := m.DeleteSidFunction(covering, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := m.sidFunctionOwners.Put(mustKey(t, inside), OwnerBuiltin); err != nil { // its start delete failed
		t.Fatal(err)
	}
	if err := createAs(m, inside, OwnerRPC, idB); !errors.Is(err, ErrSIDHeld) {
		t.Errorf("another identity under a held key, with a stale owner row: %v, want ErrSIDHeld", err)
	}
	if err := createAs(m, inside, OwnerRPC, idA); !errors.Is(err, ErrEntryOwnerMismatch) {
		t.Errorf("the held key's own identity, with a stale owner row: %v, want ErrEntryOwnerMismatch as on main", err)
	}
}

// F11: a resize whose new pin cannot be made fails and leaves the old rows
// pinned, so the next start still finds them.
func TestSidHold_FailedResizeKeepsTheOldRows(t *testing.T) {
	dir := requireBpffs(t)
	m := holdOps(t, 0, 0)
	_ = m.CloseSidIdentities()
	if err := m.OpenSidIdentities(dir, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	const p = "fd00:1:17::1/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	_ = m.CloseSidIdentities()
	path := filepath.Join(dir, SidIdentMapName)
	if err := os.MkdirAll(filepath.Join(path+"_new", "busy"), 0o755); err != nil { // the new pin cannot be made
		t.Fatal(err)
	}
	n := holdOps(t, 0, 64)
	_ = n.CloseSidIdentities()
	if err := n.OpenSidIdentities(dir, zap.NewNop()); err == nil {
		t.Fatal("a resize whose pin failed succeeded")
	}
	old, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		t.Fatalf("the old rows are no longer pinned: %v", err)
	}
	defer old.Close()
	var row sidIdentRow
	if err := old.Lookup(mustKey(t, p), &row); err != nil || row.identity() != idA {
		t.Errorf("old row %q (%v)", row.identity(), err)
	}
}

// H15 at the aux write: when it fails, the fresh index is freed only after
// reading the entry at the key. If that entry refers to the index (written
// meanwhile, out of step with the allocator), the index stays allocated;
// otherwise it is freed.
func TestSidHold_FailedAuxWriteReadsTheEntry(t *testing.T) {
	m := holdOps(t, 0, 0)
	const p = "fd00:1:18::1/128"
	aux := NewSidAuxNexthop(nexthopBytes(t, "fd00:1:1::99"))
	allocated := func(idx uint32) bool {
		for _, info := range m.ListAuxByOwner("", 0, false) {
			if info.Index == idx && info.Owner == AuxOwnerBuiltin {
				return true
			}
		}
		return false
	}
	for _, referenced := range []bool{true, false} {
		var failed uint32
		m.auxPutFault = func(idx uint32) error {
			failed = idx
			if referenced {
				if err := m.objs.SidFunctionMap.Put(mustKey(t, p), &SidFunctionEntry{Action: actionEndX, AuxIndex: uint16(idx)}); err != nil {
					t.Fatal(err)
				}
			}
			return errors.New("injected aux write failure")
		}
		if err := m.CreateSidFunctionAs(p, &SidFunctionEntry{Action: actionEndX}, aux, OwnerRPC, idA); err == nil {
			t.Fatalf("referenced %v: create succeeded", referenced)
		}
		m.auxPutFault = nil
		if failed == 0 || allocated(failed) != referenced {
			t.Errorf("referenced %v: index %d allocated %v", referenced, failed, allocated(failed))
		}
		if err := m.objs.SidFunctionMap.Delete(mustKey(t, p)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatal(err)
		}
	}
}

// A SID shorter than /48 is deleted at once at any hold time: its held
// marker would drop every vrf 0 IPv6 packet under it that matches no longer
// SID, SRv6 or not. A /48 (an F3216 uN) is still held, and so is a held
// short key that a start finds only with a zero hold time.
func TestSidHold_ShortPrefixIsNotHeld(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const def, short, un = "::/0", "fd00::/16", "fd00:1:5::/48"
	for _, p := range []string{def, short, un} {
		mustCreateAs(t, m, p, OwnerRPC, idA)
		if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
			t.Fatalf("delete %s: %v", p, err)
		}
	}
	for _, p := range []string{def, short} {
		if _, ok, owner, _, hasRow := rows(t, m, p); ok || owner != "" || hasRow {
			t.Errorf("%s: entry %v, owner %q, row %v after the removal, want none", p, ok, owner, hasRow)
		}
		if _, held := m.sidHolds[*mustKey(t, p)]; held {
			t.Errorf("%s: held", p)
		}
		if err := createAs(m, p, OwnerRPC, idB); err != nil {
			t.Errorf("%s: another identity cannot install it again: %v", p, err)
		}
	}
	if entry, ok, _, id, _ := rows(t, m, un); !ok || entry != heldSidEntry || id != idA {
		t.Errorf("%s: entry %+v (%v), identity %q, want held for %q", un, entry, ok, id, idA)
	}

	// A held ::/0 left by an earlier version ends at start.
	m2 := holdOps(t, holdTime, 0)
	mustCreateAs(t, m2, def, OwnerRPC, idA)
	if err := m2.objs.SidFunctionMap.Put(mustKey(t, def), &heldSidEntry); err != nil {
		t.Fatal(err)
	}
	if holds, _, err := m2.RecoverSidHolds(); err != nil || holds != 0 {
		t.Fatalf("RecoverSidHolds: holds %d, want 0 (the hold it ends is not counted), %v", holds, err)
	}
	if _, ok, _, _, hasRow := rows(t, m2, def); ok || hasRow {
		t.Errorf("held %s stays after start (entry %v, row %v)", def, ok, hasRow)
	}
	if _, held := m2.sidHolds[*mustKey(t, def)]; held {
		t.Errorf("held %s restarted its hold", def)
	}
}
