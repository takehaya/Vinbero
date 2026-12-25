package bpf

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// failLPMWrites fails the next writes of putLPM to mp with errs, in order.
// A full trie on a kernel without "bpf: Handle in-place update for full LPM
// trie correctly" fails the write of a key it holds with ENOSPC; the host's
// kernel has the fix, so only this shows it.
func failLPMWrites(m *MapOperations, mp *ebpf.Map, errs ...error) {
	m.lpmPutFault = func(got *ebpf.Map) error {
		if got != mp || len(errs) == 0 {
			return nil
		}
		err := errs[0]
		errs = errs[1:]
		return err
	}
}

// A removal with a hold time writes the held marker over the live key. A
// full map on an older kernel refuses that write; the key is deleted and the
// marker written, so the SID stops and is held, as with any other removal.
func TestFullLPM_RemovalHoldsTheSID(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:f::1/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatalf("remove from a full map: %v", err)
	}
	if entry, ok, owner, id, hasRow := rows(t, m, p); !ok || entry != heldSidEntry || owner != "" || !hasRow || id != idA {
		t.Fatalf("entry %+v (%v), owner %q, row %v naming %q: want held for %q", entry, ok, owner, hasRow, id, idA)
	}
	wantHeld(t, createAs(m, p, OwnerRPC, idB), idA)
}

// When the marker cannot be written after the delete either, the SID is
// removed without a hold: no owner or identity row and no aux index stays.
func TestFullLPM_RemovalWithoutAMarkerIsAPlainRemoval(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:f::2/128"
	entry := &SidFunctionEntry{Action: actionEndX}
	if err := m.CreateSidFunctionAs(p, entry, NewSidAuxNexthop(nexthopBytes(t, "fd00:1:1::99")), OwnerRPC, idA); err != nil {
		t.Fatal(err)
	}
	idx := uint32(entry.AuxIndex)
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatalf("remove from a full map: %v", err)
	}
	if _, ok, owner, _, hasRow := rows(t, m, p); ok || owner != "" || hasRow {
		t.Fatalf("entry %v, owner %q, row %v: want nothing left", ok, owner, hasRow)
	}
	if holds, err := m.ListSidHolds(); err != nil || len(holds) != 0 {
		t.Fatalf("holds %v (%v), want none", holds, err)
	}
	if owner := m.AuxIndexOwner(idx); owner != "" {
		t.Fatalf("aux %d still allocated to %q", idx, owner)
	}
	mustCreateAs(t, m, p, OwnerRPC, idB)
}

// An in-place change of a SID in a full map is made by a delete and a write;
// when the write fails, the old entry is put back.
func TestFullLPM_InPlaceChange(t *testing.T) {
	m := holdOps(t, 0, 0)
	const p = "fd00:1:f::3/128"
	if err := m.CreateSidFunction(p, &SidFunctionEntry{Action: 33}, nil, releaseOwner); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC)
	if _, err := m.UpdateSidFunctionInPlace(p, releaseOwner, 34, nil, 0); err != nil {
		t.Fatalf("in-place change in a full map: %v", err)
	}
	if entry, ok, owner, _, _ := rows(t, m, p); !ok || entry.Action != 34 || owner != releaseOwner {
		t.Fatalf("entry %+v (%v), owner %q: want the new slot", entry, ok, owner)
	}
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM)
	if _, err := m.UpdateSidFunctionInPlace(p, releaseOwner, 35, nil, 0); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("in-place change whose write fails: %v", err)
	}
	if entry, ok, _, _, _ := rows(t, m, p); !ok || entry.Action != 34 {
		t.Fatalf("entry %+v (%v): want the old entry put back", entry, ok)
	}
}

// A headend or MUP uplink write over a prefix a full map holds replaces the
// entry; a new prefix in a full map still fails with ENOSPC, and the entries
// there stay.
func TestFullLPM_HeadendAndUplinkChanges(t *testing.T) {
	m := headendTestOps(t)
	const prefix, other = "198.51.100.0/24", "203.0.113.0/24"
	if err := m.CreateHeadendV4(prefix, &HeadendEntry{Mode: 2, NumSegments: 1}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.HeadendV4Map, unix.ENOSPC)
	if err := m.CreateHeadendV4(prefix, &HeadendEntry{Mode: 2, NumSegments: 2}, OwnerRPC); err != nil {
		t.Fatalf("change a headend in a full map: %v", err)
	}
	if got, err := m.GetHeadendV4Exact(globalVRF, prefix); err != nil || got.NumSegments != 2 {
		t.Fatalf("headend %+v (%v): want the new entry", got, err)
	}
	failLPMWrites(m, m.objs.HeadendV4Map, unix.ENOSPC)
	if err := m.CreateHeadendV4(other, &HeadendEntry{Mode: 2, NumSegments: 1}, OwnerRPC); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("new prefix in a full map: %v, want ENOSPC", err)
	}
	if got, err := m.GetHeadendV4Exact(globalVRF, prefix); err != nil || got.NumSegments != 2 {
		t.Fatalf("headend %+v (%v) after a refused new prefix", got, err)
	}
	if _, ok, err := m.GetHeadendV4Owner(other); err != nil || ok {
		t.Fatalf("refused prefix left an owner row (%v, %v)", ok, err)
	}

	owner := OwnerPluginBundle("routes")
	if err := m.CreateMupUplinkV4Owned(7, "192.0.2.1", 100, 32, &HeadendEntry{NumSegments: 1}, owner); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.MupUplinkV4Map, unix.ENOSPC)
	if err := m.CreateMupUplinkV4Owned(7, "192.0.2.1", 100, 32, &HeadendEntry{NumSegments: 2}, owner); err != nil {
		t.Fatalf("change a MUP uplink in a full map: %v", err)
	}
	key, err := buildMupUplinkV4Key(7, "192.0.2.1", 100, 32)
	if err != nil {
		t.Fatal(err)
	}
	var got HeadendEntry
	if err := m.objs.MupUplinkV4Map.Lookup(key, &got); err != nil || got.NumSegments != 2 {
		t.Fatalf("uplink %+v (%v): want the new entry", got, err)
	}
}

// A take-back of a held key in a full map deletes the marker first. When
// neither the new entry nor the marker can be written after it, the key is
// still held for its identity: another identity is refused, and the held
// identity takes it back.
func TestFullLPM_LostTakeBackKeepsTheHold(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:f::4/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM, unix.ENOMEM)
	if err := createAs(m, p, OwnerRPC, idA); !errors.Is(err, unix.ENOMEM) || !strings.Contains(err.Error(), "the key has no entry now") {
		t.Fatalf("take-back whose writes fail: %v", err)
	}
	if _, ok, _, _, _ := rows(t, m, p); ok {
		t.Fatal("want the key without an entry")
	}
	wantHeld(t, createAs(m, p, OwnerRPC, idB), idA)
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if entry, ok, owner, id, _ := rows(t, m, p); !ok || entry == heldSidEntry || owner != OwnerRPC || id != idA {
		t.Fatalf("entry %+v (%v), owner %q, identity %q: want idA's SID", entry, ok, owner, id)
	}
}

// A removal without a hold whose owner row cannot be deleted fails, as a
// plain removal does, and the next removal finishes it.
func TestFullLPM_RemovalWithoutAMarkerReportsALeftOwnerRow(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:f::5/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM)
	m.ownerDeleteFault = func() error { return unix.ENOMEM }
	if err := m.DeleteSidFunction(p, OwnerRPC); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("removal whose owner row stays: %v", err)
	}
	m.ownerDeleteFault = nil
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if _, ok, owner, _, hasRow := rows(t, m, p); ok || owner != "" || hasRow {
		t.Fatalf("entry %v, owner %q, row %v: want nothing left", ok, owner, hasRow)
	}
	mustCreateAs(t, m, p, OwnerRPC, idB)
}

// A hold whose marker a take-back lost refuses a removal by anyone, which
// would otherwise delete its identity row, keeps an allocation of another
// identity away from its address, is listed, and is released early.
func TestFullLPM_HoldWithoutItsMarker(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const p = "fd00:1:f::6/128"
	mustCreateAs(t, m, p, OwnerRPC, idA)
	if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM, unix.ENOMEM)
	if err := createAs(m, p, OwnerRPC, idA); err == nil {
		t.Fatal("the take-back succeeded through failed writes")
	}
	if err := m.ForceDeleteSidFunction(p); err != nil {
		t.Fatal(err)
	}
	if _, _, _, id, hasRow := rows(t, m, p); !hasRow || id != idA {
		t.Fatalf("row %v naming %q after a removal: want idA's row kept", hasRow, id)
	}
	if held, err := m.SidHeldForInstall(p, OwnerRPC, idA); !held || err != nil {
		t.Fatalf("check for its own identity: %v (%v), want a take-back", held, err)
	}
	_, errB := m.SidHeldForInstall(p, OwnerRPC, idB)
	wantHeld(t, errB, idA)
	wantHeld(t, m.SidAddressUsable(netip.MustParsePrefix(p), OwnerRPC, idB), idA)
	if err := m.SidAddressUsable(netip.MustParsePrefix(p), OwnerRPC, idA); err != nil {
		t.Fatalf("its own identity: %v", err)
	}
	holds, err := m.ListSidHolds()
	if err != nil || len(holds) != 1 || holds[0].Prefix != p || holds[0].Identity != idA {
		t.Fatalf("holds %+v (%v): want the one for idA", holds, err)
	}
	if err := m.ReleaseSidHold(p); err != nil {
		t.Fatal(err)
	}
	mustCreateAs(t, m, p, OwnerRPC, idB)
}
