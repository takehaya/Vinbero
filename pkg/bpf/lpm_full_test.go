package bpf

import (
	"errors"
	"maps"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/sidhold"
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

// wantSidKeyIndex checks that the index of the keys of sid_function_map
// holds the keys of the map and the keys whose hold is kept, no more.
func wantSidKeyIndex(t *testing.T, m *MapOperations) {
	t.Helper()
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	keys, err := m.sidKeysLocked()
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[LpmKeyV6]bool)
	if err := eachKey(m.objs.SidFunctionMap, func(k *LpmKeyV6) bool {
		want[*k] = true
		return true
	}); err != nil {
		t.Fatal(err)
	}
	for k := range m.sidHolds {
		want[k] = true
	}
	got := make(map[LpmKeyV6]bool)
	for _, k := range keys.All() {
		got[k.key] = true
	}
	if !maps.Equal(got, want) {
		t.Fatalf("index of the SID keys %v, want %v", got, want)
	}
}

// Every write of a full map keeps the index of the SID keys: a key whose
// entry a failed write lost leaves it, so an allocation of its range is no
// longer refused, and a hold whose marker a take-back lost stays in it, so
// an allocation of its range is refused, also by an index built after the
// marker was lost, and under a live SID that covers it, until the hold is
// released.
func TestFullLPM_KeyIndexFollowsLostKeys(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	usable := func(rng string, id sidhold.Identity) error {
		return m.SidAddressUsable(netip.MustParsePrefix(rng), OwnerRPC, id)
	}
	wantSidKeyIndex(t, m) // built before the writes

	const removed = "fd00:2:1::1/128"
	mustCreateAs(t, m, removed, OwnerRPC, idA)
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM)
	if err := m.DeleteSidFunction(removed, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	wantSidKeyIndex(t, m)
	if err := usable("fd00:2:1::/64", idB); err != nil {
		t.Fatalf("range of a SID removed without a hold: %v", err)
	}

	const changed = "fd00:2:2::1/128"
	if err := m.CreateSidFunction(changed, &SidFunctionEntry{Action: 33}, nil, releaseOwner); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM, unix.ENOMEM)
	if _, err := m.UpdateSidFunctionInPlace(changed, releaseOwner, 34, nil, 0); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("in-place change that loses the entry: %v", err)
	}
	wantSidKeyIndex(t, m)
	if err := usable("fd00:2:2::/64", idB); err != nil {
		t.Fatalf("range of a SID whose entry was lost: %v", err)
	}

	const held = "fd00:2:3::1/128"
	mustCreateAs(t, m, held, OwnerRPC, idA)
	if err := m.DeleteSidFunction(held, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM, unix.ENOMEM)
	if err := createAs(m, held, OwnerRPC, idA); err == nil {
		t.Fatal("the take-back succeeded through failed writes")
	}
	if _, ok, _, _, _ := rows(t, m, held); ok {
		t.Fatal("want the take-back to have lost the marker")
	}
	wantSidKeyIndex(t, m)
	wantHeld(t, usable("fd00:2:3::/64", idB), idA)
	// A live SID that covers the key answers a lookup of it; the key is
	// still held, not live.
	mustCreateAs(t, m, "fd00:2:3::/48", OwnerRPC, idB)
	err := usable("fd00:2:3::/64", idB)
	wantHeld(t, err, idA)
	if e := (*SIDHeldError)(nil); errors.As(err, &e) && e.Until.IsZero() {
		t.Fatalf("%v: refused as a live SID, want its hold", err)
	}
	m.sidLifecycle.Lock()
	m.sidKeys = nil // built again, after the marker was lost
	m.sidLifecycle.Unlock()
	wantSidKeyIndex(t, m)
	wantHeld(t, usable("fd00:2:3::/64", idB), idA)
	if err := usable("fd00:2:3::/64", idA); err != nil {
		t.Fatalf("its own identity: %v", err)
	}
	if err := m.ReleaseSidHold(held); err != nil {
		t.Fatal(err)
	}
	wantSidKeyIndex(t, m)
	if err := usable("fd00:2:3::/64", idB); err != nil {
		t.Fatalf("range of a released hold: %v", err)
	}
}

// A write that fails after putLPM deleted the key and put it back counts as
// a write, so a SID listing that walked the map meanwhile, and may have
// missed the key, walks it again.
func TestFullLPM_FailedRewriteCountsAsAWrite(t *testing.T) {
	m := holdOps(t, 0, 0)
	const p = "fd00:2:4::1/128"
	if err := m.CreateSidFunction(p, &SidFunctionEntry{Action: 33}, nil, releaseOwner); err != nil {
		t.Fatal(err)
	}
	before := m.sidWriteCount()
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM)
	if _, err := m.UpdateSidFunctionInPlace(p, releaseOwner, 34, nil, 0); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("in-place change whose write fails: %v", err)
	}
	if entry, ok, _, _, _ := rows(t, m, p); !ok || entry.Action != 33 {
		t.Fatalf("entry %+v (%v): want the old entry put back", entry, ok)
	}
	if after := m.sidWriteCount(); after == before {
		t.Fatalf("writes %d after a delete and a put-back, want more than %d", after, before)
	}
}

// Compare the dense-pool summaries with an exhaustive count, including
// shorter siblings, held keys and non-byte-aligned function fields.
func TestSIDIndexCounts(t *testing.T) {
	m := &MapOperations{sidKeys: new(sidKeyIndex)}
	base := netip.MustParsePrefix("fd00:1:1::/48")
	for fn := 0; fn < 256; fn++ {
		addr := base.Addr().As16()
		addr[6] = byte(fn)
		k := LpmKeyV6{Addr: addr, Prefixlen: 128}
		m.sidKeys.put(&k, SidFunctionEntry{Action: 1})
		k.Prefixlen = 56
		m.sidKeys.put(&k, SidFunctionEntry{Action: 1})
		if fn%3 == 0 {
			m.sidKeys.remove(sidKeyPrefix(&k))
		}
		if fn%2 == 0 {
			k.Prefixlen = 128
			m.sidKeys.put(&k, heldSidEntry)
		}
	}
	for width := 48; width <= 56; width++ {
		for bits := 48; bits <= width; bits++ {
			for block := 0; block < 1<<(bits-48); block++ {
				addr := base.Addr().As16()
				addr[6] = byte(block << (56 - bits))
				p := netip.PrefixFrom(netip.AddrFrom16(addr), bits)
				var want uint64
				for fn := int(addr[6]); fn < int(addr[6])+1<<(56-bits); fn += 1 << (56 - width) {
					if fn%6 != 0 {
						want++
					}
				}
				if n, err := m.LiveSIDCount(p, width, true); err != nil || n != want {
					t.Fatalf("%s /%d: %d %v, want %d", p, width, n, err, want)
				}
			}
		}
	}
}
