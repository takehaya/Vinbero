package bpf

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/takehaya/vinbero/pkg/config"
)

// A pin dir written before aux_owner_map existed also holds the headend
// maps with their earlier {prefix} key, 4 bytes shorter than today's
// {vrf_id, prefix}: such a dir is refused at load, so its sid_function_map
// never reaches RecoverAuxIndices.
func TestLegacyAuxScan_PinDirWithEarlierHeadendKeyIsRefused(t *testing.T) {
	dir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	ms := spec.Maps["headend_v4_map"].Copy()
	ms.Pinning = ebpf.PinNone
	ms.KeySize -= 4 // struct lpm_key_v4 {prefixlen, addr[4]}
	m, err := ebpf.NewMap(ms)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.Pin(filepath.Join(dir, "headend_v4_map")); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Setting: config.SettingConfig{PinMaps: config.PinMapsConfig{Enabled: true, Path: dir}}}
	if migrated, err := MigrateReadOnlyPins(cfg); err != nil || len(migrated) != 0 {
		t.Fatalf("migration recreated %v (%v), want nothing", migrated, err)
	}
	objs, err := ReadCollection(nil, cfg)
	if err == nil {
		_ = objs.Close()
		t.Fatal("a pin dir with the earlier headend key was loaded")
	}
	if !errors.Is(err, ebpf.ErrMapIncompatible) {
		t.Fatalf("load error %v, want ErrMapIncompatible", err)
	}
}

// hostAuxOnPluginSlot installs what a control-plane plugin's local SID is:
// an entry whose action is an endpoint plugin slot, with an aux index the
// host allocates (builtin by construction).
func hostAuxOnPluginSlot(t *testing.T, h *xdpTestHelper, prefix string, slot uint32) uint32 {
	t.Helper()
	e := &SidFunctionEntry{Action: uint8(slot)}
	if err := h.mapOps.CreateSidFunction(prefix, e, NewSidAuxL3Vrf(7), OwnerBuiltin); err != nil {
		t.Fatalf("create %s: %v", prefix, err)
	}
	got, err := h.mapOps.GetSidFunction(prefix)
	if err != nil || got.AuxIndex == 0 {
		t.Fatalf("get %s: %+v %v", prefix, got, err)
	}
	return uint32(got.AuxIndex)
}

// With aux_owner_map holding the tags, a restart keeps the host's aux of a
// plugin-slot SID as builtin.
func TestRecoverAuxIndices_KeepsHostAuxOfPluginSlotSIDBuiltin(t *testing.T) {
	h := newXDPTestHelper(t)
	idx := hostAuxOnPluginSlot(t, h, "fc00:9::1/128", EndpointPluginBase)
	fresh := NewMapOperations(h.objs)
	if err := fresh.RecoverAuxIndices(); err != nil {
		t.Fatal(err)
	}
	if got := fresh.AuxIndexOwner(idx); got != AuxOwnerBuiltin {
		t.Fatalf("owner after restart %q, want %q", got, AuxOwnerBuiltin)
	}
}

// builtinAuxSID installs an End.X SID with a host-allocated aux index and
// returns the index.
func builtinAuxSID(t *testing.T, h *xdpTestHelper, prefix string) uint32 {
	t.Helper()
	if err := h.mapOps.CreateSidFunction(prefix, &SidFunctionEntry{Action: actionEndX},
		NewSidAuxNexthop(nexthopBytes(t, "fe80::9")), OwnerBuiltin); err != nil {
		t.Fatalf("create %s: %v", prefix, err)
	}
	got, err := h.mapOps.GetSidFunction(prefix)
	if err != nil || got.AuxIndex == 0 {
		t.Fatalf("get %s: %+v %v", prefix, got, err)
	}
	return uint32(got.AuxIndex)
}

func clearOwnerTag(t *testing.T, h *xdpTestHelper, idx uint32, tag string) {
	t.Helper()
	var v [auxOwnerTagBytes]byte
	copy(v[:], tag)
	if err := h.objs.AuxOwnerMap.Put(idx, v); err != nil {
		t.Fatal(err)
	}
}

// When aux_owner_map lost every tag while a builtin entry refers to aux,
// recovery refuses instead of guessing owners from the entries' actions: it
// tags nothing, writes nothing back, and returns ErrAuxOwnersMissing. A
// guess would give a control-plane plugin SID's host aux the slot plugin's
// tag, and an empty allocator would hand the referenced indices out again.
func TestRecoverAuxIndices_RefusesUnownedAux(t *testing.T) {
	h := newXDPTestHelper(t)
	idx := builtinAuxSID(t, h, "fc00:9::2/128")
	hostIdx := hostAuxOnPluginSlot(t, h, "fc00:9::1/128", EndpointPluginBase)
	if err := clearMap(h.objs.AuxOwnerMap); err != nil {
		t.Fatal(err)
	}
	fresh := NewMapOperations(h.objs)
	if err := fresh.RecoverAuxIndices(); !errors.Is(err, ErrAuxOwnersMissing) {
		t.Fatalf("RecoverAuxIndices = %v, want ErrAuxOwnersMissing", err)
	}
	for _, i := range []uint32{idx, hostIdx} {
		if got := fresh.AuxIndexOwner(i); got != "" {
			t.Errorf("owner of %d = %q, want none recovered", i, got)
		}
	}
	persisted, perr := fresh.auxAlloc.ownerMap.Iterate()
	if perr != nil || len(persisted) != 0 {
		t.Errorf("aux_owner_map = %v (%v), want nothing written back", persisted, perr)
	}
}

// One lost tag is enough: other tags surviving do not hide it.
func TestRecoverAuxIndices_RefusesOneLostTag(t *testing.T) {
	h := newXDPTestHelper(t)
	idx := builtinAuxSID(t, h, "fc00:9::2/128")
	builtinAuxSID(t, h, "fc00:9::3/128")
	clearOwnerTag(t, h, idx, "")
	if err := NewMapOperations(h.objs).RecoverAuxIndices(); !errors.Is(err, ErrAuxOwnersMissing) {
		t.Fatalf("RecoverAuxIndices = %v, want ErrAuxOwnersMissing", err)
	}
}

// An unparsable tag on a builtin entry's aux counts as lost.
func TestRecoverAuxIndices_RefusesUnparsableTag(t *testing.T) {
	h := newXDPTestHelper(t)
	idx := builtinAuxSID(t, h, "fc00:9::2/128")
	clearOwnerTag(t, h, idx, "nonsense")
	if err := NewMapOperations(h.objs).RecoverAuxIndices(); !errors.Is(err, ErrAuxOwnersMissing) {
		t.Fatalf("RecoverAuxIndices = %v, want ErrAuxOwnersMissing", err)
	}
}

// A pin dir of a version that freed plugin aux under its SIDs can hold
// plugin-range entries on an untagged index, or on a builtin one that a
// control-plane SID got afterwards. The start accepts them but reserves the
// index: whoever got it would lose its aux when the old SID is removed, and
// a control-plane SID adopted on it would hand its decap grant to the other
// SID. No removal frees it; the first start after the last SID referring to
// it has gone does.
func TestRecoverAuxIndices_ReservesAnIndexNoSIDOwnsAlone(t *testing.T) {
	const a, b, c = "fc00:9::1/128", "fc00:9::2/128", "fc00:9::3/128"
	for name, pin := range map[string]func(*testing.T, *xdpTestHelper) uint32{
		"untagged, one SID": func(t *testing.T, h *xdpTestHelper) uint32 {
			putPluginRangeEntry(t, h, a, 1)
			return 1
		},
		"untagged, two SIDs": func(t *testing.T, h *xdpTestHelper) uint32 {
			putPluginRangeEntry(t, h, a, 1)
			putPluginRangeEntry(t, h, b, 1)
			return 1
		},
		"builtin, a control-plane SID and another": func(t *testing.T, h *xdpTestHelper) uint32 {
			entry := &SidFunctionEntry{Action: uint8(EndpointPluginBase)}
			if err := h.mapOps.CreateSidFunction(b, entry, NewSidAuxPluginRaw(nil), OwnerPluginBundle("decap")); err != nil {
				t.Fatal(err)
			}
			putPluginRangeEntry(t, h, a, entry.AuxIndex)
			return uint32(entry.AuxIndex)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			idx := pin(t, h)
			fresh := NewMapOperations(h.objs)
			if err := fresh.RecoverAuxIndices(); err != nil {
				t.Fatalf("RecoverAuxIndices = %v, want nil", err)
			}
			if got := fresh.AuxIndexOwner(idx); got != AuxOwnerReserved {
				t.Fatalf("owner of index %d = %q, want %q", idx, got, AuxOwnerReserved)
			}
			if err := fresh.CreateSidFunction(c, &SidFunctionEntry{Action: actionEndX},
				NewSidAuxNexthop(nexthopBytes(t, "fe80::9")), OwnerRPC); err != nil {
				t.Fatal(err)
			}
			if got := auxIndexOf(t, fresh, c); uint32(got) == idx {
				t.Fatalf("index %d went to a new SID while a SID refers to it", idx)
			}
			if _, err := fresh.ForceFlushSidFunctions(); err != nil {
				t.Fatal(err)
			}
			if got := fresh.AuxIndexOwner(idx); got != AuxOwnerReserved {
				t.Fatalf("owner of index %d after the SIDs went = %q, want %q until the next start", idx, got, AuxOwnerReserved)
			}
			next := NewMapOperations(h.objs)
			if err := next.RecoverAuxIndices(); err != nil {
				t.Fatal(err)
			}
			if _, err := next.CollectUnreferencedBuiltinAux(); err != nil {
				t.Fatal(err)
			}
			if got := next.AuxIndexOwner(idx); got != "" {
				t.Fatalf("owner of index %d at the next start = %q, want it free", idx, got)
			}
		})
	}
}

// putPluginRangeEntry writes, as an older version could leave it, an entry
// with a plugin's action at prefix that refers to aux index idx.
func putPluginRangeEntry(t *testing.T, h *xdpTestHelper, prefix string, idx uint16) {
	t.Helper()
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.objs.SidFunctionMap.Put(key, &SidFunctionEntry{Action: uint8(EndpointPluginBase), AuxIndex: idx}); err != nil {
		t.Fatal(err)
	}
}

// No entry referring to aux (a new pin, or pin_maps off) is a normal start.
func TestRecoverAuxIndices_EmptyOwnersWithoutAuxReferences(t *testing.T) {
	h := newXDPTestHelper(t)
	if err := h.mapOps.CreateSidFunction("fc00:9::1/128", &SidFunctionEntry{Action: actionEnd}, nil, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	fresh := NewMapOperations(h.objs)
	if err := fresh.RecoverAuxIndices(); err != nil {
		t.Fatalf("RecoverAuxIndices = %v, want nil", err)
	}
}
