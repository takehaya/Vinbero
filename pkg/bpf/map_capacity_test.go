package bpf

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/config"
)

func TestOverrideMapCapacities(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Setting: config.SettingConfig{
			Entries: config.EntriesConfig{
				SidFunction:    config.EntryCapacityConfig{Capacity: 2048},
				Headendv4:      config.EntryCapacityConfig{Capacity: 2049},
				Headendv6:      config.EntryCapacityConfig{Capacity: 2050},
				LocalPrefix:    config.LocalPrefixCapacityConfig{Capacity: 3000},
				HeadendL2:      config.EntryCapacityConfig{Capacity: 2051},
				Fdb:            config.EntryCapacityConfig{Capacity: 2052},
				BdPeer:         config.EntryCapacityConfig{Capacity: 2053},
				VlanTable:      config.EntryCapacityConfig{Capacity: 2054},
				SrPolicy:       config.EntryCapacityConfig{Capacity: 2055},
				EcmpGroup:      config.EntryCapacityConfig{Capacity: 2056},
				ServiceIngress: config.EntryCapacityConfig{Capacity: 2057},
			},
		},
	}

	if err := overrideMapCapacities(spec, cfg); err != nil {
		t.Fatalf("overrideMapCapacities: %v", err)
	}

	want := map[string]uint32{
		"sid_function_map":        2048,
		"sid_function_owner_map":  2048,
		"sid_aux_map":             2048,
		"aux_owner_map":           2048,
		"plugin_endt_vrf_map":     2048,
		"headend_v4_map":          2049,
		"headend_v4_owner_map":    2049,
		"headend_v6_map":          2050,
		"headend_v6_owner_map":    2050,
		"local_prefix_v4_map":     3000,
		"local_prefix_v6_map":     3000,
		"headend_l2_map":          2051,
		"headend_l2_ext_map":      2051,
		"bd_local_esi_map":        2051,
		"bd_es_port_map":          2051,
		"fdb_map":                 2052,
		"fdb_owner_map":           2052,
		"bd_peer_map":             2053,
		"bd_peer_owner_map":       2053,
		"bd_peer_reverse_map":     2053,
		"bd_peer_l2_ext_map":      2053,
		"dx2v_map":                2054,
		"sr_policy_map":           2055,
		"sr_policy_lists_map":     2056,
		"ecmp_group_map":          2056,
		"ecmp_group_owner_map":    2056,
		"ecmp_live_map":           2056,
		"ecmp_path_map":           2056 * EcmpMaxPaths,
		"service_ingress_map":     2057,
		"ad_cache_map":            2057,
		"mup_uplink_v4_map":       4096,
		"mup_uplink_v4_owner_map": 4096,
		"mup_uplink_v6_map":       4096,
		"mup_uplink_v6_owner_map": 4096,
	}
	for name, wantMax := range want {
		ms, ok := spec.Maps[name]
		if !ok {
			t.Errorf("map %q missing from spec", name)
			continue
		}
		if ms.MaxEntries != wantMax {
			t.Errorf("map %q MaxEntries = %d, want %d", name, ms.MaxEntries, wantMax)
		}
	}

	// Guard against future omissions: every *_owner_map must keep the exact
	// same MaxEntries as the main map it tracks.
	for name, ownerSpec := range spec.Maps {
		if !strings.HasSuffix(name, "_owner_map") {
			continue
		}
		mainName := strings.TrimSuffix(name, "_owner_map") + "_map"
		if name == "aux_owner_map" {
			mainName = "sid_aux_map"
		}
		mainSpec, ok := spec.Maps[mainName]
		if !ok {
			t.Errorf("owner map %q has no paired main map %q", name, mainName)
			continue
		}
		if ownerSpec.MaxEntries != mainSpec.MaxEntries {
			t.Errorf("owner map %q MaxEntries (%d) != main map %q MaxEntries (%d)",
				name, ownerSpec.MaxEntries, mainName, mainSpec.MaxEntries)
		}
	}
}

// TestControlOnlyResizablePinsNotReferencedByBPF verifies the safety invariant
// behind MigrateControlOnlyPins: no compiled BPF program references any map in
// controlOnlyResizablePins, while the BPF-referenced side maps added alongside
// it (bd_peer_l2_ext_map, headend_l2_ext_map, bd_local_esi_map,
// bd_es_port_map) are indeed
// referenced by programs and therefore never eligible for in-place swap.
func TestControlOnlyResizablePinsNotReferencedByBPF(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	referenced := make(map[string][]string)
	for progName, prog := range spec.Programs {
		for _, ins := range prog.Instructions {
			if ins.IsLoadFromMap() {
				ref := ins.Reference()
				if ref != "" && !slices.Contains(referenced[ref], progName) {
					referenced[ref] = append(referenced[ref], progName)
				}
			}
		}
	}
	for _, name := range controlOnlyResizablePins {
		if !slices.Contains(pinnedControlMaps, name) {
			t.Errorf("%s is in controlOnlyResizablePins but not in pinnedControlMaps", name)
		}
		if progs := referenced[name]; len(progs) > 0 {
			t.Errorf("%s is referenced by BPF programs %v and must not be in controlOnlyResizablePins", name, progs)
		}
	}
	for _, name := range []string{"bd_peer_l2_ext_map", "headend_l2_ext_map", "bd_local_esi_map", "bd_es_port_map"} {
		if len(referenced[name]) == 0 {
			t.Errorf("expected BPF programs to reference %s, found none", name)
		}
	}
}

func TestOverrideMapCapacitiesBounds(t *testing.T) {
	cases := []struct {
		name      string
		entries   config.EntriesConfig
		wantErr   bool
		wantCheck func(t *testing.T, spec *ebpf.CollectionSpec)
	}{
		{
			name:    "negative_sid_function",
			entries: config.EntriesConfig{SidFunction: config.EntryCapacityConfig{Capacity: -1}},
			wantErr: true,
		},
		{
			name:    "negative_ecmp_group",
			entries: config.EntriesConfig{EcmpGroup: config.EntryCapacityConfig{Capacity: -5}},
			wantErr: true,
		},
		{
			name: "ecmp_path_overflow",
			entries: config.EntriesConfig{
				SidFunction: config.EntryCapacityConfig{Capacity: 2048},
				EcmpGroup:   config.EntryCapacityConfig{Capacity: math.MaxUint32/EcmpMaxPaths + 1},
			},
			wantErr: true,
		},
		{
			name:    "ecmp_path_max_valid",
			entries: config.EntriesConfig{EcmpGroup: config.EntryCapacityConfig{Capacity: math.MaxUint32 / EcmpMaxPaths}},
			wantCheck: func(t *testing.T, spec *ebpf.CollectionSpec) {
				t.Helper()
				const maxGroup = uint32(math.MaxUint32 / EcmpMaxPaths)
				if got := spec.Maps["ecmp_group_map"].MaxEntries; got != maxGroup {
					t.Errorf("ecmp_group_map MaxEntries = %d, want %d", got, maxGroup)
				}
				if got := spec.Maps["ecmp_path_map"].MaxEntries; got != maxGroup*EcmpMaxPaths {
					t.Errorf("ecmp_path_map MaxEntries = %d, want %d", got, maxGroup*EcmpMaxPaths)
				}
			},
		},
	}
	if strconv.IntSize >= 64 {
		overU32 := int(int64(math.MaxUint32) + 1)
		cases = append(cases, struct {
			name      string
			entries   config.EntriesConfig
			wantErr   bool
			wantCheck func(t *testing.T, spec *ebpf.CollectionSpec)
		}{
			name:    "above_uint32_max",
			entries: config.EntriesConfig{SidFunction: config.EntryCapacityConfig{Capacity: overU32}},
			wantErr: true,
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := LoadBpf()
			if err != nil {
				t.Fatal(err)
			}
			origSid := spec.Maps["sid_function_map"].MaxEntries
			origEcmp := spec.Maps["ecmp_group_map"].MaxEntries

			cfg := &config.Config{Setting: config.SettingConfig{Entries: tc.entries}}
			err = overrideMapCapacities(spec, cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("overrideMapCapacities(%+v) succeeded, want error", tc.entries)
				}
				// Validation must fail before mutating any map in spec.
				if spec.Maps["sid_function_map"].MaxEntries != origSid || spec.Maps["ecmp_group_map"].MaxEntries != origEcmp {
					t.Errorf("spec mutated despite validation error: sid=%d ecmp=%d",
						spec.Maps["sid_function_map"].MaxEntries, spec.Maps["ecmp_group_map"].MaxEntries)
				}
				return
			}
			if err != nil {
				t.Fatalf("overrideMapCapacities: %v", err)
			}
			if tc.wantCheck != nil {
				tc.wantCheck(t, spec)
			}
		})
	}
}

func TestSidFunctionCapacityAboveDefault(t *testing.T) {
	const capacity = 2048
	const sidCount = 1030
	const l2BdCount = 520 // exceeds bd_local_esi_map compiled default (512)

	cfg := &config.Config{
		Setting: config.SettingConfig{
			Entries: config.EntriesConfig{
				SidFunction: config.EntryCapacityConfig{Capacity: capacity},
				HeadendL2:   config.EntryCapacityConfig{Capacity: capacity},
				BdPeer:      config.EntryCapacityConfig{Capacity: capacity},
			},
		},
	}

	objs, err := ReadCollection(nil, cfg)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	for name, m := range map[string]*ebpf.Map{
		"sid_function_map":       objs.SidFunctionMap,
		"sid_function_owner_map": objs.SidFunctionOwnerMap,
		"sid_aux_map":            objs.SidAuxMap,
		"aux_owner_map":          objs.AuxOwnerMap,
		"plugin_endt_vrf_map":    objs.PluginEndtVrfMap,
		"headend_l2_map":         objs.HeadendL2Map,
		"headend_l2_ext_map":     objs.HeadendL2ExtMap,
		"bd_local_esi_map":       objs.BdLocalEsiMap,
		"bd_es_port_map":         objs.BdEsPortMap,
		"bd_peer_map":            objs.BdPeerMap,
		"bd_peer_owner_map":      objs.BdPeerOwnerMap,
		"bd_peer_reverse_map":    objs.BdPeerReverseMap,
		"bd_peer_l2_ext_map":     objs.BdPeerL2ExtMap,
	} {
		if got := m.MaxEntries(); got != capacity {
			t.Errorf("%s MaxEntries = %d, want %d", name, got, capacity)
		}
	}

	mapOps := NewMapOperations(objs)
	nh, err := ParseIPv6("fc00::1")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= sidCount; i++ {
		prefix := fmt.Sprintf("fc00:1::%x/128", i)
		entry := &SidFunctionEntry{Action: actionEndX}
		if err := mapOps.CreateSidFunction(prefix, entry, NewSidAuxNexthop(nh), OwnerRPC); err != nil {
			t.Fatalf("CreateSidFunction #%d (%s): %v", i, prefix, err)
		}
	}

	lastPrefix := fmt.Sprintf("fc00:1::%x/128", sidCount)
	if got, err := mapOps.GetSidFunction(lastPrefix); err != nil || got.AuxIndex == 0 {
		t.Fatalf("GetSidFunction(%s) = (%+v, %v), want non-zero AuxIndex", lastPrefix, got, err)
	}
	owner, ok, err := mapOps.GetSidFunctionOwner(lastPrefix)
	if err != nil || !ok || owner != OwnerRPC {
		t.Fatalf("GetSidFunctionOwner(%s) = (%q, %v, %v), want (%q, true, nil)",
			lastPrefix, owner, ok, err, OwnerRPC)
	}

	// Real CreateHeadendL2 across >512 distinct ESI-attached BDs exercises
	// headend_l2_map, headend_l2_ext_map, and bd_local_esi_map together.
	var esi [ESILen]byte
	esi[0] = 0x01
	for i := uint16(1); i <= l2BdCount; i++ {
		if err := mapOps.CreateHeadendL2(1, i, &HeadendEntry{BdId: i}, esi); err != nil {
			t.Fatalf("CreateHeadendL2 #%d: %v", i, err)
		}
	}
	lastBdKey := uint32(l2BdCount)
	var gotBdEsi BpfBdLocalEsiVal
	if err := objs.BdLocalEsiMap.Lookup(&lastBdKey, &gotBdEsi); err != nil || gotBdEsi.Esi != esi {
		t.Fatalf("BdLocalEsiMap[%d] = (%x, %v), want %x", lastBdKey, gotBdEsi.Esi, err, esi)
	}

	// Verify headend_l2_ext_map and bd_peer_l2_ext_map accept >1,024 entries.
	for i := uint32(1); i <= sidCount; i++ {
		l2Key := BpfHeadendL2Key{Ifindex: 2, VlanId: uint16(i)}
		if err := objs.HeadendL2ExtMap.Put(&l2Key, &BpfHeadendL2ExtVal{Esi: esi}); err != nil {
			t.Fatalf("HeadendL2ExtMap.Put #%d: %v", i, err)
		}
		peerKey := BpfBdPeerL2ExtKey{BdId: uint16(i/64) + 1, Index: uint16(i % 64)}
		if err := objs.BdPeerL2ExtMap.Put(&peerKey, &BpfBdPeerL2ExtVal{Esi: esi}); err != nil {
			t.Fatalf("BdPeerL2ExtMap.Put #%d: %v", i, err)
		}
	}
}

func pinMapWithSpec(t *testing.T, spec *ebpf.CollectionSpec, dir, name string, edit func(*ebpf.MapSpec)) *ebpf.Map {
	t.Helper()
	ms := spec.Maps[name].Copy()
	ms.Pinning = ebpf.PinNone
	if edit != nil {
		edit(ms)
	}
	m, err := ebpf.NewMap(ms)
	if err != nil {
		t.Fatalf("NewMap(%s): %v", name, err)
	}
	if err := m.Pin(filepath.Join(dir, name)); err != nil {
		_ = m.Close()
		t.Fatalf("Pin(%s): %v", name, err)
	}
	return m
}

func ownerForTestSID(i int) OwnerTag {
	if i%2 == 0 {
		return OwnerRPC
	}
	return OwnerPluginBundle("upgrade-test")
}

// seedLegacySidPins creates the on-disk pin state left by an earlier build
// started with sid_function.capacity = targetCap: sid_function_map,
// sid_aux_map, and aux_owner_map have targetCap entries, while
// sid_function_owner_map stayed at ownerCap (typically 1,024). It populates
// rowCount SIDs and their owner tags.
func seedLegacySidPins(t *testing.T, spec *ebpf.CollectionSpec, dir string, targetCap, ownerCap uint32, rowCount int, dropRdonly bool) {
	t.Helper()
	sidMap := pinMapWithSpec(t, spec, dir, "sid_function_map", func(ms *ebpf.MapSpec) {
		ms.MaxEntries = targetCap
		if dropRdonly {
			ms.Flags &^= unix.BPF_F_RDONLY_PROG
		}
	})
	defer func() { _ = sidMap.Close() }()
	for _, name := range []string{"sid_aux_map", "aux_owner_map"} {
		m := pinMapWithSpec(t, spec, dir, name, func(ms *ebpf.MapSpec) {
			ms.MaxEntries = targetCap
			if dropRdonly {
				ms.Flags &^= unix.BPF_F_RDONLY_PROG
			}
		})
		_ = m.Close()
	}
	ownerMap := pinMapWithSpec(t, spec, dir, "sid_function_owner_map", func(ms *ebpf.MapSpec) {
		ms.MaxEntries = ownerCap
	})
	defer func() { _ = ownerMap.Close() }()

	entry := SidFunctionEntry{Action: 1} // End
	for i := 1; i <= rowCount; i++ {
		key, err := buildLpmKeyV6(fmt.Sprintf("fc00:1::%x/128", i))
		if err != nil {
			t.Fatal(err)
		}
		if err := sidMap.Put(key, &entry); err != nil {
			t.Fatalf("seed sid_function_map #%d: %v", i, err)
		}
		if err := ownerMap.Put(key, encodeOwnerTag(string(ownerForTestSID(i)))); err != nil {
			t.Fatalf("seed sid_function_owner_map #%d: %v", i, err)
		}
	}
}

// TestMigrateControlOnlyPinsUpgradeGrowsOwnerMap verifies the lossless upgrade
// path: an earlier build with sid_function.capacity=1100 left a full 1,024-row
// sid_function_owner_map on bpffs. Starting with this build grows the owner
// map in place, preserves all 1,024 owner rows, adopts the pins, and accepts
// additional SIDs up to 1,100.
func TestMigrateControlOnlyPinsUpgradeGrowsOwnerMap(t *testing.T) {
	rootDir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}

	const oldOwnerCap = 1024
	const wantCap = 1100

	t.Run("grow_1024_to_1100_keeps_all_rows", func(t *testing.T) {
		dir := filepath.Join(rootDir, "grow")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		seedLegacySidPins(t, spec, dir, wantCap, oldOwnerCap, oldOwnerCap, false)

		cfg := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: wantCap},
				},
			},
		}

		grown, err := MigrateControlOnlyPins(cfg)
		if err != nil {
			t.Fatalf("MigrateControlOnlyPins: %v", err)
		}
		if !slices.Equal(grown, []string{"sid_function_owner_map"}) {
			t.Fatalf("MigrateControlOnlyPins = %v, want [sid_function_owner_map]", grown)
		}
		if migrated, err := MigrateReadOnlyPins(cfg); err != nil || len(migrated) != 0 {
			t.Fatalf("MigrateReadOnlyPins = %v (%v), want none", migrated, err)
		}

		objs, err := ReadCollection(nil, cfg)
		if err != nil {
			t.Fatalf("ReadCollection after owner-map migration: %v", err)
		}
		t.Cleanup(func() { _ = objs.Close() })

		if got := objs.SidFunctionOwnerMap.MaxEntries(); got != wantCap {
			t.Fatalf("SidFunctionOwnerMap MaxEntries = %d, want %d", got, wantCap)
		}
		mapOps := NewMapOperations(objs)
		for i := 1; i <= oldOwnerCap; i++ {
			prefix := fmt.Sprintf("fc00:1::%x/128", i)
			gotOwner, ok, err := mapOps.GetSidFunctionOwner(prefix)
			if err != nil || !ok || gotOwner != ownerForTestSID(i) {
				t.Fatalf("row #%d (%s) owner = (%q, %v, %v), want (%q, true, nil)",
					i, prefix, gotOwner, ok, err, ownerForTestSID(i))
			}
		}

		// Populate the remaining capacity up to wantCap (1,100 rows total).
		for i := oldOwnerCap + 1; i <= wantCap; i++ {
			prefix := fmt.Sprintf("fc00:1::%x/128", i)
			if err := mapOps.CreateSidFunction(prefix, &SidFunctionEntry{Action: 1}, nil, ownerForTestSID(i)); err != nil {
				t.Fatalf("CreateSidFunction #%d (%s): %v", i, prefix, err)
			}
		}
		lastPrefix := fmt.Sprintf("fc00:1::%x/128", wantCap)
		if gotOwner, ok, err := mapOps.GetSidFunctionOwner(lastPrefix); err != nil || !ok || gotOwner != ownerForTestSID(wantCap) {
			t.Fatalf("new row #%d owner = (%q, %v, %v), want (%q, true, nil)",
				wantCap, gotOwner, ok, err, ownerForTestSID(wantCap))
		}

		// Re-running migration on the already-grown pin is a no-op.
		if again, err := MigrateControlOnlyPins(cfg); err != nil || len(again) != 0 {
			t.Fatalf("second MigrateControlOnlyPins = %v (%v), want none", again, err)
		}
	})

	t.Run("grow_combined_with_rdonly_migration", func(t *testing.T) {
		dir := filepath.Join(rootDir, "grow-rdonly")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		seedLegacySidPins(t, spec, dir, wantCap, oldOwnerCap, 16, true)

		cfg := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: wantCap},
				},
			},
		}

		grown, err := MigrateControlOnlyPins(cfg)
		if err != nil || !slices.Equal(grown, []string{"sid_function_owner_map"}) {
			t.Fatalf("MigrateControlOnlyPins = %v (%v), want [sid_function_owner_map]", grown, err)
		}
		migrated, err := MigrateReadOnlyPins(cfg)
		if err != nil || !slices.Contains(migrated, "sid_function_map") {
			t.Fatalf("MigrateReadOnlyPins = %v (%v), want sid_function_map migrated", migrated, err)
		}
		objs, err := ReadCollection(nil, cfg)
		if err != nil {
			t.Fatalf("ReadCollection: %v", err)
		}
		defer func() { _ = objs.Close() }()
		if got := objs.SidFunctionOwnerMap.MaxEntries(); got != wantCap {
			t.Fatalf("SidFunctionOwnerMap MaxEntries = %d, want %d", got, wantCap)
		}
		gotOwner, ok, err := NewMapOperations(objs).GetSidFunctionOwner("fc00:1::10/128")
		if err != nil || !ok || gotOwner != ownerForTestSID(16) {
			t.Fatalf("owner after combined migration = (%q, %v, %v), want (%q, true, nil)",
				gotOwner, ok, err, ownerForTestSID(16))
		}
	})
}

// TestMigrateControlOnlyPinsCrashBetweenSteps simulates crashes during
// migration (between Pin(tmp) and Rename(tmp, path), and immediately after
// Rename before ReadCollection) and verifies that a readable pin always
// remains and the next startup recovers cleanly.
func TestMigrateControlOnlyPinsCrashBetweenSteps(t *testing.T) {
	rootDir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}

	const oldOwnerCap = 1024
	const wantCap = 1100
	const seededRows = 32

	t.Run("crash_after_pin_before_rename", func(t *testing.T) {
		dir := filepath.Join(rootDir, "crash-before-rename")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		seedLegacySidPins(t, spec, dir, wantCap, oldOwnerCap, seededRows, false)

		targetSpec := spec.Maps["sid_function_owner_map"].Copy()
		targetSpec.MaxEntries = wantCap
		ownerPath := filepath.Join(dir, "sid_function_owner_map")
		simCrash := errors.New("simulated crash before rename")

		var tmpSeen string
		err := recreatePinWithHook(targetSpec, ownerPath, func(tmpPath string) error {
			tmpSeen = tmpPath
			return simCrash
		})
		if !errors.Is(err, simCrash) {
			t.Fatalf("recreatePinWithHook error = %v, want %v", err, simCrash)
		}

		// Both the stale staging pin and the untouched original pin exist, and
		// the original pin remains readable with every row intact.
		if _, statErr := os.Stat(tmpSeen); statErr != nil {
			t.Fatalf("expected staging pin %s after simulated crash: %v", tmpSeen, statErr)
		}
		oldPin, err := ebpf.LoadPinnedMap(ownerPath, nil)
		if err != nil {
			t.Fatalf("original pin unreadable after crash: %v", err)
		}
		if oldPin.MaxEntries() != oldOwnerCap {
			_ = oldPin.Close()
			t.Fatalf("original pin MaxEntries = %d, want %d", oldPin.MaxEntries(), oldOwnerCap)
		}
		for i := 1; i <= seededRows; i++ {
			key, kerr := buildLpmKeyV6(fmt.Sprintf("fc00:1::%x/128", i))
			if kerr != nil {
				_ = oldPin.Close()
				t.Fatal(kerr)
			}
			var raw [auxOwnerTagBytes]byte
			if lerr := oldPin.Lookup(key, &raw); lerr != nil {
				_ = oldPin.Close()
				t.Fatalf("original pin missing row #%d after crash: %v", i, lerr)
			}
			if tag, ok := decodeOwnerTag(raw[:]); !ok || OwnerTag(tag) != ownerForTestSID(i) {
				_ = oldPin.Close()
				t.Fatalf("original pin row #%d = (%q, %v), want %q", i, tag, ok, ownerForTestSID(i))
			}
		}
		_ = oldPin.Close()

		// Next startup cleans up the stale staging pin, completes migration, and starts.
		cfg := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: wantCap},
				},
			},
		}
		grown, err := MigrateControlOnlyPins(cfg)
		if err != nil || !slices.Equal(grown, []string{"sid_function_owner_map"}) {
			t.Fatalf("recovery MigrateControlOnlyPins = %v (%v), want [sid_function_owner_map]", grown, err)
		}
		if _, statErr := os.Stat(tmpSeen); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("stale staging pin %s survived recovery: %v", tmpSeen, statErr)
		}
		objs, err := ReadCollection(nil, cfg)
		if err != nil {
			t.Fatalf("ReadCollection after crash recovery: %v", err)
		}
		defer func() { _ = objs.Close() }()
		mapOps := NewMapOperations(objs)
		for i := 1; i <= seededRows; i++ {
			prefix := fmt.Sprintf("fc00:1::%x/128", i)
			gotOwner, ok, err := mapOps.GetSidFunctionOwner(prefix)
			if err != nil || !ok || gotOwner != ownerForTestSID(i) {
				t.Fatalf("recovered row #%d owner = (%q, %v, %v), want %q", i, gotOwner, ok, err, ownerForTestSID(i))
			}
		}
	})

	t.Run("crash_after_rename_before_load", func(t *testing.T) {
		dir := filepath.Join(rootDir, "crash-after-rename")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		seedLegacySidPins(t, spec, dir, wantCap, oldOwnerCap, seededRows, false)

		cfg := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: wantCap},
				},
			},
		}
		if grown, err := MigrateControlOnlyPins(cfg); err != nil || !slices.Equal(grown, []string{"sid_function_owner_map"}) {
			t.Fatalf("first MigrateControlOnlyPins = %v (%v)", grown, err)
		}
		// Simulate crash before ReadCollection; next startup retries cleanly.
		if grown, err := MigrateControlOnlyPins(cfg); err != nil || len(grown) != 0 {
			t.Fatalf("post-crash MigrateControlOnlyPins = %v (%v), want none", grown, err)
		}
		objs, err := ReadCollection(nil, cfg)
		if err != nil {
			t.Fatalf("ReadCollection after post-rename crash: %v", err)
		}
		defer func() { _ = objs.Close() }()
		gotOwner, ok, err := NewMapOperations(objs).GetSidFunctionOwner("fc00:1::20/128")
		if err != nil || !ok || gotOwner != ownerForTestSID(seededRows) {
			t.Fatalf("owner = (%q, %v, %v), want %q", gotOwner, ok, err, ownerForTestSID(seededRows))
		}
	})
}

func TestPinnedMapShrinkAndBPFReferencedMismatchRefused(t *testing.T) {
	rootDir := requireBpffs(t)

	t.Run("shrink_owner_map_refused", func(t *testing.T) {
		dir := filepath.Join(rootDir, "shrink-owner")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		spec, err := LoadBpf()
		if err != nil {
			t.Fatal(err)
		}
		// Pinned sid_function_owner_map has 2,048 capacity with 1,100 rows in
		// use, while the requested capacity shrinks to 1,024.
		for _, name := range []string{"sid_function_map", "sid_aux_map", "aux_owner_map"} {
			m := pinMapWithSpec(t, spec, dir, name, func(ms *ebpf.MapSpec) { ms.MaxEntries = 1024 })
			_ = m.Close()
		}
		ownerMap := pinMapWithSpec(t, spec, dir, "sid_function_owner_map", func(ms *ebpf.MapSpec) { ms.MaxEntries = 2048 })
		for i := 1; i <= 1100; i++ {
			key, kerr := buildLpmKeyV6(fmt.Sprintf("fc00:3::%x/128", i))
			if kerr != nil {
				_ = ownerMap.Close()
				t.Fatal(kerr)
			}
			if perr := ownerMap.Put(key, encodeOwnerTag(string(OwnerRPC))); perr != nil {
				_ = ownerMap.Close()
				t.Fatalf("seed owner #%d: %v", i, perr)
			}
		}
		_ = ownerMap.Close()

		cfg := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: 1024},
				},
			},
		}

		if grown, err := MigrateControlOnlyPins(cfg); err != nil || len(grown) != 0 {
			t.Fatalf("MigrateControlOnlyPins shrunk or modified pins: %v (%v)", grown, err)
		}
		if migrated, err := MigrateReadOnlyPins(cfg); err != nil || len(migrated) != 0 {
			t.Fatalf("MigrateReadOnlyPins modified pins: %v (%v)", migrated, err)
		}
		objs, err := ReadCollection(nil, cfg)
		if err == nil {
			_ = objs.Close()
			t.Fatal("ReadCollection succeeded despite shrinking sid_function_owner_map")
		}
		if !errors.Is(err, ebpf.ErrMapIncompatible) {
			t.Fatalf("error = %v, want ebpf.ErrMapIncompatible", err)
		}
		if !strings.Contains(err.Error(), "sid_function_owner_map") || !strings.Contains(err.Error(), "forwarding interruption") ||
			!strings.Contains(err.Error(), "persistence.md#rebuilding-pinned-maps") {
			t.Fatalf("error %q lacks map name or operator recovery instructions", err.Error())
		}

		// Existing 2,048-entry pin and all 1,100 rows remain untouched.
		pinned, err := ebpf.LoadPinnedMap(filepath.Join(dir, "sid_function_owner_map"), nil)
		if err != nil {
			t.Fatalf("existing pin disappeared: %v", err)
		}
		defer func() { _ = pinned.Close() }()
		if pinned.MaxEntries() != 2048 {
			t.Errorf("existing pin MaxEntries = %d, want 2048", pinned.MaxEntries())
		}
		lastKey, err := buildLpmKeyV6("fc00:3::44c/128") // 1100 == 0x44c
		if err != nil {
			t.Fatal(err)
		}
		var raw [auxOwnerTagBytes]byte
		if err := pinned.Lookup(lastKey, &raw); err != nil {
			t.Fatalf("existing pin lost row #1100: %v", err)
		}
	})

	t.Run("old_build_bd_peer_l2_ext_smaller", func(t *testing.T) {
		dir := filepath.Join(rootDir, "old-build-bdpeer")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		spec, err := LoadBpf()
		if err != nil {
			t.Fatal(err)
		}
		// bd_peer_l2_ext_map is referenced by XDP and TC programs, so an
		// undersized pin must remain a refusal rather than being swapped in place.
		for _, name := range []string{"bd_peer_map", "bd_peer_owner_map", "bd_peer_reverse_map"} {
			m := pinMapWithSpec(t, spec, dir, name, func(ms *ebpf.MapSpec) { ms.MaxEntries = 2048 })
			_ = m.Close()
		}
		extMap := pinMapWithSpec(t, spec, dir, "bd_peer_l2_ext_map", func(ms *ebpf.MapSpec) { ms.MaxEntries = 1024 })
		peerKey := BpfBdPeerL2ExtKey{BdId: 1, Index: 1}
		wantVal := BpfBdPeerL2ExtVal{Esi: [ESILen]byte{0x02}}
		if err := extMap.Put(&peerKey, &wantVal); err != nil {
			_ = extMap.Close()
			t.Fatal(err)
		}
		_ = extMap.Close()

		cfg := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					BdPeer: config.EntryCapacityConfig{Capacity: 2048},
				},
			},
		}

		if grown, merr := MigrateControlOnlyPins(cfg); merr != nil || len(grown) != 0 {
			t.Fatalf("MigrateControlOnlyPins recreated %v (%v), want none", grown, merr)
		}
		if migrated, merr := MigrateReadOnlyPins(cfg); merr != nil || len(migrated) != 0 {
			t.Fatalf("MigrateReadOnlyPins recreated %v (%v), want none", migrated, merr)
		}
		objs, err := ReadCollection(nil, cfg)
		if err == nil {
			_ = objs.Close()
			t.Fatal("ReadCollection adopted a pinned bd_peer_l2_ext_map of mismatched capacity")
		}
		if !errors.Is(err, ebpf.ErrMapIncompatible) {
			t.Fatalf("ReadCollection error = %v, want ebpf.ErrMapIncompatible", err)
		}
		if !strings.Contains(err.Error(), "bd_peer_l2_ext_map") || !strings.Contains(err.Error(), "forwarding interruption") ||
			!strings.Contains(err.Error(), "persistence.md#rebuilding-pinned-maps") {
			t.Fatalf("ReadCollection error %q lacks map name or recovery instructions", err.Error())
		}

		pinned, err := ebpf.LoadPinnedMap(filepath.Join(dir, "bd_peer_l2_ext_map"), nil)
		if err != nil {
			t.Fatalf("existing pin disappeared: %v", err)
		}
		defer func() { _ = pinned.Close() }()
		if pinned.MaxEntries() != 1024 {
			t.Errorf("existing pin MaxEntries = %d, want 1024", pinned.MaxEntries())
		}
		var gotVal BpfBdPeerL2ExtVal
		if err := pinned.Lookup(&peerKey, &gotVal); err != nil || gotVal != wantVal {
			t.Fatalf("existing pin entry = (%+v, %v), want %+v", gotVal, err, wantVal)
		}
	})

	t.Run("capacity_grown_across_restart_leaves_pins_untouched", func(t *testing.T) {
		dir := filepath.Join(rootDir, "grown")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfgSmall := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: 1024},
					BdPeer:      config.EntryCapacityConfig{Capacity: 1024},
				},
			},
		}
		objs, err := ReadCollection(nil, cfgSmall)
		if err != nil {
			t.Fatalf("initial ReadCollection: %v", err)
		}
		mapOps := NewMapOperations(objs)
		if err := mapOps.CreateSidFunction("fc00:2::1/128", &SidFunctionEntry{Action: 1}, nil, OwnerRPC); err != nil {
			_ = objs.Close()
			t.Fatalf("CreateSidFunction: %v", err)
		}
		if err := objs.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		cfgLarge := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: 2048},
					BdPeer:      config.EntryCapacityConfig{Capacity: 2048},
				},
			},
		}
		// Because BPF-referenced sid_function_map is also 1,024, startup
		// migration must not partially grow sid_function_owner_map; otherwise
		// rolling back to capacity=1024 would fail.
		if grown, merr := MigrateControlOnlyPins(cfgLarge); merr != nil || len(grown) != 0 {
			t.Fatalf("MigrateControlOnlyPins recreated %v (%v), want none", grown, merr)
		}
		if migrated, merr := MigrateReadOnlyPins(cfgLarge); merr != nil || len(migrated) != 0 {
			t.Fatalf("MigrateReadOnlyPins recreated %v (%v), want none", migrated, merr)
		}
		if objs2, err := ReadCollection(nil, cfgLarge); err == nil {
			_ = objs2.Close()
			t.Fatal("ReadCollection succeeded after growing pinned map capacity")
		} else {
			if !errors.Is(err, ebpf.ErrMapIncompatible) {
				t.Fatalf("error = %v, want ebpf.ErrMapIncompatible", err)
			}
			for _, name := range []string{
				"sid_function_map",
				"sid_function_owner_map",
				"sid_aux_map",
				"aux_owner_map",
				"bd_peer_map",
				"bd_peer_owner_map",
				"bd_peer_reverse_map",
				"bd_peer_l2_ext_map",
			} {
				if !strings.Contains(err.Error(), name) {
					t.Errorf("error %q does not name mismatched map %q", err.Error(), name)
				}
			}
		}

		// Reloading with the original capacity still adopts the untouched pins.
		objs3, err := ReadCollection(nil, cfgSmall)
		if err != nil {
			t.Fatalf("reload at original capacity: %v", err)
		}
		defer func() { _ = objs3.Close() }()
		owner, ok, err := NewMapOperations(objs3).GetSidFunctionOwner("fc00:2::1/128")
		if err != nil || !ok || owner != OwnerRPC {
			t.Fatalf("owner after reload = (%q, %v, %v), want (%q, true, nil)", owner, ok, err, OwnerRPC)
		}
	})
}

func TestWeightedPolicyAtCapacity(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Setting.Entries.SrPolicy.Capacity = 1
	if err = overrideMapCapacities(spec, cfg); err != nil {
		t.Fatal(err)
	}
	ms := spec.Maps["sr_policy_lists_map"]
	if ms.MaxEntries != 2 {
		t.Fatalf("need a spare trie slot for atomic replacement, got %d slots", ms.MaxEntries)
	}
	mp, err := ebpf.NewMap(ms)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mp.Close() }()
	h := newXDPTestHelper(t)
	objs := *h.objs
	objs.SrPolicyListsMap = mp
	ops := NewMapOperations(&objs)
	if err = ops.UpsertSRPolicyLists(1, weightedLists()); err != nil {
		t.Fatal(err)
	}
	ops = NewMapOperations(&objs)
	if err = ops.UpsertSRPolicyLists(2, weightedLists()); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("limit after restart: %v", err)
	}
	var fallback BpfSrPolicyValue
	if err := objs.SrPolicyMap.Lookup(uint32(2), &fallback); err != nil || fallback.Segs[MaxSegments-1][0] != 0 || fallback.Segs[0] != weightedLists()[0].Segments[0].As16() {
		t.Fatal(fallback, err)
	}
	if err = ops.UpsertSRPolicyLists(1, weightedLists()); err != nil {
		t.Fatal(err)
	}
	usage, err := measureMapUsage("sr_policy_lists_map", mp)
	if err != nil || usage.Entries != 1 || usage.MaxEntries != 1 {
		t.Fatalf("usage: %+v %v", usage, err)
	}
	if err = ops.DeleteSRPolicy(1); err != nil {
		t.Fatal(err)
	}
	if err = ops.UpsertSRPolicyLists(2, weightedLists()); err != nil {
		t.Fatal(err)
	}
}

// Freeze one map at a time so the kernel refuses exactly the write or
// deletion under test. A marked hash already exposes a replaced trie row.
func TestWeightedPolicyWriteFailures(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		before, after int
		freezeHash    bool
		live, partial int
	}{
		{"promote-trie", 1, 2, false, 1, 1},
		{"promote-hash", 1, 2, true, 1, -1},
		{"replace-trie", 2, 2, false, 1, 1},
		{"replace-hash", 2, 2, true, 2, 2},
		{"demote-hash", 2, 1, true, 2, -1},
		{"demote-trie", 2, 1, false, 1, 1},
		{"withdraw-hash", 2, 0, true, 2, -1},
		{"withdraw-trie", 2, 0, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			makeMap := func(name string) *ebpf.Map {
				m, err := ebpf.NewMap(spec.Maps[name])
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Close() })
				return m
			}
			o := &BpfObjects{}
			o.SrPolicyMap = makeMap("sr_policy_map")
			o.SrPolicyListsMap = makeMap("sr_policy_lists_map")
			ops := &MapOperations{objs: o}
			const id = uint32(7)
			if err := ops.UpsertSRPolicyLists(id, weightedLists()[:tc.before]); err != nil {
				t.Fatal(err)
			}
			target := o.SrPolicyListsMap
			if tc.freezeHash {
				target = o.SrPolicyMap
			}
			if err := target.Freeze(); err != nil {
				t.Fatal(err)
			}
			lists := weightedLists()
			lists[0].Segments[0] = lists[0].Segments[0].Prev()
			if tc.after == 0 {
				err = ops.DeleteSRPolicy(id)
			} else {
				err = ops.UpsertSRPolicyLists(id, lists[:tc.after])
			}
			var partial *PolicyWriteError
			if !errors.Is(err, unix.EPERM) || errors.As(err, &partial) != (tc.partial >= 0) || partial != nil && partial.Installed != tc.partial {
				t.Fatalf("write outcome: %+v", err)
			}
			var row BpfSrPolicyValue
			err = o.SrPolicyMap.Lookup(id, &row)
			if tc.live == 0 {
				ids, listErr := ops.ListSRPolicyIDs()
				if !errors.Is(err, ebpf.ErrKeyNotExist) || listErr != nil || !slices.Equal(ids, []uint32{id}) {
					t.Fatal(err, ids, listErr)
				}
				return
			}
			got, lookupErr := ops.policyTransports(id, &row)
			if tc.partial < 0 {
				lists = weightedLists()
			}
			if err != nil || lookupErr != nil || len(got) != tc.live || got[0].Segs[0] != lists[0].Segments[0].As16() {
				t.Fatal(got, err)
			}
		})
	}
}

func TestWeightedPolicyPins(t *testing.T) {
	dir := requireBpffs(t)
	cfg := &config.Config{Setting: config.SettingConfig{PinMaps: config.PinMapsConfig{Enabled: true, Path: dir}}}
	old, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 164, MaxEntries: 1024, Flags: unix.BPF_F_RDONLY_PROG})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Close() }()
	const id = uint32(5)
	if err := old.Put(id, [164]byte{1, 0, 0, 0, 0xfd}); err != nil {
		t.Fatal(err)
	}
	if err := old.Pin(filepath.Join(dir, "sr_policy_map")); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 2; n++ {
		o, err := ReadCollection(nil, cfg)
		if err != nil {
			t.Fatal(err)
		}
		ops := NewMapOperations(o)
		var row BpfSrPolicyValue
		if err := o.SrPolicyMap.Lookup(id, &row); err != nil {
			t.Fatal(err)
		}
		if lists, err := ops.policyTransports(id, &row); err != nil || len(lists) != n || row.Segs[0][0] != 0xfd {
			t.Fatal(n, row, err)
		}
		if n == 1 {
			if err := ops.UpsertSRPolicyLists(id, weightedLists()); err != nil {
				t.Fatal(err)
			}
		}
		if err := o.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
