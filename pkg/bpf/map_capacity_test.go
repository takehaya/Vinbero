package bpf

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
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
		"headend_l2_map":          2051,
		"headend_l2_ext_map":      2051,
		"bd_local_esi_map":        2051,
		"fdb_map":                 2052,
		"fdb_owner_map":           2052,
		"bd_peer_map":             2053,
		"bd_peer_owner_map":       2053,
		"bd_peer_reverse_map":     2053,
		"bd_peer_l2_ext_map":      2053,
		"dx2v_map":                2054,
		"sr_policy_map":           2055,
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

func pinMapWithMaxEntries(t *testing.T, spec *ebpf.CollectionSpec, dir, name string, maxEntries uint32) *ebpf.Map {
	t.Helper()
	ms := spec.Maps[name].Copy()
	ms.MaxEntries = maxEntries
	ms.Pinning = ebpf.PinNone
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

func TestPinnedOwnerMapCapacityMismatchRefused(t *testing.T) {
	rootDir := requireBpffs(t)

	t.Run("old_build_owner_map_smaller", func(t *testing.T) {
		dir := filepath.Join(rootDir, "old-build-sid")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		spec, err := LoadBpf()
		if err != nil {
			t.Fatal(err)
		}
		// Simulate an earlier build started with sid_function.capacity=2048:
		// sid_function_map / sid_aux_map / aux_owner_map were pinned at 2048,
		// while sid_function_owner_map stayed at its default 1024.
		for _, name := range []string{"sid_function_map", "sid_aux_map", "aux_owner_map"} {
			m := pinMapWithMaxEntries(t, spec, dir, name, 2048)
			_ = m.Close()
		}
		ownerMap := pinMapWithMaxEntries(t, spec, dir, "sid_function_owner_map", 1024)
		sidKey, err := buildLpmKeyV6("fc00:1::1/128")
		if err != nil {
			_ = ownerMap.Close()
			t.Fatal(err)
		}
		if err := ownerMap.Put(sidKey, encodeOwnerTag(string(OwnerRPC))); err != nil {
			_ = ownerMap.Close()
			t.Fatal(err)
		}
		_ = ownerMap.Close()

		cfg := &config.Config{
			Setting: config.SettingConfig{
				PinMaps: config.PinMapsConfig{Enabled: true, Path: dir},
				Entries: config.EntriesConfig{
					SidFunction: config.EntryCapacityConfig{Capacity: 2048},
				},
			},
		}

		if migrated, merr := MigrateReadOnlyPins(cfg); merr != nil || len(migrated) != 0 {
			t.Fatalf("MigrateReadOnlyPins recreated %v (%v), want none for capacity mismatch", migrated, merr)
		}

		objs, err := ReadCollection(nil, cfg)
		if err == nil {
			_ = objs.Close()
			t.Fatal("ReadCollection adopted a pinned sid_function_owner_map of mismatched capacity")
		}
		if !errors.Is(err, ebpf.ErrMapIncompatible) {
			t.Fatalf("ReadCollection error = %v, want ebpf.ErrMapIncompatible", err)
		}
		if !strings.Contains(err.Error(), "sid_function_owner_map") {
			t.Fatalf("ReadCollection error %q does not name sid_function_owner_map", err.Error())
		}

		// The existing pin must remain untouched on bpffs so operator state is not lost.
		pinned, err := ebpf.LoadPinnedMap(filepath.Join(dir, "sid_function_owner_map"), nil)
		if err != nil {
			t.Fatalf("existing pin disappeared: %v", err)
		}
		defer func() { _ = pinned.Close() }()
		if pinned.MaxEntries() != 1024 {
			t.Errorf("existing pin MaxEntries = %d, want 1024", pinned.MaxEntries())
		}
		var raw [auxOwnerTagBytes]byte
		if err := pinned.Lookup(sidKey, &raw); err != nil {
			t.Fatalf("existing pin lost its owner entry: %v", err)
		}
		if tag, ok := decodeOwnerTag(raw[:]); !ok || OwnerTag(tag) != OwnerRPC {
			t.Errorf("existing pin owner = (%q, %v), want (%q, true)", tag, ok, OwnerRPC)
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
		// Simulate an earlier build started with bd_peer.capacity=2048:
		// bd_peer_map / bd_peer_owner_map / bd_peer_reverse_map were pinned at
		// 2048, while bd_peer_l2_ext_map stayed at its default 1024.
		for _, name := range []string{"bd_peer_map", "bd_peer_owner_map", "bd_peer_reverse_map"} {
			m := pinMapWithMaxEntries(t, spec, dir, name, 2048)
			_ = m.Close()
		}
		extMap := pinMapWithMaxEntries(t, spec, dir, "bd_peer_l2_ext_map", 1024)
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
		if !strings.Contains(err.Error(), "bd_peer_l2_ext_map") {
			t.Fatalf("ReadCollection error %q does not name bd_peer_l2_ext_map", err.Error())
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

	t.Run("capacity_grown_across_restart", func(t *testing.T) {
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
