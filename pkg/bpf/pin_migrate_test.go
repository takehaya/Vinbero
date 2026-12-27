package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/config"
)

// programWrittenReadOnlyMaps are the shared read-only maps vinbero's own
// programs write, so they cannot carry BPF_F_RDONLY_PROG and the plugin
// validator alone keeps plugins from writing them.
var programWrittenReadOnlyMaps = []string{"fdb_map", "headend_l2_ext_map", "tailcall_ctx_map"}

// Every map plugins may read but not write carries BPF_F_RDONLY_PROG, so the
// kernel refuses a plugin's store however the plugin derives the pointer;
// only the maps vinbero's programs write are left to the validator.
func TestReadOnlyMapsCarryRdonlyProg(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range SharedReadOnlyMapNames() {
		ms, ok := spec.Maps[name]
		if !ok {
			t.Errorf("%s: not in the collection", name)
			continue
		}
		flagged := ms.Flags&unix.BPF_F_RDONLY_PROG != 0
		if written := slices.Contains(programWrittenReadOnlyMaps, name); flagged == written {
			t.Errorf("%s: BPF_F_RDONLY_PROG=%v, want %v", name, flagged, !written)
		}
	}
}

func requireBpffs(t *testing.T) string {
	t.Helper()
	const bpffsRoot = "/sys/fs/bpf"
	var stat syscall.Statfs_t
	if err := syscall.Statfs(bpffsRoot, &stat); err != nil {
		t.Skipf("bpffs not accessible at %s: %v", bpffsRoot, err)
	}
	if stat.Type != 0xcafe4a11 {
		t.Skipf("%s is not bpffs (fstype=0x%x)", bpffsRoot, stat.Type)
	}
	dir := filepath.Join(bpffsRoot, fmt.Sprintf("vinbero-migrate-test-%d-%s", os.Getpid(), t.Name()))
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Skipf("cannot create %s: %v", dir, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// pinOldBuildMap pins a map as a build before BPF_F_RDONLY_PROG made it:
// the same spec without the flag, holding one entry.
func pinOldBuildMap(t *testing.T, spec *ebpf.CollectionSpec, dir, name string, edit func(*ebpf.MapSpec)) (*ebpf.Map, []byte, []byte) {
	t.Helper()
	ms := spec.Maps[name].Copy()
	ms.Flags &^= unix.BPF_F_RDONLY_PROG
	ms.Pinning = ebpf.PinNone
	if edit != nil {
		edit(ms)
	}
	m, err := ebpf.NewMap(ms)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	key := make([]byte, ms.KeySize)
	value := bytes.Repeat([]byte{0x5a}, int(ms.ValueSize))
	if ms.Type == ebpf.LPMTrie {
		// A full-length prefix: the prefix length is the key's data bits.
		binary.LittleEndian.PutUint32(key, (ms.KeySize-4)*8)
		key[len(key)-1] = 1
	} else {
		key[0] = 3 // array index 3
	}
	if err := m.Put(key, value); err != nil {
		t.Fatal(err)
	}
	if err := m.Pin(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	return m, key, value
}

func TestMigrateReadOnlyPins(t *testing.T) {
	dir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	oldSID, sidKey, sidValue := pinOldBuildMap(t, spec, dir, "sid_function_map", nil)
	_, auxKey, auxValue := pinOldBuildMap(t, spec, dir, "sid_aux_map", nil)
	// The owner map never carried the flag, but programs read it together
	// with the peer maps, so it is recreated with them.
	oldOwner, ownerKey, ownerValue := pinOldBuildMap(t, spec, dir, "bd_peer_owner_map", nil)
	// A pin a crashed migration left beside the real one.
	stray, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := stray.Pin(filepath.Join(dir, "sid_function_map"+migratingPinSuffix)); err != nil {
		t.Fatal(err)
	}
	_ = stray.Close()

	recreated, err := migrateReadOnlyPins(spec, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(recreated, []string{"sid_function_map", "bd_peer_owner_map", "sid_aux_map"}) {
		t.Fatalf("recreated %v, want every pinned map", recreated)
	}
	for _, c := range []struct {
		name       string
		key, value []byte
	}{{"sid_function_map", sidKey, sidValue}, {"sid_aux_map", auxKey, auxValue}, {"bd_peer_owner_map", ownerKey, ownerValue}} {
		m, err := ebpf.LoadPinnedMap(filepath.Join(dir, c.name), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := spec.Maps[c.name].Compatible(m); err != nil {
			t.Errorf("%s: this build cannot adopt the new pin: %v", c.name, err)
		}
		got := make([]byte, len(c.value))
		if err := m.Lookup(c.key, &got); err != nil || !bytes.Equal(got, c.value) {
			t.Errorf("%s: entry %x = %x (%v), want %x", c.name, c.key, got, err, c.value)
		}
		_ = m.Close()
	}
	if _, err := os.Stat(filepath.Join(dir, "sid_function_map"+migratingPinSuffix)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stray pin beside sid_function_map is still there: %v", err)
	}
	// What the earlier programs hold is untouched and apart from the new
	// maps: they keep forwarding with one consistent set until replaced.
	for name, old := range map[string]*ebpf.Map{"sid_function_map": oldSID, "bd_peer_owner_map": oldOwner} {
		pinned, err := ebpf.LoadPinnedMap(filepath.Join(dir, name), nil)
		if err != nil {
			t.Fatal(err)
		}
		oldInfo, _ := old.Info()
		pinnedInfo, _ := pinned.Info()
		oldID, okOld := oldInfo.ID()
		newID, okNew := pinnedInfo.ID()
		if !okOld || !okNew || oldID == newID {
			t.Errorf("%s: the pin still names the earlier map (ids %d and %d)", name, oldID, newID)
		}
		_ = pinned.Close()
	}
	got := make([]byte, len(sidValue))
	if err := oldSID.Lookup(sidKey, &got); err != nil || !bytes.Equal(got, sidValue) || oldSID.Flags()&unix.BPF_F_RDONLY_PROG != 0 {
		t.Errorf("the old map changed: %x %v flags=%#x", got, err, oldSID.Flags())
	}

	if again, err := migrateReadOnlyPins(spec, dir); err != nil || len(again) != 0 {
		t.Fatalf("a second migration recreated %v (%v)", again, err)
	}
}

// A pin that differs in more than the flag stops the migration as a whole:
// nothing is recreated, and the load reports that pin.
func TestMigrateReadOnlyPinsLeavesAnIncompatibleSet(t *testing.T) {
	dir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	pinOldBuildMap(t, spec, dir, "sid_function_map", nil)
	pinOldBuildMap(t, spec, dir, "headend_v4_map", func(ms *ebpf.MapSpec) { ms.MaxEntries++ })
	recreated, err := migrateReadOnlyPins(spec, dir)
	if err != nil || len(recreated) != 0 {
		t.Fatalf("recreated %v (%v), want nothing", recreated, err)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(dir, "sid_function_map"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if m.Flags()&unix.BPF_F_RDONLY_PROG != 0 {
		t.Error("a map was recreated although another pin cannot be adopted")
	}
}

// An earlier build's pins are refused as they are and adopted, entries and
// all, once migrated.
func TestReadCollectionAdoptsMigratedPins(t *testing.T) {
	dir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	_, key, value := pinOldBuildMap(t, spec, dir, "sid_function_map", nil)
	cfg := &config.Config{Setting: config.SettingConfig{PinMaps: config.PinMapsConfig{Enabled: true, Path: dir}}}

	if objs, err := ReadCollection(nil, cfg); err == nil {
		_ = objs.Close()
		t.Fatal("an earlier build's pin was adopted without migration")
	} else if !errors.Is(err, ebpf.ErrMapIncompatible) {
		t.Fatalf("unexpected error before the migration: %v", err)
	}
	// The refused load pinned some maps of its own before it failed; the
	// migration recreates them too.
	migrated, err := MigrateReadOnlyPins(cfg)
	if err != nil || !slices.Contains(migrated, "sid_function_map") {
		t.Fatalf("migrated %v (%v)", migrated, err)
	}
	objs, err := ReadCollection(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = objs.Close() }()
	got := make([]byte, len(value))
	if err := objs.SidFunctionMap.Lookup(key, &got); err != nil || !bytes.Equal(got, value) {
		t.Fatalf("the adopted map lost the entry: %x %v", got, err)
	}
}

func TestWeightedPolicyPinUpgrade(t *testing.T) {
	dir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	if err := overrideMapCapacities(spec, nil); err != nil {
		t.Fatal(err)
	}
	const name = "sr_policy_map"
	old, key, _ := pinOldBuildMap(t, spec, dir, name, func(ms *ebpf.MapSpec) {
		ms.Type = ebpf.Hash
		ms.Flags = unix.BPF_F_RDONLY_PROG
		ms.KeySize = 4
		ms.MaxEntries--
		ms.ValueSize = 164
		ms.Key = nil
		ms.Value = nil
	})
	value := make([]byte, 164)
	value[0], value[4] = 1, 0xfd
	if err = old.Put(key, value); err != nil {
		t.Fatal(err)
	}
	// The path pin already has the right layout. Interrupt migration
	// after one rename. The next start must still detect the old layout
	// and finish isolating all maps from the attached programs.
	const paths = "ecmp_path_map"
	pinOldBuildMap(t, spec, dir, paths, func(ms *ebpf.MapSpec) {
		ms.Flags = spec.Maps[paths].Flags
	})
	pins, err := pinsToRecreate(spec, dir)
	if err != nil || len(pins) != 2 {
		t.Fatalf("migration plan: %v %v", pins, err)
	}
	if err = recreatePin(pins[0].spec, pins[0].path); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		got, err := migrateReadOnlyPins(spec, dir)
		if err != nil || len(got) != 2*(1-i) {
			t.Fatalf("migration %d: %v %v", i, got, err)
		}
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(dir, name), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	var set BpfSrPolicyValue
	if err = m.Lookup(policyMapKey(binary.NativeEndian.Uint32(key)), &set); err != nil || policyListCount(&set) != 1 || set.Lists[0].Len != 1 || set.Lists[0].Segs[0][0] != 0xfd {
		t.Fatalf("migrated transport: %+v %v", set.Lists[0], err)
	}
}
