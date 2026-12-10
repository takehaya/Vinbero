package bpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/config"
)

// MigrateReadOnlyPins prepares the control maps an earlier build pinned for
// this build's flags.
//
// The maps only the control plane writes are created with
// BPF_F_RDONLY_PROG, and a map's flags cannot change once it exists, so a
// pin left by a build from before the flag would be refused as
// incompatible. When a pinned control map differs from this build only by
// that flag, every pinned control map is recreated: a new map with this
// build's flags is created, the old map's entries are copied into it, and
// its pin replaces the old one in a single rename. ReadCollection then
// adopts the new pins.
//
// All of them are recreated, not only the ones whose flags differ, because
// the programs an earlier process left attached (graceful restart) keep
// forwarding with the maps they hold until TakeOverPrograms replaces them.
// Those programs read maps together -- a peer in bd_peer_map and its owner
// tag in bd_peer_owner_map, a learned fdb_map entry and the peer slot it
// names -- so they must keep one consistent set, which nothing but they
// write any more, while this process changes its own. What they learn into
// fdb_map before the replacement is learned again afterwards. A change this
// process makes before the replacement reaches the data plane at the
// replacement.
//
// When some pin differs in more than the flag, nothing is recreated, and
// ReadCollection reports that pin. It returns the names of the maps it
// recreated, none when no pin needed it.
func MigrateReadOnlyPins(cfg *config.Config) ([]string, error) {
	if cfg == nil || !cfg.Setting.PinMaps.Enabled {
		return nil, nil
	}
	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("fail to load bpf spec: %w", err)
	}
	if err := overrideMapCapacities(spec, cfg); err != nil {
		return nil, err
	}
	return migrateReadOnlyPins(spec, PinPath(cfg))
}

// pinnedMap is one pinned control map and the spec this build has for it.
type pinnedMap struct {
	name string
	spec *ebpf.MapSpec
	path string
}

func migrateReadOnlyPins(spec *ebpf.CollectionSpec, pinPath string) ([]string, error) {
	pins, err := pinsToRecreate(spec, pinPath)
	if err != nil {
		return nil, err
	}
	var recreated []string
	for _, p := range pins {
		if err := recreatePin(p.spec, p.path); err != nil {
			return recreated, fmt.Errorf("recreating the pinned %s: %w", p.name, err)
		}
		recreated = append(recreated, p.name)
	}
	return recreated, nil
}

// pinsToRecreate returns every pinned control map when at least one of them
// differs from this build only by BPF_F_RDONLY_PROG and none differs in
// anything else; otherwise none.
func pinsToRecreate(spec *ebpf.CollectionSpec, pinPath string) ([]pinnedMap, error) {
	var pins []pinnedMap
	flagOnly := false
	for _, name := range pinnedControlMaps {
		ms, ok := spec.Maps[name]
		if !ok {
			continue
		}
		path := filepath.Join(pinPath, name)
		old, err := ebpf.LoadPinnedMap(path, nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("opening the pinned %s: %w", name, err)
		}
		same, onlyFlag := pinMatch(ms, old)
		_ = old.Close()
		if !same && !onlyFlag {
			return nil, nil
		}
		flagOnly = flagOnly || onlyFlag
		pins = append(pins, pinnedMap{name: name, spec: ms, path: path})
	}
	if !flagOnly {
		return nil, nil
	}
	return pins, nil
}

// pinMatch reports whether old is what ms creates (same) or differs from it
// only by ms's BPF_F_RDONLY_PROG (onlyFlag).
func pinMatch(ms *ebpf.MapSpec, old *ebpf.Map) (same, onlyFlag bool) {
	if ms.Compatible(old) == nil {
		return true, false
	}
	if ms.Flags&unix.BPF_F_RDONLY_PROG == 0 || old.Flags()&unix.BPF_F_RDONLY_PROG != 0 {
		return false, false
	}
	without := ms.Copy()
	without.Flags &^= unix.BPF_F_RDONLY_PROG
	return false, without.Compatible(old) == nil
}

// migratingPinSuffix names the new map's pin until it replaces the old one.
// bpffs refuses names with a dot, so it has none; no pinned map is named
// like this.
const migratingPinSuffix = "_migrating"

// recreatePin replaces the map pinned at path with a new one from ms that
// holds the old map's entries.
func recreatePin(ms *ebpf.MapSpec, path string) error {
	// A pin a crashed run left beside this one goes first, before another
	// copy of the map is made.
	tmp := path + migratingPinSuffix
	if err := unix.Unlink(tmp); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("removing a stale pin: %w", err)
	}
	old, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = old.Close() }()
	fresh := ms.Copy()
	fresh.Pinning = ebpf.PinNone
	m, err := ebpf.NewMap(fresh)
	if err != nil {
		return fmt.Errorf("creating the map: %w", err)
	}
	defer func() { _ = m.Close() }()
	if err := copyMapEntries(old, m); err != nil {
		return err
	}
	// Pinned beside the old pin first, so the replacement is one rename
	// and a crash leaves either the old pin or the new one, never neither.
	if err := m.Pin(tmp); err != nil {
		return fmt.Errorf("pinning the new map: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = unix.Unlink(tmp)
		return fmt.Errorf("replacing the pin: %w", err)
	}
	return nil
}

// copyMapEntries copies every entry of from into to, which has the same
// key and value sizes.
func copyMapEntries(from, to *ebpf.Map) error {
	key := make([]byte, from.KeySize())
	value := make([]byte, from.ValueSize())
	it := from.Iterate()
	for it.Next(&key, &value) {
		if err := to.Put(key, value); err != nil {
			return fmt.Errorf("copying an entry: %w", err)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("reading the entries: %w", err)
	}
	return nil
}
