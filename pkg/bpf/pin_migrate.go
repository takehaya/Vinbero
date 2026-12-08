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
// incompatible. Every pinned control map that differs from this build only
// by that flag is recreated with it: a new map is created, the old map's
// entries are copied into it, and its pin replaces the old one in a single
// rename. ReadCollection then adopts the new pins.
//
// Nothing writes an old map once the copy is made. Its only writer is the
// control plane of the earlier process, which has exited, and no program
// writes a map that carries the flag: that is why it carries it. Programs
// an earlier process left attached (graceful restart) hold the old maps and
// keep forwarding with them until TakeOverPrograms replaces those programs
// with this process's, which use the new maps. A change this process makes
// before then reaches the data plane at that replacement.
//
// It returns the names of the maps it migrated. A pin that differs in more
// than the flag is left for ReadCollection to report.
func MigrateReadOnlyPins(cfg *config.Config) ([]string, error) {
	if cfg == nil || !cfg.Setting.PinMaps.Enabled {
		return nil, nil
	}
	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("fail to load bpf spec: %w", err)
	}
	overrideMapCapacities(spec, cfg)
	return migrateReadOnlyPins(spec, PinPath(cfg))
}

func migrateReadOnlyPins(spec *ebpf.CollectionSpec, pinPath string) ([]string, error) {
	var migrated []string
	for _, name := range pinnedControlMaps {
		ms, ok := spec.Maps[name]
		if !ok || ms.Flags&unix.BPF_F_RDONLY_PROG == 0 {
			continue
		}
		done, err := migrateReadOnlyPin(ms, filepath.Join(pinPath, name))
		if err != nil {
			return migrated, fmt.Errorf("migrating the pinned %s to BPF_F_RDONLY_PROG: %w", name, err)
		}
		if done {
			migrated = append(migrated, name)
		}
	}
	return migrated, nil
}

// migratingPinSuffix names the new map's pin until it replaces the old one.
const migratingPinSuffix = "_migrating"

// migrateReadOnlyPin recreates the map pinned at path with ms's flags when
// it differs from ms only by BPF_F_RDONLY_PROG. It reports whether it did.
func migrateReadOnlyPin(ms *ebpf.MapSpec, path string) (bool, error) {
	old, err := ebpf.LoadPinnedMap(path, nil)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = old.Close() }()
	if old.Flags()&unix.BPF_F_RDONLY_PROG != 0 {
		return false, nil
	}
	without := ms.Copy()
	without.Flags &^= unix.BPF_F_RDONLY_PROG
	if without.Compatible(old) != nil {
		return false, nil
	}

	fresh := ms.Copy()
	fresh.Pinning = ebpf.PinNone
	m, err := ebpf.NewMap(fresh)
	if err != nil {
		return false, fmt.Errorf("creating the map: %w", err)
	}
	defer func() { _ = m.Close() }()
	if err := copyMapEntries(old, m); err != nil {
		return false, err
	}
	// Pinned beside the old pin first, so the replacement is one rename
	// and a crash leaves either the old pin or the new one, never neither.
	// bpffs refuses names with a dot, so the suffix has none; no pinned
	// map is named like this.
	tmp := path + migratingPinSuffix
	if err := unix.Unlink(tmp); err != nil && !errors.Is(err, unix.ENOENT) {
		return false, fmt.Errorf("removing a stale pin: %w", err)
	}
	if err := m.Pin(tmp); err != nil {
		return false, fmt.Errorf("pinning the new map: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = unix.Unlink(tmp)
		return false, fmt.Errorf("replacing the pin: %w", err)
	}
	return true, nil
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
