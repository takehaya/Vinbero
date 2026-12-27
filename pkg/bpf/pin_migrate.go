package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/config"
)

// controlOnlyResizablePins lists pinned control maps that no BPF program
// references (userspace control plane only). Because no attached XDP/TC
// program holds a file descriptor to these maps, growing an undersized pin
// at startup can swap the pin in place without interrupting forwarding.
var controlOnlyResizablePins = []string{
	"sid_function_owner_map",
}

// MigrateControlOnlyPins grows pinned control-plane-only maps whose pinned
// MaxEntries is smaller than the configured capacity (for example, an upgrade
// from a build that left sid_function_owner_map at 1,024 while the primary
// sid_function_map was configured larger).
//
// Each qualifying map is recreated at the new size, every existing row is
// copied, and the new pin replaces the old one via atomic rename so a crash
// at any step leaves either the old or the new pin readable, never neither.
// Shrinking is never performed and stays a refusal in ReadCollection.
//
// If any other pinned control map is incompatible in a way neither this pass
// nor MigrateReadOnlyPins can resolve (such as a BPF-referenced map whose
// capacity changed), nothing is recreated so ReadCollection reports the
// whole incompatible set and leaves existing pins untouched.
func MigrateControlOnlyPins(cfg *config.Config) ([]string, error) {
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
	return migrateControlOnlyPins(spec, PinPath(cfg))
}

func migrateControlOnlyPins(spec *ebpf.CollectionSpec, pinPath string) ([]string, error) {
	pins, err := controlOnlyPinsToGrow(spec, pinPath)
	if err != nil {
		return nil, err
	}
	var migrated []string
	for _, p := range pins {
		if err := recreatePin(p.spec, p.path); err != nil {
			return migrated, fmt.Errorf("growing the pinned %s: %w", p.name, err)
		}
		migrated = append(migrated, p.name)
	}
	return migrated, nil
}

func controlOnlyPinsToGrow(spec *ebpf.CollectionSpec, pinPath string) ([]pinnedMap, error) {
	var toGrow []pinnedMap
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
		same, migratable := pinMatch(ms, old)
		growOnly := !same && slices.Contains(controlOnlyResizablePins, name) && pinGrowOnlyMatch(ms, old)
		_ = old.Close()
		if !same && !migratable && !growOnly {
			return nil, nil
		}
		if growOnly {
			toGrow = append(toGrow, pinnedMap{name: name, spec: ms, path: path})
		}
	}
	return toGrow, nil
}

// pinGrowOnlyMatch reports whether old differs from ms solely by having a
// smaller MaxEntries (same type, key/value sizes, and flags). Shrinking
// returns false so it remains a refusal in ReadCollection.
func pinGrowOnlyMatch(ms *ebpf.MapSpec, old *ebpf.Map) bool {
	if old.MaxEntries() >= ms.MaxEntries {
		return false
	}
	candidate := ms.Copy()
	candidate.MaxEntries = old.MaxEntries()
	return candidate.Compatible(old) == nil
}

// DropIncompatibleRebuiltPins removes the pins of pinnedRebuiltMaps that
// this build cannot reuse: their type, key or value size, max_entries or
// flags differ, as after an upgrade or a downgrade that changed one. The
// load then creates them anew and empty, as if they had never been pinned;
// a program an earlier process left attached keeps the map it holds. Run
// before ReadCollection. It returns the names of the pins it removed.
func DropIncompatibleRebuiltPins(cfg *config.Config) ([]string, error) {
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
	return dropIncompatiblePins(spec, PinPath(cfg), pinnedRebuiltMaps)
}

// DropRebuiltPins removes the pins of pinnedRebuiltMaps, so the load
// creates them anew and empty: a start that does not keep what an earlier
// run left in them. A program an earlier process left attached keeps the
// maps it holds. Run before ReadCollection. It returns the names of the
// pins it removed.
func DropRebuiltPins(cfg *config.Config) ([]string, error) {
	if cfg == nil || !cfg.Setting.PinMaps.Enabled {
		return nil, nil
	}
	var dropped []string
	for _, name := range pinnedRebuiltMaps {
		err := os.Remove(filepath.Join(PinPath(cfg), name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return dropped, fmt.Errorf("removing the pinned %s: %w", name, err)
		}
		dropped = append(dropped, name)
	}
	return dropped, nil
}

func dropIncompatiblePins(spec *ebpf.CollectionSpec, pinPath string, names []string) ([]string, error) {
	var dropped []string
	for _, name := range names {
		ms, ok := spec.Maps[name]
		if !ok {
			continue
		}
		path := filepath.Join(pinPath, name)
		old, err := ebpf.LoadPinnedMap(path, nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			err = ms.Compatible(old)
			_ = old.Close()
		}
		if err == nil {
			continue
		}
		// Unreadable or of another shape: the load could not reuse it.
		if rerr := os.Remove(path); rerr != nil {
			return dropped, fmt.Errorf("removing the pinned %s, which this build cannot use (%v): %w", name, err, rerr)
		}
		dropped = append(dropped, name)
	}
	return dropped, nil
}

// MigrateReadOnlyPins prepares the control maps an earlier build pinned for
// this build's flags.
//
// The maps only the control plane writes are created with
// BPF_F_RDONLY_PROG, and a map's flags cannot change once it exists, so a
// pin left by a build from before the flag would be refused as
// incompatible. When a pinned control map differs only by that
// flag or has the old policy layout, every pinned control map is recreated.
// The old map's entries are copied into a map with this build's layout and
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
// When some pin is incompatible for another reason, nothing is recreated, and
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
// needs a flag or policy layout migration and all pins are compatible
// or migratable.
func pinsToRecreate(spec *ebpf.CollectionSpec, pinPath string) ([]pinnedMap, error) {
	var pins []pinnedMap
	lastChange := -1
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
		same, migratable := pinMatch(ms, old)
		_ = old.Close()
		if !same && !migratable {
			return nil, nil
		}
		if migratable {
			lastChange = len(pins)
		}
		pins = append(pins, pinnedMap{name: name, spec: ms, path: path})
	}
	if lastChange < 0 {
		return nil, nil
	}
	// Leave a pin that triggers migration until the last rename. After
	// an interruption the next start must still isolate all the maps
	// from the programs attached by the earlier process.
	last := len(pins) - 1
	pins[lastChange], pins[last] = pins[last], pins[lastChange]
	return pins, nil
}

// pinMatch reports whether old is what ms creates (same) or differs from it
// in a way we can migrate (migratable).
func pinMatch(ms *ebpf.MapSpec, old *ebpf.Map) (same, migratable bool) {
	if ms.Compatible(old) == nil {
		return true, false
	}
	// A legacy policy occupies exactly the first list. The zero tail
	// selects that list, including pins predating the read-only flag.
	if ms.Name == "sr_policy_map" && old.ValueSize() == 164 {
		legacy := ms.Copy()
		legacy.Type = ebpf.Hash
		legacy.MaxEntries-- // no spare slot in the old hash
		legacy.KeySize = 4
		legacy.ValueSize = 164
		legacy.Flags &^= unix.BPF_F_NO_PREALLOC
		legacy.Flags &^= unix.BPF_F_RDONLY_PROG &^ old.Flags()
		return false, legacy.Compatible(old) == nil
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
	return recreatePinWithHook(ms, path, nil)
}

// recreatePinWithHook performs recreatePin and, when beforeRename is non-nil,
// invokes it after the new map has been populated and pinned beside path but
// before os.Rename swaps it into place.
func recreatePinWithHook(ms *ebpf.MapSpec, path string, beforeRename func(tmpPath string) error) error {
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
	if beforeRename != nil {
		if err := beforeRename(tmp); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = unix.Unlink(tmp)
		return fmt.Errorf("replacing the pin: %w", err)
	}
	return nil
}

// Legacy SR Policy rows grow a zero tail during migration.
func copyMapEntries(from, to *ebpf.Map) error {
	key := make([]byte, from.KeySize())
	value := make([]byte, to.ValueSize())
	if from.ValueSize() > to.ValueSize() {
		return fmt.Errorf("cannot shrink pinned values")
	}
	prefix := value[:from.ValueSize()]
	it := from.Iterate()
	for it.Next(&key, &prefix) {
		var dst any = key
		if from.Type() == ebpf.Hash && to.Type() == ebpf.LPMTrie {
			dst = policyMapKey(binary.NativeEndian.Uint32(key))
		}
		if err := to.Put(dst, value); err != nil {
			return fmt.Errorf("copying an entry: %w", err)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("reading the entries: %w", err)
	}
	return nil
}

// RemoveControlPins removes, at a start with pin_maps off, the control maps
// an earlier run with pin_maps on left pinned under PinPath: the collection's
// (pinnedControlMaps and pinnedRebuiltMaps), the SID identity rows (SidIdentMapName), and the
// copies a migration that stopped half way left beside them. This run keeps
// its maps unpinned, so what it changes never reaches those pins, and a later
// start with pin_maps on would otherwise take them back as the state of two
// runs ago. A program still attached through a pinned link keeps the maps it
// was loaded with; only their names go. It returns the names it removed.
// Nothing else under PinPath is touched: the links/ directory has its own
// handling (NewVinbero), and a name this package did not pin is not its own.
// The caller holds the pin directory's lock (LockInstance), so no other
// vinberod uses these pins, and calls it only once its start is complete
// (Vinbero.RemoveStaleControlPins).
func RemoveControlPins(cfg *config.Config) ([]string, error) {
	if cfg == nil || cfg.Setting.PinMaps.Enabled {
		return nil, nil
	}
	// A pin that cannot be removed does not keep the others: a later start
	// with pin_maps on adopts whichever pins are left, so the fewer the
	// better.
	dir := PinPath(cfg)
	names := make([]string, 0, 2*len(pinnedControlMaps)+2)
	for _, name := range pinnedControlMaps {
		names = append(names, name, name+migratingPinSuffix)
	}
	names = append(names, pinnedRebuiltMaps...)
	names = append(names, SidIdentMapName, SidIdentMapName+sidIdentReplacingSuffix)
	var removed []string
	var errs error
	for _, name := range names {
		err := os.Remove(filepath.Join(dir, name))
		switch {
		case err == nil:
			removed = append(removed, name)
		case !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ENOTDIR):
			// ENOTDIR: the path is not a directory, so nothing is pinned there.
			errs = errors.Join(errs, err)
		}
	}
	return removed, errs
}
