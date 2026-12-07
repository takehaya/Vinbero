// Package daemonmap opens the BPF maps of one running vinberod through its
// open file descriptors (found via /proc/<pid>/fdinfo).
//
// Matching by name alone via MapGetNextID would be ambiguous when several
// vinberod instances, or other loaded collections, share the kernel, so
// membership in the target process pins the instance. The handles bypass
// the daemon's owner bookkeeping: they are for measurement and test tools,
// not a management interface.
package daemonmap

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
)

// Maps holds the opened maps by name.
type Maps map[string]*ebpf.Map

// Close releases every handle.
func (m Maps) Close() error {
	var errs []error
	for _, h := range m {
		errs = append(errs, h.Close())
	}
	return errors.Join(errs...)
}

// Open opens the named maps through pid's file descriptors. Every name must
// be found; the caller closes the result. It needs the privileges to read
// another process's fdinfo and to open a map by ID.
func Open(pid int, names ...string) (Maps, error) {
	found, err := open("/proc", pid, names, func(id uint32) (*ebpf.Map, string, error) {
		m, err := ebpf.NewMapFromID(ebpf.MapID(id))
		if err != nil {
			return nil, "", err
		}
		info, err := m.Info()
		if err != nil {
			_ = m.Close()
			return nil, "", err
		}
		return m, info.Name, nil
	})
	return Maps(found), err
}

func open[M io.Closer](procRoot string, pid int, names []string, openID func(uint32) (M, string, error)) (map[string]M, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fdinfo")
	ids, err := mapIDs(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s (is %d the vinberod pid, and are we root?): %w", dir, pid, err)
	}
	found, err := selectNamed(ids, names, openID)
	if err != nil {
		return nil, fmt.Errorf("%w among pid %d's file descriptors", err, pid)
	}
	return found, nil
}

// mapIDs returns the map ID of every BPF map descriptor listed in an fdinfo
// directory, in directory order. A descriptor closed while the directory is
// read is skipped.
func mapIDs(fdinfoDir string) ([]uint32, error) {
	entries, err := os.ReadDir(fdinfoDir)
	if err != nil {
		return nil, err
	}
	var ids []uint32
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(fdinfoDir, e.Name()))
		if err != nil {
			continue // fd raced away
		}
		if id := parseMapID(string(data)); id != 0 {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// parseMapID returns the map_id field of one fdinfo file, or 0 when the
// descriptor is not a BPF map.
func parseMapID(fdinfo string) uint32 {
	for line := range strings.SplitSeq(fdinfo, "\n") {
		if v, ok := strings.CutPrefix(line, "map_id:"); ok {
			id, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
			if err != nil {
				return 0
			}
			return uint32(id)
		}
	}
	return 0
}

// selectNamed opens each ID and keeps the first map of every wanted name.
// Other maps, later duplicates and IDs that fail to open are closed or
// skipped. On error nothing stays open.
func selectNamed[M io.Closer](ids []uint32, names []string, openID func(uint32) (M, string, error)) (map[string]M, error) {
	wanted := make(map[string]bool, len(names))
	for _, n := range names {
		wanted[n] = true
	}
	found := make(map[string]M, len(names))
	for _, id := range ids {
		m, name, err := openID(id)
		if err != nil {
			continue // the map was freed after its descriptor was listed
		}
		if _, dup := found[name]; !wanted[name] || dup {
			_ = m.Close()
			continue
		}
		found[name] = m
	}
	for _, n := range names {
		if _, ok := found[n]; !ok {
			for _, m := range found {
				_ = m.Close()
			}
			return nil, fmt.Errorf("map %q not found", n)
		}
	}
	return found, nil
}
