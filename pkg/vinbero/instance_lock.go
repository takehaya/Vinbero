package vinbero

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
)

// StatePath is the state file the resource manager loads and saves:
// settings.state_path, or /var/lib/vinbero/state.json.
func StatePath(cfg *config.Config) string {
	if cfg.Setting.StatePath == "" {
		return defaultStatePath
	}
	return cfg.Setting.StatePath
}

// InstanceLock holds the locks LockInstance took. They last until Release,
// or until the process exits.
type InstanceLock struct {
	files []*os.File
}

// Release drops the locks.
func (l *InstanceLock) Release() {
	if l == nil {
		return
	}
	for _, f := range l.files {
		_ = f.Close()
	}
	l.files = nil
}

// LockInstance takes an exclusive lock on the state file (through
// "<state_path>.lock" beside it, since the state file itself is replaced by
// a rename on every save) and on the pin directory (settings.pin_maps.path),
// and fails if another process holds either. Call it before NewVinbero: a
// second vinberod given the same paths would otherwise detach the links the
// running one pinned, remove the BGP entries it wrote from the shared maps
// and restore its state as its own, before failing to attach. Daemons with
// their own paths each take their own locks, so several of them still run on
// one host.
//
// The pin directory is created when pin_maps is enabled, as the load would.
// Otherwise it is locked only if it exists: then the start reads nothing
// else in it than the links an earlier run left (NewVinbero).
func LockInstance(cfg *config.Config) (*InstanceLock, error) {
	l := &InstanceLock{}
	statePath := StatePath(cfg)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		return nil, fmt.Errorf("create the state directory: %w", err)
	}
	f, err := lockPath(statePath+".lock", os.O_RDWR|os.O_CREATE, "state file", statePath, "settings.state_path")
	if err != nil {
		return nil, err
	}
	l.files = append(l.files, f)

	pinPath := bpf.PinPath(cfg)
	if cfg.Setting.PinMaps.Enabled {
		if err := os.MkdirAll(pinPath, 0o755); err != nil {
			l.Release()
			return nil, fmt.Errorf("create the pin directory %q: %w", pinPath, err)
		}
	}
	f, err = lockPath(pinPath, os.O_RDONLY|unix.O_DIRECTORY, "pin directory", pinPath, "settings.pin_maps.path")
	if errors.Is(err, os.ErrNotExist) && !cfg.Setting.PinMaps.Enabled {
		return l, nil
	}
	if err != nil {
		l.Release()
		return nil, err
	}
	l.files = append(l.files, f)
	return l, nil
}

// lockPath opens path with flags and takes an exclusive flock on it without
// waiting. what, shown and setting name the path in the error.
func lockPath(path string, flags int, what, shown, setting string) (*os.File, error) {
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the lock of the %s %s: %w", what, shown, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("another vinberod is running with the %s %s: give each vinberod on a host its own %s", what, shown, setting)
		}
		return nil, fmt.Errorf("lock the %s %s: %w", what, shown, err)
	}
	return f, nil
}
