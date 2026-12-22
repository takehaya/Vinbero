package vinbero

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"go.uber.org/zap"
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
// "<state file>.lock" beside it, since the state file itself is replaced by
// a rename on every save) and on the pin directory (settings.pin_maps.path),
// and fails if another process holds either. Call it before NewVinbero: a
// second vinberod given the same paths would otherwise detach the links the
// running one pinned, remove the BGP entries it wrote from the shared maps
// and restore its state as its own, before failing to attach. Daemons with
// their own paths each take their own locks, so several of them still run on
// one host.
//
// Both locks are taken on the paths the daemon ends up using, so two
// configurations that name the same file or directory differently (through
// a symbolic link, or "..") take the same lock: the state file as the
// directory entry every save renames onto (its directory with symbolic links
// resolved), and the pin directory as the map loader joins paths under it
// (filepath.Clean). The pin directory is created first,
// whether or not pin_maps is enabled, since every start reads the links an
// earlier run left there (NewVinbero); if it cannot be created with pin_maps
// disabled (no bpffs), there is nothing there for anyone, and only the state
// file is locked.
//
// A state directory that cannot be written (read-only, full, or no
// permission) does not stop the start, which works without one: if no lock
// file is there to lock, it is logged and only the pin directory is locked.
// The state file then stays unlocked until the next start, even if the
// directory becomes writable meanwhile.
func LockInstance(cfg *config.Config, logger *zap.Logger) (*InstanceLock, error) {
	l := &InstanceLock{}
	f, err := lockStateFile(StatePath(cfg))
	switch {
	case err == nil:
		l.files = append(l.files, f)
	case isUnwritable(err):
		logger.Warn("the state directory cannot be written, so the state file is not locked; restart vinberod once the directory is writable",
			zap.Error(err))
	default:
		return nil, err
	}

	pinPath := filepath.Clean(bpf.PinPath(cfg))
	if err := os.MkdirAll(pinPath, 0o755); err != nil {
		if !cfg.Setting.PinMaps.Enabled {
			return l, nil
		}
		l.Release()
		return nil, fmt.Errorf("create the pin directory %q: %w", pinPath, err)
	}
	f, err = lockPath(pinPath, os.O_RDONLY|unix.O_DIRECTORY, "pin directory", pinPath, "settings.pin_maps.path")
	if err != nil {
		l.Release()
		return nil, err
	}
	l.files = append(l.files, f)
	return l, nil
}

// lockStateFile creates the directory of the state file statePath and locks
// its lock file. One that exists but cannot be written is still locked.
func lockStateFile(statePath string) (*os.File, error) {
	const what, setting = "state file", "settings.state_path"
	dir, _ := splitStatePath(statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create the state directory: %w", err)
	}
	path := stateLockPath(statePath)
	f, err := lockPath(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, what, statePath, setting)
	if !isUnwritable(err) {
		return f, err
	}
	f, rerr := lockPath(path, os.O_RDONLY|unix.O_NOFOLLOW, what, statePath, setting)
	switch {
	case rerr == nil:
		return f, nil
	case errors.Is(rerr, fs.ErrNotExist):
		return nil, err
	case isUnwritable(rerr):
		// The lock file is there, and another vinberod may hold it. %v, so
		// the caller does not take this for a directory without one.
		return nil, fmt.Errorf("the lock file exists but cannot be opened: %v", rerr)
	default:
		return nil, rerr
	}
}

// isUnwritable reports whether err says that a path is on a read-only or
// full file system, or not this process's to write.
func isUnwritable(err error) bool {
	return errors.Is(err, unix.EROFS) || errors.Is(err, fs.ErrPermission) ||
		errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
}

// splitStatePath separates statePath into its directory and file name
// without cleaning the path, as the kernel resolves it: a ".." after a
// symbolic link leaves the link's target, not the link (filepath.Dir would
// clean it away first).
func splitStatePath(statePath string) (dir, file string) {
	dir, file = filepath.Split(statePath)
	if dir == "" {
		dir = "."
	}
	return dir, file
}

// stateLockPath is the lock file of the state file statePath: beside it in
// its directory, with that directory's symbolic links resolved. The state
// file itself is not resolved: every save renames a new file onto that
// directory entry (replacing a symbolic link there), so the entry, not what
// it may point at before the first save, is the file the daemon keeps.
func stateLockPath(statePath string) string {
	dir, file := splitStatePath(statePath)
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(real, file) + ".lock"
	}
	return statePath + ".lock"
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
