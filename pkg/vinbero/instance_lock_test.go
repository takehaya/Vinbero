package vinbero

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/config"
)

func lockConfig(state, pin string, pinMaps bool) *config.Config {
	cfg := &config.Config{}
	cfg.Setting.StatePath = state
	cfg.Setting.PinMaps.Path = pin
	cfg.Setting.PinMaps.Enabled = pinMaps
	return cfg
}

// A second vinberod given the state file or the pin directory of a running
// one stops before it reads or changes anything there, and names the path
// and the setting to change. Daemons with paths of their own all start, and
// the paths are free again once the first one releases them.
func TestLockInstanceRefusesASecondDaemonOnTheSamePaths(t *testing.T) {
	dir := t.TempDir()
	state, pin := filepath.Join(dir, "a", "state.json"), filepath.Join(dir, "pin-a")
	first, err := LockInstance(lockConfig(state, pin, true), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name    string
		cfg     *config.Config
		naming  string
		setting string
	}{
		{"same paths", lockConfig(state, pin, true), state, "settings.state_path"},
		{"same state file", lockConfig(state, filepath.Join(dir, "pin-b"), true), state, "settings.state_path"},
		{"same pin directory", lockConfig(filepath.Join(dir, "b", "state.json"), pin, true), pin, "settings.pin_maps.path"},
		{"same pin directory, pin_maps off", lockConfig(filepath.Join(dir, "c", "state.json"), pin, false), pin, "settings.pin_maps.path"},
	} {
		l, err := LockInstance(c.cfg, zap.NewNop())
		if err == nil {
			l.Release()
			t.Errorf("%s: a second daemon was let in", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.naming) || !strings.Contains(err.Error(), c.setting) {
			t.Errorf("%s: error %q does not name %s and %s", c.name, err, c.naming, c.setting)
		}
	}

	other, err := LockInstance(lockConfig(filepath.Join(dir, "d", "state.json"), filepath.Join(dir, "pin-d"), true), zap.NewNop())
	if err != nil {
		t.Fatalf("a daemon with its own paths: %v", err)
	}
	other.Release()

	first.Release()
	again, err := LockInstance(lockConfig(state, pin, true), zap.NewNop())
	if err != nil {
		t.Fatalf("after the first daemon released its paths: %v", err)
	}
	again.Release()
}

// Two configurations that name the same state file or pin directory
// through a symbolic link or ".." take the same lock: the state file is
// saved into its directory through that directory's links, and the maps are
// pinned under the cleaned path. A lock file that is a symbolic link is
// refused rather than followed.
func TestLockInstanceResolvesTheSamePaths(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"real", "inner/child", "inner/pin", "pin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(dir, "real", "state.json")
	if err := os.WriteFile(state, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "linked-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "inner", "child"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	pin := filepath.Join(dir, "pin")
	first, err := LockInstance(lockConfig(state, pin, true), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()

	for _, c := range []struct {
		name string
		cfg  *config.Config
	}{
		{"state file through a linked directory", lockConfig(filepath.Join(dir, "linked-dir", "state.json"), filepath.Join(dir, "pin-c"), true)},
		// Not filepath.Join: the kernel resolves the path to real/state.json,
		// lexical cleaning to a directory beside dir.
		{"state file through a link and ..", lockConfig(dir+"/alias/../../real/state.json", filepath.Join(dir, "pin-b"), true)},
		// Not filepath.Join, which would clean the path: the kernel resolves
		// it to inner/pin, the map loader to pin.
		{"pin directory through a link and ..", lockConfig(filepath.Join(dir, "d", "state.json"), dir+"/alias/../pin", true)},
	} {
		if l, err := LockInstance(c.cfg, zap.NewNop()); err == nil {
			l.Release()
			t.Errorf("%s: a second daemon was let in", c.name)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "real")); !os.IsNotExist(err) {
		t.Errorf("lexically cleaned directory beside %s should not have been created (stat err = %v)", dir, err)
	}

	other := filepath.Join(dir, "e", "state.json")
	if err := os.MkdirAll(filepath.Dir(other), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, other+".lock"); err != nil {
		t.Fatal(err)
	}
	if l, err := LockInstance(lockConfig(other, filepath.Join(dir, "pin-e"), true), zap.NewNop()); err == nil {
		l.Release()
		t.Error("a lock file that is a symbolic link was followed")
	}
}

// With pin_maps off the pin directory is still created and locked: every
// start reads the links an earlier run left there, and a daemon that
// skipped the lock would race one that creates the directory meanwhile. If
// it cannot be created (no bpffs), the start goes on with the state file's
// lock only.
func TestLockInstanceWithPinMapsOff(t *testing.T) {
	dir := t.TempDir()
	pin := filepath.Join(dir, "pin")
	l, err := LockInstance(lockConfig(filepath.Join(dir, "a", "state.json"), pin, false), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if len(l.files) != 2 {
		t.Errorf("locks held = %d, want the state file's and the pin directory's", len(l.files))
	}
	if second, err := LockInstance(lockConfig(filepath.Join(dir, "b", "state.json"), pin, true), zap.NewNop()); err == nil {
		second.Release()
		t.Error("a daemon creating the pin directory was let in")
	}

	file := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	none, err := LockInstance(lockConfig(filepath.Join(dir, "c", "state.json"), filepath.Join(file, "pin"), false), zap.NewNop())
	if err != nil {
		t.Fatalf("a pin directory that cannot be created, with pin_maps off: %v", err)
	}
	defer none.Release()
	if len(none.files) != 1 {
		t.Errorf("locks held = %d, want the state file's only", len(none.files))
	}
	if l, err := LockInstance(lockConfig(filepath.Join(dir, "d", "state.json"), filepath.Join(file, "pin"), true), zap.NewNop()); err == nil {
		l.Release()
		t.Error("a pin directory that cannot be created, with pin_maps on, was let through")
	}
}

// A state directory that cannot be written does not stop the start: vinberod
// runs without saving (netresource.ResourceManager.Reconcile). The pin
// directory is still locked, and so is a lock file that is already there.
func TestLockInstanceWithUnwritableStateDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a directory without write permission")
	}
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(ro, "held.json")
	first, err := LockInstance(lockConfig(held, filepath.Join(dir, "pin-a"), true), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	if err := os.Chmod(held+".lock", 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })

	for _, state := range []string{filepath.Join(ro, "state.json"), filepath.Join(ro, "missing", "state.json")} {
		pin := filepath.Join(dir, "pin-b")
		l, err := LockInstance(lockConfig(state, pin, true), zap.NewNop())
		if err != nil {
			t.Errorf("%s: %v", state, err)
			continue
		}
		if second, err := LockInstance(lockConfig(state, pin, true), zap.NewNop()); err == nil {
			second.Release()
			t.Errorf("%s: a second daemon was let in on the same pin directory", state)
		}
		l.Release()
	}
	if l, err := LockInstance(lockConfig(held, filepath.Join(dir, "pin-c"), true), zap.NewNop()); err == nil {
		l.Release()
		t.Error("a second daemon was let in on a state file whose lock it can only read")
	}
	if err := os.Chmod(held+".lock", 0); err != nil {
		t.Fatal(err)
	}
	if l, err := LockInstance(lockConfig(held, filepath.Join(dir, "pin-d"), true), zap.NewNop()); err == nil {
		l.Release()
		t.Error("a second daemon was let in on a state file whose lock it cannot open")
	}
}

// A state path with a symbolic link followed by ".." resolves to the link
// target's ancestor, not the lexically cleaned parent. When that lexical
// parent cannot be written, LockInstance must still lock the real state
// directory instead of treating a MkdirAll error on the wrong path as an
// unwritable state directory and letting a second daemon in.
func TestLockInstanceSymlinkDotDotWithUnwritableLexicalParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a directory without write permission")
	}
	dir := t.TempDir()
	for _, d := range []string{"inner/child", "inner/real", "ro"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	realState := filepath.Join(dir, "inner", "real", "state.json")
	if err := os.WriteFile(realState, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(dir, "ro")
	if err := os.Symlink(filepath.Join(dir, "inner", "child"), filepath.Join(ro, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })

	first, err := LockInstance(lockConfig(realState, filepath.Join(dir, "pin-a"), true), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()

	// Not filepath.Join, which would clean the path: the kernel resolves
	// ro/alias/../real/state.json to inner/real/state.json, while
	// filepath.Dir cleans it to ro/real inside the read-only directory.
	aliasedState := ro + "/alias/../real/state.json"
	if l, err := LockInstance(lockConfig(aliasedState, filepath.Join(dir, "pin-b"), true), zap.NewNop()); err == nil {
		l.Release()
		t.Fatal("a second daemon was let in on the same state file through a link and ..")
	}

	// Once the first daemon releases the state lock, starting through the
	// aliased path must take both locks rather than skipping the state lock.
	first.Release()
	second, err := LockInstance(lockConfig(aliasedState, filepath.Join(dir, "pin-b"), true), zap.NewNop())
	if err != nil {
		t.Fatalf("lock through aliased path after release: %v", err)
	}
	defer second.Release()
	if len(second.files) != 2 {
		t.Errorf("locks held = %d, want both the state file's and the pin directory's", len(second.files))
	}
	if _, err := os.Stat(filepath.Join(ro, "real")); !os.IsNotExist(err) {
		t.Errorf("lexical parent %s should not exist (stat err = %v)", filepath.Join(ro, "real"), err)
	}

	// Creating a missing state directory under the resolved ancestor must also
	// succeed when the lexically cleaned parent is unwritable.
	createdState := ro + "/alias/../newdir/state.json"
	third, err := LockInstance(lockConfig(createdState, filepath.Join(dir, "pin-c"), true), zap.NewNop())
	if err != nil {
		t.Fatalf("lock creating directory through aliased path: %v", err)
	}
	defer third.Release()
	if len(third.files) != 2 {
		t.Errorf("locks held for created dir = %d, want both the state file's and the pin directory's", len(third.files))
	}
	if _, err := os.Stat(filepath.Join(dir, "inner", "newdir", "state.json.lock")); err != nil {
		t.Errorf("expected lock file in resolved directory: %v", err)
	}
}
