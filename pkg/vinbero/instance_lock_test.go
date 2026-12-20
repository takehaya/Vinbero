package vinbero

import (
	"path/filepath"
	"strings"
	"testing"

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
	first, err := LockInstance(lockConfig(state, pin, true))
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
		l, err := LockInstance(c.cfg)
		if err == nil {
			l.Release()
			t.Errorf("%s: a second daemon was let in", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.naming) || !strings.Contains(err.Error(), c.setting) {
			t.Errorf("%s: error %q does not name %s and %s", c.name, err, c.naming, c.setting)
		}
	}

	other, err := LockInstance(lockConfig(filepath.Join(dir, "d", "state.json"), filepath.Join(dir, "pin-d"), true))
	if err != nil {
		t.Fatalf("a daemon with its own paths: %v", err)
	}
	other.Release()

	first.Release()
	again, err := LockInstance(lockConfig(state, pin, true))
	if err != nil {
		t.Fatalf("after the first daemon released its paths: %v", err)
	}
	again.Release()
}

// With pin_maps off and no pin directory, nothing there is read or changed:
// the start takes the state file's lock only and does not create the
// directory.
func TestLockInstanceWithoutAPinDirectory(t *testing.T) {
	dir := t.TempDir()
	pin := filepath.Join(dir, "absent")
	l, err := LockInstance(lockConfig(filepath.Join(dir, "state.json"), pin, false))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if len(l.files) != 1 {
		t.Errorf("locks held = %d, want the state file's only", len(l.files))
	}
	if matches, _ := filepath.Glob(pin); len(matches) != 0 {
		t.Errorf("the pin directory was created")
	}
}
