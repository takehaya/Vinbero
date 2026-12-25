package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/locator"
)

func defaultConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load("internal:\n  devices: [lo]\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Setting.CplanePlugins.Enabled {
		t.Fatal("the plugin store is on by default")
	}
	return cfg
}

// A plugin store directory that does not exist and cannot be created (a
// read-only /var/lib, a container without the volume) holds no plugin: the
// start goes on without the store and the plugin RPCs get a reason that
// names the path.
func TestOpenCplaneStoreThatCannotBeCreated(t *testing.T) {
	root := t.TempDir()
	// A parent that is a regular file cannot hold the store, also for root.
	file := filepath.Join(root, "var-lib")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(file, "vinbero", "cplane-plugins")}
	if os.Geteuid() != 0 { // root ignores directory permissions
		ro := filepath.Join(root, "ro")
		if err := os.Mkdir(ro, 0o555); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, filepath.Join(ro, "vinbero", "cplane-plugins"))
	}
	for _, path := range paths {
		cfg := defaultConfig(t)
		cfg.Setting.CplanePlugins.Path = path
		var off error
		store, err := openCplaneStore(cfg, locator.NewManager(), true, func(e error) { off = e }, zap.NewNop())
		if err != nil {
			t.Fatalf("%s: a store that cannot be created stops the start: %v", path, err)
		}
		if store != nil {
			t.Fatalf("%s: a store was opened", path)
		}
		if !errors.Is(off, cplane.ErrStoreNotCreated) || !strings.Contains(off.Error(), path) {
			t.Fatalf("%s: reason for the plugin RPCs: %v, want ErrStoreNotCreated naming the path", path, off)
		}
	}
}

// A store that exists and cannot be opened stops the start, because its
// plugins would be lost without a word.
func TestOpenCplaneStoreThatCannotBeRead(t *testing.T) {
	root := t.TempDir()
	// A marker of a later version: the store is there, and this daemon
	// cannot read it, also as root.
	later := filepath.Join(root, "later")
	if err := os.Mkdir(later, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(later, "local-sids.version"), []byte("2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A link whose target is missing (a volume not mounted there) may name
	// a store with plugins in it.
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(root, "unmounted", "cplane-plugins"), dangling); err != nil {
		t.Fatal(err)
	}
	paths := []string{later, dangling}
	if os.Geteuid() != 0 {
		closed := filepath.Join(root, "closed")
		if err := os.Mkdir(closed, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(closed, "local-sids.version"), []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(closed, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
		paths = append(paths, closed)
	}
	for _, path := range paths {
		cfg := defaultConfig(t)
		cfg.Setting.CplanePlugins.Path = path
		called := false
		_, err := openCplaneStore(cfg, locator.NewManager(), true, func(error) { called = true }, zap.NewNop())
		if err == nil || errors.Is(err, cplane.ErrStoreNotCreated) {
			t.Fatalf("%s: a store that exists and cannot be read: %v, want an error that stops the start", path, err)
		}
		if called {
			t.Fatalf("%s: a store that exists was reported as one that could not be created", path)
		}
	}
}
