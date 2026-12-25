package cplane

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// NewStore tells a directory that is not there and cannot be made (it holds
// no plugin) from one that is there and cannot be opened.
func TestNewStoreThatCannotBeCreated(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A parent that is a regular file: works for root as well.
	if _, err := NewStore(filepath.Join(file, "cplane-plugins")); !errors.Is(err, ErrStoreNotCreated) {
		t.Errorf("store under a regular file: %v, want ErrStoreNotCreated", err)
	}
	// The store path itself is a regular file: it exists, so it is not
	// one that could not be created.
	if _, err := NewStore(file); err == nil || errors.Is(err, ErrStoreNotCreated) {
		t.Errorf("store path that is a regular file: %v, want another error", err)
	}
	// A symbolic link whose target is missing (a volume not mounted there)
	// may name a store that holds plugins: it stays an error. One whose
	// target is there leads to a directory that can be created or not.
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(root, "unmounted", "vinbero"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{dangling, filepath.Join(dangling, "cplane-plugins")} {
		if _, err := NewStore(dir); err == nil || errors.Is(err, ErrStoreNotCreated) {
			t.Errorf("store through a link to nowhere %s: %v, want another error", dir, err)
		}
	}
	toFile := filepath.Join(root, "to-file")
	if err := os.Symlink(file, toFile); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(filepath.Join(toFile, "cplane-plugins")); !errors.Is(err, ErrStoreNotCreated) {
		t.Errorf("store under a link to a regular file: %v, want ErrStoreNotCreated", err)
	}
	if os.Geteuid() == 0 {
		return
	}
	ro := filepath.Join(root, "ro")
	if err := os.Mkdir(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(filepath.Join(ro, "vinbero", "cplane-plugins")); !errors.Is(err, ErrStoreNotCreated) {
		t.Errorf("store under a read-only directory: %v, want ErrStoreNotCreated", err)
	}
	// Under a directory that cannot be searched it is unknown whether the
	// store is there, so it stays an error that stops the start.
	hidden := filepath.Join(root, "hidden")
	if err := os.Mkdir(hidden, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o700) })
	if _, err := NewStore(filepath.Join(hidden, "cplane-plugins")); err == nil || errors.Is(err, ErrStoreNotCreated) {
		t.Errorf("store under an unsearchable directory: %v, want another error", err)
	}
}
