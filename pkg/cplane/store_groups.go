package cplane

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// The groups mark says that a plugin's headends are the outputs of keyed
// groups: it declared one in a run of the daemon. A later start adopts
// them as restored groups instead of flushing them (Manager.adoptRestored).
// Without the mark the host cannot tell group outputs from a whole set the
// plugin replaces exactly, so it flushes, as before the mark existed.

const groupsMarkBody = "keyed groups\n"

func (s *Store) groupsMarkPath(name string) string {
	return filepath.Join(s.dir, name+".groups")
}

// MarkGroups records that the plugin declared a keyed group. Written once:
// it is never cleared while the manifest stays.
func (s *Store) MarkGroups(name string) error {
	if s == nil {
		return nil
	}
	if err := bpf.ValidatePluginBundleName(name); err != nil {
		return err
	}
	if err := writeFileAtomic(s.groupsMarkPath(name), []byte(groupsMarkBody)); err != nil {
		return fmt.Errorf("cplane store: mark groups for %q: %w", name, err)
	}
	return nil
}

// GroupsMarked reports whether the plugin declared a keyed group in an
// earlier run. A mark that cannot be read, or reads as anything else, is
// an error. The caller skips adoption and prunes the owner.
func (s *Store) GroupsMarked(name string) (bool, error) {
	if s == nil {
		return false, nil
	}
	if err := bpf.ValidatePluginBundleName(name); err != nil {
		return false, err
	}
	body, err := os.ReadFile(s.groupsMarkPath(name))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cplane store: read the groups mark of %q: %w", name, err)
	}
	if string(body) != groupsMarkBody {
		return false, fmt.Errorf("cplane store: the groups mark of %q is not one this daemon writes", name)
	}
	return true, nil
}

// removeGroupsMark drops the mark with the manifest.
func (s *Store) removeGroupsMark(name string) error {
	if err := os.Remove(s.groupsMarkPath(name)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cplane store: remove the groups mark of %q: %w", name, err)
	}
	return nil
}
