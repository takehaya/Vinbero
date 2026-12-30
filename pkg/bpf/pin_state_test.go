package bpf

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
)

func TestPinnedStateExists(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.Setting.PinMaps = config.PinMapsConfig{Enabled: true, Path: dir}
	if PinnedStateExists(cfg) {
		t.Fatal("an empty pin directory counts as an earlier run's state")
	}
	if err := os.WriteFile(filepath.Join(dir, pinnedControlMaps[0]), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !PinnedStateExists(cfg) {
		t.Fatal("pinned control maps not found")
	}
	cfg.Setting.PinMaps.Enabled = false
	if PinnedStateExists(cfg) {
		t.Fatal("pin_maps off reports pinned state")
	}
	if PinnedStateExists(nil) {
		t.Fatal("nil config reports pinned state")
	}
}

// A start with pin_maps off removes every control map pin an earlier run
// left under the path, and the copies of a migration cut short, so that a
// later start with pin_maps on does not take back the state of two runs
// ago. It leaves links/ and names it did not pin, and removes nothing while
// pin_maps is on.
func TestRemoveControlPins(t *testing.T) {
	dir := t.TempDir()
	ours := []string{SidIdentMapName, SidIdentMapName + sidIdentReplacingSuffix}
	for _, name := range pinnedControlMaps {
		ours = append(ours, name, name+migratingPinSuffix)
	}
	ours = append(ours, pinnedRebuiltMaps...)
	others := []string{"links", "some_other_map"}
	for _, name := range append(append([]string{}, ours...), others...) {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{}
	cfg.Setting.PinMaps = config.PinMapsConfig{Enabled: true, Path: dir}
	if removed, err := RemoveControlPins(cfg); err != nil || len(removed) != 0 {
		t.Fatalf("pin_maps on: removed %v, err %v; want nothing", removed, err)
	}

	cfg.Setting.PinMaps.Enabled = false
	removed, err := RemoveControlPins(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != len(ours) {
		t.Fatalf("removed %d pins (%v), want %d", len(removed), removed, len(ours))
	}
	for _, name := range []string{"bd_peer_map", "bd_peer_reverse_map", "bd_peer_l2_ext_map"} {
		if slices.Index(removed, name) > slices.Index(removed, "bd_peer_owner_map") {
			t.Errorf("removing the owner first can leave %s without an owner after a stop", name)
		}
	}
	for _, name := range ours {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s still pinned (stat: %v)", name, err)
		}
	}
	for _, name := range others {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s removed: %v", name, err)
		}
	}
	on := &config.Config{}
	on.Setting.PinMaps = config.PinMapsConfig{Enabled: true, Path: dir}
	if PinnedStateExists(on) {
		t.Fatal("a later pin_maps start still finds pinned state")
	}
	if removed, err := RemoveControlPins(cfg); err != nil || len(removed) != 0 {
		t.Fatalf("second run: removed %v, err %v; want nothing", removed, err)
	}

	// A pin that cannot be removed does not keep the others, which a later
	// start with pin_maps on would adopt.
	for _, name := range []string{pinnedControlMaps[0], pinnedControlMaps[1]} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stuck := filepath.Join(dir, SidIdentMapName)
	if err := os.MkdirAll(filepath.Join(stuck, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveControlPins(cfg); err == nil || !slices.Equal(removed, pinnedControlMaps[:2]) {
		t.Fatalf("one pin stuck: removed %v, err %v; want an error and %v removed", removed, err, pinnedControlMaps[:2])
	}
	if err := os.RemoveAll(stuck); err != nil {
		t.Fatal(err)
	}

	// A pin path that is a file holds no pins: nothing to report.
	cfg.Setting.PinMaps.Path = filepath.Join(dir, "some_other_map")
	if removed, err := RemoveControlPins(cfg); err != nil || len(removed) != 0 {
		t.Fatalf("pin path is a file: removed %v, err %v; want nothing", removed, err)
	}
}
