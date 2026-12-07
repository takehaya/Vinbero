package bpf

import (
	"os"
	"path/filepath"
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
