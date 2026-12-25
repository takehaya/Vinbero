package bpf

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/takehaya/vinbero/pkg/config"
)

// esi_map and esi_peer_map are pinned with the control maps, and a pin of
// either that another build made with another layout is replaced at start
// instead of refusing the load, so an upgrade or a downgrade that changes
// one still starts. A compatible pin keeps its entries. Needs root.
func TestRebuiltPinsOfAnotherLayoutAreReplaced(t *testing.T) {
	dir := requireBpffs(t)
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	pinOldBuildMap(t, spec, dir, "esi_map", func(ms *ebpf.MapSpec) {
		ms.MaxEntries++
		ms.Flags = spec.Maps["esi_map"].Flags
	})
	_, key, value := pinOldBuildMap(t, spec, dir, "esi_peer_map", func(ms *ebpf.MapSpec) {
		ms.Flags = spec.Maps["esi_peer_map"].Flags
	})
	cfg := &config.Config{Setting: config.SettingConfig{PinMaps: config.PinMapsConfig{Enabled: true, Path: dir}}}

	dropped, err := DropIncompatibleRebuiltPins(cfg)
	if err != nil || !slices.Equal(dropped, []string{"esi_map"}) {
		t.Fatalf("dropped %v (%v), want [esi_map]", dropped, err)
	}
	objs, err := ReadCollection(nil, cfg)
	if err != nil {
		t.Fatalf("ReadCollection after the drop: %v", err)
	}
	defer func() { _ = objs.Close() }()
	if objs.EsiMap.MaxEntries() != spec.Maps["esi_map"].MaxEntries {
		t.Errorf("esi_map max_entries = %d, want this build's %d", objs.EsiMap.MaxEntries(), spec.Maps["esi_map"].MaxEntries)
	}
	got := make([]byte, len(value))
	if err := objs.EsiPeerMap.Lookup(key, &got); err != nil || got[0] != value[0] {
		t.Errorf("the compatible esi_peer_map pin lost its entry: %x %v", got, err)
	}
	for _, name := range pinnedRebuiltMaps {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s is not pinned: %v", name, err)
		}
	}
}
