package vinbero

import (
	"maps"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestEmptyPluginSlotList(t *testing.T) {
	for _, value := range []string{"", "null", "~", "[]", `"null"`, "{}"} {
		cfg, err := config.Load("settings:\n  empty_plugin_slots: " + value + "\n")
		if err != nil {
			t.Fatal(err)
		}
		core, logs := observer.New(zap.WarnLevel)
		if got := dataPlaneConstants(cfg, zap.New(core)); !maps.Equal(got, cfg.BpfConstants()) {
			t.Errorf("empty_plugin_slots %q changed the defaults", value)
		}
		wantWarning := value == `"null"` || value == "{}"
		if (logs.Len() != 0) != wantWarning {
			t.Errorf("empty_plugin_slots %q: got %v, want warning=%t", value, logs.All(), wantWarning)
		}
	}
}

func TestEmptyPluginSlots(t *testing.T) {
	cfg, err := config.Load(`
settings:
  empty_plugin_slots:
    - {map_type: endpoint, slot: 32, action: auto}
    - {map_type: endpoint, slot: 32, action: linux}
    - {map_type: headend_l2, slot: 16, action: linux}
    - {map_type: headend_v4, slot: 15, action: linux}
    - {map_type: headend_v6, slot: 32, action: drop}
    - {map_type: endpoint, slot: 31, action: drop}
    - {map_type: endpoint, slot: 64, action: drop}
    - {map_type: endpoint, slot: -1, action: drop}
    - {map_type: endpoint, slot: 32.5, action: drop}
    - {map_type: endpoint, slot: 33, action: pass}
    - {map_type: endpoint, slot: 34}
    - {map_type: endpoint, slot: 34, action: drop, other: 1}
    - {map_type: endpoint, slot: 34, slot: 35, action: drop}
    - null
    - broken
    - {map_type: endpoint, slot: 4294967328, action: drop}
    - {map_type: endpoint, slot: 33, action: drop}
    - {map_type: endpoint, slot: 63, action: linux}
    - {map_type: headend_v4, slot: 16, action: drop}
    - {map_type: headend_v6, slot: 16, action: linux}
    - {map_type: headend_v6, slot: 31, action: drop}
    - {map_type: headend_v6, slot: 16, action: drop}
`)
	if err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.InfoLevel)
	constants := dataPlaneConstants(cfg, zap.New(core))
	for name, want := range map[string]uint64{
		"empty_endpoint_slots":   1<<2 | 2<<62,
		"empty_headend_v4_slots": 1,
		"empty_headend_v6_slots": 2 | 1<<30,
	} {
		if got := constants[name]; got != want {
			t.Errorf("%s=%v, want %d", name, got, want)
		}
		if _, ok := cfg.BpfConstants()[name]; ok {
			t.Errorf("%s also applied to plugins", name)
		}
	}
	if logs.Len() != 22 {
		t.Fatalf("want one log per record, got %d", logs.Len())
	}
	for i, log := range logs.All() {
		fields := log.ContextMap()
		if fields["index"] != int64(i) {
			t.Errorf("wrong index for %d: %v", i, fields)
		}
		valid := i == 0 || i >= 16 && i <= 20
		if valid && (fields["action"] == nil || fields["slot"] == nil || fields["map_type"] == nil) {
			t.Errorf("missing slot fields for %d: %v", i, fields)
		}
		if (log.Level == zap.WarnLevel) != (!valid || i == 17 || i == 19) {
			t.Errorf("wrong level for %d: %v", i, log)
		}
	}
	if logs.FilterMessageSnippet("without the tunnel").Len() != 2 {
		t.Error("want a warning per accepted linux record")
	}
}

func TestEmptySlotChecksKeysBeforeDecoding(t *testing.T) {
	cfg, err := config.Load(`
x-slot: &base {map_type: endpoint, action: drop}
settings:
  empty_plugin_slots:
    - {map_type: endpoint, slot: 32, &act action: drop, *act : linux}
    - {map_type: endpoint, slot: 33, action: linux, null: foo}
    - {<<: *base, slot: 32}
    - {<<: *base, slot: 33}
`)
	if err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.InfoLevel)
	constants := dataPlaneConstants(cfg, zap.New(core))
	if got := constants["empty_endpoint_slots"]; got != uint64(5) {
		t.Errorf("slot word = %v, want drop on both slots", got)
	}
	if logs.FilterMessageSnippet("ignoring settings.empty_plugin_slots record").Len() != 2 {
		t.Fatalf("want two invalid record warnings, got %v", logs.All())
	}
}
