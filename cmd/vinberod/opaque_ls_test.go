package main

import (
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/config"
)

func TestLSOpaqueFamilyAtStartup(t *testing.T) {
	cfg, err := config.Load(`settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    long_lived:
      enabled: true
      families: [ls]
bgp:
  global:
    opaque_families:
      - {name: ls, afi: 65001, safi: 201, fixed_len: 8}
      - {name: ls, afi: 65001, safi: 201, fixed_len: 8}
      - {name: other-startup, afi: 65001, safi: 202, fixed_len: 8}
`)
	if err != nil {
		t.Fatal(err)
	}
	families := cfg.BGP.Global.OpaqueFamilies
	t.Cleanup(func() { bgp.UnregisterOpaqueFamily("other-startup") })
	core, logs := observer.New(zap.WarnLevel)
	if err := registerConfigOpaqueFamilies(families, false, zap.New(core)); err != nil {
		t.Fatalf("BGP disabled: %v", err)
	}
	if logs.Len() != 1 || logs.All()[0].Level != zap.WarnLevel || !strings.Contains(logs.All()[0].Message, "ls") {
		t.Fatalf("want one warning about ls, got %v", logs.All())
	}
	if _, ok := bgp.LookupOpaqueFamily(bgp.FamilyLS); ok {
		t.Fatal("registered the inactive ls declaration")
	}
	if _, ok := bgp.LookupOpaqueFamily("other-startup"); !ok {
		t.Fatal("skipped an unrelated opaque family")
	}
	if err := registerConfigOpaqueFamilies(families, true, zap.New(core)); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("BGP enabled: expected a built-in name collision, got %v", err)
	}
	if logs.Len() != 1 {
		t.Fatal("warned about an inactive declaration with BGP enabled")
	}
}
