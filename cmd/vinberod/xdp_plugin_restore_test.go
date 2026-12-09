package main

import (
	"os"
	"strings"
	"testing"
)

// The XDP plugins registered before a start are loaded again before the
// control-plane plugins are restored (inside startBGPRuntime), whose SIDs
// dispatch to their slots, and before a graceful restart takes the links
// over, after which an empty slot drops what dispatches to it. run is one
// long sequence, so the order is checked in its source.
func TestXDPPluginsRestoredBeforePluginsAndTakeover(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)
	start := strings.Index(src, "\nfunc run(")
	end := strings.Index(src[start+1:], "\nfunc ")
	if start < 0 || end < 0 {
		t.Fatal("run not found in main.go")
	}
	run := src[start : start+1+end]
	order := []string{"srv.RestoreXDPPlugins(", "startBGPRuntime(", "vin.TakeOverPrograms()", "srv.StartAsync()"}
	last := -1
	for _, call := range order {
		at := strings.Index(run, call)
		if at < 0 {
			t.Fatalf("run does not call %s", call)
		}
		if at < last {
			t.Fatalf("%s runs before what precedes it in %v", call, order)
		}
		last = at
	}
}

func TestXDPPluginRecordDir(t *testing.T) {
	if got := xdpPluginRecordDir("/var/lib/vinbero/state.json"); got != "/var/lib/vinbero/xdp-plugins" {
		t.Fatalf("record dir = %s", got)
	}
}
