package cplane

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A plugin whose periodic callback fails every time is stopped at the
// restart limit, although it handles the events between two ticks: each of
// those ends its run of failed calls, but not its run of failed ticks.
// Before, the instance was rebuilt and the rib replayed at every tick, for
// ever, while the stats showed no restart.
func TestFailingTickStopsAtTheRestartLimit(t *testing.T) {
	module, err := os.ReadFile(filepath.Join("testdata", "ticktrap.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	src := newFakeSource()
	src.rib = []bgp.RouteEvent{{Family: bgp.FamilyVPNv4}}
	m, _ := newTestManager(t, src, newFakeClaims())
	// No tick interval: the test drives the callback as the worker's timer
	// does, so nothing else fires it in between.
	if err := m.Register(context.Background(), Registration{
		Name: "ticktrap", Module: module, Families: []bgp.Family{bgp.FamilyVPNv4},
		Capabilities: testCaps(), Scope: testScope(),
	}); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "ticktrap")
	m.mu.Lock()
	p := m.plugins["ticktrap"]
	m.mu.Unlock()
	for i := 0; i <= maxRestarts; i++ {
		if st, _ := m.StatsFor("ticktrap"); st.Dead {
			t.Fatalf("stopped after %d failed ticks, want %d", i, maxRestarts+1)
		}
		onWorker(t, p, func() {
			if err := m.tick(p); err != nil {
				p.worker.onFail(err)
			} else {
				t.Error("the tick did not fail")
			}
		})
		waitDelivered(t, m, "ticktrap")
		// An event the rebuilt instance handles after its replay.
		waitFor(t, "the rebuilt instance to be replayed", func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return p.replayed
		})
		if !src.emit("ticktrap", bgp.RouteEvent{Family: bgp.FamilyVPNv4}) {
			t.Fatal("the plugin is not subscribed")
		}
		waitDelivered(t, m, "ticktrap")
		if st, _ := m.StatsFor("ticktrap"); !st.Dead && st.Restarts != i+1 {
			t.Fatalf("after %d failed ticks stats show %d restarts", i+1, st.Restarts)
		}
	}
	if st, _ := m.StatsFor("ticktrap"); !st.Dead {
		t.Fatalf("a plugin whose every tick fails is still running after %d failed ticks", maxRestarts+1)
	}
}

// A tick that succeeds before the instance is replayed ends no run of failed
// ticks: an on_tick that fails on what the plugin holds succeeds on the
// empty instance a failure left, and its failures would never add up.
func TestTickBeforeTheReplayKeepsTheTickFailures(t *testing.T) {
	src := newFakeSource()
	m, _ := newTestManager(t, src, newFakeClaims())
	if err := m.Register(context.Background(), Registration{
		Name: "ticks", Module: declareModule(t), Families: []bgp.Family{bgp.FamilyVPNv4},
		Capabilities: testCaps(), Scope: testScope(),
	}); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "ticks")
	m.mu.Lock()
	p := m.plugins["ticks"]
	p.replayed = false
	p.tickFailures = maxRestarts
	m.mu.Unlock()
	onWorker(t, p, func() {
		if err := m.tick(p); err != nil {
			t.Error(err)
		}
	})
	m.mu.Lock()
	failures := p.tickFailures
	p.replayed = true
	m.mu.Unlock()
	if failures != maxRestarts {
		t.Fatalf("a tick before the replay left %d failed ticks, want %d", failures, maxRestarts)
	}
	onWorker(t, p, func() {
		if err := m.tick(p); err != nil {
			t.Error(err)
		}
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.tickFailures != 0 {
		t.Fatalf("a tick after the replay left %d failed ticks, want 0", p.tickFailures)
	}
}
