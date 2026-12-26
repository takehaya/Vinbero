package cplane

import (
	"strings"
	"testing"
	"time"
)

// An input that failed is cleaned up once. The later batches of the input
// that failed, and the retry before each batch, do not read the maps again
// under the apply lock all plugins share; a replay that fails again cleans
// up once more, and a cleanup that failed is retried.
func TestFailedInputIsCleanedUpOnce(t *testing.T) {
	p, f := compositionOps(t)
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	if f.lists() == 0 {
		t.Fatal("the first failure did not clean up")
	}
	f.resetLists()
	for range 3 {
		if err := p.failInput("input: max_paths exceeded"); err != nil {
			t.Fatal(err)
		}
		p.RetryPending()
	}
	if n := f.lists(); n != 0 {
		t.Fatalf("the cleanup that was done ran again: %d map reads", n)
	}
	if ready, fault, pending := p.InputState(); ready || !strings.Contains(fault, "max_paths") || pending {
		t.Fatalf("ready %v, fault %q, cleanup pending %v; want the failed input, cleaned up", ready, fault, pending)
	}

	p.beginInputReplay()
	f.failV6Inventory = true
	if err := p.failInput("input: max_paths exceeded"); err == nil {
		t.Fatal("the replay that failed again did not clean up")
	}
	f.failV6Inventory = false
	f.resetLists()
	p.RetryPending()
	if _, _, pending := p.InputState(); pending || f.lists() == 0 {
		t.Fatalf("cleanup pending %v after %d map reads; want the failed cleanup retried", pending, f.lists())
	}
}

// A plugin whose input failed is handed live events that fail it again.
// None of them runs the cleanup again.
func TestLiveEventsAfterAFailedInputDoNotCleanUpAgain(t *testing.T) {
	m, src, ops, p, _ := recoveryManager(t, time.Hour, time.Hour)
	routes := resyncRoutes(t, 8)
	src.setRib(routes...)
	for _, r := range routes[:3] {
		src.emit("custom-behavior", r)
	}
	waitFor(t, "the strict input failure", func() bool { return recoveryFailures(p) == 1 })
	waitDelivered(t, m, "custom-behavior")
	ops.resetLists()
	for _, r := range routes[3:] {
		src.emit("custom-behavior", r)
	}
	waitDelivered(t, m, "custom-behavior")
	if n := ops.lists(); n != 0 {
		t.Fatalf("%d map reads for %d events of an input already cleaned up", n, len(routes)-3)
	}
	if _, _, pending := p.ops.InputState(); pending {
		t.Fatal("cleanup left pending")
	}
}

// replayListings fails the input of a plugin with max_paths 2 on a rib of n
// routes, replays it once, and returns the headend map reads of the replay,
// which fails again on its third path.
func replayListings(t *testing.T, n int) int {
	t.Helper()
	m, src, ops, p, _ := recoveryManager(t, time.Hour, time.Hour)
	routes := resyncRoutes(t, n)
	src.setRib(routes...)
	for _, r := range routes[:3] {
		src.emit("custom-behavior", r)
	}
	waitFor(t, "the strict input failure", func() bool { return recoveryFailures(p) == 1 })
	waitDelivered(t, m, "custom-behavior")
	ops.resetLists()
	m.mu.Lock()
	p.ops.mu.Lock()
	p.ops.recovery.at = time.Now()
	p.ops.mu.Unlock()
	m.armInputRecoveryLocked(p)
	m.mu.Unlock()
	waitFor(t, "the replay that fails again", func() bool { return recoveryFailures(p) == 2 })
	waitDelivered(t, m, "custom-behavior")
	return ops.lists()
}

// A replay that fails again reads the maps for one cleanup, however many
// of its batches fail after it: the reads under the apply lock all plugins
// share do not grow with the rib.
func TestFailingReplayCleanupDoesNotGrowWithTheRib(t *testing.T) {
	few, many := replayListings(t, 8), replayListings(t, 64)
	if few == 0 {
		t.Fatal("the replay that failed again did not clean up")
	}
	if many != few {
		t.Fatalf("%d map reads for a replay of 8 routes, %d for 64; want the same", few, many)
	}
}
