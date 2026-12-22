package main

import (
	"os"
	"strings"
	"testing"
)

// The watchers write maps when their context ends, so a start that fails
// cancels it before vin.Close closes the maps. Deferred calls run last to
// first: the cancel is deferred after the close, and before the watchers start.
func TestWatchersCancelledBeforeMapsClose(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, run, ok := strings.Cut(string(body), "\nfunc run(")
	if !ok {
		t.Fatal("run not found in main.go")
	}
	_, afterClose, ok := strings.Cut(run, "vin.Close()")
	if !ok {
		t.Fatal("run does not close the data plane")
	}
	beforeWatchers, _, ok := strings.Cut(afterClose, "startDaemonWatchers(watchCtx,")
	if !ok {
		t.Fatal("run does not start the watchers after deferring the close")
	}
	if !strings.Contains(beforeWatchers, "\n\tdefer endWatchers()\n") {
		t.Error("run does not defer endWatchers() between the deferred vin.Close() and the watchers' start")
	}
}

// The daemon runs the aux index release: without it the old aux index of
// an in-place change, and a release that failed, would wait for the next
// start, and a VrfDelete would be refused until then.
func TestDaemonWatchersStartTheAuxRelease(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, watchers, ok := strings.Cut(string(body), "\nfunc startDaemonWatchers(")
	if !ok {
		t.Fatal("startDaemonWatchers not found in main.go")
	}
	watchers, _, _ = strings.Cut(watchers, "\n}\n")
	if !strings.Contains(watchers, "\n\tvin.StartAuxRelease(ctx)\n") {
		t.Error("startDaemonWatchers does not call vin.StartAuxRelease(ctx)")
	}
}
