package main

import (
	"os"
	"strings"
	"testing"
)

// run takes the lock on the state file and the pin directory before the
// first thing that reads or changes them: whether pinned state exists, and
// NewVinbero, which detaches the links an earlier run left and loads the
// pinned maps the boot purge then edits. run is one long sequence, so the
// order is checked in its source.
func TestRunLocksTheInstanceFirst(t *testing.T) {
	inOrder(t, runSource(t), "vinbero.LockInstance(cfg, lg)", "defer lock.Release()", "bpf.PinnedStateExists(cfg)", "vinbero.NewVinbero(cfg, lg)")
}

// With pin_maps off, run removes the control maps an earlier run left
// pinned, and only once its start is complete: the RPC server listens.
func TestRunRemovesStalePinsOnceStarted(t *testing.T) {
	inOrder(t, runSource(t), "vinbero.NewVinbero(cfg, lg)", "srv.StartAsync()", "vin.RemoveStaleControlPins()", "<-ctx.Done()")
}

// runSource is the source of run in main.go.
func runSource(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)
	start := strings.Index(src, "\nfunc run(")
	if start < 0 {
		t.Fatal("run not found in main.go")
	}
	end := strings.Index(src[start+1:], "\nfunc ")
	if end < 0 {
		t.Fatal("end of run not found in main.go")
	}
	return src[start : start+1+end]
}

// inOrder fails unless run makes each call, in the order given.
func inOrder(t *testing.T, run string, order ...string) {
	t.Helper()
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
