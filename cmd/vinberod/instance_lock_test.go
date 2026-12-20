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
	run := src[start : start+1+end]
	order := []string{"vinbero.LockInstance(cfg, lg)", "defer lock.Release()", "bpf.PinnedStateExists(cfg)", "vinbero.NewVinbero(cfg, lg)"}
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
