//go:build bench

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// fakeSource is a fakeReader that the watcher can close.
type fakeSource struct{ *fakeReader }

func (fakeSource) readMethod() string { return "fake" }
func (fakeSource) Close() error       { return nil }

// fakeDaemons hands out targets for fake vinberod processes: each pid has
// its tables, an exit flag, and a number of opens that fail first, as for
// a successor whose maps do not exist yet.
type fakeDaemons struct {
	tables   map[int]*fakeReader
	gone     map[int]*atomic.Bool
	failures map[int]int
	opens    atomic.Int32
}

func (d *fakeDaemons) open(pid int) (*target, error) {
	d.opens.Add(1)
	if d.failures[pid] > 0 {
		d.failures[pid]--
		return nil, errors.New("maps not found")
	}
	r, ok := d.tables[pid]
	if !ok {
		return nil, errors.New("no such process")
	}
	gone := d.gone[pid]
	return &target{pid: pid, reader: fakeSource{r}, exited: func() (bool, error) { return gone.Load(), nil }, release: func() {}}, nil
}

func newFollowWatcher(t *testing.T, d *fakeDaemons, cfg watchConfig) (*watcher, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	w := &watcher{cfg: cfg, open: d.open, tracker: newTracker()}
	w.log = bufio.NewWriter(&buf)
	w.enc = json.NewEncoder(w.log)
	cur, err := w.open(cfg.pid)
	if err != nil {
		t.Fatal(err)
	}
	w.cur = cur
	return w, &buf
}

func logRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

func TestFollowGoesOnWithTheSuccessor(t *testing.T) {
	kept, lost := v4key(t, 0, "10.1.0.1/32"), v4key(t, 0, "10.1.0.2/32")
	e := encap(t, "fd00:100::", "fd00:a::100")
	d := &fakeDaemons{
		tables: map[int]*fakeReader{
			100: {v4: map[bpf.HeadendV4Key]bpf.HeadendEntry{kept: e, lost: e}},
			200: {v4: map[bpf.HeadendV4Key]bpf.HeadendEntry{kept: e}},
		},
		gone:     map[int]*atomic.Bool{100: {}, 200: {}},
		failures: map[int]int{200: 2},
	}
	dir := t.TempDir()
	pidFile, stop := filepath.Join(dir, "vinberod.pid"), filepath.Join(dir, "stop")
	if err := os.WriteFile(pidFile, []byte("100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, buf := newFollowWatcher(t, d, watchConfig{pid: 100, interval: time.Millisecond, follow: pidFile,
		followTimeout: 5 * time.Second, stopFile: stop, matchTimeout: time.Second})
	done := make(chan error, 1)
	go func() { done <- w.run(context.Background()) }()

	time.Sleep(20 * time.Millisecond)
	d.gone[100].Store(true)
	time.Sleep(30 * time.Millisecond) // the old PID in the file must be ignored
	if got := d.opens.Load(); got != 1 {
		t.Fatalf("the exited daemon's own PID must not be reopened: %d opens", got)
	}
	if err := os.WriteFile(pidFile, []byte("200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for d.opens.Load() < 4 {
		if time.Now().After(deadline) {
			t.Fatal("successor not opened")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(stop, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := w.flush(); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	var reopen, del map[string]any
	for _, r := range logRecords(t, buf) {
		kinds[r["kind"].(string)]++
		switch r["kind"] {
		case "reopen":
			reopen = r
		case "del":
			del = r
		}
	}
	if kinds["start"] != 1 || kinds["exit"] != 1 || kinds["reopen"] != 1 || kinds["set"] != 2 || kinds["del"] != 1 {
		t.Fatalf("log records: %v", kinds)
	}
	if reopen["pid"] != float64(200) || reopen["previous_pid"] != float64(100) || reopen["attempts"] != float64(3) || reopen["gap_ns"].(float64) <= 0 {
		t.Fatalf("reopen record: %v", reopen)
	}
	if key, _ := del["key"].(map[string]any); key == nil || key["prefix"] != "10.1.0.2/32" {
		t.Fatalf("the entry the successor lacks must be logged as removed: %v", del)
	}
	if w.cur == nil || w.cur.pid != 200 || w.readMethod() != "fake" {
		t.Fatalf("the watcher must end on the successor: %+v", w.cur)
	}
}

func TestFollowGivesUpWithoutASuccessor(t *testing.T) {
	d := &fakeDaemons{
		tables: map[int]*fakeReader{100: {}},
		gone:   map[int]*atomic.Bool{100: {}},
	}
	d.gone[100].Store(true)
	w, _ := newFollowWatcher(t, d, watchConfig{pid: 100, interval: time.Millisecond,
		follow: filepath.Join(t.TempDir(), "absent.pid"), followTimeout: 50 * time.Millisecond, matchTimeout: time.Second})
	err := w.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no successor of vinberod 100") {
		t.Fatalf("want a timeout, got %v", err)
	}
	if w.readMethod() != "fake" {
		t.Fatalf("the read method must survive the exit: %q", w.readMethod())
	}
}

func TestExitEndsTheRunWithoutFollow(t *testing.T) {
	d := &fakeDaemons{
		tables: map[int]*fakeReader{100: {}},
		gone:   map[int]*atomic.Bool{100: {}},
	}
	d.gone[100].Store(true)
	w, _ := newFollowWatcher(t, d, watchConfig{pid: 100, interval: time.Millisecond, matchTimeout: time.Second})
	if err := w.run(context.Background()); err == nil || !strings.Contains(err.Error(), "vinberod 100 exited") {
		t.Fatalf("want the exit error, got %v", err)
	}
}

func TestReadPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pid")
	for _, bad := range []string{"", "0", "-3", "12x"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPID(path); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
	if err := os.WriteFile(path, []byte(" 4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pid, err := readPID(path); err != nil || pid != 4242 {
		t.Fatalf("pid %d err %v", pid, err)
	}
}
