package cni

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func shortSweep(t *testing.T, budget, ask time.Duration) {
	t.Helper()
	oldBudget, oldAsk := sweepBudget, sweepAsk
	sweepBudget, sweepAsk = budget, ask
	t.Cleanup(func() { sweepBudget, sweepAsk = oldBudget, oldAsk })
}

// addGone adds n attachments whose pods, and with them their veths, go.
func addGone(t *testing.T, p *Plugin, r *recorder, mode string, n int) {
	t.Helper()
	for i := range n {
		args := testArgs(fmt.Sprintf("gone-%s-%d", mode, i), "tenant-a", 100, "")
		if mode == ModeL2 {
			args = testArgsL2(args.ContainerID, "")
		}
		if _, err := p.Add(args); err != nil {
			t.Fatal(err)
		}
		host, _ := vethNames(args.ContainerID, args.IfName)
		delete(r.links, host)
	}
}

func goneLeft(t *testing.T, dir, mode string) int {
	t.Helper()
	recs, err := (&Store{Dir: dir}).List()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range recs {
		if strings.HasPrefix(a.ContainerID, "gone-"+mode) {
			n++
		}
	}
	return n
}

// After a node restart there can be a record for every pod that ran on it.
// The ADD that sweeps them still returns soon, and the next sweeps undo the
// rest.
func TestSweepEndsWithItsBudget(t *testing.T) {
	sweepEvery(t, time.Hour)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	const n = 20
	addGone(t, p, r, ModeL3, n)
	shortSweep(t, 250*time.Millisecond, time.Second)
	sweepInterval = 0
	r.slow = map[string]time.Duration{"ipam-del": 50 * time.Millisecond}

	start := time.Now()
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > n*50*time.Millisecond/2 {
		t.Errorf("ADD took %v behind the sweep of %d records", took, n)
	}
	left := goneLeft(t, dir, ModeL3)
	if left == 0 || left == n {
		t.Errorf("%d of %d records left, want some undone and some left", left, n)
	}
	for i := 0; i < n && goneLeft(t, dir, ModeL3) > 0; i++ {
		if err := p.Check(testArgs("new", "tenant-a", 100, "")); err != nil {
			t.Fatal(err)
		}
		_ = p.Del(testArgs("none", "tenant-a", 100, ""))
	}
	if left := goneLeft(t, dir, ModeL3); left != 0 {
		t.Errorf("%d records left after more sweeps", left)
	}
}

// hungIPAM answers no DEL of a gone pod until its context ends.
type hungIPAM struct {
	fakeIPAM
	hung *atomic.Int32
}

func (f hungIPAM) Del(ctx context.Context, typ string, conf []byte, o Owner) error {
	if !strings.HasPrefix(o.ContainerID, "gone") {
		return f.fakeIPAM.Del(ctx, typ, conf, o)
	}
	f.hung.Add(1)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Second):
		return nil
	}
}

// The budget reaches the IPAM plugin: one that hangs ends with the sweep,
// and the record stays.
func TestSweepEndsAHungIPAMDel(t *testing.T) {
	sweepEvery(t, time.Hour)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	var hung atomic.Int32
	p.IPAM = hungIPAM{fakeIPAM{r: r, ip: "10.100.1.5/24"}, &hung}
	addGone(t, p, r, ModeL3, 3)
	shortSweep(t, 200*time.Millisecond, time.Second)
	sweepInterval = 0
	start := time.Now()
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("ADD took %v behind a hung IPAM DEL", took)
	}
	if left := goneLeft(t, dir, ModeL3); left != 3 {
		t.Errorf("%d of 3 records left", left)
	}
	if hung.Load() != 1 {
		t.Errorf("%d IPAM DELs hung, want the one that used up the time", hung.Load())
	}
	if hasMarker(dir) {
		t.Error("a hung IPAM DEL was recorded as a vinberod outage")
	}

	// Nor does an RPC that the sweep's end cuts off say anything about
	// vinberod.
	sweepBudget, sweepAsk = 100*time.Millisecond, 10*time.Second
	r.hangFor = 10 * time.Second
	r.hangOnly = map[string]bool{"device-detach": true, "ac-remove": true}
	if _, err := p.Add(testArgs("new2", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if r.hangs != 1 {
		t.Errorf("%d RPCs hung, want one", r.hangs)
	}
	if hasMarker(dir) {
		t.Error("the sweep's own deadline was recorded as a vinberod outage")
	}
}

// Against a hung vinberod a sweep waits for it once. The L3 records are
// undone without it; the L2 ones wait for a later sweep.
func TestSweepAsksAHungDaemonOnce(t *testing.T) {
	sweepEvery(t, time.Hour)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	const n = 6
	addGone(t, p, r, ModeL3, n)
	addGone(t, p, r, ModeL2, n)
	shortSweep(t, 10*time.Second, 200*time.Millisecond)
	sweepInterval = 0
	r.hangFor = 10 * time.Second
	r.hangOnly = map[string]bool{"device-detach": true, "ac-remove": true}

	// Also when the records cannot be finished for another reason.
	r.fail = "ipam-del"
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if r.hangs != 1 {
		t.Errorf("the sweep asked a hung vinberod %d times with IPAM DEL failing, want once", r.hangs)
	}

	r.fail, r.hangs = "", 0
	start := time.Now()
	if _, err := p.Add(testArgs("new2", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); r.hangs != 1 || took > 5*sweepAsk {
		t.Errorf("the sweep asked a hung vinberod %d times, want once; ADD took %v", r.hangs, took)
	}
	if left := goneLeft(t, dir, ModeL3); left != 0 {
		t.Errorf("%d of %d L3 records left", left, n)
	}
	if left := goneLeft(t, dir, ModeL2); left != n {
		t.Errorf("%d of %d L2 records left, want all", left, n)
	}

	r.hangFor, r.ipamDels = 0, nil
	if _, err := p.Add(testArgs("new3", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if left := goneLeft(t, dir, ModeL2); left != 0 {
		t.Errorf("%d L2 records left once vinberod answers", left)
	}
	if !slices.ContainsFunc(r.ipamDels, func(o Owner) bool { return strings.HasPrefix(o.ContainerID, "gone-l2") }) {
		t.Error("no L2 lease released")
	}
}

// recoveringIPAM ends the outage during the first IPAM DEL, as another
// command that vinberod answered does.
type recoveringIPAM struct {
	fakeIPAM
	dir  string
	once *sync.Once
}

func (f recoveringIPAM) Del(ctx context.Context, typ string, conf []byte, o Owner) error {
	f.once.Do(func() { _ = os.Remove(filepath.Join(f.dir, unreachableMarker)) })
	return f.fakeIPAM.Del(ctx, typ, conf, o)
}

// The records a sweep undoes without asking vinberod say nothing about an
// outage that ended meanwhile.
func TestSweepDoesNotRenewAnOutageItDidNotSee(t *testing.T) {
	sweepEvery(t, time.Hour)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	p.IPAM = recoveringIPAM{fakeIPAM{r: r, ip: "10.100.1.5/24"}, dir, &sync.Once{}}
	addGone(t, p, r, ModeL3, 3)
	shortSweep(t, 10*time.Second, 50*time.Millisecond)
	sweepInterval = 0
	r.hangFor = 10 * time.Second
	r.hangOnly = map[string]bool{"device-detach": true, "ac-remove": true}
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if left := goneLeft(t, dir, ModeL3); left != 0 {
		t.Errorf("%d records left", left)
	}
	if hasMarker(dir) {
		t.Error("the sweep recorded an outage again without asking vinberod")
	}
}

// Markers another command holds do not keep a command from its result.
func TestSweepDoesNotWaitLongForTheMarkers(t *testing.T) {
	old := markerWait
	markerWait = 50 * time.Millisecond
	t.Cleanup(func() { markerWait = old })
	sweepEvery(t, 0)
	p, _, dir := newTestPlugin(t, "10.100.1.5/24")
	s := &Store{Dir: dir}
	f, err := s.flockFile(context.Background(), markerLockFile, unix.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	start := time.Now()
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("ADD waited %v for the marker lock", took)
	}
}
