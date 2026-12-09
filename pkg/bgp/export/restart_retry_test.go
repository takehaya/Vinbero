package export

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// failingDeletes is inventorySidOps whose DeleteSidFunction fails for the
// prefixes in fail.
type failingDeletes struct {
	*inventorySidOps
	fail map[string]bool
}

func (f *failingDeletes) DeleteSidFunction(p string, o bpf.OwnerTag) error {
	if f.fail[p] {
		return errors.New("delete failed")
	}
	return f.inventorySidOps.DeleteSidFunction(p, o)
}

// A kept SID whose delete fails at the sweep stays pending, and a later
// sweep removes it; until then its function stays in use.
func TestRetainedSweepRetriesAFailedDelete(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	ops := &failingDeletes{inventorySidOps: inv, fail: map[string]bool{"fd00:1:1:12::/128": true}}
	r := RetainSIDs(ops, e.locators, nil, mapResolver{"vrf1": 10}, zap.NewNop())
	r.Sweep()
	if slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Fatal("the failing delete went through")
	}
	fn := uint32(0x12)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
		t.Fatal("the function of a SID still installed was released")
	}
	ops.fail = nil
	if n := r.Sweep(); n != 1 {
		t.Errorf("the second sweep removed %d, want the pending SID", n)
	}
	if !slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Errorf("deleted %v, want the pending SID", inv.deleted)
	}
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Errorf("the removed SID's function was not released: %v", err)
	}
}

// fastRetrier is a SweepRetrier on short delays, over a sweep that leaves
// pending SIDs for its first failures calls.
func fastRetrier(failures int) (*SweepRetrier, func() int) {
	var mu sync.Mutex
	calls := 0
	s := NewSweepRetrier(func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls <= failures {
			return 0, 1
		}
		return 1, 0
	}, zap.NewNop())
	s.first, s.max = time.Millisecond, 4*time.Millisecond
	return s, func() int { mu.Lock(); defer mu.Unlock(); return calls }
}

// The retrier sweeps again, with backoff, until nothing is pending, and
// then stops.
func TestSweepRetrierRetriesUntilNonePending(t *testing.T) {
	s, calls := fastRetrier(3)
	s.Pending(1)
	deadline := time.Now().Add(5 * time.Second)
	for calls() < 4 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls() != 4 {
		t.Fatalf("swept %d times, want 4", calls())
	}
	time.Sleep(20 * time.Millisecond)
	if calls() != 4 {
		t.Errorf("swept %d times after none was pending, want 4", calls())
	}
	s.mu.Lock()
	delay, timer := s.delay, s.timer
	s.mu.Unlock()
	if delay != 4*time.Millisecond || timer != nil {
		t.Errorf("delay %v timer %v, want the capped delay and no timer", delay, timer)
	}
}

// Stop ends the retries, and a later Pending schedules none.
func TestSweepRetrierStop(t *testing.T) {
	s, calls := fastRetrier(1 << 30)
	s.Pending(1)
	deadline := time.Now().Add(5 * time.Second)
	for calls() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	s.Stop()
	n := calls()
	time.Sleep(20 * time.Millisecond)
	if calls() > n+1 { // a retry already running when Stop came may finish
		t.Errorf("swept %d times after Stop (%d before)", calls(), n)
	}
	s.Pending(1)
	time.Sleep(20 * time.Millisecond)
	if calls() > n+1 {
		t.Errorf("Pending after Stop scheduled a sweep")
	}
	var nilRetrier *SweepRetrier
	nilRetrier.Pending(1)
	nilRetrier.Stop()
}

// Nothing pending schedules nothing.
func TestSweepRetrierNothingPending(t *testing.T) {
	s, calls := fastRetrier(0)
	s.Pending(0)
	time.Sleep(10 * time.Millisecond)
	if calls() != 0 {
		t.Errorf("swept %d times with nothing pending", calls())
	}
}

// Pending counts the failed SIDs of both kinds, and an orphan whose delete
// failed is tried again as well.
func TestRetainedSweepPendingOrphan(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	inv.add("fd00:9:9:10::/128", endpointActionDT4, 10, bpf.OwnerBuiltin) // no locator: an orphan
	ops := &failingDeletes{inventorySidOps: inv, fail: map[string]bool{
		"fd00:9:9:10::/128": true, "fd00:1:1:12::/128": true,
	}}
	r := RetainSIDs(ops, e.locators, nil, mapResolver{"vrf1": 10}, zap.NewNop())
	r.Sweep()
	if p := r.Pending(); p != 2 {
		t.Fatalf("Pending = %d, want 2", p)
	}
	ops.fail = nil
	if n := r.Sweep(); n != 2 || r.Pending() != 0 {
		t.Errorf("second sweep removed %d, pending %d; want 2 and 0", n, r.Pending())
	}
}

// A pending SID whose entry another VRF holds by the next try is left alone
// and no longer pending.
func TestRetainedSweepPendingRewrittenIsDropped(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	ops := &failingDeletes{inventorySidOps: inv, fail: map[string]bool{"fd00:1:1:12::/128": true}}
	r := RetainSIDs(ops, e.locators, nil, mapResolver{"vrf1": 10}, zap.NewNop())
	r.Sweep()
	inv.add("fd00:1:1:12::/128", endpointActionDT4, 20, bpf.OwnerBuiltin) // another VRF's now
	ops.fail = nil
	if n := r.Sweep(); n != 0 || r.Pending() != 0 {
		t.Errorf("removed %d, pending %d; want the rewritten SID left alone", n, r.Pending())
	}
	if slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Error("removed the SID another VRF holds")
	}
}
