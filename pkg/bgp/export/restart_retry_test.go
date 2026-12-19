package export

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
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
	if calls() != n {
		t.Errorf("swept %d times after Stop returned (%d before)", calls(), n)
	}
	s.Pending(1)
	time.Sleep(20 * time.Millisecond)
	if calls() != n {
		t.Errorf("Pending after Stop scheduled a sweep")
	}
	var nilRetrier *SweepRetrier
	nilRetrier.Pending(1)
	nilRetrier.Stop()
}

// Stop returns only once a retry already running has finished.
func TestSweepRetrierStopWaitsForARunningRetry(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s := NewSweepRetrier(func() (int, int) {
		once.Do(func() { close(started) })
		<-release
		return 0, 1
	}, zap.NewNop())
	s.first = time.Millisecond
	s.Pending(1)
	<-started
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a retry was running")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the retry finished")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		t.Error("a retry was scheduled after Stop")
	}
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

// A pending SID that this run wrote again at its address (same action and
// device, another aux index: its locator was force-deleted and added again,
// and the function minted anew) is this run's now: the retry leaves it.
func TestRetainedSweepPendingWrittenAgainIsLeft(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	ops := &failingDeletes{inventorySidOps: inv, fail: map[string]bool{"fd00:1:1:12::/128": true}}
	r := RetainSIDs(ops, e.locators, nil, mapResolver{"vrf1": 10}, zap.NewNop())
	r.Sweep()
	before := inv.entries["fd00:1:1:12::/128"]
	inv.add("fd00:1:1:12::/128", before.Action, 99, bpf.OwnerBuiltin) // same device, new aux index
	ops.fail = nil
	if n := r.Sweep(); n != 0 || r.Pending() != 0 {
		t.Errorf("removed %d, pending %d; want the entry written again left alone", n, r.Pending())
	}
	if slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Error("removed the entry this run wrote again")
	}
}

// A pending orphan whose function this run allocated stays pending while
// the holder has not written the address; if the holder gives the function
// back (its install failed), a later pass removes the earlier entry.
func TestRetainedSweepPendingOrphanOutlivesAFailedInstall(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	inv.add("fd00:9:9:10::/128", endpointActionDT4, 10, bpf.OwnerBuiltin) // no locator: an orphan
	ops := &failingDeletes{inventorySidOps: inv, fail: map[string]bool{"fd00:9:9:10::/128": true}}
	r := RetainSIDs(ops, e.locators, nil, mapResolver{"vrf1": 10}, zap.NewNop())
	r.Sweep()
	if err := e.locators.Add(&locator.Locator{
		Name: "LOC9", Prefix: netip.MustParsePrefix("fd00:9:9::/48"), BlockLen: 32, NodeLen: 16,
		FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic,
		FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatal(err)
	}
	sid, _, err := e.locators.AllocateSID("LOC9", nil)
	if err != nil || sid != netip.MustParseAddr("fd00:9:9:10::") {
		t.Fatalf("AllocateSID = %v, %v", sid, err)
	}
	ops.fail = nil
	if n := r.Sweep(); n != 0 || r.Pending() != 1 {
		t.Fatalf("removed %d, pending %d; want it kept pending while allocated", n, r.Pending())
	}
	e.locators.ReleaseSID(sid) // the holder's install failed
	if n := r.Sweep(); n != 1 || r.Pending() != 0 {
		t.Errorf("removed %d, pending %d; want the earlier entry removed", n, r.Pending())
	}
}

// partialDeletes is inventorySidOps whose DeleteSidFunction removes the
// entries in partial and then fails, as a delete whose owner-row cleanup
// fails does.
type partialDeletes struct {
	*inventorySidOps
	partial map[string]bool
}

func (f *partialDeletes) DeleteSidFunction(p string, o bpf.OwnerTag) error {
	if f.partial[p] {
		delete(f.entries, p)
		return errors.New("delete owner row failed")
	}
	return f.inventorySidOps.DeleteSidFunction(p, o)
}

// A delete that failed after removing the entry ends the removal at once:
// a later write at the address by this run (which may get the freed aux
// index back) is never taken for the earlier entry.
func TestRetainedSweepPartialDeleteCountsAsRemoved(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	ops := &partialDeletes{inventorySidOps: inv, partial: map[string]bool{"fd00:1:1:12::/128": true}}
	r := RetainSIDs(ops, e.locators, nil, mapResolver{"vrf1": 10}, zap.NewNop())
	removed := r.Sweep()
	if removed != 3 || r.Pending() != 0 {
		t.Fatalf("removed %d, pending %d; want the partly deleted SID counted as removed", removed, r.Pending())
	}
	fn := uint32(0x12)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Fatalf("the removed SID's function was not released: %v", err)
	}
	// This run writes the address again; nothing is pending to delete it.
	inv.entries["fd00:1:1:12::/128"] = &bpf.SidFunctionEntry{Action: endpointActionDT4, AuxIndex: 3}
	ops.partial = nil
	if n := r.Sweep(); n != 0 || slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Errorf("a later sweep removed %d (deleted %v)", n, inv.deleted)
	}
}

// The same for the stale exporter SIDs of InstalledSIDs.
func TestSweepStalePartialDeleteCountsAsRemoved(t *testing.T) {
	f := newInstalledFake()
	f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin
	m := installedLocators(t)
	s := MarkInstalledSIDs(&partialInstalled{installedFake: f}, m, zap.NewNop())
	if n := s.SweepStale(); n != 1 || s.Pending() != 0 {
		t.Errorf("removed %d, pending %d; want the partly deleted SID counted as removed", n, s.Pending())
	}
}

// partialInstalled is installedFake whose delete removes the entry and then
// fails.
type partialInstalled struct{ *installedFake }

func (f *partialInstalled) DeleteSidFunction(p string, _ bpf.OwnerTag) error {
	delete(f.owners, p)
	return errors.New("delete owner row failed")
}
