package wasm

import (
	"context"
	"errors"
	"testing"
	"time"
)

func doneWithin(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// A budget ends after its timeout of running time. A pause stops that time,
// and once resumed the budget ends after what remained of it; the parent's
// end ends it too.
func TestCallBudgetCountsOnlyRunningTime(t *testing.T) {
	ctx, cancel := NewCallBudget(context.Background(), 50*time.Millisecond)
	defer cancel()
	if !doneWithin(ctx, 5*time.Second) || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("budget did not run out: %v", ctx.Err())
	}

	ctx, cancel = NewCallBudget(context.Background(), 100*time.Millisecond)
	defer cancel()
	resume := PauseBudget(ctx)
	inner := PauseBudget(ctx)
	if doneWithin(ctx, 300*time.Millisecond) {
		t.Fatalf("a paused budget ran out: %v", ctx.Err())
	}
	inner()
	if doneWithin(ctx, 200*time.Millisecond) {
		t.Fatal("a budget still paused once ran out")
	}
	began := time.Now()
	resume()
	resume() // a second resume of one pause does nothing
	if !doneWithin(ctx, 5*time.Second) || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("a resumed budget did not run out: %v", ctx.Err())
	}
	if waited := time.Since(began); waited > 5*time.Second {
		t.Fatalf("a resumed budget took %s", waited)
	}

	parent, stop := context.WithCancel(context.Background())
	ctx, cancel = NewCallBudget(parent, time.Hour)
	defer cancel()
	stop()
	if !doneWithin(ctx, 5*time.Second) || !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("budget outlived its parent: %v", ctx.Err())
	}
	if resume := PauseBudget(context.Background()); resume == nil || !resume() {
		t.Fatal("PauseBudget without a budget did not report it running")
	}
}

// resume reports whether the budget still runs: it does after a pause
// that left time, and not after one the parent ended during, one taken
// once the budget ended, or one whose timer came due just before it.
func TestResumeReportsTheBudgetEnded(t *testing.T) {
	ctx, cancel := NewCallBudget(context.Background(), time.Hour)
	defer cancel()
	if !PauseBudget(ctx)() {
		t.Fatal("a budget with time left was reported ended")
	}

	parent, stop := context.WithCancel(context.Background())
	ctx, cancel = NewCallBudget(parent, time.Hour)
	defer cancel()
	resume := PauseBudget(ctx)
	stop()
	if resume() {
		t.Fatal("a budget whose parent ended during the pause was reported running")
	}
	if PauseBudget(ctx)() {
		t.Fatal("a pause taken after the budget ended was reported running")
	}

	ctx, cancel = NewCallBudget(context.Background(), time.Hour)
	defer cancel()
	b := ctx.(*callBudget)
	resume = PauseBudget(ctx)
	// As if the timer had come due just before the pause and its callback
	// had not run yet: the pause stopped it with nothing left.
	b.mu.Lock()
	b.remaining = 0
	b.mu.Unlock()
	if resume() {
		t.Fatal("a budget with nothing left at the resume was reported running")
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("a budget with nothing left at the resume: %v, want DeadlineExceeded", ctx.Err())
	}
}

// waitingOps is recordingOps whose commit first waits for wait, pausing the
// budget when pauses is set, as the manager does while another plugin's
// reconcile holds the lock it needs.
type waitingOps struct {
	recordingOps
	wait   time.Duration
	pauses bool
}

func (w *waitingOps) ApplyCommitPausing(gen uint64, pause func() func() bool) error {
	resume := func() bool { return true }
	if w.pauses {
		resume = pause()
	}
	time.Sleep(w.wait)
	if !resume() {
		return errors.New("the budget ended during the wait")
	}
	return w.ApplyCommit(gen)
}

// A commit that waits for others does not spend the guest's budget on the
// wait: the call returns normally. A commit whose time counts still ends
// the call as a timeout.
func TestCommitWaitIsLeftOutOfTheCallBudget(t *testing.T) {
	for _, pauses := range []bool{true, false} {
		ops := &waitingOps{wait: 300 * time.Millisecond, pauses: pauses}
		inst := mustInstantiate(t, "apply", Config{Ops: ops, Limits: Limits{CallTimeout: 100 * time.Millisecond}})
		_, err := inst.HandleEvents(context.Background(), []byte("x"))
		_, _, commits, _ := ops.snapshot()
		if len(commits) != 1 {
			t.Fatalf("pauses=%v: commits %v, want one", pauses, commits)
		}
		if pauses && err != nil {
			t.Fatalf("a call whose commit waited for others failed: %v", err)
		}
		if !pauses && !errors.Is(err, ErrCallTimeout) {
			t.Fatalf("a call whose commit took its budget returned %v, want ErrCallTimeout", err)
		}
	}
}

// A guest that sleeps until its budget ran out and then commits does not
// reach the data plane, and its call is a timeout whichever of the guest's
// return and the module's close comes first.
func TestCommitAfterTheBudgetRanOutIsRefused(t *testing.T) {
	// The close races the guest's return, so one run may not see the late
	// commit: before the fix, about two runs in three of this loop applied
	// it and returned success.
	for range 20 {
		ops := &recordingOps{}
		inst := mustInstantiate(t, "sleepcommit", Config{Ops: ops})
		// A short budget for this call only: instantiation under it could
		// run out on a loaded runner before the late commit is reached.
		inst.limits.CallTimeout = 5 * time.Millisecond
		_, err := inst.HandleEvents(context.Background(), []byte("x"))
		_, _, commits, _ := ops.snapshot()
		if len(commits) != 0 {
			t.Fatalf("a commit after the budget ran out applied: commits %v", commits)
		}
		if !errors.Is(err, ErrCallTimeout) {
			t.Fatalf("a call that committed after its budget returned %v, want ErrCallTimeout", err)
		}
	}
}

// A call that returned normally after its budget ended failed, as a
// timeout: wazero may not have closed the module yet when the guest
// returns. One that returned in time did not.
func TestACallThatReturnsAfterItsBudgetIsATimeout(t *testing.T) {
	ended, cancel := NewCallBudget(context.Background(), time.Millisecond)
	defer cancel()
	<-ended.Done()
	if !callFailed(ended, nil) {
		t.Fatal("a call that returned after its budget ended did not fail")
	}
	inst := &Instance{limits: Limits{CallTimeout: time.Millisecond}}
	if err := inst.classify(ended, nil); !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("classify = %v, want ErrCallTimeout", err)
	}
	live, cancelLive := NewCallBudget(context.Background(), time.Hour)
	defer cancelLive()
	if callFailed(live, nil) {
		t.Fatal("a call that returned in time failed")
	}
}
