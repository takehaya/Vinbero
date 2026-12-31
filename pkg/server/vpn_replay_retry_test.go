package server

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// scriptedTracked counts tracked-only passes and returns scripted errors, then
// nil.
type scriptedTracked struct {
	calls atomic.Int32
	errs  chan error
	seen  chan struct{}
}

func newScriptedTracked() *scriptedTracked {
	return &scriptedTracked{errs: make(chan error, 16), seen: make(chan struct{}, 16)}
}

func (f *scriptedTracked) run() error {
	f.calls.Add(1)
	f.seen <- struct{}{}
	select {
	case err := <-f.errs:
		return err
	default:
		return nil
	}
}

func waitTracked(t *testing.T, f *scriptedTracked) {
	t.Helper()
	select {
	case <-f.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("tracked pass did not run")
	}
}

func newRetryTestReplayer(f *fakeVPNReplay, tr *scriptedTracked, logger *zap.Logger) *vpnReplayer {
	var replay func([]bgp.Family) error
	if f != nil {
		replay = f.replay
	}
	r := newVPNReplayer(replay, tr.run, logger)
	r.retryMin, r.retryMax = time.Millisecond, 2*time.Millisecond
	return r
}

// A new request runs at once, even while an earlier failure waits out a
// long backoff: the backoff only spaces retries.
func TestVPNReplayerRequestSkipsBackoff(t *testing.T) {
	f := &fakeVPNReplay{errs: []error{errors.New("list failed")}, seen: make(chan struct{}, 8)}
	r := newRetryTestReplayer(f, newScriptedTracked(), nil)
	r.retryMin, r.retryMax = time.Hour, time.Hour
	r.request([]bgp.Family{bgp.FamilyEVPN})
	waitReplay(t, f) // fails; the retry waits an hour
	r.request([]bgp.Family{bgp.FamilyVPNv4})
	waitReplay(t, f) // must not wait for the hour
	calls := f.snapshot()
	want := []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}
	slices.Sort(want)
	if len(calls) != 2 || !slices.Equal(calls[1], want) {
		t.Errorf("calls = %v, want the second to carry the waiting retry too: %v", calls, want)
	}
}

// A failure that does not go away is retried vpnReplayMaxRetries times and
// then given up with one error line. The next request starts a new series.
func TestVPNReplayerBoundsRetries(t *testing.T) {
	boom := errors.New("list failed")
	errs := make([]error, 0, 2*(vpnReplayMaxRetries+1))
	for range 2 * (vpnReplayMaxRetries + 1) {
		errs = append(errs, boom)
	}
	f := &fakeVPNReplay{errs: errs, seen: make(chan struct{}, 32)}
	core, logs := observer.New(zapcore.WarnLevel)
	r := newRetryTestReplayer(f, newScriptedTracked(), zap.New(core))
	r.request([]bgp.Family{bgp.FamilyVPNv4})
	for range vpnReplayMaxRetries + 1 {
		waitReplay(t, f)
	}
	waitReplayerIdle(t, r)
	if n := len(f.snapshot()); n != vpnReplayMaxRetries+1 {
		t.Errorf("replays = %d, want %d (one attempt and %d retries)", n, vpnReplayMaxRetries+1, vpnReplayMaxRetries)
	}
	// The worker stops before it logs the give-up.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if logs.FilterLevelExact(zapcore.ErrorLevel).Len() > 0 {
			break
		}
	}
	if n := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); n != 1 {
		t.Errorf("give-up errors = %d, want 1", n)
	}
	r.request([]bgp.Family{bgp.FamilyVPNv4})
	for range vpnReplayMaxRetries + 1 {
		waitReplay(t, f)
	}
	waitReplayerIdle(t, r)
	if n := len(f.snapshot()); n != 2*(vpnReplayMaxRetries+1) {
		t.Errorf("replays after a new request = %d, want a fresh series of %d more", n, vpnReplayMaxRetries+1)
	}
}

// A failed write of tracked state is retried with the tracked pass alone;
// the loc-rib is not read again for it.
func TestVPNReplayerRetriesTrackedOnly(t *testing.T) {
	f := &fakeVPNReplay{errs: []error{&apply.TrackedWriteError{VPN: 1}}, seen: make(chan struct{}, 8)}
	tr := newScriptedTracked()
	r := newRetryTestReplayer(f, tr, nil)
	r.request([]bgp.Family{bgp.FamilyVPNv4})
	waitReplay(t, f)
	waitTracked(t, tr)
	waitReplayerIdle(t, r)
	if n := len(f.snapshot()); n != 1 {
		t.Errorf("replays = %d, want 1", n)
	}
	if n := tr.calls.Load(); n != 1 {
		t.Errorf("tracked passes = %d, want 1", n)
	}
}

// A tracked-only request runs the tracked pass, retried within the same
// bound when it keeps failing.
func TestVPNReplayerTrackedRequestBounded(t *testing.T) {
	tr := newScriptedTracked()
	for range vpnReplayMaxRetries + 1 {
		tr.errs <- &apply.TrackedWriteError{MUP: 1}
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r := newRetryTestReplayer(f, tr, nil)
	r.requestTrackedAfterFailure()
	for range vpnReplayMaxRetries + 1 {
		waitTracked(t, tr)
	}
	waitReplayerIdle(t, r)
	if n := tr.calls.Load(); n != vpnReplayMaxRetries+1 {
		t.Errorf("tracked passes = %d, want %d", n, vpnReplayMaxRetries+1)
	}
	if n := len(f.snapshot()); n != 0 {
		t.Errorf("replays = %d, want none", n)
	}
}

// A write that always fails, hit again by a stream of live updates, gets one
// bounded series of passes: a failure-caused request joins the running
// series instead of restarting it, and after the series gave up such
// requests are ignored until the cool-down has passed. A request that is not
// failure-caused starts a series at any time. The storm lands at whatever
// points the scheduler gives it; TestVPNReplayerFailureAtGiveUpBounded pins
// the request to the moment a series gives up.
func TestVPNReplayerFailureStormBounded(t *testing.T) {
	var calls atomic.Int32
	tracked := func() error {
		calls.Add(1)
		return &apply.TrackedWriteError{MUP: 1}
	}
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	f := &fakeVPNReplay{seen: make(chan struct{}, 64)}
	r := newVPNReplayer(f.replay, tracked, nil)
	r.retryMin, r.retryMax = time.Millisecond, 2*time.Millisecond
	r.now = func() time.Time { return time.Unix(0, clock.Load()) }

	storm := func() {
		deadline := time.Now().Add(200 * time.Millisecond)
		for time.Now().Before(deadline) {
			r.requestTrackedAfterFailure()
			time.Sleep(50 * time.Microsecond)
		}
		waitReplayerIdle(t, r)
	}
	series := int32(vpnReplayMaxRetries + 1)
	storm()
	if n := calls.Load(); n != series {
		t.Fatalf("tracked passes during the storm = %d, want one series of %d", n, series)
	}

	// Within the cool-down a failure starts nothing.
	clock.Add(int64(vpnReplayFailureCooldown / 2))
	storm()
	if n := calls.Load(); n != series {
		t.Errorf("tracked passes within the cool-down = %d, want still %d", n, series)
	}

	// After it, one more series.
	clock.Add(int64(vpnReplayFailureCooldown))
	storm()
	if n := calls.Load(); n != 2*series {
		t.Errorf("tracked passes after the cool-down = %d, want %d", n, 2*series)
	}

	// A binding change is not failure-caused: it runs at once and clears
	// the give-up, so the next failure starts a series again.
	r.request([]bgp.Family{bgp.FamilyVPNv4})
	waitReplay(t, f)
	waitReplayerIdle(t, r)
	r.requestTrackedAfterFailure()
	waitReplayerIdle(t, r)
	if n := calls.Load(); n != 3*series {
		t.Errorf("tracked passes after a binding change = %d, want %d", n, 3*series)
	}
}

// onLog returns a logger that runs fn once, on the worker, when it logs at
// level. The worker logs after releasing its lock and before it acts on what
// it decided, so fn acts as a request arriving in between: at ErrorLevel
// right after a series gave up, at InfoLevel right after a replay succeeded
// and before the worker checks whether anything is left to do. done is
// closed after fn returns.
func onLog(level zapcore.Level, fn func()) (logger *zap.Logger, done <-chan struct{}) {
	ch := make(chan struct{})
	var once atomic.Bool
	observed, _ := observer.New(level)
	core := zapcore.RegisterHooks(observed, func(e zapcore.Entry) error {
		if e.Level == level && once.CompareAndSwap(false, true) {
			fn()
			close(ch)
		}
		return nil
	})
	return zap.New(core), ch
}

func waitClosed(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not log the line the test waits for")
	}
}

// A failure-caused request that arrives right as a series gives up is under
// the cool-down like any later one: it must not start another series.
func TestVPNReplayerFailureAtGiveUpBounded(t *testing.T) {
	var calls atomic.Int32
	tracked := func() error {
		calls.Add(1)
		return &apply.TrackedWriteError{MUP: 1}
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	var r *vpnReplayer
	logger, done := onLog(zapcore.ErrorLevel, func() { r.requestTrackedAfterFailure() })
	r = newVPNReplayer(f.replay, tracked, logger)
	r.retryMin, r.retryMax = time.Millisecond, 2*time.Millisecond

	r.requestTrackedAfterFailure()
	waitClosed(t, done)
	waitReplayerIdle(t, r)
	if n, want := calls.Load(), int32(vpnReplayMaxRetries+1); n != want {
		t.Errorf("tracked passes = %d, want one series of %d", n, want)
	}
}

// A request that is not failure-caused and arrives right as a series gives
// up still runs, with a fresh series.
func TestVPNReplayerRequestAtGiveUpRuns(t *testing.T) {
	boom := errors.New("list failed")
	errs := make([]error, 0, vpnReplayMaxRetries+1)
	for range vpnReplayMaxRetries + 1 {
		errs = append(errs, boom)
	}
	f := &fakeVPNReplay{errs: errs, seen: make(chan struct{}, 16)}
	var r *vpnReplayer
	logger, done := onLog(zapcore.ErrorLevel, func() { r.request([]bgp.Family{bgp.FamilyEVPN}) })
	r = newVPNReplayer(f.replay, nil, logger)
	r.retryMin, r.retryMax = time.Millisecond, 2*time.Millisecond

	r.request([]bgp.Family{bgp.FamilyVPNv4})
	for range vpnReplayMaxRetries + 1 {
		waitReplay(t, f)
	}
	waitClosed(t, done)
	waitReplay(t, f) // the request made at the give-up
	waitReplayerIdle(t, r)
	calls := f.snapshot()
	if len(calls) != vpnReplayMaxRetries+2 || !slices.Equal(calls[len(calls)-1], []bgp.Family{bgp.FamilyEVPN}) {
		t.Errorf("calls = %v, want %d failed vpnv4 replays and then evpn", calls, vpnReplayMaxRetries+1)
	}
}

// Requests that arrive after a replay succeeded, just before the worker
// would find nothing to do and stop, are not lost: either kind runs.
func TestVPNReplayerRequestBeforeExitRuns(t *testing.T) {
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	var r *vpnReplayer
	logger, done := onLog(zapcore.InfoLevel, func() { r.request([]bgp.Family{bgp.FamilyEVPN}) })
	r = newVPNReplayer(f.replay, nil, logger)
	r.retryMin, r.retryMax = time.Millisecond, 2*time.Millisecond

	r.request([]bgp.Family{bgp.FamilyVPNv4})
	waitReplay(t, f)
	waitClosed(t, done)
	waitReplay(t, f)
	waitReplayerIdle(t, r)
	calls := f.snapshot()
	want := [][]bgp.Family{{bgp.FamilyVPNv4}, {bgp.FamilyEVPN}}
	if !slices.EqualFunc(calls, want, slices.Equal[[]bgp.Family]) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
}

func TestVPNReplayerFailureBeforeExitRuns(t *testing.T) {
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	tr := newScriptedTracked()
	var r *vpnReplayer
	logger, done := onLog(zapcore.InfoLevel, func() { r.requestTrackedAfterFailure() })
	r = newVPNReplayer(f.replay, tr.run, logger)
	r.retryMin, r.retryMax = time.Millisecond, 2*time.Millisecond

	r.request([]bgp.Family{bgp.FamilyVPNv4})
	waitReplay(t, f)
	waitClosed(t, done)
	waitTracked(t, tr)
	waitReplayerIdle(t, r)
	if n := tr.calls.Load(); n != 1 {
		t.Errorf("tracked passes = %d, want 1", n)
	}
}

// Tracked state still failing when a series gives up gets the tracked pass
// again when the cool-down ends, not before, and without any event asking for
// it.
func TestVPNReplayerResumesTrackedAfterCooldown(t *testing.T) {
	const cooldown = 50 * time.Millisecond
	passes := make(chan time.Time, 16)
	n := 0
	tracked := func() error {
		n++
		passes <- time.Now()
		if n <= vpnReplayMaxRetries+1 {
			return &apply.TrackedWriteError{Unicast: 1}
		}
		return nil
	}
	r := newVPNReplayer((&fakeVPNReplay{}).replay, tracked, nil)
	r.retryMin, r.retryMax, r.cooldown = time.Millisecond, 2*time.Millisecond, cooldown
	r.requestTrackedAfterFailure()
	var at []time.Time
	for range vpnReplayMaxRetries + 2 { // the series, then the pass after the cool-down
		select {
		case p := <-passes:
			at = append(at, p)
		case <-time.After(5 * time.Second):
			t.Fatalf("tracked passes = %d, want %d", len(at), vpnReplayMaxRetries+2)
		}
	}
	if wait := at[len(at)-1].Sub(at[len(at)-2]); wait < cooldown {
		t.Errorf("the pass after the give-up came after %v, want at least the cool-down of %v", wait, cooldown)
	}
	waitReplayerIdle(t, r)
	if len(passes) != 0 {
		t.Errorf("%d more tracked passes after one that succeeded", len(passes))
	}
}

// stop ends a backoff and a wait for the cool-down, and nothing runs after it.
func TestVPNReplayerStop(t *testing.T) {
	giveUp := func(r *vpnReplayer, tr *scriptedTracked) {
		for range vpnReplayMaxRetries {
			waitTracked(t, tr)
		}
		waitReplayerIdle(t, r)
	}
	for name, tc := range map[string]struct {
		retry time.Duration
		reach func(*vpnReplayer, *scriptedTracked)
	}{
		"during a backoff":   {time.Hour, func(*vpnReplayer, *scriptedTracked) {}},
		"during a cool-down": {time.Millisecond, giveUp},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newScriptedTracked()
			for range vpnReplayMaxRetries + 1 {
				tr.errs <- &apply.TrackedWriteError{Unicast: 1}
			}
			f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
			r := newRetryTestReplayer(f, tr, nil)
			r.retryMin, r.retryMax, r.cooldown = tc.retry, tc.retry, 50*time.Millisecond
			r.requestTrackedAfterFailure()
			waitTracked(t, tr)
			tc.reach(r, tr)
			before := tr.calls.Load()
			r.stop()
			waitReplayerIdle(t, r)
			r.requestTrackedAfterFailure()
			r.request([]bgp.Family{bgp.FamilyVPNv4})
			time.Sleep(100 * time.Millisecond) // past the cool-down
			if n := tr.calls.Load() - before; n != 0 || len(f.snapshot()) != 0 {
				t.Errorf("after stop: %d tracked passes and %d replays, want none", n, len(f.snapshot()))
			}
		})
	}
}

// stop waits for a pass that runs, and a pass that fails after stop neither
// retries nor says it will.
func TestVPNReplayerStopDuringPass(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	started, release := make(chan struct{}), make(chan struct{})
	calls := 0
	r := newVPNReplayer((&fakeVPNReplay{}).replay, func() error {
		calls++
		close(started)
		<-release
		return &apply.TrackedWriteError{Unicast: 1}
	}, zap.New(core))
	r.requestTrackedAfterFailure()
	waitClosed(t, started)
	stopped := make(chan struct{})
	go func() {
		r.stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("stop returned while a pass still runs")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	waitClosed(t, stopped)
	waitReplayerIdle(t, r)
	if calls != 1 || logs.Len() != 0 {
		t.Errorf("passes = %d, log lines = %d; want 1 pass and no line", calls, logs.Len())
	}
}

// Shutdown stops the retries, also when the RPC server never started.
func TestServerShutdownStopsReplayer(t *testing.T) {
	tr := newScriptedTracked()
	r := newRetryTestReplayer(&fakeVPNReplay{}, tr, nil)
	u := newRetryTestReplayer(nil, tr, nil)
	s := &Server{logger: zap.NewNop(), replayer: r, unicastReplayer: u}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	for _, r := range []*vpnReplayer{r, u} {
		r.requestTrackedAfterFailure()
		waitReplayerIdle(t, r)
	}
	if n := tr.calls.Load(); n != 0 {
		t.Errorf("tracked passes after Shutdown = %d, want none", n)
	}
}

// A failure during the cool-down is not dropped: it waits for the end of the
// cool-down, also when the series that gave up had left no tracked state. A
// request that is not failure-caused does that work itself, so nothing waits
// any more.
func TestVPNReplayerFailureDuringCooldownWaits(t *testing.T) {
	newReplayer := func(cooldown time.Duration) (*vpnReplayer, *fakeVPNReplay, *scriptedTracked) {
		errs := make([]error, vpnReplayMaxRetries+1)
		for i := range errs {
			errs[i] = errors.New("list failed")
		}
		f := &fakeVPNReplay{errs: errs, seen: make(chan struct{}, 32)}
		tr := newScriptedTracked()
		r := newRetryTestReplayer(f, tr, nil)
		r.cooldown = cooldown
		r.request([]bgp.Family{bgp.FamilyVPNv4})
		for range vpnReplayMaxRetries + 1 {
			waitReplay(t, f)
		}
		waitReplayerIdle(t, r)
		return r, f, tr
	}
	waiting := func(r *vpnReplayer) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.cooldownEnd != nil
	}

	r, _, tr := newReplayer(200 * time.Millisecond)
	if waiting(r) {
		t.Error("a give-up without tracked failures waits for the end of the cool-down")
	}
	r.mu.Lock()
	gaveUpAt := r.gaveUpAt
	r.mu.Unlock()
	r.requestTrackedAfterFailure()
	r.requestTrackedAfterFailure()
	waitTracked(t, tr)
	if d := time.Since(gaveUpAt); d < r.cooldown {
		t.Errorf("the pass ran %v after the give-up, want at least the cool-down of %v", d, r.cooldown)
	}
	waitReplayerIdle(t, r)
	if n := tr.calls.Load(); n != 1 {
		t.Errorf("tracked passes = %d, want 1", n)
	}

	r, f, _ := newReplayer(time.Hour)
	r.requestTrackedAfterFailure()
	if !waiting(r) {
		t.Fatal("a failure during the cool-down was dropped")
	}
	r.request([]bgp.Family{bgp.FamilyVPNv4})
	waitReplay(t, f)
	waitReplayerIdle(t, r)
	if waiting(r) {
		t.Error("the request left the wait for the cool-down in place")
	}
}

// Room freed for a write that failed runs the tracked pass at once, also
// within the cool-down after a series gave up, where a failure-caused request
// waits. Within the cool-down it is one pass: if that fails, the cool-down
// starts again.
func TestVPNReplayerFreedRoomSkipsCooldown(t *testing.T) {
	tr := newScriptedTracked()
	for range vpnReplayMaxRetries + 2 {
		tr.errs <- &apply.TrackedWriteError{VPN: 1}
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r := newRetryTestReplayer(f, tr, nil)
	r.cooldown = time.Hour
	r.requestTrackedAfterFailure()
	for range vpnReplayMaxRetries + 1 {
		waitTracked(t, tr)
	}
	waitReplayerIdle(t, r)

	r.requestTrackedAfterFailure()
	r.requestAfterFree(nil)
	waitTracked(t, tr)
	waitReplayerIdle(t, r)
	if n := tr.calls.Load(); n != vpnReplayMaxRetries+2 {
		t.Fatalf("tracked passes = %d, want one more than the series", n)
	}
	r.mu.Lock()
	waiting := r.cooldownEnd != nil
	r.mu.Unlock()
	if !waiting {
		t.Error("the failed pass did not leave the tracked pass waiting for the cool-down")
	}

	r.requestAfterFree(nil)
	waitTracked(t, tr)
	waitReplayerIdle(t, r)
	if n := tr.calls.Load(); n != vpnReplayMaxRetries+3 {
		t.Errorf("tracked passes = %d, want the freed room to run one more", n)
	}
}

// Room freed for routes a bound refused replays their family at once, also
// within the cool-down, and the replay is not a tracked pass of its own.
func TestVPNReplayerFreedRoomReplaysFamily(t *testing.T) {
	tr := newScriptedTracked()
	for range vpnReplayMaxRetries + 1 {
		tr.errs <- &apply.TrackedWriteError{VPN: 1}
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r := newRetryTestReplayer(f, tr, nil)
	r.cooldown = time.Hour
	r.requestTrackedAfterFailure()
	for range vpnReplayMaxRetries + 1 {
		waitTracked(t, tr)
	}
	waitReplayerIdle(t, r)

	r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv6})
	waitReplay(t, f)
	waitReplayerIdle(t, r)
	if got := f.snapshot(); len(got) != 1 || !slices.Equal(got[0], []bgp.Family{bgp.FamilyVPNv6}) {
		t.Errorf("replays = %v, want one of vpnv6", got)
	}
	if n := tr.calls.Load(); n != vpnReplayMaxRetries+1 {
		t.Errorf("tracked passes = %d, want none beyond the series (the replay runs it)", n)
	}
}

// A replay asked for during the last attempt of a series, because room was
// freed, still runs: it starts a series of its own.
func TestVPNReplayerFreedRoomDuringTheLastAttemptRuns(t *testing.T) {
	errs := make([]error, vpnReplayMaxRetries+1)
	for i := range errs {
		errs[i] = errors.New("list failed")
	}
	f := &fakeVPNReplay{errs: errs, seen: make(chan struct{}, 1), gate: make(chan struct{})}
	r := newRetryTestReplayer(f, newScriptedTracked(), nil)
	r.cooldown = time.Hour
	r.request([]bgp.Family{bgp.FamilyEVPN})
	for i := range vpnReplayMaxRetries + 1 {
		waitReplay(t, f)
		if i == vpnReplayMaxRetries {
			r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv4})
		}
		f.gate <- struct{}{}
	}
	waitReplay(t, f)
	f.gate <- struct{}{}
	waitReplayerIdle(t, r)
	got := f.snapshot()
	if last := got[len(got)-1]; !slices.Contains(last, bgp.FamilyVPNv4) {
		t.Errorf("last replay = %v, want the vpnv4 replay asked for during the last attempt", last)
	}
}

// A pass asked for because room was freed during a failing pass does the
// retry that failure left: once it succeeds, no further pass runs.
func TestVPNReplayerFreedRoomPassDoesTheWaitingRetry(t *testing.T) {
	var r *vpnReplayer
	var calls atomic.Int32
	tracked := func() error {
		if calls.Add(1) == 1 {
			r.requestAfterFree(nil)
			return &apply.TrackedWriteError{VPN: 1}
		}
		return nil
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r = newVPNReplayer(f.replay, tracked, nil)
	// Only the freed room can run the second pass within the test.
	r.retryMin, r.retryMax = time.Hour, time.Hour
	defer r.stop()
	r.requestTrackedAfterFailure()
	waitReplayerIdle(t, r)
	if n := calls.Load(); n != 2 {
		t.Errorf("tracked passes = %d, want 2", n)
	}
}

// capacityRecorder stands in for the applier: it keeps what Setup installs as
// the capacity retry.
type capacityRecorder struct {
	retry   func([]bgp.Family)
	tracked chan struct{}
}

func (c *capacityRecorder) ReconcileTracked() error {
	select {
	case c.tracked <- struct{}{}:
	default:
	}
	return nil
}

func (c *capacityRecorder) SetCapacityRetry(f func([]bgp.Family)) { c.retry = f }

// Setup installs the replayer as the applier's capacity retry, so room the
// applier frees replays the families of the routes it refused.
func TestSetupInstallsTheCapacityRetry(t *testing.T) {
	replayed := make(chan []bgp.Family, 1)
	cfg := &config.Config{}
	cfg.InternalConfig.Server.BindAddress = lifecycleAddr
	s := NewServer(cfg, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil,
		func(f []bgp.Family) error { replayed <- f; return nil }, zap.NewNop())
	rec := &capacityRecorder{tracked: make(chan struct{}, 1)}
	s.tracked = rec
	s.replayer = newVPNReplayer(s.vpnReplay, rec.ReconcileTracked, zap.NewNop())
	s.Setup()
	defer s.replayer.stop()
	if rec.retry == nil {
		t.Fatal("Setup did not install the capacity retry")
	}
	rec.retry([]bgp.Family{bgp.FamilyVPNv4})
	select {
	case got := <-replayed:
		if !slices.Equal(got, []bgp.Family{bgp.FamilyVPNv4}) {
			t.Errorf("replayed %v, want vpnv4", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the capacity retry replayed nothing")
	}
	waitReplayerIdle(t, s.replayer)
	rec.retry(nil)
	select {
	case <-rec.tracked:
	case <-time.After(5 * time.Second):
		t.Fatal("the capacity retry without a family ran no tracked pass")
	}
}

// giveUpTracked runs a series of failing tracked passes until it gives up,
// with a long cool-down.
func giveUpTracked(t *testing.T) (*vpnReplayer, *fakeVPNReplay, *scriptedTracked) {
	t.Helper()
	tr := newScriptedTracked()
	for range vpnReplayMaxRetries + 1 {
		tr.errs <- &apply.TrackedWriteError{VPN: 1}
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r := newRetryTestReplayer(f, tr, nil)
	r.cooldown = time.Hour
	r.requestTrackedAfterFailure()
	for range vpnReplayMaxRetries + 1 {
		waitTracked(t, tr)
	}
	waitReplayerIdle(t, r)
	return r, f, tr
}

// A replay asked for because room was freed gets a series of its own, also
// within the cool-down: the routes it delivers again are delivered by
// nothing else.
func TestVPNReplayerFreedRoomReplayIsRetried(t *testing.T) {
	r, f, _ := giveUpTracked(t)
	f.errs = []error{errors.New("list failed")}
	r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv4})
	waitReplay(t, f)
	waitReplay(t, f)
	waitReplayerIdle(t, r)
	if n := len(f.snapshot()); n != 2 {
		t.Errorf("replays = %d, want the failed one retried", n)
	}
}

// A failure while the worker runs within the cool-down, for work freed room
// asked for, waits for the end of the cool-down like any other.
func TestVPNReplayerFailureDuringFreedRoomPassWaits(t *testing.T) {
	r, _, tr := giveUpTracked(t)
	before := tr.calls.Load()
	r.mu.Lock()
	r.tracked = func() error {
		r.requestTrackedAfterFailure()
		return tr.run()
	}
	r.mu.Unlock()
	r.requestAfterFree(nil)
	waitTracked(t, tr)
	waitReplayerIdle(t, r)
	time.Sleep(20 * time.Millisecond)
	if n := tr.calls.Load() - before; n != 1 {
		t.Errorf("tracked passes after the freed room = %d, want 1", n)
	}
	r.mu.Lock()
	waiting := r.cooldownEnd != nil
	r.mu.Unlock()
	if !waiting {
		t.Error("the failure did not wait for the end of the cool-down")
	}
}

// When a series gives up while a pass freed room asked for is pending, that
// pass runs; once it succeeds nothing waits for the end of the cool-down, and
// no retry of the given-up series is left behind.
func TestVPNReplayerFreedRoomAtGiveUpLeavesNothing(t *testing.T) {
	var r *vpnReplayer
	var calls atomic.Int32
	tracked := func() error {
		n := calls.Add(1)
		if n == vpnReplayMaxRetries+1 {
			r.requestAfterFree(nil)
		}
		if n <= vpnReplayMaxRetries+1 {
			return &apply.TrackedWriteError{VPN: 1}
		}
		return nil
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r = newVPNReplayer(f.replay, tracked, nil)
	r.retryMin, r.retryMax, r.cooldown = time.Millisecond, 2*time.Millisecond, time.Hour
	r.requestTrackedAfterFailure()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < vpnReplayMaxRetries+2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	waitReplayerIdle(t, r)
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := calls.Load(); n != vpnReplayMaxRetries+2 {
		t.Errorf("tracked passes = %d, want the series and the freed room's pass", n)
	}
	if r.cooldownEnd != nil {
		t.Error("a pass waits for the end of the cool-down although the last one succeeded")
	}
	if len(r.retry) != 0 || r.retryTracked {
		t.Errorf("retries left behind: %v, tracked %v", r.retry, r.retryTracked)
	}
}

// When a series gives up while a pass freed room asked for is pending, that
// pass runs once: it does not start a series of its own, so when it fails too
// the failure waits for the end of the cool-down.
func TestVPNReplayerFreedRoomAtGiveUpRunsOnce(t *testing.T) {
	var r *vpnReplayer
	var calls atomic.Int32
	tracked := func() error {
		if calls.Add(1) == vpnReplayMaxRetries+1 {
			r.requestAfterFree(nil)
		}
		return &apply.TrackedWriteError{VPN: 1}
	}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r = newVPNReplayer(f.replay, tracked, nil)
	r.retryMin, r.retryMax, r.cooldown = time.Millisecond, 2*time.Millisecond, time.Hour
	r.requestTrackedAfterFailure()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < vpnReplayMaxRetries+2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	waitReplayerIdle(t, r)
	time.Sleep(20 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := calls.Load(); n != vpnReplayMaxRetries+2 {
		t.Errorf("tracked passes = %d, want the series and one pass for the freed room", n)
	}
	if r.cooldownEnd == nil {
		t.Error("the freed room's failed pass does not wait for the end of the cool-down")
	}
}

// Freed room wakes a worker that waits out a long backoff.
func TestVPNReplayerFreedRoomWakesTheBackoff(t *testing.T) {
	tr := newScriptedTracked()
	tr.errs <- &apply.TrackedWriteError{VPN: 1}
	f := &fakeVPNReplay{seen: make(chan struct{}, 8)}
	r := newRetryTestReplayer(f, tr, nil)
	r.retryMin, r.retryMax = time.Hour, time.Hour
	defer r.stop()
	r.requestTrackedAfterFailure()
	waitTracked(t, tr)
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		backingOff := r.retryTracked && !r.dirtyTracked
		r.mu.Unlock()
		if backingOff {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker did not wait for its backoff")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)
	r.requestAfterFree(nil)
	waitTracked(t, tr)
}

// A replay asked for because room was freed while a series runs out its
// budget starts a series of its own, so a failed attempt is retried.
func TestVPNReplayerFreedRoomReplayDuringASeriesHasItsBudget(t *testing.T) {
	var r *vpnReplayer
	var calls atomic.Int32
	tracked := func() error {
		if calls.Add(1) == vpnReplayMaxRetries+1 {
			r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv4})
		}
		return &apply.TrackedWriteError{VPN: 1}
	}
	f := &fakeVPNReplay{errs: []error{errors.New("list failed")}, seen: make(chan struct{}, 8)}
	r = newVPNReplayer(f.replay, tracked, nil)
	r.retryMin, r.retryMax, r.cooldown = time.Millisecond, 2*time.Millisecond, time.Hour
	defer r.stop()
	r.requestTrackedAfterFailure()
	waitReplay(t, f)
	waitReplay(t, f)
	if got := f.snapshot(); len(got) != 2 || !slices.Equal(got[1], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Errorf("replays = %v, want the failed vpnv4 replay retried", got)
	}
}

// A tracked pass that runs at once because room was freed takes along the
// families waiting for a retry, instead of spending their budget without
// them.
func TestVPNReplayerFreedRoomPassTakesTheWaitingFamilies(t *testing.T) {
	f := &fakeVPNReplay{errs: []error{errors.New("list failed")}, seen: make(chan struct{}, 8), gate: make(chan struct{})}
	tr := newScriptedTracked()
	r := newRetryTestReplayer(f, tr, nil)
	r.retryMin, r.retryMax = time.Hour, time.Hour
	defer r.stop()
	r.request([]bgp.Family{bgp.FamilyEVPN})
	waitReplay(t, f)
	r.requestAfterFree(nil)
	f.gate <- struct{}{}
	waitReplay(t, f)
	f.gate <- struct{}{}
	waitReplayerIdle(t, r)
	if got := f.snapshot(); len(got) != 2 || !slices.Equal(got[1], []bgp.Family{bgp.FamilyEVPN}) {
		t.Errorf("replays = %v, want the failed evpn replay run with the freed room's pass", got)
	}
	if n := tr.calls.Load(); n != 0 {
		t.Errorf("tracked-only passes = %d, want none: the replay runs the pass", n)
	}
}

// The applier forgets that it refused routes once it asks for their replay,
// so a replay that keeps failing is not dropped with its series: it runs again
// when the cool-down ends, or with the pass freed room asks for before that.
// Once it succeeded nothing is left to run.
func TestVPNReplayerFreedRoomReplaySurvivesTheGiveUp(t *testing.T) {
	for name, tc := range map[string]struct {
		cooldown time.Duration
		next     func(*vpnReplayer)
	}{
		"cool-down ends": {200 * time.Millisecond, func(*vpnReplayer) {}},
		"room freed":     {time.Hour, func(r *vpnReplayer) { r.requestAfterFree(nil) }},
	} {
		t.Run(name, func(t *testing.T) {
			errs := make([]error, vpnReplayMaxRetries+1)
			for i := range errs {
				errs[i] = errors.New("list failed")
			}
			f := &fakeVPNReplay{errs: errs, seen: make(chan struct{}, 16)}
			r := newRetryTestReplayer(f, newScriptedTracked(), nil)
			r.cooldown = tc.cooldown
			defer r.stop()
			r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv4})
			for range vpnReplayMaxRetries + 1 {
				waitReplay(t, f)
			}
			waitReplayerIdle(t, r)
			tc.next(r)
			waitReplay(t, f)
			waitReplayerIdle(t, r)
			got := f.snapshot()
			if len(got) != vpnReplayMaxRetries+2 || !slices.Equal(got[len(got)-1], []bgp.Family{bgp.FamilyVPNv4}) {
				t.Errorf("replays = %v, want one of vpnv4 beyond the series", got)
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			if len(r.owed) != 0 || r.cooldownEnd != nil {
				t.Errorf("after the replay succeeded: owed %v, waiting for the cool-down %v; want neither", r.owed, r.cooldownEnd != nil)
			}
		})
	}
}

// Room freed while a replay of the same family runs needs a replay of its
// own: the running one succeeding does not settle it, so it still runs again
// at the end of the cool-down when its series gives up.
func TestVPNReplayerFreedRoomDuringAReplayStaysOwed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r *vpnReplayer
		var calls atomic.Int32
		families := []bgp.Family{bgp.FamilyVPNv4}
		replay := func([]bgp.Family) error {
			switch n := calls.Add(1); {
			case n == 1:
				r.requestAfterFree(families)
				return nil
			case n <= vpnReplayMaxRetries+2:
				return errors.New("list failed")
			}
			return nil
		}
		r = newVPNReplayer(replay, func() error { return nil }, nil)
		defer r.stop()
		r.requestAfterFree(families)
		time.Sleep(2 * time.Minute) // longer than a series
		synctest.Wait()
		if n := calls.Load(); n != vpnReplayMaxRetries+2 {
			t.Fatalf("replays = %d, want the first one and a series of its own for the second", n)
		}
		time.Sleep(r.cooldown)
		synctest.Wait()
		if n := calls.Load(); n != vpnReplayMaxRetries+3 {
			t.Errorf("replays = %d after the cool-down, want one more", n)
		}
	})
}

// The end of a cool-down can come while a replay asked for within it runs, or
// after that replay gave up and started the cool-down again. A failure
// reported meanwhile still gets its tracked pass, and the new cool-down is
// waited out.
func TestVPNReplayerCooldownEndsDuringAnOwedReplay(t *testing.T) {
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprintf("replay fails %v", fails), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var r *vpnReplayer
				var replays, tracked atomic.Int32
				replay := func([]bgp.Family) error {
					n := replays.Add(1)
					if n <= vpnReplayMaxRetries+1 {
						return errors.New("list failed")
					}
					if n > vpnReplayMaxRetries+2 {
						return nil
					}
					r.requestTrackedAfterFailure() // a live write fails after the pass
					if fails {
						return errors.New("list failed")
					}
					time.Sleep(2 * time.Second) // past the end of the cool-down
					return nil
				}
				r = newVPNReplayer(replay, func() error { tracked.Add(1); return nil }, nil)
				defer r.stop()
				r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv4})
				time.Sleep(61 * time.Second) // the series gives up
				synctest.Wait()
				r.mu.Lock()
				end := r.gaveUpAt.Add(r.cooldown)
				r.mu.Unlock()
				time.Sleep(time.Until(end) - time.Second)
				r.requestAfterFree(nil)
				time.Sleep(r.cooldown - 2*time.Second)
				synctest.Wait()
				if n := replays.Load(); n != vpnReplayMaxRetries+2 {
					t.Errorf("replays before the new cool-down ended = %d, want %d", n, vpnReplayMaxRetries+2)
				}
				if n := tracked.Load(); !fails && n == 0 {
					t.Error("no tracked pass for the failure reported during the replay")
				}
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if n := replays.Load(); fails && n != vpnReplayMaxRetries+3 {
					t.Errorf("replays after the new cool-down = %d, want the owed one run", n)
				}
			})
		})
	}
}

// The one attempt allowed within the cool-down can outlast it. A failure
// reported meanwhile then gets a series with a budget of its own, not the one
// attempt's.
func TestVPNReplayerCooldownEndsDuringItsOneAttempt(t *testing.T) {
	for _, attemptFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("attempt fails %t", attemptFails), func(t *testing.T) {
			testCooldownEndsDuringItsOneAttempt(t, attemptFails)
		})
	}
}

func testCooldownEndsDuringItsOneAttempt(t *testing.T, attemptFails bool) {
	synctest.Test(t, func(t *testing.T) {
		const first = vpnReplayMaxRetries + 1 // passes of the series that gives up
		var r *vpnReplayer
		var calls atomic.Int32
		tracked := func() error {
			n := calls.Add(1)
			if n == first+1 {
				r.requestTrackedAfterFailure() // a live write fails
				time.Sleep(2 * time.Second)    // past the end of the cool-down
				if !attemptFails {
					return nil
				}
			}
			return &apply.TrackedWriteError{VPN: 1}
		}
		r = newVPNReplayer(func([]bgp.Family) error { return nil }, tracked, nil)
		defer r.stop()
		r.requestTrackedAfterFailure()
		time.Sleep(61 * time.Second)
		synctest.Wait()
		r.mu.Lock()
		end := r.gaveUpAt.Add(r.cooldown)
		r.mu.Unlock()
		time.Sleep(time.Until(end) - time.Second)
		r.requestAfterFree(nil)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		// The one attempt, then a whole series for the failure.
		if n, want := calls.Load(), int32(first+1+1+vpnReplayMaxRetries); n != want {
			t.Errorf("tracked passes = %d, want %d: the failure gets a series of its own", n, want)
		}
	})
}

// Room freed once the cool-down is over, before its end has run, starts a
// series like any other: a failure reported during it joins it, and does not
// get a series of its own as one at the end of the one attempt within the
// cool-down does.
func TestVPNReplayerFreeAfterTheCooldownStartsAnOrdinarySeries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first = vpnReplayMaxRetries + 1 // passes of the series that gives up
		var r *vpnReplayer
		var calls atomic.Int32
		tracked := func() error {
			if calls.Add(1) == first+vpnReplayMaxRetries+1 {
				r.requestTrackedAfterFailure() // a live write fails in the last pass
			}
			return &apply.TrackedWriteError{VPN: 1}
		}
		r = newVPNReplayer(func([]bgp.Family) error { return nil }, tracked, nil)
		defer r.stop()
		r.requestTrackedAfterFailure()
		time.Sleep(61 * time.Second)
		synctest.Wait()
		r.mu.Lock()
		r.now = func() time.Time { return time.Now().Add(vpnReplayFailureCooldown) } // over, end not run
		r.mu.Unlock()
		r.requestAfterFree(nil)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if n, want := calls.Load(), int32(first+1+vpnReplayMaxRetries); n != want {
			t.Errorf("tracked passes = %d, want %d: one series after the room was freed", n, want)
		}
	})
}

// Room freed once the cool-down is over, while the one attempt allowed within
// it still runs, starts a series of its own: a failure of the pass it asks for
// gets the retries of a series, not the give-up of the one attempt.
func TestVPNReplayerFreeAfterTheCooldownDuringItsOneAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first = vpnReplayMaxRetries + 1 // passes of the series that gives up
		var r *vpnReplayer
		var calls atomic.Int32
		tracked := func() error {
			if calls.Add(1) == first+1 {
				time.Sleep(2 * time.Second) // past the end of the cool-down
				r.requestAfterFree(nil)     // a withdraw frees room
			}
			return &apply.TrackedWriteError{VPN: 1}
		}
		r = newVPNReplayer(func([]bgp.Family) error { return nil }, tracked, nil)
		defer r.stop()
		r.requestTrackedAfterFailure()
		time.Sleep(61 * time.Second)
		synctest.Wait()
		r.mu.Lock()
		end := r.gaveUpAt.Add(r.cooldown)
		r.mu.Unlock()
		time.Sleep(time.Until(end) - time.Second)
		r.requestAfterFree(nil) // the one attempt within the cool-down
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		// The one attempt, then a whole series for the room freed after it.
		if n, want := calls.Load(), int32(first+1+1+vpnReplayMaxRetries); n != want {
			t.Errorf("tracked passes = %d, want %d: the freed room gets a series of its own", n, want)
		}
	})
}

// A replay asked for by a binding change while an owed one runs is not owed:
// the owed one succeeding settles it, and the other is dropped when its series
// gives up.
func TestVPNReplayerRequestDuringAnOwedReplayIsNotOwed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r *vpnReplayer
		var calls atomic.Int32
		families := []bgp.Family{bgp.FamilyVPNv4}
		replay := func([]bgp.Family) error {
			if calls.Add(1) == 1 {
				r.request(families)
				return nil
			}
			return errors.New("list failed")
		}
		r = newVPNReplayer(replay, func() error { return nil }, nil)
		defer r.stop()
		r.requestAfterFree(families)
		time.Sleep(3 * r.cooldown)
		synctest.Wait()
		if n := calls.Load(); n != vpnReplayMaxRetries+2 {
			t.Errorf("replays = %d, want the owed one and one series", n)
		}
	})
}

// A family still owed when its series gives up rides along with the one
// attempt freed room asked for during the last failure: nothing else would
// replay it, since no pass then waits for the end of the cool-down.
func TestVPNReplayerOwedReplayRunsWithTheFreedRoomPassAtGiveUp(t *testing.T) {
	var r *vpnReplayer
	var mu sync.Mutex
	var replays [][]bgp.Family
	replay := func(fams []bgp.Family) error {
		mu.Lock()
		replays = append(replays, slices.Clone(fams))
		n := len(replays)
		mu.Unlock()
		if n > vpnReplayMaxRetries+1 {
			return nil
		}
		if n == vpnReplayMaxRetries+1 {
			r.requestAfterFree(nil)
		}
		return errors.New("list failed")
	}
	tr := newScriptedTracked()
	r = newVPNReplayer(replay, tr.run, nil)
	r.retryMin, r.retryMax, r.cooldown = time.Millisecond, 2*time.Millisecond, time.Hour
	defer r.stop()
	r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv4})
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(replays)
		mu.Unlock()
		if n > vpnReplayMaxRetries+1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	waitReplayerIdle(t, r)
	mu.Lock()
	got := slices.Clone(replays)
	mu.Unlock()
	if len(got) != vpnReplayMaxRetries+2 || !slices.Equal(got[len(got)-1], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Errorf("replays = %v, want the owed vpnv4 replayed with the freed room's pass", got)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.owed) != 0 {
		t.Errorf("owed %v after the replay succeeded, want none", r.owed)
	}
}

// A replay asked for while the families owed wait for the end of the
// cool-down takes them along: it starts a series, which drops that wait.
func TestVPNReplayerRequestDuringTheCooldownTakesTheOwedFamilies(t *testing.T) {
	errs := make([]error, vpnReplayMaxRetries+1)
	for i := range errs {
		errs[i] = errors.New("list failed")
	}
	f := &fakeVPNReplay{errs: errs, seen: make(chan struct{}, 16)}
	r := newRetryTestReplayer(f, newScriptedTracked(), nil)
	r.cooldown = time.Hour
	defer r.stop()
	r.requestAfterFree([]bgp.Family{bgp.FamilyVPNv4})
	for range vpnReplayMaxRetries + 1 {
		waitReplay(t, f)
	}
	waitReplayerIdle(t, r)
	r.mu.Lock()
	waiting := r.cooldownEnd != nil
	r.mu.Unlock()
	if !waiting {
		t.Fatal("the owed replay does not wait for the end of the cool-down")
	}
	r.request([]bgp.Family{bgp.FamilyEVPN})
	waitReplay(t, f)
	waitReplayerIdle(t, r)
	got := f.snapshot()
	last := slices.Sorted(slices.Values(got[len(got)-1]))
	if want := []bgp.Family{bgp.FamilyEVPN, bgp.FamilyVPNv4}; !slices.Equal(last, slices.Sorted(slices.Values(want))) {
		t.Errorf("replay after the request = %v, want %v", last, want)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.owed) != 0 {
		t.Errorf("owed %v after the replay succeeded, want none", r.owed)
	}
}

// failingUnicast is an applier whose kernel routes never go in, and whose
// tracked writes fail as scripted.
type failingUnicast struct {
	tracked                      *scriptedTracked
	unicastCalls                 atomic.Int32
	trackedFailed, unicastFailed func()
}

func (f *failingUnicast) ReconcileTracked() error  { return f.tracked.run() }
func (f *failingUnicast) SetTrackedRetry(r func()) { f.trackedFailed = r }
func (f *failingUnicast) SetUnicastRetry(r func()) { f.unicastFailed = r }
func (f *failingUnicast) ReconcileUnicast() error {
	f.unicastCalls.Add(1)
	return &apply.TrackedWriteError{Unicast: 1}
}

// A unicast next hop that stays unreachable uses up its own retries only: with
// the unicast routes in their cool-down, a failed write of another family is
// retried at once, and again when that fails.
func TestUnicastRetriesHaveTheirOwnBudget(t *testing.T) {
	a := &failingUnicast{tracked: newScriptedTracked()}
	s := &Server{logger: zap.NewNop(), tracked: a, vpnReplay: (&fakeVPNReplay{}).replay}
	s.buildReplayers()
	s.wireRetries()
	defer func() { _ = s.Shutdown(t.Context()) }()
	for _, r := range []*vpnReplayer{s.replayer, s.unicastReplayer} {
		r.retryMin, r.retryMax = time.Millisecond, 2*time.Millisecond
	}

	a.unicastFailed()
	waitReplayerIdle(t, s.unicastReplayer)
	if n := a.unicastCalls.Load(); n != vpnReplayMaxRetries+1 {
		t.Fatalf("unicast passes = %d, want one series of %d", n, vpnReplayMaxRetries+1)
	}
	if n := a.tracked.calls.Load(); n != 0 {
		t.Errorf("tracked passes for a unicast failure = %d, want none", n)
	}
	a.tracked.errs <- &apply.TrackedWriteError{VPN: 1}
	a.trackedFailed()
	waitTracked(t, a.tracked)
	waitTracked(t, a.tracked)
	waitReplayerIdle(t, s.replayer)
	if n := a.unicastCalls.Load(); n != vpnReplayMaxRetries+1 {
		t.Errorf("unicast passes after another family's failure = %d, want still %d", n, vpnReplayMaxRetries+1)
	}
}

// A family replay must still run during the pause. Its tracked pass must
// neither spend a new series on a persistent failure nor move the deadline.
func TestVPNReplayerCapacityReplayKeepsCooldown(t *testing.T) {
	for _, snapshotFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("snapshotFails=%t", snapshotFails), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				failure := &apply.TrackedWriteError{MUP: 1}
				var tracked, replays atomic.Int32
				r := newVPNReplayer(func([]bgp.Family) error {
					replays.Add(1)
					if snapshotFails {
						return errors.Join(errors.New("list failed"), failure)
					}
					return failure
				}, func() error {
					tracked.Add(1)
					return failure
				}, nil)
				defer r.stop()
				r.maxRetries = 1
				r.requestTrackedAfterFailure()
				time.Sleep(time.Second)
				synctest.Wait()
				end := time.Now().Add(r.cooldown)
				time.Sleep(10 * time.Second)
				r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN})
				time.Sleep(5 * time.Second)
				synctest.Wait()
				r.requestTrackedAfterFailure()
				time.Sleep(time.Until(end) - time.Second)
				synctest.Wait()
				want := int32(1)
				if snapshotFails {
					want++ // retry the snapshot
				}
				if replays.Load() != want || tracked.Load() != 2 {
					t.Errorf("before cooldown ended: %d replays, %d tracked passes, want %d and 2", replays.Load(), tracked.Load(), want)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if replays.Load()+tracked.Load() != want+3 {
					t.Errorf("no retry at the original deadline: %d replays, %d tracked passes", replays.Load(), tracked.Load())
				}
			})
		})
	}
}

// The original pause ends before the next snapshot retry would run.
// Start a fresh series at that deadline, with its full retry budget.
func TestVPNReplayerCapacityReadSpansCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var replays atomic.Int32
		r := newVPNReplayer(func([]bgp.Family) error {
			if replays.Add(1) <= 2 {
				return errors.Join(errors.New("list failed"), &apply.TrackedWriteError{MUP: 1})
			}
			return nil
		}, func() error { return nil }, nil)
		defer r.stop()
		r.maxRetries = 1
		r.gaveUpAt = time.Now().Add(-r.cooldown + time.Second/2)
		r.requestTrackedAfterFailure()
		r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN})
		time.Sleep(time.Second / 2)
		synctest.Wait()
		if n := replays.Load(); n != 2 {
			t.Errorf("at the deadline got %d replays, want 2", n)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if n := replays.Load(); n != 3 {
			t.Fatalf("got %d replays, want a fresh retry after the pause", n)
		}
	})
}

// When a tracked pass is already due at give-up, an unread family must
// run with it. Otherwise a new request can cancel its only wake-up.
func TestVPNReplayerCapacityFailureWithPendingWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r *vpnReplayer
		var evpn atomic.Int32
		r = newVPNReplayer(func(families []bgp.Family) error {
			if slices.Contains(families, bgp.FamilyEVPN) && evpn.Add(1) == 1 {
				r.requestAfterFree(nil)
				return errors.New("list failed")
			}
			return nil
		}, func() error {
			r.request([]bgp.Family{bgp.FamilyMUPIPv4})
			return nil
		}, nil)
		defer r.stop()
		r.maxRetries = 0
		r.gaveUpAt = time.Now()
		r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN})
		time.Sleep(2 * r.cooldown)
		synctest.Wait()
		if n := evpn.Load(); n != 2 {
			t.Fatalf("EVPN ran %d times, want the unread family retried", n)
		}
	})
}

// Room for a failed write can open while the family replay runs.
// The standalone attempt follows the same rule as one requested at idle.
func TestVPNReplayerTrackedPassQueuedDuringCapacityReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r *vpnReplayer
		var tracked atomic.Int32
		r = newVPNReplayer(func([]bgp.Family) error {
			r.requestAfterFree(nil)
			return nil
		}, func() error {
			if tracked.Add(1) == 1 {
				return &apply.TrackedWriteError{MUP: 1}
			}
			return nil
		}, nil)
		defer r.stop()
		r.gaveUpAt = time.Now().Add(-r.cooldown + time.Second)
		r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN})
		time.Sleep(r.cooldown - time.Second)
		synctest.Wait()
		if n := tracked.Load(); n != 1 {
			t.Errorf("got %d tracked passes before the new deadline, want 1", n)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if n := tracked.Load(); n != 2 {
			t.Errorf("got %d tracked passes at the new deadline, want 2", n)
		}
	})
}

// A fresh batch can arrive every ten seconds. Its tracked pass still
// sees the same unrelated failed write, even if reading also fails.
func TestVPNReplayerCapacityReplayKeepsActiveWriteBudget(t *testing.T) {
	for _, readFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("readFails=%t", readFails), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var replays, tracked atomic.Int32
				failure := &apply.TrackedWriteError{MUP: 1}
				r := newVPNReplayer(func([]bgp.Family) error {
					replays.Add(1)
					if readFails {
						return errors.Join(failure, errors.New("list failed"))
					}
					return failure
				}, func() error {
					tracked.Add(1)
					return failure
				}, nil)
				defer r.stop()
				r.requestTrackedAfterFailure()
				for range 6 {
					time.Sleep(10 * time.Second)
					r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN})
					synctest.Wait()
				}
				r.mu.Lock()
				paused := r.coolingLocked()
				r.mu.Unlock()
				if n := replays.Load(); n < 6 || (!readFails && n != 6) || !paused || tracked.Load() > vpnReplayMaxRetries+1 {
					t.Fatalf("after six capacity batches: replays %d, tracked-only attempts %d, paused %v", n, tracked.Load(), paused)
				}
			})
		})
	}
}

// A capacity request arriving during a tracked pass must not erase
// that pass's failure. Even overlapping reads leave the pause in place.
func TestVPNReplayerCapacityRequestDuringWrite(t *testing.T) {
	for _, overlap := range []bool{false, true} {
		t.Run(fmt.Sprintf("duringReplay=%t", overlap), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				core, logs := observer.New(zapcore.ErrorLevel)
				var r *vpnReplayer
				var tracked, replays atomic.Int32
				failure := &apply.TrackedWriteError{MUP: 1}
				request := func() { r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN}) }
				r = newVPNReplayer(func([]bgp.Family) error {
					if replays.Add(1) == 1 && overlap {
						request()
					}
					return failure
				}, func() error {
					if tracked.Add(1) == 1 {
						request()
					}
					return failure
				}, zap.New(core))
				defer r.stop()
				r.maxRetries = 1
				r.requestTrackedAfterFailure()
				time.Sleep(3 * time.Second)
				synctest.Wait()
				r.mu.Lock()
				paused := r.coolingLocked()
				r.mu.Unlock()
				if logs.Len() != 1 {
					t.Errorf("got %d error logs, want one cooldown summary", logs.Len())
				}
				if !paused || tracked.Load() != 1 {
					t.Fatalf("after overlapping requests got %d tracked passes, paused %v", tracked.Load(), paused)
				}
			})
		})
	}
}

// The pause has expired but its timer has not run yet. A live write
// failure during the next capacity replay must join its fresh series.
func TestVPNReplayerCapacityAfterExpiredCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r *vpnReplayer
		var tracked atomic.Int32
		failure := &apply.TrackedWriteError{MUP: 1}
		r = newVPNReplayer(func([]bgp.Family) error {
			r.requestTrackedAfterFailure()
			return failure
		}, func() error {
			tracked.Add(1)
			return failure
		}, nil)
		defer r.stop()
		r.maxRetries = 1
		r.requestTrackedAfterFailure()
		time.Sleep(time.Second)
		synctest.Wait()
		r.mu.Lock()
		r.now = func() time.Time { return time.Now().Add(vpnReplayFailureCooldown) }
		r.mu.Unlock()
		r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN})
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if n := tracked.Load(); n != 3 {
			t.Fatalf("got %d tracked passes, want two before the pause and one retry after it", n)
		}
	})
}

// The first failure is repaired while another snapshot is queued.
// The next failed write gets its own retry even though the worker never idled.
func TestVPNReplayerCleanPassBetweenCapacityFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r *vpnReplayer
		var tracked atomic.Int32
		families := []bgp.Family{bgp.FamilyEVPN}
		r = newVPNReplayer(func([]bgp.Family) error {
			return &apply.TrackedWriteError{MUP: 1}
		}, func() error {
			if tracked.Add(1) == 1 {
				r.requestAfterFree(families)
			}
			return nil
		}, nil)
		defer r.stop()
		r.maxRetries = 1
		r.requestAfterFree(families)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if n := tracked.Load(); n != 2 {
			t.Fatalf("got %d tracked retries, want one for each failure", n)
		}
	})
}

// Unlike a backoff wait, the snapshot read itself cannot be interrupted
// at the deadline. Its failure must pass straight to the new series.
func TestVPNReplayerCooldownEndsInsideCapacityRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var replays atomic.Int32
		r := newVPNReplayer(func([]bgp.Family) error {
			if replays.Add(1) == 1 {
				time.Sleep(2 * time.Second)
				return errors.New("list failed")
			}
			return nil
		}, func() error { return nil }, nil)
		defer r.stop()
		r.gaveUpAt = time.Now().Add(-r.cooldown + time.Second)
		r.requestAfterFree([]bgp.Family{bgp.FamilyEVPN})
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if n := replays.Load(); n != 2 {
			t.Fatalf("got %d reads when the first returned, want an immediate second read", n)
		}
	})
}
