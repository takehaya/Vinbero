package server

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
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

// Routes a replay could not write and does not track are replayed again,
// and only their family.
func TestVPNReplayerReplaysUnwrittenFamilyOnly(t *testing.T) {
	f := &fakeVPNReplay{
		errs: []error{errors.Join(&apply.UnwrittenRoutesError{Family: bgp.FamilyEVPN, Routes: 1})},
		seen: make(chan struct{}, 8),
	}
	r := newRetryTestReplayer(f, newScriptedTracked(), nil)
	r.request([]bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN})
	waitReplay(t, f)
	waitReplay(t, f)
	waitReplayerIdle(t, r)
	calls := f.snapshot()
	if len(calls) != 2 || !slices.Equal(calls[1], []bgp.Family{bgp.FamilyEVPN}) {
		t.Errorf("calls = %v, want the retry to replay evpn only", calls)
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

// A pass that fails after stop neither retries nor says it will.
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
	r.stop()
	close(release)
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
