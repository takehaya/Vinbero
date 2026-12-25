package cplane

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// recoveryManager is the custom behavior with max_paths 2, live batches of
// one event, the replay after a strict input failure after delay (at most
// maxDelay), and the warnings it logs.
func recoveryManager(t *testing.T, delay, maxDelay time.Duration) (*Manager, *fakeSource, *fakeHeadendOps, *plugin, *observer.ObservedLogs) {
	t.Helper()
	m, src, ops := customInputManager(t, BackendNative, customInputPolicy(1, 2))
	core, logs := observer.New(zapcore.InfoLevel)
	m.mu.Lock()
	m.logger = zap.New(core)
	p := m.plugins["custom-behavior"]
	m.mu.Unlock()
	p.ops.mu.Lock()
	p.ops.recovery.delay, p.ops.recovery.maxDelay = delay, maxDelay
	p.ops.mu.Unlock()
	return m, src, ops, p, logs
}

func recoveryFailures(p *plugin) int {
	p.ops.mu.Lock()
	defer p.ops.mu.Unlock()
	return p.ops.recovery.failures
}

func snapshotCount(src *fakeSource) int {
	src.mu.Lock()
	defer src.mu.Unlock()
	return src.snapshots
}

func strictFailureWarnings(logs *observer.ObservedLogs) int {
	return logs.FilterMessageSnippet("input failed and all of its outputs were removed").Len()
}

// A peer that advertises a new path before it withdraws the old one takes
// the plugin over max_paths for a moment. Every output goes, and once the
// old path is withdrawn the host replays the input on its own and the
// plugin declares again.
func TestStrictInputFailureRecoversOnceTheCausePasses(t *testing.T) {
	m, src, ops, p, logs := recoveryManager(t, 20*time.Millisecond, 100*time.Millisecond)
	r0 := customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false)
	r1 := customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false)
	r2 := customInputRoute(t, "10.1.2.0/24", "fd00:2::3", "65000:1", false)
	src.setRib(r0, r1)
	src.emit("custom-behavior", r0)
	src.emit("custom-behavior", r1)
	waitDelivered(t, m, "custom-behavior")
	if ops.countV4() != 2 {
		t.Fatalf("entries %v, want the two paths within max_paths", sortedV4(ops))
	}

	src.setRib(r0, r1, r2)
	src.emit("custom-behavior", r2)
	waitFor(t, "the strict input failure", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return strings.Contains(st.InputFault, "max_paths") && ops.countV4() == 0
	})

	src.setRib(r1, r2)
	src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "", "", true))
	waitFor(t, "the recovery", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.InputReady && st.InputFault == "" &&
			slices.Equal(sortedV4(ops), []string{"10.1.1.0/24", "10.1.2.0/24"})
	})
	if n := strictFailureWarnings(logs); n != 1 {
		t.Fatalf("%d warnings for one strict failure, want 1", n)
	}
	if logs.FilterMessageSnippet("input was replayed whole after an input failure").Len() != 1 {
		t.Fatal("the recovery was not logged")
	}
	if recoveryFailures(p) == 0 {
		t.Fatal("the run of failures was forgotten before its quiet time")
	}
}

// A plugin that stays over its limit is replayed again and again, with a
// wait that doubles up to its bound. Each replay counts once however many
// of its batches fail, the log names the cause once, and the input fault
// names it and when the next replay starts.
func TestStrictInputFailureReplaysWithABoundedWait(t *testing.T) {
	m, src, ops, p, logs := recoveryManager(t, 10*time.Millisecond, 40*time.Millisecond)
	routes := resyncRoutes(t, 4)
	src.setRib(routes...)
	before := snapshotCount(src)
	failedAt := time.Now()
	for _, r := range routes[:3] {
		src.emit("custom-behavior", r)
	}
	waitFor(t, "five strict failures in a row", func() bool { return recoveryFailures(p) >= 5 })
	// The four replays waited 10, 20, 40 and 40 ms.
	if took := time.Since(failedAt); took < 110*time.Millisecond {
		t.Fatalf("five failures in %s: the replays did not wait", took)
	}
	// The wait grows long, so the state stays still between replays.
	p.ops.mu.Lock()
	p.ops.recovery.delay, p.ops.recovery.maxDelay = time.Hour, time.Hour
	failed := p.ops.recovery.failures
	p.ops.mu.Unlock()
	waitFor(t, "a replay that fails and waits an hour", func() bool { return recoveryFailures(p) > failed })
	// Every replay hands the plugin two paths too many, in batches of
	// one: two failing batches, one failure, and no further replay.
	failures, replays := recoveryFailures(p), snapshotCount(src)-before
	if failures != replays+1 {
		t.Fatalf("%d failures in %d replays, want one live failure and one per replay", failures, replays)
	}
	if ops.countV4() != 0 {
		t.Fatalf("entries %v while the input is over max_paths", sortedV4(ops))
	}
	st, _ := m.StatsFor("custom-behavior")
	if st.InputReady || !strings.Contains(st.InputFault, "max_paths") || !strings.Contains(st.InputFault, "the host replays the input in") {
		t.Fatalf("ready %v, fault %q, want the max_paths failure and the next replay", st.InputReady, st.InputFault)
	}
	if n := strictFailureWarnings(logs); n != 1 {
		t.Fatalf("%d warnings for one cause, want 1", n)
	}
	r := inputRecovery{delay: 10 * time.Millisecond, maxDelay: 40 * time.Millisecond}
	waits := []time.Duration{r.wait(1), r.wait(2), r.wait(3), r.wait(9)}
	if want := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond, 40 * time.Millisecond}; !slices.Equal(waits, want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
}

// The default wait starts at a second and doubles up to five minutes.
func TestStrictInputRecoveryWaits(t *testing.T) {
	var r inputRecovery
	var got []time.Duration
	for n := 1; n <= 11; n++ {
		got = append(got, r.wait(n))
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300}
	for i := range want {
		want[i] *= time.Second
	}
	if !slices.Equal(got, want) {
		t.Fatalf("waits %v, want %v", got, want)
	}
	if r.wait(1000) != 5*time.Minute {
		t.Fatal("the wait is not bounded")
	}
}

// A strict failure counts once per replay, and the log names it once per
// cause; the replay it asks for waits.
func TestStrictInputFailureCountsOncePerReplay(t *testing.T) {
	p, _ := compositionOps(t)
	p.mu.Lock()
	p.recovery.delay, p.recovery.maxDelay = time.Hour, 4*time.Hour
	p.mu.Unlock()
	failures := func() (int, time.Time) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.recovery.failures, p.recovery.at
	}
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	n, at := failures()
	if n != 1 || time.Until(at) < 59*time.Minute {
		t.Fatalf("failures %d, replay in %s; want 1, in an hour", n, time.Until(at))
	}
	if _, ok := p.takeStrictFailureNotice(); !ok {
		t.Fatal("the first failure was not noticed")
	}
	if p.takeInputRecoveryReplay() {
		t.Fatal("the replay did not wait")
	}
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	if n2, at2 := failures(); n2 != 1 || !at2.Equal(at) {
		t.Fatalf("a later batch of the failed input counted: failures %d", n2)
	}
	if _, ok := p.takeStrictFailureNotice(); ok {
		t.Fatal("a later batch of the failed input was noticed")
	}
	p.beginInputReplay()
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	if n, at = failures(); n != 2 || time.Until(at) < 119*time.Minute {
		t.Fatalf("failures %d, replay in %s; want 2, in two hours", n, time.Until(at))
	}
	if _, ok := p.takeStrictFailureNotice(); ok {
		t.Fatal("the same cause was noticed again")
	}
	p.beginInputReplay()
	if err := p.failInput("input: missing route"); err != nil {
		t.Fatal(err)
	}
	if notice, ok := p.takeStrictFailureNotice(); !ok || notice.reason != "input: missing route" {
		t.Fatalf("a new cause was not noticed: %+v", notice)
	}
}

// A strict failure keeps the replay a lost input asked for, and does not
// make it wait.
func TestStrictInputFailureKeepsARecoveryAskedFor(t *testing.T) {
	p, _ := compositionOps(t)
	p.mu.Lock()
	p.recovery.delay = time.Hour
	p.mu.Unlock()
	p.noteInputLoss()
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	if !p.takeInputRecoveryReplay() {
		t.Fatal("the strict failure cancelled or delayed the replay the lost input asked for")
	}
}

// A plugin that dies while a replay waits keeps the fault it died of, and
// is not replayed.
func TestStrictInputRecoveryDoesNotReplayADeadPlugin(t *testing.T) {
	m, src, _, p, _ := recoveryManager(t, 300*time.Millisecond, 300*time.Millisecond)
	routes := resyncRoutes(t, 3)
	src.setRib(routes...)
	for _, r := range routes {
		src.emit("custom-behavior", r)
	}
	waitFor(t, "the replay to be scheduled", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return p.recoveryTimer != nil
	})
	m.markPluginDeadOf(p, "stopped by the test")
	before := snapshotCount(src)
	time.Sleep(600 * time.Millisecond)
	// Whatever the timer did, a retry finds nothing to replay either.
	m.mu.Lock()
	m.repayInputRecoveryLocked(p)
	m.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if n := snapshotCount(src); n != before {
		t.Fatalf("a dead plugin was replayed %d times", n-before)
	}
	st, _ := m.StatsFor("custom-behavior")
	if !st.Dead || st.InputFault != "stopped by the test" {
		t.Fatalf("dead %v, fault %q; want the fault it died of", st.Dead, st.InputFault)
	}
}

// A later batch of the input that failed does not ask again for the
// replay that was taken and is about to begin.
func TestStrictInputFailureDoesNotRenewATakenReplay(t *testing.T) {
	p, _ := compositionOps(t)
	p.mu.Lock()
	p.recovery.delay = time.Nanosecond
	p.mu.Unlock()
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	if !p.takeInputRecoveryReplay() {
		t.Fatal("the replay was not asked for")
	}
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	if p.takeInputRecoveryReplay() {
		t.Fatal("a later batch of the failed input asked for a second replay at once")
	}
}

// A replay that begins while the cleanup is owed cannot publish; once the
// cleanup is done, another is asked for, even if the replay asked for was
// taken before the cleanup failed again. It waits as one after a replay
// that failed: a cleanup that fails now and then must not start a replay
// each time.
func TestReplayBeganDuringACleanupAsksForAnother(t *testing.T) {
	p, f := compositionOps(t)
	p.mu.Lock()
	p.recovery.delay = time.Nanosecond
	p.mu.Unlock()
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	if !p.takeInputRecoveryReplay() {
		t.Fatal("the replay was not asked for")
	}
	p.mu.Lock()
	p.recovery.delay, p.recovery.maxDelay = time.Hour, 4*time.Hour
	p.mu.Unlock()
	f.failV6Inventory = true
	oweCleanupAgain(p)
	p.RetryPending()
	if _, _, pending := p.InputState(); !pending {
		t.Fatal("the cleanup did not fail")
	}
	p.beginInputReplay()
	if err := p.finishInputReplay(); err == nil {
		t.Fatal("a replay that began during the cleanup was published")
	}
	f.failV6Inventory = false
	p.RetryPending()
	// It waits like a replay that failed: the second in a row.
	p.mu.Lock()
	failures, wait := p.recovery.failures, time.Until(p.recovery.at)
	p.mu.Unlock()
	if failures != 2 || wait <= time.Hour {
		t.Fatalf("failures %d, wait %s; want the second failure, waiting two hours", failures, wait)
	}
	if p.takeInputRecoveryReplay() {
		t.Fatal("the replay was taken before its wait was over")
	}
	p.mu.Lock()
	p.recovery.at = time.Now()
	p.mu.Unlock()
	if !p.takeInputRecoveryReplay() {
		t.Fatal("no replay was asked for after the cleanup")
	}
}

// A failure within the quiet minute after the replay that recovered the
// input continues the run; one after it starts a new run.
func TestStrictInputRecoveryQuietMinute(t *testing.T) {
	p, _ := compositionOps(t)
	t0 := time.Now()
	fail := func(at time.Time) int {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.replayBeganLocked()
		p.askRecoveryAfterStrictFailureLocked("input: max_paths exceeded", at)
		return p.recovery.failures
	}
	recover := func(at time.Time) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.noteRecoveredLocked(at)
	}
	fail(t0)
	recover(t0.Add(time.Second))
	if n := fail(t0.Add(2 * time.Second)); n != 2 {
		t.Fatalf("a failure within the quiet minute counted %d, want 2", n)
	}
	recover(t0.Add(3 * time.Second))
	if n := fail(t0.Add(3*time.Second + inputRecoveryQuiet)); n != 1 {
		t.Fatalf("a failure after the quiet minute counted %d, want 1", n)
	}
}

// The warning of a strict failure says whether the outputs are gone or
// their removal is still owed.
func TestStrictInputFailureWarningNamesAFailedRemoval(t *testing.T) {
	m, src, ops, _, logs := recoveryManager(t, time.Hour, time.Hour)
	r0 := customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false)
	r1 := customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false)
	r2 := customInputRoute(t, "10.1.2.0/24", "fd00:2::3", "65000:1", false)
	src.emit("custom-behavior", r0)
	src.emit("custom-behavior", r1)
	waitDelivered(t, m, "custom-behavior")
	ops.failDelete("10.1.0.0/24")
	src.emit("custom-behavior", r2)
	waitFor(t, "the strict failure's warning", func() bool {
		return logs.FilterMessageSnippet("removing its outputs is not done").Len() == 1
	})
	if n := strictFailureWarnings(logs); n != 0 {
		t.Fatalf("%d warnings said every output was removed while one was left", n)
	}
}

// oweCleanupAgain makes the input cleanup owed again after the replay that
// recovers the input was taken, without a failure that asks for one: the
// state a cleanup owed to the end of a handover leaves.
func oweCleanupAgain(p *PluginOps) {
	p.mu.Lock()
	p.inputCleanupPending = true
	p.mu.Unlock()
}

// takeReplayThenFailCleanup takes the replay asked for once the cleanup
// is done, then begins it while a cleanup that failed again is owed.
func takeReplayThenFailCleanup(t *testing.T, p *PluginOps, f *serviceFake) {
	t.Helper()
	p.RetryPending()
	p.mu.Lock()
	p.recovery.at = time.Now()
	p.mu.Unlock()
	if !p.takeInputRecoveryReplay() {
		t.Fatal("the replay was not asked for")
	}
	f.failV6Inventory = true
	oweCleanupAgain(p)
	p.RetryPending()
	f.failV6Inventory = false
	p.beginInputReplay()
	if _, _, pending := p.InputState(); !pending {
		t.Fatal("the replay did not begin during a cleanup")
	}
}

// A replay that began during a cleanup and then fails for a new cause
// names that cause once.
func TestReplayBeganDuringACleanupNamesANewCause(t *testing.T) {
	p, f := compositionOps(t)
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.takeStrictFailureNotice(); !ok {
		t.Fatal("the first failure was not named")
	}
	takeReplayThenFailCleanup(t, p, f)
	_ = p.failInput("input: missing path identity")
	n, ok := p.takeStrictFailureNotice()
	if !ok || n.reason != "input: missing path identity" {
		t.Fatalf("notice %+v, %v; want the new cause named", n, ok)
	}
	_ = p.failInput("input: missing path identity")
	if _, ok := p.takeStrictFailureNotice(); ok {
		t.Fatal("a later batch named the cause again")
	}
}

// A lost input whose replay began during a cleanup waits like a failed
// replay, but is not called a strict failure.
func TestReplayBeganDuringACleanupAfterALossIsNotStrict(t *testing.T) {
	p, f := compositionOps(t)
	p.noteInputLoss()
	takeReplayThenFailCleanup(t, p, f)
	if _, fault, _ := p.inputStateForStats(); strings.Contains(fault, "strict") {
		t.Fatalf("fault %q calls a lost input a strict failure", fault)
	}
	p.mu.Lock()
	p.recovery.at = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if _, fault, _ := p.inputStateForStats(); !strings.Contains(fault, "replays the input once its outputs are removed") {
		t.Fatalf("fault %q; want the replay said to wait for the removal", fault)
	}
	p.RetryPending()
	p.mu.Lock()
	p.recovery.at = time.Now()
	p.mu.Unlock()
	if !p.takeInputRecoveryReplay() {
		t.Fatal("no replay was asked for after the cleanup")
	}
	p.beginInputReplay()
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	reason, failures, ok := p.takeRecovered()
	if !ok || reason != "delivery queue lost input" || failures != 1 {
		t.Fatalf("recovered %q after %d, %v; want the lost input named", reason, failures, ok)
	}
}

// A strict failure after a replay recovered the input is named again even
// when the replay it fails in began during a cleanup of a lost input.
func TestStrictFailureAfterARecoveryAndALossIsNamed(t *testing.T) {
	p, f := compositionOps(t)
	if err := p.failInput("input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	p.takeStrictFailureNotice()
	p.RetryPending()
	p.mu.Lock()
	p.recovery.at = time.Now()
	p.mu.Unlock()
	if !p.takeInputRecoveryReplay() {
		t.Fatal("the replay was not asked for")
	}
	p.beginInputReplay()
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	p.takeRecovered()
	p.noteInputLoss()
	takeReplayThenFailCleanup(t, p, f)
	p.mu.Lock()
	failures := p.recovery.failures
	p.mu.Unlock()
	if failures != 1 {
		t.Fatalf("the lost input continued the run: failure %d in a row, want 1", failures)
	}
	_ = p.failInput("input: max_paths exceeded")
	if n, ok := p.takeStrictFailureNotice(); !ok || n.reason != "input: max_paths exceeded" {
		t.Fatalf("notice %+v, %v; want the failure that came back named", n, ok)
	}
}

// A removal owed to the end of a handover is not said to be done.
func TestStrictInputFailureWarningNamesARemovalOwedToAHandover(t *testing.T) {
	m, _, _, p, logs := recoveryManager(t, time.Hour, time.Hour)
	forceGeneration(p.ops, genTakingOver)
	t.Cleanup(func() { forceGeneration(p.ops, genHolds) })
	if err := m.failInputStrictly(p, "input: max_paths exceeded"); err != nil {
		t.Fatal(err)
	}
	if _, _, pending := p.ops.InputState(); !pending {
		t.Fatal("the removal was not left to the handover")
	}
	if logs.FilterMessageSnippet("removing its outputs is not done").Len() != 1 || strictFailureWarnings(logs) != 0 {
		t.Fatalf("warnings %v; want the removal said not done", logs.All())
	}
}

// A strict failure after a recovery and then a lost input whose replay
// began cleanly starts a run of its own, as it does when that replay
// began during a cleanup.
func TestStrictFailureAfterARecoveryAndACleanLossStartsAgain(t *testing.T) {
	p, _ := compositionOps(t)
	replay := func() {
		t.Helper()
		p.RetryPending()
		p.mu.Lock()
		p.recovery.at = time.Now()
		p.mu.Unlock()
		if !p.takeInputRecoveryReplay() {
			t.Fatal("the replay was not asked for")
		}
		p.beginInputReplay()
		if err := p.finishInputReplay(); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		_ = p.failInput("input: max_paths exceeded")
		replay()
	}
	p.noteInputLoss()
	// The recovery is said with the run it ended.
	if reason, failures, ok := p.takeRecovered(); !ok || failures != 3 || reason != "input: max_paths exceeded" {
		t.Fatalf("recovered %q after %d, %v; want the run of 3", reason, failures, ok)
	}
	replay()
	_ = p.failInput("input: max_paths exceeded")
	p.mu.Lock()
	failures := p.recovery.failures
	p.mu.Unlock()
	if failures != 1 {
		t.Fatalf("failure %d in a row after a lost input, want 1", failures)
	}
	if n, ok := p.takeStrictFailureNotice(); !ok || n.failures != 1 {
		t.Fatalf("notice %+v, %v; want the failure named as the first", n, ok)
	}
}

// A trap after a recovery ends the run as a lost input does.
func TestStrictFailureAfterARecoveryAndATrapStartsAgain(t *testing.T) {
	p, _ := compositionOps(t)
	for range 3 {
		_ = p.failInput("input: max_paths exceeded")
		p.RetryPending()
		p.mu.Lock()
		p.recovery.at = time.Now()
		p.mu.Unlock()
		if !p.takeInputRecoveryReplay() {
			t.Fatal("the replay was not asked for")
		}
		p.beginInputReplay()
		if err := p.finishInputReplay(); err != nil {
			t.Fatal(err)
		}
	}
	_ = p.failInputSparing("trap: unreachable")
	_ = p.failInput("input: max_paths exceeded")
	p.mu.Lock()
	failures := p.recovery.failures
	p.mu.Unlock()
	if failures != 1 {
		t.Fatalf("failure %d in a row after a trap, want 1", failures)
	}
}
