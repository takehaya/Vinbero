package server

import (
	"errors"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
)

const (
	vpnReplayRetryMin = time.Second
	vpnReplayRetryMax = 30 * time.Second
	// vpnReplayMaxRetries bounds one series of retries. The delay doubles
	// from vpnReplayRetryMin up to vpnReplayRetryMax, so six retries come
	// after 1, 2, 4, 8, 16 and 30 seconds: about a minute, which outlasts a
	// transient failure (a map briefly full, a write racing a restart)
	// without replaying the loc-rib for ever on one that will not go away
	// (a bridge domain at its flood-list limit, an entry another owner
	// holds).
	vpnReplayMaxRetries = 6
	// vpnReplayFailureCooldown is how long, after a series gave up, a
	// retry asked for by a failed write (requestTrackedAfterFailure) is
	// put off. A write that keeps failing is hit again by every route event
	// that reconciles it, and each would otherwise start a new series of
	// passes. Five minutes keeps such a failure to one series (seven
	// passes) per five minutes; a request that is not caused by a failure
	// (a binding change, the source locator registration) starts a series
	// at any time. When the cool-down ends, tracked state that still failed
	// at the give-up or failed during it gets a series of its own: nothing
	// else would retry a withdrawn route, which no event hits again.
	vpnReplayFailureCooldown = 5 * time.Minute
)

// vpnReplayer re-applies the loc-rib, or only the applier's tracked state,
// on its own goroutine. A replay reads the whole rib, so it must not run
// under the VrfBgpServer mutation mutex or inside the RPC that committed the
// binding: a CNI ADD has a short deadline and other pods' RPCs share that
// mutex.
//
// The binding is already committed when a replay is requested, and the routes
// it rescues are never re-delivered, so the RPC cannot usefully report a
// failure. What a failure needs decides the retry (see
// apply.Applier.ReplayAndReconcile): a failed write is retried with the
// tracked pass alone, and a replay that could not read the rib by the whole
// replay. Retries back off and are bounded: a
// series that still fails after vpnReplayMaxRetries retries is logged once
// and dropped, except that the tracked pass is tried again when the cool-down
// (vpnReplayFailureCooldown) ends, and so is the replay of a family with
// refused routes (owed). A new request runs at once, ends any
// backoff wait, and starts a fresh series; a request caused by a failed write
// does not (see requestTrackedAfterFailure), and one caused by room freed for
// a failed write or a refused route runs without waiting out the backoff or
// the cool-down (see requestAfterFree). Requests made while a pass runs
// are merged into the next one.
//
// Everything one replayer retries shares its series and its cool-down, so
// failures that can last go to a replayer of their own: the server has one for
// the kernel routes of unicast prefixes, whose tracked pass is
// apply.Applier.ReconcileUnicast, and which is asked for no replay.
type vpnReplayer struct {
	replay func([]bgp.Family) error // runs the tracked pass after the replay
	// tracked runs the tracked pass alone; nil turns tracked-only retries
	// into nothing to do.
	tracked func() error
	logger  *zap.Logger
	// retryMin and retryMax bound the delay between failed attempts, and
	// maxRetries the attempts of one series.
	retryMin, retryMax time.Duration
	maxRetries         int
	cooldown           time.Duration

	mu sync.Mutex
	// dirty and dirtyTracked are the work to do now; retry and retryTracked
	// the work a failed attempt left, run after the backoff delay.
	dirty        map[bgp.Family]struct{}
	dirtyTracked bool
	retry        map[bgp.Family]struct{}
	retryTracked bool
	// owed are the families requestAfterFree asked to replay whose replay has
	// not succeeded yet. The applier recorded only that it refused routes of
	// them, and forgot that when it asked, so a series that gives up does not
	// drop them: they run again when the cool-down ends. The value is whether
	// a replay taken since the family was asked for covers it.
	owed map[bgp.Family]bool
	// attempts counts the failed attempts of the current series, and series
	// changes with every request, so the worker restarts its delay.
	attempts int
	// A capacity replay gets a fresh snapshot budget. If it reads
	// successfully but the same tracked pass still fails, keep the
	// number of consecutive write failures across those requests.
	writeAttempts int
	writeSeries   uint64 // first snapshot series sharing this write budget
	series        uint64
	wake          chan struct{}
	running       bool
	// A family replay requested during the cool-down may retry the
	// snapshot, but cannot lift or extend the pause for failed writes.
	cooldownReplay bool
	gaveUpAt       time.Time
	now            func() time.Time
	// cooldownEnd runs the tracked pass, and the owed replays, when the
	// cool-down ends; nil when nothing waits for that.
	cooldownEnd *time.Timer
	stopped     bool // see stop
	// worker is the goroutine that runs the passes, which stop waits for.
	worker sync.WaitGroup
}

func newVPNReplayer(replay func([]bgp.Family) error, tracked func() error, logger *zap.Logger) *vpnReplayer {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &vpnReplayer{
		replay:     replay,
		tracked:    tracked,
		logger:     logger,
		retryMin:   vpnReplayRetryMin,
		retryMax:   vpnReplayRetryMax,
		maxRetries: vpnReplayMaxRetries,
		cooldown:   vpnReplayFailureCooldown,
		now:        time.Now,
		dirty:      make(map[bgp.Family]struct{}),
		retry:      make(map[bgp.Family]struct{}),
		owed:       make(map[bgp.Family]bool),
		wake:       make(chan struct{}, 1),
	}
}

// request schedules a replay of families and returns without waiting for it.
func (r *vpnReplayer) request(families []bgp.Family) {
	if len(families) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	for _, fam := range families {
		r.dirty[fam] = struct{}{}
	}
	r.gaveUpAt = time.Time{}
	r.startLocked(false)
}

// requestTrackedAfterFailure asks for the tracked pass alone because a write
// of tracked state failed outside that pass (the applier calls it; it must
// not block). Unlike request it never restarts a series: while one runs the
// pass is merged into its next retry, with the series' delay and budget, so
// a failure that every route event hits again cannot keep passes running.
// With no series running it starts one, unless the last one gave up less
// than the cool-down ago: the pass then runs when the cool-down ends.
func (r *vpnReplayer) requestTrackedAfterFailure() {
	if r.tracked == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requestTrackedLocked()
}

func (r *vpnReplayer) requestTrackedLocked() {
	if r.stopped {
		return
	}
	// Checked first: the worker can run within the cool-down, for work
	// requestAfterFree asked for, and that must not lift it.
	if r.coolingLocked() {
		r.resumeAfterCooldownLocked()
		return
	}
	if r.running {
		r.cooldownOverLocked()
		r.retryTracked = true
		return
	}
	r.gaveUpAt = time.Time{}
	r.dirtyTracked = true
	r.startLocked(false)
}

// cooldownOverLocked is called with a worker running and the cool-down not
// running (any more). If the cool-down ended while the one attempt allowed
// within it runs, what follows is a new series with its own budget, which a
// failure of that attempt does not spend (recordFailure hands it to the new
// series).
func (r *vpnReplayer) cooldownOverLocked() {
	if r.gaveUpAt.IsZero() {
		return
	}
	r.gaveUpAt = time.Time{}
	r.cooldownReplay = false
	r.attempts, r.writeAttempts = 0, 0
	r.series++
	r.writeSeries = r.series
}

// coolingLocked reports whether the last series gave up less than the
// cool-down ago.
func (r *vpnReplayer) coolingLocked() bool {
	return !r.gaveUpAt.IsZero() && r.now().Sub(r.gaveUpAt) < r.cooldown
}

// requestAfterFree asks for a replay of families, or the tracked pass alone
// when there are none, because the applier freed room that something waits
// for: a write of tracked state that failed (an ECMP group, a VPN trigger), or
// routes of families a bound refused (the applier calls it; it must not
// block). The work may succeed now, so unlike a failure-caused request it does
// not wait out the cool-down. The tracked pass alone does not restart a series
// that runs: it joins it, with the series' budget, but without waiting out the
// backoff.
// A replay gets its own budget for reading the snapshot, since nothing
// else delivers the routes. Within the cool-down, its tracked pass runs
// with the snapshot but a failed write still waits for the original deadline.
// The tracked pass alone starts a series when none runs, except within
// the cool-down, where it gets one attempt. If that fails the cool-down
// starts again. A request after the pause starts a new series even if
// that attempt still runs.
func (r *vpnReplayer) requestAfterFree(families []bgp.Family) {
	if len(families) == 0 && r.tracked == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	if len(families) > 0 {
		for _, fam := range families {
			r.dirty[fam] = struct{}{}
			r.owed[fam] = false
		}
		r.startLocked(true)
		return
	}
	r.dirtyTracked = true
	if r.running {
		if !r.coolingLocked() {
			r.cooldownOverLocked()
		}
		select {
		case r.wake <- struct{}{}:
		default:
		}
		return
	}
	once := r.coolingLocked()
	if !once {
		// The cool-down is over, though its end may not have run yet: this
		// is a series like any other, which a failure joins.
		r.gaveUpAt = time.Time{}
	}
	r.startLocked(false)
	if once {
		r.attempts = r.maxRetries
	}
}

// resumeAfterCooldownLocked asks for the tracked pass and the owed replays
// again when the cool-down ends, unless that is already arranged.
func (r *vpnReplayer) resumeAfterCooldownLocked() {
	if r.cooldownEnd != nil {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(r.cooldown-r.now().Sub(r.gaveUpAt), func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.cooldownEnd == t {
			r.cooldownEnd = nil
			// Waits again if a later attempt started the cool-down again,
			// joins a running series, or starts one, which runs the owed
			// replays too.
			r.requestTrackedLocked()
		}
	})
	r.cooldownEnd = t
}

// cancelCooldownEndLocked drops what resumeAfterCooldownLocked arranged.
func (r *vpnReplayer) cancelCooldownEndLocked() {
	if r.cooldownEnd != nil {
		r.cooldownEnd.Stop()
		r.cooldownEnd = nil
	}
}

// stop ends the retries, for the daemon's shutdown: no pass starts after it,
// and later requests do nothing. A pass already running is waited for, so
// that nothing it writes comes after what the shutdown does next (the
// exporter's withdrawals, the end of BGP, the cleanup of the FIB). It must
// not be called from a pass.
func (r *vpnReplayer) stop() {
	r.mu.Lock()
	r.stopped = true
	r.cancelCooldownEndLocked()
	select {
	case r.wake <- struct{}{}:
	default:
	}
	r.mu.Unlock()
	r.worker.Wait()
}

// startLocked starts a fresh series, which also does what waited for the end
// of a cool-down (the owed replays, and the tracked pass, which every pass
// includes): what was waiting for a retry runs now with the new request, the
// worker wakes from backoff and the snapshot gets a fresh budget.
// A capacity replay preserves a running series of failed writes.
func (r *vpnReplayer) startLocked(capacityReplay bool) {
	r.series++
	if !capacityReplay || !r.running || !r.gaveUpAt.IsZero() {
		r.writeAttempts = 0
		r.writeSeries = r.series
	}
	r.cooldownReplay = capacityReplay && r.coolingLocked()
	if capacityReplay && !r.cooldownReplay {
		r.gaveUpAt = time.Time{}
	}
	for fam := range r.retry {
		r.dirty[fam] = struct{}{}
	}
	clear(r.retry)
	r.dirtyTracked = r.dirtyTracked || r.retryTracked
	r.retryTracked = false
	r.attempts = 0
	r.cancelCooldownEndLocked()
	if !r.running {
		// With a worker running they are in its hands already.
		r.owedDueLocked()
		r.running = true
		r.worker.Go(r.run)
		return
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// owedDueLocked makes the owed replays due now.
func (r *vpnReplayer) owedDueLocked() {
	for fam := range r.owed {
		r.dirty[fam] = struct{}{}
	}
}

// replayed records that the replay of families did not leave those in again
// to be replayed, so they are owed no more. One asked for since the replay
// started stays owed.
func (r *vpnReplayer) replayed(families, again []bgp.Family, againTracked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !againTracked {
		r.writeAttempts = 0
	}
	for _, fam := range families {
		if r.owed[fam] && !slices.Contains(again, fam) {
			delete(r.owed, fam)
		}
	}
}

// handOffFailureLocked counts a failed write against its own budget.
// It reports whether a newer request will retry the work and whether
// write retries paused while a snapshot still has a retry budget.
func (r *vpnReplayer) handOffFailureLocked(series uint64, again []bgp.Family, againTracked bool) (handedOff, pausedWrites bool) {
	// A snapshot retry can outlast the pause. Its failure belongs
	// to the old series, even if no live write woke the new one.
	if r.cooldownReplay && !r.coolingLocked() {
		r.cooldownOverLocked()
	}
	// A new capacity request can arrive during the pass. Its new
	// snapshot budget does not erase an in-flight write failure.
	if againTracked && series >= r.writeSeries {
		r.writeAttempts++
	}
	handedOff = r.series != series
	if handedOff {
		for _, fam := range again {
			r.dirty[fam] = struct{}{}
		}
		r.dirtyTracked = r.dirtyTracked || againTracked
	}
	// If the snapshot is also out of retries, recordFailure handles
	// both together. Otherwise start the write pause independently.
	retryRead := handedOff || (len(again) != 0 && r.attempts < r.maxRetries)
	if retryRead && r.writeAttempts > r.maxRetries && r.gaveUpAt.IsZero() {
		r.gaveUpAt = r.now()
		r.cooldownReplay = true
		pausedWrites = true
	}
	return handedOff, pausedWrites
}

func (r *vpnReplayer) recordFailure(
	series uint64,
	again []bgp.Family,
	againTracked bool,
	failing int,
	delay time.Duration,
	err error,
) bool {
	r.mu.Lock()
	if r.stopped {
		r.running = false
		r.mu.Unlock()
		return true
	}
	handedOff, pausedWrites := r.handOffFailureLocked(series, again, againTracked)
	if pausedWrites {
		// Log after releasing the worker lock, including on a handoff.
		defer r.logger.Error("pausing retries of failed writes during loc-rib replay",
			zap.Int("retries", r.maxRetries), zap.Int("still_failing", failing),
			zap.Duration("cooldown", r.cooldown), zap.Error(err))
	}
	if handedOff {
		r.mu.Unlock()
		return false
	}
	r.attempts++
	if againTracked && len(again) == 0 {
		r.attempts = max(r.attempts, r.writeAttempts)
	}
	// Only reading the snapshot gets a retry budget during the
	// pause. Leave unread families with the worker or its timer,
	// exactly as at an ordinary give-up, but keep the deadline.
	paused := r.cooldownReplay
	if r.attempts > r.maxRetries || (paused && len(again) == 0) {
		r.attempts = 0
		if !paused {
			r.gaveUpAt = r.now()
		}
		// Work requested during the last attempt without starting a series
		// (requestAfterFree) still runs, once: its failure gives up at once.
		// Every such attempt runs the tracked pass and takes the owed replays
		// along, so nothing else waits for the end of the cool-down unless it
		// fails.
		pending := len(r.dirty) > 0 || r.dirtyTracked
		resume := !pending && (againTracked || r.retryTracked || len(r.owed) > 0)
		if resume {
			r.resumeAfterCooldownLocked()
		}
		r.retryTracked = false
		clear(r.retry)
		if pending {
			r.owedDueLocked()
			r.attempts = r.maxRetries
		} else {
			r.running = false
		}
		r.mu.Unlock()
		if paused && len(again) == 0 {
			return !pending
		}
		r.logger.Error("giving up this series of retries of failed writes",
			zap.Int("retries", r.maxRetries), zap.Int("still_failing", failing),
			zap.Any("families", again), zap.Bool("tracked", againTracked),
			zap.Bool("retry_after_cooldown", resume), zap.Duration("cooldown", r.cooldown), zap.Error(err))
		return !pending
	}
	for _, fam := range again {
		r.retry[fam] = struct{}{}
	}
	r.retryTracked = r.retryTracked || againTracked
	r.mu.Unlock()
	r.logger.Warn("writes failed; retrying",
		zap.Any("families", again), zap.Bool("tracked", againTracked),
		zap.Int("still_failing", failing), zap.Duration("retry_in", delay), zap.Error(err))
	return false
}

type replayBatch struct {
	families []bgp.Family
	tracked  bool
	wait     bool
	done     bool
}

func (r *vpnReplayer) takeReplayBatch(series *uint64, delay *time.Duration) replayBatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		r.running = false
		return replayBatch{done: true}
	}
	if r.cooldownReplay && !r.coolingLocked() {
		r.cooldownOverLocked()
	}
	if r.series != *series {
		*series, *delay = r.series, r.retryMin
	}
	if len(r.dirty) == 0 && !r.dirtyTracked {
		if len(r.retry) == 0 && !r.retryTracked {
			r.running = false
			return replayBatch{done: true}
		}
		if r.cooldownReplay {
			// A failed snapshot must not keep the worker asleep
			// past the deadline for retrying tracked writes.
			*delay = min(*delay, r.cooldown-r.now().Sub(r.gaveUpAt))
		}
		return replayBatch{wait: true}
	}
	families, tracked := r.takeDirtyLocked()
	if r.cooldownReplay && len(families) == 0 {
		// A separate requestAfterFree(nil) arrived during the replay.
		// It gets the same single attempt as when the worker is idle.
		r.cooldownReplay = false
		r.attempts = r.maxRetries
	}
	select {
	case <-r.wake:
	default:
	}
	return replayBatch{families: families, tracked: tracked}
}

func (r *vpnReplayer) executeReplayBatch(batch replayBatch, series uint64, delay time.Duration) bool {
	start := time.Now()
	var err error
	switch {
	case len(batch.families) > 0:
		err = r.replay(batch.families)
	case batch.tracked:
		err = r.tracked()
	}
	again, againTracked, failing := classifyReplayError(err, batch.families)
	r.replayed(batch.families, again, againTracked)
	if len(again) == 0 && !againTracked {
		if len(batch.families) > 0 {
			r.logger.Info("replayed loc-rib",
				zap.Any("families", batch.families), zap.Duration("took", time.Since(start)))
		}
		return false
	}
	return r.recordFailure(series, again, againTracked, failing, delay, err)
}

func (r *vpnReplayer) run() {
	delay := r.retryMin
	var series uint64
	for {
		batch := r.takeReplayBatch(&series, &delay)
		if batch.done {
			return
		}
		if batch.wait {
			r.backoff(delay)
			delay = min(delay*2, r.retryMax)
			continue
		}
		if r.executeReplayBatch(batch, series, delay) {
			return
		}
	}
}

// takeDirtyLocked takes the work to do now: the families to replay and
// whether to run the tracked pass. What it takes, a retry waiting for its
// backoff need not do again (a replay runs the tracked pass after it), so
// that retry is dropped. The caller holds r.mu.
func (r *vpnReplayer) takeDirtyLocked() ([]bgp.Family, bool) {
	if r.dirtyTracked {
		// The pass runs now; families waiting for a retry ride along as a
		// replay, which runs the pass after it, instead of waiting for it
		// to spend the budget they were retried with.
		for fam := range r.retry {
			r.dirty[fam] = struct{}{}
		}
	}
	families := make([]bgp.Family, 0, len(r.dirty))
	for fam := range r.dirty {
		families = append(families, fam)
		if _, owed := r.owed[fam]; owed {
			r.owed[fam] = true
		}
		delete(r.retry, fam)
	}
	clear(r.dirty)
	tracked := r.dirtyTracked
	r.dirtyTracked = false
	if tracked || len(families) > 0 {
		r.retryTracked = false
	}
	return families, tracked
}

// backoff waits delay, or less when a request wakes it, and then makes the
// waiting retries due.
func (r *vpnReplayer) backoff(delay time.Duration) {
	t := time.NewTimer(delay)
	select {
	case <-t.C:
	case <-r.wake:
		t.Stop()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for fam := range r.retry {
		r.dirty[fam] = struct{}{}
	}
	clear(r.retry)
	r.dirtyTracked = r.dirtyTracked || r.retryTracked
	r.retryTracked = false
}

// classifyReplayError says what a failed pass needs: the families to replay
// again, whether the tracked pass alone must run again, and how many writes
// are still failing (0 when unknown). families is what the pass replayed.
// Before the session starts every route still arrives after the binding, so
// bgp.ErrSessionNotStarted needs nothing.
func classifyReplayError(err error, families []bgp.Family) (again []bgp.Family, tracked bool, failing int) {
	seen := map[bgp.Family]bool{}
	add := func(fams ...bgp.Family) {
		for _, f := range fams {
			if !seen[f] {
				seen[f] = true
				again = append(again, f)
			}
		}
	}
	var visit func(error)
	visit = func(e error) {
		if e == nil {
			return
		}
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, c := range j.Unwrap() {
				visit(c)
			}
			return
		}
		var tw *apply.TrackedWriteError
		switch {
		case errors.Is(e, bgp.ErrSessionNotStarted):
		case errors.As(e, &tw):
			tracked = true
			failing += tw.Failed()
		case len(families) == 0:
			// The tracked pass alone failed in a way it did not count.
			tracked = true
		default:
			// The replay itself failed (the rib could not be read).
			add(families...)
		}
	}
	visit(err)
	return again, tracked, failing
}
