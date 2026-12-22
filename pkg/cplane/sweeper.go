package cplane

import (
	"sync"
	"time"
)

// sweeper is the goroutine that removes a plugin's condemned groups when
// nothing else will soon: a dropped event's at once, the others when the
// stale bound passes, and failed removals again after a delay. It is
// neither the BGP watch goroutine, which must not block on the maps, nor
// the plugin's worker, which may be inside a long call.
type sweeper struct {
	kick      chan struct{}
	fence     chan chan bool
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// startSweeper runs sweep whenever woken and again after the wait it
// returns (zero: until woken).
func startSweeper(sweep func() time.Duration) *sweeper {
	s := &sweeper{
		kick:  make(chan struct{}, 1),
		fence: make(chan chan bool),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	go s.run(sweep)
	return s
}

func (s *sweeper) run(sweep func() time.Duration) {
	defer close(s.done)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-s.stop:
			return
		case idle := <-s.fence:
			idle <- len(s.kick) == 0
			continue
		case <-s.kick:
		case <-timer.C:
		}
		timer.Stop()
		if next := sweep(); next > 0 {
			timer.Reset(next)
		}
	}
}

// waitIdle blocks until any queued wake and in-flight sweep have finished
// and the sweeper is parked at its select loop, which answers the fence
// between sweeps and says whether a wake is queued.
func (s *sweeper) waitIdle() {
	for {
		idle := make(chan bool, 1)
		select {
		case s.fence <- idle:
			if <-idle {
				return
			}
		case <-s.done:
			return
		}
	}
}

// wake never blocks: it runs on the BGP watch goroutine.
func (s *sweeper) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *sweeper) close() {
	s.closeOnce.Do(func() { close(s.stop) })
	<-s.done
}

// sweepCondemned removes the condemned groups that are due (all of them
// with all), and the ones whose removal failed when their retry is due or
// with retry. It returns how long until the next is due.
//
// One sweep runs at a time. The worker, the sweeper and a teardown all
// sweep, and the due condemnations are taken before the apply lock: without
// this, a sweep finding nothing due because another had just taken them
// would return before their removal, and what runs after a delivery (the
// restart after a failed one) could begin with them still installed.
func (p *PluginOps) sweepCondemned(all, retry bool) time.Duration {
	t := p.groups.sources
	if t == nil {
		return 0
	}
	t.sweepMu.Lock()
	defer t.sweepMu.Unlock()
	now := time.Now()
	if t.cleanupDue(now) {
		// An owed or failed input cleanup, run off the BGP watch goroutine
		// and retried within the stale bound.
		p.retryInputCleanup()
	}
	due, retryDue := t.takeDue(now, all)
	if len(due) > 0 || retryDue || (retry && t.failing()) {
		p.removeDueCondemned(t, now, due)
	}
	return t.nextWake(now)
}

// removeDueCondemned removes the condemned groups a sweep took, under the
// apply lock. The lock is released by defer: a teardown that panics here
// must not leave it held, or the registration's exit, which fences the new
// generation under it, would wait for ever.
func (p *PluginOps) removeDueCondemned(t *sourceTracker, now time.Time, due []condemnation) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	for _, c := range due {
		p.groups.condemn(c.key, c.gen)
	}
	err := p.removeCondemnedLocked()
	t.noteRemoval(now, len(p.groups.condemned), err)
}

// sweepBeforeFail removes the condemned groups the failing delivery made
// due before the instance is restarted: the worker calls its onFail inside
// the delivery, ahead of what it does after one.
func sweepBeforeFail(p *PluginOps, fail func(error)) func(error) {
	return func(err error) {
		p.sweepDelivered()
		fail(err)
	}
}

// sweepDelivered removes what the delivery that just returned condemned.
func (p *PluginOps) sweepDelivered() { p.groups.sources.delivered(); p.sweepCondemned(false, false) }

// removeUnshownSources runs when a replay is published: a group naming a
// source the replay did not show in the group's context is removed,
// whether or not the plugin stated its declaration complete.
func (p *PluginOps) removeUnshownSources() {
	t := p.groups.sources
	if t == nil {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	unshown, gen, open := t.published(p.groups.groups)
	if !open {
		return
	}
	for _, key := range unshown {
		p.groups.condemn(key, gen)
	}
	err := p.removeCondemnedLocked()
	t.noteRemoval(time.Now(), len(p.groups.condemned), err)
}

// settleCondemned removes every condemned group of a plugin whose worker
// stopped, so none is handed to a successor. One that still cannot be
// removed leaves the handoff unclean, and the successor flushes.
func (p *PluginOps) settleCondemned() {
	if p.groups.sources == nil {
		return
	}
	if p.groups.sources.report() {
		// Lost before the sweeper reported it: the handoff is not clean.
		p.noteStrictInputLoss()
	}
	p.applyMu.Lock()
	lossLive := p.groups.sources.lossAffects(p.groups.groups)
	p.applyMu.Unlock()
	if lossLive {
		// A live input-loss condemnation (kept for T_stale) is about to be
		// drained by sweepCondemned(true, true); record the unclean handoff
		// first so the successor flushes instead of inheriting partially.
		p.markUnclean()
	}
	p.sweepCondemned(true, true)
	if p.groups.sources.pendingRemovals() == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.groupFailure = "a group naming a source that is no longer live could not be removed"
}
