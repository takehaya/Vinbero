package export

import (
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	sweepRetryFirst = time.Second
	sweepRetryMax   = time.Minute
)

// SweepRetrier runs a sweep of the earlier run's SIDs again while some of
// them could not be removed: a SID left installed keeps decapsulating into
// the device it was made for, which may belong to another VRF by now. It
// retries after 1 s, doubling up to once a minute, until the sweep reports
// none pending or Stop is called. A SID still pending at Stop is the next
// run's: it is still in the pinned map, and that run's start finds it.
type SweepRetrier struct {
	// inflight counts the retry running now; Stop waits for it.
	inflight sync.WaitGroup
	mu       sync.Mutex
	sweep    func() (removed, pending int)
	logger   *zap.Logger
	first    time.Duration
	max      time.Duration
	delay    time.Duration
	timer    *time.Timer
	stopped  bool
}

// NewSweepRetrier returns a retrier of sweep, which removes what it can and
// reports how many it removed and how many are still pending.
func NewSweepRetrier(sweep func() (removed, pending int), logger *zap.Logger) *SweepRetrier {
	return &SweepRetrier{sweep: sweep, logger: logger, first: sweepRetryFirst, max: sweepRetryMax}
}

// Pending schedules a retry when pending SIDs are left after a sweep; with
// none it does nothing. A retry already scheduled is kept.
func (s *SweepRetrier) Pending(pending int) {
	if s == nil || pending == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.timer != nil {
		return
	}
	s.delay = s.first
	s.scheduleLocked(pending)
}

func (s *SweepRetrier) scheduleLocked(pending int) {
	s.logger.Warn("graceful restart: earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying",
		zap.Int("pending", pending), zap.Duration("retry_in", s.delay))
	s.timer = time.AfterFunc(s.delay, s.retry)
}

func (s *SweepRetrier) retry() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	// Added under s.mu while not stopped, so never after Stop began
	// waiting.
	s.inflight.Add(1)
	defer s.inflight.Done()
	s.mu.Unlock()
	// The sweep runs without s.mu, so Stop never waits on a delete.
	removed, pending := s.sweep()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer = nil
	if s.stopped {
		return
	}
	if pending == 0 {
		s.logger.Info("graceful restart: removed the earlier-run SIDs left by the sweep", zap.Int("removed", removed))
		return
	}
	s.delay = min(2*s.delay, s.max)
	s.scheduleLocked(pending)
}

// Stop cancels the retries, for the daemon's shutdown, and returns once a
// retry already running has finished: after it, no sweep touches the maps.
func (s *SweepRetrier) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.stopped = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.mu.Unlock()
	s.inflight.Wait()
}
