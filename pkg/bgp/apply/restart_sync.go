package apply

import (
	"net/netip"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// RestartPeer is a peer a restarted daemon waits for, and the families whose
// End-of-RIB marker it waits for from that peer.
type RestartPeer struct {
	Peer     netip.Addr
	Families []bgp.Family
}

type restartWait struct {
	peer   netip.Addr
	family bgp.Family
}

// RestartSync decides when the forwarding state an earlier run left is
// removed (RFC 4724 Section 4.1): once every peer has sent the End-of-RIB
// marker of every family it waits for, or once the restart time runs out
// after Arm, whichever comes first. A peer that never comes up, or never sends the
// marker (one without the Graceful Restart Capability, which gobgp sends the
// marker to only when the capability was negotiated), is waited for until
// the restart time runs out.
//
// The sweep does not run before Arm, which the daemon calls once its start is
// complete: what the sweep removes depends on what every component took back
// from the earlier run (the exporter's SIDs), and the routes may well all
// arrive before that. It runs at most once, and never after Stop.
type RestartSync struct {
	mu      sync.Mutex
	pending map[restartWait]struct{}
	// earlyEOR buffers End-of-RIB markers arriving before Configure runs on a
	// deferred RestartSync (e.g. unnumbered peers whose link-local addresses
	// are only known after AddPeer).
	earlyEOR         map[restartWait]struct{}
	configured       bool
	holdUntilTimeout bool
	// reason is why the sweep is due ("" while it is not); armed allows
	// it to run; done records that it ran or was stopped.
	reason string
	armed  bool
	done   bool
	// timer ends the wait timeout after Arm; nil before.
	timer   *time.Timer
	timeout time.Duration
	// sweeping counts a sweep that started; Stop waits for it.
	sweeping sync.WaitGroup
	start    time.Time
	sweep    func(reason string, elapsed time.Duration)
	logger   *zap.Logger
}

// NewRestartSync starts waiting for peers; the timer that ends the wait
// timeout after starts at Arm, so the time the daemon takes to start (and
// to add the peers) does not count against them. sweep runs once, with why
// it ran and how long after NewRestartSync, on the goroutine that delivered
// the last marker, the timer's, or Arm's. It must not call back into the
// RestartSync.
func NewRestartSync(peers []RestartPeer, timeout time.Duration, sweep func(reason string, elapsed time.Duration), logger *zap.Logger) *RestartSync {
	r := NewDeferredRestartSync(timeout, sweep, logger)
	r.Configure(peers, false)
	return r
}

// NewDeferredRestartSync creates a RestartSync whose peer wait set is supplied
// later via Configure (typically right after AddPeer resolves unnumbered
// link-local addresses). Any End-of-RIB markers delivered before Configure are
// buffered so markers arriving between AddPeer and Configure are never missed.
func NewDeferredRestartSync(timeout time.Duration, sweep func(reason string, elapsed time.Duration), logger *zap.Logger) *RestartSync {
	return &RestartSync{
		pending:  make(map[restartWait]struct{}),
		earlyEOR: make(map[restartWait]struct{}),
		start:    time.Now(),
		timeout:  timeout,
		sweep:    sweep,
		logger:   logger,
	}
}

// Configure sets the peer/family End-of-RIB markers to wait for on a deferred
// RestartSync. When holdUntilTimeout is true (for example because an unnumbered
// peer has not yet resolved its link-local neighbor at boot), the sweep waits
// for the restart timer instead of firing early on "no peer to wait for" or on
// other peers' End-of-RIB alone.
func (r *RestartSync) Configure(peers []RestartPeer, holdUntilTimeout bool) {
	r.mu.Lock()
	if r.done || r.configured {
		r.mu.Unlock()
		return
	}
	r.configured = true
	r.holdUntilTimeout = holdUntilTimeout
	hadWaits := false
	for _, p := range peers {
		for _, f := range p.Families {
			hadWaits = true
			k := restartWait{peer: p.Peer.Unmap(), family: f}
			if _, seen := r.earlyEOR[k]; !seen {
				r.pending[k] = struct{}{}
			}
		}
	}
	r.earlyEOR = nil
	if !r.holdUntilTimeout && len(r.pending) == 0 && r.reason == "" {
		if hadWaits {
			r.reason = "End-of-RIB from every peer"
		} else {
			r.reason = "no peer to wait for"
		}
	}
	r.mu.Unlock()
	r.run()
}

// EndOfRIB records the End-of-RIB marker peer sent for family. It is the
// demux's End-of-RIB handler, so the routes the marker ends are applied by
// the time it is called.
func (r *RestartSync) EndOfRIB(peer netip.Addr, family bgp.Family) {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	k := restartWait{peer: peer.Unmap(), family: family}
	if !r.configured {
		r.earlyEOR[k] = struct{}{}
		r.mu.Unlock()
		return
	}
	if _, ok := r.pending[k]; !ok {
		r.mu.Unlock()
		return
	}
	delete(r.pending, k)
	left := len(r.pending)
	hold := r.holdUntilTimeout
	r.mu.Unlock()
	r.logger.Info("graceful restart: End-of-RIB received",
		zap.Stringer("peer", peer), zap.String("family", string(family)), zap.Int("waiting_for", left))
	if left == 0 && !hold {
		r.due("End-of-RIB from every peer")
	}
}

// Arm lets the sweep run: at once if it is already due, otherwise when it
// becomes due.
func (r *RestartSync) Arm() {
	r.mu.Lock()
	r.armed = true
	if r.timer == nil && !r.done {
		r.timer = time.AfterFunc(r.timeout, func() { r.due("restart time expired") })
	}
	r.mu.Unlock()
	r.run()
}

// Stop ends the wait without sweeping: the daemon is stopping, and what the
// earlier run left is the next run's to sweep. A sweep that already started
// is waited for, so none runs once Stop returns. It must not be called from
// the sweep.
func (r *RestartSync) Stop() {
	r.mu.Lock()
	r.done = true
	t := r.timer
	r.mu.Unlock()
	if t != nil {
		t.Stop()
	}
	r.sweeping.Wait()
}

// due records why the sweep is due, keeping the first reason, and runs it if
// armed.
func (r *RestartSync) due(reason string) {
	r.mu.Lock()
	if r.reason == "" {
		r.reason = reason
	}
	r.mu.Unlock()
	r.run()
}

// run sweeps once if the sweep is due and armed.
func (r *RestartSync) run() {
	r.mu.Lock()
	if r.done || !r.armed || r.reason == "" {
		r.mu.Unlock()
		return
	}
	r.done = true
	reason := r.reason
	t := r.timer
	r.sweeping.Add(1)
	r.mu.Unlock()
	defer r.sweeping.Done()
	if t != nil {
		t.Stop()
	}
	r.sweep(reason, time.Since(r.start))
}
