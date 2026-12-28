package apply

import (
	"net/netip"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// SyncPhase is the graceful-restart / LLGR synchronization state of one
// (peer, family) tuple tracked by RestartStateMachine.
type SyncPhase uint8

const (
	// SyncPending waits for the peer's End-of-RIB marker for this family.
	SyncPending SyncPhase = iota
	// SyncConverged means End-of-RIB arrived for this (peer, family).
	SyncConverged
	// SyncLLGRStale means the GR restart timer expired and routes for this
	// (peer, family) are retained under RFC 9494 Long-Lived Graceful Restart.
	SyncLLGRStale
	// SyncExpired means the restart / LLGR timer expired and retained state
	// for this (peer, family) is no longer held.
	SyncExpired
)

// String returns the human-readable name of a SyncPhase.
func (p SyncPhase) String() string {
	switch p {
	case SyncPending:
		return "pending"
	case SyncConverged:
		return "converged"
	case SyncLLGRStale:
		return "llgr_stale"
	case SyncExpired:
		return "expired"
	default:
		return "unknown"
	}
}

// PhaseChangeFunc observes (peer, family) synchronization transitions. It is
// always invoked outside RestartStateMachine.mu.
type PhaseChangeFunc func(peer netip.Addr, family bgp.Family, from, to SyncPhase)

// RestartStateMachine tracks per-(peer, family) Graceful Restart and LLGR
// synchronization phases (RFC 4724 §4.1, RFC 9494) and fires its sweep once
// every waited (peer, family) reaches SyncConverged or once the restart timer
// expires after Arm, whichever comes first.
//
// EndOfRIB is on the hot receive path and performs 0 heap allocations when
// Info-level logging is disabled (e.g. zap.NewNop()). All callbacks (sweep and
// onPhaseChange) are strictly invoked after releasing mu.
type RestartStateMachine struct {
	mu           sync.Mutex
	states       map[restartWait]SyncPhase
	pendingCount int
	// earlyEOR buffers End-of-RIB markers arriving before Configure runs on a
	// deferred state machine (e.g. unnumbered peers whose link-local addresses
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
	sweeping      sync.WaitGroup
	asyncSweep    func()
	start         time.Time
	sweep         func(reason string, elapsed time.Duration)
	onPhaseChange PhaseChangeFunc
	logger        *zap.Logger
}

// NewRestartStateMachine builds a configured RestartStateMachine waiting for
// peers' End-of-RIB markers.
func NewRestartStateMachine(peers []RestartPeer, timeout time.Duration, sweep func(reason string, elapsed time.Duration), logger *zap.Logger) *RestartStateMachine {
	r := NewDeferredRestartStateMachine(timeout, sweep, logger)
	r.Configure(peers, false)
	return r
}

// NewDeferredRestartStateMachine builds a RestartStateMachine whose wait set
// is populated later via Configure while buffering any early End-of-RIB markers.
func NewDeferredRestartStateMachine(timeout time.Duration, sweep func(reason string, elapsed time.Duration), logger *zap.Logger) *RestartStateMachine {
	return &RestartStateMachine{
		states:   make(map[restartWait]SyncPhase),
		earlyEOR: make(map[restartWait]struct{}),
		start:    time.Now(),
		timeout:  timeout,
		sweep:    sweep,
		logger:   logger,
	}
}

// SetPhaseCallback installs a callback notified whenever a tracked
// (peer, family) changes SyncPhase. The callback always runs without mu held.
func (r *RestartStateMachine) SetPhaseCallback(fn PhaseChangeFunc) {
	r.mu.Lock()
	r.onPhaseChange = fn
	r.mu.Unlock()
}

// Phase reports the current SyncPhase of (peer, family) and whether it is
// tracked by this state machine.
func (r *RestartStateMachine) Phase(peer netip.Addr, family bgp.Family) (SyncPhase, bool) {
	r.mu.Lock()
	phase, ok := r.states[restartWait{peer: peer.Unmap(), family: family}]
	r.mu.Unlock()
	return phase, ok
}

// PendingCount returns how many (peer, family) pairs are still in SyncPending.
func (r *RestartStateMachine) PendingCount() int {
	r.mu.Lock()
	n := r.pendingCount
	r.mu.Unlock()
	return n
}

// Configure sets the peer/family End-of-RIB markers to wait for on a deferred
// RestartStateMachine. When holdUntilTimeout is true (for example because an
// unnumbered peer has not yet resolved its link-local neighbor at boot), the
// sweep waits for the restart timer instead of firing early.
func (r *RestartStateMachine) Configure(peers []RestartPeer, holdUntilTimeout bool) {
	r.mu.Lock()
	if r.done || r.configured {
		r.mu.Unlock()
		return
	}
	r.configured = true
	r.holdUntilTimeout = holdUntilTimeout
	hadWaits := false
	for _, p := range peers {
		peer := p.Peer.Unmap()
		for _, f := range p.Families {
			hadWaits = true
			k := restartWait{peer: peer, family: f}
			if _, exists := r.states[k]; exists {
				continue
			}
			if _, seen := r.earlyEOR[k]; seen {
				r.states[k] = SyncConverged
				continue
			}
			r.states[k] = SyncPending
			r.pendingCount++
		}
	}
	r.earlyEOR = nil
	if !r.holdUntilTimeout && r.pendingCount == 0 && r.reason == "" {
		if hadWaits {
			r.reason = "End-of-RIB from every peer"
		} else {
			r.reason = "no peer to wait for"
		}
	}
	r.mu.Unlock()
	r.run(false)
}

// EndOfRIB records the End-of-RIB marker peer sent for family. It is the
// demux's End-of-RIB handler, so the routes the marker ends are applied by
// the time it is called. Zero allocations on the hot path when Info logging is
// disabled.
func (r *RestartStateMachine) EndOfRIB(peer netip.Addr, family bgp.Family) {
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
	prev, ok := r.states[k]
	if !ok || prev == SyncConverged {
		r.mu.Unlock()
		return
	}
	r.states[k] = SyncConverged
	if prev == SyncPending {
		r.pendingCount--
	}
	left := r.pendingCount
	hold := r.holdUntilTimeout
	cb := r.onPhaseChange
	r.mu.Unlock()

	if r.logger != nil {
		if ce := r.logger.Check(zap.InfoLevel, "graceful restart: End-of-RIB received"); ce != nil {
			ce.Write(zap.Stringer("peer", peer), zap.String("family", string(family)), zap.Int("waiting_for", left))
		}
	}
	if cb != nil {
		cb(k.peer, k.family, prev, SyncConverged)
	}
	if left == 0 && !hold {
		r.due("End-of-RIB from every peer", true)
	}
}

// MarkLLGRStale transitions a tracked (peer, family) into SyncLLGRStale and
// notifies the phase callback outside mu. It returns true when the phase
// changed.
func (r *RestartStateMachine) MarkLLGRStale(peer netip.Addr, family bgp.Family) bool {
	return r.transitionPhase(peer, family, SyncLLGRStale)
}

// Expire transitions a tracked (peer, family) into SyncExpired and notifies
// the phase callback outside mu. It returns true when the phase changed.
func (r *RestartStateMachine) Expire(peer netip.Addr, family bgp.Family) bool {
	return r.transitionPhase(peer, family, SyncExpired)
}

func (r *RestartStateMachine) transitionPhase(peer netip.Addr, family bgp.Family, next SyncPhase) bool {
	k := restartWait{peer: peer.Unmap(), family: family}
	r.mu.Lock()
	prev, ok := r.states[k]
	if !ok || prev == next {
		r.mu.Unlock()
		return false
	}
	r.states[k] = next
	if prev == SyncPending {
		r.pendingCount--
	}
	cb := r.onPhaseChange
	r.mu.Unlock()
	if cb != nil {
		cb(k.peer, k.family, prev, next)
	}
	return true
}

// Arm lets the sweep run: at once if it is already due, otherwise when it
// becomes due.
func (r *RestartStateMachine) Arm() {
	r.mu.Lock()
	r.armed = true
	if r.timer == nil && !r.done {
		// Bind once here so the last marker can dispatch without allocating.
		r.asyncSweep = r.finishSweep
		r.timer = time.AfterFunc(r.timeout, func() { r.due("restart time expired", false) })
	}
	r.mu.Unlock()
	r.run(false)
}

// Stop ends the wait without sweeping: the daemon is stopping, and what the
// earlier run left is the next run's to sweep. A sweep that already started
// is waited for, so none runs once Stop returns. It must not be called from
// the sweep.
func (r *RestartStateMachine) Stop() {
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
func (r *RestartStateMachine) due(reason string, async bool) {
	r.mu.Lock()
	if r.reason == "" {
		r.reason = reason
	}
	r.mu.Unlock()
	r.run(async)
}

// run sweeps once if the sweep is due and armed.
func (r *RestartStateMachine) run(async bool) {
	r.mu.Lock()
	if r.done || !r.armed || r.reason == "" {
		r.mu.Unlock()
		return
	}
	r.done = true
	t := r.timer
	r.sweeping.Add(1)
	r.mu.Unlock()
	if t != nil {
		t.Stop()
	}
	// Claim the sweep before returning to the demux so Stop waits even
	// if the goroutine has not started yet. done freezes the reason.
	if async {
		go r.asyncSweep()
		return
	}
	r.finishSweep()
}

func (r *RestartStateMachine) finishSweep() {
	defer r.sweeping.Done()
	if r.sweep != nil {
		r.sweep(r.reason, time.Since(r.start))
	}
}
