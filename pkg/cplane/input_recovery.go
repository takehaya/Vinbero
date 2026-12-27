package cplane

import (
	"fmt"
	"time"

	"go.uber.org/zap"
)

// A strict input failure -- a malformed route, a path without an identity,
// more paths than max_paths, a plugin's INPUT_INCOMPLETE -- removes every
// output of the plugin, as the host cannot present a correct input. The
// cause may pass (a peer advertises a new path before it withdraws the old
// one, and max_paths is exceeded for a moment), so the host then replays
// the input, and a replay that the plugin takes whole without a failure
// makes the input ready again. Nothing else would: a live event does not
// make an input complete again.
//
// The replay waits inputRecoveryDelay after the first failure and twice as
// long after each further one in a row, up to inputRecoveryMaxDelay. A
// failure counts once per replay: the later batches of an input that
// already failed fail again and change nothing. A replay that began while
// the cleanup was owed cannot publish and counts as one that failed. A run
// ends when the replay that recovered the input is followed by
// inputRecoveryQuiet without a strict failure, or by a lost input or a
// trap. The log
// names the cause once per failure, not per replay that fails again with
// the same cause; the plugin's input fault names it, and when the next
// replay starts, until it does.
//
// A recovery already asked for (by a lost input or a trap) stays as it was:
// a strict failure neither cancels nor delays it. A dead plugin is never
// replayed: its fault is final.

const (
	// inputRecoveryDelay is the wait before the replay that follows a
	// strict input failure.
	inputRecoveryDelay = time.Second
	// inputRecoveryMaxDelay bounds the wait. A plugin that stays over its
	// limit costs one replay of its input this often: the host reads the
	// rib, and hands the plugin up to max_paths paths before the replay
	// fails again. A failure that passes within a few seconds is
	// recovered within a few seconds.
	inputRecoveryMaxDelay = 5 * time.Minute
	// inputRecoveryQuiet is how long after the replay that recovered the
	// input a strict failure starts a new run instead of continuing one.
	inputRecoveryQuiet = time.Minute
)

// inputRecovery is the run of strict input failures of a plugin. Guarded
// by PluginOps.mu.
type inputRecovery struct {
	// delay and maxDelay are inputRecoveryDelay and inputRecoveryMaxDelay
	// unless a test shortens them.
	delay, maxDelay time.Duration
	// failures counts the strict failures in a row, at most one per
	// replay, and the replays that began while the cleanup was owed
	// (replayCannotPublishLocked).
	failures int
	// failedSince: a strict failure since the last replay began, or the
	// replay began while the cleanup was owed (replayCannotPublishLocked).
	failedSince bool
	// uncaused: failedSince only because the replay began while the
	// cleanup was owed; the first strict failure of the replay is still
	// a cause to name.
	uncaused bool
	// at is when the replay that inputRecoveryReplay asks for may start;
	// zero for a replay asked for at once.
	at time.Time
	// recoveredAt is when a replay recovered the input of the current
	// run; zero until one did.
	recoveredAt time.Time
	// logged is the cause the log last named in this run, and notice
	// that it has a cause to name that the manager has not taken yet.
	logged string
	notice bool
	// recovered: a replay recovered the input of the run, and the manager
	// has not said so yet.
	recovered bool
	// recoveredCause and recoveredFailures are the cause and the
	// failures in a row of the run that replay recovered.
	recoveredCause    string
	recoveredFailures int
}

// wait is how long the replay after the n-th failure in a row waits.
func (r *inputRecovery) wait(n int) time.Duration {
	delay, maxDelay := r.delay, r.maxDelay
	if delay <= 0 {
		delay = inputRecoveryDelay
	}
	if maxDelay <= 0 {
		maxDelay = inputRecoveryMaxDelay
	}
	for i := 1; i < n && delay < maxDelay; i++ {
		delay *= 2
	}
	return min(delay, maxDelay)
}

// askRecoveryNowLocked asks for a replay as soon as the owed cleanup is
// done. The caller holds p.mu.
func (p *PluginOps) askRecoveryNowLocked() {
	p.inputRecoveryReplay = true
	p.recovery.at = time.Time{}
}

// dropRecoveryRequestLocked forgets the replay asked for, as one is
// beginning. The caller holds p.mu.
func (p *PluginOps) dropRecoveryRequestLocked() {
	p.inputRecoveryReplay = false
	p.recovery.at = time.Time{}
}

// askRecoveryAfterStrictFailureLocked asks for the replay after a strict
// input failure. A request that stands at once is kept as it is. The
// caller holds p.mu.
func (p *PluginOps) askRecoveryAfterStrictFailureLocked(reason string, now time.Time) {
	r := &p.recovery
	if r.failedSince {
		// A later batch of the input that already failed: the failure
		// asked for its replay, which may be taken and about to begin.
		if r.uncaused && r.logged != reason {
			r.logged, r.notice = reason, true
		}
		r.uncaused = false
		return
	}
	immediate := p.inputRecoveryReplay && r.at.IsZero()
	p.inputRecoveryReplay = true
	r.failedSince = true
	if !r.recoveredAt.IsZero() && now.Sub(r.recoveredAt) >= inputRecoveryQuiet {
		r.failures = 0
	}
	if r.failures == 0 || !r.recoveredAt.IsZero() || r.logged != reason {
		r.logged, r.notice = reason, true
	}
	r.recoveredAt = time.Time{}
	r.failures++
	if !immediate {
		r.at = now.Add(r.wait(r.failures))
	}
}

// replayCannotPublishLocked asks for another replay when one began while
// the cleanup was owed and no replay is asked for. It counts as a replay
// that failed, and waits like one: a cleanup that keeps failing now and
// then must not start a replay each time. The caller holds p.mu.
func (p *PluginOps) replayCannotPublishLocked(now time.Time) {
	r := &p.recovery
	r.failedSince, r.uncaused = true, true
	// What owes the cleanup ended a recovered run already (markInputLost,
	// failInputAs); this keeps it so for any other.
	p.endRecoveredRunLocked()
	if r.failures == 0 {
		// A run that no strict failure began: a lost input. A strict
		// failure in this replay is a cause to name.
		r.logged = p.inputFault
	}
	r.recoveredAt = time.Time{}
	r.failures++
	p.inputRecoveryReplay = true
	r.at = now.Add(r.wait(r.failures))
}

// endRecoveredRunLocked ends a run whose input a replay recovered, as the
// input is lost or trapped: what fails next starts a run of its own. The caller holds
// p.mu.
func (p *PluginOps) endRecoveredRunLocked() {
	r := &p.recovery
	if !r.recoveredAt.IsZero() {
		r.failures, r.recoveredAt = 0, time.Time{}
	}
}

// replayBeganLocked starts the count of a replay's strict failures. The
// caller holds p.mu.
func (p *PluginOps) replayBeganLocked() {
	p.recovery.failedSince, p.recovery.uncaused = false, false
}

// noteRecoveredLocked records that a replay made the input of a run
// ready, and the cause and count the log says. The failures stay for
// inputRecoveryQuiet. The caller holds p.mu.
func (p *PluginOps) noteRecoveredLocked(now time.Time) {
	r := &p.recovery
	if r.failures == 0 || !r.recoveredAt.IsZero() {
		return
	}
	r.recoveredAt, r.recovered = now, true
	// Read for the log now: a lost input may end the run before the
	// manager takes it.
	r.recoveredCause, r.recoveredFailures = r.logged, r.failures
}

// takeRecovered returns, once, the cause and the failures in a row of a
// run whose input a replay recovered.
func (p *PluginOps) takeRecovered() (string, int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := &p.recovery
	if !r.recovered {
		return "", 0, false
	}
	r.recovered = false
	return r.recoveredCause, r.recoveredFailures, true
}

// recoveryDueLocked reports whether the replay asked for may start now.
// The caller holds p.mu.
func (p *PluginOps) recoveryDueLocked(now time.Time) bool {
	return p.recovery.at.IsZero() || !now.Before(p.recovery.at)
}

// strictFailureNotice is a strict input failure the log has not named.
type strictFailureNotice struct {
	reason   string
	failures int
	after    time.Duration
}

// takeStrictFailureNotice returns, once, the strict input failure the log
// has to name.
func (p *PluginOps) takeStrictFailureNotice() (strictFailureNotice, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := &p.recovery
	if !r.notice {
		return strictFailureNotice{}, false
	}
	r.notice = false
	n := strictFailureNotice{reason: r.logged, failures: r.failures}
	if !r.at.IsZero() {
		n.after = max(time.Until(r.at), 0)
	}
	return n, true
}

// inputRecoveryAt is when the replay asked for after a strict input
// failure may start, if one is asked for with a wait.
func (p *PluginOps) inputRecoveryAt() (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.inputRecoveryReplay || p.recovery.at.IsZero() || p.gen.dead() {
		return time.Time{}, false
	}
	return p.recovery.at, true
}

// inputStateForStats is InputState with what the input fault adds about
// the replay a strict failure asked for, read in one step.
func (p *PluginOps) inputStateForStats() (ready bool, fault string, cleanup bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fault = p.inputFault
	r := &p.recovery
	if fault != "" && p.inputRecoveryReplay && !r.at.IsZero() && !p.gen.dead() {
		wait := time.Until(r.at)
		if p.cleanup != cleanupNone && wait <= 0 {
			fault += fmt.Sprintf("; the host replays the input once its outputs are removed (failure %d in a row)", r.failures)
		} else {
			fault += fmt.Sprintf("; the host replays the input in %s (failure %d in a row)",
				max(wait, 0).Round(time.Second), r.failures)
		}
	}
	return p.inputReady, fault, p.cleanup != cleanupNone
}

// failInputStrictly fails the plugin's input for a fault that means the
// host cannot present a correct input, says why once per failure, and
// schedules the replay that recovers it.
func (m *Manager) failInputStrictly(p *plugin, reason string) error {
	err := p.ops.failInput(reason)
	if n, ok := p.ops.takeStrictFailureNotice(); ok {
		msg := "a plugin's input failed and all of its outputs were removed; " +
			"the host replays its input to recover it"
		if _, _, pending := p.ops.InputState(); err != nil || pending {
			// The removal failed, or waits for the end of a handover.
			msg = "a plugin's input failed and removing its outputs is not done; " +
				"the host finishes the removal, then replays its input to recover it"
		}
		m.logger.Warn(msg, zap.String("plugin", p.name), zap.String("reason", n.reason),
			zap.Int("failures_in_a_row", n.failures), zap.Duration("after", n.after), zap.NamedError("removal_error", err))
	}
	m.mu.Lock()
	m.armInputRecoveryLocked(p)
	m.mu.Unlock()
	return err
}

// armInputRecoveryLocked schedules the replay a strict input failure asked
// for at the time it may start. Before then, the worker's retries do not
// take it (takeInputRecoveryReplay). The caller holds m.mu.
func (m *Manager) armInputRecoveryLocked(p *plugin) {
	at, ok := p.ops.inputRecoveryAt()
	if !ok || m.closed || m.plugins[p.name] != p || p.isDead() {
		return
	}
	if p.recoveryTimer != nil {
		p.recoveryTimer.Stop()
	}
	var t *time.Timer
	t = time.AfterFunc(time.Until(at), func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if p.recoveryTimer != t {
			return // re-armed or cancelled since
		}
		p.recoveryTimer = nil
		if m.closed {
			return
		}
		m.repayInputRecoveryLocked(p)
	})
	p.recoveryTimer = t
}

// cancelInputRecoveryLocked drops the scheduled replay of a plugin that is
// being torn down. The caller holds m.mu.
func (m *Manager) cancelInputRecoveryLocked(p *plugin) {
	if p.recoveryTimer != nil {
		p.recoveryTimer.Stop()
		p.recoveryTimer = nil
	}
}

// noteInputRecovered says once that a replay recovered the input after a
// strict failure.
func (m *Manager) noteInputRecovered(p *plugin) {
	if reason, failures, ok := p.ops.takeRecovered(); ok {
		m.logger.Info("a plugin's input was replayed whole after an input failure",
			zap.String("plugin", p.name), zap.String("reason", reason), zap.Int("failures_in_a_row", failures))
	}
}
