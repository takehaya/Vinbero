package cplane

import (
	"fmt"
	"slices"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"go.uber.org/zap"
)

// A plugin declares a group once. When the host takes nothing of a GROUPS
// transaction -- a put or the commit fails (its limits, a malformed
// transaction), or the open-transaction limit refuses its begin -- the
// plugin and the host are apart: the plugin declared groups the host does
// not hold, and it will not declare them again. The host repairs that
// itself, the way it repairs every other gap in what a plugin was told: it
// replays the plugin's input, and what the plugin declares at the end of
// that replay stands in for the transaction.
//
// Until a replay's declaration was taken whole the host removes no group
// for not having been declared, whatever the plugin states
// (groupSweepDueLocked): it knows the plugin failed to say something.
//
// A transaction the plugin aborts is not a refusal: the plugin gave it up,
// knows it, and does not state its declaration complete.
//
// The replay starts after groupResyncDelay, doubled for each one in a row;
// a replay that began for another reason in the meantime is the repair, and
// no second one is started. A refusal that repeating cannot cure (a plugin
// that wants more than its limits allow) would otherwise replay forever, so
// after maxGroupResyncs replays in a row the manager stops, says so once,
// and the plugin's output state names the reason until a later replay is
// taken whole. A run ends when the replay that repaired it is followed by
// groupResyncQuiet without a refusal; later replays do not restart that
// minute.

const (
	// groupResyncDelay is how long after a refused groups declaration the
	// plugin's input is replayed; each further replay in a row waits twice
	// as long.
	groupResyncDelay = time.Second
	// maxGroupResyncs is how many replays in a row a refused declaration
	// starts.
	maxGroupResyncs = 5
	// groupResyncQuiet is how long after the replay that repaired a run a
	// refusal counts as a new one, not as the same one again.
	groupResyncQuiet = time.Minute
)

// refuseGroupsLocked records that the host did not take a GROUPS
// transaction. The caller holds p.mu.
func (p *PluginOps) refuseGroupsLocked(reason string) {
	p.groupRefused, p.groupRefusalNew = reason, true
	p.refusal.refuse(reason)
}

// RefusePut records a put the runtime refused before ApplyPut, as
// ApplyPut records its own refusals.
func (p *PluginOps) RefusePut(generation uint64, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	txn := p.open[generation]
	if txn == nil {
		return
	}
	switch txn.kind {
	case publishKind:
		txn.declarationErr = fmt.Errorf("publication chunk refused: %s", reason)
	case policyKind:
		txn.declarationErr = fmt.Errorf("SR Policy chunk refused: %s", reason)
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS:
		p.refuseGroupsLocked(reason)
	}
}

// openLimitLocked refuses a begin over the open-transaction limit. The
// caller holds p.mu.
func (p *PluginOps) openLimitLocked(kind v1.PluginApplyKind) error {
	if len(p.open) < p.maxOpen {
		return nil
	}
	err := fmt.Errorf("apply begin: %d transactions already open, limit %d", len(p.open), p.maxOpen)
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS {
		p.refuseGroupsLocked(err.Error())
	}
	return err
}

// commitGroupsLocked is ApplyCommit for a GROUPS transaction already taken
// out of the open ones. The caller holds p.mu, which it releases.
func (p *PluginOps) commitGroupsLocked(txn *applyTxn, pause func() func() bool) error {
	err := p.mergeGroupsLocked(txn)
	if err != nil {
		p.refuseGroupsLocked(err.Error())
	}
	p.mu.Unlock()
	if err != nil {
		return fmt.Errorf("apply commit: %w", err)
	}
	// Accepted: what cannot be applied now is kept and retried before
	// each batch, so the plugin has nothing to declare again. The failure
	// is logged once and shown in the plugin's output state.
	p.retryPendingGroups(pause)
	return nil
}

// takeGroupsRefusal reports, once, why the host did not take a GROUPS
// transaction since the last call.
func (p *PluginOps) takeGroupsRefusal() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.groupRefusalNew {
		return "", false
	}
	p.groupRefusalNew = false
	return p.groupRefused, true
}

// groupsTakenWhole reports whether the host took every GROUPS transaction
// since the current replay began.
func (p *PluginOps) groupsTakenWhole() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.groupRefused == ""
}

func (p *PluginOps) stopGroupRepair() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refusal.stop()
}

// endGroupStateLocked ends the refused and the unstated states, for a
// plugin whose outputs were flushed. The caller holds p.mu.
func (p *PluginOps) endGroupStateLocked() {
	p.refusal.end()
	p.groupUnstated = false
}

// groupStateLocked is what the output state shows of a declaration the
// host did not take, or one the plugin has not stated complete. The caller
// holds p.mu.
func (p *PluginOps) groupStateLocked() string {
	state := p.groupReplayStateLocked()
	if p.groupCleanupFailure != "" {
		if state != "" {
			state += "\n"
		}
		state += p.groupCleanupFailure
	}
	if len(p.oversized) == 0 {
		return state
	}
	if state == "" {
		return p.oversizedFailuresLocked()
	}
	return state + "\n" + p.oversizedFailuresLocked()
}

func (p *PluginOps) groupReplayStateLocked() string {
	reason, stopped := p.refusal.state()
	switch {
	case reason == "" && p.groupUnstated:
		return "the plugin has not stated its declaration complete since its last replay; " +
			"the groups it holds stay installed until it does"
	case reason == "":
		return ""
	case stopped:
		return "a declaration was not taken, and the host stopped replaying the input for it: " + reason
	}
	return "a declaration was not taken, and the host replays the input for it: " + reason
}

// repairRefusedGroups runs on the worker after a call into the plugin
// returned. If the host did not take a groups declaration during it, it
// schedules the replay that repairs it, or stops after maxGroupResyncs in a
// row.
func (m *Manager) repairRefusedGroups(p *plugin) {
	reason, refused := p.ops.takeGroupsRefusal()
	if !refused {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plugins[p.name] != p || p.isDead() || m.closed || p.resyncTimer != nil || p.resyncStopped {
		return
	}
	if !p.resyncWholeAt.IsZero() && time.Since(p.resyncWholeAt) >= groupResyncQuiet {
		p.resyncs = 0
	}
	p.resyncWholeAt = time.Time{}
	if p.resyncs >= maxGroupResyncs {
		p.resyncStopped = true
		p.ops.stopGroupRepair()
		m.logger.Error("a plugin's groups declaration is still not taken after replaying its input; "+
			"no further replay is started for it, and what the plugin declared and the host did not take stays unapplied "+
			"until the input is replayed for another reason or the plugin is registered again",
			zap.String("plugin", p.name), zap.Int("replays", p.resyncs), zap.String("reason", reason))
		return
	}
	delay := m.groupResyncDelay << p.resyncs
	p.resyncs++
	// Held as pending work so the plugin is not reported idle meanwhile.
	p.pendingSnapshots++
	p.resyncTimer = time.AfterFunc(delay, func() { m.resyncGroups(p) })
	m.logger.Warn("the host did not take a plugin's groups declaration; replaying its input so that it declares again",
		zap.String("plugin", p.name), zap.Duration("after", delay), zap.String("reason", reason))
}

// resyncGroups starts the replay repairRefusedGroups scheduled.
func (m *Manager) resyncGroups(p *plugin) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.resyncTimer == nil {
		return // cancelled by teardown, which released the pending work
	}
	p.resyncTimer = nil
	p.pendingSnapshots--
	if m.plugins[p.name] != p || p.isDead() || m.closed {
		return
	}
	if p.ops.groupsTakenWhole() {
		// A replay began since, or the groups were dropped with the input:
		// what was refused is declared again without this one.
		return
	}
	m.launchSnapshotLocked(p, nil)
}

// cancelGroupResyncLocked drops a scheduled replay of a plugin that is
// being torn down, or whose refusal a replay taken whole has repaired. The
// caller holds m.mu.
func (m *Manager) cancelGroupResyncLocked(p *plugin) {
	if p.resyncTimer == nil {
		return
	}
	p.resyncTimer.Stop()
	p.resyncTimer = nil
	p.pendingSnapshots--
}

// noteReplayPublished runs after a replay was published. A plugin that
// holds keyed groups and did not state its declaration complete is said so
// once; one whose groups declaration the host took whole ends a run of
// refusals.
func (m *Manager) noteReplayPublished(p *plugin) {
	unstated, whole := p.ops.settleReplay()
	if unstated {
		m.logger.Error("a plugin finished a replay without stating its groups declaration complete; "+
			"the groups it holds stay installed, and none is removed for not having been declared, until it does",
			zap.String("plugin", p.name))
	}
	if !whole {
		return
	}
	m.mu.Lock()
	stopped := p.resyncStopped
	p.resyncStopped = false
	// This replay repaired what an earlier refusal scheduled a replay for.
	m.cancelGroupResyncLocked(p)
	// The quiet minute runs from the replay that repaired the run, not from
	// any whole replay after it: unrelated replays must not keep a run of
	// refusals far apart from ever ending.
	if p.resyncs > 0 && p.resyncWholeAt.IsZero() {
		p.resyncWholeAt = time.Now()
	}
	m.mu.Unlock()
	if stopped {
		m.logger.Info("a plugin's groups declaration was taken whole again", zap.String("plugin", p.name))
	}
}

// settleReplay runs when a replay was published, after Publish. If the
// host took every GROUPS transaction since the replay began, the refusal
// shown in the output state ends here, and whole reports it. An epoch with
// nothing to remove (the plugin holds no keyed group and has none pending)
// ends here too, as there is nothing a statement could decide. One with
// nothing but groups the host holds stays open, for a later statement to end
// them, but is not unstated: they have a bound of their own
// (groups_restored.go, outputs_kept.go), and a plugin that declares no groups
// owes no statement. Otherwise, if the plugin has not stated its declaration
// complete, it is now in the unstated state: what it held stays installed
// until it states it; unstated reports whether that state began with this
// replay.
func (p *PluginOps) settleReplay() (unstated, whole bool) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	whole = p.groupRefused == ""
	// A retired instance's publication applied nothing, and an instance
	// that is no longer the current one does not speak for it: neither
	// repairs what the name's current instance shows.
	if whole && !p.gen.fenced() {
		p.refusal.endFor(p)
	}
	return p.settleGroupEpochLocked(), whole
}

func (p *PluginOps) settleGroupEpochLocked() bool {
	if !p.groupEpoch || p.groupComplete || !p.groupsLiveLocked() {
		return false
	}
	keyed := p.groups.keyed()
	if len(keyed) == 0 && len(p.groupDecl) == 0 {
		p.groupEpoch, p.groupEpochKeys = false, nil
		p.endUnstatedLocked()
		return false
	}
	if len(p.groupDecl) == 0 && !slices.ContainsFunc(keyed, func(key string) bool { return !isRestoredKey(key) }) {
		return false
	}
	began := !p.groupUnstated
	p.groupUnstated = true
	return began
}

// endUnstatedLocked ends the unstated state. The caller holds p.mu.
func (p *PluginOps) endUnstatedLocked() {
	if p.groupUnstated {
		p.groupUnstated = false
		p.logger.Info("plugin stated its groups declaration complete")
	}
}

var _ wasm.PutRefuser = (*PluginOps)(nil)
