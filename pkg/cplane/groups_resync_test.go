package cplane

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

// groupRefusals are the ways the host takes nothing of a GROUPS
// transaction. Each leaves the plugin having declared a group the host does
// not hold.
var groupRefusals = map[string]func(t *testing.T, p *PluginOps){
	"commit over the pending limit": func(t *testing.T, p *PluginOps) {
		p.maxEntries = p.groupEntries + 1
		defer func() { p.maxEntries = 0 }()
		if err := putGroups(p, grp("c", [2]byte{3, 3}, [2]byte{4, 4})); err == nil {
			t.Fatal("a commit over the pending limit was accepted")
		}
	},
	"failed put": func(t *testing.T, p *PluginOps) {
		g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ApplyPut(g, []byte{0xff}); err == nil {
			t.Fatal("a malformed chunk was accepted")
		}
		p.DiscardTransactions()
	},
	"begin over the open limit": func(t *testing.T, p *PluginOps) {
		open := p.maxOpen
		p.maxOpen = 0
		defer func() { p.maxOpen = open }()
		if _, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS)); err == nil {
			t.Fatal("a begin over the open limit was accepted")
		}
	},
}

// A replay in which the host did not take one GROUPS transaction removes
// nothing, even when the plugin states its declaration complete: the groups
// it took are applied, and a group the replay did not declare stays,
// because the host cannot tell it from one the refused transaction named.
// The epoch stays open; the next replay taken whole and stated complete
// removes it.
func TestGroupsRefusedReplayRemovesNothing(t *testing.T) {
	for name, refuse := range groupRefusals {
		t.Run(name, func(t *testing.T) {
			p, f := compositionOps(t)
			if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
				t.Fatal(err)
			}
			p.beginInputReplay()
			if err := putGroups(p, grp("a", [2]byte{1, 5})); err != nil {
				t.Fatal(err)
			}
			refuse(t, p)
			if err := completeGroups(p); err != nil {
				t.Fatal(err)
			}
			publishReplay(t, p)
			wantOwned(t, p, f, "10.0.0.1/32/5", "10.0.0.2/32/2")
			if _, _, failure := p.OutputState(); !strings.Contains(failure, "a declaration was not taken") {
				t.Errorf("output state %q does not name the refusal", failure)
			}
			// A later live declaration is applied, and still removes nothing.
			if err := completeGroups(p, grp("d", [2]byte{6, 6})); err != nil {
				t.Fatal(err)
			}
			wantOwned(t, p, f, "10.0.0.1/32/5", "10.0.0.2/32/2", "10.0.0.6/32/6")

			p.beginInputReplay()
			if err := completeGroups(p, grp("a", [2]byte{1, 5})); err != nil {
				t.Fatal(err)
			}
			publishReplay(t, p)
			wantOwned(t, p, f, "10.0.0.1/32/5")
			if _, _, failure := p.OutputState(); failure != "" {
				t.Errorf("output state after a replay taken whole: %q", failure)
			}
		})
	}
}

// The keyed groups a replay did not declare are removed only once the
// plugin states its declaration complete, in a transaction the host took:
// at publication if it said so during the replay, at its commit if later.
// Until then the plugin is in the unstated state, which the output state
// names. A statement outside an epoch, from an earlier input epoch, or in
// a transaction of another kind changes nothing; a plugin holding no keyed
// group is not left owing one.
func TestGroupsEpochEndsOnlyWithTheStatement(t *testing.T) {
	p, f := compositionOps(t)
	if err := completeGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")
	p.beginInputReplay()
	stale, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if began := publishReplay(t, p); !began {
		t.Fatal("the unstated state did not begin at publication")
	}
	if again, _ := p.settleReplay(); again {
		t.Fatal("the unstated state did not begin once at publication")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")
	if _, _, failure := p.OutputState(); !strings.Contains(failure, "has not stated its declaration complete") {
		t.Fatalf("output state %q", failure)
	}
	// A statement from a transaction begun before the replay is dropped
	// with it.
	b, _ := proto.Marshal(&v1.PluginApplyChunk{GroupsComplete: true})
	p.beginInputReplay()
	if err := p.ApplyPut(stale, b); err == nil {
		t.Fatal("a transaction begun before the replay took a chunk")
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if publishReplay(t, p) {
		t.Fatal("the unstated state began again: it lasts until a statement")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")
	// The statement in a transaction of another kind is refused.
	if g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)); err == nil {
		if err := p.ApplyPut(g, b); err == nil {
			t.Fatal("a composition transaction carried the groups statement")
		}
		p.ApplyAbort(g)
	}
	// The statement, after the replay's publication, ends the unstated
	// state even if the removal it starts fails: that failure is shown as
	// the group failure, and the removal is retried until the epoch ends.
	failDelete(f, "10.0.0.2/32")
	if err := completeGroups(p); err != nil {
		t.Fatal(err)
	}
	if _, _, failure := p.OutputState(); failure == "" || strings.Contains(failure, "has not stated") || p.groupUnstated {
		t.Fatalf("after the statement, its removal failing: output %q, unstated %t", failure, p.groupUnstated)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")
	failDelete(f, "")
	if err := p.applyPendingGroups(); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1")
	if _, _, failure := p.OutputState(); failure != "" || p.groupEpoch || p.groupUnstated {
		t.Fatalf("after the statement: output %q, epoch %t, unstated %t", failure, p.groupEpoch, p.groupUnstated)
	}
	// Outside an epoch a statement removes nothing.
	if err := putGroups(p, grp("c", [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	if err := completeGroups(p); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.3/32/3")

	// A plugin that holds no keyed group (a composition only) owes no
	// statement: its epoch ends at publication.
	q, _ := compositionOps(t)
	if err := putComposition(q, forwardingComposition(1, [2]byte{7, 7})); err != nil {
		t.Fatal(err)
	}
	q.beginInputReplay()
	if err := putComposition(q, forwardingComposition(2, [2]byte{7, 7})); err != nil {
		t.Fatal(err)
	}
	if publishReplay(t, q) || q.groupEpoch {
		t.Fatal("a plugin without keyed groups was left owing a statement")
	}
	if _, _, failure := q.OutputState(); failure != "" {
		t.Fatalf("composition plugin output state %q", failure)
	}
}

// An abort is the plugin giving a transaction up, not a refusal: it starts
// no replay, and a plugin that gave up does not state completeness.
func TestGroupsAbortIsNotARefusal(t *testing.T) {
	p, _ := compositionOps(t)
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	p.ApplyAbort(g)
	if _, refused := p.takeGroupsRefusal(); refused || !p.groupsTakenWhole() {
		t.Fatal("an abort was recorded as a refusal")
	}
}

// A refusal is handed to the manager once, whenever it happened, and a
// replay's start forgets it. Transactions of other kinds, and a put or an
// abort naming no open transaction, are not refusals of a groups
// declaration.
func TestGroupsRefusalIsReportedOnce(t *testing.T) {
	for name, refuse := range groupRefusals {
		t.Run(name, func(t *testing.T) {
			p, _ := compositionOps(t)
			if _, refused := p.takeGroupsRefusal(); refused {
				t.Fatal("a refusal before any declaration")
			}
			refuse(t, p)
			if reason, refused := p.takeGroupsRefusal(); !refused || reason == "" {
				t.Fatalf("refusal %q, %t", reason, refused)
			}
			if _, refused := p.takeGroupsRefusal(); refused {
				t.Fatal("the same refusal was reported twice")
			}
			if p.groupsTakenWhole() {
				t.Fatal("taken whole with a refusal outstanding")
			}
			refuse(t, p)
			p.beginInputReplay()
			if _, refused := p.takeGroupsRefusal(); refused || !p.groupsTakenWhole() {
				t.Fatal("a replay's start kept the refusal")
			}
			// The output state keeps naming it until a replay is published
			// with every transaction taken: the replay that started may
			// still fail before it ends.
			p.mu.Lock()
			shown := p.groupStateLocked()
			p.mu.Unlock()
			if !strings.Contains(shown, "was not taken") {
				t.Fatalf("output state at the repair replay's start: %q", shown)
			}
			p.settleReplay()
			p.mu.Lock()
			shown = p.groupStateLocked()
			p.mu.Unlock()
			if shown != "" {
				t.Fatalf("output state after the repair: %q", shown)
			}
		})
	}
	p, _ := compositionOps(t)
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyPut(g, []byte{0xff}); err == nil {
		t.Fatal("a malformed chunk was accepted")
	}
	p.ApplyAbort(g)
	p.ApplyAbort(99)
	if err := p.ApplyPut(99, nil); err == nil {
		t.Fatal("a put without a transaction was accepted")
	}
	if _, refused := p.takeGroupsRefusal(); refused {
		t.Fatal("another kind's failure was recorded as a groups refusal")
	}
}

// resyncManager is a custom behavior on groups whose transactions hold at
// most limit entries, with the repair replay after delay.
func resyncManager(t *testing.T, backend string, delay time.Duration) (*Manager, *fakeSource, *fakeHeadendOps, *plugin, *observer.ObservedLogs) {
	t.Helper()
	m, src, ops, _ := customInputManagerWith(t, backend, customInputPolicy(16, 0), customGroupsConfig)
	core, logs := observer.New(zapcore.WarnLevel)
	m.mu.Lock()
	m.groupResyncDelay = delay
	m.logger = zap.New(core)
	p := m.plugins["custom-behavior"]
	m.mu.Unlock()
	return m, src, ops, p, logs
}

func setGroupLimit(p *plugin, limit int) {
	p.ops.mu.Lock()
	defer p.ops.mu.Unlock()
	p.ops.maxEntries = limit
}

func resyncRoutes(t *testing.T, n int) []bgp.RouteEvent {
	t.Helper()
	out := make([]bgp.RouteEvent, n)
	for i := range out {
		out[i] = customInputRoute(t, fmt.Sprintf("10.1.%d.0/24", i), fmt.Sprintf("fd00:2::%d", i+1), "65000:1", false)
	}
	return out
}

// waitFor polls until ok, for what a timer rather than a delivery decides.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// publishReplay publishes a replay as the manager does: Publish, then
// settleReplay. It reports whether the unstated state began.
func publishReplay(t *testing.T, p *PluginOps) bool {
	t.Helper()
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	began, _ := p.settleReplay()
	return began
}

func resyncState(m *Manager, p *plugin) (resyncs int, scheduled, stopped bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return p.resyncs, p.resyncTimer != nil, p.resyncStopped
}

// A groups declaration the host does not take is repaired without the
// plugin: no tick is registered and no event follows, yet the host replays
// the input after the delay and the plugin's declaration at the end of that
// replay installs everything. Until then the plugin is not reported idle
// and its output state names the refusal; the groups the refused replay
// did not name are still there.
func TestRefusedGroupsAreRepairedByAReplay(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, src, ops, p, _ := resyncManager(t, backend, 300*time.Millisecond)
		routes := resyncRoutes(t, 4)
		for _, r := range routes[:2] {
			src.emit("custom-behavior", r)
		}
		waitDelivered(t, m, "custom-behavior")
		if got := sortedV4(ops); len(got) != 2 {
			t.Fatalf("entries before the refusal: %v", got)
		}
		// The replay delivers routes 2 and 3 only, and its declaration of
		// two groups does not fit.
		src.setRib(routes[2:]...)
		setGroupLimit(p, 1)
		before := src.snapshotCount()
		m.snapshot(p)
		waitDelivered(t, m, "custom-behavior")
		if got := sortedV4(ops); len(got) != 2 {
			t.Fatalf("a refused replay changed the entries: %v", got)
		}
		st, _ := m.StatsFor("custom-behavior")
		if st.DeliveryIdle || !strings.Contains(st.OutputFailure, "the host replays the input") {
			t.Fatalf("while the repair is scheduled: idle %t, output %q", st.DeliveryIdle, st.OutputFailure)
		}
		if n, scheduled, stopped := resyncState(m, p); n != 1 || !scheduled || stopped {
			t.Fatalf("resyncs %d scheduled %t stopped %t", n, scheduled, stopped)
		}
		setGroupLimit(p, 0)
		waitFor(t, "the repair replay", func() bool { return src.snapshotCount() == before+2 })
		waitFor(t, "the repair to finish", func() bool {
			st, _ := m.StatsFor("custom-behavior")
			return st.DeliveryIdle
		})
		got := sortedV4(ops)
		if len(got) != 2 || !strings.HasPrefix(got[0], "10.1.2.0/24") || !strings.HasPrefix(got[1], "10.1.3.0/24") {
			t.Fatalf("entries after the repair: %v", got)
		}
		st, _ = m.StatsFor("custom-behavior")
		if st.OutputFailure != "" || st.PendingDeclarations != 0 {
			t.Fatalf("after the repair: %+v", st)
		}
		if _, scheduled, stopped := resyncState(m, p); scheduled || stopped {
			t.Fatal("a replay is still scheduled after the repair")
		}
	})
}

// A refusal that replaying cannot cure stops after maxGroupResyncs replays
// in a row, each after twice the delay of the one before: one error, and
// the output state says the host stopped. A later replay taken whole
// clears it.
func TestRefusedGroupsStopAfterRepeatedReplays(t *testing.T) {
	const delay = 5 * time.Millisecond
	m, src, ops, p, logs := resyncManager(t, BackendNative, delay)
	src.setRib(resyncRoutes(t, 3)...)
	setGroupLimit(p, 2)
	before, began := src.snapshotCount(), time.Now()
	m.snapshot(p)
	waitFor(t, "the host to stop replaying", func() bool { _, _, stopped := resyncState(m, p); return stopped })
	if n := src.snapshotCount() - before; n != 1+maxGroupResyncs {
		t.Fatalf("%d replays, want the first and %d repairs", n, maxGroupResyncs)
	}
	if waited, least := time.Since(began), delay*(1<<maxGroupResyncs-1); waited < least {
		t.Fatalf("stopped after %v, before the delays add up to %v", waited, least)
	}
	waitFor(t, "idle", func() bool { st, _ := m.StatsFor("custom-behavior"); return st.DeliveryIdle })
	if errs := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); errs != 1 {
		t.Fatalf("%d errors, want one", errs)
	}
	st, _ := m.StatsFor("custom-behavior")
	if !strings.Contains(st.OutputFailure, "stopped replaying") {
		t.Fatalf("output state %q", st.OutputFailure)
	}
	// Another refused replay says nothing more and schedules nothing.
	m.snapshot(p)
	waitDelivered(t, m, "custom-behavior")
	if n, scheduled, stopped := resyncState(m, p); n != maxGroupResyncs || scheduled || !stopped {
		t.Fatalf("after another refused replay: resyncs %d scheduled %t stopped %t", n, scheduled, stopped)
	}
	if errs := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); errs != 1 {
		t.Fatalf("%d errors after another refused replay, want one", errs)
	}
	if got := sortedV4(ops); len(got) != 0 {
		t.Fatalf("entries of a declaration never taken: %v", got)
	}
	setGroupLimit(p, 0)
	m.snapshot(p)
	waitDelivered(t, m, "custom-behavior")
	if got := sortedV4(ops); len(got) != 3 {
		t.Fatalf("entries after a replay taken whole: %v", got)
	}
	st, _ = m.StatsFor("custom-behavior")
	if _, _, stopped := resyncState(m, p); stopped || st.OutputFailure != "" {
		t.Fatalf("after a replay taken whole: stopped %t, output %q", stopped, st.OutputFailure)
	}
}

// The run of refusals ends only when the replay that repaired it is
// followed by groupResyncQuiet without one: a refusal sooner continues the
// count, so a plugin that is refused again right after each repair still
// stops. The minute runs from that repairing replay; other replays taken
// whole after it do not restart it.
func TestRefusedGroupsCountContinuesUntilQuiet(t *testing.T) {
	// Long enough that the limit is lifted before the repair replay starts.
	m, src, _, p, _ := resyncManager(t, BackendNative, 300*time.Millisecond)
	refuseOnce := func() {
		t.Helper()
		src.setRib(resyncRoutes(t, 3)...)
		setGroupLimit(p, 2)
		before := src.snapshotCount()
		m.snapshot(p)
		waitDelivered(t, m, "custom-behavior")
		setGroupLimit(p, 0)
		waitFor(t, "the repair replay", func() bool { return src.snapshotCount() >= before+2 })
		waitFor(t, "idle", func() bool { st, _ := m.StatsFor("custom-behavior"); return st.DeliveryIdle })
	}
	refuseOnce()
	refuseOnce()
	if n, _, _ := resyncState(m, p); n != 2 {
		t.Fatalf("resyncs %d after two refusals close together, want 2", n)
	}
	// The repairing replay was a minute ago. A replay for another reason,
	// taken whole, since then does not restart that minute.
	m.mu.Lock()
	p.resyncWholeAt = time.Now().Add(-groupResyncQuiet)
	m.mu.Unlock()
	before := src.snapshotCount()
	m.snapshot(p)
	waitFor(t, "the unrelated replay", func() bool { return src.snapshotCount() == before+1 })
	waitFor(t, "idle", func() bool { st, _ := m.StatsFor("custom-behavior"); return st.DeliveryIdle })
	refuseOnce()
	if n, _, _ := resyncState(m, p); n != 1 {
		t.Fatalf("resyncs %d after a quiet period with an unrelated replay in it, want the count started again", n)
	}
}

// A scheduled repair does nothing once its plugin is gone, replaced, or
// has had a replay begin for another reason: no replay starts for it, and
// the plugin is not left reported busy.
func TestScheduledGroupRepairIsDropped(t *testing.T) {
	const delay = 150 * time.Millisecond
	refused := func(t *testing.T) (*Manager, *fakeSource, *plugin, int) {
		t.Helper()
		m, src, _, p, _ := resyncManager(t, BackendNative, delay)
		src.setRib(resyncRoutes(t, 3)...)
		setGroupLimit(p, 2)
		m.snapshot(p)
		waitDelivered(t, m, "custom-behavior")
		if _, scheduled, _ := resyncState(m, p); !scheduled {
			t.Fatal("no repair scheduled")
		}
		return m, src, p, src.snapshotCount()
	}
	t.Run("unregistered", func(t *testing.T) {
		m, src, p, before := refused(t)
		if err := m.Unregister(context.Background(), "custom-behavior"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * delay)
		m.mu.Lock()
		pending := p.pendingSnapshots
		m.mu.Unlock()
		if n := src.snapshotCount() - before; n != 0 || pending != 0 {
			t.Fatalf("%d replays after the plugin was unregistered, %d pending", n, pending)
		}
	})
	t.Run("manager closed", func(t *testing.T) {
		m, src, _, before := refused(t)
		m.Close(context.Background())
		time.Sleep(2 * delay)
		if n := src.snapshotCount() - before; n != 0 {
			t.Fatalf("%d replays after the manager closed", n)
		}
	})
	t.Run("replaced", func(t *testing.T) {
		m, src, old, before := refused(t)
		reg := old.reg
		if err := m.Register(context.Background(), reg); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, "custom-behavior")
		time.Sleep(2 * delay)
		// The replacement's own registration replay, and nothing for the
		// refusal of the instance it replaced.
		if n := src.snapshotCount() - before; n != 1 {
			t.Fatalf("%d replays after the replacement, want its own only", n)
		}
		st, _ := m.StatsFor("custom-behavior")
		if !st.DeliveryIdle || st.OutputFailure != "" {
			t.Fatalf("the replacement: idle %t, output %q", st.DeliveryIdle, st.OutputFailure)
		}
	})
	t.Run("marked dead", func(t *testing.T) {
		m, src, p, before := refused(t)
		m.markPluginDead(p)
		time.Sleep(2 * delay)
		m.mu.Lock()
		pending, scheduled := p.pendingSnapshots, p.resyncTimer != nil
		m.mu.Unlock()
		if n := src.snapshotCount() - before; n != 0 || pending != 0 || scheduled {
			t.Fatalf("%d replays of a dead plugin, %d pending, scheduled %t", n, pending, scheduled)
		}
	})
	t.Run("instance restarted", func(t *testing.T) {
		m, src, p, before := refused(t)
		setGroupLimit(p, 0)
		m.instanceFailed(p, errors.New("trap"))
		waitDelivered(t, m, "custom-behavior")
		time.Sleep(2 * delay)
		// The restart's own replay restates and is taken whole; the repair
		// scheduled for the refusal before it starts nothing, and the run
		// of refusals is not forgotten by the restart.
		if n := src.snapshotCount() - before; n != 1 {
			t.Fatalf("%d replays after the restart, want its own only", n)
		}
		if n, scheduled, _ := resyncState(m, p); n != 1 || scheduled {
			t.Fatalf("after the restart: resyncs %d, scheduled %t", n, scheduled)
		}
		waitFor(t, "idle", func() bool { st, _ := m.StatsFor("custom-behavior"); return st.DeliveryIdle })
	})
	t.Run("a replay taken whole", func(t *testing.T) {
		// The repair is an hour away; the replay that began for another
		// reason repaired the refusal, so it is cancelled at publication
		// and the plugin is idle at once.
		m, src, _, p, _ := resyncManager(t, BackendNative, time.Hour)
		src.setRib(resyncRoutes(t, 3)...)
		setGroupLimit(p, 2)
		m.snapshot(p)
		waitDelivered(t, m, "custom-behavior")
		if _, scheduled, _ := resyncState(m, p); !scheduled {
			t.Fatal("no repair scheduled")
		}
		setGroupLimit(p, 0)
		m.snapshot(p)
		waitFor(t, "idle", func() bool { st, _ := m.StatsFor("custom-behavior"); return st.DeliveryIdle })
		if _, scheduled, _ := resyncState(m, p); scheduled {
			t.Fatal("the repaired refusal's replay is still scheduled")
		}
	})
	t.Run("another replay began", func(t *testing.T) {
		m, src, p, before := refused(t)
		setGroupLimit(p, 0)
		m.snapshot(p)
		waitDelivered(t, m, "custom-behavior")
		time.Sleep(2 * delay)
		if n := src.snapshotCount() - before; n != 1 {
			t.Fatalf("%d replays, want only the one that began for another reason", n)
		}
		waitFor(t, "idle", func() bool { st, _ := m.StatsFor("custom-behavior"); return st.DeliveryIdle })
	})
}

// A plugin replaced with an unchanged registration while a refusal is
// outstanding, its epoch therefore open, keeps its outputs: the
// replacement's replay, taken whole and stated complete, leaves exactly
// what it declared, and the entry both instances want is never removed.
func TestGroupsRefusalDoesNotFlushAPreservedHandoff(t *testing.T) {
	m, src, ops, p, _ := resyncManager(t, BackendNative, time.Hour)
	routes := resyncRoutes(t, 3)
	for _, r := range routes[:2] {
		src.emit("custom-behavior", r)
	}
	waitDelivered(t, m, "custom-behavior")
	src.setRib(routes[1:]...)
	setGroupLimit(p, 1)
	m.snapshot(p)
	waitDelivered(t, m, "custom-behavior")
	ops.takeWrites()
	if err := m.Register(context.Background(), p.reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	// The entry both instances want is never deleted; the one only the
	// first wanted goes with the replacement's replay.
	writes := ops.takeWrites()
	if slices.Contains(writes, "delete v4 10.1.1.0/24") || !slices.Contains(writes, "delete v4 10.1.0.0/24") {
		t.Fatalf("writes of the replacement: %v", writes)
	}
	got := sortedV4(ops)
	if len(got) != 2 || !strings.HasPrefix(got[0], "10.1.1.0/24") || !strings.HasPrefix(got[1], "10.1.2.0/24") {
		t.Fatalf("entries after the replacement: %v", got)
	}
}

// A replacement that keeps the outputs hands the shown refusal over with
// the groups: the successor shows it through its own replay's start and
// until that replay is published with every groups transaction taken. The
// stopped marker stays behind.
func TestGroupsHandoffKeepsTheShownRefusal(t *testing.T) {
	for name, refuse := range groupRefusals {
		t.Run(name, func(t *testing.T) {
			old, _ := compositionOps(t)
			refuse(t, old)
			old.stopGroupRepair()
			p, _ := compositionOps(t)
			p.inheritGroups(old)
			for _, step := range []string{"handed over", "the successor's replay began"} {
				if step != "handed over" {
					p.beginInputReplay()
				}
				_, _, failure := p.OutputState()
				if !strings.Contains(failure, "the host replays the input") {
					t.Fatalf("%s: output %q", step, failure)
				}
			}
			publishReplay(t, p)
			if _, _, failure := p.OutputState(); failure != "" {
				t.Fatalf("after the successor's whole replay: %q", failure)
			}
		})
	}
}

// A flush that succeeded removed the plugin's outputs, so neither the
// refused nor the unstated state has anything left to describe: both end
// with it. A flush that failed keeps them, as what they describe may still
// be installed and the plugin is kept for the operator to retry.
func TestGroupsFlushEndsTheGroupsState(t *testing.T) {
	for name, refuse := range groupRefusals {
		t.Run(name, func(t *testing.T) {
			p, _ := compositionOps(t)
			refuse(t, p)
			if _, _, failure := p.OutputState(); !strings.Contains(failure, "was not taken") {
				t.Fatalf("before the flush: %q", failure)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			if _, _, failure := p.OutputState(); failure != "" {
				t.Fatalf("after the flush: %q", failure)
			}
		})
	}
	t.Run("failed flush", func(t *testing.T) {
		p, f := compositionOps(t)
		if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
			t.Fatal(err)
		}
		wantOwned(t, p, f, "10.0.0.1/32/1")
		groupRefusals["failed put"](t, p)
		failDelete(f, "10.0.0.1/32")
		if err := p.Flush(); err == nil {
			t.Fatal("the flush did not fail")
		}
		if _, _, failure := p.OutputState(); !strings.Contains(failure, "was not taken") {
			t.Fatalf("after a failed flush, with the group still installed: %q", failure)
		}
		failDelete(f, "")
		if err := p.Flush(); err != nil {
			t.Fatal(err)
		}
		if _, _, failure := p.OutputState(); failure != "" {
			t.Fatalf("after the flush succeeded: %q", failure)
		}
	})
	t.Run("unstated", func(t *testing.T) {
		p, _ := compositionOps(t)
		if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
			t.Fatal(err)
		}
		p.beginInputReplay()
		if !publishReplay(t, p) {
			t.Fatal("the unstated state did not begin")
		}
		if err := p.Flush(); err != nil {
			t.Fatal(err)
		}
		if _, _, failure := p.OutputState(); failure != "" {
			t.Fatalf("after the flush: %q", failure)
		}
	})
}
