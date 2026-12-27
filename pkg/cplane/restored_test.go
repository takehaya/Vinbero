package cplane

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/locator"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// restartRig is one plugin across two runs of the daemon: the maps (the
// fake headend ops), the rib and the store outlive a manager.
type restartRig struct {
	src   *fakeSource
	ops   *fakeHeadendOps
	sids  *fakeSIDOps
	store *Store
	reg   Registration
	stale time.Duration
	// hold is settings.sid_hold_time_sec, which bounds the stale_seconds a
	// registration may set.
	hold time.Duration
}

func newRestartRig(t *testing.T, config string, stale uint32) *restartRig {
	t.Helper()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policy := customInputPolicy(1, 0)
	reg := Registration{Name: "custom-behavior", Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope(),
		Input: policy, Config: []byte(config), Backend: BackendNative, NativeID: native.CustomBehavior,
		NativeVersion: native.ImplementationVersion}
	return &restartRig{src: newFakeSource(), ops: newFakeHeadendOps(), sids: newFakeSIDOps(), store: store, reg: reg, stale: time.Duration(stale) * time.Second}
}

func (r *restartRig) manager(t *testing.T, await bool) *Manager {
	t.Helper()
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: r.src, Claims: newFakeClaims(), Headend: r.ops,
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(),
		SIDHoldTime: r.hold, Store: r.store, AwaitRestartDecision: await})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m
}

func current(m *Manager) *plugin {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.plugins["custom-behavior"]
}

// firstRun registers the plugin, which declares a group per route, and
// adds the group "x" (10.1.9.0/24) that the next run's plugin will not
// declare again.
func (r *restartRig) firstRun(t *testing.T) *Manager {
	t.Helper()
	m := r.manager(t, false)
	if err := m.Register(context.Background(), r.reg); err != nil {
		t.Fatal(err)
	}
	p := current(m)
	twoRoutes(t, m, r.src, r.ops, p)
	return m
}

// restart stops m and starts the daemon again, restoring the plugin.
func (r *restartRig) restart(t *testing.T, m *Manager, await bool) (*Manager, *plugin) {
	t.Helper()
	m.Close(context.Background())
	r.ops.takeWrites()
	next := r.manager(t, await)
	if err := next.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := current(next); r.stale > 0 && p != nil {
		p.ops.applyMu.Lock()
		p.ops.restoredHoldOverride = r.stale
		p.ops.applyMu.Unlock()
		// The sweeper may already wait for the default bound.
		p.input.sweeper.wake()
	}
	waitDelivered(t, next, "custom-behavior")
	return next, current(next)
}

// Rules 1, 4, 5 and 6: a restart adopts the owner's headends as restored
// groups; the replay takes over the outputs it declares, with no write;
// its complete declaration before the decision removes nothing; the
// replay owed at the decision removes what nothing took over.
func TestRestoreAdoptsHeadendsAsRestoredGroups(t *testing.T) {
	// The bound is long, so it cannot be what removes the group.
	r := newRestartRig(t, customGroupsConfig, 30)
	m, p := r.restart(t, r.firstRun(t), true)
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("entries after the restart: %v", got)
	}
	if writes := r.ops.takeWrites(); len(writes) != 0 {
		t.Fatalf("the restart wrote %v, want nothing", writes)
	}
	if keys := p.ops.restoredKeys(); len(keys) != 1 {
		t.Fatalf("restored groups left after the replay took its outputs over: %q", keys)
	}
	decided := time.Now()
	m.RestartDecided()
	waitFor(t, "the restored group nothing took over to go", func() bool { return !installed(r.ops, "10.1.9.0/24") })
	if since := time.Since(decided); since > 5*time.Second {
		t.Fatalf("removed %v after the decision: by the bound, not by the replay", since)
	}
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
		t.Fatalf("entries after the decision's replay: %v", got)
	}
}

// Rule 1: without the mark (a store from before it, or a plugin that
// never declared keyed groups) the restart flushes, as before.
func TestRestoreWithoutGroupsMarkFlushes(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m := r.firstRun(t)
	// Whether the first run wrote it is rule 2's test.
	if err := os.Remove(filepath.Join(r.store.Dir(), "custom-behavior.groups")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	_, p := r.restart(t, m, true)
	if installed(r.ops, "10.1.9.0/24") {
		t.Fatalf("a restart without the mark kept the earlier run's group: %v", sortedV4(r.ops))
	}
	if keys := p.ops.restoredKeys(); len(keys) != 0 {
		t.Fatalf("restored groups without the mark: %q", keys)
	}
}

// Rule 2: the mark is written by the first keyed declaration, and only by
// a plugin that declares keyed groups.
func TestGroupsMarkWrittenAtFirstKeyedCommit(t *testing.T) {
	for _, tc := range []struct {
		config string
		want   bool
	}{{customGroupsConfig, true}, {customInputConfig, false}} {
		r := newRestartRig(t, tc.config, 0)
		m := r.manager(t, false)
		if err := m.Register(context.Background(), r.reg); err != nil {
			t.Fatal(err)
		}
		r.src.setRib(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
		r.src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
		waitDelivered(t, m, "custom-behavior")
		if got, err := r.store.GroupsMarked("custom-behavior"); err != nil || got != tc.want {
			t.Fatalf("config %s: marked %v (%v), want %v", tc.config, got, err, tc.want)
		}
	}
}

// Rule 3: an entry outside the grants is removed at the adoption.
func TestRestoreRemovesOutOfScopeHeadends(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m := r.firstRun(t)
	owner := current(m).ops.owner
	entry := r.ops.v4Entry(t, "10.1.9.0/24")
	if err := r.ops.CreateHeadendV4("192.0.2.0/24", &entry, owner); err != nil {
		t.Fatal(err)
	}
	_, p := r.restart(t, m, true)
	if installed(r.ops, "192.0.2.0/24") {
		t.Fatal("an entry outside the grants survived the adoption")
	}
	if !installed(r.ops, "10.1.9.0/24") || len(p.ops.restoredKeys()) != 1 {
		t.Fatalf("entries %v, restored %q", sortedV4(r.ops), p.ops.restoredKeys())
	}
}

// Rule 6: a replay begun before the decision does not remove the
// restored groups, though it states completeness; the decision owes
// another replay after it. Here that one states nothing, so the restored
// group is still there once it ran.
func TestDecisionDuringAReplayOwesAnother(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m, p := r.restart(t, r.firstRun(t), true)
	entered, gate := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	replays := 0
	script(t, p, func(b *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if !hasEventKind(b, v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY) {
			return call()
		}
		mu.Lock()
		replays++
		n := replays
		mu.Unlock()
		if n == 1 {
			close(entered)
			<-gate
			return call()
		}
		return nil, nil
	})
	p.worker.owe()
	m.repaySnapshotDebt(p)
	waitEntered(t, entered)
	m.RestartDecided()
	close(gate)
	waitFor(t, "the replay owed at the decision", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return replays >= 2
	})
	waitDelivered(t, m, "custom-behavior")
	if !installed(r.ops, "10.1.9.0/24") {
		t.Fatalf("a replay begun before the decision removed the restored group: %v", sortedV4(r.ops))
	}
}

func hasEventKind(b *v1.PluginEventBatch, kind v1.PluginEventKind) bool {
	for _, ev := range b.Events {
		if ev.Kind == kind {
			return true
		}
	}
	return false
}

// Rule 7: at the bound after the decision the restored groups go, whatever
// the replay did: here it never states completeness. The bound is 5 s;
// the rig also shortens it, which the other tests use.
func TestRestoredGroupsGoTheBoundAfterTheDecision(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stale uint32
		bound time.Duration
	}{{"default", 0, restoredHoldAfterDecision}, {"shortened", 1, time.Second}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "default" && restoredHoldAfterDecision != 5*time.Second {
				t.Fatalf("the bound is %v, want 5s", restoredHoldAfterDecision)
			}
			r := newRestartRig(t, customGroupsConfig, tc.stale)
			m, p := r.restart(t, r.firstRun(t), true)
			script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) { return nil, nil })
			decided := time.Now()
			m.RestartDecided()
			waitFor(t, "the restored group to go at the bound after the decision", func() bool { return !installed(r.ops, "10.1.9.0/24") })
			if since := time.Since(decided); since < tc.bound || since > tc.bound+3*time.Second {
				t.Fatalf("removed %v after the decision, want %v", since, tc.bound)
			}
		})
	}
}

// v4Entry is the entry installed for prefix.
func (f *fakeHeadendOps) v4Entry(t *testing.T, prefix string) bpf.HeadendEntry {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.v4[maskKey(prefix)]
	if e == nil {
		t.Fatalf("no entry for %s", prefix)
	}
	return *e
}

// Rule 4: a declared group whose write fails stays pending and the
// restored group keeps the entry, unchanged.
func TestFailedTakeoverKeepsTheRestoredGroup(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	_, p := r.restart(t, r.firstRun(t), true)
	before := r.ops.v4Entry(t, "10.1.9.0/24")
	g := vpnGroup("y", "vpn", "10.1.9.0/24")
	g.Headends[0].Segments = []string{"fd00:9::2"}
	r.ops.mu.Lock()
	r.ops.failOn = maskKey("10.1.9.0/24")
	r.ops.mu.Unlock()
	if failure := putGroupsKept(t, p.ops, g); failure == "" {
		t.Fatal("the takeover's write did not fail")
	}
	if keys := p.ops.restoredKeys(); len(keys) != 1 {
		t.Fatalf("restored groups after a failed takeover: %q", keys)
	}
	if after := r.ops.v4Entry(t, "10.1.9.0/24"); after != before {
		t.Fatal("a failed takeover changed the restored entry")
	}
	p.ops.mu.Lock()
	pending := p.ops.groupDecl["y"] != nil
	p.ops.mu.Unlock()
	if !pending {
		t.Fatal("the declaring group is not pending after its write failed")
	}
	r.ops.mu.Lock()
	r.ops.failOn = ""
	r.ops.mu.Unlock()
	if err := p.ops.applyPendingGroups(); err != nil {
		t.Fatal(err)
	}
	if keys := p.ops.restoredKeys(); len(keys) != 0 {
		t.Fatalf("restored groups after the retried takeover: %q", keys)
	}
}

// A plugin registered again before the restart is decided, changed or not,
// hands the restored groups it has not declared to its successor, which holds
// them until the decision as it would have: no write, and gone at the bound
// after the decision.
func TestReplacementCarriesRestoredGroups(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed=%t", changed), func(t *testing.T) {
			r := newRestartRig(t, customGroupsConfig, 0)
			m, _ := r.restart(t, r.firstRun(t), true)
			r.ops.takeWrites()
			reg := r.reg
			if changed {
				reg.Config = append(slices.Clone(reg.Config), ' ')
			}
			for range 2 {
				if err := m.Register(context.Background(), reg); err != nil {
					t.Fatal(err)
				}
				waitDelivered(t, m, "custom-behavior")
			}
			if writes := r.ops.takeWrites(); len(writes) != 0 {
				t.Fatalf("the replacements wrote %v, want nothing", writes)
			}
			p := current(m)
			if keys := p.ops.restoredKeys(); len(keys) != 1 {
				t.Fatalf("restored groups of the successor: %q", keys)
			}
			setRestoredHold(p, 30*time.Second)
			m.RestartDecided()
			waitFor(t, "the replay after the decision to end the restored group", func() bool { return !installed(r.ops, "10.1.9.0/24") })
			if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
				t.Fatalf("entries after the decision: %v", got)
			}
		})
	}
}

// What an earlier run left stays so in the hands of a later instance: one
// composition that took the entries over after a registration loses them to a
// lost input under keep only as restored ones, and the bound after the
// restart's decision counts from the decision, not from the registration.
func TestReplacementCarriesWhatARestartLeft(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	r.reg.Input.OnInputLoss = lossKeep
	m, _ := r.restart(t, r.firstRun(t), true)
	reg := r.reg
	reg.Config = []byte(customInputConfig)
	for range 2 {
		if err := m.Register(context.Background(), reg); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, "custom-behavior")
		passKeptBound(t, m, "custom-behavior")
	}
	p := current(m)
	r.ops.takeWrites()
	p.ops.noteInputLoss()
	if err := p.ops.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	if removed := deletes(r.ops.takeWrites()); len(removed) != 0 {
		t.Fatalf("the loss removed what the earlier run left: %v", removed)
	}
	if keys := p.ops.restoredKeys(); len(keys) != 3 {
		t.Fatalf("restored groups after the loss: %q", keys)
	}
	m.RestartDecided()
	at := func() time.Time {
		p := current(m)
		p.ops.mu.Lock()
		defer p.ops.mu.Unlock()
		return p.ops.restoredState.at
	}
	decided := at()
	// An instance whose input is not repaired yet hands nothing on.
	waitFor(t, "the lost input to be repaired", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	if again := at(); decided.IsZero() || !again.Equal(decided) {
		t.Fatalf("the decision moved from %v to %v", decided, again)
	}
}

// A local SID an earlier run left that the new instance does not declare
// waits for the restart's decision, past the bound of the registration.
func TestKeptRestoredLocalSIDWaitsForTheDecision(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 0)
	m, _ := r.restart(t, r.firstRun(t), true)
	reg := r.reg
	reg.Config = []byte(customGroupsConfig)
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	p := current(m)
	setRestoredHold(p, time.Nanosecond)
	if wait := p.ops.expireKept(); wait != 0 {
		t.Fatalf("something but the decision is waited for: %v", wait)
	}
	if n := m.localSIDs.LiveCount(p.ops.owner); n != 1 {
		t.Fatalf("%d local SIDs before the decision, want 1", n)
	}
	// The bound counts from the decision, however long the wait for it was.
	setRestoredHold(p, time.Hour)
	setSID := func(edit func(*AllocatedSID)) {
		m.localSIDs.mu.Lock()
		defer m.localSIDs.mu.Unlock()
		for name, got := range m.localSIDs.live[p.ops.owner] {
			edit(&got)
			m.localSIDs.live[p.ops.owner][name] = got
		}
	}
	setSID(func(got *AllocatedSID) { got.keptSince = time.Now().Add(-2 * time.Hour) })
	m.RestartDecided()
	if wait := p.ops.expireKept(); wait <= 0 || m.localSIDs.LiveCount(p.ops.owner) != 1 {
		t.Fatalf("after the decision: next in %v, %d local SIDs", wait, m.localSIDs.LiveCount(p.ops.owner))
	}
	setRestoredHold(p, time.Nanosecond)
	p.input.sweeper.wake()
	waitFor(t, "the bound after the decision", func() bool { return m.localSIDs.LiveCount(p.ops.owner) == 0 })
}

// One the replaced instance allocated in this run does not wait for it.
func TestKeptLocalSIDOfThisRunDoesNotWaitForTheDecision(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 0)
	m, _ := r.restart(t, r.firstRun(t), true)
	owner := current(m).ops.owner
	m.localSIDs.mu.Lock()
	for name, got := range m.localSIDs.live[owner] {
		got.restored = false
		m.localSIDs.live[owner][name] = got
	}
	m.localSIDs.mu.Unlock()
	reg := r.reg
	reg.Config = []byte(customGroupsConfig)
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	setRestoredHold(current(m), time.Nanosecond)
	if wait := current(m).ops.expireKept(); wait != 0 || m.localSIDs.LiveCount(owner) != 0 {
		t.Fatalf("at the bound, before the decision: next in %v, %d local SIDs", wait, m.localSIDs.LiveCount(owner))
	}
}

// The bound after the decision takes what no instance declared since the
// restart, and leaves what a later registration kept to that one's bound.
func TestRestoredBoundLeavesWhatARegistrationKept(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 0)
	m, _ := r.restart(t, r.firstRun(t), true)
	reg := r.reg
	reg.Config = []byte(customGroupsConfig)
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	p := current(m)
	setRestoredHold(p, time.Hour)
	names := func() []string {
		m.localSIDs.mu.Lock()
		defer m.localSIDs.mu.Unlock()
		return slices.Sorted(maps.Keys(m.localSIDs.live[p.ops.owner]))
	}
	kept := names()
	if len(kept) != 1 {
		t.Fatalf("setup: local SIDs %q", kept)
	}
	m.localSIDs.mu.Lock()
	left := m.localSIDs.live[p.ops.owner][kept[0]]
	left.Name, left.SID = "left", left.SID.Next()
	left.fromInventory, left.awaitingRedeclare, left.keptSince = true, false, time.Time{}
	m.localSIDs.live[p.ops.owner]["left"] = left
	m.localSIDs.mu.Unlock()
	p.ops.decideRestored(time.Now().Add(-2 * time.Hour))
	if wait := p.ops.expireRestored(); wait != 0 {
		t.Fatalf("more is due in %v", wait)
	}
	if got := names(); !slices.Equal(got, kept) {
		t.Fatalf("local SIDs %q, want %q", got, kept)
	}
}

// A registration that changes nothing takes over what the previous instance
// knows of the restart. A decision made meanwhile, for the instances
// registered when it was made, reaches the new one too: a lost input leaves
// the outputs of the earlier run to a bound, not for good.
func TestInheritingAnInstanceDecidesTheRestart(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	r.reg.Input.OnInputLoss = lossKeep
	m, old := r.restart(t, r.firstRun(t), true)
	old.ops.applyMu.Lock()
	err := old.ops.removeHeldLocked(old.ops.groups.restored())
	left := len(old.ops.groups.left)
	old.ops.applyMu.Unlock()
	if err != nil || left == 0 || old.ops.holdsLeft() {
		t.Fatalf("setup: %v, left %d", err, left)
	}
	// RestartDecided has read the registry, and has not come to old yet.
	m.mu.Lock()
	m.restartDecided = true
	m.mu.Unlock()
	if err := m.Register(context.Background(), r.reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	p := current(m)
	p.ops.mu.Lock()
	st := p.ops.restoredState
	p.ops.mu.Unlock()
	if !st.kept || !st.decided {
		t.Fatalf("the new instance: %+v, want kept and decided", st)
	}
}

// Rule 6, the epoch: a complete declaration of an epoch begun before the
// decision, published after it, removes no restored group. Driven on the
// ops, so no owed replay supersedes the epoch.
func TestEpochBegunBeforeTheDecisionKeepsRestoredGroups(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 30)
	_, p := r.restart(t, r.firstRun(t), true)
	p.ops.beginInputReplay()
	p.ops.decideRestored(time.Now())
	if err := completeGroups(p.ops, vpnGroup("a", "vpn", "10.1.5.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := p.ops.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.ops.applyPendingGroups(); err != nil {
		t.Fatal(err)
	}
	if !installed(r.ops, "10.1.5.0/24") {
		t.Fatalf("the declaration was not applied: %v", sortedV4(r.ops))
	}
	if !installed(r.ops, "10.1.9.0/24") {
		t.Fatal("an epoch begun before the decision removed the restored group")
	}
}

// A decision RestartDecided records while the adoption has not yet taken
// the apply lock (the adoption read the decision as not made) stays made:
// the bound after it removes the restored group nothing took over. The
// test runs the two in the order that interleaving leaves them.
func TestDecisionBeforeTheAdoptionStays(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 1)
	_, p := r.restart(t, r.firstRun(t), true)
	script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) { return nil, nil })
	decided := time.Now()
	p.ops.decideRestored(decided)
	if _, err := p.ops.adoptRestored(context.Background(), false, true); err != nil {
		t.Fatal(err)
	}
	p.ops.mu.Lock()
	kept := p.ops.restoredState.decided
	p.ops.mu.Unlock()
	if !kept {
		t.Fatal("the adoption undid the restart decision")
	}
	p.input.sweeper.wake()
	waitFor(t, "the restored group to go at the bound", func() bool { return !installed(r.ops, "10.1.9.0/24") })
}

// An owner record without an entry, which a deletion stopped part way
// leaves, makes the maps no sound record of the owner's applies: the
// adoption fails, and the restart flushes the owner's headends as before.
func TestBareOwnerRecordFlushesAtTheRestart(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 30)
	m := r.firstRun(t)
	owner := current(m).ops.owner
	r.ops.mu.Lock()
	r.ops.owner4[maskKey("10.1.7.0/24")] = owner
	r.ops.mu.Unlock()
	_, p := r.restart(t, m, true)
	if keys := p.ops.restoredKeys(); len(keys) != 0 {
		t.Fatalf("restored groups adopted over an unsound record: %q", keys)
	}
	if writes := r.ops.takeWrites(); !slices.Contains(writes, "delete v4 10.1.9.0/24") {
		t.Fatalf("the restart did not flush: writes %v", writes)
	}
}

// The bound is measured when the expiry holds the apply lock: a sweep that
// waited for it behind another apply past the bound removes the restored
// group at once, rather than wait the bound again. The bound is an hour
// until the decision's own sweep is done, so the sweep this test runs is
// the only one that can remove the group.
func TestBoundIsReadUnderTheApplyLock(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 1)
	m, p := r.restart(t, r.firstRun(t), true)
	script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) { return nil, nil })
	p.ops.applyMu.Lock()
	p.ops.restoredHoldOverride = time.Hour
	p.ops.applyMu.Unlock()
	m.RestartDecided()
	decided := time.Now()
	waitDelivered(t, m, "custom-behavior")
	p.ops.applyMu.Lock()
	p.ops.restoredHoldOverride = time.Second
	swept := make(chan time.Duration, 1)
	go func() { swept <- p.ops.expireRestored() }()
	time.Sleep(time.Until(decided.Add(1500 * time.Millisecond)))
	p.ops.applyMu.Unlock()
	if wait := <-swept; wait > 0 || installed(r.ops, "10.1.9.0/24") {
		t.Fatalf("a sweep that waited past the bound for the apply lock waits %v more", wait)
	}
}

// Rule 6 without graceful restart: the start itself is the decision, so
// the restored groups go at the bound after it with no RestartDecided.
// The snapshot fails, so no replay ever states completeness and the bound
// is the only thing that can remove them; with graceful restart on, the
// same start keeps them.
func TestStartIsTheDecisionWithoutGracefulRestart(t *testing.T) {
	for _, await := range []bool{false, true} {
		r := newRestartRig(t, customGroupsConfig, 1)
		m := r.firstRun(t)
		r.src.mu.Lock()
		r.src.snapshotErr = errors.New("simulated snapshot failure")
		r.src.mu.Unlock()
		started := time.Now()
		_, p := r.restart(t, m, await)
		p.ops.mu.Lock()
		st := p.ops.restoredState
		p.ops.mu.Unlock()
		if keys := p.ops.restoredKeys(); len(keys) != 3 {
			t.Fatalf("graceful restart %v: restored groups after a start no replay completed: %q", await, keys)
		}
		if !await {
			if !st.decided || st.at.Before(started) || time.Since(st.at) > time.Second {
				t.Fatalf("graceful restart off: the start did not decide the restart: %+v", st)
			}
			waitFor(t, "the restored groups to go at the bound after the start", func() bool { return r.ops.countV4() == 0 })
			if since := time.Since(st.at); since < time.Second || since > 4*time.Second {
				t.Fatalf("graceful restart off: removed %v after the start, want the 1s bound", since)
			}
			continue
		}
		if st.decided {
			t.Fatal("graceful restart on: the start decided the restart")
		}
		time.Sleep(2 * time.Second)
		if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
			t.Fatalf("graceful restart on: entries past the bound with no decision: %v", got)
		}
	}
}

// Rule 7's retry: a removal at the bound that the map refuses leaves the
// restored group held, and it is retried until it succeeds; nothing else
// (no replay states completeness here) removes it.
func TestFailedBoundRemovalIsRetried(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 1)
	m, p := r.restart(t, r.firstRun(t), true)
	script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) { return nil, nil })
	r.ops.failDelete("10.1.9.0/24")
	decided := time.Now()
	m.RestartDecided()
	time.Sleep(time.Until(decided.Add(2500 * time.Millisecond)))
	if !installed(r.ops, "10.1.9.0/24") {
		t.Fatal("the refused removal removed the entry")
	}
	if keys := p.ops.restoredKeys(); !slices.Equal(keys, []string{restoredPrefix + "headend_v4 0 10.1.9.0/24"}) {
		t.Fatalf("restored groups after the refused removal at the bound: %q", keys)
	}
	r.ops.failDelete("")
	healed := time.Now()
	waitFor(t, "the retried removal", func() bool { return !installed(r.ops, "10.1.9.0/24") })
	if since := time.Since(healed); since > restoredRetryEvery+2*time.Second {
		t.Fatalf("retried %v after the map accepted removals, want within %v", since, restoredRetryEvery)
	}
	if keys := p.ops.restoredKeys(); len(keys) != 0 {
		t.Fatalf("restored groups after the retried removal: %q", keys)
	}
}

const customGroupsSIDConfig = `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true,"locator":"main","slot":32,"decap_vrf":"blue"}}`

type sidRestartRig struct {
	*restartRig
	pinned *pinnedFakeSIDOps
	grants *fakeGrantOps
}

func newSIDRestartRig(t *testing.T, config string, stale uint32) *sidRestartRig {
	t.Helper()
	r := newRestartRig(t, config, stale)
	r.reg.Scope.VRFs = []string{"blue"}
	return &sidRestartRig{restartRig: r, pinned: newPinnedFakeSIDOps()}
}

func (r *sidRestartRig) newLocators(t *testing.T) *locator.Manager {
	t.Helper()
	lm := locator.NewManager()
	if err := lm.Add(&locator.Locator{
		Name: "main", Prefix: netip.MustParsePrefix("fc00:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xff,
	}); err != nil {
		t.Fatal(err)
	}
	return lm
}

func (r *sidRestartRig) manager(t *testing.T, await bool) *Manager {
	t.Helper()
	r.grants = newFakeGrantOps()
	lm := r.newLocators(t)
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Source: r.src, Claims: newFakeClaims(), Headend: r.ops,
		EncapSource: testEncapSource, Locators: lm, LocatorInfo: lm, VRFBindings: testBindings(),
		SIDFunctions: r.pinned, EndtVRFGrants: r.grants,
		SIDHoldTime: r.hold,
		ResolveVRF: func(name string) (DecapVRF, error) {
			if name == "blue" {
				return DecapVRF{Ifindex: 7, ID: 2, Saved: true}, nil
			}
			return DecapVRF{}, errors.New("unknown vrf")
		},
		Store: r.store, AwaitRestartDecision: await,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m
}

func (r *sidRestartRig) firstRun(t *testing.T) *Manager {
	t.Helper()
	m := r.manager(t, false)
	if err := m.Register(context.Background(), r.reg); err != nil {
		t.Fatal(err)
	}
	p := current(m)
	twoRoutes(t, m, r.src, r.ops, p)
	return m
}

func (r *sidRestartRig) takeSIDOps() []string {
	r.pinned.mu.Lock()
	defer r.pinned.mu.Unlock()
	out := slices.Clone(r.pinned.ops)
	r.pinned.ops = nil
	return out
}

func (r *sidRestartRig) restart(t *testing.T, m *Manager, await bool) (*Manager, *plugin) {
	t.Helper()
	m.Close(context.Background())
	r.ops.takeWrites()
	r.takeSIDOps()
	next := r.manager(t, await)
	if err := next.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := current(next); r.stale > 0 && p != nil {
		p.ops.applyMu.Lock()
		p.ops.restoredHoldOverride = r.stale
		p.ops.applyMu.Unlock()
		p.input.sweeper.wake()
	}
	waitDelivered(t, next, "custom-behavior")
	return next, current(next)
}

func TestRestoredSIDPruneWithLowerQuota(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 30)
	m := r.firstRun(t)
	old := current(m)
	sid, _, ok := m.localSIDs.DecapSID(old.ops.owner, "blue")
	if !ok {
		t.Fatal("no SID")
	}
	g := vpnGroup("local", "vpn", "10.1.8.0/24")
	g.Headends[0].Segments = []string{sid.String()}
	if err := putGroups(old.ops, g); err != nil {
		t.Fatal(err)
	}
	next := old.reg
	m.Close(context.Background())
	if len(sortedV4(r.ops)) != 4 {
		t.Fatal("setup")
	}
	next.Scope.EndpointSlots = []uint32{33}
	next.Config = []byte(customGroupsConfig)
	if err := r.store.Save(next); err != nil {
		t.Fatal(err)
	}
	m2 := r.manager(t, true)
	m2.quotas.MaxHeadendEntries = 2
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m2, next.Name)
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("before the restart decision, want only the SID target removed, got %v", got)
	}
}

// A group-declaring input-policy plugin keeps its in-scope local SID across a
// daemon restart and adopts the pinned dispatch entry in place via adoptPinned,
// with zero DeleteSidFunction calls, the same SID address, and a restored
// DecapVRF grant in the new daemon's grant map.
func TestRestoreAdoptsLocalSIDsUnderInputPolicy(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 30)
	m1 := r.firstRun(t)
	owner := current(m1).ops.owner
	before := m1.localSIDs.LiveSIDs(owner)
	if len(before) != 1 {
		t.Fatalf("expected 1 local SID before restart, got %+v", before)
	}
	beforeSID, _, ok := m1.localSIDs.DecapSID(owner, "blue")
	if !ok || !beforeSID.IsValid() {
		t.Fatal("DecapSID before restart is invalid")
	}

	m2, p2 := r.restart(t, m1, true)
	if sidOps := r.takeSIDOps(); len(sidOps) != 0 {
		t.Fatalf("restart modified pinned local SIDs instead of adopting them: %v", sidOps)
	}
	if p2.ops.hasUnadoptedSIDs() {
		t.Fatal("local SID still marked unadopted after redeclaration")
	}
	afterSID, _, ok := m2.localSIDs.DecapSID(owner, "blue")
	if !ok || afterSID != beforeSID {
		t.Fatalf("adopted SID = %v (ok=%v), want %v", afterSID, ok, beforeSID)
	}
	r.grants.mu.Lock()
	grantCount := len(r.grants.grants)
	r.grants.mu.Unlock()
	if grantCount != 1 {
		t.Fatalf("DecapVRF grants after adoption = %d, want 1", grantCount)
	}
}

// Narrowing a plugin's endpoint slot scope before restart removes the now
// out-of-scope local SID during adoptRestored while keeping in-scope headends.
func TestRestoreRemovesOutOfScopeLocalSIDsUnderInputPolicy(t *testing.T) {
	for _, bare := range []bool{false, true} {
		t.Run(fmt.Sprintf("bare owner=%t", bare), func(t *testing.T) { restoreNarrowedSIDScope(t, bare) })
	}
}

func restoreNarrowedSIDScope(t *testing.T, bare bool) {
	t.Helper()
	r := newSIDRestartRig(t, customGroupsSIDConfig, 30)
	m1 := r.firstRun(t)
	narrowed := current(m1).reg
	owner := current(m1).ops.owner
	sid, _, ok := m1.localSIDs.DecapSID(owner, "blue")
	if !ok {
		t.Fatal("expected a decap SID")
	}
	m1.Close(context.Background())
	// Both headends are in scope, but this one targets the SID
	// excluded by the new endpoint slot list.
	const dependent = "10.1.8.0/24"
	entry := &bpf.HeadendEntry{NumSegments: 1}
	entry.Segments[0] = sid.As16()
	if err := r.ops.CreateHeadendV4(dependent, entry, owner); err != nil {
		t.Fatal(err)
	}
	if bare {
		// An incomplete owner record prevents adoption. The fallback
		// must not write back any of the groups it just removed.
		r.ops.owner4["10.1.7.0/24"] = owner
		r.ops.takeWrites()
	}

	narrowed.Scope.EndpointSlots = []uint32{33}
	narrowed.Config = []byte(customGroupsConfig)
	if err := r.store.Save(narrowed); err != nil {
		t.Fatal(err)
	}
	r.takeSIDOps()

	m2 := r.manager(t, true)
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m2, "custom-behavior")
	if sidOps := r.takeSIDOps(); len(sidOps) != 1 {
		t.Fatalf("expected 1 out-of-scope local SID deletion at restore, got %v", sidOps)
	}
	if installed(r.ops, dependent) {
		t.Fatal("headend outlived its restored local SID")
	}
	if bare {
		writes := r.ops.takeWrites()
		if slices.Contains(writes, "create v4 10.1.9.0/24") {
			t.Fatalf("fallback reinstalled an unrelated headend: %v", writes)
		}
	}
	if got := installed(r.ops, "10.1.9.0/24"); got == bare {
		t.Fatalf("unrelated headend present=%t, fallback=%t", got, bare)
	}
}

// If a restarted group-declaring plugin stops declaring its local SID, the
// unadopted SID stays until RestartDecided and is released at the decision bound.
func TestUnadoptedRestoredLocalSIDExpiresAtDecisionBound(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 1)
	m1 := r.firstRun(t)
	noSIDReg := current(m1).reg
	m1.Close(context.Background())

	// Next run keeps the same scope (so adoptRestored keeps the SID) but
	// removes locator/slot from config so the plugin never calls ApplyLocalSIDs.
	noSIDReg.Config = []byte(customGroupsConfig)
	if err := r.store.Save(noSIDReg); err != nil {
		t.Fatal(err)
	}
	r.takeSIDOps()

	m2 := r.manager(t, true)
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	p2 := current(m2)
	p2.ops.applyMu.Lock()
	p2.ops.restoredHoldOverride = time.Second
	p2.ops.applyMu.Unlock()
	p2.input.sweeper.wake()
	waitDelivered(t, m2, "custom-behavior")

	if !p2.ops.hasUnadoptedSIDs() {
		t.Fatal("expected unadopted local SID to remain before RestartDecided")
	}
	decided := time.Now()
	m2.RestartDecided()
	waitFor(t, "unadopted local SID to expire at decision bound", func() bool {
		return !p2.ops.hasUnadoptedSIDs()
	})
	if since := time.Since(decided); since < time.Second || since > 4*time.Second {
		t.Fatalf("unadopted local SID expired after %v, want ~1s bound", since)
	}
	if sidOps := r.takeSIDOps(); len(sidOps) != 1 {
		t.Fatalf("expected 1 DeleteSidFunction call at expiry, got %v", sidOps)
	}
}

// If a strict input loss marks inputCleanupPending while expireRestored is
// running (before or while waiting on opMu), ReleaseUnadoptedIf aborts without
// releasing the unadopted SID and asks the sweeper to retry.
func TestExpireRestoredDefersUnadoptedSIDWhenStrictLossArrives(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 1)
	m1 := r.firstRun(t)
	noSIDReg := current(m1).reg
	m1.Close(context.Background())

	noSIDReg.Config = []byte(customGroupsConfig)
	if err := r.store.Save(noSIDReg); err != nil {
		t.Fatal(err)
	}
	r.takeSIDOps()

	m2 := r.manager(t, true)
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	p2 := current(m2)
	p2.ops.applyMu.Lock()
	p2.ops.restoredHoldOverride = time.Millisecond
	p2.ops.applyMu.Unlock()
	waitDelivered(t, m2, "custom-behavior")

	// Mark input cleanup pending before deciding and expiring: expireRestored
	// must keep the unadopted SID intact and return restoredRetryEvery.
	p2.ops.mu.Lock()
	p2.ops.inputCleanupPending = true
	p2.ops.decideRestoredLocked(time.Now().Add(-time.Second))
	p2.ops.mu.Unlock()
	if wait := p2.ops.expireRestored(); wait != restoredRetryEvery {
		t.Fatalf("expireRestored with inputCleanupPending returned %v, want %v", wait, restoredRetryEvery)
	}
	if !p2.ops.hasUnadoptedSIDs() {
		t.Fatal("expireRestored released unadopted SID while inputCleanupPending was true")
	}
	if sidOps := r.takeSIDOps(); len(sidOps) != 0 {
		t.Fatalf("unexpected SID ops while inputCleanupPending: %v", sidOps)
	}

	// Clearing inputCleanupPending lets the next expireRestored release it.
	p2.ops.mu.Lock()
	p2.ops.inputCleanupPending = false
	p2.ops.mu.Unlock()
	if wait := p2.ops.expireRestored(); wait != 0 {
		t.Fatalf("expireRestored after cleanup cleared returned %v, want 0", wait)
	}
	if p2.ops.hasUnadoptedSIDs() {
		t.Fatal("unadopted SID was not released after inputCleanupPending cleared")
	}
}

// inputPolicyWith is the custom plugin's input policy with the loss setting
// and stale_seconds chosen.
func inputPolicyWith(loss v1.CplaneInputLoss, stale uint32) *v1.CplaneInputPolicy {
	spec := customInputPolicy(1, 0)
	spec.OnInputLoss, spec.StaleSeconds = loss, stale
	return spec
}

// opsWithPolicy is the ops of a plugin registered with spec's input policy,
// with the source tracker registration builds: T_stale lives there.
func opsWithPolicy(t *testing.T, spec *v1.CplaneInputPolicy) *PluginOps {
	t.Helper()
	policy, err := parseInputPolicy(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &PluginOps{policy: policy, logger: zap.NewNop()}
	if policy != nil {
		p.groups.sources = newSourceTracker(policy, p.logger)
	}
	return p
}

// The hold restored outputs wait for their plugin is T_stale from 5 seconds
// up: stale_seconds of 0 or 1..5, no policy and strict leave the default,
// and a longer T_stale lengthens it under keep and remove alike. The test
// override still wins over the computed value.
func TestRestoredHoldFollowsStaleSeconds(t *testing.T) {
	const (
		keep   = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP
		remove = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE
		strict = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	)
	for _, tc := range []struct {
		name string
		spec *v1.CplaneInputPolicy
		want time.Duration
	}{
		{"no policy", nil, restoredHoldAfterDecision},
		{"0 is the default", inputPolicyWith(keep, 0), restoredHoldAfterDecision},
		{"1 is below it", inputPolicyWith(keep, 1), restoredHoldAfterDecision},
		{"3 is below it", inputPolicyWith(keep, 3), restoredHoldAfterDecision},
		{"5 is it", inputPolicyWith(keep, 5), restoredHoldAfterDecision},
		{"30 is longer", inputPolicyWith(keep, 30), 30 * time.Second},
		{"30 with remove", inputPolicyWith(remove, 30), 30 * time.Second},
		{"strict takes no stale_seconds", inputPolicyWith(strict, 0), restoredHoldAfterDecision},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := opsWithPolicy(t, tc.spec)
			if got := p.restoredHold(); got != tc.want {
				t.Fatalf("restoredHold() = %v, want %v", got, tc.want)
			}
			// A test's override replaces whatever the policy computed.
			p.restoredHoldOverride = 3 * time.Second
			if got := p.restoredHold(); got != 3*time.Second {
				t.Fatalf("restoredHold() with an override = %v, want 3s", got)
			}
		})
	}
}

// stale_seconds lengthens the bound restored headends go at: a decision 29
// seconds back leaves a 30 second bound with a second to run, though the
// default 5 seconds would have removed the group long before, and the same
// decision 31 seconds back has passed it.
func TestStaleSecondsLengthensTheRestoredHeadendBound(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	r.hold = 55 * time.Second
	r.reg.Input.StaleSeconds = 30
	m, p := r.restart(t, r.firstRun(t), true)
	script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) { return nil, nil })
	if got := p.ops.restoredHold(); got != 30*time.Second {
		t.Fatalf("the hold is %v, want T_stale 30s", got)
	}
	p.ops.decideRestored(time.Now().Add(-29 * time.Second))
	if wait := p.ops.expireRestored(); wait <= 0 || !installed(r.ops, "10.1.9.0/24") {
		t.Fatalf("29s into a 30s hold: wait %v, installed %v; want a wait and the group kept",
			wait, installed(r.ops, "10.1.9.0/24"))
	}
	p.ops.mu.Lock()
	p.ops.restoredState.at = time.Now().Add(-31 * time.Second)
	p.ops.mu.Unlock()
	if wait := p.ops.expireRestored(); wait != 0 || installed(r.ops, "10.1.9.0/24") {
		t.Fatalf("31s into a 30s hold: wait %v, installed %v; want the group gone",
			wait, installed(r.ops, "10.1.9.0/24"))
	}
	waitDelivered(t, m, "custom-behavior")
}

// stale_seconds lengthens the bound an unadopted restored local SID waits
// for its plugin's declaration at, and it is released once the bound is over.
func TestStaleSecondsLengthensTheUnadoptedSIDBound(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 0)
	r.hold = 55 * time.Second
	r.reg.Input.StaleSeconds = 30
	m1 := r.firstRun(t)
	noSIDReg := current(m1).reg
	m1.Close(context.Background())

	// The next run keeps the same scope, so the SID is adopted, but has no
	// locator or slot in its config, so the plugin never declares it.
	noSIDReg.Config = []byte(customGroupsConfig)
	if err := r.store.Save(noSIDReg); err != nil {
		t.Fatal(err)
	}
	r.takeSIDOps()

	m2 := r.manager(t, true)
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	p2 := current(m2)
	waitDelivered(t, m2, "custom-behavior")
	if !p2.ops.hasUnadoptedSIDs() {
		t.Fatal("no unadopted local SID to bound")
	}
	p2.ops.mu.Lock()
	p2.ops.decideRestoredLocked(time.Now().Add(-29 * time.Second))
	p2.ops.mu.Unlock()
	if wait := p2.ops.expireRestored(); wait <= 0 || !p2.ops.hasUnadoptedSIDs() {
		t.Fatalf("29s into a 30s hold: wait %v, unadopted %v; want a wait and the SID kept",
			wait, p2.ops.hasUnadoptedSIDs())
	}
	if sidOps := r.takeSIDOps(); len(sidOps) != 0 {
		t.Fatalf("the SID was released before the bound: %v", sidOps)
	}
	p2.ops.mu.Lock()
	p2.ops.restoredState.at = time.Now().Add(-31 * time.Second)
	p2.ops.mu.Unlock()
	if wait := p2.ops.expireRestored(); wait != 0 || p2.ops.hasUnadoptedSIDs() {
		t.Fatalf("31s into a 30s hold: wait %v, unadopted %v; want it released",
			wait, p2.ops.hasUnadoptedSIDs())
	}
	if sidOps := r.takeSIDOps(); len(sidOps) != 1 {
		t.Fatalf("expected 1 DeleteSidFunction call at the bound, got %v", sidOps)
	}
}

// stale_seconds lengthens the bound restored EVPN entries go at, and they
// are removed once it is over.
func TestStaleSecondsLengthensTheRestoredEVPNBound(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	spec := compositionPolicy()
	spec.StaleSeconds = 30
	policy, err := parseInputPolicy(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.groups.sources = newSourceTracker(policy, p.logger)
	if got := p.restoredHold(); got != 30*time.Second {
		t.Fatalf("the hold is %v, want T_stale 30s", got)
	}
	p.decideRestored(time.Now().Add(-29 * time.Second))
	if wait := p.expireRestored(); wait <= 0 || len(f.fdb) != 3 {
		t.Fatalf("29s into a 30s hold: wait %v, %d FDB entries; want a wait and all kept", wait, len(f.fdb))
	}
	p.mu.Lock()
	p.restoredState.at = time.Now().Add(-31 * time.Second)
	p.mu.Unlock()
	if wait := p.expireRestored(); wait != 0 {
		t.Fatalf("31s into a 30s hold: wait %v, want done", wait)
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 || p.services.holdsRestoredEVPN(p.owner) {
		t.Fatalf("%d FDB entries and %d peers are left past the bound", len(f.fdb), len(f.peers))
	}
}

// The fallback can keep persistent local SIDs. A damaged groups mark
// should identify the failed read without claiming a full flush.
func TestUnreadableGroupsMarkWarning(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	m := &Manager{store: newTestStore(t), logger: zap.New(core)}
	reg := Registration{Name: "restore"}
	if err := os.WriteFile(m.store.groupsMarkPath(reg.Name), []byte("bad mark"), 0600); err != nil {
		t.Fatal(err)
	}
	ops, _ := compositionOps(t)
	ops.groups.sources = newSourceTracker(ops.policy, ops.logger)
	if m.adoptRestored(t.Context(), reg, &plugin{ops: ops, input: &inputDelivery{}}) {
		t.Fatal("adopted despite an unreadable groups mark")
	}
	got := logs.All()
	if len(got) != 1 || !strings.Contains(got[0].Message, "keyed groups") || strings.Contains(got[0].Message, "flushing its state") {
		t.Fatalf("unexpected warning: %v", got)
	}
}
