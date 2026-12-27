package cplane

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

// forceGeneration sets a state for a test that needs a generation in it
// without the path that leads there. Production code moves only through
// moveLocked.
func forceGeneration(p *PluginOps, s generationState) {
	p.mu.Lock()
	p.genMu.Lock()
	p.gen = s
	if s == genDeadRemoving {
		p.cleanup, p.removeAllGroups = cleanupFull, true
	}
	p.genMu.Unlock()
	p.mu.Unlock()
}

func fenced(p *plugin) bool { return p.ops.generation().fenced() }

// replacingInTheWindow holds p's worker inside the call that carries ev and
// re-registers p meanwhile. It returns the new generation, current while
// the registration still waits for that call, the release of the call, and
// the registration's result.
func replacingInTheWindow(t *testing.T, m *Manager, src *fakeSource, p *plugin, ev bgp.RouteEvent) (*plugin, func(), <-chan error) {
	t.Helper()
	return registeringInTheWindow(t, m, src, p, ev, p.reg)
}

// registeringInTheWindow is replacingInTheWindow with the registration reg.
func registeringInTheWindow(t *testing.T, m *Manager, src *fakeSource, p *plugin, ev bgp.RouteEvent, reg Registration) (*plugin, func(), <-chan error) {
	t.Helper()
	entered, release := stall(t, p)
	src.emit(p.name, ev)
	waitEntered(t, entered)
	done := make(chan error, 1)
	go func() { done <- m.Register(context.Background(), reg) }()
	var succ *plugin
	waitFor(t, "the new generation to be current", func() bool {
		select {
		case err := <-done:
			t.Fatalf("the registration ended before its generation was current: %v", err)
		default:
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		succ = m.plugins[p.name]
		return succ != p
	})
	return succ, release, done
}

// queuedTogether holds p's worker while emit queues events, so they are
// all queued before the first is delivered. A dead plugin is handed no new
// event, so a second failure is queued behind the first only this way.
func queuedTogether(t *testing.T, p *plugin, emit func()) {
	t.Helper()
	held, gate := make(chan struct{}), make(chan struct{})
	if !p.worker.submitBarrier(func() { close(held); <-gate }) {
		t.Fatal("the worker is stopped")
	}
	<-held
	emit()
	close(gate)
}

// drained waits until p's worker has handled everything submitted before.
func drained(t *testing.T, p *plugin) {
	t.Helper()
	done := make(chan struct{})
	if !p.worker.submitBarrier(func() { close(done) }) {
		t.Fatal("the worker is stopped")
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the worker did not drain")
	}
}

func deletes(writes []string) []string {
	var out []string
	for _, w := range writes {
		if strings.HasPrefix(w, "delete") {
			out = append(out, w)
		}
	}
	return out
}

// The table: no handover into a generation that is not taking over, and a
// death mark on a generation already dead, retired or removed moves nothing.
func TestGenerationMoves(t *testing.T) {
	for s := genHolds; s <= genRemovalFailed; s++ {
		p := &PluginOps{gen: s}
		p.mu.Lock()
		moved := p.moveLocked(genHandingOver)
		p.mu.Unlock()
		if moved != (s == genTakingOver) {
			t.Errorf("state %d: moved to handing over %v", s, moved)
		}
		if s.dead() || s == genRetired {
			p := &PluginOps{gen: s}
			if got := p.die(""); got != deathNone || p.generation() != s {
				t.Errorf("state %d: a second death mark did %d, now %d", s, got, p.generation())
			}
		}
	}
}

// A new generation with an input policy that dies while it takes over is
// fenced at once and removes nothing while its predecessor may still write.
// Once the predecessor is retired, there is no handover: the host removes
// the owner's state, the predecessor's last write included.
func TestDiedTakingOverRemovesAfterThePredecessorRetires(t *testing.T) {
	m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, old)
	before := sortedV4(ops)
	// The predecessor's call in flight declares the group of 10.1.2.0/24.
	late := vpnPath(t, "10.1.2.0/24", "fd00:2::3")
	src.setRib(vpnPath(t, "10.1.0.0/24", "fd00:2::1"), vpnPath(t, "10.1.1.0/24", "fd00:2::2"), late)
	succ, release, done := replacingInTheWindow(t, m, src, old, late)

	m.markPluginDead(succ)
	if got := succ.ops.generation(); got != genDiedTakingOver || !fenced(succ) {
		t.Fatalf("the new generation is not fenced as dying while taking over: state %d", got)
	}
	if st, _ := m.StatsFor(old.name); !st.Dead {
		t.Fatal("the plugin does not show dead")
	}
	if got := sortedV4(ops); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("removed while the predecessor may write: %v, was %v", got, before)
	}

	release()
	stoppedBeforeTakeover(t, <-done)
	if ops.countV4() != 0 {
		t.Fatalf("left after the predecessor retired: %v", sortedV4(ops))
	}
	if st, _ := m.StatsFor(old.name); !st.Dead || st.CleanupPending || st.HeadendEntries != 0 {
		t.Fatalf("stats: %+v", st)
	}
	if got := succ.ops.generation(); got != genDeadRemoved {
		t.Fatalf("after the removal: state %d", got)
	}
}

// The handover never runs into a generation that died while taking over:
// the dead generation takes no group over.
func TestNoHandoverIntoADeadGeneration(t *testing.T) {
	m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, old)
	succ, release, done := replacingInTheWindow(t, m, src, old, r1)
	m.markPluginDead(succ)
	release()
	stoppedBeforeTakeover(t, <-done)
	succ.ops.applyMu.Lock()
	keyed := len(succ.ops.groups.keyed())
	succ.ops.applyMu.Unlock()
	if keyed != 0 {
		t.Fatalf("the dead generation took %d groups over", keyed)
	}
	if got := succ.ops.generation(); got != genDeadRemoved {
		t.Fatalf("after the window: state %d", got)
	}
}

// observe sends the manager's warnings and errors to an observer.
func observe(m *Manager) *observer.ObservedLogs {
	core, logs := observer.New(zapcore.WarnLevel)
	m.mu.Lock()
	m.logger = zap.New(core)
	m.mu.Unlock()
	return logs
}

// diedTakingOverWithoutPolicy replaces a plugin without an input policy
// whose predecessor's call in flight declares 10.0.1.0/24, and has the new
// generation die while it takes over.
func diedTakingOverWithoutPolicy(t *testing.T) (*Manager, *fakeHeadendOps, *plugin, *plugin, *observer.ObservedLogs) {
	t.Helper()
	m, src, ops := exampleManager(t)
	src.emit("custom-behavior", customBehaviorRoute("10.0.0.0/24", "fd00:2::100"))
	waitDelivered(t, m, "custom-behavior")
	m.mu.Lock()
	old := m.plugins["custom-behavior"]
	m.mu.Unlock()
	logs := observe(m)
	succ, release, done := replacingInTheWindow(t, m, src, old, customBehaviorRoute("10.0.1.0/24", "fd00:2::101"))
	m.markPluginDead(succ)
	release()
	stoppedBeforeTakeover(t, <-done)
	return m, ops, old, succ, logs
}

// stoppedBeforeTakeover checks that a registration reports a plugin that
// stopped before it took over.
func stoppedBeforeTakeover(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrStoppedBeforeTakeover) {
		t.Fatalf("the registration returned %v, want %v", err, ErrStoppedBeforeTakeover)
	}
}

const keptOutputsLog = "the previous instance's outputs stay installed"

// A new generation without an input policy that dies while it takes over
// shows dead, and one error says the previous instance's outputs stay.
func TestDiedTakingOverWithoutPolicyIsShown(t *testing.T) {
	m, _, _, succ, logs := diedTakingOverWithoutPolicy(t)
	if st, _ := m.StatsFor(succ.name); !st.Dead {
		t.Fatalf("stats: %+v", st)
	}
	// Fenced while the previous instance may still write; once that is
	// retired it is all there is of the plugin and is kept dead, as a
	// holder without an input policy is.
	if got := succ.ops.generation(); got != genDeadKept {
		t.Fatalf("state %d, want dead and kept", got)
	}
	errs := logs.FilterLevelExact(zapcore.ErrorLevel).FilterMessageSnippet(keptOutputsLog).Len()
	if errs != 1 {
		t.Fatalf("%d error entries say the outputs stay, want 1: %v", errs, logs.All())
	}
}

// The previous instance's last outputs, its late write included, stay
// installed, and the log says until when.
func TestDiedTakingOverWithoutPolicyKeepsOutputs(t *testing.T) {
	_, ops, _, _, logs := diedTakingOverWithoutPolicy(t)
	for _, prefix := range []string{"10.0.0.0/24", "10.0.1.0/24"} {
		if !installed(ops, prefix) {
			t.Fatalf("%s is gone: %v", prefix, sortedV4(ops))
		}
	}
	if logs.FilterMessageSnippet("until the plugin is replaced or unregistered").Len() != 1 {
		t.Fatalf("the log does not say until when: %v", logs.All())
	}
}

// A registration that narrows the scope of a plugin without an input
// policy is in force although the new instance dies before it takes over:
// what the predecessor installed outside the new scope is removed, as the
// handover would have removed it, and the registration reports the stop.
// Before, it returned success and the stopped plugin kept the entries its
// new grants no longer cover.
func TestNarrowingDiedTakingOverRemovesWhatTheNewScopeDrops(t *testing.T) {
	// The native build of the example: a narrowed scope compiles the wasm
	// module again, which under -race can outlast the wait for the window.
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	m, src, ops := exampleManager(t)
	src.emit("custom-behavior", customBehaviorRoute("10.0.0.0/24", "fd00:2::100"))
	src.emit("custom-behavior", customBehaviorRoute("10.1.0.0/24", "fd00:2::101"))
	waitDelivered(t, m, "custom-behavior")
	m.mu.Lock()
	old := m.plugins["custom-behavior"]
	m.mu.Unlock()
	if !installed(ops, "10.0.0.0/24") || !installed(ops, "10.1.0.0/24") {
		t.Fatalf("not installed: %v", sortedV4(ops))
	}
	narrowed := old.reg
	narrowed.Scope = testScope()
	narrowed.Scope.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("fd00::/16")}
	// The plugin's own configuration has to stay inside its scope.
	narrowed.Config = []byte(`{"schema_version":1,"routing":{"headend_prefixes":["10.0.0.0/16"]}}`)
	succ, release, done := registeringInTheWindow(t, m, src, old, customBehaviorRoute("10.0.1.0/24", "fd00:2::102"), narrowed)
	m.markPluginDead(succ)
	release()
	stoppedBeforeTakeover(t, <-done)
	if installed(ops, "10.1.0.0/24") {
		t.Fatalf("an entry outside the new scope is still installed: %v", sortedV4(ops))
	}
	if !installed(ops, "10.0.0.0/24") {
		t.Fatalf("an entry inside the new scope is gone: %v", sortedV4(ops))
	}
	if got := succ.ops.generation(); got != genDeadKept {
		t.Fatalf("state %d, want dead and kept", got)
	}
	if st, _ := m.StatsFor("custom-behavior"); !st.Dead {
		t.Fatalf("stats: %+v", st)
	}
}

// A plugin whose new instance stops before it takes over keeps what its
// predecessor held: the behaviors it claimed, whose outputs may still be
// installed, stay kept from the built-in appliers until the plugin leaves,
// and so does its ADVERTISE declaration, which a binding edit re-derives.
func TestDiedTakingOverKeepsWhatThePredecessorHeld(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	m, src, _ := exampleManager(t)
	src.emit("custom-behavior", customBehaviorRoute("10.0.0.0/24", "fd00:2::100"))
	waitDelivered(t, m, "custom-behavior")
	m.mu.Lock()
	old := m.plugins["custom-behavior"]
	m.mu.Unlock()
	old.ops.applyMu.Lock()
	old.ops.holdAdvertiseDeclLocked(nil, 0)
	old.ops.applyMu.Unlock()
	dropped := old.reg
	dropped.Behaviors = nil
	succ, release, done := registeringInTheWindow(t, m, src, old, customBehaviorRoute("10.0.1.0/24", "fd00:2::102"), dropped)
	m.markPluginDead(succ)
	release()
	stoppedBeforeTakeover(t, <-done)
	if got := m.rawClaims().Claims("custom-behavior"); !slices.Contains(got, 0x8001) {
		t.Fatalf("claims %v: the behavior the predecessor claimed went with its outputs still installed", got)
	}
	succ.ops.applyMu.Lock()
	held := succ.ops.advertiseDeclHeld.Load()
	succ.ops.applyMu.Unlock()
	if !held {
		t.Fatal("the stopped plugin does not hold its predecessor's ADVERTISE declaration")
	}
	if err := m.Unregister(context.Background(), "custom-behavior"); err != nil {
		t.Fatal(err)
	}
	if got := m.rawClaims().Claims("custom-behavior"); len(got) != 0 {
		t.Fatalf("claims %v left after the unregistration", got)
	}
}

// With an input policy the owner's state of a plugin that stopped before it
// took over is removed, and the behaviors the registration drops are
// released. While that removal fails and waits for its retry, the outputs
// are still installed: the plugin keeps its predecessor's claims and stays
// recorded as unrestored, so the slots its entries point at stay reserved.
func TestDiedTakingOverWithAFailedRemovalKeepsWhatThePredecessorHeld(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "removed", true: "removal failed"}[fail], func(t *testing.T) {
			m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
			_, r1 := twoRoutes(t, m, src, ops, old)
			if !slices.Contains(m.rawClaims().Claims(old.name), 0x8001) {
				t.Fatal("the plugin claims no 0x8001 to drop")
			}
			dropped := old.reg
			dropped.Behaviors = nil
			succ, release, done := registeringInTheWindow(t, m, src, old, r1, dropped)
			m.markPluginDead(succ)
			if fail {
				ops.failDelete("10.1.0.0/24")
			}
			release()
			stoppedBeforeTakeover(t, <-done)
			claimed := slices.Contains(m.rawClaims().Claims(old.name), 0x8001)
			listed := slices.ContainsFunc(m.Unrestored(), func(u UnrestoredPlugin) bool { return u.Name == old.name })
			if fail {
				if got := succ.ops.generation(); got != genDeadRemoving {
					t.Fatalf("state %d, want the removal pending", got)
				}
				if !claimed || !listed {
					t.Fatalf("with the removal pending: claimed %v, listed as unrestored %v; want both", claimed, listed)
				}
				// The record names what is still claimed on its behalf.
				for _, u := range m.Unrestored() {
					if u.Name == old.name && !slices.Contains(u.Behaviors, 0x8001) {
						t.Fatalf("the record lists behaviors %v, want the kept 0x8001", u.Behaviors)
					}
				}
				return
			}
			if claimed || listed {
				t.Fatalf("after the removal: claimed %v, listed as unrestored %v; want neither", claimed, listed)
			}
		})
	}
}

// A restore whose new instance stopped before it took over registered the
// plugin, as a stopped one that holds its state: it is not listed as
// unrestored as well, which would also keep Forget from removing it.
func TestRestoreStoppedBeforeTakeoverIsNotUnrestored(t *testing.T) {
	m, _, _ := exampleManager(t)
	m.mu.Lock()
	p := m.plugins["custom-behavior"]
	m.mu.Unlock()
	m.markPluginDead(p)
	m.restoreOne(p.reg, false, errors.Join(errors.New("cplane: plugin \"custom-behavior\""), ErrStoppedBeforeTakeover))
	for _, u := range m.Unrestored() {
		if u.Name == "custom-behavior" {
			t.Fatalf("listed as unrestored while registered: %+v", u)
		}
	}
}

// An unregistration after that leaves nothing, and nothing in the window
// can bring the outputs back: not a host reconcile, not the retry timer of
// either generation.
func TestUnregisterAfterDiedTakingOverLeavesNothing(t *testing.T) {
	m, ops, old, succ, _ := diedTakingOverWithoutPolicy(t)
	if err := m.Unregister(context.Background(), "custom-behavior"); err != nil {
		t.Fatal(err)
	}
	if ops.countV4() != 0 {
		t.Fatalf("left after the unregistration: %v", sortedV4(ops))
	}
	ctx := context.Background()
	m.ReconcileAdvertised(ctx)
	for _, p := range []*plugin{old, succ} {
		_, _ = p.ops.ReconcileAdvertised(ctx)
		p.ops.RetryPending()
		_, _ = p.ops.ReconcileAdvertised(ctx)
	}
	if ops.countV4() != 0 {
		t.Fatalf("back after the unregistration: %v", sortedV4(ops))
	}
}

// A generation that dies while the handover runs into it is recorded, not
// fenced: the handover writes through its ops. It dies as the owner's
// holder once the handover ends: fenced, its removal owed and run.
func TestDiedHandingOverDiesAsTheHolder(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	forceGeneration(p.ops, genHandingOver)

	m.markPluginDead(p)
	if got := p.ops.generation(); got != genDiedHandingOver || fenced(p) {
		t.Fatalf("while handing over: state %d, fenced %v", got, fenced(p))
	}
	if ops.countV4() == 0 {
		t.Fatal("removed before the handover ended")
	}

	m.endHandover(context.Background(), p)
	if got := p.ops.generation(); got != genDeadRemoved {
		t.Fatalf("after the handover: state %d", got)
	}
	if st, _ := m.StatsFor(p.name); !st.Dead || st.CleanupPending || ops.countV4() != 0 {
		t.Fatalf("after the handover: %+v, entries %v", st, sortedV4(ops))
	}
}

// flushingWith re-registers p with a cleanup still pending, so the
// handover flushes the owner, and runs during(succ) at the flush's first
// delete, inside the handover.
func flushingWith(t *testing.T, m *Manager, ops *fakeHeadendOps, p *plugin, during func(succ *plugin)) (succ *plugin, err error) {
	t.Helper()
	reg := p.reg
	p.ops.mu.Lock()
	p.ops.cleanup = cleanupFull
	p.ops.mu.Unlock()
	var once sync.Once
	ops.mu.Lock()
	ops.beforeDelete = func(string) {
		once.Do(func() {
			m.mu.Lock()
			succ = m.plugins[p.name]
			m.mu.Unlock()
			during(succ)
		})
	}
	ops.mu.Unlock()
	defer func() {
		ops.mu.Lock()
		ops.beforeDelete = nil
		ops.mu.Unlock()
	}()
	err = m.Register(context.Background(), reg)
	if succ == nil || succ == p {
		t.Fatal("nothing ran during the handover")
	}
	return succ, err
}

// A death while the handover runs, here while it flushes the owner, is
// applied when the handover ends. A handover that
// completes leaves the generation dead as the holder: fenced, its removal
// run. One that fails ends as a failed prune: torn down, out of the
// registry, nothing left unfenced.
func TestDeathDuringTheHandover(t *testing.T) {
	for _, fails := range []bool{false, true} {
		name := "the handover completes"
		if fails {
			name = "the handover fails"
		}
		t.Run(name, func(t *testing.T) {
			m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
			twoRoutes(t, m, src, ops, old)
			if fails {
				ops.failDelete("10.1.9.0/24")
			}
			var during generationState
			var fencedDuring bool
			succ, err := flushingWith(t, m, ops, old, func(succ *plugin) {
				m.markPluginDead(succ)
				during, fencedDuring = succ.ops.generation(), fenced(succ)
			})
			if during != genDiedHandingOver || fencedDuring {
				t.Fatalf("during the handover: state %d, fenced %v", during, fencedDuring)
			}
			if fails {
				if err == nil {
					t.Fatal("a failed handover registered")
				}
				m.mu.Lock()
				_, listed := m.plugins[old.name]
				m.mu.Unlock()
				if got := succ.ops.generation(); got != genRetired || listed || len(m.Unrestored()) != 1 {
					t.Fatalf("after a failed handover: state %d, listed %v, unrestored %v", got, listed, m.Unrestored())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := succ.ops.generation(); got != genDeadRemoved {
				t.Fatalf("after the handover: state %d", got)
			}
			if st, _ := m.StatsFor(old.name); !st.Dead || st.CleanupPending || ops.countV4() != 0 {
				t.Fatalf("after the handover: %+v, entries %v", st, sortedV4(ops))
			}
		})
	}
}

// A handover that panics after a death was recorded ends the window as
// well: the registration's exit applies the death.
func TestDeathDuringAHandoverThatPanics(t *testing.T) {
	m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, old)
	var succ *plugin
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the handover did not panic")
			}
		}()
		_, _ = flushingWith(t, m, ops, old, func(p *plugin) {
			succ = p
			m.markPluginDead(p)
			panic("injected panic in the handover")
		})
	}()
	if got := succ.ops.generation(); got != genDeadRemoved {
		t.Fatalf("after the panic: state %d", got)
	}
}

type countCalls struct {
	mu sync.Mutex
	n  int
}

func (c *countCalls) add() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *countCalls) get() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// failing makes every guest call of p fail, and counts them.
func failing(t *testing.T, p *plugin) *countCalls {
	t.Helper()
	c := &countCalls{}
	script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) {
		c.add()
		return nil, errors.New("injected failure")
	})
	return c
}

// failPrepare makes the next n input preparations of p fail.
func failPrepare(t *testing.T, p *plugin, n int) {
	t.Helper()
	installed := make(chan struct{})
	if !p.worker.submitBarrier(func() {
		real := p.worker.prepare
		left := n
		p.worker.prepare = func(b *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
			if left > 0 {
				left--
				return nil, errors.New("injected input failure")
			}
			return real(b)
		}
		close(installed)
	}) {
		t.Fatal("could not install the failure")
	}
	<-installed
}

// Each way an input failure or a failed call reaches a generation, run on
// its own worker while the predecessor is held inside a call: none writes
// or removes the owner's state, and a failed call is a death, never a
// restart. An input failure leaves the cleanup owed, and it runs once the
// handover makes the generation the holder.
func TestWindowFailuresThroughTheWorker(t *testing.T) {
	ev3 := func(t *testing.T) bgp.RouteEvent { return vpnPath(t, "10.1.3.0/24", "fd00:2::4") }
	ev4 := func(t *testing.T) bgp.RouteEvent { return vpnPath(t, "10.1.4.0/24", "fd00:2::5") }
	cases := []struct {
		name   string
		inject func(t *testing.T, src *fakeSource, succ *plugin)
		dies   bool
	}{
		{"a failed call, and a second one queued", func(t *testing.T, src *fakeSource, succ *plugin) {
			calls := failing(t, succ)
			queuedTogether(t, succ, func() {
				src.emit(succ.name, ev3(t))
				src.emit(succ.name, ev4(t))
			})
			drained(t, succ)
			// The second is not handed to the dead generation.
			if calls.get() != 1 {
				t.Fatalf("%d failing calls, want 1", calls.get())
			}
		}, true},
		{"a failed input preparation", func(t *testing.T, src *fakeSource, succ *plugin) {
			failPrepare(t, succ, 1)
			src.emit(succ.name, ev3(t))
			drained(t, succ)
		}, false},
		{"an incomplete input reported by the plugin", func(t *testing.T, src *fakeSource, succ *plugin) {
			status, err := proto.Marshal(&v1.PluginEventStatus{Results: []*v1.PluginEventResult{{
				Disposition: v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE,
				Reason:      "injected",
			}}})
			if err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			script(t, succ, func(_ *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
				out, err := call()
				once.Do(func() { out, err = status, nil })
				return out, err
			})
			src.emit(succ.name, ev3(t))
			drained(t, succ)
		}, false},
		{"the retry of the fault cleanup before a later batch", func(t *testing.T, src *fakeSource, succ *plugin) {
			failPrepare(t, succ, 1)
			src.emit(succ.name, ev3(t))
			// This batch's beforeBatch retries the cleanup (RetryPending).
			src.emit(succ.name, ev4(t))
			drained(t, succ)
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
			r0, r1 := twoRoutes(t, m, src, ops, old)
			src.setRib(r0, r1, ev3(t), ev4(t))
			succ, release, done := replacingInTheWindow(t, m, src, old, r1)
			ops.takeWrites()

			c.inject(t, src, succ)
			if d := deletes(ops.takeWrites()); len(d) != 0 {
				t.Fatalf("removed while the predecessor may write: %v", d)
			}
			m.mu.Lock()
			restarts := succ.restarts
			m.mu.Unlock()
			if restarts != 0 {
				t.Fatalf("restarted %d times while taking over", restarts)
			}
			got, owed := succ.ops.generation(), succ.ops.owesInputCleanup()
			if c.dies && got != genDiedTakingOver || !c.dies && (got != genTakingOver || !owed) {
				t.Fatalf("while taking over: state %d, cleanup owed %v", got, owed)
			}

			release()
			err := <-done
			if c.dies {
				stoppedBeforeTakeover(t, err)
				if got := succ.ops.generation(); got != genDeadRemoved || ops.countV4() != 0 {
					t.Fatalf("after the window: state %d, entries %v", got, sortedV4(ops))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(ops.takeWrites(), "delete v4 10.1.0.0/24") {
				t.Fatal("the owed cleanup did not run once the generation held the owner")
			}
			if !m.WaitIdle(old.name, 10*time.Second) {
				t.Fatal("the plugin did not settle")
			}
			if st, _ := m.StatsFor(old.name); st.Dead || st.CleanupPending {
				t.Fatalf("after the window: %+v", st)
			}
		})
	}
}

// A death during the handover driven from the generation's own worker: two
// failing calls queued while the handover is inside its flush. The first is
// recorded without a fence, the second is not handed to the dead
// generation, and nothing restarts it; it dies as the holder once the
// handover ends.
func TestDeathDuringTheHandoverThroughTheWorker(t *testing.T) {
	m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, old)
	var during generationState
	var fencedDuring bool
	succ, err := flushingWith(t, m, ops, old, func(succ *plugin) {
		calls := failing(t, succ)
		queuedTogether(t, succ, func() {
			src.emit(succ.name, vpnPath(t, "10.1.3.0/24", "fd00:2::4"))
			src.emit(succ.name, vpnPath(t, "10.1.4.0/24", "fd00:2::5"))
		})
		drained(t, succ)
		if n := calls.get(); n != 1 {
			t.Errorf("%d failing calls handled, want 1", n)
		}
		during, fencedDuring = succ.ops.generation(), fenced(succ)
	})
	if err != nil {
		t.Fatal(err)
	}
	if during != genDiedHandingOver || fencedDuring {
		t.Fatalf("during the handover: state %d, fenced %v", during, fencedDuring)
	}
	m.mu.Lock()
	restarts := succ.restarts
	m.mu.Unlock()
	if restarts != 0 {
		t.Fatalf("restarted %d times during the handover", restarts)
	}
	if got := succ.ops.generation(); got != genDeadRemoved || ops.countV4() != 0 {
		t.Fatalf("after the handover: state %d, entries %v", got, sortedV4(ops))
	}
}

// A binding edit is applied through a generation only while it holds the
// owner or is dead and keeps its state. Taking over or handing over, it is
// owed and runs when the handover makes the generation the holder; fenced,
// it is neither applied nor owed.
func TestBindingEditWaitsForTheHolder(t *testing.T) {
	for _, tc := range []struct {
		state         generationState
		applied, owed bool
	}{
		{genHolds, true, false},
		{genDeadKept, true, false},
		{genTakingOver, false, true},
		{genHandingOver, false, true},
		{genDiedHandingOver, false, true},
		{genDiedTakingOver, false, false},
		{genRetired, false, false},
	} {
		p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
		adds, withdrawals := adv.counts()
		forceGeneration(p, tc.state)
		bindings := p.guard.bindings.(*fakeBindingSource)
		blue, _ := bindings.Get(testVRF)
		blue.RD = "65000:77"
		bindings.set(testVRF, blue)
		if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
			t.Fatal(err)
		}
		a, w := adv.counts()
		if applied := a != adds || w != withdrawals; applied != tc.applied {
			t.Errorf("state %d: applied %v", tc.state, applied)
		}
		if owed := p.edits.pending(); owed != tc.owed {
			t.Errorf("state %d: owed %v", tc.state, owed)
		}
		if tc.state != genHandingOver {
			continue
		}
		// The handover ends: the generation holds the owner, and the edit
		// that waited is applied.
		m := &Manager{logger: zap.NewNop()}
		m.endHandover(t.Context(), &plugin{name: "p", ops: p})
		if got := p.generation(); got != genHolds {
			t.Fatalf("after the handover: state %d", got)
		}
		if a, w := adv.counts(); a != adds+1 || w != withdrawals+1 {
			t.Fatalf("the owed edit was not applied at the handover's end: adds %d withdrawals %d", a, w)
		}
		if p.edits.pending() {
			t.Fatal("the edit is still owed")
		}
	}
}

// Through the manager: a binding edit while the new generation takes over
// is owed by it, not applied, and the handover's end applies it.
func TestBindingEditDuringTheWindowThroughTheManager(t *testing.T) {
	m, src, _, old := sourcesManager(t, customInputPolicy(1, 0))
	succ, release, done := replacingInTheWindow(t, m, src, old, vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	m.ReconcileAdvertised(context.Background())
	succ.ops.mu.Lock()
	owed := succ.ops.edits.pending()
	succ.ops.mu.Unlock()
	if !owed {
		t.Fatalf("the edit during the window is not owed (state %d)", succ.ops.generation())
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := succ.ops.generation(); got != genHolds {
		t.Fatalf("after the handover: state %d", got)
	}
	// With an input policy the edit then waits for the successor's replay
	// to be published, and is applied with it.
	deadline := time.Now().Add(5 * time.Second)
	for {
		succ.ops.mu.Lock()
		owed, ready := succ.ops.edits.pending(), succ.ops.inputReady
		succ.ops.mu.Unlock()
		if ready && !owed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the replay: owed %v, input ready %v", owed, ready)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// panicDelegation is the test source with a delegation update that panics
// once armed: a registration that panics after the new generation is
// current and before the predecessor is torn down.
type panicDelegation struct {
	*fakeSource
	armed bool
}

func (s *panicDelegation) SetDelegation(string, func(bgp.RouteEvent) bool) {
	if s.armed {
		s.armed = false
		panic("injected panic before the predecessor's teardown")
	}
}

// A registration that panics before tearing the predecessor down leaves no
// running writer outside the registry: the predecessor is torn down by the
// exit, and the new generation dies as one that never held the owner. With
// an input policy its removal runs.
func TestPanicBeforeThePredecessorIsTornDown(t *testing.T) {
	m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, old)
	m.source = &panicDelegation{fakeSource: src, armed: true}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the registration did not panic")
			}
		}()
		_ = m.Register(context.Background(), old.reg)
	}()
	m.mu.Lock()
	succ := m.plugins[old.name]
	m.mu.Unlock()
	if succ == old {
		t.Fatal("the new generation never became current")
	}
	if got := old.ops.generation(); got != genRetired {
		t.Fatalf("the predecessor: state %d, not torn down", got)
	}
	select {
	case <-old.worker.done:
	default:
		t.Fatal("the predecessor's worker still runs")
	}
	if got := succ.ops.generation(); got != genDeadRemoved {
		t.Fatalf("the new generation: state %d", got)
	}
	if got := sortedV4(ops); len(got) != 0 {
		t.Fatalf("entries after the removal: %v", got)
	}
}

// A panic inside the predecessor's teardown, here in its subscription's
// cancel, is finished by the registration's exit: the predecessor stops,
// and the new generation dies taking over and removes the owner's state.
func TestPanicInThePredecessorTeardown(t *testing.T) {
	m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, old)
	m.mu.Lock()
	cancel := old.cancel
	old.cancel = func() {
		cancel()
		panic("injected panic in the predecessor's cancel")
	}
	m.mu.Unlock()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the registration did not panic")
			}
		}()
		_ = m.Register(context.Background(), old.reg)
	}()
	m.mu.Lock()
	succ := m.plugins[old.name]
	m.mu.Unlock()
	if got := old.ops.generation(); got != genRetired {
		t.Fatalf("the predecessor: state %d, not torn down", got)
	}
	select {
	case <-old.worker.done:
	default:
		t.Fatal("the predecessor's worker still runs")
	}
	if got := succ.ops.generation(); got != genDeadRemoved {
		t.Fatalf("the new generation: state %d", got)
	}
	if got := sortedV4(ops); len(got) != 0 {
		t.Fatalf("entries after the removal: %v", got)
	}
}

// A panic inside the predecessor's teardown while it removes a condemned
// group releases the apply lock as it unwinds, so the registration's exit
// can finish the teardown and fence the new generation instead of waiting
// for ever. Whether the removal is a retry of one that failed or its first
// attempt, the new generation's removal of the owner leaves nothing.
func TestPanicInTheTeardownSweep(t *testing.T) {
	t.Run("a retry of a failed removal", func(t *testing.T) {
		m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
		r0, _ := twoRoutes(t, m, src, ops, old)
		ops.failDelete("10.1.9.0/24")
		src.emit(old.name, vpnWithdraw(t, r0.VPN.Prefix))
		waitFor(t, "the failed removal of the condemned group", func() bool {
			return old.ops.groups.sources.failing()
		})
		registerPanickingInTheTeardownSweep(t, m, ops, old)
	})
	t.Run("the first attempt", func(t *testing.T) {
		m, src, ops, old := sourcesManager(t, customInputPolicy(1, 0))
		r0, _ := twoRoutes(t, m, src, ops, old)
		// Condemned as routeTo does, by a withdrawal the worker never
		// receives: only the teardown's settlement takes it.
		batch := m.routeBatch(vpnWithdraw(t, r0.VPN.Prefix))
		old.input.tracker().see(batch.Events[0].Route, batch.Events[0].Sequence)
		if old.ops.groups.sources.failing() {
			t.Fatal("a removal was attempted before the teardown")
		}
		registerPanickingInTheTeardownSweep(t, m, ops, old)
	})
}

// registerPanickingInTheTeardownSweep re-registers old with the first
// headend delete of its teardown panicking.
func registerPanickingInTheTeardownSweep(t *testing.T, m *Manager, ops *fakeHeadendOps, old *plugin) {
	t.Helper()
	var once sync.Once
	ops.mu.Lock()
	ops.beforeDelete = func(prefix string) {
		buf := make([]byte, 1<<16)
		if !strings.Contains(string(buf[:runtime.Stack(buf, false)]), "(*Manager).teardown") {
			return
		}
		once.Do(func() {
			ops.mu.Lock()
			ops.failDel = ""
			ops.mu.Unlock()
			panic("injected panic in the teardown's removal of " + prefix)
		})
	}
	ops.mu.Unlock()
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		_ = m.Register(context.Background(), old.reg)
	}()
	select {
	case r := <-done:
		if r == nil {
			t.Fatal("the registration did not panic")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the registration hangs after a panic in the teardown's sweep")
	}
	m.mu.Lock()
	succ := m.plugins[old.name]
	m.mu.Unlock()
	if got := old.ops.generation(); got != genRetired {
		t.Fatalf("the predecessor: state %d, not torn down", got)
	}
	if got := succ.ops.generation(); got != genDeadRemoved {
		t.Fatalf("the new generation: state %d", got)
	}
	if got := sortedV4(ops); len(got) != 0 {
		t.Fatalf("entries after the removal: %v", got)
	}
}

// Without an input policy, a binding edit goes through the plain
// re-derivation: applied while the generation holds the owner and after
// the death mark leaves it dead with its state kept, owed while it takes
// over, and applied when the handover makes it the holder.
func TestBindingEditWithoutAnInputPolicy(t *testing.T) {
	for _, tc := range []struct {
		name          string
		takingOver    bool
		die           bool
		applied, owed bool
	}{
		{"holds", false, false, true, false},
		{"dead, state kept", false, true, true, false},
		{"taking over", true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adv := &fakeAdvertiser{}
			set := NewAdvertiseSet(adv, NewLeases())
			bindings := testBindings()
			ops, err := NewPluginOps(PluginOpsConfig{
				Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: set,
				Capabilities: testCaps(), Guard: NewGuard(narrowScope(t), testLocators(), bindings),
				takingOver: tc.takingOver,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := putRoutes(context.Background(), set, ownerA, []AdvertisedRoute{{
				Family: bgp.FamilyVPNv4, VRF: testVRF, RD: testRD, Prefix: "10.7.0.0/24",
				NextHop: "2001:db8::1", RouteTargets: []string{testRD},
			}}, unlimited); err != nil {
				t.Fatal(err)
			}
			if tc.die {
				ops.die("")
				if got := ops.generation(); got != genDeadKept {
					t.Fatalf("after the death mark: state %d", got)
				}
			}
			retargeted := func() bool {
				adv.mu.Lock()
				defer adv.mu.Unlock()
				if len(adv.advertise) == 0 {
					return false
				}
				last := adv.advertise[len(adv.advertise)-1]
				return len(last.RTs) == 1 && last.RTs[0] == "65000:999"
			}
			bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:999"}}.Normalize())
			if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
				t.Fatal(err)
			}
			ops.mu.Lock()
			owed := ops.edits.pending()
			ops.mu.Unlock()
			if retargeted() != tc.applied || owed != tc.owed {
				t.Fatalf("applied %v, owed %v", retargeted(), owed)
			}
			if !tc.takingOver {
				return
			}
			if !ops.beginHandover() {
				t.Fatal("no handover")
			}
			m := &Manager{logger: zap.NewNop()}
			m.endHandover(context.Background(), &plugin{name: "p", ops: ops})
			if ops.generation() != genHolds || !retargeted() {
				t.Fatalf("after the handover: state %d, applied %v", ops.generation(), retargeted())
			}
		})
	}
}
