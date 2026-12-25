package cplane

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// stalledReplaySource is a fakeSource whose rib replay stops after its
// first route until release is called, as a replay does that waits for room
// in the queue of a slow plugin.
type stalledReplaySource struct {
	*fakeSource
	entered     chan struct{}
	release     chan struct{}
	enterOnce   sync.Once
	releaseOnce sync.Once
}

func newStalledReplaySource() *stalledReplaySource {
	return &stalledReplaySource{fakeSource: newFakeSource(), entered: make(chan struct{}), release: make(chan struct{})}
}

func (s *stalledReplaySource) SnapshotTo(families []bgp.Family, h bgp.RouteHandler) error {
	first := true
	return s.fakeSource.SnapshotTo(families, func(ev bgp.RouteEvent) {
		h(ev)
		if first {
			first = false
			s.enterOnce.Do(func() { close(s.entered) })
			<-s.release
		}
	})
}

func (s *stalledReplaySource) unstall() { s.releaseOnce.Do(func() { close(s.release) }) }

// returnsWithin reports whether f returns within d. f keeps running after a
// false answer; the test's cleanup lets it finish.
func returnsWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// The first replay of a registration does not hold the registration lock.
// It waits for room in the plugin's queue for as long as the rib takes, and
// Unregister, Forget, another registration and Close all take that lock:
// held, they would wait for a slow plugin's whole replay. WaitIdle still
// covers the replay Register started.
func TestRegisterReplaysOutsideTheRegistrationLock(t *testing.T) {
	for _, stop := range []string{"unregister", "close"} {
		t.Run(stop, func(t *testing.T) {
			src := newStalledReplaySource()
			// Released before the manager's Close in the cleanup, which
			// runs first-in last-out.
			m, _ := newTestManager(t, src, newFakeClaims())
			t.Cleanup(src.unstall)
			src.seedRib(bgp.RouteEvent{Family: bgp.FamilyVPNv4}, bgp.RouteEvent{Family: bgp.FamilyVPNv4})

			registered := make(chan error, 1)
			go func() {
				registered <- m.Register(context.Background(), Registration{
					Name: "declare", Module: declareModule(t),
					Capabilities: testCaps(), Scope: testScope(),
				})
			}()
			select {
			case <-src.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the registration replay did not start")
			}
			select {
			case err := <-registered:
				if err != nil {
					t.Fatalf("register: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Register waited for its replay to be queued")
			}
			if m.WaitIdle("declare", 50*time.Millisecond) {
				t.Fatal("WaitIdle reported the plugin caught up before its registration replay was queued")
			}

			ok := returnsWithin(5*time.Second, func() {
				if stop == "close" {
					m.Close(context.Background())
					return
				}
				if err := m.Unregister(context.Background(), "declare"); err != nil {
					t.Errorf("unregister: %v", err)
				}
			})
			if !ok {
				t.Fatalf("%s waited for the registration replay", stop)
			}
		})
	}
}

// A module's compile runs before the registration lock. Nothing bounds how
// long it takes, and Unregister, other registrations and Close take that
// lock, so none of them waits for it. wazero does not stop a compile when
// its context ends, yet a registration whose context ends returns at once,
// and the next compile waits for the abandoned one, so no more than one
// runs at a time.
func TestCompileRunsOutsideTheRegistrationLock(t *testing.T) {
	src := newFakeSource()
	m, _ := newTestManager(t, src, newFakeClaims())
	if err := m.Register(context.Background(), Registration{
		Name: "running", Module: declareModule(t),
		Capabilities: testCaps(), Scope: testScope(),
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	entered, release := make(chan struct{}, 4), make(chan struct{})
	var releaseOnce sync.Once
	unstall := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unstall)
	m.beforeCompile = func() {
		entered <- struct{}{}
		<-release
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registered := make(chan error, 1)
	go func() {
		registered <- m.Register(ctx, Registration{
			Name: "compiling", Module: declareModule(t),
			Capabilities: testCaps(), Scope: Scope{},
		})
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the compile did not start")
	}

	if !returnsWithin(5*time.Second, func() {
		if err := m.Unregister(context.Background(), "running"); err != nil {
			t.Errorf("unregister: %v", err)
		}
	}) {
		t.Fatal("Unregister waited for another registration's compile")
	}

	// A second registration waits for the compile slot, and gives up with
	// its context.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer waitCancel()
	err := m.Register(waitCtx, Registration{
		Name: "waiting", Module: declareModule(t),
		Capabilities: testCaps(), Scope: Scope{},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a registration waiting for the compile slot returned %v, want its context's error", err)
	}

	cancel()
	select {
	case err := <-registered:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a registration given up on during its compile returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a registration given up on waited for its compile to end")
	}

	if !returnsWithin(5*time.Second, func() { m.Close(context.Background()) }) {
		t.Fatal("Close waited for a compile")
	}
	unstall()
}

// A plugin's commit that waits for another plugin's reconcile does not
// spend its call budget on the wait. Counted, a wait longer than the budget
// failed a call whose commit was then applied: the instance was rebuilt,
// the restart counted, and with an input policy its outputs were removed
// until the replay published them again.
func TestCommitWaitingForAnotherReconcileKeepsTheInstance(t *testing.T) {
	src := newFakeSource()
	m, _ := newTestManager(t, src, newFakeClaims())
	if err := m.Register(context.Background(), Registration{
		Name: "declare", Module: declareModule(t),
		Capabilities: testCaps(), Scope: testScope(),
		Limits: wasm.Limits{CallTimeout: 100 * time.Millisecond},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	waitDelivered(t, m, "declare")

	m.mu.Lock()
	p := m.plugins["declare"]
	m.mu.Unlock()
	// Another reconcile takes the lock as the call starts and holds it for
	// longer than the budget. Taken here, on the worker, the lock is not
	// what the worker waits for before the call.
	released := make(chan struct{})
	var once sync.Once
	call := p.worker.handler
	p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
		once.Do(func() {
			m.applyMu.Lock()
			go func() {
				time.Sleep(500 * time.Millisecond)
				m.applyMu.Unlock()
				close(released)
			}()
		})
		return call(ctx, raw)
	}
	if !src.emit("declare", bgp.RouteEvent{Family: bgp.FamilyVPNv4}) {
		t.Fatal("no subscription to emit to")
	}
	select {
	case <-released:
	case <-time.After(10 * time.Second):
		t.Fatal("the event did not reach the plugin")
	}
	waitDelivered(t, m, "declare")

	stats, ok := m.StatsFor("declare")
	if !ok {
		t.Fatal("no stats for the plugin")
	}
	if stats.Restarts != 0 {
		t.Fatalf("a call whose commit waited for another reconcile was failed: %d restarts", stats.Restarts)
	}
}

// A commit whose call budget ends while it waits for another reconcile
// applies nothing and, with an input policy, is not held for retry either:
// the call is a timeout and its instance restarts, and a commit applied
// first would restart it over what it just applied. One whose budget still
// runs when the lock is free applies.
func TestCommitWhoseBudgetEndedDuringTheWaitAppliesNothing(t *testing.T) {
	for _, strict := range []bool{false, true} {
		for _, running := range []bool{false, true} {
			p, kind, chunk, applied := budgetWaitOps(t, strict)
			err := commitAfterAWait(t, p, kind, chunk, running)
			switch {
			case running && (err != nil || applied() == 0):
				t.Fatalf("strict=%v: a commit whose budget still ran: err %v, %d entries applied", strict, err, applied())
			case running:
				continue
			case !errors.Is(err, errBudgetEnded):
				t.Fatalf("strict=%v: a commit whose budget ended during the wait returned %v, want errBudgetEnded", strict, err)
			case applied() != 0:
				t.Fatalf("strict=%v: a commit whose budget ended during the wait applied %d entries", strict, applied())
			}
			if n := p.PendingDeclarations(); n != 0 {
				t.Fatalf("strict=%v: %d declarations held for retry after the budget ended", strict, n)
			}
			p.RetryPending()
			if n := applied(); n != 0 {
				t.Fatalf("strict=%v: a retry applied %d entries of a commit whose budget ended", strict, n)
			}
		}
	}
}

// budgetWaitOps is a published PluginOps, the kind and chunk of a
// declaration it may commit, and how many headend entries are applied.
// strict gives it an input policy whose input is ready, and a composition
// to declare.
func budgetWaitOps(t *testing.T, strict bool) (*PluginOps, v1.PluginApplyKind, *v1.PluginApplyChunk, func() int) {
	t.Helper()
	if strict {
		p, f := compositionOps(t)
		return p, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, desiredComposition(1), func() int { return len(f.v4) }
	}
	maps := newFakeHeadendOps()
	p := vrfPluginOps(t, maps, nil, ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	chunk := &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{headendIn("", "10.1.0.0/16", "fd00:a::1")}}
	return p, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4, chunk, func() int { return len(sortedV4(maps)) }
}

// commitAfterAWait commits chunk while another reconcile holds the lock
// until the commit has paused; resume reports running.
func commitAfterAWait(t *testing.T, p *PluginOps, kind v1.PluginApplyKind, chunk *v1.PluginApplyChunk, running bool) error {
	t.Helper()
	g, err := p.ApplyBegin(uint32(kind))
	if err != nil {
		t.Fatal(err)
	}
	b, err := proto.Marshal(chunk)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyPut(g, b); err != nil {
		t.Fatal(err)
	}
	p.applyMu.Lock()
	paused := make(chan struct{})
	pause := func() func() bool {
		close(paused)
		return func() bool { return running }
	}
	done := make(chan error, 1)
	go func() { done <- p.ApplyCommitPausing(g, pause) }()
	select {
	case <-paused:
	case <-time.After(10 * time.Second):
		t.Fatal("the commit did not pause while the lock was held")
	}
	p.applyMu.Unlock()
	return <-done
}

// A replay whose start the worker refuses, because an unregistration, a
// replacement or Close stopped it first, reads none of the rib: nothing it
// read would reach the plugin. Its count of unbegun replays ends.
func TestAReplayToAStoppedWorkerReadsNoRib(t *testing.T) {
	m, src, _, p := sourcesManager(t, customInputPolicy(1, 0))
	before := snapshotCount(src)
	p.worker.close()
	m.snapshot(p)
	if n := snapshotCount(src) - before; n != 0 {
		t.Fatalf("a replay to a stopped worker read the rib %d times", n)
	}
	m.mu.Lock()
	left := p.replaysUnbegun
	m.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d replays counted unbegun after the refused start", left)
	}
}
