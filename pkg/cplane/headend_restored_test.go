package cplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
)

type customRestartRig struct {
	src   *fakeSource
	ops   *fakeHeadendOps
	store *Store
}

func newCustomRestartRig(t *testing.T) *customRestartRig {
	t.Helper()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &customRestartRig{
		src:   newFakeSource(),
		ops:   newFakeHeadendOps(),
		store: store,
	}
}

func (r *customRestartRig) registration(t *testing.T, prefixes ...string) Registration {
	t.Helper()
	if len(prefixes) == 0 {
		prefixes = []string{"10.1.0.0/16"}
	}
	config, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"routing":        map[string]any{"headend_prefixes": prefixes},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := testScope()
	scope.HeadendPrefixes = nil
	for _, raw := range prefixes {
		scope.HeadendPrefixes = append(scope.HeadendPrefixes, netip.MustParsePrefix(raw))
	}
	return exampleRegistration(Registration{
		Name:         "custom-behavior",
		Module:       examplePlugin(t),
		Config:       config,
		Behaviors:    []uint16{0x8001},
		Capabilities: testCaps(),
		Scope:        scope,
	})
}

func (r *customRestartRig) manager(t *testing.T, await bool) *Manager {
	t.Helper()
	m, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source:               r.src,
		Claims:               newFakeClaims(),
		Headend:              r.ops,
		EncapSource:          testEncapSource,
		LocatorInfo:          testLocators(),
		VRFBindings:          testBindings(),
		Store:                r.store,
		AwaitRestartDecision: await,
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m
}

// firstRun populates three headend routes through custom-behavior before a
// daemon restart, then closes the first manager and clears the RIB so the next
// start restores before any BGP peer has delivered routes again.
func (r *customRestartRig) firstRun(t *testing.T) {
	t.Helper()
	m := r.manager(t, false)
	if err := m.Register(context.Background(), r.registration(t)); err != nil {
		t.Fatal(err)
	}
	routes := []struct{ prefix, sid string }{
		{"10.1.0.0/24", "fd00:2::100"},
		{"10.1.1.0/24", "fd00:2::101"},
		{"10.1.9.0/24", "fd00:2::109"},
	}
	for _, rt := range routes {
		r.src.emit("custom-behavior", customBehaviorRoute(rt.prefix, rt.sid))
	}
	waitDelivered(t, m, "custom-behavior")
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("first run entries: %v", got)
	}
	m.Close(context.Background())
	r.src.setRib()
	r.ops.takeWrites()
	r.ops.resetLists()
}

func (r *customRestartRig) restore(t *testing.T, await bool) (*Manager, *plugin) {
	t.Helper()
	m := r.manager(t, await)
	if err := m.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !m.WaitRestored(ctx, 5*time.Second) {
		t.Fatal("WaitRestored timed out")
	}
	waitDelivered(t, m, "custom-behavior")
	return m, current(m)
}

func runCustomBehaviorBackends(t *testing.T, fn func(t *testing.T)) {
	t.Helper()
	t.Run("native", func(t *testing.T) {
		t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
		fn(t)
	})
	if os.Getenv("VINBERO_CPLANE_PARITY") == "1" {
		t.Run("wasm", func(t *testing.T) {
			t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", "")
			fn(t)
		})
	}
}

func v4FirstSegment(t *testing.T, ops *fakeHeadendOps, prefix string) netip.Addr {
	t.Helper()
	e, ok := ops.getV4(prefix)
	if !ok {
		t.Fatalf("missing entry for %s (have %v)", prefix, sortedV4(ops))
	}
	return netip.AddrFrom16(e.Segments[0])
}

// End-to-end restart with custom-behavior: restored routes stay across the
// empty-RIB startup declaration, changes to held keys wait while new keys go
// out at once, and after RestartDecided the waiting change is written and the
// route that went away while vinberod was down is removed.
func TestRestoredHeadendsCustomBehaviorRestart(t *testing.T) {
	runCustomBehaviorBackends(t, func(t *testing.T) {
		r := newCustomRestartRig(t)
		r.firstRun(t)

		m, p := r.restore(t, true)
		setRestoredHold(p, 30*time.Second)

		if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
			t.Fatalf("entries after empty-RIB restore: %v", got)
		}
		if writes := r.ops.takeWrites(); len(writes) != 0 {
			t.Fatalf("empty-RIB restore touched the maps: %v", writes)
		}
		owner := p.ops.Owner()
		for _, pfx := range []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"} {
			if holder, ok := m.leases.HolderOf(ownership.LeaseHeadendV4, pfx); !ok || holder != owner {
				t.Fatalf("held key %s lease: holder=%q ok=%v", pfx, holder, ok)
			}
		}

		// Before RestartDecided: 10.1.0.0/24 arrives unchanged, 10.1.1.0/24
		// changes SID (waits), 10.1.2.0/24 is new (written at once), and
		// 10.1.9.0/24 is gone (stays held).
		r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::100")
		r1 := customBehaviorRoute("10.1.1.0/24", "fd00:2::201")
		r2 := customBehaviorRoute("10.1.2.0/24", "fd00:2::102")
		r.ops.resetLists()
		r.src.setRib(r0, r1, r2)
		r.src.emit("custom-behavior", r0)
		r.src.emit("custom-behavior", r1)
		r.src.emit("custom-behavior", r2)
		waitDelivered(t, m, "custom-behavior")
		if lists := r.ops.lists(); lists > 1 {
			t.Fatalf("3 applies during hold scanned maps %d times, want at most 1 cached otherAF count", lists)
		}

		if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.2.0/24", "10.1.9.0/24"}) {
			t.Fatalf("entries before RestartDecided: %v", got)
		}
		if got := v4FirstSegment(t, r.ops, "10.1.1.0/24"); got != netip.MustParseAddr("fd00:2::101") {
			t.Fatalf("held key changed before RestartDecided: got %v, want fd00:2::101", got)
		}
		if got := v4FirstSegment(t, r.ops, "10.1.2.0/24"); got != netip.MustParseAddr("fd00:2::102") {
			t.Fatalf("new key outside held set not written at once: got %v", got)
		}

		decided := time.Now()
		m.RestartDecided()
		waitFor(t, "the gone route to be removed after RestartDecided", func() bool {
			return !installed(r.ops, "10.1.9.0/24")
		})
		if since := time.Since(decided); since > 4*time.Second {
			t.Fatalf("released %v after RestartDecided: by timeout instead of replay", since)
		}
		if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.2.0/24"}) {
			t.Fatalf("entries after post-decision replay: %v", got)
		}
		if got := v4FirstSegment(t, r.ops, "10.1.1.0/24"); got != netip.MustParseAddr("fd00:2::201") {
			t.Fatalf("waiting value not written at release: got %v, want fd00:2::201", got)
		}
		if _, ok := m.leases.HolderOf(ownership.LeaseHeadendV4, "10.1.9.0/24"); ok {
			t.Fatal("removed held key kept its lease")
		}
		for _, w := range r.ops.takeWrites() {
			if strings.HasSuffix(w, " 10.1.0.0/24") {
				t.Fatalf("unchanged held route was touched during or after hold: %s", w)
			}
		}
	})
}

// A guest trap and periodic full-apply interval expiry during the hold rebuild
// the instance and replay the empty/partial RIB without removing or changing
// any held entry.
func TestRestoredHeadendsSurviveTrapAndPeriodicFullApply(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)

	m, p := r.restore(t, true)
	m.headend.SetFullApplyInterval(time.Nanosecond)
	setRestoredHold(p, 30*time.Second)

	var trapped atomic.Bool
	script(t, p, func(_ *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if trapped.CompareAndSwap(false, true) {
			return nil, errors.New("simulated guest trap")
		}
		return call()
	})
	r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::100")
	r.src.setRib(r0)
	r.src.emit("custom-behavior", r0)
	waitFor(t, "restarted instance to finish its recovery replay", func() bool {
		st, ok := m.StatsFor("custom-behavior")
		return ok && st.Snapshots >= 2 && st.DeliveryIdle
	})

	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("entries after trap during hold: %v", got)
	}
	if writes := r.ops.takeWrites(); len(writes) != 0 {
		t.Fatalf("trap recovery during hold modified held entries: %v", writes)
	}

	r1 := customBehaviorRoute("10.1.1.0/24", "fd00:2::101")
	r.src.setRib(r0, r1)
	m.RestartDecided()
	waitFor(t, "post-decision replay after trap to prune gone route", func() bool {
		return !installed(r.ops, "10.1.9.0/24")
	})
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
		t.Fatalf("entries after decision: %v", got)
	}
}

// Re-registering before the decision inherits the held set on the Manager, and
// narrowing the scope removes out-of-scope held keys at once while keeping
// in-scope held keys until the decision.
func TestRestoredHeadendsInheritedAcrossReregistrationAndNarrowedScope(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)

	m, _ := r.restore(t, true)
	// Same scope re-registration with an empty RIB keeps every held key.
	if err := m.Register(context.Background(), r.registration(t, "10.1.0.0/16")); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("entries after same-scope re-registration: %v", got)
	}
	if writes := r.ops.takeWrites(); len(writes) != 0 {
		t.Fatalf("same-scope re-registration wrote: %v", writes)
	}

	// Narrowing scope to 10.1.0.0/23 excludes 10.1.9.0/24 and removes it at
	// once while keeping 10.1.0.0/24 and 10.1.1.0/24 held across the empty RIB.
	if err := m.Register(context.Background(), r.registration(t, "10.1.0.0/23")); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	if installed(r.ops, "10.1.9.0/24") {
		t.Fatalf("out-of-scope held key survived narrowed registration: %v", sortedV4(r.ops))
	}
	if _, ok := m.leases.HolderOf(ownership.LeaseHeadendV4, "10.1.9.0/24"); ok {
		t.Fatal("out-of-scope held key kept its lease")
	}
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
		t.Fatalf("in-scope held keys removed by narrowed registration: %v", got)
	}

	p := current(m)
	setRestoredHold(p, 30*time.Second)
	r.src.setRib(customBehaviorRoute("10.1.0.0/24", "fd00:2::100"))
	m.RestartDecided()
	waitFor(t, "successor replay after decision to remove 10.1.1.0/24", func() bool {
		return !installed(r.ops, "10.1.1.0/24")
	})
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24"}) {
		t.Fatalf("entries after successor decision replay: %v", got)
	}
}

// A declaration committed after RestartDecided while routes are still queued
// in the worker is partial and does not end the hold; once the queued route is
// delivered and declared with no routes remaining, the hold ends.
func TestRestoredHeadendsPartialDeclarationDoesNotEndHold(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)

	m, p := r.restore(t, true)
	setRestoredHold(p, 30*time.Second)

	r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::100")
	r1 := customBehaviorRoute("10.1.1.0/24", "fd00:2::201")
	r.src.setRib(r0)

	eorDone := make(chan struct{})
	liveEntered := make(chan struct{})
	liveGate := make(chan struct{})
	var eorOnce, liveOnce sync.Once

	script(t, p, func(b *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if hasEventKind(b, v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY) {
			// Queue a live route before the guest commits its EOR declaration,
			// so routesPending() is true during that commit.
			eorOnce.Do(func() {
				r.src.emit("custom-behavior", r1)
			})
			out, err := call()
			eorOnce.Do(func() {})
			select {
			case <-eorDone:
			default:
				close(eorDone)
			}
			return out, err
		}
		for _, ev := range b.GetEvents() {
			if ev.GetKind() == v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE && !p.ops.inputReplaying {
				liveOnce.Do(func() {
					close(liveEntered)
					<-liveGate
				})
			}
		}
		return call()
	})

	m.RestartDecided()
	<-eorDone
	<-liveEntered

	// At this point the post-decision EOR declaration ([10.1.0.0/24]) has
	// already committed while r1 (10.1.1.0/24) was queued. Neither 10.1.1.0/24
	// nor 10.1.9.0/24 may have been removed by that partial declaration.
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		close(liveGate)
		t.Fatalf("partial declaration ended the hold while a route was queued: %v", got)
	}
	if got := v4FirstSegment(t, r.ops, "10.1.1.0/24"); got != netip.MustParseAddr("fd00:2::101") {
		close(liveGate)
		t.Fatalf("held 10.1.1.0/24 changed before queued route ran: %v", got)
	}

	close(liveGate)
	waitFor(t, "complete declaration after queued route drains to end the hold", func() bool {
		return !installed(r.ops, "10.1.9.0/24")
	})
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
		t.Fatalf("entries after complete declaration: %v", got)
	}
	if got := v4FirstSegment(t, r.ops, "10.1.1.0/24"); got != netip.MustParseAddr("fd00:2::201") {
		t.Fatalf("updated segment for 10.1.1.0/24 = %v, want fd00:2::201", got)
	}
}

// When no complete post-decision declaration arrives in time, the hold ends at
// restoredHoldAfterDecision (5 s): waiting values are written and undeclared
// held keys are removed.
func TestRestoredHeadendsEndAtFiveSecondBound(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	if restoredHoldAfterDecision != 5*time.Second {
		t.Fatalf("restoredHoldAfterDecision = %v, want 5s", restoredHoldAfterDecision)
	}
	for _, tc := range []struct {
		name     string
		override time.Duration
		bound    time.Duration
	}{
		{name: "shortened", override: 250 * time.Millisecond, bound: 250 * time.Millisecond},
		{name: "default_5s", override: 0, bound: restoredHoldAfterDecision},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCustomRestartRig(t)
			r.firstRun(t)

			m, p := r.restore(t, true)
			if tc.override > 0 {
				setRestoredHold(p, tc.override)
			}

			// Stage a waiting value update on 10.1.0.0/24 before the decision,
			// omit 10.1.1.0/24 and 10.1.9.0/24, then silence post-decision guest
			// declarations.
			r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::200")
			r.src.emit("custom-behavior", r0)
			waitDelivered(t, m, "custom-behavior")
			if got := v4FirstSegment(t, r.ops, "10.1.0.0/24"); got != netip.MustParseAddr("fd00:2::100") {
				t.Fatalf("waiting value wrote early: %v", got)
			}

			script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) {
				return nil, nil
			})
			decided := time.Now()
			m.RestartDecided()
			waitFor(t, "restored headends to expire at the bound", func() bool {
				return !installed(r.ops, "10.1.9.0/24")
			})
			elapsed := time.Since(decided)
			if elapsed < tc.bound || elapsed > tc.bound+3*time.Second {
				t.Fatalf("expired %v after RestartDecided, want [%v, %v]", elapsed, tc.bound, tc.bound+3*time.Second)
			}
			if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24"}) {
				t.Fatalf("entries after bound expiry: %v", got)
			}
			if got := v4FirstSegment(t, r.ops, "10.1.0.0/24"); got != netip.MustParseAddr("fd00:2::200") {
				t.Fatalf("waiting value not written at bound expiry: %v", got)
			}
		})
	}
}

// With graceful restart off (AwaitRestartDecision=false), the decision is
// already made at startup so the first empty-RIB declaration prunes previous
// entries as before, whereas AwaitRestartDecision=true holds them.
func TestRestoredHeadendsGracefulRestartOff(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	rOff := newCustomRestartRig(t)
	rOff.firstRun(t)
	_, pOff := rOff.restore(t, false)
	if pOff.ops.holdsRestoredHeadends() {
		t.Fatal("graceful restart off created a restored headend hold")
	}
	if got := sortedV4(rOff.ops); len(got) != 0 {
		t.Fatalf("graceful restart off kept entries after empty-RIB restore: %v", got)
	}

	rOn := newCustomRestartRig(t)
	rOn.firstRun(t)
	_, pOn := rOn.restore(t, true)
	if !pOn.ops.holdsRestoredHeadends() {
		t.Fatal("graceful restart on did not hold restored headend entries")
	}
	if got := sortedV4(rOn.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("graceful restart on lost entries at restore: %v", got)
	}
}

// Unregistering during the hold removes every held entry and releases its
// leases immediately without waiting for RestartDecided.
func TestRestoredHeadendsUnregisterDuringHold(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)

	m, p := r.restore(t, true)
	if !p.ops.holdsRestoredHeadends() {
		t.Fatal("expected restored headends to be held after restore")
	}
	if err := m.Unregister(context.Background(), "custom-behavior"); err != nil {
		t.Fatal(err)
	}
	if got := sortedV4(r.ops); len(got) != 0 {
		t.Fatalf("held entries left after Unregister: %v", got)
	}
	for _, pfx := range []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"} {
		if _, ok := m.leases.HolderOf(ownership.LeaseHeadendV4, pfx); ok {
			t.Fatalf("lease for %s still held after Unregister", pfx)
		}
	}
	if p.ops.holdsRestoredHeadends() {
		t.Fatal("owner hold remained on Manager after Unregister")
	}
}

// A write or delete that fails when the hold releases is kept pending and
// retried automatically until the maps match the declaration.
func TestRestoredHeadendsReleaseWriteFailureRetried(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)

	m, p := r.restore(t, true)
	setRestoredHold(p, 30*time.Second)

	r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::200")
	r.src.setRib(r0)
	r.ops.mu.Lock()
	r.ops.failOn = maskKey("10.1.0.0/24")
	r.ops.mu.Unlock()

	m.RestartDecided()
	waitFor(t, "failed release declaration to be held for retry", func() bool {
		return p.ops.PendingDeclarations() > 0
	})

	r.ops.mu.Lock()
	r.ops.failOn = ""
	r.ops.mu.Unlock()

	waitFor(t, "retried release write to converge", func() bool {
		e, ok := r.ops.getV4("10.1.0.0/24")
		return ok && netip.AddrFrom16(e.Segments[0]) == netip.MustParseAddr("fd00:2::200") &&
			!installed(r.ops, "10.1.9.0/24") && p.ops.PendingDeclarations() == 0
	})
}

// A pre-decision snapshot already queued in the worker when RestartDecided
// runs (and dequeued afterwards), or an un-replayed drop debt, must not end
// the hold prematurely.
func TestRestoredHeadendsQueuedPreDecisionReplayAndOwedDebt(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)

	m, p := r.restore(t, true)
	setRestoredHold(p, 30*time.Second)

	blockWorker := make(chan struct{})
	releaseWorker := make(chan struct{})
	var blockOnce sync.Once
	eorCount := atomic.Int32{}
	firstEORDone := make(chan struct{})

	script(t, p, func(b *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		for _, ev := range b.GetEvents() {
			if ev.GetKind() == v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE {
				blockOnce.Do(func() {
					close(blockWorker)
					<-releaseWorker
				})
			}
		}
		out, err := call()
		if hasEventKind(b, v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY) {
			if eorCount.Add(1) == 1 {
				close(firstEORDone)
			}
		}
		return out, err
	})

	// Block the worker in a route callback, queue a pre-decision replay from an
	// empty RIB, then decide the restart with 10.1.0.0/24 in the RIB before the
	// worker dequeues that pre-decision START_OF_REPLAY.
	r.src.emit("custom-behavior", customBehaviorRoute("10.1.2.0/24", "fd00:2::102"))
	<-blockWorker

	preReplayQueued := make(chan struct{})
	go func() {
		m.snapshot(p)
		close(preReplayQueued)
	}()
	<-preReplayQueued

	r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::100")
	r.src.setRib(r0)
	// Pause the post-decision replay before it can finish until we check the
	// pre-decision EOR did not end the hold.
	m.mu.Lock()
	p.snapshotRetryAt = time.Now().Add(300 * time.Millisecond)
	m.mu.Unlock()
	m.RestartDecided()
	close(releaseWorker)

	<-firstEORDone
	if !p.ops.holdsRestoredHeadends() {
		t.Fatal("pre-decision replay dequeued after RestartDecided prematurely ended the hold")
	}
	if !installed(r.ops, "10.1.0.0/24") {
		t.Fatalf("pre-decision empty replay removed 10.1.0.0/24: %v", sortedV4(r.ops))
	}

	waitFor(t, "post-decision replay to end the hold and keep 10.1.0.0/24", func() bool {
		return !installed(r.ops, "10.1.9.0/24")
	})
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24"}) {
		t.Fatalf("entries after post-decision replay: %v", got)
	}
}

// A write failure at the post-decision time bound stays pending across a guest
// trap, and a newer guest declaration supersedes the failed release retry
// rather than being dropped as stale or overwritten later.
func TestRestoredHeadendsBoundExpiryWriteFailureSurvivesTrapAndNewerCommit(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)

	m, p := r.restore(t, true)
	setRestoredHold(p, 150*time.Millisecond)

	r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::200")
	r.src.emit("custom-behavior", r0)
	waitDelivered(t, m, "custom-behavior")

	// Silence the post-decision replay so the 150ms bound triggers release, and
	// fail writing 10.1.0.0/24 at that bound.
	var silence atomic.Bool
	silence.Store(true)
	var trapNext atomic.Bool
	script(t, p, func(_ *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if trapNext.CompareAndSwap(true, false) {
			return nil, errors.New("simulated trap during release retry")
		}
		if silence.Load() {
			return nil, nil
		}
		return call()
	})
	r.ops.mu.Lock()
	r.ops.failOn = maskKey("10.1.0.0/24")
	r.ops.mu.Unlock()

	m.RestartDecided()
	waitFor(t, "bound expiry failure to mark release pending", func() bool {
		return p.ops.PendingDeclarations() > 0
	})

	// Force a trap while the release retry is still failing: the pending
	// release must survive BeginInstance, and once the guest recovers and
	// declares a newer set ({10.1.0.0/24 -> ::300, 10.1.1.0/24 -> ::301}), that
	// newer set must win and clear PendingDeclarations without being overwritten.
	rNew0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::300")
	rNew1 := customBehaviorRoute("10.1.1.0/24", "fd00:2::301")
	r.src.setRib(rNew0, rNew1)
	silence.Store(false)
	trapNext.Store(true)
	r.src.emit("custom-behavior", rNew0)
	waitFor(t, "trap to occur while release retry still fails", func() bool {
		st, ok := m.StatsFor("custom-behavior")
		return ok && st.Restarts >= 1
	})
	if p.ops.PendingDeclarations() == 0 {
		t.Fatal("release retry lost across guest trap")
	}

	r.ops.mu.Lock()
	r.ops.failOn = ""
	r.ops.mu.Unlock()
	r.src.emit("custom-behavior", rNew1)

	waitFor(t, "newer declaration to apply and clear pending release", func() bool {
		e, ok := r.ops.getV4("10.1.0.0/24")
		return ok && netip.AddrFrom16(e.Segments[0]) == netip.MustParseAddr("fd00:2::300") &&
			installed(r.ops, "10.1.1.0/24") && !installed(r.ops, "10.1.9.0/24") &&
			p.ops.PendingDeclarations() == 0
	})
}

// Releasing a local SID during the restored-headend hold removes any held
// headend entry targeting that SID before the SID leaves dispatch.
func TestRestoredHeadendsLocalSIDDropRemovesTargetingHeldEntry(t *testing.T) {
	sids := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	headendOps := newFakeHeadendOps()
	rh := newRestoredHeadends()
	p, err := NewPluginOps(PluginOpsConfig{
		Owner:            ownerA,
		Headend:          headendOps,
		Leases:           NewLeases(),
		LocalSIDs:        sids,
		Capabilities:     testCaps(),
		Guard:            testGuard(),
		EncapSource:      testEncapSource,
		RestoredHeadends: rh,
	})
	if err != nil {
		t.Fatal(err)
	}
	alloc, _, err := sids.Apply(ownerA, []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, unlimited)
	if err != nil || len(alloc) != 1 {
		t.Fatalf("allocate sid: alloc=%v err=%v", alloc, err)
	}
	targetSID := alloc[0].SID

	// Install two entries of an earlier run: one targeting the plugin's own
	// local SID, one targeting a remote peer's SID.
	eLocal := mustDecodeEntry(t, targetSID.String())
	eRemote := mustDecodeEntry(t, "fd00:2::100")
	if _, err := p.headend.ApplySet(ownerA, AFv4, []HeadendDesired{
		{TriggerPrefix: "10.1.0.0/24", Entry: eLocal},
		{TriggerPrefix: "10.1.1.0/24", Entry: eRemote},
	}, -1); err != nil {
		t.Fatal(err)
	}
	if _, held, err := p.pruneOutOfScope(context.Background(), true); err != nil || held != 2 {
		t.Fatalf("adopt held=%d err=%v", held, err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}

	// Declare an empty LOCAL_SID set while the headends are still held: the
	// held headend targeting targetSID must be removed first, while the remote
	// held headend remains held.
	gen, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyCommit(gen); err != nil {
		t.Fatal(err)
	}
	if installed(headendOps, "10.1.0.0/24") {
		t.Fatal("held headend targeting released local SID remained installed")
	}
	if !installed(headendOps, "10.1.1.0/24") {
		t.Fatal("unrelated held headend was removed")
	}
}

// An over-quota post-decision declaration ends the hold cleanly with existing
// entries preserved rather than leaving stale startup waiting state to wipe the
// data plane at the 5s bound, and a failed live update during the hold keeps
// its lease and remains prunable on later applies.
func TestRestoredHeadendsOverQuotaReleaseAndFailedLiveUpdateKeepInvariants(t *testing.T) {
	headendOps := newFakeHeadendOps()
	rh := newRestoredHeadends()
	leases := NewLeases()
	p, err := NewPluginOps(PluginOpsConfig{
		Owner:            ownerA,
		Headend:          headendOps,
		Leases:           leases,
		Capabilities:     testCaps(),
		Guard:            testGuard(),
		EncapSource:      testEncapSource,
		RestoredHeadends: rh,
		Quotas:           Quotas{MaxHeadendEntries: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	e1 := mustDecodeEntry(t, "fd00:2::100")
	e2 := mustDecodeEntry(t, "fd00:2::200")
	if _, err := p.headend.ApplySet(ownerA, AFv4, []HeadendDesired{
		{TriggerPrefix: "10.1.0.0/24", Entry: e1},
	}, -1); err != nil {
		t.Fatal(err)
	}
	if _, held, err := p.pruneOutOfScope(context.Background(), true); err != nil || held != 1 {
		t.Fatalf("adopt held=%d err=%v", held, err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}

	// Empty startup declaration sets fam.waiting={}, then adding a live entry
	// succeeds, failing its update keeps its lease, and omitting it prunes it.
	mustCommitV4 := func(prefixes ...string) error {
		gen, berr := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4))
		if berr != nil {
			t.Fatal(berr)
		}
		entries := make([]*v1.PluginHeadendEntry, 0, len(prefixes))
		for _, pfx := range prefixes {
			sid := "fd00:2::100"
			if strings.HasSuffix(pfx, "|2") {
				pfx = strings.TrimSuffix(pfx, "|2")
				sid = "fd00:2::200"
			}
			entries = append(entries, &v1.PluginHeadendEntry{
				TriggerPrefix: pfx,
				Mode:          uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
				Segments:      []string{sid},
			})
		}
		raw, merr := proto.Marshal(&v1.PluginApplyChunk{HeadendEntries: entries})
		if merr != nil {
			t.Fatal(merr)
		}
		if len(entries) > 0 {
			if perr := p.ApplyPut(gen, raw); perr != nil {
				t.Fatal(perr)
			}
		}
		return p.ApplyCommit(gen)
	}
	if err := mustCommitV4(); err != nil {
		t.Fatal(err)
	}
	if err := mustCommitV4("10.1.0.0/24", "10.1.2.0/24"); err != nil {
		t.Fatal(err)
	}
	headendOps.mu.Lock()
	headendOps.failOn = maskKey("10.1.2.0/24")
	headendOps.mu.Unlock()
	if err := mustCommitV4("10.1.0.0/24", "10.1.2.0/24|2"); err == nil {
		t.Fatal("expected failed update on live entry")
	}
	if holder, ok := leases.HolderOf(ownership.LeaseHeadendV4, "10.1.2.0/24"); !ok || holder != ownerA {
		t.Fatalf("failed update on existing live entry dropped its lease: holder=%q ok=%v", holder, ok)
	}
	headendOps.mu.Lock()
	headendOps.failOn = ""
	headendOps.mu.Unlock()
	if err := mustCommitV4(); err != nil {
		t.Fatal(err)
	}
	if installed(headendOps, "10.1.2.0/24") {
		t.Fatal("live entry remained installed after omission following failed update")
	}
	_ = e2

	// Post-decision duplicate-key validation failure must neither queue an
	// infinite retry nor wipe the held entry before a valid release.
	now := time.Now().Add(-10 * time.Second)
	p.decideRestored(now)
	p.beginInputReplay()
	p.endInputReplay()
	if err := mustCommitV4("10.1.0.0/24", "10.1.0.0/24"); err == nil {
		t.Fatal("expected duplicate key error")
	}
	if !p.holdsRestoredHeadends() || p.PendingDeclarations() != 0 {
		t.Fatalf("duplicate-key commit changed hold=%v pending=%d", p.holdsRestoredHeadends(), p.PendingDeclarations())
	}

	// Post-decision replay declares 3 entries > MaxHeadendEntries=2 (including
	// the held 10.1.0.0/24 so stale is empty): must refuse with QuotaError,
	// end the hold without queuing infinite retries, and keep 10.1.0.0/24 past
	// expireRestored.
	var over *ownership.QuotaError
	if err := mustCommitV4("10.1.0.0/24", "10.1.3.0/24", "10.1.4.0/24"); !errors.As(err, &over) {
		t.Fatalf("expected QuotaError at release, got %v", err)
	}
	if p.holdsRestoredHeadends() || p.PendingDeclarations() != 0 {
		t.Fatalf("over-quota release left hold=%v pending=%d", p.holdsRestoredHeadends(), p.PendingDeclarations())
	}
	if wait := p.expireRestored(); wait != 0 || !installed(headendOps, "10.1.0.0/24") {
		t.Fatalf("expireRestored wait=%v installed=%v", wait, sortedV4(headendOps))
	}
}

func mustDecodeEntry(t *testing.T, sid string) *bpf.HeadendEntry {
	t.Helper()
	_, entry, err := DecodeHeadendEntry(&v1.PluginHeadendEntry{
		TriggerPrefix: "10.1.0.0/24",
		Mode:          uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
		Segments:      []string{sid},
	}, AFv4, netip.MustParseAddr("fd00:1::1"))
	if err != nil {
		t.Fatal(err)
	}
	return entry
}
