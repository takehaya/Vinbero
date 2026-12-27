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

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
)

type customRestartRig struct {
	src   *fakeSource
	ops   *fakeHeadendOps
	store *Store
	sids  *LocalSIDSet
	quota int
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
	scope.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("fd00::/16")}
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
		Quotas:               Quotas{MaxHeadendEntries: r.quota},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if r.sids != nil {
		m.localSIDs = r.sids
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
	if await && !installed(r.ops, "10.1.1.0/24") {
		t.Fatalf("empty replay removed a restored route: %v", sortedV4(r.ops))
	}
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
	for _, w := range r.ops.takeWrites() {
		if strings.HasPrefix(w, "delete") {
			t.Fatalf("trap recovery interrupted forwarding: %s", w)
		}
	}
	if got := segmentOf(t, r.ops, "10.1.1.0/24"); got != "fd00:2::101" {
		t.Fatalf("trap recovery changed segment to %s", got)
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

	liveEntered := make(chan struct{})
	liveGate := make(chan struct{})
	release := sync.OnceFunc(func() { close(liveGate) })
	t.Cleanup(release)
	var eorOnce, liveOnce sync.Once
	var queued atomic.Bool

	script(t, p, func(b *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if hasEventKind(b, v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY) {
			// Queue a live route before the guest commits its EOR declaration,
			// so the declaration is still partial.
			eorOnce.Do(func() {
				queued.Store(true)
				r.src.emit("custom-behavior", r1)
			})
			return call()
		}
		for _, ev := range b.GetEvents() {
			if ev.GetKind() == v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE && queued.Load() {
				liveOnce.Do(func() {
					close(liveEntered)
					<-liveGate
				})
			}
		}
		return call()
	})

	m.RestartDecided()
	waitEntered(t, liveEntered)

	// At this point the post-decision EOR declaration ([10.1.0.0/24]) has
	// already committed while r1 (10.1.1.0/24) was queued. Neither 10.1.1.0/24
	// nor 10.1.9.0/24 may have been removed by that partial declaration.
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("partial declaration ended the hold while a route was queued: %v", got)
	}
	if got := v4FirstSegment(t, r.ops, "10.1.1.0/24"); got != netip.MustParseAddr("fd00:2::101") {
		t.Fatalf("held 10.1.1.0/24 changed before queued route ran: %v", got)
	}

	release()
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
	rOff.restore(t, false)
	if got := sortedV4(rOff.ops); len(got) != 0 {
		t.Fatalf("graceful restart off kept entries after empty-RIB restore: %v", got)
	}

	rOn := newCustomRestartRig(t)
	rOn.firstRun(t)
	rOn.restore(t, true)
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

	m, _ := r.restore(t, true)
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
	m.RestartDecided()
	if len(sortedV4(r.ops)) != 0 {
		t.Fatal("unregistered headends reappeared")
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

	waitUntil(t, "retried release write to converge", retryInterval+5*time.Second, func() bool {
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
	waitEntered(t, blockWorker)

	releaseSnapshot := r.src.holdSnapshotsAfterNext(t)
	m.snapshot(p)
	r0 := customBehaviorRoute("10.1.0.0/24", "fd00:2::100")
	r.src.setRib(r0)
	m.RestartDecided()
	close(releaseWorker)
	waitEntered(t, firstEORDone)
	if !installed(r.ops, "10.1.0.0/24") {
		t.Fatalf("pre-decision empty replay removed 10.1.0.0/24: %v", sortedV4(r.ops))
	}

	releaseSnapshot()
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
	// Between a commit and the failure of its apply nothing is pending.
	waitFor(t, "release retry to survive the guest trap", func() bool {
		return p.ops.PendingDeclarations() > 0
	})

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
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	sids := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	r.sids = sids
	owner := bpf.OwnerPluginBundle("custom-behavior")
	alloc, _, err := sids.Apply(owner, []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, unlimited)
	if err != nil || len(alloc) != 1 {
		t.Fatalf("allocate sid: alloc=%v err=%v", alloc, err)
	}
	targetSID := alloc[0].SID

	headendOps := r.ops
	eLocal := headendOps.v4Entry(t, "10.1.0.0/24")
	eLocal.Segments[0] = targetSID.As16()
	if err := headendOps.CreateHeadendV4("10.1.0.0/24", &eLocal, owner); err != nil {
		t.Fatal(err)
	}
	// The example declares an empty LOCAL_SID set from configure.
	r.restore(t, true)
	if sids.LiveCount(owner) != 0 {
		t.Fatal("the empty declaration did not release the local SID")
	}
	if installed(headendOps, "10.1.0.0/24") {
		t.Fatal("held headend targeting released local SID remained installed")
	}
	if !installed(headendOps, "10.1.1.0/24") {
		t.Fatal("unrelated held headend was removed")
	}
}

// A failed live update keeps its lease. A quota refusal at release still
// prunes omitted keys and frees their leases.
func TestRestoredHeadendsOverQuotaReleaseAndFailedLiveUpdateKeepInvariants(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	r.quota = 2
	m, plugin := r.restore(t, true)
	p, headendOps, leases := plugin.ops, r.ops, m.leases
	held := headendIn("", "10.1.0.0/24", "fd00:2::100")
	live := headendIn("", "10.1.2.0/24", "fd00:2::100")
	if err := declareV4(p, held, live); err != nil {
		t.Fatal(err)
	}
	headendOps.mu.Lock()
	headendOps.failOn = maskKey("10.1.2.0/24")
	headendOps.mu.Unlock()
	if err := declareV4(p, held, headendIn("", live.TriggerPrefix, "fd00:2::200")); err == nil {
		t.Fatal("expected failed update on live entry")
	}
	if holder, ok := leases.HolderOf(ownership.LeaseHeadendV4, "10.1.2.0/24"); !ok || holder != p.Owner() {
		t.Fatalf("failed update on existing live entry dropped its lease: holder=%q ok=%v", holder, ok)
	}
	headendOps.mu.Lock()
	headendOps.failOn = ""
	headendOps.mu.Unlock()
	if err := declareV4(p); err != nil {
		t.Fatal(err)
	}
	if installed(headendOps, "10.1.2.0/24") {
		t.Fatal("live entry remained installed after omission following failed update")
	}

	// Post-decision duplicate-key validation failure must neither queue an
	// infinite retry nor wipe the held entry before a valid release.
	quietHeadendReplay(t, m, plugin)
	if err := declareV4(p, held, held); err == nil {
		t.Fatal("expected duplicate key error")
	}
	if !installed(headendOps, "10.1.0.0/24") || p.PendingDeclarations() != 0 {
		t.Fatal("duplicate-key commit disturbed the hold")
	}
	// Two additions exceed the quota. Only the named old entry survives.
	var over *ownership.QuotaError
	if err := declareV4(p, held, live, headendIn("", "10.1.4.0/24", "fd00:2::100")); !errors.As(err, &over) {
		t.Fatalf("expected QuotaError at release, got %v", err)
	}
	setRestoredHold(plugin, time.Nanosecond)
	if wait := p.expireRestored(); wait != 0 || !slices.Equal(sortedV4(headendOps), []string{held.TriggerPrefix}) || p.PendingDeclarations() != 0 {
		t.Fatalf("expireRestored wait=%v installed=%v pending=%d", wait, sortedV4(headendOps), p.PendingDeclarations())
	}
	for _, key := range []string{"10.1.1.0/24", "10.1.9.0/24"} {
		if _, ok := leases.HolderOf(ownership.LeaseHeadendV4, key); ok {
			t.Fatalf("omitted key %s kept its lease", key)
		}
	}
}

// The example declares only IPv4. A second family must not be charged
// for IPv4 keys held outside its view, or released by the IPv4 replay.
func TestRestoredHeadendsIndependentFamilies(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	r.quota = 2
	const prefix = "fd00:10::/64"
	old := r.ops.v4Entry(t, "10.1.0.0/24")
	if err := r.ops.CreateHeadendV6(prefix, &old, bpf.OwnerPluginBundle("custom-behavior")); err != nil {
		t.Fatal(err)
	}
	m, p := r.restore(t, true)
	setRestoredHold(p, 30*time.Second)
	declare := func() error {
		return putChunk(p.ops, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6, &v1.PluginApplyChunk{
			HeadendEntries: []*v1.PluginHeadendEntry{headendIn("", prefix, "fd00:2::300")},
		})
	}
	if err := declare(); err != nil {
		t.Fatal(err)
	}
	r.src.setRib(customBehaviorRoute("10.1.0.0/24", "fd00:2::100"))
	m.RestartDecided()
	waitFor(t, "IPv4 replay", func() bool {
		st, ok := m.StatsFor("custom-behavior")
		return ok && st.Snapshots >= 2 && st.DeliveryIdle
	})
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24"}) {
		t.Fatalf("IPv4 after replay: %v", got)
	}
	entries, err := r.ops.ListHeadendV6()
	if err != nil || entries[prefix] == nil || *entries[prefix] != old {
		t.Fatalf("IPv4 replay changed IPv6: %v, %v", entries, err)
	}
	if holder, ok := m.leases.HolderOf(ownership.LeaseHeadendV6, prefix); !ok || holder != p.ops.Owner() {
		t.Fatalf("IPv6 lease: %q, %v", holder, ok)
	}
	if err := declare(); err != nil {
		t.Fatal(err)
	}
	entries, err = r.ops.ListHeadendV6()
	if err != nil || entries[prefix] == nil || netip.AddrFrom16(entries[prefix].Segments[0]).String() != "fd00:2::300" {
		t.Fatalf("IPv6 release: %v, %v", entries, err)
	}
}

func TestRestoredHeadendsBareReservationInOtherFamily(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	const prefix = "fd00:10::/64"
	r.ops.owner6[prefix] = bpf.OwnerPluginBundle("custom-behavior")
	m, p := r.restore(t, true)
	if p == nil {
		t.Fatalf("bare IPv6 owner record blocked IPv4 restore: %v", m.Unrestored())
	}
	if _, reserved, err := r.ops.GetHeadendV6Owner(prefix); err != nil || reserved {
		t.Fatalf("bare owner still reserved: %t, %v", reserved, err)
	}
}

func TestRestoredHeadendsRefusedFamilyThenEmpty(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	r.quota = 2
	old := r.ops.v4Entry(t, "10.1.0.0/24")
	if err := r.ops.CreateHeadendV6("fd00:10::/64", &old, bpf.OwnerPluginBundle("custom-behavior")); err != nil {
		t.Fatal(err)
	}
	m, p := r.restore(t, true)
	quietHeadendReplay(t, m, p)
	var over *ownership.QuotaError
	if err := declareV4(p.ops, headendIn("", "10.1.0.0/24", "fd00:2::100"), headendIn("", "10.1.1.0/24", "fd00:2::101"), headendIn("", "10.1.9.0/24", "fd00:2::109")); !errors.As(err, &over) {
		t.Fatalf("want quota refusal, got %v", err)
	}
	if !installed(r.ops, "10.1.0.0/24") {
		t.Fatal("quota refusal withdrew a declared route")
	}
	if err := declareV4(p.ops); err != nil {
		t.Fatal(err)
	}
	if got := sortedV4(r.ops); len(got) != 0 {
		t.Fatalf("empty set left routes after refused release: %v", got)
	}
}

// A replacement can configure an empty family and wait for a later tick
// to declare it again. Its configure did not see the failed guest's replay.
func TestRestoredHeadendsConfigureAfterTrapCannotRelease(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	m, p := r.restore(t, true)
	quietHeadendReplay(t, m, p)
	p.ops.BeginInstance()
	gen, err := p.ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ops.ApplyCommit(gen); err != nil {
		t.Fatal(err)
	}
	m.snapshot(p)
	waitDelivered(t, m, "custom-behavior")
	if !installed(r.ops, "10.1.1.0/24") {
		t.Fatal("replacement configure inherited the previous instance's complete replay")
	}
}
func quietHeadendReplay(t *testing.T, m *Manager, p *plugin) {
	t.Helper()
	script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) { return nil, nil })
	m.RestartDecided()
	waitFor(t, "post-decision replay without a declaration", func() bool {
		st, ok := m.StatsFor(p.name)
		return ok && st.Snapshots >= 2 && st.DeliveryIdle
	})
}

// The quota stays the same across the restart. The replay replaces one
// route with two. The withdrawal must stand even though the additions fail.
func TestRestoredHeadendsReplayAboveQuota(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.quota = 3
	r.firstRun(t)
	m, p := r.restore(t, true)
	r.src.setRib(
		customBehaviorRoute("10.1.0.0/24", "fd00:2::100"),
		customBehaviorRoute("10.1.1.0/24", "fd00:2::101"),
		customBehaviorRoute("10.1.2.0/24", "fd00:2::102"),
		customBehaviorRoute("10.1.3.0/24", "fd00:2::103"),
	)
	m.RestartDecided()
	waitFor(t, "the example to replay its RIB", func() bool {
		st, ok := m.StatsFor(p.name)
		return ok && st.Snapshots >= 2 && st.DeliveryIdle
	})
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
		t.Fatalf("routes after over-quota replay: %v", got)
	}
}

func (r *customRestartRig) reserveV4(t *testing.T) bpf.OwnerTag {
	t.Helper()
	other := bpf.OwnerPluginBundle("other")
	old := r.ops.v4Entry(t, "10.1.0.0/24")
	if err := r.ops.CreateHeadendV4("10.1.2.0/24", &old, other); err != nil {
		t.Fatal(err)
	}
	return other
}

// The IPv4 release keeps one old entry. The refused addition must
// neither count against IPv6 nor be written when IPv6 declares again.
func TestRestoredHeadendsRefusedIPv4DoesNotAffectIPv6(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	for _, phase := range []string{"complete", "start of next replay"} {
		t.Run(phase, func(t *testing.T) {
			r := newCustomRestartRig(t)
			r.firstRun(t)
			r.quota = 2
			other := r.reserveV4(t)
			old := r.ops.v4Entry(t, "10.1.0.0/24")
			const prefix = "fd00:10::/64"
			if err := r.ops.CreateHeadendV6(prefix, &old, bpf.OwnerPluginBundle("custom-behavior")); err != nil {
				t.Fatal(err)
			}
			m, p := r.restore(t, true)
			quietHeadendReplay(t, m, p)
			err := declareV4(p.ops, headendIn("", "10.1.0.0/24", "fd00:2::999"), headendIn("", "10.1.2.0/24", "fd00:2::102"))
			if !errors.Is(err, bpf.ErrEntryOwnerMismatch) && !errors.Is(err, ownership.ErrLeaseHeld) {
				t.Fatalf("expected ownership refusal: %v", err)
			}
			if err := m.headend.DeleteHeadendV4("10.1.2.0/24", other); err != nil {
				t.Fatal(err)
			}
			const v6 = v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6
			if phase == "complete" {
				err := putChunk(p.ops, v6, &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{headendIn("", prefix, "fd00:2::300")}})
				if err != nil {
					t.Fatalf("one IPv4 and one IPv6 entry should fit: %v", err)
				}
			} else {
				result := make(chan error, 1)
				script(t, p, func(b *v1.PluginEventBatch, _ func() ([]byte, error)) ([]byte, error) {
					if hasEventKind(b, v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY) {
						result <- putChunk(p.ops, v6, &v1.PluginApplyChunk{})
					}
					return nil, nil
				})
				m.snapshot(p)
				waitDelivered(t, m, p.name)
				select {
				case err := <-result:
					if err != nil {
						t.Fatal(err)
					}
				default:
					t.Fatal("no IPv6 declaration")
				}
			}
			if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24"}) || r.ops.v4Entry(t, got[0]) != old {
				t.Fatalf("IPv6 declaration changed IPv4: %v", got)
			}
		})
	}
}

func TestRestoredHeadendsRefusalPrunesLiveKeys(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	other := r.reserveV4(t)
	m, p := r.restore(t, true)
	if err := declareV4(p.ops,
		headendIn("", "10.1.0.0/24", "fd00:2::200"),
		headendIn("", "10.1.3.0/24", "fd00:2::103"),
		headendIn("", "10.1.4.0/24", "fd00:2::104")); err != nil {
		t.Fatal(err)
	}
	if !installed(r.ops, "10.1.3.0/24") {
		t.Fatal("new live route was not installed")
	}
	err := declareV4(p.ops, headendIn("", "10.1.2.0/24", "fd00:2::102"), headendIn("", "10.1.4.0/24", "fd00:2::204"))
	if !errors.Is(err, bpf.ErrEntryOwnerMismatch) && !errors.Is(err, ownership.ErrLeaseHeld) {
		t.Fatalf("expected ownership refusal: %v", err)
	}
	if installed(r.ops, "10.1.3.0/24") || !installed(r.ops, "10.1.9.0/24") {
		t.Fatalf("refusal should prune only unheld omissions: %v", sortedV4(r.ops))
	}
	if err := m.headend.DeleteHeadendV4("10.1.2.0/24", other); err != nil {
		t.Fatal(err)
	}
	quietHeadendReplay(t, m, p)
	setRestoredHold(p, time.Nanosecond)
	p.ops.expireRestored()
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.4.0/24"}) || segmentOf(t, r.ops, got[0]) != "fd00:2::104" {
		t.Fatalf("deadline should keep only the unchanged live entry: %v", got)
	}
}

func TestRestoredHeadendsRetryReadingAfterRefusal(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.firstRun(t)
	r.quota = 1
	m, p := r.restore(t, true)
	live := headendIn("", "10.1.3.0/24", "fd00:2::103")
	if err := declareV4(p.ops, live); err != nil {
		t.Fatal(err)
	}
	// A key named by both sets consumes quota even though its value waits.
	var over *ownership.QuotaError
	if err := declareV4(p.ops, live, headendIn("", "10.1.0.0/24", "fd00:2::200")); !errors.As(err, &over) {
		t.Fatalf("expected quota refusal, got %v", err)
	}
	quietHeadendReplay(t, m, p)
	r.ops.mu.Lock()
	r.ops.listErr = errors.New("cannot read surviving entries")
	r.ops.mu.Unlock()
	setRestoredHold(p, time.Nanosecond)
	if wait := p.ops.expireRestored(); wait != restoredRetryEvery || !installed(r.ops, live.TriggerPrefix) {
		t.Fatalf("failed read at expiry: retry=%v routes=%v", wait, sortedV4(r.ops))
	}
	r.ops.mu.Lock()
	r.ops.listErr = nil
	r.ops.mu.Unlock()
	if wait := p.ops.expireRestored(); wait != 0 || !slices.Equal(sortedV4(r.ops), []string{live.TriggerPrefix}) {
		t.Fatalf("retry after refusal: retry=%v routes=%v", wait, sortedV4(r.ops))
	}
}

func TestRestoredHeadendsStoppedSuccessorInheritsDeadline(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	for _, decision := range []string{"during takeover", "after takeover"} {
		t.Run(decision, func(t *testing.T) {
			r := newCustomRestartRig(t)
			r.firstRun(t)
			m, p := r.restore(t, true)
			succ, release, done := replacingInTheWindow(t, m, r.src, p, customBehaviorRoute("10.1.2.0/24", "fd00:2::102"))
			m.markPluginDead(succ)
			setRestoredHold(succ, 50*time.Millisecond)
			if decision == "during takeover" {
				m.RestartDecided()
			}
			release()
			stoppedBeforeTakeover(t, <-done)
			if decision == "after takeover" {
				if !installed(r.ops, "10.1.9.0/24") {
					t.Fatal("stopped replacement dropped the hold before the decision")
				}
				m.RestartDecided()
			}
			waitFor(t, "stopped replacement to expire held entries", func() bool { return !installed(r.ops, "10.1.9.0/24") })
		})
	}
}

// An IPv6 set accepted during the hold applies at the deadline even if
// what the hold kept of IPv4 still fills the quota.
func TestRestoredHeadendsDeadlineKeepsAcceptedFamily(t *testing.T) {
	const v6 = "fd00:10::/64"
	for _, tc := range []struct {
		name  string
		block func(t *testing.T, r *customRestartRig, p *plugin)
	}{
		{"IPv4 refused", func(t *testing.T, r *customRestartRig, p *plugin) {
			var over *ownership.QuotaError
			err := declareV4(p.ops, headendIn("", "10.1.0.0/24", "fd00:2::100"), headendIn("", "10.1.1.0/24", "fd00:2::101"), headendIn("", "10.1.9.0/24", "fd00:2::109"))
			if !errors.As(err, &over) {
				t.Fatalf("IPv4 above the quota: %v", err)
			}
		}},
		{"IPv4 delete fails", func(t *testing.T, r *customRestartRig, p *plugin) {
			r.ops.failDelete("10.1.0.0/24")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
			r := newCustomRestartRig(t)
			r.quota = 4
			r.firstRun(t)
			old := r.ops.v4Entry(t, "10.1.0.0/24")
			if err := r.ops.CreateHeadendV6(v6, &old, bpf.OwnerPluginBundle("custom-behavior")); err != nil {
				t.Fatal(err)
			}
			m, p := r.restore(t, true)
			setRestoredHold(p, 30*time.Second)
			if err := putChunk(p.ops, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6, &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{
				headendIn("", v6, "fd00:2::300"), headendIn("", "fd00:11::/64", "fd00:2::301"),
			}}); err != nil {
				t.Fatal(err)
			}
			quietHeadendReplay(t, m, p)
			tc.block(t, r, p)
			setRestoredHold(p, time.Nanosecond)
			p.ops.expireRestored()
			r.ops.failDelete("")
			p.ops.RetryPending()
			entries, err := r.ops.ListHeadendV6()
			if err != nil || len(entries) != 2 {
				t.Fatalf("IPv6 entries: %v, %v", entries, err)
			}
			if sid := netip.AddrFrom16(entries[v6].Segments[0]); sid != netip.MustParseAddr("fd00:2::300") {
				t.Fatalf("the accepted IPv6 value is lost: still %s", sid)
			}
		})
	}
}

// A complete replay whose apply failed before the quota check is checked
// again by its retry.
func TestRestoredHeadendsReplayRetryChecksQuota(t *testing.T) {
	t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", BackendNative)
	r := newCustomRestartRig(t)
	r.quota = 4
	r.firstRun(t)
	m, p := r.restore(t, true)
	setRestoredHold(p, 30*time.Second)
	if err := putChunk(p.ops, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6, &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{
		headendIn("", "fd00:10::/64", "fd00:2::300"), headendIn("", "fd00:11::/64", "fd00:2::301"),
	}}); err != nil {
		t.Fatal(err)
	}
	quietHeadendReplay(t, m, p)
	m.headend.SetFullApplyInterval(0)
	setListErr := func(err error) {
		r.ops.mu.Lock()
		defer r.ops.mu.Unlock()
		r.ops.listErr = err
	}
	fault := errors.New("transient owner read failure")
	setListErr(fault)
	err := declareV4(p.ops, headendIn("", "10.1.0.0/24", "fd00:2::100"), headendIn("", "10.1.1.0/24", "fd00:2::101"), headendIn("", "10.1.9.0/24", "fd00:2::999"))
	setListErr(nil)
	if !errors.Is(err, fault) {
		t.Fatalf("read error: %v", err)
	}
	p.ops.RetryPending()
	if sid := v4FirstSegment(t, r.ops, "10.1.9.0/24"); sid == netip.MustParseAddr("fd00:2::999") {
		t.Fatal("the retry changed an entry with five entries declared at quota four")
	}
}
