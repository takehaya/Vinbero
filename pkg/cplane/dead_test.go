package cplane

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"google.golang.org/protobuf/proto"
)

// The custom behavior on groups, with a local SID.
const deadGroupsConfig = `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true,"locator":"main","slot":33}}`

func customRegistration(t testing.TB, backend, config string) Registration {
	t.Helper()
	reg := Registration{Name: "custom-behavior", Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope(),
		Input: customInputPolicy(16, 0), Config: []byte(config)}
	if backend == BackendNative {
		reg.Backend, reg.NativeID, reg.NativeVersion = BackendNative, native.CustomBehavior, native.ImplementationVersion
	} else {
		reg.Module = examplePlugin(t)
	}
	return reg
}

// customManagerOn is a manager over the given maps and store, so that a
// test can stop one and start another on the same state.
func customManagerOn(t *testing.T, ops *fakeHeadendOps, sids *fakeSIDOps, store *Store) (*Manager, *fakeSource) {
	t.Helper()
	src := newFakeSource()
	cfg := ManagerConfig{AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: ops, Store: store,
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings()}
	if sids != nil {
		cfg.Locators, cfg.SIDFunctions = &fakeAllocator{}, sids
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m, src
}

// deadSetup registers the custom behavior on groups with a local SID and
// gives it two routes.
func deadSetup(t *testing.T, backend string) (*Manager, *fakeSource, *fakeHeadendOps, *fakeSIDOps, *plugin) {
	t.Helper()
	ops, sids := newFakeHeadendOps(), newFakeSIDOps()
	m, src := customManagerOn(t, ops, sids, nil)
	if err := m.Register(context.Background(), customRegistration(t, backend, deadGroupsConfig)); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	for _, r := range resyncRoutes(t, 2) {
		src.emit("custom-behavior", r)
	}
	waitDelivered(t, m, "custom-behavior")
	if ops.countV4() != 2 || sids.count() != 1 {
		t.Fatalf("setup: entries %v, %d local SIDs", sortedV4(ops), sids.count())
	}
	m.mu.Lock()
	p := m.plugins["custom-behavior"]
	m.mu.Unlock()
	return m, src, ops, sids, p
}

// onWorker runs f on the plugin's worker and waits for it. A failed guest
// call is handled there (worker.run), so nothing the worker does -- a
// batch, its retry timer -- can land in the middle of it.
func onWorker(t *testing.T, p *plugin, f func()) {
	t.Helper()
	done := make(chan struct{})
	if !p.worker.submitBarrier(func() {
		defer close(done)
		f()
	}) {
		t.Fatal("the worker is stopped")
	}
	<-done
}

// kill makes the host give up restarting the plugin, as its last failed
// call does. The limit is set in the same step as the failure: a batch
// handled in between would reset the count.
func kill(t *testing.T, m *Manager, p *plugin) {
	t.Helper()
	onWorker(t, p, func() {
		m.mu.Lock()
		p.restarts = maxRestarts
		m.mu.Unlock()
		p.worker.onFail(errors.New("injected failure"))
	})
	if st, _ := m.StatsFor(p.name); !st.Dead {
		t.Fatal("the plugin was not stopped")
	}
}

func clearDeleteFailure(ops *fakeHeadendOps) {
	ops.mu.Lock()
	defer ops.mu.Unlock()
	ops.failDel = ""
}

func sidPrefixes(sids *fakeSIDOps) []string {
	sids.mu.Lock()
	defer sids.mu.Unlock()
	var out []string
	for prefix := range sids.entries {
		out = append(out, prefix)
	}
	return out
}

// A plugin with an input policy that the host stops leaves nothing: its
// headends, its groups and its local SID are removed, its output state no
// longer names a groups state of the stopped instance, and no cleanup is
// pending. It does not matter whether it stopped at the restart limit or
// because it could not be instantiated again.
func TestDeadPluginLeavesNothing(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		for _, how := range []string{"restart limit", "instantiation"} {
			t.Run(how, func(t *testing.T) {
				m, _, ops, sids, p := deadSetup(t, backend)
				// The output state names a groups state: a refusal no replay
				// repaired, or a replay the plugin did not state complete.
				p.ops.mu.Lock()
				want := "not stated"
				if how == "instantiation" {
					p.ops.refusal.refuse("injected refusal")
					want = "injected refusal"
				} else {
					p.ops.groupUnstated = true
				}
				p.ops.mu.Unlock()
				if st, _ := m.StatsFor(p.name); !strings.Contains(st.OutputFailure, want) {
					t.Fatalf("setup: output state %q", st.OutputFailure)
				}
				if how == "instantiation" {
					m.mu.Lock()
					p.reg.Module, p.reg.NativeVersion = []byte("not a module"), "invalid"
					m.mu.Unlock()
					onWorker(t, p, func() { p.worker.onFail(errors.New("injected failure")) })
				} else {
					kill(t, m, p)
				}
				st, _ := m.StatsFor(p.name)
				if !st.Dead || st.CleanupPending || st.OutputFailure != "" || st.HeadendEntries != 0 || st.LocalSIDs != 0 {
					t.Fatalf("stats after the stop: %+v", st)
				}
				if ops.countV4() != 0 || sids.count() != 0 {
					t.Fatalf("left after the stop: entries %v, %d local SIDs", sortedV4(ops), sids.count())
				}
				if n := len(p.ops.groups.keyed()); n != 0 {
					t.Fatalf("%d groups recorded after the stop", n)
				}
			})
		}
	})
}

// A removal step that fails leaves the plugin with its cleanup pending,
// shown in its stats, and the worker's timer retries it until it succeeds.
// A headend that cannot be removed keeps the local SID too: local SIDs go
// only after the rest, as on an input loss.
func TestDeadPluginCleanupIsRetried(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		t.Run("headend", func(t *testing.T) {
			m, _, ops, sids, p := deadSetup(t, backend)
			ops.failDelete("10.1.0.0/24")
			kill(t, m, p)
			st, _ := m.StatsFor(p.name)
			if !st.CleanupPending || !slices.Contains(sortedV4(ops), "10.1.0.0/24") || sids.count() != 1 {
				t.Fatalf("after a failed removal: pending %t, entries %v, %d local SIDs", st.CleanupPending, sortedV4(ops), sids.count())
			}
			// Still failing: the retry keeps it pending.
			p.worker.beforeBatch()
			if st, _ := m.StatsFor(p.name); !st.CleanupPending {
				t.Fatal("a retry that failed again cleared the pending cleanup")
			}
			clearDeleteFailure(ops)
			// What the worker's timer calls.
			p.worker.beforeBatch()
			st, _ = m.StatsFor(p.name)
			if st.CleanupPending || ops.countV4() != 0 || sids.count() != 0 {
				t.Fatalf("after the retry: pending %t, entries %v, %d local SIDs", st.CleanupPending, sortedV4(ops), sids.count())
			}
		})
		t.Run("local SID", func(t *testing.T) {
			m, _, ops, sids, p := deadSetup(t, backend)
			prefixes := sidPrefixes(sids)
			sids.mu.Lock()
			sids.delFailOn = prefixes[0]
			sids.mu.Unlock()
			kill(t, m, p)
			st, _ := m.StatsFor(p.name)
			if !st.CleanupPending || ops.countV4() != 0 || sids.count() != 1 {
				t.Fatalf("after a failed release: pending %t, entries %v, %d local SIDs", st.CleanupPending, sortedV4(ops), sids.count())
			}
			sids.mu.Lock()
			sids.delFailOn = ""
			sids.mu.Unlock()
			p.worker.beforeBatch()
			if st, _ := m.StatsFor(p.name); st.CleanupPending || sids.count() != 0 {
				t.Fatalf("after the retry: pending %t, %d local SIDs", st.CleanupPending, sids.count())
			}
		})
	})
}

// Nothing the stopped instance declares is applied after the mark: a
// transaction it began before is refused at its commit, a new one at its
// begin, and nothing reaches the maps.
// A host operation on the plugin's outputs runs off its worker goroutine
// (a VRF binding reconcile holds the apply lock while it withdraws and
// re-applies). The plugin shows dead only once it is fenced, so such an
// operation has finished by then and none applies after.
func TestDeadMarkFollowsTheFence(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, _, ops, _, p := deadSetup(t, backend)
		// instanceFailed takes the apply lock itself before it marks, so the
		// mark is driven directly.
		m.applyMu.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.markPluginDead(p)
		}()
		for range 20 {
			if st, _ := m.StatsFor(p.name); st.Dead {
				t.Error("shown dead while a host operation held the apply lock")
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		m.applyMu.Unlock()
		<-done
		if st, _ := m.StatsFor(p.name); !st.Dead || ops.countV4() != 0 {
			t.Fatalf("dead %v, entries %v", st.Dead, sortedV4(ops))
		}
	})
}

func TestDeadPluginCannotApply(t *testing.T) {
	p, f := compositionOps(t)
	open, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	p.die("")
	if err := p.cleanupDead(); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err == nil {
		t.Error("a transaction begun after the mark was accepted")
	}
	chunk := &v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{grp("b", [2]byte{2, 2})}, GroupsComplete: true}
	if err := applyChunk(p, open, chunk); err == nil {
		t.Error("a transaction begun before the mark was committed after it")
	}
	if err := p.Publish(); err == nil {
		t.Error("the stopped plugin published")
	}
	p.RetryPending()
	wantOwned(t, p, f)
	if n := p.PendingDeclarations(); n != 0 {
		t.Errorf("%d declarations held for the stopped plugin", n)
	}
}

// applyChunk puts chunk into the open transaction generation and commits
// it.
func applyChunk(p *PluginOps, generation uint64, chunk *v1.PluginApplyChunk) error {
	b, err := proto.Marshal(chunk)
	if err != nil {
		return err
	}
	if err := p.ApplyPut(generation, b); err != nil {
		return err
	}
	return p.ApplyCommit(generation)
}

// A registration under the name of a stopped plugin whose cleanup is
// pending completes that removal before anything else and fails if it
// cannot: the input policy cannot change while the name is registered, so
// the registration is strict, and the stopped instance is never handed
// over. It never takes the stopped instance's state over.
func TestRegisterOverDeadPluginFlushes(t *testing.T) {
	m, _, ops, sids, p := deadSetup(t, BackendNative)
	ops.failDelete("10.1.0.0/24")
	kill(t, m, p)
	reg := customRegistration(t, BackendNative, deadGroupsConfig)
	without := reg
	without.Input, without.Families = nil, []bgp.Family{bgp.FamilyVPNv4}
	if err := m.Register(context.Background(), without); err == nil {
		t.Fatal("a registration dropped the input policy of a stopped plugin")
	}
	if err := m.Register(context.Background(), reg); err == nil {
		t.Fatal("a registration over a removal that still fails succeeded")
	}
	if _, running := m.StatsFor(reg.Name); running || len(m.Unrestored()) != 1 {
		t.Fatalf("after the failed registration: running %t, unrestored %v", running, m.Unrestored())
	}
	clearDeleteFailure(ops)
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, reg.Name)
	if st, _ := m.StatsFor(reg.Name); ops.countV4() != 0 || st.Dead || st.CleanupPending || sids.count() != 1 {
		t.Fatalf("after the registration: entries %v, %+v, %d local SIDs", sortedV4(ops), st, sids.count())
	}
}

// Unregistering a stopped plugin whose cleanup is pending flushes, as for
// any plugin; a flush that fails leaves it stopped and listed, and the
// unregistration can be retried.
func TestUnregisterDeadPluginWithCleanupPending(t *testing.T) {
	m, _, ops, sids, p := deadSetup(t, BackendNative)
	ops.failDelete("10.1.0.0/24")
	kill(t, m, p)
	if err := m.Unregister(context.Background(), p.name); err == nil {
		t.Fatal("an unregistration whose flush failed succeeded")
	}
	if st, ok := m.StatsFor(p.name); !ok || !st.Dead {
		t.Fatalf("after the failed unregistration: listed %t, %+v", ok, st)
	}
	// Back in the registry in a state of its own, not as a plugin the
	// host stopped: nothing of it runs, and the removal is retryable.
	if got := p.ops.generation(); got != genRemovalFailed {
		t.Fatalf("after the failed unregistration: state %d, want removal failed", got)
	}
	clearDeleteFailure(ops)
	if err := m.Unregister(context.Background(), p.name); err != nil {
		t.Fatal(err)
	}
	if ops.countV4() != 0 || sids.count() != 0 {
		t.Fatalf("left after the unregistration: entries %v, %d local SIDs", sortedV4(ops), sids.count())
	}
}

// The pending cleanup lives in memory only. A daemon that stops while it is
// pending restores the registration at its next start, and that
// registration flushes the owner before the plugin runs again.
func TestDeadCleanupIsNotPersisted(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ops := newFakeHeadendOps()
	m, src := customManagerOn(t, ops, nil, store)
	reg := customRegistration(t, BackendNative, customGroupsConfig)
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	for _, r := range resyncRoutes(t, 2) {
		src.emit(reg.Name, r)
	}
	waitDelivered(t, m, reg.Name)
	m.mu.Lock()
	p := m.plugins[reg.Name]
	m.mu.Unlock()
	ops.failDelete("10.1.0.0/24")
	kill(t, m, p)
	m.Close(context.Background())
	if !slices.Contains(sortedV4(ops), "10.1.0.0/24") {
		t.Fatalf("setup: entries %v when the daemon stopped", sortedV4(ops))
	}

	clearDeleteFailure(ops)
	next, _ := customManagerOn(t, ops, nil, store)
	if err := next.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, next, reg.Name)
	st, ok := next.StatsFor(reg.Name)
	if !ok || st.Dead || st.CleanupPending || ops.countV4() != 0 {
		t.Fatalf("after the restart: listed %t, %+v, entries %v", ok, st, sortedV4(ops))
	}
}

// A plugin without an input policy that the host stops keeps its state
// installed for inspection, as documented.
func TestDeadPluginWithoutPolicyKeepsState(t *testing.T) {
	src := newFakeSource()
	m, ops := newTestManager(t, src, newFakeClaims())
	if err := m.Register(context.Background(), Registration{
		Name: "declare", Module: declareModule(t), Capabilities: testCaps(), Scope: testScope(),
	}); err != nil {
		t.Fatal(err)
	}
	src.emit("declare", bgp.RouteEvent{Family: bgp.FamilyVPNv4})
	waitDelivered(t, m, "declare")
	if ops.countV4() != 1 {
		t.Fatalf("setup: %d entries", ops.countV4())
	}
	m.mu.Lock()
	p := m.plugins["declare"]
	m.mu.Unlock()
	kill(t, m, p)
	p.worker.beforeBatch()
	if st, _ := m.StatsFor("declare"); ops.countV4() != 1 || st.CleanupPending {
		t.Fatalf("after the stop: %d entries, cleanup pending %t", ops.countV4(), st.CleanupPending)
	}
}

// The other removal steps of a dead plugin's cleanup, the advertisement
// withdrawal and the service flush, fail and are retried the same way: the
// removal stays owed until the worker's retry succeeds.
func TestDeadCleanupRetriesTheWithdrawAndTheServiceFlush(t *testing.T) {
	t.Run("withdraw", func(t *testing.T) {
		p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
		adv.mu.Lock()
		adv.failWithdraw = "10.7.0.0/24"
		adv.mu.Unlock()
		forceGeneration(p, genDeadRemoving)
		if err := p.cleanupDead(); err == nil {
			t.Fatal("a failed withdrawal was not reported")
		}
		if p.generation() != genDeadRemoving || p.advertise.LiveCount(p.owner) == 0 {
			t.Fatalf("after the failure: state %d, %d live", p.generation(), p.advertise.LiveCount(p.owner))
		}
		adv.mu.Lock()
		adv.failWithdraw = ""
		adv.mu.Unlock()
		p.RetryPending() // what the worker's timer calls
		if p.generation() != genDeadRemoved || p.advertise.LiveCount(p.owner) != 0 {
			t.Fatalf("after the retry: state %d, %d live", p.generation(), p.advertise.LiveCount(p.owner))
		}
	})
	t.Run("service flush", func(t *testing.T) {
		p, f := compositionOps(t)
		if err := putComposition(p, desiredComposition(1)); err != nil {
			t.Fatal(err)
		}
		f.failFDBDelete = true
		forceGeneration(p, genDeadRemoving)
		if err := p.cleanupDead(); err == nil {
			t.Fatal("a failed service flush was not reported")
		}
		if p.generation() != genDeadRemoving || len(f.fdb) == 0 {
			t.Fatalf("after the failure: state %d, %d FDB entries", p.generation(), len(f.fdb))
		}
		f.failFDBDelete = false
		p.RetryPending()
		if p.generation() != genDeadRemoved || len(f.fdb) != 0 || len(f.peers) != 0 {
			t.Fatalf("after the retry: state %d, %d FDB entries, %d peers", p.generation(), len(f.fdb), len(f.peers))
		}
	})
}
