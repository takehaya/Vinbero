package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
)

func (f *fakeHeadendOps) takeWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.writes
	f.writes = nil
	return out
}

// tamperV4 changes the v4 map behind the host's back.
func (f *fakeHeadendOps) tamperV4(fn func(main map[string]*bpf.HeadendEntry, owners map[string]bpf.OwnerTag)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.v4, f.owner4)
}

// drainDelivery waits until a plugin's worker has consumed everything it
// was given, including any snapshot it owed, and has stayed that way for
// two samples.
func drainDelivery(t *testing.T, m *Manager, name string) offeredSample {
	t.Helper()
	report := &offeredReport{Origin: time.Now()}
	idle := func(s offeredSample) bool {
		return s.Submitted == s.Processed && s.Queue == 0 && s.Pending == 0 &&
			!s.Holding && !s.OwesSnapshot && !s.Snapshotting
	}
	deadline := time.Now().Add(30 * time.Second)
	var previous offeredSample
	for {
		s := report.sample(m, name)
		if idle(s) && idle(previous) && s.Processed == previous.Processed {
			return s
		}
		if s.Stats.Dead || time.Now().After(deadline) {
			t.Fatalf("delivery did not drain: %+v", s)
		}
		previous = s
		time.Sleep(10 * time.Millisecond)
	}
}

func segmentOf(t *testing.T, f *fakeHeadendOps, prefix string) string {
	t.Helper()
	e, ok := f.getV4(prefix)
	if !ok {
		return ""
	}
	return netip.AddrFrom16(e.Segments[0]).String()
}

// A plugin's re-declaration is applied as a diff, so an entry changed behind
// the host's back stays changed while the plugin keeps declaring. A new
// instance's first declaration is applied in full, and repairs it.
func TestPluginInstanceStartAppliesHeadendsInFull(t *testing.T) {
	maps := newFakeHeadendOps()
	p := vrfPluginOps(t, maps, nil, ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	set := []*v1.PluginHeadendEntry{headendIn("", "10.1.0.0/16", "fd00:a::1"), headendIn("", "10.2.0.0/16", "fd00:a::2")}
	if err := declareV4(p, set...); err != nil {
		t.Fatal(err)
	}
	if got := maps.takeWrites(); len(got) != 2 {
		t.Fatalf("first declaration wrote %v", got)
	}
	if err := declareV4(p, set...); err != nil {
		t.Fatal(err)
	}
	if got := maps.takeWrites(); len(got) != 0 {
		t.Fatalf("an unchanged declaration wrote %v", got)
	}

	maps.tamperV4(func(main map[string]*bpf.HeadendEntry, owners map[string]bpf.OwnerTag) {
		delete(main, "10.1.0.0/16")
		delete(owners, "10.1.0.0/16")
		main["10.2.0.0/16"] = &bpf.HeadendEntry{}
	})
	if err := declareV4(p, set...); err != nil {
		t.Fatal(err)
	}
	if _, ok := maps.getV4("10.1.0.0/16"); ok {
		t.Fatal("a diff repaired the entry; the test no longer shows the window")
	}

	p.BeginInstance()
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	if err := declareV4(p, set...); err != nil {
		t.Fatal(err)
	}
	for prefix, sid := range map[string]string{"10.1.0.0/16": "fd00:a::1", "10.2.0.0/16": "fd00:a::2"} {
		if got := segmentOf(t, maps, prefix); got != sid {
			t.Errorf("%s after the new instance = %q, want %s", prefix, got, sid)
		}
	}
}

// Narrowing the scope applies the subset still allowed in full, against
// the maps: an out-of-scope entry the record does not know about -- one
// written under the plugin's tag behind the host's back -- is pruned too.
func TestScopeNarrowingAppliesHeadendsInFull(t *testing.T) {
	maps := newFakeHeadendOps()
	p := vrfPluginOps(t, maps, nil, ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	if err := declareV4(p, headendIn("", "10.1.0.0/16", "fd00:a::1"), headendIn("", "10.2.0.0/16", "fd00:a::2")); err != nil {
		t.Fatal(err)
	}
	maps.seedV4("10.3.0.0/16", ownerA)
	narrowed, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.1.0.0/16"}})
	if err != nil {
		t.Fatal(err)
	}
	p.guard = NewGuard(narrowed, nil, nil)
	if n, err := p.PruneOutOfScope(context.Background()); err != nil || n != 2 {
		t.Fatalf("prune out of scope = %d %v, want 2", n, err)
	}
	if got := sortedV4(maps); fmt.Sprint(got) != "[10.1.0.0/16]" {
		t.Errorf("after the narrowing: %v", got)
	}
}

// Recovering from a delivery queue overflow replays the RIB into the
// plugin, which then declares its whole set again. The host applies that
// declaration as a diff against the last one it applied, so the recovery
// writes exactly what changed while the plugin was not hearing it, and the
// redeclarations of unchanged routes on the way write nothing.
func TestOverflowRecoveryWritesOnlyTheDifference(t *testing.T) {
	ctx := context.Background()
	src := newFakeSource()
	maps := newFakeHeadendOps()
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: maps,
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(ctx) })
	const name = "custom-behavior"
	if err := m.Register(ctx, Registration{
		Name: name, Backend: BackendNative, NativeID: native.CustomBehavior, NativeVersion: native.ImplementationVersion,
		Config:    []byte(`{"schema_version":1,"routing":{"headend_prefixes":["10.0.0.0/8"]}}`),
		Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope(),
	}); err != nil {
		t.Fatal(err)
	}
	route := func(i int, sid string) bgp.RouteEvent {
		return customBehaviorRoute(fmt.Sprintf("10.0.%d.0/24", i), sid)
	}
	before := []bgp.RouteEvent{route(1, "fd00:2::1"), route(2, "fd00:2::2"), route(3, "fd00:2::3"), route(4, "fd00:2::4")}
	src.setRib(before...)
	for _, ev := range before {
		src.emit(name, ev)
	}
	initial := drainDelivery(t, m, name)
	if maps.countV4() != 4 {
		t.Fatalf("installed %v", sortedV4(maps))
	}
	maps.takeWrites()

	m.mu.Lock()
	p := m.plugins[name]
	m.mu.Unlock()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	installed := make(chan struct{})
	if !p.worker.submitBarrier(func() {
		handler, first := p.worker.handler, true
		p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
			if first {
				first = false
				close(entered)
				<-release
			}
			return handler(ctx, raw)
		}
		close(installed)
	}) {
		t.Fatal("could not install the stall")
	}
	<-installed
	src.emit(name, before[0])
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not reach the stall")
	}
	// While the plugin hears nothing: one route changes, one goes, one comes.
	after := []bgp.RouteEvent{before[0], route(2, "fd00:2::22"), before[2], route(5, "fd00:2::5")}
	src.setRib(after...)
	dropped := p.worker.droppedCount()
	for i := 0; i <= deliveryQueueDepth; i++ {
		src.emit(name, before[0])
	}
	if p.worker.droppedCount() == dropped {
		t.Fatal("the queue did not overflow")
	}
	unblock()
	final := drainDelivery(t, m, name)
	if final.Stats.Snapshots <= initial.Stats.Snapshots || final.Dropped <= initial.Dropped {
		t.Fatalf("no overflow recovery ran: before %+v after %+v", initial, final)
	}
	want := map[string]string{"10.0.1.0/24": "fd00:2::1", "10.0.2.0/24": "fd00:2::22", "10.0.3.0/24": "fd00:2::3", "10.0.5.0/24": "fd00:2::5"}
	got := map[string]string{}
	for _, prefix := range sortedV4(maps) {
		got[prefix] = segmentOf(t, maps, prefix)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after recovery = %v, want %v", got, want)
	}
	if w := maps.takeWrites(); fmt.Sprint(w) != "[delete v4 10.0.4.0/24 create v4 10.0.2.0/24 create v4 10.0.5.0/24]" {
		t.Errorf("recovery wrote %v, want only the difference", w)
	}
}

// Producers that share the reconciler with a plugin -- a built-in applier's
// incremental writes and an operator's direct map writes -- are not
// touched by the plugin's diffs, and still bound what the plugin may
// declare.
func TestPluginDiffApplyLeavesOtherProducersAlone(t *testing.T) {
	maps := newFakeHeadendOps()
	r, err := headend.NewReconciler(maps, nil)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, HeadendReconciler: r,
		Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}, Guard: NewGuard(scope, nil, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	const builtin bpf.OwnerTag = "bgp:v1:test"
	set := []*v1.PluginHeadendEntry{headendIn("", "10.1.0.0/16", "fd00:a::1"), headendIn("", "10.2.0.0/16", "fd00:a::2")}
	if err := declareV4(p, set...); err != nil {
		t.Fatal(err)
	}
	if err := r.CreateHeadendV4("10.8.0.0/16", &bpf.HeadendEntry{PolicyId: 8}, builtin); err != nil {
		t.Fatal(err)
	}
	if err := maps.CreateHeadendV4("10.9.0.0/16", &bpf.HeadendEntry{PolicyId: 9}, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	maps.takeWrites()

	set[1] = headendIn("", "10.2.0.0/16", "fd00:a::22")
	if err := declareV4(p, set...); err != nil {
		t.Fatal(err)
	}
	if got := maps.takeWrites(); fmt.Sprint(got) != "[create v4 10.2.0.0/16]" {
		t.Errorf("plugin diff wrote %v", got)
	}
	if err := r.DeleteHeadendV4("10.8.0.0/16", builtin); err != nil {
		t.Fatal(err)
	}
	if err := declareV4(p, set...); err != nil {
		t.Fatal(err)
	}
	if got := maps.takeWrites(); fmt.Sprint(got) != "[delete v4 10.8.0.0/16]" {
		t.Errorf("after the built-in delete: %v", got)
	}
	if owner := maps.v4Owners()["10.9.0.0/16"]; owner != bpf.OwnerRPC {
		t.Errorf("operator entry owner = %q", owner)
	}
	// The operator's key is refused, and with it the declaration's changes:
	// neither the operator's 10.9 nor 10.1's new value is written. 10.2,
	// which the declaration no longer names, is removed all the same,
	// because nothing declares it any more.
	err = declareV4(p, headendIn("", "10.1.0.0/16", "fd00:a::9"), headendIn("", "10.9.0.0/16", "fd00:a::9"))
	if !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		t.Fatalf("declaring the operator's key = %v", err)
	}
	if got := maps.takeWrites(); fmt.Sprint(got) != "[delete v4 10.2.0.0/16]" {
		t.Errorf("a refused declaration wrote %v, want only the removal of 10.2", got)
	}
	owners := maps.v4Owners()
	if owners["10.9.0.0/16"] != bpf.OwnerRPC || owners["10.1.0.0/16"] != ownerA {
		t.Errorf("after the refusal: owners %v", owners)
	}
}

// A same-name re-registration that keeps the input handoff does not flush,
// so nothing else forgets the reconciler's record of the old instance. The
// new instance's first apply is still a full one, and repairs an entry
// changed behind the host's back.
func TestReregistrationAppliesHeadendsInFull(t *testing.T) {
	reg := handoffRegistration(t, BackendNative)
	f := &handoffMaps{serviceFake: newServiceFake()}
	src := &handoffSource{compositionSource: &compositionSource{newFakeSource()}}
	src.setRib(mupFixture(t)...)
	m := handoffManager(t, src, f)
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	handoffIdle(t, m)
	before, ok := f.getV4("10.0.0.1/32")
	if !ok {
		t.Fatalf("the plugin installed %v", sortedV4(f.fakeHeadendOps))
	}
	deleted := f.uplinkDeletes
	f.tamperV4(func(main map[string]*bpf.HeadendEntry, _ map[string]bpf.OwnerTag) {
		main["10.0.0.1/32"] = &bpf.HeadendEntry{}
	})

	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	handoffIdle(t, m)
	if f.uplinkDeletes != deleted {
		t.Fatal("the re-registration flushed; the test no longer covers the kept handoff")
	}
	if got, ok := f.getV4("10.0.0.1/32"); !ok || *got != *before {
		t.Errorf("after the re-registration = %+v, want %+v", got, before)
	}
}
