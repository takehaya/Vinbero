package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

// The custom behavior declaring one group per prefix, each naming the path
// it was built from, on live batches of one event.

func sourcesManager(t *testing.T, policy *v1.CplaneInputPolicy) (*Manager, *fakeSource, *fakeHeadendOps, *plugin) {
	t.Helper()
	m, src, ops, _ := customInputManagerWith(t, BackendNative, policy, customGroupsConfig)
	m.mu.Lock()
	p := m.plugins["custom-behavior"]
	m.mu.Unlock()
	return m, src, ops, p
}

func vpnPath(t *testing.T, prefix, sid string) bgp.RouteEvent {
	return customInputRoute(t, prefix, sid, "65000:1", false)
}

func vpnWithdraw(t *testing.T, prefix string) bgp.RouteEvent {
	return customInputRoute(t, prefix, "", "", true)
}

// sourceOf is the handle the host gives the path of ev.
func sourceOf(t *testing.T, ev bgp.RouteEvent) uint64 {
	t.Helper()
	key, ok := inputSDKRoute(EncodeRouteEvent(ev)).BGPKey()
	if !ok {
		t.Fatal("route without a path identity")
	}
	return sourceHandle(key)
}

// vpnGroup is a group of one headend, built from the given sources.
func vpnGroup(key, context, prefix string, sources ...uint64) *v1.PluginGroupReplace {
	return &v1.PluginGroupReplace{Key: key, Context: context, Sources: sources, Headends: []*v1.PluginHeadendEntry{{
		TriggerPrefix: prefix, Segments: []string{"fd00:9::1"}, SrcAddr: "fd00:feed::1",
	}}}
}

// installed reports whether the maps hold an entry for prefix.
func installed(ops *fakeHeadendOps, prefix string) bool {
	return slices.Contains(sortedV4(ops), prefix)
}

// script replaces the plugin's guest call with f, which is given the batch
// and the call it replaces. It is installed on the worker, so it cannot
// race a delivery in flight.
func script(t *testing.T, p *plugin, f func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error)) {
	t.Helper()
	installed := make(chan struct{})
	if !p.worker.submitBarrier(func() {
		real := p.worker.handler
		p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
			var batch v1.PluginEventBatch
			if err := proto.Unmarshal(raw, &batch); err != nil {
				return nil, err
			}
			return f(&batch, func() ([]byte, error) { return real(ctx, raw) })
		}
		close(installed)
	}) {
		t.Fatal("could not install the script")
	}
	<-installed
}

// stall makes the next guest call wait for release; entered is closed once
// it waits.
func stall(t *testing.T, p *plugin) (entered chan struct{}, release func()) {
	t.Helper()
	entered, gate := make(chan struct{}), make(chan struct{})
	var once, enter sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	script(t, p, func(_ *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		enter.Do(func() {
			close(entered)
			<-gate
		})
		return call()
	})
	return entered, release
}

func waitEntered(t *testing.T, entered chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not enter the stalled call")
	}
}

func withdrawing(batch *v1.PluginEventBatch) bool {
	for _, ev := range batch.Events {
		if ev.GetRoute() == nil || !ev.GetRoute().IsWithdraw {
			return false
		}
	}
	return len(batch.Events) > 0
}

// twoRoutes installs 10.1.0.0/24 and 10.1.1.0/24 through the plugin, and a
// group "x" of 10.1.9.0/24 naming the first route in context vpn, which the
// plugin itself knows nothing about.
func twoRoutes(t *testing.T, m *Manager, src *fakeSource, ops *fakeHeadendOps, p *plugin) (r0, r1 bgp.RouteEvent) {
	t.Helper()
	r0, r1 = vpnPath(t, "10.1.0.0/24", "fd00:2::1"), vpnPath(t, "10.1.1.0/24", "fd00:2::2")
	src.setRib(r0, r1)
	src.emit("custom-behavior", r0)
	src.emit("custom-behavior", r1)
	waitDelivered(t, m, "custom-behavior")
	if err := putGroups(p.ops, vpnGroup("x", "vpn", "10.1.9.0/24", sourceOf(t, r0))); err != nil {
		t.Fatal(err)
	}
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("entries before the change: %v", got)
	}
	return r0, r1
}

// A withdrawal removes every group naming the path, the ones the plugin
// does not take back itself included, once the delivery carrying it
// returns, and not before.
func TestSourcesWithdrawalRemovesAfterItsDelivery(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	var during []string
	script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if withdrawing(batch) {
			// The plugin does not take its group back either.
			during = sortedV4(ops)
			return nil, nil
		}
		return call()
	})
	src.setRib(vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	waitDelivered(t, m, "custom-behavior")
	if len(during) != 3 {
		t.Fatalf("entries while the withdrawal was being delivered: %v", during)
	}
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.1.0/24"}) {
		t.Fatalf("entries after the withdrawal: %v", got)
	}
	if st, _ := m.StatsFor("custom-behavior"); st.PendingDeclarations != 0 {
		t.Fatalf("pending after the removal: %d", st.PendingDeclarations)
	}
}

// A group the plugin replaces in the call that hands it the withdrawal,
// naming a source that is live, is not removed.
func TestSourcesReplacementInTheCallKeepsTheGroup(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if withdrawing(batch) {
			if err := putGroups(p.ops, vpnGroup("x", "vpn", "10.1.9.0/24", sourceOf(t, r1))); err != nil {
				return nil, err
			}
		}
		return call()
	})
	ops.takeWrites()
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	waitDelivered(t, m, "custom-behavior")
	if !installed(ops, "10.1.9.0/24") || installed(ops, "10.1.0.0/24") {
		t.Fatalf("entries after a replaced withdrawal: %v", sortedV4(ops))
	}
	if writes := ops.takeWrites(); slices.Contains(writes, "delete v4 10.1.9.0/24") {
		t.Fatalf("the replaced group blinked: %v", writes)
	}
}

// A sweep that runs while the delivery carrying a withdrawal is still in
// the plugin removes nothing that withdrawal condemned: those are due once
// the delivery returns, so a group the plugin replaces in the call stays.
func TestSourcesSweepDuringTheCallRemovesNothing(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if withdrawing(batch) {
			// What the sweeper goroutine does when it runs during the call.
			p.ops.sweepCondemned(false, false)
			if !installed(ops, "10.1.9.0/24") || !installed(ops, "10.1.0.0/24") {
				t.Errorf("a sweep during the call removed: %v", sortedV4(ops))
			}
			if err := putGroups(p.ops, vpnGroup("x", "vpn", "10.1.9.0/24", sourceOf(t, r1))); err != nil {
				return nil, err
			}
		}
		return call()
	})
	ops.takeWrites()
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	waitDelivered(t, m, "custom-behavior")
	if !installed(ops, "10.1.9.0/24") || installed(ops, "10.1.0.0/24") {
		t.Fatalf("entries after the delivery: %v", sortedV4(ops))
	}
	if writes := ops.takeWrites(); slices.Contains(writes, "delete v4 10.1.9.0/24") {
		t.Fatalf("the replaced group blinked: %v", writes)
	}
}

// fillQueue stalls the worker and fills its queue, so the next live event
// is dropped.
func fillQueue(t *testing.T, src *fakeSource, p *plugin, ev bgp.RouteEvent) func() {
	t.Helper()
	entered, release := stall(t, p)
	src.emit("custom-behavior", ev)
	waitEntered(t, entered)
	dropped := p.worker.droppedCount()
	for range deliveryQueueDepth {
		src.emit("custom-behavior", ev)
	}
	if p.worker.droppedCount() != dropped {
		t.Fatal("the queue overflowed early")
	}
	return release
}

// A dropped withdrawal is acted on at once by the sweeper, while the
// worker is still inside a call.
func TestSourcesDroppedWithdrawalRemovedAtOnce(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	release := fillQueue(t, src, p, r1)
	src.setRib(r1)
	dropped := p.worker.droppedCount()
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	if p.worker.droppedCount() == dropped {
		t.Fatal("the withdrawal was not dropped")
	}
	waitFor(t, "the sweeper to remove the groups of a dropped withdrawal", func() bool {
		return !installed(ops, "10.1.9.0/24") && !installed(ops, "10.1.0.0/24")
	})
	if !installed(ops, "10.1.1.0/24") {
		t.Fatalf("a group of a live source went: %v", sortedV4(ops))
	}
	release()
	waitDelivered(t, m, "custom-behavior")
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.1.0/24"}) {
		t.Fatalf("after recovery: %v", got)
	}
}

// A live event held during a replay and dropped when the worker stops
// while releasing the hold is reported, so its condemnations do not wait
// for a delivery that never comes.
func TestWorkerReportsDroppedHeldEvents(t *testing.T) {
	gate, entered := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var reported []uint64
	var enter sync.Once
	w := newWorker("drop", zap.NewNop(), func(context.Context, []byte) ([]byte, error) {
		enter.Do(func() { close(entered) })
		<-gate
		return nil, nil
	}, func(error) {}, func(*v1.PluginEventStatus) {}, nil, 0, nil)
	w.onDrop = func(batch *v1.PluginEventBatch) {
		mu.Lock()
		defer mu.Unlock()
		for _, ev := range batch.Events {
			reported = append(reported, ev.Sequence)
		}
	}
	w.submitLiveRoute(liveTestRoute(1))
	<-entered
	for i := range deliveryQueueDepth {
		if !w.submitLiveRoute(liveTestRoute(uint64(i + 2))) {
			t.Fatal("the queue filled early")
		}
	}
	w.beginSnapshot()
	w.submitLiveRoute(liveTestRoute(900))
	released := make(chan struct{})
	go func() {
		w.endSnapshot()
		close(released)
	}()
	closed := make(chan struct{})
	go func() {
		w.close()
		close(closed)
	}()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("releasing the hold did not end when the worker stopped")
	}
	close(gate)
	<-closed
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(reported, []uint64{900}) {
		t.Fatalf("reported drops %v, want [900]", reported)
	}
}

// The worker calls onFail inside a failing delivery, before anything that
// runs after one. The closure built for it removes the groups the failing
// delivery condemned first, so they are gone before the instance restarts.
func TestSourcesTrapRemovesBeforeRestart(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	w := EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24"))
	key, _ := inputSDKRoute(w).BGPKey()
	seq := m.seq.Add(1)
	p.input.sources.see(w, seq)
	p.input.sources.hand(key, seq, nil, routeContextKey(w), routeDigest(w))
	var atRestart []string
	sweepBeforeFail(p.ops, func(error) { atRestart = sortedV4(ops) })(errors.New("trap"))
	if slices.Contains(atRestart, "10.1.9.0/24") || slices.Contains(atRestart, "10.1.0.0/24") {
		t.Fatalf("entries when the restart began: %v", atRestart)
	}

	// Through the worker: the call that is handed the withdrawal traps.
	m2, src2, ops2, p2 := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m2, src2, ops2, p2)
	script(t, p2, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if withdrawing(batch) {
			return nil, errors.New("trap")
		}
		return call()
	})
	src2.setRib(vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	src2.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	waitDelivered(t, m2, "custom-behavior")
	// WaitIdle covers the events accepted so far. The restart's replay is
	// submitted later, by a goroutine of its own, so wait for it as well.
	waitFor(t, "the restart's replay", func() bool {
		st, _ := m2.StatsFor("custom-behavior")
		return st.DeliveryIdle
	})
	if got := sortedV4(ops2); !slices.Equal(got, []string{"10.1.1.0/24"}) {
		t.Fatalf("entries after the trap and the restart: %v", got)
	}
}

// A sweep that finds nothing due returns only once a removal another
// goroutine took the due condemnations for has finished. Here the sweeper
// takes what the failing delivery made due and waits for the apply lock;
// the failing delivery's own sweep must not let the restart begin meanwhile.
func TestSourcesTrapWaitsForTheSweeperRemoval(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	setStale(p, time.Minute)
	tr := p.input.sources
	w := EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24"))
	key, _ := inputSDKRoute(w).BGPKey()
	seq := m.seq.Add(1)
	tr.see(w, seq)
	tr.hand(key, seq, nil, routeContextKey(w), routeDigest(w))
	p.input.sweeper.waitIdle()

	p.ops.applyMu.Lock()
	held := true
	defer func() {
		if held {
			p.ops.applyMu.Unlock()
		}
	}()
	tr.delivered()
	p.input.sweeper.wake()
	waitFor(t, "the sweeper to take the due condemnations", func() bool {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		return len(tr.condemned) == 0
	})
	atRestart := make(chan []string, 1)
	go sweepBeforeFail(p.ops, func(error) { atRestart <- sortedV4(ops) })(errors.New("trap"))
	var got []string
	select {
	case got = <-atRestart:
	case <-time.After(time.Second):
		// Waiting for the sweeper's removal, as it must.
	}
	p.ops.applyMu.Unlock()
	held = false
	if got == nil {
		got = <-atRestart
	}
	if slices.Contains(got, "10.1.9.0/24") || slices.Contains(got, "10.1.0.0/24") {
		t.Fatalf("entries when the restart began: %v", got)
	}
}

// setStale changes the stale bound of a built plugin. Production sets it
// once, before the sweeper starts, so restoredHold reads it under applyMu
// alone; a test changing it later takes applyMu too, before the tracker's
// mu as the lock order says.
func setStale(p *plugin, d time.Duration) {
	p.ops.applyMu.Lock()
	defer p.ops.applyMu.Unlock()
	p.input.sources.mu.Lock()
	defer p.input.sources.mu.Unlock()
	p.input.sources.stale = d
}

// A withdrawal stuck behind a slow call is acted on once the stale bound
// passes, not at once, and while the call is still running.
func TestSourcesSlowDeliveryRemovedAfterStale(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	setStale(p, 300*time.Millisecond)
	entered, release := stall(t, p)
	src.emit("custom-behavior", r1)
	waitEntered(t, entered)
	seen := time.Now()
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	if !installed(ops, "10.1.9.0/24") {
		t.Fatal("a queued withdrawal removed its group before its delivery or the stale bound")
	}
	waitFor(t, "the stale bound", func() bool { return !installed(ops, "10.1.9.0/24") })
	if waited := time.Since(seen); waited < 300*time.Millisecond {
		t.Fatalf("removed after %v, before the stale bound", waited)
	}
	release()
	waitDelivered(t, m, "custom-behavior")
}

// An update that takes the path out of one context condemns the groups of
// that context only.
func TestSourcesContextChangeCondemnsThatContext(t *testing.T) {
	policy := &v1.CplaneInputPolicy{Version: 1, MaxBatchEvents: 1, Contexts: []*v1.CplaneInputContext{
		{Name: "all", Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{"65000:1", "65000:2"}}}},
		{Name: "vpn", Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{"65000:1"}}}},
	}}
	m, src, ops, p := sourcesManager(t, policy)
	r0 := vpnPath(t, "10.1.0.0/24", "fd00:2::1")
	src.emit("custom-behavior", r0)
	waitDelivered(t, m, "custom-behavior")
	h := sourceOf(t, r0)
	if err := putGroups(p.ops, vpnGroup("in-all", "all", "10.1.8.0/24", h), vpnGroup("in-vpn", "vpn", "10.1.9.0/24", h)); err != nil {
		t.Fatal(err)
	}
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.8.0/24", "10.1.9.0/24"}) {
		t.Fatalf("entries before the update: %v", got)
	}
	src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:2", false))
	waitDelivered(t, m, "custom-behavior")
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.8.0/24"}) {
		t.Fatalf("entries after the path left vpn: %v", got)
	}
}

// A declaration built before a withdrawal and committed after the demux
// saw it is accepted but not applied and not kept.
func TestSourcesDeclarationAfterWithdrawalIsNotApplied(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	r0, r1 := twoRoutes(t, m, src, ops, p)
	entered, release := stall(t, p)
	src.emit("custom-behavior", r1)
	waitEntered(t, entered)
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	if err := putGroups(p.ops, vpnGroup("late", "vpn", "10.1.7.0/24", sourceOf(t, r0))); err != nil {
		t.Fatalf("the commit was refused: %v", err)
	}
	if installed(ops, "10.1.7.0/24") {
		t.Fatal("a group naming a withdrawn source was applied")
	}
	p.ops.mu.Lock()
	kept := p.ops.groupDecl["late"] != nil
	p.ops.mu.Unlock()
	if kept {
		t.Fatal("a group naming a withdrawn source was kept")
	}
	release()
	waitDelivered(t, m, "custom-behavior")
	if installed(ops, "10.1.7.0/24") || installed(ops, "10.1.9.0/24") {
		t.Fatalf("entries after the withdrawal: %v", sortedV4(ops))
	}
}

// trackedOps is a plugin's ops with a source tracker, outside a manager.
func trackedOps(t *testing.T) (*PluginOps, *serviceFake, *sourceTracker) {
	t.Helper()
	p, f := compositionOps(t)
	tracker := newSourceTracker(p.policy, zap.NewNop())
	p.groups.sources = tracker
	return p, f, tracker
}

// pathKeyOf is a withdrawal of a path, and the path's handle.
func pathKeyOf(dest string) (*v1.PluginRoute, uint64) {
	r := &v1.PluginRoute{IsWithdraw: true, Peer: "192.0.2.1", BgpPath: &v1.PluginBGPPath{Codec: bgp.BGPPathCodec, Afi: 1, Safi: 128, RouteKey: []byte(dest)}}
	key, _ := inputSDKRoute(r).BGPKey()
	return r, sourceHandle(key)
}

func handPath(tracker *sourceTracker, dest string, seq uint64, contexts ...string) {
	r, _ := pathKeyOf(dest)
	key, _ := inputSDKRoute(r).BGPKey()
	tracker.hand(key, seq, contexts, "k", [32]byte{})
}

func withSources(g *v1.PluginGroupReplace, sources ...uint64) *v1.PluginGroupReplace {
	g.Sources = sources
	return g
}

// A group declared while its source was live, pending until a replay is
// published, is checked again when it is applied. A declaration naming a
// source that is not live does not confirm its key in the replay, so the
// complete declaration removes the old group of that key.
func TestSourcesPendingGroupRecheckedAtApply(t *testing.T) {
	p, f, tracker := trackedOps(t)
	_, h1 := pathKeyOf("one")
	w2, h2 := pathKeyOf("two")
	handPath(tracker, "one", 1, "mobile")
	handPath(tracker, "two", 2, "mobile")
	if err := putGroups(p, withSources(grp("a", [2]byte{1, 1}), h1), withSources(grp("b", [2]byte{2, 2}), h1)); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")

	p.beginInputReplay()
	tracker.beginReplay(3)
	handPath(tracker, "one", 4, "mobile")
	handPath(tracker, "two", 5, "mobile")
	// "a" is declared while "two" is live; "b" after its withdrawal was seen.
	if err := putGroups(p, withSources(grp("a", [2]byte{1, 5}), h2)); err != nil {
		t.Fatal(err)
	}
	tracker.see(w2, 6)
	if err := completeGroups(p, withSources(grp("b", [2]byte{2, 6}), h2)); err != nil {
		t.Fatalf("a commit naming a withdrawn source was refused: %v", err)
	}
	publishReplay(t, p)
	// "a" stays as it was: its new declaration is dropped at apply, after
	// confirming the key. "b" is removed by the complete declaration.
	wantOwned(t, p, f, "10.0.0.1/32/1")
	if n := p.PendingDeclarations(); n != 0 {
		t.Fatalf("pending after publication: %d", n)
	}
}

// A withdrawal seen after an apply checked a new group's source and before
// the group is indexed finds no group to condemn. The group is condemned as
// it is indexed instead, and removed.
func TestSourcesWithdrawalDuringApplyCondemnsTheGroup(t *testing.T) {
	p, f, tracker := trackedOps(t)
	sweeps := make(chan struct{}, 4)
	tracker.wake = func() { sweeps <- struct{}{} }
	w1, h1 := pathKeyOf("one")
	handPath(tracker, "one", 1, "mobile")
	f.mu.Lock()
	f.beforeCreate = func(string) { tracker.see(w1, 2) }
	f.mu.Unlock()
	if err := putGroups(p, withSources(grp("a", [2]byte{1, 1}), h1)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sweeps:
	default:
		t.Fatal("the group indexed after its source was withdrawn was not condemned")
	}
	p.sweepCondemned(false, false)
	wantOwned(t, p, f)
}

// A withdrawal and a new advertisement of the source, both seen after the
// apply checked the group and before it is indexed, leave the source live:
// the group, checked before the withdrawal, is condemned all the same.
func TestSourcesWithdrawAdvertiseDuringApplyCondemnsTheGroup(t *testing.T) {
	p, f, tracker := trackedOps(t)
	sweeps := make(chan struct{}, 4)
	tracker.wake = func() { sweeps <- struct{}{} }
	w1, h1 := pathKeyOf("one")
	handPath(tracker, "one", 1, "mobile")
	var once sync.Once
	f.mu.Lock()
	f.beforeCreate = func(string) {
		once.Do(func() {
			tracker.see(w1, 2)
			tracker.mu.Lock()
			tracker.paths[h1].seen.contexts = []string{"mobile"} // advertised again
			tracker.mu.Unlock()
		})
	}
	f.mu.Unlock()
	if err := putGroups(p, withSources(grp("a", [2]byte{1, 1}), h1)); err != nil {
		t.Fatal(err)
	}
	if !tracker.live([]uint64{h1}, "mobile") {
		t.Fatal("the source is not live again")
	}
	select {
	case <-sweeps:
	default:
		t.Fatal("the group checked before the withdrawal was not condemned")
	}
	p.sweepCondemned(false, false)
	wantOwned(t, p, f)
}

// blockingCore is a log sink whose writes wait until released.
type blockingCore struct {
	zapcore.LevelEnabler
	entered chan struct{}
	release chan struct{}
}

func (c *blockingCore) With([]zapcore.Field) zapcore.Core { return c }
func (c *blockingCore) Check(e zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	return ce.AddCore(e, c)
}
func (c *blockingCore) Write(zapcore.Entry, []zapcore.Field) error {
	c.entered <- struct{}{}
	<-c.release
	return nil
}
func (c *blockingCore) Sync() error { return nil }

// Saying that a removal failed does not hold the tracker's mutex, which the
// BGP watch goroutine takes for every event.
func TestSourcesRemovalFailureLogDoesNotHoldTheTracker(t *testing.T) {
	_, _, tracker := trackedOps(t)
	core := &blockingCore{LevelEnabler: zapcore.DebugLevel, entered: make(chan struct{}, 1), release: make(chan struct{})}
	tracker.logger = zap.New(core)
	defer close(core.release)
	go tracker.noteRemoval(time.Now(), 1, errors.New("map full"))
	<-core.entered
	w1, _ := pathKeyOf("one")
	seen := make(chan struct{})
	go func() {
		defer close(seen)
		tracker.see(w1, 1)
	}()
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		t.Fatal("see waited for the removal failure to be logged")
	}
}

// A handler that resolved the plugin before its replacement and reaches
// the tracker after the old generation was torn down records nothing there:
// it hands the event to the successor, which removes the group it took over.
func TestSourcesLateEventGoesToTheSuccessor(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p.input.sources.handle = func(k sdk.BGPPathKey) uint64 {
		once.Do(func() { close(entered); <-release })
		return sourceHandle(k)
	}
	emitted := make(chan struct{})
	go func() {
		defer close(emitted)
		src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	}()
	<-entered
	// The successor's replay cannot run, so no publication removes the group.
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	if err := m.Register(context.Background(), p.reg); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	next := m.plugins["custom-behavior"]
	m.mu.Unlock()
	if !installed(ops, "10.1.9.0/24") {
		t.Fatalf("the group was not handed over: %v", sortedV4(ops))
	}
	setStale(next, 100*time.Millisecond)
	close(release)
	<-emitted
	waitFor(t, "the successor removes the group", func() bool { return !installed(ops, "10.1.9.0/24") })
}

// A withdrawal and a new advertisement of the path, both seen before the
// worker hands either over: the withdrawal's condemnation stays, and the
// plugin's declaration after the advertisement puts the group back.
func TestSourcesWithdrawAdvertiseKeepsCondemnation(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if withdrawing(batch) {
			return nil, nil // the plugin hears the advertisement only
		}
		return call()
	})
	entered, release := stall(t, p)
	src.emit("custom-behavior", r1)
	waitEntered(t, entered)
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::5"))
	ops.takeWrites()
	release()
	waitDelivered(t, m, "custom-behavior")
	writes := ops.takeWrites()
	if !slices.Contains(writes, "delete v4 10.1.0.0/24") || !installed(ops, "10.1.0.0/24") {
		t.Fatalf("writes %v, entries %v: want the group removed, then declared again", writes, sortedV4(ops))
	}
	if installed(ops, "10.1.9.0/24") {
		t.Fatal("a group nobody declared again came back")
	}
}

// A condemned group whose removal fails stays condemned, counts as pending
// and is retried by the sweeper and before the next batch.
func TestSourcesFailedRemovalIsRetried(t *testing.T) {
	for _, retry := range []string{"sweeper", "before the next batch"} {
		t.Run(retry, func(t *testing.T) {
			m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
			_, r1 := twoRoutes(t, m, src, ops, p)
			ops.failDelete("10.1.9.0/24")
			src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
			waitDelivered(t, m, "custom-behavior")
			if !installed(ops, "10.1.9.0/24") {
				t.Fatal("the removal did not fail")
			}
			if st, _ := m.StatsFor("custom-behavior"); st.PendingDeclarations != 1 {
				t.Fatalf("pending with a failed removal: %d", st.PendingDeclarations)
			}
			ops.mu.Lock()
			ops.failDel = ""
			ops.mu.Unlock()
			failedAt := time.Now()
			if retry == "sweeper" {
				waitFor(t, "the retry", func() bool { return !installed(ops, "10.1.9.0/24") })
				if time.Since(failedAt) > 5*time.Second {
					t.Fatal("retried later than the first delay")
				}
			} else {
				src.emit("custom-behavior", r1)
				waitDelivered(t, m, "custom-behavior")
				if installed(ops, "10.1.9.0/24") {
					t.Fatal("not retried before the next batch")
				}
			}
			if st, _ := m.StatsFor("custom-behavior"); st.PendingDeclarations != 0 {
				t.Fatalf("pending after the retry: %d", st.PendingDeclarations)
			}
		})
	}
}

// An event without a path identity is not tracked; the worker fails the
// input when it reaches it. A path whose contexts cannot be computed is in
// none: the groups naming it are condemned and it is not live.
func TestSourcesEventWithoutIdentityIsNotTracked(t *testing.T) {
	policy, err := parseInputPolicy(customInputPolicy(1, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	tracker := newSourceTracker(policy, zap.NewNop())
	if tracker.see(&v1.PluginRoute{Family: "vpnv4"}, 1); len(tracker.paths) != 0 || tracker.report() {
		t.Fatalf("an event without identity: paths %d", len(tracker.paths))
	}

	r := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	key, _ := inputSDKRoute(r).BGPKey()
	h := sourceHandle(key)
	tracker.hand(key, 2, []string{"vpn"}, routeContextKey(r), routeDigest(r))
	tracker.name("g", &outputGroup{context: "vpn", sources: []uint64{h}}, true)
	if !tracker.live([]uint64{h}, "vpn") {
		t.Fatal("a handed path is not live")
	}
	broken := proto.Clone(r).(*v1.PluginRoute)
	broken.BgpPath.Attributes = [][]byte{{0xc0, 0x10, 0x03, 0x00, 0x02, 0x00}}
	tracker.see(broken, 3)
	if tracker.live([]uint64{h}, "vpn") {
		t.Fatal("a path whose contexts cannot be computed is live")
	}
	if due, _ := tracker.takeDue(time.Now(), true); len(due) != 1 || due[0].key != "g" {
		t.Fatalf("condemned %v", due)
	}
}

// Two paths with one handle: the handle is never live, the groups naming
// it are condemned, and it is said once.
func TestSourceTrackerCollisionIsNeverLive(t *testing.T) {
	policy, err := parseInputPolicy(customInputPolicy(1, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	tracker := newSourceTracker(policy, zap.NewNop())
	core, logs := observer.New(zapcore.ErrorLevel)
	tracker.logger = zap.New(core)
	tracker.handle = func(sdk.BGPPathKey) uint64 { return 7 }
	tracker.beginReplay(1)
	a := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	b := EncodeRouteEvent(vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	ka, _ := inputSDKRoute(a).BGPKey()
	kb, _ := inputSDKRoute(b).BGPKey()
	tracker.hand(ka, 2, []string{"vpn"}, routeContextKey(a), routeDigest(a))
	tracker.name("g", &outputGroup{context: "vpn", sources: []uint64{7}}, true)
	if !tracker.live([]uint64{7}, "vpn") {
		t.Fatal("the first path is not live")
	}
	tracker.see(b, 3)
	tracker.hand(kb, 3, []string{"vpn"}, routeContextKey(b), routeDigest(b))
	tracker.see(a, 4)
	if tracker.live([]uint64{7}, "vpn") {
		t.Fatal("a handle two paths share is live")
	}
	if due, _ := tracker.takeDue(time.Now(), true); len(due) == 0 || due[0].key != "g" {
		t.Fatalf("condemned %v", due)
	}
	// Said by the sweeper, not on the BGP watch goroutine.
	if n := logs.Len(); n != 0 {
		t.Fatalf("see logged %d times", n)
	}
	tracker.report()
	tracker.report()
	if n := logs.FilterMessageSnippet("share one source handle").Len(); n != 1 {
		t.Fatalf("said %d times", n)
	}
}

// A group's stamp is read with its check: a group checked after a
// condemnation, its source live again, outlives that condemnation.
func TestSourcesStampIsReadWithTheCheck(t *testing.T) {
	p, f, tracker := trackedOps(t)
	w1, h1 := pathKeyOf("one")
	handPath(tracker, "one", 1, "mobile")
	if err := putGroups(p, withSources(grp("a", [2]byte{1, 1}), h1)); err != nil {
		t.Fatal(err)
	}
	tracker.see(w1, 2)
	// Advertised again in the context before either event is handed over.
	tracker.mu.Lock()
	tracker.paths[h1].seen.contexts = []string{"mobile"}
	condemnedAt := tracker.condemned[0].gen
	tracker.mu.Unlock()
	ok, gen := tracker.declarable(withSources(grp("a", [2]byte{1, 2}), h1))
	if !ok || gen < condemnedAt {
		t.Fatalf("checked after the condemnation: ok %t, stamp %d, condemned at %d", ok, gen, condemnedAt)
	}
	if err := putGroups(p, withSources(grp("a", [2]byte{1, 2}), h1)); err != nil {
		t.Fatal(err)
	}
	p.sweepCondemned(true, false)
	wantOwned(t, p, f, "10.0.0.1/32/2")
}

// Over its bound the tracker loses the plugin's input, and no source is
// live until the next replay starts.
func TestSourceTrackerOverBoundLosesInput(t *testing.T) {
	m, src, _, p := sourcesManager(t, customInputPolicy(1, 1))
	if want := sourcePathsPerMaxPath*1 + sourcePathsInFlight; p.input.sources.limit != want {
		t.Fatalf("bound %d, want %d", p.input.sources.limit, want)
	}
	// A bound the queue can reach without dropping.
	p.input.sources.mu.Lock()
	p.input.sources.limit = sourcePathsPerMaxPath
	p.input.sources.mu.Unlock()
	entered, release := stall(t, p)
	inGrant := func(i int) bgp.RouteEvent {
		return customInputRoute(t, "10.2."+string(rune('0'+i))+".0/24", "fd00:2::1", "65000:1", false)
	}
	src.emit("custom-behavior", inGrant(0))
	waitEntered(t, entered)
	// Paths 0 to sourcePathsPerMaxPath-1 fill the bound exactly. The
	// sweeper reports a loss, so it has to be idle before each check.
	for i := 1; i < sourcePathsPerMaxPath; i++ {
		src.emit("custom-behavior", inGrant(i))
		p.input.sweeper.waitIdle()
		if _, fault, _ := p.ops.InputState(); fault != "" {
			t.Fatalf("input lost at %d paths", i+1)
		}
	}
	// The path over the bound: the BGP watch goroutine does not wait for
	// the plugin's ops, and the loss is reported by the sweeper.
	p.ops.mu.Lock()
	emitted := make(chan struct{})
	go func() {
		defer close(emitted)
		src.emit("custom-behavior", inGrant(sourcePathsPerMaxPath))
	}()
	select {
	case <-emitted:
	case <-time.After(5 * time.Second):
		p.ops.mu.Unlock()
		<-emitted
		t.Fatal("the event over the bound waited for the plugin's ops")
	}
	p.ops.mu.Unlock()
	waitFor(t, "the input lost over the bound", func() bool {
		_, fault, _ := p.ops.InputState()
		return strings.Contains(fault, "lost input")
	})
	if p.input.sources.live(nil, "vpn") {
		t.Fatal("a tracker over its bound reports sources live")
	}
	release()
	waitDelivered(t, m, "custom-behavior")
	if ready, fault, _ := p.ops.InputState(); !ready || fault != "" {
		t.Fatalf("after the replay: ready %t fault %q", ready, fault)
	}
}

// A replay that does not show a group's source removes the group at its
// publication, though the plugin did not state its declaration complete.
func TestSourcesReplayRemovesGroupsOfUnshownSources(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		for _, ev := range batch.Events {
			if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY {
				return nil, nil // never declares at the end, never states it
			}
		}
		return call()
	})
	src.setRib(vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	m.snapshot(p)
	waitDelivered(t, m, "custom-behavior")
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.1.0/24"}) {
		t.Fatalf("entries after a replay without the first route: %v", got)
	}
}

// When a worker stops, every condemnation is acted on before its groups
// can pass to a successor.
func TestSourcesHandoffRemovesCondemnedGroups(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	setStale(p, time.Hour)
	// A withdrawal the stopped worker never delivers.
	w := EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24"))
	p.input.sources.see(w, m.seq.Add(1))
	p.input.sweeper.close()
	p.ops.settleCondemned()
	if installed(ops, "10.1.0.0/24") || installed(ops, "10.1.9.0/24") || !installed(ops, "10.1.1.0/24") {
		t.Fatalf("entries after the worker stopped: %v", sortedV4(ops))
	}
	if !p.ops.inputHandoffClean() {
		t.Fatal("a successful removal left the handoff unclean")
	}

	// Through a replacement whose own replay cannot run: what the old
	// generation was told is all that removes the groups.
	m2, src2, ops2, p2 := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m2, src2, ops2, p2)
	entered, gate := make(chan struct{}), make(chan struct{})
	var once sync.Once
	script(t, p2, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) {
		once.Do(func() { close(entered); <-gate })
		return nil, nil
	})
	src2.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	waitEntered(t, entered)
	src2.mu.Lock()
	src2.snapshotErr = errors.New("no rib")
	src2.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- m2.Register(context.Background(), p2.reg) }()
	waitFor(t, "the successor to be installed", func() bool {
		m2.mu.Lock()
		defer m2.mu.Unlock()
		return m2.plugins["custom-behavior"] != p2
	})
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := sortedV4(ops2); !slices.Equal(got, []string{"10.1.1.0/24"}) {
		t.Fatalf("entries handed to the successor: %v", got)
	}
	src2.mu.Lock()
	src2.snapshotErr = nil
	src2.mu.Unlock()

	// A removal that still fails leaves the handoff unclean.
	m3, src3, ops3, p3 := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m3, src3, ops3, p3)
	ops3.failDelete("10.1.9.0/24")
	p3.input.sources.see(EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24")), m3.seq.Add(1))
	p3.input.sweeper.close()
	p3.ops.settleCondemned()
	if p3.ops.inputHandoffClean() {
		t.Fatal("a failed removal left the handoff clean")
	}
}

// A replacement whose first event for a source, before it adopts the
// groups, is a withdrawal and whose next is a new advertisement: it holds
// the path its predecessor knew, so the inherited group naming the source
// is condemned and removed, though its registration replay fails, and the
// group of a source no event touched stays.
func TestSourcesHandoffWithdrawAdvertiseBeforeAdoption(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	entered, release := stall(t, p)
	src.emit("custom-behavior", r1)
	waitEntered(t, entered)
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- m.Register(context.Background(), p.reg) }()
	// The old worker is inside a call, so teardown, and the adoption after
	// it, wait while the successor already receives the events.
	waitFor(t, "the successor to be installed", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.plugins["custom-behavior"] != p
	})
	src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the inherited group of a withdrawn source to go", func() bool { return !installed(ops, "10.1.9.0/24") })
	if !installed(ops, "10.1.1.0/24") {
		t.Fatalf("an inherited group of an untouched source went: %v", sortedV4(ops))
	}
}

// After the adoption, the replacement's first event for a source is an
// advertisement in the same context: the source is still live there, so
// the inherited group naming it stays.
func TestSourcesHandoffSameContextAdvertisementKeepsTheGroup(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	if err := m.Register(context.Background(), p.reg); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	next := m.plugins["custom-behavior"]
	m.mu.Unlock()
	src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::7"))
	waitDelivered(t, m, "custom-behavior")
	next.ops.sweepCondemned(true, true)
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
		t.Fatalf("entries after a same-context advertisement: %v", got)
	}
}

// A group the old generation checked before the registry switched and
// indexed after it is judged by the successor: a withdrawal and a new
// advertisement the successor saw in between condemn it at the adoption,
// and a group of a source no event touched stays.
func TestSourcesHandoffCondemnsAGroupCheckedBeforeTheSwap(t *testing.T) {
	_, _, old := trackedOps(t)
	_, _, next := trackedOps(t)
	w1, h1 := pathKeyOf("one")
	_, h2 := pathKeyOf("two")
	handPath(old, "one", 1, "mobile")
	handPath(old, "two", 2, "mobile")
	ok, gen := old.declarable(withSources(grp("a", [2]byte{1, 1}), h1))
	if !ok {
		t.Fatal("the source is not live before the swap")
	}
	a := &outputGroup{context: "mobile", sources: []uint64{h1}, gen: gen}
	b := &outputGroup{context: "mobile", sources: []uint64{h2}, gen: gen}
	old.handOver(next)
	next.see(w1, 3)
	handPath(next, "one", 3)
	handPath(next, "one", 4, "mobile") // advertised again and handed
	old.name("a", a, true)
	if len(old.condemned) != 0 {
		t.Fatal("the closed tracker condemned a group")
	}
	next.adopt(map[string]*outputGroup{"a": a, "b": b})
	var keys []string
	for _, c := range next.condemned {
		keys = append(keys, c.key)
	}
	if !slices.Equal(keys, []string{"a"}) {
		t.Fatalf("condemned at the adoption: %v", keys)
	}
}

// A handoff while a replay is unpublished changes nothing about which groups
// go: wherever it lands among the events, the groups condemned are those of a
// plugin that is not replaced. Path "one" was handed in contexts x and y, with
// a group in each, and "two" in x.
func TestSourcesHandoffDuringAReplay(t *testing.T) {
	w1, h1 := pathKeyOf("one")
	_, h2 := pathKeyOf("two")
	type step = func(tr *sourceTracker)
	start := func(seq uint64) step {
		return func(tr *sourceTracker) { tr.beginReplay(seq) }
	}
	show := func(name string, seq uint64, contexts ...string) step {
		return func(tr *sourceTracker) { handPath(tr, name, seq, contexts...) }
	}
	withdraw := func(tr *sourceTracker) { tr.see(w1, 20) }
	for _, tc := range []struct {
		name    string
		steps   []step // after the first replay's start
		publish bool   // after the steps
		want    []string
	}{
		{name: "nothing shown"},
		{name: "a second replay", steps: []step{start(11)}},
		{name: "shown again", steps: []step{show("one", 11, "x", "y")}},
		{name: "shown by a replay that failed", steps: []step{show("one", 11, "x", "y"), start(12)}},
		{name: "shown out of y", steps: []step{show("one", 11, "x")}},
		{name: "withdrawn", steps: []step{withdraw}, want: []string{"one-x", "one-y"}},
		{name: "withdrawn and handed", steps: []step{withdraw, show("one", 20)}, want: []string{"one-x", "one-y"}},
		{name: "withdrawn and back", steps: []step{withdraw, show("one", 20), show("one", 21, "x", "y")}, want: []string{"one-x", "one-y"}},
		{name: "withdrawn after it was shown", steps: []step{show("one", 11, "x", "y"), withdraw}, want: []string{"one-x", "one-y"}},
		{
			name:    "published with y and two missing",
			steps:   []step{show("one", 11, "x", "y"), start(12), show("one", 13, "x")},
			publish: true,
			want:    []string{"one-y", "two-x"},
		},
		{name: "published with all", steps: []step{show("one", 11, "x", "y"), show("two", 12, "x")}, publish: true},
	} {
		// The registry switches before step swap (never at -1), and the
		// groups arrive wait steps later: a successor sees the steps between
		// without them. It has them before it publishes.
		for swap := -1; swap <= len(tc.steps); swap++ {
			for wait := range 3 {
				t.Run(fmt.Sprintf("%s/swap=%d/wait=%d", tc.name, swap, wait), func(t *testing.T) {
					_, _, tr := trackedOps(t)
					all := []*sourceTracker{tr}
					handPath(tr, "one", 1, "x", "y")
					handPath(tr, "two", 2, "x")
					groups := map[string]*outputGroup{
						"one-x": {context: "x", sources: []uint64{h1}, gen: tr.gen},
						"one-y": {context: "y", sources: []uint64{h1}, gen: tr.gen},
						"two-x": {context: "x", sources: []uint64{h2}, gen: tr.gen},
					}
					for key, g := range groups {
						tr.name(key, g, true)
					}
					tr.gen++ // a path made from here on is newer than the groups
					tr.beginReplay(3)
					for i := range len(tc.steps) + 1 {
						if i == swap {
							_, _, next := trackedOps(t)
							tr.handOver(next)
							tr, all = next, append(all, next)
						}
						if swap >= 0 && i == min(swap+wait, len(tc.steps)) {
							tr.adopt(groups)
						}
						if i < len(tc.steps) {
							tc.steps[i](tr)
						}
					}
					if tc.publish {
						unshown, gen, _ := tr.published(groups)
						for _, key := range unshown {
							tr.condemned = append(tr.condemned, condemnation{key: key, gen: gen})
						}
					}
					condemned := map[string]bool{}
					for _, tr := range all {
						for _, c := range tr.condemned {
							if groups[c.key].gen < c.gen {
								condemned[c.key] = true
							}
						}
					}
					if got := slices.Sorted(maps.Keys(condemned)); !slices.Equal(got, tc.want) {
						t.Fatalf("condemned: %v, want %v", got, tc.want)
					}
				})
			}
		}
	}
}

// A successor that sees another path under a source's handle before the
// groups arrive, with a replay unpublished, removes the groups naming it.
func TestSourcesCollisionBeforeTheGroupsArrive(t *testing.T) {
	parsed, err := parseInputPolicy(customInputPolicy(1, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	old, next := newSourceTracker(parsed, zap.NewNop()), newSourceTracker(parsed, zap.NewNop())
	for _, tr := range []*sourceTracker{old, next} {
		tr.handle = func(sdk.BGPPathKey) uint64 { return 1 }
	}
	g := &outputGroup{context: "vpn", sources: []uint64{1}}
	old.name("g", g, true)
	old.beginReplay(3)
	handPath(old, "one", 4, "vpn")
	old.handOver(next)
	next.see(EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false)), 5)
	if path := next.paths[1]; !path.collided || !slices.Contains(path.seen.contexts, "vpn") {
		t.Fatalf("not a collision in the group's context: %+v", path)
	}
	next.adopt(map[string]*outputGroup{"g": g})
	if len(next.condemned) != 1 {
		t.Fatalf("condemned: %v", next.condemned)
	}
}

// An event a successor sees before the groups arrive, with a replay
// unpublished, or an input loss it notes then, removes them as it would with
// no handoff: an event when it is delivered or dropped, and not when a newer
// event supersedes it before its drop; a loss at once under REMOVE and at
// T_stale under KEEP, also when the path's record is gone by the adoption.
// A successor that does not take the groups over keeps nothing of it.
func TestSourcesEventBeforeTheGroupsArriveFollowsItsDelivery(t *testing.T) {
	adv := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
	changed := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::2", "65000:1", false))
	wd := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", true))
	key, _ := inputSDKRoute(adv).BGPKey()
	deliver := func(tr *sourceTracker, r *v1.PluginRoute, seq uint64, contexts ...string) {
		tr.hand(key, seq, contexts, routeContextKey(r), routeDigest(r))
		tr.delivered()
	}
	type step = func(tr *sourceTracker)
	see := func(r *v1.PluginRoute, seq uint64) step { return func(tr *sourceTracker) { tr.see(r, seq) } }
	drop := func(r *v1.PluginRoute, seq uint64) step { return func(tr *sourceTracker) { tr.dropped(r, seq) } }
	hand := func(r *v1.PluginRoute, seq uint64, contexts ...string) step {
		return func(tr *sourceTracker) { deliver(tr, r, seq, contexts...) }
	}
	// effect is what becomes of the group: removed now, or once a pending
	// event is delivered, or at T_stale for a loss.
	effect := func(tr *sourceTracker, g *outputGroup) []string {
		set := map[string]bool{}
		for _, c := range append(slices.Clone(tr.condemned), slices.Collect(maps.Values(tr.lossCondemned))...) {
			switch {
			case c.key != "g" || c.gen <= g.gen:
			case c.due:
				return []string{"removed"}
			case c.loss:
				set["at T_stale"] = true
			default:
				set["at delivery"] = true
			}
		}
		return slices.Sorted(maps.Keys(set))
	}
	for _, policy := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		spec := customInputPolicy(1, 0)
		spec.OnInputLoss = policy
		parsed, err := parseInputPolicy(spec, []bgp.Family{bgp.FamilyVPNv4})
		if err != nil {
			t.Fatal(err)
		}
		loss := map[bool]string{false: "at T_stale", true: "removed"}[parsed.removeOnLoss]
		for _, tc := range []struct {
			name          string
			before, after []step // before and after the groups arrive
			want          []string
		}{
			{name: "superseded withdrawal dropped", before: []step{see(wd, 5), see(adv, 6), drop(wd, 5), hand(adv, 6, "vpn")}},
			{name: "withdrawal delivered", before: []step{see(wd, 5), hand(wd, 5)}, want: []string{"removed"}},
			{name: "withdrawal queued", before: []step{see(wd, 5)}, want: []string{"at delivery"}},
			{name: "withdrawal delivered after", before: []step{see(wd, 5)}, after: []step{hand(wd, 5)}, want: []string{"removed"}},
			{name: "change dropped", before: []step{see(changed, 5), drop(changed, 5)}, want: []string{loss}},
			{
				name:   "change dropped, withdrawal queued",
				before: []step{see(changed, 5), drop(changed, 5), see(wd, 6)},
				want:   map[bool][]string{false: {"at T_stale", "at delivery"}, true: {"removed"}}[parsed.removeOnLoss],
			},
			{
				// Handing the withdrawal forgets the path, and its loss.
				name:   "change dropped, withdrawal in the guest",
				before: []step{see(changed, 5), drop(changed, 5), see(wd, 6), func(tr *sourceTracker) { tr.hand(key, 6, nil, routeContextKey(wd), routeDigest(wd)) }},
				want:   map[bool][]string{false: {"at T_stale", "at delivery"}, true: {"removed"}}[parsed.removeOnLoss],
			},
			{name: "change dropped, then withdrawn", before: []step{see(changed, 5), drop(changed, 5), see(wd, 6), hand(wd, 6)}, want: []string{"removed"}},
		} {
			for _, handoff := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/handoff=%t", policy, tc.name, handoff), func(t *testing.T) {
					tr := newSourceTracker(parsed, zap.NewNop())
					g := &outputGroup{context: "vpn", sources: []uint64{tr.handle(key)}}
					deliver(tr, adv, 1, "vpn")
					g.gen = tr.gen
					tr.name("g", g, true)
					tr.beginReplay(3)
					deliver(tr, adv, 4, "vpn")
					if handoff {
						next := newSourceTracker(parsed, zap.NewNop())
						tr.handOver(next)
						tr = next
					}
					for _, s := range tc.before {
						s(tr)
					}
					if handoff {
						tr.adopt(map[string]*outputGroup{"g": g})
					}
					for _, s := range tc.after {
						s(tr)
					}
					if got := effect(tr, g); !slices.Equal(got, tc.want) {
						t.Fatalf("the group is %v, want %v", got, tc.want)
					}
					if handoff && (tr.inherited != nil || tr.takenOut != nil) {
						t.Fatalf("the adoption left %v and %v", tr.inherited, tr.takenOut)
					}
				})
			}
		}
	}
	parsed, err := parseInputPolicy(customInputPolicy(1, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	handedOver := func() *sourceTracker {
		old, next := newSourceTracker(parsed, zap.NewNop()), newSourceTracker(parsed, zap.NewNop())
		deliver(old, adv, 1, "vpn")
		for _, name := range []string{"g", "h"} {
			old.name(name, &outputGroup{context: "vpn", sources: []uint64{old.handle(key)}}, true)
		}
		old.beginReplay(3)
		old.handOver(next)
		return next
	}
	records := func(tr *sourceTracker) (n int) {
		for _, kept := range tr.takenOut {
			n += len(kept)
		}
		return n
	}
	t.Run("bounded", func(t *testing.T) {
		next := handedOver()
		for i := range uint64(8) {
			next.see(wd, 10+2*i)
			deliver(next, wd, 10+2*i)
			next.see(adv, 11+2*i)
			deliver(next, adv, 11+2*i, "vpn")
			next.see(changed, 30+i)
			next.dropped(changed, 30+i)
		}
		if n := records(next); n != 2 {
			t.Fatalf("kept %d records for two groups: %v", n, next.takenOut)
		}
	})
	t.Run("refused", func(t *testing.T) {
		// An event the worker refuses (max_paths) is neither delivered nor
		// dropped. It fails the input strictly, and the cleanup that owes
		// removes every group the successor takes over.
		next := handedOver()
		p, _ := compositionOps(t)
		p.groups.sources = next
		for i := range uint64(8) {
			next.see(wd, 10+i)
		}
		if n := records(next); n != 16 {
			t.Fatalf("kept %d records for 8 events in flight and two groups", n)
		}
		if err := p.failInput("input: max_paths exceeded"); err != nil {
			t.Fatal(err)
		}
		for i := range uint64(8) {
			next.see(wd, 20+i)
		}
		if next.inherited != nil || next.takenOut != nil {
			t.Fatalf("kept %v and %v after a strict failure", next.inherited, next.takenOut)
		}
	})
	t.Run("not taken over", func(t *testing.T) {
		next := handedOver()
		next.see(wd, 5)
		next.adopt(nil)
		if next.inherited != nil || next.takenOut != nil || len(next.condemned) != 0 {
			t.Fatalf("kept %v, %v and %v", next.inherited, next.takenOut, next.condemned)
		}
	})
}

// What the predecessor's worker hands, or a replay it begins, after the
// registry switched, from a delivery it took before, cannot be ordered
// against what the successor recorded since. It removes no less than the
// same events with no handoff: until the successor begins its own replay, a
// drop of a path's newest event is a loss, also an equal drop recorded
// before it. Its record is left as it is, so it does not bring back a path
// the successor forgot.
func TestSourcesLateHandCountsForTheSuccessor(t *testing.T) {
	adv := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
	changed := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::2", "65000:1", false))
	wd := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", true))
	key, _ := inputSDKRoute(adv).BGPKey()
	deliver := func(tr *sourceTracker, r *v1.PluginRoute, seq uint64, contexts ...string) {
		tr.hand(key, seq, contexts, routeContextKey(r), routeDigest(r))
		tr.delivered()
	}
	// A step runs on the successor, or with late on the predecessor; with
	// no handoff both are the one tracker.
	type step struct {
		late bool
		do   func(tr *sourceTracker)
	}
	see := func(r *v1.PluginRoute, seq uint64) step {
		return step{do: func(tr *sourceTracker) { tr.see(r, seq) }}
	}
	drop := func(r *v1.PluginRoute, seq uint64) step {
		return step{do: func(tr *sourceTracker) { tr.dropped(r, seq) }}
	}
	hand := func(r *v1.PluginRoute, seq uint64, contexts ...string) step {
		return step{do: func(tr *sourceTracker) { deliver(tr, r, seq, contexts...) }}
	}
	replay := func(seq uint64) step { return step{do: func(tr *sourceTracker) { tr.beginReplay(seq) }} }
	late := func(s step) step {
		s.late = true
		return s
	}
	for _, policy := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		spec := customInputPolicy(1, 0)
		spec.OnInputLoss = policy
		parsed, err := parseInputPolicy(spec, []bgp.Family{bgp.FamilyVPNv4})
		if err != nil {
			t.Fatal(err)
		}
		loss := map[bool]string{false: "at T_stale", true: "removed"}[parsed.removeOnLoss]
		for _, tc := range []struct {
			name      string
			published bool   // the predecessor's replay, before the switch
			before    []step // on the predecessor, before the switch
			steps     []step // after the switch
			alone     []step // the steps with no handoff, when steps cannot be its order
			publish   bool   // the steps' replay, after them
			want      []string
			handoff   []string // what a handoff does instead of want, when it cannot tell
			forgotten bool     // no record of the path is left
		}{
			// One tracker knows that the group was declared from adv.
			{name: "the old value dropped after", steps: []step{late(hand(changed, 5, "vpn")), see(adv, 6), drop(adv, 6)}, handoff: []string{loss}},
			{name: "the old value dropped before", steps: []step{see(adv, 6), drop(adv, 6), late(hand(changed, 5, "vpn"))}, handoff: []string{loss}},
			// The group still says the old value, and the drop puts off the replay that changes it.
			{name: "the change dropped after", steps: []step{late(hand(changed, 5, "vpn")), see(changed, 6), drop(changed, 6)}, want: []string{loss}},
			{
				// A replay holds the live change back until after its own copy.
				name:    "held behind a replay copy",
				before:  []step{hand(adv, 6, "vpn")},
				steps:   []step{late(hand(changed, 5, "vpn")), see(adv, 7), drop(adv, 7)},
				handoff: []string{loss},
			},
			{
				name:    "a newer value handed first",
				steps:   []step{see(adv, 6), hand(adv, 6, "vpn"), late(hand(changed, 5, "vpn")), see(adv, 7), drop(adv, 7)},
				alone:   []step{hand(changed, 5, "vpn"), see(adv, 6), hand(adv, 6, "vpn"), see(adv, 7), drop(adv, 7)},
				handoff: []string{loss},
			},
			{
				name:  "an equal drop after the successor's replay",
				steps: []step{late(hand(changed, 5, "vpn")), replay(6), see(adv, 7), hand(adv, 7, "vpn"), see(adv, 8), drop(adv, 8)},
			},
			{
				name:    "a replay begun after",
				steps:   []step{replay(6), late(hand(changed, 5, "vpn"))},
				alone:   []step{hand(changed, 5, "vpn"), replay(6)},
				publish: true,
				want:    []string{"unshown"},
			},
			{
				name:      "withdrawn and handed by the successor first",
				steps:     []step{see(wd, 6), hand(wd, 6), late(hand(changed, 5, "vpn"))},
				alone:     []step{hand(changed, 5, "vpn"), see(wd, 6), hand(wd, 6)},
				want:      []string{"removed"},
				forgotten: true,
			},
			{
				// The old instance starts another replay after the switch
				// and shows the path out of the group's context.
				name:      "a replay the old instance begins late",
				published: true,
				steps:     []step{late(replay(6)), late(hand(adv, 7))},
			},
			{
				name:    "an equal drop after a replay the old instance begins late",
				steps:   []step{late(replay(6)), see(adv, 7), drop(adv, 7)},
				handoff: []string{loss},
			},
		} {
			for _, handoff := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/handoff=%t", policy, tc.name, handoff), func(t *testing.T) {
					tr := newSourceTracker(parsed, zap.NewNop())
					g := &outputGroup{context: "vpn", sources: []uint64{tr.handle(key)}}
					groups := map[string]*outputGroup{"g": g}
					deliver(tr, adv, 1, "vpn")
					g.gen = tr.gen
					tr.name("g", g, true)
					tr.beginReplay(3)
					deliver(tr, adv, 4, "vpn")
					if tc.published {
						if unshown, _, _ := tr.published(groups); len(unshown) != 0 {
							t.Fatalf("unshown: %v", unshown)
						}
					}
					tr.see(changed, 5)
					for _, s := range tc.before {
						s.do(tr)
					}
					old, steps, want := tr, tc.steps, tc.want
					if handoff {
						tr = newSourceTracker(parsed, zap.NewNop())
						old.handOver(tr)
						if tc.handoff != nil {
							want = tc.handoff
						}
					} else if tc.alone != nil {
						steps = tc.alone
					}
					for _, s := range steps {
						if s.late {
							s.do(old)
						} else {
							s.do(tr)
						}
					}
					if handoff {
						tr.adopt(groups)
					}
					set := map[string]bool{}
					for _, c := range append(slices.Clone(tr.condemned), slices.Collect(maps.Values(tr.lossCondemned))...) {
						switch {
						case c.key != "g" || c.gen <= g.gen:
						case c.due:
							set["removed"] = true
						case c.loss:
							set["at T_stale"] = true
						default:
							set["at delivery"] = true
						}
					}
					if unshown, _, _ := tr.published(groups); tc.publish && len(unshown) != 0 {
						set["unshown"] = true
					}
					if got := slices.Sorted(maps.Keys(set)); !slices.Equal(got, want) {
						t.Fatalf("the group is %v, want %v", got, want)
					}
					if _, kept := tr.paths[tr.handle(key)]; tc.forgotten && kept {
						t.Fatal("the path's record came back")
					}
				})
			}
		}
	}
}

// A late hand from the first of two replacements in a row reaches the last
// successor, before or after the second switch, and a drop there is a loss
// (at T_stale under KEEP). Register stops the old worker before the next
// registration, so the tracker is checked on its own for the latter.
func TestSourcesLateHandAcrossTwoReplacements(t *testing.T) {
	adv := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
	changed := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::2", "65000:1", false))
	key, _ := inputSDKRoute(adv).BGPKey()
	parsed, err := parseInputPolicy(customInputPolicy(1, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	for _, afterSecond := range []bool{false, true} {
		t.Run(fmt.Sprintf("after the second switch=%t", afterSecond), func(t *testing.T) {
			first, second, last := newSourceTracker(parsed, zap.NewNop()), newSourceTracker(parsed, zap.NewNop()), newSourceTracker(parsed, zap.NewNop())
			g := &outputGroup{context: "vpn", sources: []uint64{first.handle(key)}}
			first.hand(key, 1, []string{"vpn"}, routeContextKey(adv), routeDigest(adv))
			first.name("g", g, true)
			first.beginReplay(3)
			first.hand(key, 4, []string{"vpn"}, routeContextKey(adv), routeDigest(adv))
			first.see(changed, 5)
			first.handOver(second)
			lateHand := func() { first.hand(key, 5, []string{"vpn"}, routeContextKey(changed), routeDigest(changed)) }
			if !afterSecond {
				lateHand()
			}
			second.handOver(last)
			if afterSecond {
				lateHand()
			}
			last.see(adv, 6)
			last.dropped(adv, 6)
			last.adopt(map[string]*outputGroup{"g": g})
			if c, ok := last.lossCondemned["g"]; !ok || !c.loss || c.gen <= g.gen {
				t.Fatalf("the drop was no loss: %+v", last.lossCondemned)
			}
		})
	}
}

// A published replay that took one path out of a context leaves the groups
// of the paths it showed unchanged to a later successor.
func TestSourcesReplayLeavesOtherPathsGenerations(t *testing.T) {
	_, _, old := trackedOps(t)
	_, _, next := trackedOps(t)
	_, h1 := pathKeyOf("one")
	_, h2 := pathKeyOf("two")
	handPath(old, "one", 1, "x", "y")
	handPath(old, "two", 2, "x")
	gone := &outputGroup{context: "y", sources: []uint64{h1}, gen: old.gen}
	kept := map[string]*outputGroup{
		"one-x": {context: "x", sources: []uint64{h1}, gen: old.gen},
		"two-x": {context: "x", sources: []uint64{h2}, gen: old.gen},
	}
	old.name("one-y", gone, true)
	for key, g := range kept {
		old.name(key, g, true)
	}
	old.gen++ // other paths changed since the groups were declared
	old.beginReplay(3)
	handPath(old, "one", 4, "x")
	handPath(old, "two", 5, "x")
	unshown, _, _ := old.published(map[string]*outputGroup{"one-y": gone, "one-x": kept["one-x"], "two-x": kept["two-x"]})
	if !slices.Equal(unshown, []string{"one-y"}) {
		t.Fatalf("unshown at the publication: %v", unshown)
	}
	old.name("one-y", gone, false)
	old.handOver(next)
	next.adopt(kept)
	if len(old.condemned)+len(next.condemned) != 0 {
		t.Fatalf("condemned: %v and %v", old.condemned, next.condemned)
	}
}

// An event that takes a path out of one context leaves the group of another
// to a successor, whether it was seen before the handoff or after, and with
// or without a replay open.
func TestSourcesLeavingOneContextKeepsTheOther(t *testing.T) {
	policy := customInputPolicy(1, 0)
	policy.Contexts = append(policy.Contexts, &v1.CplaneInputContext{Name: "other", Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{"65000:2"}}}})
	parsed, err := parseInputPolicy(policy, []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	// The event leaves the path in "other" alone.
	r := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:2", false))
	key, _ := inputSDKRoute(r).BGPKey()
	h := sourceHandle(key)
	for _, replay := range []bool{false, true} {
		for _, before := range []bool{false, true} {
			t.Run(fmt.Sprintf("replay=%t/before=%t", replay, before), func(t *testing.T) {
				old, next := newSourceTracker(parsed, zap.NewNop()), newSourceTracker(parsed, zap.NewNop())
				old.hand(key, 1, []string{"other", "vpn"}, "k", [32]byte{})
				groups := map[string]*outputGroup{}
				for _, ctx := range []string{"other", "vpn"} {
					groups[ctx] = &outputGroup{context: ctx, sources: []uint64{h}}
					old.name(ctx, groups[ctx], true)
				}
				if replay {
					old.beginReplay(3)
				}
				if before {
					old.see(r, 4)
				}
				old.handOver(next)
				if !before {
					next.see(r, 4)
				}
				next.adopt(groups)
				condemned := map[string]bool{}
				for _, c := range slices.Concat(old.condemned, next.condemned) {
					condemned[c.key] = true
				}
				if condemned["other"] || !condemned["vpn"] {
					t.Fatalf("condemned: %v, want vpn alone", condemned)
				}
			})
		}
	}
}

// Replacements whose replays keep failing after showing another path each
// time do not grow what the tracker holds.
func TestSourcesFailedReplaysDoNotAccumulatePaths(t *testing.T) {
	_, _, tracker := trackedOps(t)
	_, h := pathKeyOf("one")
	handPath(tracker, "one", 1, "x")
	g := &outputGroup{context: "x", sources: []uint64{h}}
	tracker.name("g", g, true)
	for i := range 20 {
		tracker.beginReplay(uint64(10 * (i + 1)))
		handPath(tracker, fmt.Sprint("other", i), uint64(10*(i+1)+1), "x")
		_, _, next := trackedOps(t)
		tracker.handOver(next)
		next.adopt(map[string]*outputGroup{"g": g})
		if len(next.condemned) != 0 || len(next.paths) > 2 {
			t.Fatalf("after replacement %d: condemned %v, %d paths", i+1, next.condemned, len(next.paths))
		}
		tracker = next
	}
}

// A replacement that swaps the registry while a replay is being published
// leaves the groups either judged by that replay or to the successor: none
// of a source the replay showed is removed. The swap lands inside the
// publication by chance, so it is tried several times.
func TestSourcesSwapDuringAPublicationKeepsShownGroups(t *testing.T) {
	const rounds, n = 20, 64
	for range rounds {
		p, _, tracker := trackedOps(t)
		_, _, next := trackedOps(t)
		replaces := make([]*v1.PluginGroupReplace, 0, n)
		for i := range n {
			name := fmt.Sprint("p", i)
			handPath(tracker, name, uint64(i+1), "mobile")
			_, h := pathKeyOf(name)
			replaces = append(replaces, withSources(grp(name, [2]byte{byte(i), 1}), h))
		}
		if err := putGroups(p, replaces...); err != nil {
			t.Fatal(err)
		}
		generation := func() uint64 {
			tracker.mu.Lock()
			defer tracker.mu.Unlock()
			return tracker.gen
		}
		before := generation()
		done := make(chan struct{})
		go func() {
			defer close(done)
			for generation() == before {
				runtime.Gosched()
			}
			tracker.handOver(next)
		}()
		if err := p.finishInputReplay(); err != nil {
			t.Fatal(err)
		}
		<-done
		if got := len(p.groups.groups); got != n {
			t.Fatalf("%d of %d groups left after the publication", got, n)
		}
	}
}

// waitIdle returns only once the sweep of a wake queued before it is over,
// whichever of the wake and the fence the sweeper takes first. Both are ready
// when the sweep under way ends, and the select picks one at random.
func TestSweeperWaitIdleWaitsForAQueuedWake(t *testing.T) {
	var swept atomic.Int64
	started := make(chan struct{}, 2)
	s := startSweeper(func() time.Time {
		started <- struct{}{}
		time.Sleep(time.Millisecond)
		swept.Add(1)
		return time.Time{}
	})
	defer s.close()
	for i := range 50 {
		s.wake()
		<-started
		s.wake()
		s.waitIdle()
		if got := swept.Load(); got != int64(2*(i+1)) {
			t.Fatalf("waitIdle returned after %d of %d sweeps", got, 2*(i+1))
		}
		<-started
	}
}

// A path the worker handed out of every context is forgotten; when it is
// made again, a group checked before is condemned when it is indexed.
func TestSourcesRemadePathCondemnsAGroupCheckedBefore(t *testing.T) {
	_, _, tracker := trackedOps(t)
	w1, h1 := pathKeyOf("one")
	handPath(tracker, "one", 1, "mobile")
	_, gen := tracker.declarable(withSources(grp("a", [2]byte{1, 1}), h1))
	tracker.see(w1, 2)
	handPath(tracker, "one", 2)
	handPath(tracker, "one", 3, "mobile")
	tracker.name("a", &outputGroup{context: "mobile", sources: []uint64{h1}, gen: gen}, true)
	if len(tracker.condemned) != 1 {
		t.Fatal("a group checked before its source's path was forgotten was not condemned")
	}
}

// A handler that resolved the old generation and reaches its tracker after
// the registry switched hands the event to the successor, while the old
// worker is still inside a call and the old generation not torn down.
func TestSourcesHandoffReroutesALateHandler(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	entered, release := stall(t, p)
	src.emit("custom-behavior", r1)
	waitEntered(t, entered)
	resolved, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p.input.sources.handle = func(k sdk.BGPPathKey) uint64 {
		once.Do(func() { close(resolved); <-proceed })
		return sourceHandle(k)
	}
	emitted := make(chan struct{})
	go func() {
		defer close(emitted)
		src.emit("custom-behavior", vpnWithdraw(t, "10.1.0.0/24"))
	}()
	<-resolved
	done := make(chan error, 1)
	go func() { done <- m.Register(context.Background(), p.reg) }()
	var next *plugin
	waitFor(t, "the successor to be installed", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		next = m.plugins["custom-behavior"]
		return next != p
	})
	// Until the old worker returns, Register is in teardown and nothing
	// but live events reaches the successor's worker.
	next.worker.mu.Lock()
	before := next.worker.submitted
	next.worker.mu.Unlock()
	close(proceed)
	<-emitted
	next.worker.mu.Lock()
	reached := next.worker.submitted - before
	next.worker.mu.Unlock()
	p.input.sources.mu.Lock()
	kept, successor := len(p.input.sources.paths), p.input.sources.successor
	p.input.sources.mu.Unlock()
	if reached != 1 || kept != 0 {
		t.Fatalf("the late event reached the successor %d times; the old tracker holds %d paths", reached, kept)
	}
	if successor != next.input.sources {
		t.Fatal("a late hand of the delivery under way would not reach the successor")
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Once the old worker stopped, the retired tracker keeps no successor
	// alive.
	p.input.sources.mu.Lock()
	successor = p.input.sources.successor
	p.input.sources.mu.Unlock()
	if successor != nil {
		t.Fatal("the retired tracker still points at its successor")
	}
	waitFor(t, "the group of the withdrawn source to go", func() bool { return !installed(ops, "10.1.9.0/24") })
}

// A successor adopts its predecessor's groups and checks them against the
// events it saw since it began: a group whose source such an event took
// away is removed.
func TestSourcesHandoffCondemnsOnEventsSeenBySuccessor(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	ctx := context.Background()
	next, err := m.build(ctx, p.reg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.teardown(ctx, next) })
	handOverSources(p, next, true)
	next.input.sources.see(EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24")), m.seq.Add(1))
	next.ops.inheritGroups(p.ops)
	waitFor(t, "the adopted groups of a withdrawn source to go", func() bool {
		return !installed(ops, "10.1.0.0/24") && !installed(ops, "10.1.9.0/24")
	})
	if !installed(ops, "10.1.1.0/24") {
		t.Fatalf("an adopted group of a live source went: %v", sortedV4(ops))
	}
}

// A full hold can drop even withdrawals outside the grants. Their records
// survive into the next replay, whose snapshot must fit the same bound.
func TestSourcesReplayAtThePathLimit(t *testing.T) {
	policy, err := parseInputPolicy(customInputPolicy(1, 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := newSourceTracker(policy, zap.NewNop())
	tr.beginReplay(1)
	for i := range tr.limit {
		w, _ := pathKeyOf(fmt.Sprintf("route-%d", i))
		seq := uint64(i + 2)
		tr.see(w, seq)
		tr.dropped(w, seq)
	}
	if len(tr.paths) != tr.limit || tr.report() {
		t.Fatal("expected a full tracker before the next replay")
	}
	seq := uint64(tr.limit + 2)
	tr.beginReplay(seq)
	woken := false
	tr.wake = func() { woken = true }
	handPath(tr, "snapshot", seq+1, "vpn")
	if len(tr.paths) > tr.limit || !woken || !tr.report() || tr.live(nil, "vpn") {
		t.Fatalf("after the snapshot: %d paths, limit %d, woken %v, overflowed %v", len(tr.paths), tr.limit, woken, tr.overflowed)
	}
}

// published exercises the tracker's judgment alone, including what it
// would remove if the manager published a replay after a drop.
func (t *sourceTracker) published(groups map[string]*outputGroup) ([]string, uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.publishLocked(groups)
}
