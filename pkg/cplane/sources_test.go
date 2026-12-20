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

func setStale(p *plugin, d time.Duration) {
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
	entered, release := stall(t, p)
	outside := func(i int) bgp.RouteEvent {
		return customInputRoute(t, "10.2."+string(rune('0'+i))+".0/24", "fd00:2::1", "65000:9", false)
	}
	src.emit("custom-behavior", outside(0))
	waitEntered(t, entered)
	for i := 1; i <= sourcePathsPerMaxPath; i++ {
		src.emit("custom-behavior", outside(i))
		if _, fault, _ := p.ops.InputState(); fault != "" {
			t.Fatalf("input lost at %d paths", i)
		}
	}
	// The BGP watch goroutine does not wait for the plugin's ops: the loss
	// is reported by the sweeper.
	p.ops.mu.Lock()
	emitted := make(chan struct{})
	go func() {
		defer close(emitted)
		src.emit("custom-behavior", outside(sourcePathsPerMaxPath+1))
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

// A tracker handed over while a replay is open. Path "one" was handed in
// contexts x and y before it, with a group in each, and "two" in x. The
// replay's start alone removes nothing. A group goes when its source was
// shown or seen outside its context since, and only that group.
func TestSourcesHandoffDuringAReplay(t *testing.T) {
	w1, h1 := pathKeyOf("one")
	_, h2 := pathKeyOf("two")
	for _, tc := range []struct {
		name          string
		during, after func(tr *sourceTracker) // before and after the handoff
		want          []string                // the groups condemned by either tracker
	}{
		{name: "nothing shown yet"},
		{name: "a second replay after a failed one", during: func(old *sourceTracker) { old.beginReplay(11) }},
		{name: "shown again", during: func(old *sourceTracker) { handPath(old, "one", 11, "x", "y") }},
		{name: "shown again by a failed replay before another", during: func(old *sourceTracker) {
			handPath(old, "one", 11, "x", "y")
			old.beginReplay(12)
		}},
		{name: "shown out of y", during: func(old *sourceTracker) { handPath(old, "one", 11, "x") }, want: []string{"one-y"}},
		{
			name:   "shown out of y, back in y at the successor",
			during: func(old *sourceTracker) { handPath(old, "one", 11, "x") },
			after:  func(next *sourceTracker) { handPath(next, "one", 12, "x", "y") },
			want:   []string{"one-y"},
		},
		{name: "shown out of y by a failed replay before another", during: func(old *sourceTracker) {
			handPath(old, "one", 11, "x")
			old.beginReplay(12)
			handPath(old, "one", 13, "x", "y")
		}, want: []string{"one-y"}},
		{name: "shown in no context", during: func(old *sourceTracker) { handPath(old, "one", 11) }, want: []string{"one-x", "one-y"}},
		{name: "withdrawn", during: func(old *sourceTracker) { old.see(w1, 11) }, want: []string{"one-x", "one-y"}},
		{name: "withdrawn at the successor", after: func(next *sourceTracker) { next.see(w1, 11) }, want: []string{"one-x", "one-y"}},
		{name: "published without any", during: func(old *sourceTracker) { old.published(nil) }, want: []string{"one-x", "one-y", "two-x"}},
	} {
		for _, advance := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/advance=%t", tc.name, advance), func(t *testing.T) {
				_, _, old := trackedOps(t)
				_, _, next := trackedOps(t)
				handPath(old, "one", 1, "x", "y")
				handPath(old, "two", 2, "x")
				groups := map[string]*outputGroup{}
				for key, g := range map[string]*outputGroup{
					"one-x": {context: "x", sources: []uint64{h1}},
					"one-y": {context: "y", sources: []uint64{h1}},
					"two-x": {context: "x", sources: []uint64{h2}},
				} {
					g.gen = old.gen
					groups[key] = g
					old.name(key, g, true)
				}
				if advance {
					old.gen++ // a path made from here on is newer than the groups
				}
				old.beginReplay(3)
				if old.live([]uint64{h1}, "x") {
					t.Fatal("a path the replay has not shown is live")
				}
				if tc.during != nil {
					tc.during(old)
				}
				old.handOver(next)
				if tc.after != nil {
					tc.after(next)
				}
				next.adopt(groups)
				condemned := map[string]bool{}
				for _, c := range slices.Concat(old.condemned, next.condemned) {
					if groups[c.key].gen < c.gen {
						condemned[c.key] = true
					}
				}
				if got := slices.Sorted(maps.Keys(condemned)); !slices.Equal(got, tc.want) {
					t.Fatalf("condemned: %v, want %v", got, tc.want)
				}
			})
		}
	}
}

// A route of the replay the old worker hands over after the registry
// switched still counts: the groups it is wrong for are condemned in the old
// tracker, whose teardown removes them.
func TestSourcesReplayRouteHandedAfterTheSwap(t *testing.T) {
	w, h := pathKeyOf("one")
	key, _ := inputSDKRoute(w).BGPKey()
	for _, tc := range []struct {
		name     string
		contexts []string
		digest   [32]byte
		live     bool // a newer live event was seen before the swap
		shown    bool // a failed replay before showed the path unchanged
		late     bool // the replay begins after the swap
		want     []string
	}{
		{name: "unchanged", contexts: []string{"x", "y"}},
		{name: "out of y", contexts: []string{"x"}, want: []string{"one-y"}},
		{name: "out of y, newer live event", contexts: []string{"x"}, live: true, want: []string{"one-y"}},
		{name: "out of y, shown unchanged before", contexts: []string{"x"}, shown: true, want: []string{"one-y"}},
		{name: "out of y, replay begun after", contexts: []string{"x"}, late: true, want: []string{"one-y"}},
		{name: "unchanged, replay begun after", contexts: []string{"x", "y"}, late: true},
		{name: "another value", contexts: []string{"x", "y"}, digest: [32]byte{1}, want: []string{"one-x", "one-y"}},
		{name: "another value, shown unchanged before", contexts: []string{"x", "y"}, digest: [32]byte{1}, shown: true, want: []string{"one-x", "one-y"}},
		// A change of route targets changes the value too, which may be in
		// what the group of x was built from.
		{name: "out of y with another value", contexts: []string{"x"}, digest: [32]byte{1}, want: []string{"one-x", "one-y"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, old := trackedOps(t)
			_, _, next := trackedOps(t)
			handPath(old, "one", 1, "x", "y")
			old.name("one-x", &outputGroup{context: "x", sources: []uint64{h}}, true)
			old.name("one-y", &outputGroup{context: "y", sources: []uint64{h}}, true)
			if !tc.late {
				old.beginReplay(3)
			}
			if tc.shown {
				handPath(old, "one", 3, "x", "y")
			}
			if tc.live {
				old.mu.Lock()
				old.paths[h] = old.newPathLocked(h, key)
				old.paths[h].lastSeq = 9
				old.paths[h].seen = &seenEvent{seq: 9, contexts: []string{"x", "y"}}
				old.mu.Unlock()
			}
			old.handOver(next)
			if tc.late {
				old.beginReplay(3)
			}
			old.hand(key, 4, tc.contexts, "k", tc.digest)
			var got []string
			for _, c := range old.condemned {
				if c.gen > 0 {
					got = append(got, c.key)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("condemned: %v, want %v", got, tc.want)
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
	gone := &outputGroup{context: "y", sources: []uint64{h1}}
	kept := map[string]*outputGroup{
		"one-x": {context: "x", sources: []uint64{h1}},
		"two-x": {context: "x", sources: []uint64{h2}},
	}
	old.name("one-y", gone, true)
	for key, g := range kept {
		old.name(key, g, true)
	}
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

// A handoff during a replay takes over no path that no group names any
// more, and none past the bound, whose group is then condemned.
func TestSourcesHandoffDuringAReplayIsBounded(t *testing.T) {
	handOver := func(t *testing.T, during func(old *sourceTracker)) (next *sourceTracker, condemned []condemnation) {
		_, _, old := trackedOps(t)
		_, _, next = trackedOps(t)
		old.limit = 4
		_, h := pathKeyOf("one")
		handPath(old, "one", 1, "x", "y")
		g := &outputGroup{context: "x", sources: []uint64{h}}
		old.name("g", g, true)
		old.beginReplay(3)
		during(old)
		old.handOver(next)
		return next, old.condemned
	}
	_, h1 := pathKeyOf("one")
	_, h2 := pathKeyOf("two")
	twoSources := func(old *sourceTracker) { // names both, with a replay open
		old.published(nil)
		handPath(old, "one", 4, "x")
		handPath(old, "two", 5, "x")
		old.name("g", &outputGroup{context: "x", sources: []uint64{h1, h2}, gen: old.gen}, true)
		if len(old.condemned) != 0 {
			t.Fatalf("condemned before the replay: %v", old.condemned)
		}
		old.beginReplay(6)
	}
	for name, during := range map[string]func(old *sourceTracker){
		"removed": func(old *sourceTracker) {
			old.name("g", &outputGroup{context: "x", sources: slices.Collect(maps.Keys(old.named))}, false)
		},
		"condemned already": func(old *sourceTracker) {
			old.condemned = append(old.condemned, condemnation{key: "g", gen: old.gen + 1, due: true})
		},
		"condemned for another source": func(old *sourceTracker) {
			twoSources(old)
			handPath(old, "two", 7)
		},
		"condemned for another source that came back": func(old *sourceTracker) {
			twoSources(old)
			handPath(old, "two", 7, "y")
			old.beginReplay(8)
			handPath(old, "two", 9, "x")
		},
		"condemned": func(old *sourceTracker) {
			handPath(old, "one", 4, "y")
			old.beginReplay(5)
		},
	} {
		if next, _ := handOver(t, during); next.paths[h1] != nil {
			t.Fatalf("a path was handed over for a group that was %s", name)
		}
	}
	next, condemned := handOver(t, func(old *sourceTracker) {
		for i := range old.limit {
			w, _ := pathKeyOf(fmt.Sprint("other", i))
			old.see(w, uint64(10+i))
		}
	})
	if len(next.paths) != 4 || len(condemned) != 1 || condemned[0].gen == 0 {
		t.Fatalf("%d paths over a bound of 4, condemned %v", len(next.paths), condemned)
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

// After a replay that failed, the successor judges a dropped event by the
// value the groups were built from. If the replay showed another value, the
// groups may be built from either and every drop is a loss.
func TestSourcesDropAfterAFailedReplay(t *testing.T) {
	const before, other = "fd00:2::1", "fd00:2::11"
	for _, tc := range []struct {
		shown, dropped string
		lost           bool
	}{
		{"", before, false},
		{"", other, true},
		{before, before, false},
		{before, other, true},
		{other, before, true},
		{other, other, true},
	} {
		for _, again := range []bool{false, true} {
			if again && tc.shown == other {
				continue // not put back: TestSourcesHandoffDoesNotRestoreAChangedPath
			}
			t.Run(fmt.Sprintf("shown=%s/dropped=%s/again=%t", tc.shown, tc.dropped, again), func(t *testing.T) {
				old, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
				next, _, _ := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
				old.published(nil)
				key, _ := inputSDKRoute(r).BGPKey()
				old.beginReplay(3)
				if tc.shown != "" {
					shown := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", tc.shown))
					old.hand(key, 4, []string{"vpn"}, routeContextKey(shown), routeDigest(shown))
				}
				if again {
					old.beginReplay(5)
				}
				old.handOver(next)
				dropped := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", tc.dropped))
				next.see(dropped, 6)
				next.dropped(dropped, 6)
				if got := !next.live([]uint64{h}, "vpn"); got != tc.lost {
					t.Fatalf("lost: %t, want %t", got, tc.lost)
				}
			})
		}
	}
}

// A withdrawal seen before a group was declared again, and handed by the old
// worker only after the swap, does not remove the group: it was judged when
// it was seen.
func TestSourcesLiveEventHandedAfterTheSwapIsNotJudgedAgain(t *testing.T) {
	_, _, old := trackedOps(t)
	_, _, next := trackedOps(t)
	w, h := pathKeyOf("one")
	handPath(old, "one", 1, "x")
	old.name("g", &outputGroup{context: "x", sources: []uint64{h}}, true)
	old.see(w, 2)
	// Advertised again in x, and the group declared from that.
	old.mu.Lock()
	old.paths[h].seen = &seenEvent{seq: 3, contexts: []string{"x"}}
	old.mu.Unlock()
	g := &outputGroup{context: "x", sources: []uint64{h}, gen: old.gen}
	old.name("g", g, true)
	old.handOver(next)
	handPath(old, "one", 2)
	handPath(old, "one", 3, "x")
	next.adopt(map[string]*outputGroup{"g": g})
	for _, c := range slices.Concat(old.condemned, next.condemned) {
		if g.gen < c.gen {
			t.Fatalf("condemned: %+v, the group is of generation %d", c, g.gen)
		}
	}
}

// Another path under the handle of one a replay made the tracker forget
// condemns the groups naming it: also when a later replay failed before
// showing either, and when the old worker hands it over after the swap.
func TestSourcesCollisionDuringAReplay(t *testing.T) {
	for name, after := range map[string]bool{"before a second replay": false, "after the swap": true} {
		t.Run(name, func(t *testing.T) {
			_, _, old := trackedOps(t)
			_, _, next := trackedOps(t)
			old.handle = func(sdk.BGPPathKey) uint64 { return 1 }
			handPath(old, "one", 1, "x")
			old.name("g", &outputGroup{context: "x", sources: []uint64{1}}, true)
			old.beginReplay(3)
			if after {
				old.handOver(next)
				handPath(old, "two", 4, "x")
			} else {
				handPath(old, "two", 4, "x")
				old.beginReplay(5)
				old.handOver(next)
			}
			if len(old.condemned) != 1 || old.condemned[0].gen == 0 {
				t.Fatalf("condemned: %v", old.condemned)
			}
		})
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
		p.removeUnshownSources()
		<-done
		if got := len(p.groups.groups); got != n {
			t.Fatalf("%d of %d groups left after the publication", got, n)
		}
	}
}

// waitIdle returns only once the sweep of a wake queued before it is over,
// whichever of the wake and the fence the sweeper takes first.
func TestSweeperWaitIdleWaitsForAQueuedWake(t *testing.T) {
	var swept atomic.Int64
	s := startSweeper(func() time.Duration {
		time.Sleep(time.Millisecond)
		swept.Add(1)
		return 0
	})
	defer s.close()
	for i := range 100 {
		s.wake()
		s.waitIdle()
		if got := swept.Load(); got != int64(i+1) {
			t.Fatalf("waitIdle returned after %d of %d sweeps", got, i+1)
		}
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
	kept := len(p.input.sources.paths)
	p.input.sources.mu.Unlock()
	if reached != 1 || kept != 0 {
		t.Fatalf("the late event reached the successor %d times; the old tracker holds %d paths", reached, kept)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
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
	next, err := m.build(ctx, p.reg)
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

// A path handed as something else since a replay began, and cleared again by
// a later one, is not put back: the groups may no longer match it. One whose
// value went away and came back is as before.
func TestSourcesHandoffDoesNotRestoreAChangedPath(t *testing.T) {
	const a, b = "fd00:2::1", "fd00:2::99"
	for _, tc := range []struct {
		name   string
		handed []string // live updates after the failed replay's start
		again  bool     // a second replay starts and fails
		kept   bool
	}{
		{"changed, then cleared", []string{b}, true, false},
		{"changed and back", []string{b, a}, false, true},
		{"unchanged, then cleared", []string{a}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
			next, _, _ := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
			next.groupsReset()
			old.published(nil)
			g := &outputGroup{context: "vpn", sources: []uint64{h}, gen: old.gen}
			old.name("g", g, true)
			old.beginReplay(3)
			key, _ := inputSDKRoute(r).BGPKey()
			seq := uint64(3)
			for _, sid := range tc.handed {
				seq++
				ev := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", sid))
				old.see(ev, seq)
				old.hand(key, seq, []string{"vpn"}, routeContextKey(ev), routeDigest(ev))
			}
			if tc.again {
				old.beginReplay(seq + 1)
			}
			old.handOver(next)
			next.adopt(map[string]*outputGroup{"g": g})
			if kept := len(old.condemned)+len(next.condemned) == 0; kept != tc.kept {
				t.Fatalf("kept: %t, want %t", kept, tc.kept)
			}
			if !tc.kept || tc.again {
				return
			}
			// The same value dropped is no loss.
			next.see(r, seq+2)
			next.dropped(r, seq+2)
			if !next.live([]uint64{h}, "vpn") {
				t.Fatal("a drop of the value the group was built from lost the path")
			}
		})
	}
}

// Only a path a group names is marked as of unknown value at a handoff: one
// whose groups are gone keeps the value the replay showed.
func TestSourcesHandoffKeepsTheValueOfAnUnnamedPath(t *testing.T) {
	for _, named := range []bool{true, false} {
		_, _, old := trackedOps(t)
		_, _, next := trackedOps(t)
		w, h := pathKeyOf("one")
		key, _ := inputSDKRoute(w).BGPKey()
		handPath(old, "one", 1, "x")
		g := &outputGroup{context: "x", sources: []uint64{h}}
		old.name("g", g, true)
		old.beginReplay(3)
		if !named {
			old.name("g", g, false)
		}
		old.hand(key, 4, []string{"x"}, "k", [32]byte{1})
		old.handOver(next)
		if got := next.paths[h].handedDigest == [32]byte{1}; got == named {
			t.Fatalf("named %t: the value shown was kept: %t", named, got)
		}
	}
}

// The value a failed replay showed, handed again by the old worker after the
// swap, removes nothing.
func TestSourcesSameValueHandedAfterTheSwapKeepsTheGroup(t *testing.T) {
	_, _, old := trackedOps(t)
	_, _, next := trackedOps(t)
	w, h := pathKeyOf("one")
	key, _ := inputSDKRoute(w).BGPKey()
	handPath(old, "one", 1, "x")
	old.name("g", &outputGroup{context: "x", sources: []uint64{h}}, true)
	old.beginReplay(3)
	old.hand(key, 4, []string{"x"}, "k", [32]byte{1})
	old.handOver(next)
	old.hand(key, 5, []string{"x"}, "k", [32]byte{1})
	if len(old.condemned) != 0 {
		t.Fatalf("condemned: %v", old.condemned)
	}
}

// A withdrawal seen during a replay and still to be delivered at the swap
// keeps its own condemnation, which is due when the delivery returns.
func TestSourcesHandoffLeavesASeenWithdrawalToItsDelivery(t *testing.T) {
	_, _, old := trackedOps(t)
	_, _, next := trackedOps(t)
	w, h := pathKeyOf("one")
	handPath(old, "one", 1, "x")
	old.name("g", &outputGroup{context: "x", sources: []uint64{h}}, true)
	old.beginReplay(3)
	handPath(old, "one", 4, "x")
	old.see(w, 5)
	old.handOver(next)
	if len(old.condemned) != 1 || old.condemned[0].due || old.condemned[0].seq != 5 {
		t.Fatalf("condemned: %+v", old.condemned)
	}
}
