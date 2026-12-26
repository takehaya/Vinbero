package main

import (
	"errors"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// Requests made while a run is under way become one more run, Stop waits
// for the run under way, and nothing runs after it.
func TestBridgeReplayerFoldsRequestsAndStopWaits(t *testing.T) {
	var runs atomic.Int32
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	r := newBridgeReplayer(func() bool {
		runs.Add(1)
		started <- struct{}{}
		<-release
		return true
	})
	await := func(what string, c <-chan struct{}) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
		}
	}

	r.Request()
	await("the first run", started)
	for range 3 {
		r.Request()
	}
	release <- struct{}{}
	await("the run the folded requests asked for", started)
	if got := runs.Load(); got != 2 {
		t.Fatalf("%d runs after three requests during a run, want 2", got)
	}

	stopped := make(chan struct{})
	go func() {
		r.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a run was under way")
	case <-time.After(50 * time.Millisecond):
	}
	// A request during the stop is not run.
	r.Request()
	release <- struct{}{}
	await("Stop", stopped)
	r.Request()
	r.Stop()
	if got := runs.Load(); got != 2 {
		t.Fatalf("%d runs after Stop, want 2", got)
	}

	var none *bridgeReplayer
	none.Request()
	none.Stop()
}

// A run that fails is repeated after each wait and then given up, a run
// that succeeds ends the repeats, and Stop ends the wait for a repeat.
func TestBridgeReplayerRepeatsAFailedRun(t *testing.T) {
	settle := func(t *testing.T, runs *atomic.Int32, want int32) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for runs.Load() < want && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		if got := runs.Load(); got != want {
			t.Fatalf("%d runs, want %d", got, want)
		}
	}
	waits := []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}

	var runs atomic.Int32
	r := newBridgeReplayer(func() bool { return runs.Add(1) == 3 })
	r.retry = waits
	r.Request()
	settle(t, &runs, 3)
	r.Stop()

	var failing atomic.Int32
	r = newBridgeReplayer(func() bool { failing.Add(1); return false })
	r.retry = waits
	r.Request()
	settle(t, &failing, int32(1+len(waits)))
	r.Stop()

	var once atomic.Int32
	r = newBridgeReplayer(func() bool { once.Add(1); return false })
	r.retry = []time.Duration{time.Hour}
	r.Request()
	settle(t, &once, 1)
	stopped := make(chan struct{})
	go func() {
		r.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop waited for the repeat of a failed run")
	}
	settle(t, &once, 1)
}

// A bridge replay covers the bridge domains whose binding exports EVPN, and
// only those, in one replay.
func TestEVPNBridgeReplayCoversExportingBridgeDomains(t *testing.T) {
	facets := map[string]vrf.Bridge{
		"evi-100": {Name: "br100", BdID: 100, Ifindex: 5},
		"evi-200": {Name: "br200", BdID: 200, Ifindex: 6},
		"evi-300": {Name: "br300", BdID: 300, Ifindex: 7},
	}
	var replayed [][]int
	failing := 0
	coord := server.NewEvpnCoordinator(nil,
		func(name string) (vrf.Bridge, bool) { br, ok := facets[name]; return br, ok },
		func(ifindexes ...int) error {
			replayed = append(replayed, ifindexes)
			if slices.Contains(ifindexes, failing) {
				return errors.New("dump interrupted")
			}
			return nil
		}, zap.NewNop())
	evpn := func(dir vrfbgp.Direction) map[bgp.Family]vrfbgp.FamilyPolicy {
		return map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: dir}}},
		}
	}
	bindings := []vrfbgp.Binding{
		{VRFName: "evi-100", Families: evpn(vrfbgp.DirectionImport | vrfbgp.DirectionExport)},
		{VRFName: "evi-200", Families: evpn(vrfbgp.DirectionImport)},
		{VRFName: "no-bridge", Families: evpn(vrfbgp.DirectionExport)},
		{VRFName: "evi-300", Families: evpn(vrfbgp.DirectionExport)},
	}
	if ok := evpnBridgeReplay(func() []vrfbgp.Binding { return bindings }, coord)(); !ok {
		t.Error("a replay that reached every bridge reported a failure")
	}
	if want := [][]int{{5, 7}}; !reflect.DeepEqual(replayed, want) {
		t.Errorf("replays %v, want one of the exporting bridge domains' bridges, %v", replayed, want)
	}
	failing = 5
	if ok := evpnBridgeReplay(func() []vrfbgp.Binding { return bindings }, coord)(); ok {
		t.Error("a replay whose bridge dump failed reported success")
	}
	// Without EVPN auto-advertise there is no coordinator.
	if ok := evpnBridgeReplay(func() []vrfbgp.Binding { return bindings }, nil)(); !ok {
		t.Error("a replay without a coordinator reported a failure")
	}
}
