package cplane

import (
	"fmt"
	"slices"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// unnamedRoute is a route of a family the plugin is delivered whose NLRI
// the host could not encode, so it has no path identity.
func unnamedInputRoute(t *testing.T, prefix string) bgp.RouteEvent {
	t.Helper()
	ev := customInputRoute(t, prefix, "fd00:2::9", "65000:9", false)
	path := *ev.BGPPath
	path.NLRI, path.RouteKey, path.Attributes = nil, nil, nil
	path.EncodingError = "encode NLRI: MUP NLRI length mismatch"
	ev.BGPPath = &path
	return ev
}

// A route the host cannot encode and cannot name does not fail the input
// of a plugin it would not be shown to: it is counted and skipped, live
// and in the replay, and the plugin keeps its outputs.
func TestUnnamedRouteIsSkipped(t *testing.T) {
	m, src, ops, p, _ := recoveryManager(t, time.Hour, time.Hour)
	r0 := customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false)
	bad := unnamedInputRoute(t, "10.9.0.0/24")
	src.setRib(r0, bad)
	src.emit("custom-behavior", r0)
	src.emit("custom-behavior", bad)
	waitDelivered(t, m, "custom-behavior")
	st, _ := m.StatsFor("custom-behavior")
	if !st.InputReady || st.InputFault != "" || st.UnnamedRoutes != 1 {
		t.Fatalf("ready %v, fault %q, unnamed %d; want the route skipped and counted", st.InputReady, st.InputFault, st.UnnamedRoutes)
	}
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24"}) {
		t.Fatalf("entries %v, want the named path's", got)
	}
	m.snapshot(p)
	waitFor(t, "the replay", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	st, _ = m.StatsFor("custom-behavior")
	if !st.InputReady || st.InputFault != "" || st.UnnamedRoutes != 2 {
		t.Fatalf("after the replay: ready %v, fault %q, unnamed %d", st.InputReady, st.InputFault, st.UnnamedRoutes)
	}
	if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24"}) {
		t.Fatalf("entries %v after the replay", got)
	}
	if recoveryFailures(p) != 0 {
		t.Fatal("the skipped route counted as a strict failure")
	}
}

// A dropped route the plugin would not have been shown loses nothing of
// its input.
func TestDroppedUnnamedRouteLosesNoInput(t *testing.T) {
	m, src, _, p, _ := recoveryManager(t, time.Hour, time.Hour)
	r0 := customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false)
	src.setRib(r0)
	src.emit("custom-behavior", r0)
	waitDelivered(t, m, "custom-behavior")
	m.dropInput(p, &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: m.seq.Add(1),
		Route: EncodeRouteEvent(unnamedInputRoute(t, "10.9.0.0/24")),
	}}})
	if ready, fault, pending := p.ops.InputState(); !ready || fault != "" || pending {
		t.Fatalf("ready %v, fault %q, cleanup pending %v; want the input untouched", ready, fault, pending)
	}
}

// Routes the host cannot encode or name are counted and not queued: behind
// a full queue none of them is dropped, and the input stays.
func TestSourcesUnnamedRoutesAreNotQueued(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	snapshots := snapshotCount(src)
	release := fillQueue(t, src, p, r1)
	dropped := p.worker.droppedCount()
	for i := range 8 {
		src.emit("custom-behavior", unnamedInputRoute(t, fmt.Sprintf("10.9.%d.0/24", i)))
	}
	if n := p.worker.droppedCount() - dropped; n != 0 {
		t.Fatalf("%d unnamed routes dropped behind a full queue", n)
	}
	release()
	waitDelivered(t, m, "custom-behavior")
	st, _ := m.StatsFor("custom-behavior")
	if !st.InputReady || st.InputFault != "" || st.UnnamedRoutes != 8 || snapshotCount(src) != snapshots {
		t.Fatalf("ready %v, fault %q, unnamed %d, %d replays; want the routes counted and the input untouched",
			st.InputReady, st.InputFault, st.UnnamedRoutes, snapshotCount(src)-snapshots)
	}
}
