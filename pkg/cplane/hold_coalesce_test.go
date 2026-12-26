package cplane

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// liveRouteBatch is a live route event of prefix's path, numbered seq, whose
// SID tells the versions of one path apart.
func liveRouteBatch(t *testing.T, prefix string, version, seq int) *v1.PluginEventBatch {
	t.Helper()
	ev := customInputRoute(t, prefix, fmt.Sprintf("fd00:2::%x", version+1), "65000:1", false)
	return &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Sequence: uint64(seq),
		Route:    EncodeRouteEvent(ev),
	}}}
}

// A path that changes faster than a long replay takes holds one place in
// the hold, its newest event, so the replay is not cancelled by churn of
// one path: more changes than the hold has places are all accepted, the
// replay stays current, and the plugin is handed each path's newest state,
// in the order the newest events arrived.
func TestHoldKeepsTheNewestEventOfAPath(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []uint64
	)
	release := make(chan struct{})
	w := newWorker("coalesce", zap.NewNop(),
		func(_ context.Context, encoded []byte) ([]byte, error) {
			<-release
			var batch v1.PluginEventBatch
			if err := proto.Unmarshal(encoded, &batch); err != nil {
				t.Error(err)
			}
			mu.Lock()
			for _, ev := range batch.Events {
				seen = append(seen, ev.GetSequence())
			}
			mu.Unlock()
			return nil, nil
		},
		func(error) {}, func(*v1.PluginEventStatus) {}, nil, 0, nil)
	defer w.close()
	close(release)

	epoch := w.beginSnapshot()
	seq := 0
	submit := func(prefix string, version int) {
		t.Helper()
		seq++
		if !w.submitLiveRoute(liveRouteBatch(t, prefix, version, seq)) {
			t.Fatalf("event %d of %s was refused by the hold", version, prefix)
		}
	}
	submit("10.2.0.0/24", 0) // seq 1, replaced by seq 3
	submit("10.2.1.0/24", 0) // seq 2, kept
	for v := 1; v <= 3*deliveryQueueDepth; v++ {
		submit("10.2.0.0/24", v)
	}
	if !w.snapshotCurrent(epoch) {
		t.Fatal("churn of one path made the replay stale")
	}
	w.endSnapshot()
	deadline := time.Now().Add(5 * time.Second)
	for !w.caughtUp() {
		if time.Now().After(deadline) {
			t.Fatal("the worker did not catch up")
		}
		time.Sleep(time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []uint64{2, uint64(seq)}; fmt.Sprint(seen) != fmt.Sprint(want) {
		t.Fatalf("handed %v, want %v", seen, want)
	}
	if w.droppedCount() != 0 {
		t.Fatalf("dropped %d events", w.droppedCount())
	}
}

// A replay whose hold overflowed is not published, and the next one waits
// instead of starting at once under the same churn.
func TestReplayAfterAnOverflowedHoldWaits(t *testing.T) {
	m, src, _ := customInputManager(t, BackendNative, customInputPolicy(16, 0))
	src.mu.Lock()
	src.rib = resyncRoutes(t, 1)
	src.mu.Unlock()
	const name = "custom-behavior"
	m.mu.Lock()
	p := m.plugins[name]
	m.mu.Unlock()
	var once sync.Once
	p.worker.beforeBlockingSend = func() {
		once.Do(func() {
			// More distinct paths than the hold has places change while
			// the replay runs.
			for i := 0; i <= deliveryQueueDepth; i++ {
				ev := customInputRoute(t, fmt.Sprintf("10.3.%d.%d/32", i/256, i%256), "fd00:2::1", "65000:1", false)
				m.routeTo(name, ev)
			}
		})
	}
	// The next replay clears the wait once it has read the rib: it reads
	// only after the wait has been looked at.
	release := src.holdSnapshotsAfterNext(t)
	began := time.Now()
	m.snapshot(p)
	m.mu.Lock()
	retryAt, backoff := p.snapshotRetryAt, p.snapshotBackoff
	m.mu.Unlock()
	release()
	if backoff < snapshotRetryMin || retryAt.Before(began.Add(backoff)) {
		t.Fatalf("the replay after an overflowed hold may start at once: backoff %v, retry %v after the replay began",
			backoff, retryAt.Sub(began))
	}
}

// Under an input policy a path's events replaced in the hold are not an
// input loss: the input takes no fault while the replay runs, no replay
// follows to recover it, and the replay publishes. With two contexts the
// replaced events took the path out of the context of a group that names
// it and the newest puts it back: their condemnations go with them, or the
// group would be removed for events the plugin is never handed.
func TestHeldEventsReplacedByTheirPathAreNotAnInputLoss(t *testing.T) {
	for _, tc := range []struct {
		name string
		// rt is the route target of the version-th event of the path.
		rt func(version int) string
	}{
		{name: "one context", rt: func(int) string { return "65000:1" }},
		{name: "two contexts", rt: func(v int) string {
			if v%2 == 1 {
				return "65000:2"
			}
			return "65000:1"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := customInputPolicy(16, 0)
			policy.Contexts = append(policy.Contexts, &v1.CplaneInputContext{Name: "other",
				Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{"65000:2"}}}})
			m, src, ops, p := sourcesManager(t, policy)
			const name, prefix = "custom-behavior", "10.4.0.0/24"
			shown := customInputRoute(t, prefix, "fd00:2::1", "65000:1", false)
			src.setRib(shown)
			src.emit(name, shown)
			waitDelivered(t, m, name)
			if err := putGroups(p.ops, vpnGroup("g", "vpn", "10.1.8.0/24", sourceOf(t, shown))); err != nil {
				t.Fatal(err)
			}
			if !installed(ops, "10.1.8.0/24") {
				t.Fatalf("the group naming the path was not installed: %v", sortedV4(ops))
			}
			tracker := p.input.tracker()
			condemnations := func() int {
				tracker.mu.Lock()
				defer tracker.mu.Unlock()
				n := len(tracker.condemned)
				for _, kept := range tracker.takenOut {
					n += len(kept)
				}
				return n
			}
			var (
				once                 sync.Once
				fault                string
				condemnedBefore, add int
			)
			p.worker.beforeBlockingSend = func() {
				once.Do(func() {
					condemnedBefore = condemnations()
					// The last version is in context "vpn" again.
					for v := 0; v <= 2*deliveryQueueDepth; v++ {
						ev := customInputRoute(t, prefix, fmt.Sprintf("fd00:2::%x", v+2), tc.rt(v), false)
						m.routeTo(name, ev)
					}
					_, fault, _ = p.ops.InputState()
					add = condemnations() - condemnedBefore
				})
			}
			replays := src.snapshotCount()
			m.snapshot(p)
			waitDelivered(t, m, name)
			if fault != "" {
				t.Fatalf("the input took the fault %q while the hold replaced the path's events", fault)
			}
			if add != 0 {
				t.Fatalf("the replaced events left %d condemnations behind", add)
			}
			if n := src.snapshotCount() - replays; n != 1 {
				t.Fatalf("%d replays ran, want only the one the replaced events were held in", n)
			}
			st, _ := m.StatsFor(name)
			if !st.InputReady || st.InputFault != "" || st.DroppedEvents != 0 {
				t.Fatalf("after the replay: ready %v, fault %q, dropped %d", st.InputReady, st.InputFault, st.DroppedEvents)
			}
		})
	}
}

// A LOCAL_SID notice the full hold refuses is sent again by its sender
// before each batch, so a refusal is neither a dropped event nor owes a
// replay: the stats would otherwise grow by one per batch while the hold
// stays full.
func TestRefusedNoticeIsNoDrop(t *testing.T) {
	w := newWorker("notice", zap.NewNop(),
		func(context.Context, []byte) ([]byte, error) { return nil, nil },
		func(error) {}, func(*v1.PluginEventStatus) {}, nil, 0, nil)
	defer w.close()
	epoch := w.beginSnapshot()
	for i := 0; i < deliveryQueueDepth; i++ {
		if !w.submitLiveRoute(liveRouteBatch(t, fmt.Sprintf("10.3.%d.0/24", i), 0, i+1)) {
			t.Fatalf("route %d was refused by the hold", i)
		}
	}
	notice := &v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_LOCAL_SID}}}
	for i := 0; i < 3; i++ {
		lost := false
		if w.submitNotice(notice, func() {}, func() { lost = true }) {
			t.Fatal("the full hold accepted a notice")
		}
		if lost {
			t.Fatal("a refused notice reported lost: its sender already knows")
		}
	}
	if n := w.droppedCount(); n != 0 {
		t.Fatalf("refused notices counted %d dropped events", n)
	}
	if !w.snapshotCurrent(epoch) {
		t.Fatal("a refused notice made the replay stale")
	}
	if w.submitLiveRoute(liveRouteBatch(t, "10.4.0.0/24", 0, deliveryQueueDepth+1)) {
		t.Fatal("the full hold accepted a route of a new path")
	}
	if n := w.droppedCount(); n != 1 {
		t.Fatalf("a dropped route counted %d dropped events, want 1", n)
	}
	w.endSnapshot()
}

// Only a held route that shows its path to the plugin is replaced by a newer
// event of the path. Moving the newest event of a path withdrawn, or matched
// to no context, behind other paths' events would show the path in between,
// and could take the plugin past max_paths where arrival order did not: the
// withdrawal keeps its place and the newer event takes one of its own.
func TestHoldReplacesOnlyARouteThatShowsItsPath(t *testing.T) {
	policy, err := parseInputPolicy(customInputPolicy(16, 2), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	route := func(prefix, rt string, withdraw bool, seq int) *v1.PluginEventBatch {
		t.Helper()
		ev := customInputRoute(t, prefix, "fd00:2::1", rt, withdraw)
		return &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
			Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: uint64(seq), Route: EncodeRouteEvent(ev),
		}}}
	}
	const p, q = "10.5.0.0/24", "10.5.1.0/24"
	for _, tc := range []struct {
		name   string
		events []*v1.PluginEventBatch
		want   []uint64
	}{
		{"a withdrawal keeps its place", []*v1.PluginEventBatch{
			route(p, "", true, 1), route(q, "65000:1", false, 2), route(p, "65000:1", false, 3),
		}, []uint64{1, 2, 3}},
		{"a route of no context keeps its place", []*v1.PluginEventBatch{
			route(p, "65000:9", false, 1), route(q, "65000:1", false, 2), route(p, "65000:1", false, 3),
		}, []uint64{1, 2, 3}},
		{"a shown route is replaced by its withdrawal", []*v1.PluginEventBatch{
			route(p, "65000:1", false, 1), route(q, "65000:1", false, 2), route(p, "", true, 3),
		}, []uint64{2, 3}},
		{"a shown route is replaced by a newer one", []*v1.PluginEventBatch{
			route(p, "65000:1", false, 1), route(q, "65000:1", false, 2), route(p, "65000:1", false, 3),
		}, []uint64{2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu   sync.Mutex
				seen []uint64
			)
			w := newWorker("replace", zap.NewNop(),
				func(_ context.Context, encoded []byte) ([]byte, error) {
					var batch v1.PluginEventBatch
					if err := proto.Unmarshal(encoded, &batch); err != nil {
						t.Error(err)
					}
					mu.Lock()
					for _, ev := range batch.Events {
						seen = append(seen, ev.GetSequence())
					}
					mu.Unlock()
					return nil, nil
				},
				func(error) {}, func(*v1.PluginEventStatus) {}, nil, 0, nil)
			defer w.close()
			w.replaceable = func(b *v1.PluginEventBatch) bool { return policy.shows(b.Events[0].GetRoute()) }
			w.beginSnapshot()
			for _, b := range tc.events {
				if !w.submitLiveRoute(b) {
					t.Fatal("the hold refused an event")
				}
			}
			w.endSnapshot()
			waitFor(t, "the worker to catch up", w.caughtUp)
			mu.Lock()
			defer mu.Unlock()
			if fmt.Sprint(seen) != fmt.Sprint(tc.want) {
				t.Fatalf("handed %v, want %v", seen, tc.want)
			}
		})
	}
}
