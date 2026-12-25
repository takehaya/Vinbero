package cplane

import (
	"fmt"
	"slices"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// outsideRoute is a VPNv4 route whose route target no grant matches.
func outsideRoute(t *testing.T, i int) bgp.RouteEvent {
	t.Helper()
	return customInputRoute(t, fmt.Sprintf("10.%d.%d.0/24", 100+i/256, i%256), "fd00:2::1", "65000:9", false)
}

// Routes no grant matches, queued behind one slow call, keep no record in
// the source tracker: however many come, they cannot take it over its
// bound and lose the plugin's input.
func TestSourcesRoutesOutsideTheGrantsKeepNoRecord(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 2))
	_, r1 := twoRoutes(t, m, src, ops, p)
	limit := p.input.sources.limit
	entered, release := stall(t, p)
	src.emit("custom-behavior", r1)
	waitEntered(t, entered)
	for i := range limit + 1 {
		src.emit("custom-behavior", outsideRoute(t, i))
	}
	p.input.sources.mu.Lock()
	recorded, overflowed := len(p.input.sources.paths), p.input.sources.overflowed
	p.input.sources.mu.Unlock()
	if overflowed || recorded > 2 {
		t.Fatalf("%d records (bound %d), overflowed %v, after %d routes outside the grants", recorded, limit, overflowed, limit+1)
	}
	release()
	waitDelivered(t, m, "custom-behavior")
	if ready, fault, _ := p.ops.InputState(); !ready || fault != "" {
		t.Fatalf("ready %v, fault %q; want the input untouched", ready, fault)
	}
}

// Routes no grant matches, of paths the plugin was not shown, are not
// queued: behind a full queue none of them is dropped, and even under
// STRICT the input and every output stay.
func TestSourcesRoutesOutsideTheGrantsAreNotQueued(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT} {
		t.Run(loss.String(), func(t *testing.T) {
			policy := customInputPolicy(1, 0)
			policy.OnInputLoss = loss
			m, src, ops, p := sourcesManager(t, policy)
			_, r1 := twoRoutes(t, m, src, ops, p)
			before, snapshots := sortedV4(ops), snapshotCount(src)
			release := fillQueue(t, src, p, r1)
			dropped := p.worker.droppedCount()
			for i := range 8 {
				src.emit("custom-behavior", outsideRoute(t, i))
				src.emit("custom-behavior", customInputRoute(t, fmt.Sprintf("10.%d.%d.0/24", 100+i/256, i%256), "", "", true))
			}
			if n := p.worker.droppedCount() - dropped; n != 0 {
				t.Fatalf("%d routes outside the grants dropped behind a full queue", n)
			}
			p.input.sources.mu.Lock()
			recorded := len(p.input.sources.paths)
			p.input.sources.mu.Unlock()
			release()
			waitDelivered(t, m, "custom-behavior")
			if ready, fault, _ := p.ops.InputState(); !ready || fault != "" {
				t.Fatalf("ready %v, fault %q; want the input untouched", ready, fault)
			}
			if got := sortedV4(ops); !slices.Equal(got, before) || snapshotCount(src) != snapshots {
				t.Fatalf("entries %v (want %v), %d replays", got, before, snapshotCount(src)-snapshots)
			}
			if recorded > 2 {
				t.Fatalf("%d records for two paths in the grants", recorded)
			}
		})
	}
}

// A route whose contexts cannot be computed is queued, as the worker fails
// the input on it.
func TestSourcesRouteWithoutContextsIsQueued(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	broken := EncodeRouteEvent(outsideRoute(t, 0))
	broken.BgpPath.Nlri = []byte{0xff}
	if _, err := p.input.sources.policy.memberships(broken); err == nil {
		t.Skip("the policy computes the contexts of the broken route")
	}
	if _, unseen := p.input.sources.see(broken, 99); unseen {
		t.Fatal("a route whose contexts cannot be computed was not queued")
	}
	broken.BgpPath.EncodingError = "cannot encode"
	if _, unseen := p.input.sources.see(broken, 100); !unseen {
		t.Fatal("a route the host could not encode and that is in no context was queued")
	}
}

// A route no grant matches, recorded during an unpublished replay, is
// dropped: the plugin was not shown the path and would not have been
// shown this event, so the path is not lost.
func TestSourcesDroppedEventOutsideTheGrantsOfAnUnshownPathIsNoLoss(t *testing.T) {
	raw := customInputPolicy(1, 2)
	raw.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP
	policy, err := parseInputPolicy(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	tracker := newSourceTracker(policy, zap.NewNop())
	tracker.beginReplay(1)
	r := EncodeRouteEvent(outsideRoute(t, 0))
	tracker.see(r, 2)
	tracker.dropped(r, 2)
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	path := tracker.paths[sourceOf(t, outsideRoute(t, 0))]
	if path == nil {
		t.Fatal("no record during an unpublished replay")
	}
	if path.lostSeq != 0 {
		t.Fatal("the drop of an event that shows nothing lost the path")
	}
	if path.equalDrop == nil || path.equalDrop.differsFrom(nil, "", [32]byte{}) {
		t.Fatal("handing the path in no context after the drop would lose it")
	}
}

// A replay whose start is queued may already have read a path the tracker
// has no record of. A withdrawal of that path meanwhile is queued after
// the replay's copy, so the plugin does not keep the path.
func TestSourcesWithdrawalDuringAQueuedReplayStartIsQueued(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	src.setRib(vpnPath(t, "10.7.0.0/24", "fd00:2::7"))
	entered, release := stallReplay(t, p)
	go m.snapshot(p)
	waitEntered(t, entered)
	waitFor(t, "the replay's copy of the path", func() bool { return len(p.worker.queue) >= 2 })
	src.setRib()
	src.emit("custom-behavior", vpnWithdraw(t, "10.7.0.0/24"))
	release()
	waitFor(t, "the replay", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if installed(ops, "10.7.0.0/24") {
		t.Fatalf("the withdrawn path stays: %v", sortedV4(ops))
	}
}
