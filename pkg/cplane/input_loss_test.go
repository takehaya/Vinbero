package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// lossManager is a manager for the custom behavior with an input policy and
// the given SID hold, with nothing registered yet.
func lossManager(t *testing.T, hold time.Duration) (*Manager, *fakeSource, *fakeHeadendOps) {
	t.Helper()
	src, ops, sids := newFakeSource(), newFakeHeadendOps(), newFakeSIDOps()
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: ops,
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(), Locators: &fakeAllocator{},
		SIDFunctions: sids, SIDHoldTime: hold})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m, src, ops
}

// lossRegistration is the custom behavior's registration with the given
// input loss choice and stale_seconds.
func lossRegistration(loss v1.CplaneInputLoss, staleSeconds uint32) Registration {
	policy := customInputPolicy(1, 0)
	policy.OnInputLoss, policy.StaleSeconds = loss, staleSeconds
	return Registration{Name: "custom-behavior", Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope(),
		Input: policy, Config: []byte(customGroupsConfig), Backend: BackendNative,
		NativeID: native.CustomBehavior, NativeVersion: native.ImplementationVersion}
}

// T_stale is stale_seconds (0 for 5 s, at most 30), and no more than the SID
// hold covers: the hold less 25 s, and always 5 s. An unknown input loss
// choice is refused. A refusal names the setting and what it allows.
func TestStaleSecondsAgainstTheSIDHold(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hold  time.Duration
		loss  v1.CplaneInputLoss
		stale uint32
		want  time.Duration // 0: refused
		says  string
	}{
		{"no hold, default", 0, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_UNSPECIFIED, 0, 5 * time.Second, ""},
		{"no hold, 5 s", 0, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 5, 5 * time.Second, ""},
		{"no hold, 6 s", 0, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 6, 0, "settings.sid_hold_time_sec (0 s)"},
		{"short hold, 5 s", 10 * time.Second, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE, 5, 5 * time.Second, ""},
		{"40 s hold, 15 s", 40 * time.Second, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 15, 15 * time.Second, ""},
		{"40 s hold, 16 s", 40 * time.Second, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 16, 0, "exceeds the 15 s"},
		{"long hold, 30 s", time.Hour, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 30, 30 * time.Second, ""},
		{"long hold, 31 s", time.Hour, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 31, 0, "stale_seconds must be"},
		{"unknown loss choice", 0, v1.CplaneInputLoss(7), 0, 0, "unknown on_input_loss"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _ := lossManager(t, tc.hold)
			err := m.Register(context.Background(), lossRegistration(tc.loss, tc.stale))
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), tc.says) {
					t.Fatalf("refusal: %v, want one saying %q", err, tc.says)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			p := m.plugins["custom-behavior"]
			m.mu.Unlock()
			if got := p.input.tracker().stale; got != tc.want {
				t.Fatalf("T_stale %v, want %v", got, tc.want)
			}
			if remove := p.input.policy.removeOnLoss; remove != (tc.loss == v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE) {
				t.Fatalf("remove on loss %v for %v", remove, tc.loss)
			}
		})
	}
}

// lossTracker is a tracker for the custom behavior's policy with the given
// input loss choice, one path handed in "vpn" (seq 2) and group "g" naming
// it. It returns the tracker, the handed route and its handle.
func lossTracker(t *testing.T, loss v1.CplaneInputLoss) (*sourceTracker, *v1.PluginRoute, uint64) {
	t.Helper()
	raw := customInputPolicy(1, 0)
	raw.OnInputLoss = loss
	policy, err := parseInputPolicy(raw, []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	tracker := newSourceTracker(policy, zap.NewNop())
	tracker.beginReplay(1)
	r := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	key, _ := inputSDKRoute(r).BGPKey()
	h := sourceHandle(key)
	tracker.hand(key, 2, []string{"vpn"}, routeContextKey(r), routeDigest(r))
	tracker.name("g", &outputGroup{context: "vpn", sources: []uint64{h}}, true)
	if !tracker.live([]uint64{h}, "vpn") {
		t.Fatal("the handed path is not live")
	}
	return tracker, r, h
}

// The tracker's side of a drop (unit rows; the worker path is in the drop
// tests). A dropped event that differs from what was handed loses its
// path until a newer event is handed, and condemns the groups naming it:
// due at once under REMOVE, at T_stale under KEEP. One equal to what was
// handed, or superseded by a newer event, changes nothing.
func TestTrackerDrops(t *testing.T) {
	changed := func(t *testing.T) *v1.PluginRoute {
		// The same prefix and route target, another SID: the context key
		// is the same, the fingerprint is not.
		return EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::99"))
	}
	condemned := func(tracker *sourceTracker, at time.Time) (due, all int) {
		tracker.mu.Lock()
		all = len(tracker.condemned) + len(tracker.lossCondemned)
		tracker.mu.Unlock()
		d, _ := tracker.takeDue(at, false)
		tracker.mu.Lock()
		for _, c := range d {
			if c.loss {
				if tracker.lossCondemned == nil {
					tracker.lossCondemned = map[string]condemnation{}
				}
				tracker.lossCondemned[c.key] = c
			} else {
				tracker.condemned = append(tracker.condemned, c)
			}
		}
		tracker.mu.Unlock()
		return len(d), all
	}
	t.Run("a changed attribute, keep", func(t *testing.T) {
		tracker, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
		c := changed(t)
		if routeContextKey(c) != routeContextKey(r) || routeDigest(c) == routeDigest(r) {
			t.Fatal("the fixture does not change only the attributes")
		}
		tracker.see(c, 3)
		tracker.dropped(c, 3)
		if tracker.live([]uint64{h}, "vpn") {
			t.Fatal("a lost path is live")
		}
		if due, all := condemned(tracker, time.Now()); due != 0 || all != 1 {
			t.Fatalf("under keep: %d due of %d", due, all)
		}
		if due, _ := condemned(tracker, time.Now().Add(tracker.stale)); due != 1 {
			t.Fatalf("at T_stale: %d due", due)
		}
		// A newer live event handed: the path is current again.
		key, _ := inputSDKRoute(c).BGPKey()
		tracker.see(c, 4)
		tracker.hand(key, 4, []string{"vpn"}, routeContextKey(c), routeDigest(c))
		if !tracker.live([]uint64{h}, "vpn") {
			t.Fatal("still lost after a newer event was handed")
		}
	})
	t.Run("a changed attribute, remove", func(t *testing.T) {
		tracker, _, _ := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
		c := changed(t)
		tracker.see(c, 3)
		tracker.dropped(c, 3)
		if due, all := condemned(tracker, time.Now()); due != 1 || all != 1 {
			t.Fatalf("under remove: %d due of %d", due, all)
		}
	})
	t.Run("a withdrawal", func(t *testing.T) {
		tracker, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
		w := proto.Clone(r).(*v1.PluginRoute)
		w.IsWithdraw = true
		tracker.see(w, 3)
		tracker.dropped(w, 3)
		tracker.mu.Lock()
		lost := tracker.paths[h].lostSeq
		tracker.mu.Unlock()
		if lost != 3 || tracker.live([]uint64{h}, "vpn") {
			t.Fatalf("a dropped withdrawal: lost %d", lost)
		}
		// Withdrawn state is not kept under keep: the withdrawal's own
		// condemnation is due at once.
		if due, _ := condemned(tracker, time.Now()); due == 0 {
			t.Fatal("a dropped withdrawal is not removed at once under keep")
		}
	})
	t.Run("equal to what was handed", func(t *testing.T) {
		tracker, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
		same := proto.Clone(r).(*v1.PluginRoute)
		tracker.see(same, 3)
		tracker.dropped(same, 3)
		if _, all := condemned(tracker, time.Now()); all != 0 || !tracker.live([]uint64{h}, "vpn") {
			t.Fatalf("a drop equal to the handed state: %d condemned", all)
		}
	})
	t.Run("superseded by a newer event", func(t *testing.T) {
		tracker, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
		c := changed(t)
		tracker.see(c, 3)
		tracker.see(proto.Clone(r).(*v1.PluginRoute), 4)
		tracker.dropped(c, 3)
		if _, all := condemned(tracker, time.Now()); all != 0 || !tracker.live([]uint64{h}, "vpn") {
			t.Fatalf("a superseded drop: %d condemned", all)
		}
	})
	t.Run("a dropped withdrawal superseded by an advertisement", func(t *testing.T) {
		for _, handed := range []bool{false, true} {
			tracker, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
			w := proto.Clone(r).(*v1.PluginRoute)
			w.IsWithdraw = true
			tracker.see(w, 3)
			if _, all := condemned(tracker, time.Now()); all != 1 {
				t.Fatalf("the withdrawal condemned %d", all)
			}
			tracker.see(proto.Clone(r).(*v1.PluginRoute), 4)
			if handed {
				key, _ := inputSDKRoute(r).BGPKey()
				tracker.hand(key, 4, []string{"vpn"}, routeContextKey(r), routeDigest(r))
			}
			tracker.dropped(w, 3)
			if _, all := condemned(tracker, time.Now()); all != 0 || !tracker.live([]uint64{h}, "vpn") {
				t.Fatalf("handed %v: a superseded withdrawal left %d condemned", handed, all)
			}
		}
	})
	t.Run("a replay that began before the drop", func(t *testing.T) {
		tracker, _, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
		tracker.beginReplay(3)
		c := changed(t)
		tracker.see(c, 4)
		tracker.dropped(c, 4)
		tracker.published(nil)
		if tracker.live([]uint64{h}, "vpn") {
			t.Fatal("a replay that read the path before the drop cleared the loss")
		}
	})
	t.Run("a replay copy after the drop", func(t *testing.T) {
		tracker, r, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
		key, _ := inputSDKRoute(r).BGPKey()
		tracker.beginReplay(3)
		c := changed(t)
		tracker.see(c, 4)
		tracker.dropped(c, 4)
		// The replay's copy of the old state, numbered after the drop.
		tracker.hand(key, 9, []string{"vpn"}, routeContextKey(r), routeDigest(r))
		if tracker.live([]uint64{h}, "vpn") {
			t.Fatal("a replay's copy ended the loss")
		}
		tracker.see(c, 10)
		tracker.hand(key, 10, []string{"vpn"}, routeContextKey(c), routeDigest(c))
		if !tracker.live([]uint64{h}, "vpn") {
			t.Fatal("a newer live event did not end the loss")
		}
		// A replay that began after a drop hands the current state.
		back := proto.Clone(r).(*v1.PluginRoute)
		tracker.see(back, 11)
		tracker.dropped(back, 11)
		if tracker.live([]uint64{h}, "vpn") {
			t.Fatal("the second drop was not a loss")
		}
		tracker.beginReplay(12)
		tracker.hand(key, 13, []string{"vpn"}, routeContextKey(c), routeDigest(c))
		if !tracker.live([]uint64{h}, "vpn") {
			t.Fatal("a replay that began after the drop did not end the loss")
		}
	})
	t.Run("a path no group names", func(t *testing.T) {
		tracker, _, _ := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
		other := EncodeRouteEvent(vpnPath(t, "10.1.5.0/24", "fd00:2::5"))
		tracker.see(other, 3)
		tracker.dropped(other, 3)
		if _, all := condemned(tracker, time.Now()); all != 0 {
			t.Fatalf("a drop no group names: %d condemned", all)
		}
	})
	t.Run("a replay that began after the drop", func(t *testing.T) {
		tracker, _, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
		c := changed(t)
		tracker.see(c, 3)
		tracker.dropped(c, 3)
		tracker.beginReplay(5)
		tracker.published(nil)
		tracker.mu.Lock()
		path := tracker.paths[h]
		tracker.mu.Unlock()
		if path != nil && path.lostSeq != 0 {
			t.Fatalf("lost %d after a replay that read the current state", path.lostSeq)
		}
	})
}

// lossSources is sourcesManager with the given input loss choice, with
// twoRoutes' groups (10.1.0.0/24 and 10.1.1.0/24 from the plugin, "x" of
// 10.1.9.0/24 naming the first route) and a group "s" of 10.1.8.0/24
// naming no source.
func lossSources(t *testing.T, loss v1.CplaneInputLoss) (*Manager, *fakeSource, *fakeHeadendOps, *plugin, bgp.RouteEvent) {
	t.Helper()
	policy := customInputPolicy(1, 0)
	policy.OnInputLoss = loss
	m, src, ops, p := sourcesManager(t, policy)
	r0, _ := twoRoutes(t, m, src, ops, p)
	if err := putGroups(p.ops, vpnGroup("s", "vpn", "10.1.8.0/24")); err != nil {
		t.Fatal(err)
	}
	if !installed(ops, "10.1.8.0/24") {
		t.Fatal("the sourceless group was not installed")
	}
	return m, src, ops, p, r0
}

// stallReplay makes the worker wait before it prepares the next batch
// that starts a replay: after the input cleanup, which runs before every
// batch, and before the replay is handed over. It survives a restart,
// which replaces only the guest call.
func stallReplay(t *testing.T, p *plugin) (entered chan struct{}, release func()) {
	t.Helper()
	entered, gate := make(chan struct{}), make(chan struct{})
	var once, enter sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	installed := make(chan struct{})
	if !p.worker.submitBarrier(func() {
		real := p.worker.prepare
		p.worker.prepare = func(batch *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
			for _, ev := range batch.Events {
				if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY {
					enter.Do(func() {
						close(entered)
						<-gate
					})
				}
			}
			return real(batch)
		}
		close(installed)
	}) {
		t.Fatal("could not install the replay stall")
	}
	<-installed
	return entered, release
}

// v4 is the plugin's installed prefixes, for messages.
func v4(ops *fakeHeadendOps) []string { return sortedV4(ops) }

// A dropped update changes only the groups naming its source.
// The sourceless outputs are removed and the replay restates the rest;
// between the two, the groups of other sources stay, and the affected one
// stays under keep and goes at once under remove.
func TestQueueDropKeepsTheGroupsOfOtherSources(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		t.Run(loss.String(), func(t *testing.T) {
			m, src, ops, p, r0 := lossSources(t, loss)
			replay, releaseReplay := stallReplay(t, p)
			release := fillQueue(t, src, p, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
			changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
			src.setRib(r0, changed)
			dropped := p.worker.droppedCount()
			src.emit("custom-behavior", changed)
			if p.worker.droppedCount() == dropped {
				t.Fatal("the update was not dropped")
			}
			remove := loss == v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE
			if remove {
				waitFor(t, "the affected group's removal", func() bool { return !installed(ops, "10.1.1.0/24") })
			}
			release()
			waitEntered(t, replay)
			for _, prefix := range []string{"10.1.0.0/24", "10.1.9.0/24"} {
				if !installed(ops, prefix) {
					t.Fatalf("a group of an untouched source went: %v", v4(ops))
				}
			}
			if installed(ops, "10.1.8.0/24") {
				t.Fatalf("the sourceless group stayed: %v", v4(ops))
			}
			if installed(ops, "10.1.1.0/24") == remove {
				t.Fatalf("the affected group under %v: %v", loss, v4(ops))
			}
			releaseReplay()
			waitFor(t, "the replay", func() bool {
				st, _ := m.StatsFor("custom-behavior")
				return st.DeliveryIdle && st.InputReady
			})
			// The replay restated what the plugin declares; "x" it never
			// declared, and the end of the replay removed it.
			if got := v4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
				t.Fatalf("after the replay: %v", got)
			}
		})
	}
}

// Under keep, an affected group the plugin has not caught up on is
// removed at T_stale from the drop, the others stay.
func TestQueueDropKeepsAnAffectedGroupForTStale(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	setStale(p, 300*time.Millisecond)
	_, releaseReplay := stallReplay(t, p)
	release := fillQueue(t, src, p, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
	src.setRib(r0, changed)
	droppedAt := time.Now()
	src.emit("custom-behavior", changed)
	waitFor(t, "the removal at T_stale", func() bool { return !installed(ops, "10.1.1.0/24") })
	if since := time.Since(droppedAt); since < 300*time.Millisecond {
		t.Fatalf("removed %v after the drop, before T_stale", since)
	}
	for _, prefix := range []string{"10.1.0.0/24", "10.1.9.0/24"} {
		if !installed(ops, prefix) {
			t.Fatalf("a group of an untouched source went: %v", v4(ops))
		}
	}
	release()
	releaseReplay()
	waitFor(t, "the replay", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if got := v4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
		t.Fatalf("after the replay: %v", got)
	}
}

// An update that says what the plugin already has, dropped while a replay is
// under way, is no loss: the replay's start emptied the record of what was
// handed, not the groups declared from it. A replay that takes longer than
// T_stale then keeps them all.
func TestUnchangedDropDuringAReplayKeepsTheGroup(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		t.Run(loss.String(), func(t *testing.T) {
			m, src, ops, p, r0 := lossSources(t, loss)
			const stale = 200 * time.Millisecond
			setStale(p, stale)
			r1 := vpnPath(t, "10.1.1.0/24", "fd00:2::2")
			// The guest call that is handed the replay's start waits.
			entered, gate := make(chan struct{}), make(chan struct{})
			var enter, open sync.Once
			release := func() { open.Do(func() { close(gate) }) }
			t.Cleanup(release)
			script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
				for _, ev := range batch.Events {
					if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY {
						enter.Do(func() { close(entered); <-gate })
					}
				}
				return call()
			})
			fill := fillQueue(t, src, p, r0)
			src.emit("custom-behavior", r0) // dropped: a replay is owed
			fill()
			waitEntered(t, entered)
			batch := m.routeBatch(r1)
			p.input.tracker().see(batch.Events[0].Route, batch.Events[0].Sequence)
			p.worker.reportDrop(delivery{batch: batch, live: true})
			time.Sleep(2 * stale)
			for _, prefix := range []string{"10.1.0.0/24", "10.1.1.0/24"} {
				if !installed(ops, prefix) {
					t.Fatalf("a group whose route did not change went: %v", v4(ops))
				}
			}
			release()
			waitFor(t, "the replay", func() bool {
				st, _ := m.StatsFor("custom-behavior")
				return st.DeliveryIdle && st.InputReady
			})
			if got := v4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
				t.Fatalf("after the replay: %v", got)
			}
		})
	}
}

// A replay handed the plugin a changed route, and the live event saying the same
// is dropped before the replay is published. The plugin's declaration waited for
// the publication, which the drop puts off, so the installed group still says the
// old value: it goes at T_stale under keep and at once under remove, however
// long the next replay takes. A dropped event saying the old value leaves it.
func TestDropAfterTheReplaysCopyIsComparedWithTheInstalledGroup(t *testing.T) {
	const prefix, oldSID, newSID = "10.1.1.0/24", "fd00:2::2", "fd00:2::99"
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		for _, dropped := range []string{oldSID, newSID} {
			t.Run(loss.String()+"/"+dropped, func(t *testing.T) {
				m, src, ops, p, r0 := lossSources(t, loss)
				const stale = 200 * time.Millisecond
				setStale(p, stale)
				src.setRib(r0, vpnPath(t, prefix, newSID))
				// The first replay stops with everything handed; the second, which
				// the drop asks for, before its start is handled.
				handed, second := make(chan struct{}), make(chan struct{})
				firstGate, secondGate := make(chan struct{}), make(chan struct{})
				var first, last sync.Once
				open := func() { first.Do(func() { close(firstGate) }) }
				release := func() { open(); last.Do(func() { close(secondGate) }) }
				t.Cleanup(release)
				var starts int
				ready := make(chan struct{})
				if !p.worker.submitBarrier(func() {
					prepare, call := p.worker.prepare, p.worker.handler
					p.worker.prepare = func(batch *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
						for _, ev := range batch.Events {
							if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY {
								if starts++; starts == 2 {
									close(second)
									<-secondGate
								}
							}
						}
						return prepare(batch)
					}
					p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
						var batch v1.PluginEventBatch
						if err := proto.Unmarshal(raw, &batch); err != nil {
							return nil, err
						}
						for _, ev := range batch.Events {
							if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY && starts == 1 {
								close(handed)
								<-firstGate
							}
						}
						return call(ctx, raw)
					}
					close(ready)
				}) {
					t.Fatal("could not install the stalls")
				}
				<-ready
				fill := fillQueue(t, src, p, r0)
				src.emit("custom-behavior", r0) // dropped: a replay is owed
				fill()
				waitEntered(t, handed)
				if !installed(ops, prefix) {
					t.Fatalf("the group went before the drop: %v", v4(ops))
				}
				batch := m.routeBatch(vpnPath(t, prefix, dropped))
				p.input.tracker().see(batch.Events[0].Route, batch.Events[0].Sequence)
				p.worker.reportDrop(delivery{batch: batch, live: true})
				open()
				waitEntered(t, second)
				if dropped == newSID {
					waitFor(t, "the removal of the group that says the old value", func() bool { return !installed(ops, prefix) })
				} else {
					time.Sleep(2 * stale)
					if !installed(ops, prefix) {
						t.Fatalf("the group went, though the newest route is the one it was declared from: %v", v4(ops))
					}
				}
				if !installed(ops, "10.1.0.0/24") {
					t.Fatalf("a group of an untouched source went: %v", v4(ops))
				}
				release()
				waitFor(t, "the replay", func() bool {
					st, _ := m.StatsFor("custom-behavior")
					return st.DeliveryIdle && st.InputReady
				})
				if got := v4(ops); !slices.Equal(got, []string{"10.1.0.0/24", prefix}) {
					t.Fatalf("after the replay: %v", got)
				}
			})
		}
	}
}

// The plugin was handed a changed route, and a live event saying the same is
// dropped before the plugin applied what it declares from it. The drop
// discards that declaration, so the installed group still says the old value:
// it goes at T_stale under keep and at once under remove, even if the replay
// the drop asks for is slow. The group of a route that did not change stays.
func TestDropWhileThePluginDeclaresFromTheSameRoute(t *testing.T) {
	const prefix, newSID = "10.1.1.0/24", "fd00:2::99"
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		t.Run(loss.String(), func(t *testing.T) {
			m, src, ops, p, r0 := lossSources(t, loss)
			setStale(p, 200*time.Millisecond)
			declaring, replaying := make(chan struct{}), make(chan struct{})
			declare, replay := make(chan struct{}), make(chan struct{})
			var first, last sync.Once
			goOn := func() { first.Do(func() { close(declare) }) }
			release := func() { goOn(); last.Do(func() { close(replay) }) }
			t.Cleanup(release)
			ready := make(chan struct{})
			if !p.worker.submitBarrier(func() {
				prepare, call := p.worker.prepare, p.worker.handler
				var replayed, declared bool
				p.worker.prepare = func(batch *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
					for _, ev := range batch.Events {
						if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY && !replayed {
							replayed = true
							close(replaying)
							<-replay
						}
					}
					return prepare(batch)
				}
				p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
					if !declared {
						declared = true
						close(declaring)
						<-declare
					}
					return call(ctx, raw)
				}
				close(ready)
			}) {
				t.Fatal("could not install the stalls")
			}
			<-ready
			changed := vpnPath(t, prefix, newSID)
			src.setRib(r0, changed)
			src.emit("custom-behavior", changed)
			waitEntered(t, declaring)
			batch := m.routeBatch(vpnPath(t, prefix, newSID))
			p.input.tracker().see(batch.Events[0].Route, batch.Events[0].Sequence)
			p.worker.reportDrop(delivery{batch: batch, live: true})
			goOn()
			waitEntered(t, replaying)
			waitFor(t, "the removal of the group that says the old value", func() bool { return !installed(ops, prefix) })
			if !installed(ops, "10.1.0.0/24") {
				t.Fatalf("the group of an unchanged route went: %v", v4(ops))
			}
			release()
			waitFor(t, "the replay", func() bool {
				st, _ := m.StatsFor("custom-behavior")
				return st.DeliveryIdle && st.InputReady
			})
			if got := v4(ops); !slices.Contains(got, prefix) || !slices.Contains(got, "10.1.0.0/24") {
				t.Fatalf("after the replay: %v", got)
			}
		})
	}
}

// The tracker's side of a drop while a replay is unpublished. No group is
// applied then, so the installed ones say what the plugin had before the
// replay: a drop of that very value leaves the groups declared from it, and
// any other leaves none, whatever the replay handed since. Whether the path
// is live is judged by what the replay hands.
func TestTrackerDropsDuringAReplay(t *testing.T) {
	const prefix, oldSID, newSID = "10.1.0.0/24", "fd00:2::1", "fd00:2::99"
	a, b := EncodeRouteEvent(vpnPath(t, prefix, oldSID)), EncodeRouteEvent(vpnPath(t, prefix, newSID))
	key, _ := inputSDKRoute(a).BGPKey()
	h := sourceHandle(key)
	hand := func(tr *sourceTracker, r *v1.PluginRoute, seq uint64, contexts ...string) {
		tr.hand(key, seq, contexts, routeContextKey(r), routeDigest(r))
	}
	drop := func(tr *sourceTracker, r *v1.PluginRoute, seq uint64) {
		tr.see(r, seq)
		tr.dropped(r, seq)
	}
	name := func(tr *sourceTracker) *outputGroup {
		_, gen := tr.declarable(&v1.PluginGroupReplace{Key: "g", Context: "vpn", Sources: []uint64{h}, Headends: []*v1.PluginHeadendEntry{{}}})
		g := &outputGroup{context: "vpn", sources: []uint64{h}, gen: gen}
		tr.name("g", g, true)
		return g
	}
	const (
		dead    = 1 << iota // the path is not live after the steps
		gone                // the group goes, at T_stale under keep and at once under remove
		unshown             // publishing the replay removes the group
	)
	for _, tc := range []struct {
		name string
		do   func(tr *sourceTracker) // a second replay began at seq 10; the group is declared from a
		want int
	}{
		{"the same value", func(tr *sourceTracker) { drop(tr, a, 11) }, dead | unshown}, // not handed yet
		{"the same value, then the copy", func(tr *sourceTracker) { drop(tr, a, 11); hand(tr, a, 10, "vpn") }, 0},
		{"the same value after the copy", func(tr *sourceTracker) { hand(tr, a, 10, "vpn"); drop(tr, a, 11) }, 0},
		{"another value", func(tr *sourceTracker) { drop(tr, b, 11) }, dead | gone | unshown},
		{"another value, then an older copy", func(tr *sourceTracker) { drop(tr, b, 11); hand(tr, a, 10, "vpn") }, dead | gone | unshown},
		{"another value the replay handed", func(tr *sourceTracker) { hand(tr, b, 10, "vpn"); drop(tr, b, 11) }, gone},
		{"the same value after the replay handed another", func(tr *sourceTracker) { hand(tr, b, 10, "vpn"); drop(tr, a, 11) }, dead | unshown},
		{"the same value, then another copy", func(tr *sourceTracker) { drop(tr, a, 11); hand(tr, b, 10, "vpn") }, dead | unshown},
		{"the same value, handed in no context", func(tr *sourceTracker) { hand(tr, a, 10); drop(tr, a, 11) }, dead | unshown},
		{"the same value in a second attempt", func(tr *sourceTracker) {
			hand(tr, b, 10, "vpn")
			tr.beginReplay(12)
			drop(tr, a, 13)
			hand(tr, a, 12, "vpn")
		}, 0},
		{"another value in a second attempt", func(tr *sourceTracker) {
			hand(tr, b, 10, "vpn")
			tr.beginReplay(12)
			drop(tr, b, 13)
		}, dead | gone | unshown},
	} {
		for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
			t.Run(tc.name+"/"+loss.String(), func(t *testing.T) {
				raw := customInputPolicy(1, 0)
				raw.OnInputLoss = loss
				policy, err := parseInputPolicy(raw, []bgp.Family{bgp.FamilyVPNv4})
				if err != nil {
					t.Fatal(err)
				}
				tr := newSourceTracker(policy, zap.NewNop())
				hand(tr, a, 1, "vpn")
				g := name(tr)
				groups := map[string]*outputGroup{"g": g}
				tr.beginReplay(10)
				tc.do(tr)
				if live := tr.live([]uint64{h}, "vpn"); live == (tc.want&dead != 0) {
					t.Errorf("live: %v", live)
				}
				at := time.Now()
				if loss == v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP {
					if due, _ := tr.takeDue(at, false); len(due) != 0 {
						t.Errorf("due before T_stale under keep: %+v", due)
					}
					at = at.Add(tr.stale)
				}
				due, _ := tr.takeDue(at, false)
				if removed := len(due) == 1 && due[0].gen > g.gen; removed != (tc.want&gone != 0) || len(due) > 1 {
					t.Errorf("removed for the loss: %v (%+v)", removed, due)
				}
				if left, _, _ := tr.published(groups); (len(left) == 1) != (tc.want&unshown != 0) {
					t.Errorf("removed at the publication: %v", left)
				}
			})
		}
	}

	policy, err := parseInputPolicy(customInputPolicy(1, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("the group is older than what the plugin was handed", func(t *testing.T) {
		tr := newSourceTracker(policy, zap.NewNop())
		hand(tr, a, 1, "vpn")
		g := name(tr)
		hand(tr, b, 2, "vpn") // nothing was declared from it
		tr.beginReplay(10)
		drop(tr, b, 11)
		if due, _ := tr.takeDue(time.Now().Add(tr.stale), false); len(due) != 1 || due[0].gen <= g.gen {
			t.Fatalf("the group declared from the older value stays: %+v", due)
		}
	})
	// The registration is updated while the plugin declares from b: the
	// registry switched before the apply, so the declaration is discarded and
	// the group its successor adopts still says a. The drop may come before
	// the successor's replay begins.
	for _, begun := range []bool{true, false} {
		for _, adoptFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("the declaration was lost to a handoff/replay begun=%t/adopted before the drop=%t", begun, adoptFirst), func(t *testing.T) {
				old, tr := newSourceTracker(policy, zap.NewNop()), newSourceTracker(policy, zap.NewNop())
				hand(old, a, 1, "vpn")
				groups := map[string]*outputGroup{"g": name(old)}
				hand(old, b, 2, "vpn")
				old.handOver(tr)
				if begun {
					tr.beginReplay(10)
				}
				if adoptFirst {
					tr.adopt(groups)
				}
				drop(tr, b, 11)
				if !adoptFirst {
					tr.adopt(groups)
				}
				if due, _ := tr.takeDue(time.Now().Add(tr.stale), false); len(due) != 1 || due[0].gen <= groups["g"].gen {
					t.Fatalf("the group declared from the older value stays: %+v", due)
				}
			})
		}
	}
	t.Run("no replay, the group was declared from what was dropped", func(t *testing.T) {
		tr := newSourceTracker(policy, zap.NewNop())
		hand(tr, a, 1, "vpn")
		hand(tr, b, 2, "vpn")
		name(tr)
		drop(tr, b, 11)
		if due, _ := tr.takeDue(time.Now().Add(tr.stale), false); len(due) != 0 {
			t.Fatalf("an up-to-date group goes: %+v", due)
		}
	})
	t.Run("equal drops do not bring a later loss forward", func(t *testing.T) {
		tr := newSourceTracker(policy, zap.NewNop())
		hand(tr, a, 1, "vpn")
		name(tr)
		for i := range uint64(2 * maxLossMarks) {
			drop(tr, a, 2+i)
		}
		path := tr.paths[h]
		for i := range path.losses { // all that was half of T_stale ago
			path.losses[i].at = path.losses[i].at.Add(-tr.stale / 2)
		}
		hand(tr, b, 100, "vpn")
		_, gen := tr.declarable(&v1.PluginGroupReplace{Key: "g", Context: "vpn", Sources: []uint64{h}, Headends: []*v1.PluginHeadendEntry{{}}})
		drop(tr, a, 101) // differs from b, before the declaration checked above is applied
		tr.name("g", &outputGroup{context: "vpn", sources: []uint64{h}, gen: gen}, true)
		now := time.Now()
		if due, _ := tr.takeDue(now.Add(tr.stale*3/4), false); len(due) != 0 {
			t.Fatalf("the group goes before T_stale: %+v", due)
		}
		if due, _ := tr.takeDue(now.Add(tr.stale), false); len(due) != 1 {
			t.Fatalf("the group stays past T_stale: %+v", due)
		}
	})
	t.Run("a replay that does not hand the path loses it", func(t *testing.T) {
		tr := newSourceTracker(policy, zap.NewNop())
		hand(tr, a, 1, "vpn")
		tr.beginReplay(10)
		drop(tr, a, 11)
		tr.published(nil)
		if !tr.lossAffects(nil) {
			t.Fatal("the plugin lacks the path, and nothing says so")
		}
	})
	t.Run("a path that is gone is forgotten when the replay is published", func(t *testing.T) {
		tr := newSourceTracker(policy, zap.NewNop())
		hand(tr, a, 1, "vpn")
		tr.beginReplay(10)
		tr.published(nil)
		if n := len(tr.paths); n != 0 {
			t.Fatalf("%d paths kept", n)
		}
	})
}

// A trap removes the sourceless outputs and keeps the groups naming a
// source for the restart's replay. They are affected from the
// trap: under keep removed at T_stale if the replay does not restate them
// by then, under remove at once.
func TestTrapKeepsTheGroupsNamingASource(t *testing.T) {
	for _, tc := range []struct {
		loss  v1.CplaneInputLoss
		stale time.Duration
		kept  bool
	}{
		{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, time.Minute, true},
		{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 300 * time.Millisecond, false},
		{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE, time.Minute, false},
	} {
		t.Run(tc.loss.String()+"/"+tc.stale.String(), func(t *testing.T) {
			m, src, ops, p, r0 := lossSources(t, tc.loss)
			setStale(p, tc.stale)
			replay, releaseReplay := stallReplay(t, p)
			changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
			var trapped sync.Once
			script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
				// The first call after this is the one handed the update.
				var err error
				trapped.Do(func() { err = errors.New("trap") })
				if err != nil {
					return nil, err
				}
				return call()
			})
			src.setRib(r0, changed)
			src.emit("custom-behavior", changed)
			waitEntered(t, replay)
			if installed(ops, "10.1.8.0/24") {
				t.Fatalf("the sourceless group stayed: %v", v4(ops))
			}
			sourced := []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}
			if tc.kept {
				for _, prefix := range sourced {
					if !installed(ops, prefix) {
						t.Fatalf("a group naming a source went at the trap: %v", v4(ops))
					}
				}
			} else {
				waitFor(t, "the affected groups' removal", func() bool {
					return !slices.ContainsFunc(sourced, func(prefix string) bool { return installed(ops, prefix) })
				})
			}
			releaseReplay()
			waitFor(t, "the replay", func() bool {
				st, _ := m.StatsFor("custom-behavior")
				return st.DeliveryIdle && st.InputReady
			})
			if got := v4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
				t.Fatalf("after the replay: %v", got)
			}
		})
	}
}

// storeKeys is the keys of the groups the plugin's store holds.
func storeKeys(p *plugin) []string {
	p.ops.applyMu.Lock()
	defer p.ops.applyMu.Unlock()
	return slices.Sorted(maps.Keys(p.ops.groups.groups))
}

// dueCleanupNow makes a failed input cleanup due and wakes the sweeper.
func dueCleanupNow(p *plugin) {
	t := p.input.sources
	t.mu.Lock()
	owed := t.cleanupOwed
	t.cleanupAt = time.Now()
	t.mu.Unlock()
	if owed {
		t.wake()
	}
}

// A failed cleanup leaves what it was to remove out of the store, keeps
// the groups naming a source tracked, and is retried by the sweeper while
// the worker is busy.
func TestFailedSparingCleanupIsRetriedByTheSweeper(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	replay, releaseReplay := stallReplay(t, p)
	ops.failDelete("10.1.8.0/24")
	release := fillQueue(t, src, p, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
	src.setRib(r0, changed)
	src.emit("custom-behavior", changed)
	release()
	// The worker's attempt before the next batch failed; it now waits on the
	// replay's start, so only the sweeper retries.
	waitEntered(t, replay)
	if _, _, pending := p.ops.InputState(); !pending || !installed(ops, "10.1.8.0/24") {
		t.Fatalf("the cleanup did not fail: pending %v, %v", pending, v4(ops))
	}
	if keys := storeKeys(p); slices.Contains(keys, "s") || !slices.Contains(keys, "x") {
		t.Fatalf("store after a failed cleanup: %v", keys)
	}
	ops.mu.Lock()
	ops.failDel = ""
	ops.mu.Unlock()
	dueCleanupNow(p)
	waitFor(t, "the sweeper's retry", func() bool {
		_, _, pending := p.ops.InputState()
		return !pending && !installed(ops, "10.1.8.0/24")
	})
	for _, prefix := range []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"} {
		if !installed(ops, prefix) {
			t.Fatalf("the retry removed a kept group: %v", v4(ops))
		}
	}
	releaseReplay()
	waitFor(t, "the replay", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
}

// A strict cleanup (INPUT_INCOMPLETE) removes every group. One whose
// removal failed is retried on the sweeper's timer, not only before the
// next batch.
func TestFailedStrictCleanupIsRetriedByTheSweeper(t *testing.T) {
	_, _, ops, p, _ := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	ops.failDelete("10.1.9.0/24")
	if err := p.ops.failInput("input incomplete"); err == nil {
		t.Fatal("the cleanup did not fail")
	}
	if keys := storeKeys(p); len(keys) != 0 {
		t.Fatalf("store after a strict cleanup: %v", keys)
	}
	if !installed(ops, "10.1.9.0/24") {
		t.Fatal("the failing removal went")
	}
	ops.mu.Lock()
	ops.failDel = ""
	ops.mu.Unlock()
	dueCleanupNow(p)
	waitFor(t, "the sweeper's retry", func() bool { return len(v4(ops)) == 0 })
}

// The drop on a hold overflow or at the end of the hold's drain is the
// same drop as the live submit's: it marks the source lost and the input
// lost for keep, remove, and strict policies alike.
func TestHoldDropIsTheLiveDrop(t *testing.T) {
	check := func(t *testing.T, loss v1.CplaneInputLoss, ops *fakeHeadendOps, p *plugin, changed bgp.RouteEvent) {
		t.Helper()
		ready, fault, _ := p.ops.InputState()
		if ready || fault == "" {
			t.Fatalf("the input after a hold drop: ready %v, fault %q", ready, fault)
		}
		h := sourceOf(t, changed)
		if loss == v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT {
			waitFor(t, "strict hold drop removes all groups", func() bool {
				return !installed(ops, "10.1.0.0/24") && !installed(ops, "10.1.1.0/24")
			})
			return
		}
		if p.input.tracker().live([]uint64{h}, "vpn") {
			t.Fatal("the dropped source is live")
		}
		if loss == v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE {
			waitFor(t, "remove hold drop removes affected group", func() bool { return !installed(ops, "10.1.1.0/24") })
		}
	}
	for _, loss := range []v1.CplaneInputLoss{
		v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP,
		v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE,
		v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT,
	} {
		t.Run(loss.String()+"/hold_overflow", func(t *testing.T) {
			_, src, ops, p, _ := lossSources(t, loss)
			setStale(p, time.Minute)
			_, releaseReplay := stallReplay(t, p)
			defer releaseReplay()
			changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
			p.worker.mu.Lock()
			p.worker.holding = true
			for len(p.worker.pending) < deliveryQueueDepth {
				p.worker.pending = append(p.worker.pending, delivery{batch: &v1.PluginEventBatch{}, live: true})
			}
			p.worker.heldCount = deliveryQueueDepth
			p.worker.mu.Unlock()
			t.Cleanup(func() {
				p.worker.mu.Lock()
				p.worker.holding = false
				p.worker.pending = nil
				p.worker.heldCount = 0
				p.worker.mu.Unlock()
			})
			src.emit("custom-behavior", changed)
			check(t, loss, ops, p, changed)
		})
		t.Run(loss.String()+"/drain_report_drop", func(t *testing.T) {
			m, _, ops, p, _ := lossSources(t, loss)
			setStale(p, time.Minute)
			_, releaseReplay := stallReplay(t, p)
			defer releaseReplay()
			changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
			batch := m.routeBatch(changed)
			r := batch.Events[0].Route
			p.input.tracker().see(r, batch.Events[0].Sequence)
			p.worker.reportDrop(delivery{batch: batch, live: true})
			check(t, loss, ops, p, changed)
		})
	}
}

// repairSoon makes the sweeper's full apply of the keyed groups run every
// d, the first one now.
func repairSoon(p *plugin, d time.Duration) {
	p.ops.applyMu.Lock()
	p.ops.groupsRepairEvery, p.ops.groupsRepairAt = d, time.Now()
	p.ops.applyMu.Unlock()
	p.input.sweeper.wake()
}

// An owner whose groups do not change still gets the full apply that
// repairs an entry changed behind the reconciler; one that fails waits
// for the next, and the groups stay.
func TestGroupsAreRepairedWithoutADeclaration(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	ops.mu.Lock()
	ops.failOn = maskKey("10.1.9.0/24")
	ops.mu.Unlock()
	if err := ops.DeleteHeadendV4("10.1.9.0/24", p.ops.owner); err != nil {
		t.Fatal(err)
	}
	repairSoon(p, 50*time.Millisecond)
	waitFor(t, "a failed repair", func() bool {
		p.ops.applyMu.Lock()
		defer p.ops.applyMu.Unlock()
		return p.ops.groupsRepairAt.After(time.Now())
	})
	if installed(ops, "10.1.9.0/24") {
		t.Fatal("the repair did not fail")
	}
	if keys := storeKeys(p); !slices.Contains(keys, "x") {
		t.Fatalf("a failed repair dropped the group: %v", keys)
	}
	ops.mu.Lock()
	ops.failOn = ""
	ops.mu.Unlock()
	waitFor(t, "the next repair", func() bool { return installed(ops, "10.1.9.0/24") })
}

// A blocking submission to a stopped worker is refused, never accepted at
// random into a queue nobody reads, and snapshotFor reports the refusal.
func TestStoppedWorkerRefusesBlockingSubmissions(t *testing.T) {
	w := newWorker("stopped", zap.NewNop(), func(context.Context, []byte) ([]byte, error) { return nil, nil },
		func(error) {}, func(*v1.PluginEventStatus) {}, nil, 0, nil)
	w.close()
	for i := range 200 {
		if w.submitBarrier(func() {}) {
			t.Fatalf("submission %d to a stopped worker was accepted", i)
		}
	}
	if !w.caughtUp() {
		t.Fatal("a refused submission is still counted as pending")
	}
	m, _, _, p := sourcesManager(t, customInputPolicy(1, 0))
	p.worker.close()
	if err := m.snapshotFor("custom-behavior"); err == nil {
		t.Fatal("snapshotFor succeeded on a stopped worker")
	}
}

// A dropped event without a path identity is a strict loss: no source can
// be judged for it.
func TestDroppedEventWithoutIdentityIsStrict(t *testing.T) {
	m, _, ops, p, _ := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	_, releaseReplay := stallReplay(t, p)
	defer releaseReplay()
	p.worker.onDrop(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: m.seq.Add(1), Route: &v1.PluginRoute{Family: "vpnv4"},
	}}})
	// The drop arms the sweeper, whose cleanup may run before or after
	// this point and clears the strict flag once it succeeds: judge the
	// loss by what a cleanup leaves. A sparing one keeps "x", which names
	// a source.
	p.input.sweeper.waitIdle()
	if err := p.ops.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	if got := v4(ops); len(got) != 0 {
		t.Fatalf("the loss is not strict: the cleanup kept %v", got)
	}
}

// A strict loss that arrives while a sparing cleanup runs is not cleared
// by that cleanup's success.
func TestStrictLossDuringASparingCleanup(t *testing.T) {
	_, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	putLocalSID(t, p)
	_, releaseReplay := stallReplay(t, p)
	defer releaseReplay()
	entered, gate := make(chan struct{}), make(chan struct{})
	var enter sync.Once
	var mu sync.Mutex
	var deleted []string
	sidsAtSourced := -1
	ops.mu.Lock()
	ops.beforeDelete = func(prefix string) {
		mu.Lock()
		deleted = append(deleted, prefix)
		if prefix == "10.1.0.0/24" && sidsAtSourced < 0 {
			sidsAtSourced = p.ops.localSIDs.LiveCount(p.ops.owner)
		}
		mu.Unlock()
		if prefix == "10.1.8.0/24" {
			enter.Do(func() {
				close(entered)
				<-gate
			})
		}
	}
	ops.mu.Unlock()
	p.ops.noteInputLoss()
	// The worker runs the sparing cleanup before its next batch.
	src.emit("custom-behavior", r0)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the sparing cleanup did not start")
	}
	p.ops.noteStrictInputLoss()
	close(gate)
	waitFor(t, "the strict cleanup", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Contains(deleted, "10.1.0.0/24")
	})
	// The strict removal releases the local SIDs last.
	mu.Lock()
	held := sidsAtSourced
	mu.Unlock()
	if held != 1 {
		t.Fatalf("local SIDs held when the sourced group was removed: %d, want 1", held)
	}
	waitFor(t, "the local SID's release", func() bool { return p.ops.localSIDs.LiveCount(p.ops.owner) == 0 })
}

// When a sparing cleanup has finished pruning sourceless headends and is
// waiting on LocalSIDSet.opMu, a concurrent strict promotion stops
// ReleaseOwnerIf before any local SID is removed and removes all sourced
// headends first.
func TestStrictEscalationWhileWaitingForSIDLock(t *testing.T) {
	_, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	putLocalSID(t, p)
	// Hold LocalSIDSet.opMu so the sparing cleanup blocks at ReleaseOwnerIf
	// after deleting the sourceless headend.
	p.ops.localSIDs.opMu.Lock()
	opMuHeld := true
	defer func() {
		if opMuHeld {
			p.ops.localSIDs.opMu.Unlock()
		}
	}()
	sourcelessDeleted := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var deleted []string
	sidsAtSourced := -1
	ops.mu.Lock()
	ops.beforeDelete = func(prefix string) {
		mu.Lock()
		deleted = append(deleted, prefix)
		if prefix == "10.1.0.0/24" && sidsAtSourced < 0 {
			sidsAtSourced = p.ops.localSIDs.LiveCount(p.ops.owner)
		}
		mu.Unlock()
		if prefix == "10.1.8.0/24" {
			once.Do(func() { close(sourcelessDeleted) })
		}
	}
	ops.mu.Unlock()
	p.ops.noteInputLoss()
	src.emit("custom-behavior", r0)
	select {
	case <-sourcelessDeleted:
	case <-time.After(5 * time.Second):
		t.Fatal("sparing cleanup did not prune the sourceless headend")
	}
	// Promote to strict while LocalSIDSet.opMu is still held, then release it.
	p.ops.noteStrictInputLoss()
	opMuHeld = false
	p.ops.localSIDs.opMu.Unlock()
	waitFor(t, "strict cleanup removes sourced headend", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Contains(deleted, "10.1.0.0/24")
	})
	mu.Lock()
	held := sidsAtSourced
	mu.Unlock()
	if held != 1 {
		t.Fatalf("local SIDs held when the sourced group was removed after opMu wait: %d, want 1", held)
	}
	waitFor(t, "local SID released after sourced headends", func() bool {
		return p.ops.localSIDs.LiveCount(p.ops.owner) == 0
	})
}

// putLocalSID gives the plugin one local SID, as its own declaration would,
// and waits until the worker has handed the plugin the event that answers it.
func putLocalSID(t *testing.T, p *plugin) {
	t.Helper()
	g, err := p.ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID))
	if err != nil {
		t.Fatal(err)
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{LocalSids: []*v1.PluginLocalSid{{Name: "self", Locator: "main", Slot: 33, AuxRaw: []byte{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.ops.ApplyPut(g, chunk); err != nil {
		t.Fatal(err)
	}
	if err = p.ops.ApplyCommit(g); err != nil {
		t.Fatal(err)
	}
	if n := p.ops.localSIDs.LiveCount(p.ops.owner); n != 1 {
		t.Fatalf("local SIDs after the declaration: %d", n)
	}
	onWorker(t, p, func() {})
}

// The sweeper's retry of a dead plugin's cleanup finishes the dead
// generation.
func TestSweeperRetryFinishesTheDeadCleanup(t *testing.T) {
	m, _, ops, _, p := deadSetup(t, BackendNative)
	ops.failDelete("10.1.0.0/24")
	kill(t, m, p)
	clearDeleteFailure(ops)
	dueCleanupNow(p)
	waitFor(t, "the dead generation's end", func() bool { return p.ops.generation() == genDeadRemoved })
	if got := v4(ops); len(got) != 0 {
		t.Fatalf("after the dead cleanup: %v", got)
	}
}

// lossCondemned is the tracker's condemnations of key.
func lossCondemned(tracker *sourceTracker, key string) []condemnation {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	out := slices.DeleteFunc(slices.Clone(tracker.condemned), func(c condemnation) bool { return c.key != key })
	if c, ok := tracker.lossCondemned[key]; ok {
		out = append(out, c)
	}
	return out
}

// assertLossCondemned checks that key is condemned once, from the loss at
// or before lossBy: due at once under remove, at that time plus T_stale
// under keep.
func assertLossCondemned(t *testing.T, tracker *sourceTracker, key string, lossBy time.Time) {
	t.Helper()
	got := lossCondemned(tracker, key)
	if len(got) != 1 {
		t.Fatalf("condemnations of %q: %d, want 1", key, len(got))
	}
	c := got[0]
	if c.at.After(lossBy) {
		t.Fatalf("condemned from %v, after the loss (by %v)", c.at, lossBy)
	}
	if c.due != tracker.policy.removeOnLoss {
		t.Fatalf("due at once: %v, under remove: %v", c.due, tracker.policy.removeOnLoss)
	}
}

// handedOver is a tracker that took over from one holding the handed path
// h, with a group stamped before anything below, as the registry's swap
// leaves it: the successor holds the paths, and adopts the group later.
func handedOver(t *testing.T, loss v1.CplaneInputLoss) (*sourceTracker, *outputGroup, uint64) {
	t.Helper()
	old, _, h := lossTracker(t, loss)
	old.mu.Lock()
	g := &outputGroup{context: "vpn", sources: []uint64{h}, gen: old.gen}
	old.mu.Unlock()
	next := newSourceTracker(old.policy, zap.NewNop())
	old.handOver(next)
	return next, g, h
}

// catchUp hands the path's newest event, as the worker does next.
func catchUp(t *testing.T, tracker *sourceTracker, r *v1.PluginRoute, seq uint64, h uint64) {
	t.Helper()
	key, _ := inputSDKRoute(r).BGPKey()
	tracker.see(r, seq)
	tracker.hand(key, seq, []string{"vpn"}, routeContextKey(r), routeDigest(r))
	if !tracker.live([]uint64{h}, "vpn") {
		t.Fatal("not live after the newest event was handed")
	}
}

// The successor holds the paths before it
// adopts the groups. A drop that differs in that window, then a current
// event that ends the loss, then the adoption: the inherited group is
// affected from the drop, as one indexed at the drop would have been.
func TestLossBetweenHandoverAndAdoption(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		t.Run(loss.String(), func(t *testing.T) {
			next, g, h := handedOver(t, loss)
			c := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::99"))
			next.see(c, 3)
			next.dropped(c, 3)
			lossBy := time.Now()
			catchUp(t, next, c, 4, h)
			next.adopt(map[string]*outputGroup{"g": g})
			assertLossCondemned(t, next, "g", lossBy)
		})
	}
}

// The same with a trap in the window, the path then handed again before
// the adoption, so the source is live. (A replay's start in between would
// forget the path, and the group naming the path made again is condemned at
// once, which needs no record.)
func TestTrapBetweenHandoverAndAdoption(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		t.Run(loss.String(), func(t *testing.T) {
			next, g, h := handedOver(t, loss)
			next.affectAll()
			lossBy := time.Now()
			r := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
			catchUp(t, next, r, 4, h)
			next.adopt(map[string]*outputGroup{"g": g})
			assertLossCondemned(t, next, "g", lossBy)
		})
	}
}

// A declaration checked before a drop and installed after the plugin
// caught up is affected from the drop: its stamp predates the loss.
func TestLateInstallAfterALoss(t *testing.T) {
	tracker, _, h := lossTracker(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	_, stamp := tracker.declarable(&v1.PluginGroupReplace{Context: "vpn", Sources: []uint64{h}, Headends: []*v1.PluginHeadendEntry{{}}})
	c := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::99"))
	tracker.see(c, 3)
	tracker.dropped(c, 3)
	lossBy := time.Now()
	catchUp(t, tracker, c, 4, h)
	tracker.name("late", &outputGroup{context: "vpn", sources: []uint64{h}, gen: stamp}, true)
	assertLossCondemned(t, tracker, "late", lossBy)
	// One checked after the catch-up is spared.
	_, fresh := tracker.declarable(&v1.PluginGroupReplace{Context: "vpn", Sources: []uint64{h}, Headends: []*v1.PluginHeadendEntry{{}}})
	tracker.name("fresh", &outputGroup{context: "vpn", sources: []uint64{h}, gen: fresh}, true)
	if got := lossCondemned(tracker, "fresh"); len(got) != 0 {
		t.Fatalf("a group checked after the catch-up was condemned: %v", got)
	}
}

// A group the predecessor's tracker condemned for a loss is not handed to
// the successor: the predecessor's teardown removes it at once, so it is
// gone when the registration returns though T_stale is a minute. The
// successor never adopts a group with a pending condemnation;
// this holds without the loss record.
func TestPredecessorsLossIsSettledAtTeardown(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	setStale(p, time.Minute)
	_, releaseReplay := stallReplay(t, p)
	release := fillQueue(t, src, p, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
	src.setRib(r0, changed)
	src.emit("custom-behavior", changed)
	if !installed(ops, "10.1.1.0/24") {
		t.Fatal("the affected group went before T_stale")
	}
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	release()
	releaseReplay()
	m.teardown(context.Background(), p)
	if installed(ops, "10.1.1.0/24") {
		t.Fatalf("teardown did not settle the predecessor's condemned group before takeover: %v", v4(ops))
	}
	if !installed(ops, "10.1.0.0/24") {
		t.Fatalf("teardown removed the unaffected group before takeover: %v", v4(ops))
	}
}

// replaceWhile registers the plugin again while hold, which keeps the old
// generation's teardown waiting, is in place: during returns once the
// successor is current and runs then, and the registration finishes after
// release. The successor's replay fails, so nothing it declares hides a
// flush. It returns the successor.
func replaceWhile(t *testing.T, m *Manager, src *fakeSource, p *plugin, release func(), during func(next *plugin)) *plugin {
	t.Helper()
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- m.Register(context.Background(), p.reg) }()
	var next *plugin
	waitFor(t, "the successor to be installed", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		next = m.plugins["custom-behavior"]
		return next != p
	})
	during(next)
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return next
}

// flushed waits until the owner holds no headend at all, the sourceless
// entries included: what an unclean handoff leaves.
func flushed(t *testing.T, ops *fakeHeadendOps) {
	t.Helper()
	waitFor(t, "every output of the owner to go", func() bool { return len(v4(ops)) == 0 })
}

// A drop the old generation reports after the swap, while
// its teardown waits for the call in flight, makes the handoff unclean, so
// the successor removes everything, the sourceless entries included; an
// event without a path identity behaves the same.
func TestDropAcrossTheSwapMakesTheHandoffUnclean(t *testing.T) {
	for _, identified := range []bool{true, false} {
		t.Run(fmt.Sprintf("identified=%t", identified), func(t *testing.T) {
			m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
			r0, _ := twoRoutes(t, m, src, ops, p)
			entered, release := stall(t, p)
			src.emit("custom-behavior", r0)
			waitEntered(t, entered)
			replaceWhile(t, m, src, p, release, func(*plugin) {
				batch := m.routeBatch(vpnPath(t, "10.1.0.0/24", "fd00:2::99"))
				if !identified {
					batch.Events[0].Route = nil
				}
				m.dropInput(p, batch)
			})
			flushed(t, ops)
		})
	}
}

// Late drop: the old generation saw a differing event, its full queue
// rejected it, and the drop reaches it only after the successor read the
// handoff and kept the outputs. That is a strict input loss of the
// successor, which removes everything.
// lateDropAfterReplacement leaves a drop the old generation saw held
// until after its successor kept the outputs (a clean handoff). The drop
// goes on at deliver; emitted closes once it was reported.
func lateDropAfterReplacement(t *testing.T) (m *Manager, src *fakeSource, ops *fakeHeadendOps, deliver func(), emitted chan struct{}) {
	t.Helper()
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	r0, r1 := twoRoutes(t, m, src, ops, p)
	release := fillQueue(t, src, p, r1)
	defer release()
	key, _ := inputSDKRoute(EncodeRouteEvent(r0)).BGPKey()
	entered, gate := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	calls := 0
	p.input.sources.mu.Lock()
	p.input.sources.handle = func(k sdk.BGPPathKey) uint64 {
		if k == key {
			mu.Lock()
			calls++
			second := calls == 2
			mu.Unlock()
			if second {
				// The second call is the drop's (see, then dropped).
				close(entered)
				<-gate
			}
		}
		return sourceHandle(k)
	}
	p.input.sources.mu.Unlock()
	dropped := p.worker.droppedCount()
	emitted = make(chan struct{})
	go func() {
		defer close(emitted)
		src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::99"))
	}()
	waitEntered(t, entered)
	if p.worker.droppedCount() == dropped {
		t.Fatal("the event was not dropped")
	}
	// The old worker delivers what it holds, so nothing of it is left
	// unprocessed at its teardown.
	release()
	waitFor(t, "the old worker to catch up", p.worker.caughtUp)
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	if err := m.Register(context.Background(), p.reg); err != nil {
		t.Fatal(err)
	}
	b := current(m)
	m.mu.Lock()
	b.snapshotRetryAt = time.Now().Add(time.Hour)
	m.mu.Unlock()
	if !installed(ops, "10.1.9.0/24") {
		t.Fatalf("the clean handoff did not keep the group: %v", v4(ops))
	}
	return m, src, ops, func() { close(gate) }, emitted
}

func TestLateDropIsAStrictLossOfTheSuccessor(t *testing.T) {
	_, _, ops, deliver, emitted := lateDropAfterReplacement(t)
	deliver()
	<-emitted
	flushed(t, ops)
}

// The late escalation follows the registry. A's late drop reads B as
// current; before it marks B, C replaces B and keeps the outputs (B is
// clean then). Marking B alone would strand the loss on a retired
// generation, so the escalation goes on to C and removes every output.
func TestLateDropFollowsASecondReplacement(t *testing.T) {
	m, _, ops, deliver, emitted := lateDropAfterReplacement(t)
	read, hold := make(chan struct{}), make(chan struct{})
	var (
		once   sync.Once
		mu     sync.Mutex
		marked []*plugin
	)
	m.mu.Lock()
	m.beforeLateLoss = func(current *plugin) {
		mu.Lock()
		marked = append(marked, current)
		mu.Unlock()
		once.Do(func() {
			close(read)
			<-hold
		})
	}
	m.mu.Unlock()
	deliver()
	waitEntered(t, read)
	b := current(m)
	waitFor(t, "B's worker to catch up", b.worker.caughtUp)
	if err := m.Register(context.Background(), b.reg); err != nil {
		t.Fatal(err)
	}
	c := current(m)
	// C's sweeper acts on what the adoption condemned: nothing.
	c.input.sweeper.waitIdle()
	if !installed(ops, "10.1.9.0/24") {
		t.Fatalf("C did not keep the outputs B handed over: %v", v4(ops))
	}
	close(hold)
	<-emitted
	flushed(t, ops)
	mu.Lock()
	defer mu.Unlock()
	if len(marked) != 2 || marked[0] != b || marked[1] != c {
		t.Fatalf("the late loss was marked on %d generations, want B then C", len(marked))
	}
}

// Accepted delivery: the old worker stops with a live delivery
// it accepted and never delivered (held behind a replay here), so the
// handoff is unclean.
func TestAbandonedDeliveryMakesTheHandoffUnclean(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	p.worker.mu.Lock()
	p.worker.holding = true
	p.worker.mu.Unlock()
	src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::99"))
	p.worker.mu.Lock()
	held := len(p.worker.pending)
	p.worker.mu.Unlock()
	if held != 1 {
		t.Fatalf("held deliveries: %d", held)
	}
	replaceWhile(t, m, src, p, func() {}, func(*plugin) {})
	flushed(t, ops)
}

// Trap after swap: the old instance's call in flight traps after the swap.
// Teardown waits for it, so the handoff is unclean.
func TestTrapOfAReplacedPluginMakesTheHandoffUnclean(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	r0, _ := twoRoutes(t, m, src, ops, p)
	entered, gate := make(chan struct{}), make(chan struct{})
	var once sync.Once
	script(t, p, func(_ *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		trapped := false
		once.Do(func() {
			close(entered)
			<-gate
			trapped = true
		})
		if trapped {
			return nil, errors.New("wasm trap: unreachable")
		}
		return call()
	})
	src.emit("custom-behavior", r0)
	waitEntered(t, entered)
	replaceWhile(t, m, src, p, func() { close(gate) }, func(*plugin) {})
	flushed(t, ops)
}

// A clean handoff hands the keyed groups over whole, with their repair:
// a successor that declares nothing (one that declares only on change)
// still has it due one interval after the handoff, and it puts back an
// entry removed behind the reconciler.
func TestInheritedGroupsAreRepaired(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	r0, _ := twoRoutes(t, m, src, ops, p)
	entered, release := stall(t, p)
	src.emit("custom-behavior", r0)
	waitEntered(t, entered)
	next := replaceWhile(t, m, src, p, release, func(next *plugin) {
		script(t, next, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) {
			return nil, nil // declares nothing
		})
		src.mu.Lock()
		src.snapshotErr = nil
		src.mu.Unlock()
	})
	waitFor(t, "the successor's replay", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	next.ops.applyMu.Lock()
	due, every := next.ops.groupsRepairAt, next.ops.groupsRepairEvery
	next.ops.applyMu.Unlock()
	if due.IsZero() || due.After(time.Now().Add(every)) {
		t.Fatalf("the successor's repair is due at %v (every %v)", due, every)
	}
	if err := ops.DeleteHeadendV4("10.1.9.0/24", next.ops.owner); err != nil {
		t.Fatal(err)
	}
	repairSoon(next, 50*time.Millisecond)
	waitFor(t, "the successor's repair", func() bool { return installed(ops, "10.1.9.0/24") })
}

// An unclean handoff ends as a strict removal does: a flush whose headend
// removal fails keeps the local SIDs.
func TestFlushReleasesLocalSIDsLast(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	putLocalSID(t, p)
	ops.failDelete("10.1.0.0/24")
	if err := p.ops.Flush(); err == nil {
		t.Fatal("the flush did not fail")
	}
	if n := p.ops.localSIDs.LiveCount(p.ops.owner); n != 1 {
		t.Fatalf("local SIDs after a failed headend removal: %d, want 1", n)
	}
	clearDeleteFailure(ops)
	if err := p.ops.Flush(); err != nil {
		t.Fatal(err)
	}
	if n := p.ops.localSIDs.LiveCount(p.ops.owner); n != 0 {
		t.Fatalf("local SIDs after the flush: %d", n)
	}
}

// When the repair comes due while a replay holds the
// groups back from the maps, and the replay declares no group (a plugin
// that declares only on change). The repair still runs once the replay is
// published, and puts back an entry removed behind the reconciler.
func TestRepairDueDuringAReplayStillRuns(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	script(t, p, func(*v1.PluginEventBatch, func() ([]byte, error)) ([]byte, error) {
		return nil, nil // declares nothing
	})
	entered, releaseReplay := stallReplay(t, p)
	// The input is lost, as a drop leaves it: a replay is owed.
	p.ops.noteInputLoss()
	p.worker.owe()
	m.repaySnapshotDebt(p)
	waitEntered(t, entered)
	// After the input cleanup, whose kept set would write it back.
	if err := ops.DeleteHeadendV4("10.1.1.0/24", p.ops.owner); err != nil {
		t.Fatal(err)
	}
	repairSoon(p, 50*time.Millisecond)
	// A tick while the groups do not reach the maps.
	p.ops.repairGroups(time.Now())
	if installed(ops, "10.1.1.0/24") {
		t.Fatal("repaired while not live")
	}
	releaseReplay()
	waitFor(t, "the replay's publication", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	waitFor(t, "the repair after the replay", func() bool { return installed(ops, "10.1.1.0/24") })
}

// countUnhandled counts the worker's reports of deliveries it accepted
// and will never run, and still escalates them as unhandled.
func countUnhandled(p *plugin) *atomic.Int32 {
	var n atomic.Int32
	orig := p.worker.onUnhandled
	p.worker.onUnhandled = func() {
		n.Add(1)
		orig()
	}
	return &n
}

// A blocking submission (a replay batch, a completion, a barrier)
// whose send lands after abandon took the queue is reported, and makes
// the handoff unclean. The stop is left open here so the select takes the
// send, as it may when both are ready.
func TestBlockingSendAfterAbandonIsUnhandled(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	n := countUnhandled(p)
	var once sync.Once
	p.worker.beforeBlockingSend = func() { once.Do(func() { p.worker.abandon() }) }
	p.worker.submitBarrier(func() {})
	if n.Load() != 1 {
		t.Fatalf("a send after abandon was reported %d times, want 1", n.Load())
	}
	if p.ops.decideHandoff(true) {
		t.Fatal("the handoff is clean though an accepted barrier was never run")
	}
}

// A held delivery other than a live route that the hold's drain
// handles after the stop and abandon (sent to the abandoned queue, or
// dropped at the stop) is reported, and makes the handoff unclean.
func TestHeldNonLiveDeliveryAtStopIsUnhandled(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	n := countUnhandled(p)
	p.worker.close()
	p.worker.abandon()
	p.worker.mu.Lock()
	p.worker.holding = true
	p.worker.submitted++
	p.worker.pending = append(p.worker.pending, delivery{complete: func() {}})
	p.worker.mu.Unlock()
	p.worker.endSnapshot()
	if n.Load() != 1 {
		t.Fatalf("a held barrier never run was reported %d times, want 1", n.Load())
	}
	if p.ops.decideHandoff(true) {
		t.Fatal("the handoff is clean though a held barrier was never run")
	}
}

// A dropped update that changes only plugin-visible path metadata (such as
// Stale during graceful restart) differs from the handed route, so under KEEP
// with a stalled replay the affected group expires within T_stale.
func TestMetadataOnlyDropExpiresAtTStale(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	setStale(p, 250*time.Millisecond)
	src.mu.Lock()
	src.snapshotErr = errors.New("stalled rib")
	src.mu.Unlock()
	orig := vpnPath(t, "10.1.1.0/24", "fd00:2::2")
	metaChanged := vpnPath(t, "10.1.1.0/24", "fd00:2::2")
	metaChanged.BGPPath.Metadata.Stale = true
	if routeDigest(EncodeRouteEvent(metaChanged)) == routeDigest(EncodeRouteEvent(orig)) {
		t.Fatal("metadata-only change produced the same routeDigest")
	}
	release := fillQueue(t, src, p, r0)
	dropped := p.worker.droppedCount()
	src.emit("custom-behavior", metaChanged)
	if p.worker.droppedCount() == dropped {
		t.Fatal("the metadata-only update was not dropped")
	}
	release()
	if !installed(ops, "10.1.1.0/24") {
		t.Fatal("the affected group went before T_stale")
	}
	waitFor(t, "metadata-only affected group to expire at T_stale", func() bool { return !installed(ops, "10.1.1.0/24") })
	if !installed(ops, "10.1.0.0/24") {
		t.Fatalf("unaffected group was removed: %v", v4(ops))
	}
	_ = m
}

// Under KEEP, a transient sourceless deletion failure during a restartable
// trap must not kill the plugin or wipe sourced groups: the instance restarts
// and the sweeper retries the pending sourceless cleanup.
func TestFailedTrapSparingCleanupRestartsAndRetries(t *testing.T) {
	m, src, ops, p, _ := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	if !installed(ops, "10.1.8.0/24") || !installed(ops, "10.1.0.0/24") {
		t.Fatalf("missing initial groups: %v", v4(ops))
	}
	ops.failDelete("10.1.8.0/24")
	var trapped sync.Once
	script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		var err error
		trapped.Do(func() { err = errors.New("injected trap") })
		if err != nil {
			return nil, err
		}
		return call()
	})
	beforeSnapshots, _ := m.StatsFor("custom-behavior")
	src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	waitFor(t, "trap restart finishes initial replay while cleanup is still pending", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.Restarts >= 1 && st.Snapshots > beforeSnapshots.Snapshots && p.worker.caughtUp() && st.CleanupPending && !st.InputReady
	})
	st, _ := m.StatsFor("custom-behavior")
	if st.Dead {
		t.Fatalf("transient sourceless cleanup error killed per-group plugin: %+v", st)
	}
	if !installed(ops, "10.1.0.0/24") {
		t.Fatalf("sourced group was removed on transient trap cleanup failure: %v", v4(ops))
	}
	// While cleanup is still pending, the restarted instance can still stage
	// declarations (e.g. local SIDs during configure) without being rejected
	// by a leftover inputFault.
	gen, err := p.ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatalf("ApplyBegin on restarted instance while cleanup pending failed: %v", err)
	}
	p.ops.DiscardTransactions()
	_ = gen
	clearDeleteFailure(ops)
	dueCleanupNow(p)
	waitFor(t, "sweeper retries sourceless cleanup after trap", func() bool { return !installed(ops, "10.1.8.0/24") })
	waitFor(t, "recovery replay restores InputReady promptly after sweeper cleanup", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady && !st.CleanupPending
	})
	if !installed(ops, "10.1.0.0/24") {
		t.Fatalf("sourced group was lost during retry: %v", v4(ops))
	}
}

// A per-group plugin that exceeds maxRestarts records the final cause as
// InputFault, skips sparing cleanup, and releases local SIDs only after all
// headends are removed.
func TestPerGroupDeathPastRestartLimitIsStrictAndRecordsFault(t *testing.T) {
	m, _, ops, p, _ := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	putLocalSID(t, p)
	ops.failDelete("10.1.0.0/24")
	kill(t, m, p)
	st, _ := m.StatsFor("custom-behavior")
	if !strings.Contains(st.InputFault, "injected failure") {
		t.Fatalf("dead plugin stats lost final InputFault: %+v", st)
	}
	if n := p.ops.localSIDs.LiveCount(p.ops.owner); n != 1 {
		t.Fatalf("local SIDs released while headend deletion failed: %d, want 1", n)
	}
	clearDeleteFailure(ops)
	dueCleanupNow(p)
	waitFor(t, "dead cleanup removes all headends and releases local SIDs", func() bool {
		return !installed(ops, "10.1.0.0/24") && p.ops.localSIDs.LiveCount(p.ops.owner) == 0
	})
}

// Explicit STRICT removes every output on a queue drop (including sourced
// groups) while still preserving clean re-registration handover.
func TestStrictInputLossRemovesAllGroupsAndKeepsCleanHandover(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT)
	// Clean re-registration preserves outputs under STRICT.
	ops.takeWrites()
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	if err := m.Register(context.Background(), p.reg); err != nil {
		t.Fatal(err)
	}
	if !installed(ops, "10.1.0.0/24") || !installed(ops, "10.1.1.0/24") {
		t.Fatalf("STRICT clean re-registration did not keep groups: %v", v4(ops))
	}
	src.mu.Lock()
	src.snapshotErr = nil
	src.mu.Unlock()
	next := current(m)
	next.worker.owe()
	m.repaySnapshotDebt(next)
	waitFor(t, "successor replay", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	// A queue drop under STRICT removes every output, including unaffected groups.
	release := fillQueue(t, src, next, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
	src.setRib(r0, changed)
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	src.emit("custom-behavior", changed)
	release()
	flushed(t, ops)
}

func TestStaleSecondsRefusedWithStrict(t *testing.T) {
	m, _, _ := lossManager(t, 60*time.Second)
	reg := customRegistration(t, BackendNative, customGroupsConfig)
	reg.Input = customInputPolicy(1, 0)
	reg.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	reg.Input.StaleSeconds = 10
	if err := m.Register(context.Background(), reg); err == nil {
		t.Fatal("stale_seconds with STRICT was accepted")
	}
}

// Re-registration while a loss or trap condemnation is still live flushes the
// owner rather than inheriting outputs with live loss state.
func TestReregistrationWhileAnyLossStateIsLiveFlushes(t *testing.T) {
	for _, cause := range []string{"drop", "trap"} {
		t.Run(cause, func(t *testing.T) {
			m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
			setStale(p, time.Minute)
			replay, releaseReplay := stallReplay(t, p)
			changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
			var quiet atomic.Bool
			var trapped sync.Once
			script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
				if quiet.Load() {
					return nil, nil
				}
				var err error
				if cause == "trap" {
					trapped.Do(func() { err = errors.New("trap") })
				}
				if err != nil {
					return nil, err
				}
				return call()
			})
			src.setRib(r0, changed)
			if cause == "drop" {
				release := fillQueue(t, src, p, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
				src.emit("custom-behavior", changed)
				quiet.Store(true)
				release()
			} else {
				src.emit("custom-behavior", changed)
				waitEntered(t, replay)
				p.worker.handler = func(context.Context, []byte) ([]byte, error) { return nil, nil }
			}
			releaseReplay()
			waitFor(t, "the recovery replay", func() bool {
				st, _ := m.StatsFor("custom-behavior")
				return st.DeliveryIdle && st.InputReady
			})
			if !installed(ops, "10.1.1.0/24") {
				t.Fatalf("the affected group was not kept for T_stale: %v", v4(ops))
			}
			src.mu.Lock()
			src.snapshotErr = errors.New("no rib")
			src.mu.Unlock()
			ops.takeWrites()
			if err := m.Register(context.Background(), p.reg); err != nil {
				t.Fatal(err)
			}
			if writes := ops.takeWrites(); !slices.Contains(writes, "delete v4 10.1.0.0/24") {
				t.Fatalf("re-registration while %s loss was live kept outputs: %v", cause, writes)
			}
		})
	}
}

// Re-registration while a dropped path is still lost (after START_OF_REPLAY
// cleared inputFault, both when its group was already removed under REMOVE
// and when the dropped path had no indexed group) flushes the owner.
func TestReregistrationWhileAPathIsStillLostFlushes(t *testing.T) {
	for _, unindexed := range []bool{false, true} {
		name := "removed_group"
		if unindexed {
			name = "unindexed_path"
		}
		t.Run(name, func(t *testing.T) {
			m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE)
			if !p.worker.submitBarrier(func() { p.worker.maxBatchBytes = 1 }) {
				t.Fatal("could not limit the batches")
			}
			entered, gate := make(chan struct{}), make(chan struct{})
			var once, opened sync.Once
			open := func() { opened.Do(func() { close(gate) }) }
			t.Cleanup(open)
			script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
				for _, ev := range batch.Events {
					if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY {
						once.Do(func() { close(entered); <-gate })
					}
				}
				return call()
			})
			release := fillQueue(t, src, p, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
			var dropped bgp.RouteEvent
			if unindexed {
				dropped = vpnPath(t, "10.1.8.0/24", "fd00:2::88")
			} else {
				dropped = vpnPath(t, "10.1.1.0/24", "fd00:2::99")
			}
			src.setRib(r0, dropped)
			src.emit("custom-behavior", dropped)
			release()
			waitEntered(t, entered)
			if !unindexed {
				waitFor(t, "the affected group to go", func() bool { return !installed(ops, "10.1.1.0/24") })
			}
			ops.takeWrites()
			done := make(chan error, 1)
			go func() { done <- m.Register(context.Background(), p.reg) }()
			waitFor(t, "the successor to be installed", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				return m.plugins["custom-behavior"] != p
			})
			open()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if writes := ops.takeWrites(); !slices.Contains(writes, "delete v4 10.1.0.0/24") {
				t.Fatalf("the re-registration kept the outputs: writes %v", writes)
			}
		})
	}
}

// A second drop or trap that happens more than T_stale after an earlier
// recovered loss/trap records a fresh timestamp, so a group checked just
// before the second event and indexed late is kept for T_stale under KEEP
// rather than expiring immediately from the old timestamp.
func TestSecondLossAfterTStaleUsesFreshTimestamp(t *testing.T) {
	newTracker := func(t *testing.T) *sourceTracker {
		t.Helper()
		pol, err := parseInputPolicy(customInputPolicy(1, 0), nil)
		if err != nil {
			t.Fatal(err)
		}
		tr := newSourceTracker(pol, zap.NewNop())
		tr.stale = 200 * time.Millisecond
		return tr
	}
	t.Run("drop", func(t *testing.T) {
		tr := newTracker(t)
		r0 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
		r1 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::2"))
		r2 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::3"))
		key, ok := inputSDKRoute(r0).BGPKey()
		if !ok {
			t.Fatal("missing BGPKey")
		}
		h := tr.handle(key)
		tr.hand(key, 1, []string{"vpn"}, "vpn", routeDigest(r0))
		// First drop, pinned to an expired timestamp > T_stale ago, then recovered.
		tr.see(r1, 2)
		tr.dropped(r1, 2)
		tr.mu.Lock()
		tr.paths[h].losses[0].at = time.Now().Add(-time.Second)
		tr.mu.Unlock()
		tr.beginReplay(3)
		tr.hand(key, 4, []string{"vpn"}, "vpn", routeDigest(r1))
		// Group checked after recovery, before the second drop.
		ok, gen := tr.declarable(&v1.PluginGroupReplace{
			Key: "10.1.0.0/24", Context: "vpn", Sources: []uint64{h},
			Headends: []*v1.PluginHeadendEntry{{}},
		})
		if !ok {
			t.Fatal("path should be live after recovery")
		}
		// Second drop, then recovered before late indexing.
		tr.see(r2, 5)
		tr.dropped(r2, 5)
		tr.beginReplay(6)
		tr.hand(key, 7, []string{"vpn"}, "vpn", routeDigest(r2))
		tr.name("10.1.0.0/24", &outputGroup{context: "vpn", sources: []uint64{h}, gen: gen}, true)
		if due, _ := tr.takeDue(time.Now(), false); len(due) != 0 {
			t.Fatalf("late-indexed group expired immediately from stale first lossAt: %+v", due)
		}
	})
	t.Run("trap", func(t *testing.T) {
		tr := newTracker(t)
		r0 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
		key, ok := inputSDKRoute(r0).BGPKey()
		if !ok {
			t.Fatal("missing BGPKey")
		}
		h := tr.handle(key)
		tr.hand(key, 1, []string{"vpn"}, "vpn", routeDigest(r0))
		// First trap, pinned > T_stale ago.
		tr.affectAll()
		tr.mu.Lock()
		tr.traps[0].at = time.Now().Add(-time.Second)
		tr.mu.Unlock()
		ok, gen := tr.declarable(&v1.PluginGroupReplace{
			Key: "10.1.0.0/24", Context: "vpn", Sources: []uint64{h},
			Headends: []*v1.PluginHeadendEntry{{}},
		})
		if !ok {
			t.Fatal("path should be live")
		}
		// Second trap, then late indexing.
		tr.affectAll()
		tr.name("10.1.0.0/24", &outputGroup{context: "vpn", sources: []uint64{h}, gen: gen}, true)
		if due, _ := tr.takeDue(time.Now(), false); len(due) != 0 {
			t.Fatalf("late-indexed group expired immediately from stale first trapAt: %+v", due)
		}
	})
	t.Run("unrecovered_drop_keeps_first_deadline", func(t *testing.T) {
		tr := newTracker(t)
		r0 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
		r1 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::2"))
		r2 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::3"))
		key, ok := inputSDKRoute(r0).BGPKey()
		if !ok {
			t.Fatal("missing BGPKey")
		}
		h := tr.handle(key)
		tr.hand(key, 1, []string{"vpn"}, routeContextKey(r0), routeDigest(r0))
		ok, gen := tr.declarable(&v1.PluginGroupReplace{
			Key: "10.1.0.0/24", Context: "vpn", Sources: []uint64{h},
			Headends: []*v1.PluginHeadendEntry{{}},
		})
		if !ok {
			t.Fatal("path should be live before first drop")
		}
		// First drop > T_stale ago, NOT recovered.
		tr.see(r1, 2)
		tr.dropped(r1, 2)
		firstAt := time.Now().Add(-time.Second)
		tr.mu.Lock()
		tr.paths[h].losses[0].at = firstAt
		tr.mu.Unlock()
		// Second drop while still unrecovered must keep firstAt.
		tr.see(r2, 3)
		tr.dropped(r2, 3)
		tr.name("10.1.0.0/24", &outputGroup{context: "vpn", sources: []uint64{h}, gen: gen}, true)
		if due, _ := tr.takeDue(time.Now(), false); len(due) != 1 || due[0].key != "10.1.0.0/24" {
			t.Fatalf("unrecovered second drop extended deadline instead of keeping first lossAt: %+v", due)
		}
	})
}

// A delivery that the worker already dequeued and completed before abandon()
// ran must not be double-counted or reported as unrun if sentToQueue runs
// after abandon().
func TestCompletedDeliveryBeforeAbandonIsNotReportedUnrun(t *testing.T) {
	var unhandled atomic.Int32
	w := newWorker("completed", zap.NewNop(),
		func(context.Context, []byte) ([]byte, error) { return nil, nil },
		func(error) {}, nil, nil, 0, nil)
	w.onUnhandled = func() { unhandled.Add(1) }
	d := delivery{complete: func() {}, claimed: new(atomic.Bool)}
	w.mu.Lock()
	w.submitted++
	w.mu.Unlock()
	w.queue <- d
	waitFor(t, "worker processes delivery", w.caughtUp)
	w.close()
	if w.abandon() {
		t.Fatal("completed delivery should not be abandoned")
	}
	// Simulate sender resuming sentToQueue after abandon().
	w.sentToQueue(d)
	if unhandled.Load() != 0 {
		t.Fatalf("completed delivery was reported unhandled %d times", unhandled.Load())
	}
	w.mu.Lock()
	submitted, processed := w.submitted, w.processed
	w.mu.Unlock()
	if processed != submitted {
		t.Fatalf("processed = %d, want %d (double-counted)", processed, submitted)
	}
}

// A successful noteCleanup must not cancel a newer armCleanupNow that arrived
// while the earlier cleanup attempt was running.
func TestNoteCleanupDoesNotCancelNewerArmCleanupNow(t *testing.T) {
	pol, err := parseInputPolicy(customInputPolicy(1, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := newSourceTracker(pol, zap.NewNop())
	tr.armCleanupNow()
	tok := tr.cleanupToken()
	// Newer cleanup request arrives before the first attempt reports success.
	tr.armCleanupNow()
	tr.noteCleanup(time.Now(), tok, nil)
	if !tr.cleanupDue(time.Now()) {
		t.Fatal("stale noteCleanup(nil) cleared a newer armCleanupNow request")
	}
	// Completing with the latest token clears cleanupDue.
	tr.noteCleanup(time.Now(), tr.cleanupToken(), nil)
	if tr.cleanupDue(time.Now()) {
		t.Fatal("matching noteCleanup(nil) left cleanupDue set")
	}
}

// Under KEEP, if an attribute-only update is dropped between declarable() and
// name() (so lostSeq is still non-zero when the group is indexed), the group
// gets the T_stale grace period rather than immediate removal.
func TestLateIndexedGroupAfterAttributeDropKeepsTStale(t *testing.T) {
	pol, err := parseInputPolicy(customInputPolicy(1, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := newSourceTracker(pol, zap.NewNop())
	tr.stale = time.Minute
	r0 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	r1 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::2"))
	key, ok := inputSDKRoute(r0).BGPKey()
	if !ok {
		t.Fatal("missing BGPKey")
	}
	h := tr.handle(key)
	tr.hand(key, 1, []string{"vpn"}, "vpn", routeDigest(r0))
	ok, gen := tr.declarable(&v1.PluginGroupReplace{
		Key: "10.1.0.0/24", Context: "vpn", Sources: []uint64{h},
		Headends: []*v1.PluginHeadendEntry{{}},
	})
	if !ok {
		t.Fatal("path should be live before drop")
	}
	// Attribute-only update dropped while group is not indexed yet (lostSeq != 0).
	tr.see(r1, 2)
	tr.dropped(r1, 2)
	tr.name("10.1.0.0/24", &outputGroup{context: "vpn", sources: []uint64{h}, gen: gen}, true)
	if due, _ := tr.takeDue(time.Now(), false); len(due) != 0 {
		t.Fatalf("KEEP group indexed while lostSeq!=0 expired immediately instead of waiting T_stale: %+v", due)
	}
	if due, _ := tr.takeDue(time.Now().Add(2*time.Minute), false); len(due) != 1 || due[0].key != "10.1.0.0/24" {
		t.Fatalf("KEEP group did not expire at T_stale: %+v", due)
	}
}

// If A is handed, B (seq=3) is queued, and A (seq=4, equal to handed) is
// dropped, then handing B (seq=3) afterwards diverges from the dropped A and
// marks the path lost as of the original drop timestamp.
func TestEqualDropFollowedByOlderQueuedDeliveryMarksLost(t *testing.T) {
	pol, err := parseInputPolicy(customInputPolicy(1, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := newSourceTracker(pol, zap.NewNop())
	tr.stale = 200 * time.Millisecond
	rA := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	rB := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::2"))
	key, ok := inputSDKRoute(rA).BGPKey()
	if !ok {
		t.Fatal("missing BGPKey")
	}
	h := tr.handle(key)
	tr.hand(key, 1, []string{"vpn"}, routeContextKey(rA), routeDigest(rA))
	tr.name("10.1.0.0/24", &outputGroup{context: "vpn", sources: []uint64{h}, gen: 0}, true)
	// B (seq=3) seen and queued; A (seq=4, equal to handed A) seen and dropped.
	tr.see(rB, 3)
	tr.see(rA, 4)
	tr.dropped(rA, 4)
	if !tr.live([]uint64{h}, "vpn") {
		t.Fatal("equal drop should not mark path lost while handed is still A")
	}
	// Worker now delivers older queued B (seq=3), diverging from dropped A (seq=4).
	tr.hand(key, 3, []string{"vpn"}, routeContextKey(rB), routeDigest(rB))
	if tr.live([]uint64{h}, "vpn") {
		t.Fatal("delivering older queued B after equal drop A must mark path lost")
	}
	if due, _ := tr.takeDue(time.Now().Add(time.Second), false); len(due) != 1 || due[0].key != "10.1.0.0/24" {
		t.Fatalf("group was not condemned at T_stale after diverging from equal drop: %+v", due)
	}
}

// Dropping a withdrawal for a path never handed to the plugin must not leave
// equalDrop pinned in tracker.paths after a subsequent replay publishes.
func TestUnshownWithdrawnEqualDropForgottenAfterReplayPublish(t *testing.T) {
	pol, err := parseInputPolicy(customInputPolicy(1, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := newSourceTracker(pol, zap.NewNop())
	w := EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24"))
	tr.see(w, 1)
	tr.dropped(w, 1)
	tr.beginReplay(2)
	if _, _, ok := tr.published(nil); !ok {
		t.Fatal("published returned false on open tracker")
	}
	tr.mu.Lock()
	remaining := len(tr.paths)
	tr.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("unshown withdrawn equalDrop leaked %d path(s) after replay publish", remaining)
	}
}

// Consecutive drops on an unrecovered path coalesce into a single loss
// condemnation per group key, and restating the group resets its deadline for
// future drops.
func TestConsecutiveDropsCoalesceLossCondemnationAndRestatementResets(t *testing.T) {
	pol, err := parseInputPolicy(customInputPolicy(1, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := newSourceTracker(pol, zap.NewNop())
	tr.stale = time.Minute
	r0 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	key, ok := inputSDKRoute(r0).BGPKey()
	if !ok {
		t.Fatal("missing BGPKey")
	}
	h := tr.handle(key)
	tr.hand(key, 1, []string{"vpn"}, routeContextKey(r0), routeDigest(r0))
	tr.name("10.1.0.0/24", &outputGroup{context: "vpn", sources: []uint64{h}, gen: 0}, true)
	for i := uint64(2); i <= 51; i++ {
		r := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", fmt.Sprintf("fd00:2::%x", i)))
		tr.see(r, i)
		tr.dropped(r, i)
	}
	tr.mu.Lock()
	nCondemned := len(tr.lossCondemned)
	c := tr.lossCondemned["10.1.0.0/24"]
	firstAt := c.at
	c.at = time.Now().Add(-30 * time.Second)
	tr.lossCondemned["10.1.0.0/24"] = c
	tr.mu.Unlock()
	if nCondemned != 1 {
		t.Fatalf("consecutive drops accumulated %d condemnations, want 1", nCondemned)
	}
	_ = firstAt
	// Recover and restate the group with a newer stamp, then drop again: the
	// restated group must get a fresh deadline rather than inheriting the old one.
	rRec := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::99"))
	tr.beginReplay(52)
	tr.hand(key, 53, []string{"vpn"}, routeContextKey(rRec), routeDigest(rRec))
	ok, gen := tr.declarable(&v1.PluginGroupReplace{
		Key: "10.1.0.0/24", Context: "vpn", Sources: []uint64{h},
		Headends: []*v1.PluginHeadendEntry{{}},
	})
	if !ok {
		t.Fatal("path should be live after recovery")
	}
	tr.name("10.1.0.0/24", &outputGroup{context: "vpn", sources: []uint64{h}, gen: gen}, true)
	beforeDrop := time.Now()
	rNext := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::aa"))
	tr.see(rNext, 54)
	tr.dropped(rNext, 54)
	tr.mu.Lock()
	gotCondemned := len(tr.lossCondemned)
	gotAt := tr.lossCondemned["10.1.0.0/24"].at
	tr.mu.Unlock()
	if gotCondemned != 1 || gotAt.Before(beforeDrop) {
		t.Fatalf("restated group got stale deadline: count=%d at=%v before=%v", gotCondemned, gotAt, beforeDrop)
	}
}

// Recovering a path without restating an older group must not extend that old
// group's original T_stale deadline when a later drop occurs, while a newer
// group checked after recovery still gets the fresh deadline.
func TestPathRecoveryDoesNotExtendPreRecoveryGroupDeadline(t *testing.T) {
	pol, err := parseInputPolicy(customInputPolicy(1, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := newSourceTracker(pol, zap.NewNop())
	tr.stale = 200 * time.Millisecond
	r0 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
	r1 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::2"))
	r2 := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::3"))
	key, ok := inputSDKRoute(r0).BGPKey()
	if !ok {
		t.Fatal("missing BGPKey")
	}
	h := tr.handle(key)
	tr.hand(key, 1, []string{"vpn"}, routeContextKey(r0), routeDigest(r0))
	ok, oldGen := tr.declarable(&v1.PluginGroupReplace{
		Key: "old", Context: "vpn", Sources: []uint64{h},
		Headends: []*v1.PluginHeadendEntry{{}},
	})
	if !ok {
		t.Fatal("path should be live before first drop")
	}
	// t=0: first drop, pinned > T_stale ago.
	tr.see(r1, 2)
	tr.dropped(r1, 2)
	tr.mu.Lock()
	tr.paths[h].losses[0].at = time.Now().Add(-time.Second)
	tr.mu.Unlock()
	// t=1: path recovers; fresh group is checked after recovery.
	tr.beginReplay(3)
	tr.hand(key, 4, []string{"vpn"}, routeContextKey(r1), routeDigest(r1))
	ok, freshGen := tr.declarable(&v1.PluginGroupReplace{
		Key: "fresh", Context: "vpn", Sources: []uint64{h},
		Headends: []*v1.PluginHeadendEntry{{}},
	})
	if !ok {
		t.Fatal("path should be live after recovery")
	}
	// t=6: second drop.
	tr.see(r2, 5)
	tr.dropped(r2, 5)
	// t=7: both groups are adopted/indexed.
	tr.adopt(map[string]*outputGroup{
		"old":   {context: "vpn", sources: []uint64{h}, gen: oldGen},
		"fresh": {context: "vpn", sources: []uint64{h}, gen: freshGen},
	})
	due, _ := tr.takeDue(time.Now(), false)
	if len(due) != 1 || due[0].key != "old" {
		t.Fatalf("expected only old group due immediately and fresh kept for T_stale, got %+v", due)
	}
}

// If a replacement swaps the registry while instanceFailed() is mid-restart
// (after passing its initial registry check and running sparing cleanup on a
// now-closed tracker), instanceFailed() escalates via replacedUnhandled so the
// successor flushes rather than inheriting stale groups.
func TestTrapReplacedMidRestartEscalatesToSuccessor(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	setStale(p, time.Hour)
	entered, gate := make(chan struct{}), make(chan struct{})
	var once sync.Once
	ops.mu.Lock()
	ops.beforeDelete = func(prefix string) {
		if prefix == "10.1.8.0/24" {
			once.Do(func() {
				close(entered)
				<-gate
			})
		}
	}
	ops.mu.Unlock()
	var trapped sync.Once
	script(t, p, func(batch *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		var err error
		trapped.Do(func() { err = errors.New("injected mid-restart trap") })
		if err != nil {
			return nil, err
		}
		return call()
	})
	src.emit("custom-behavior", r0)
	waitEntered(t, entered)
	// Swap the plugin while instanceFailed() is paused inside handleTrapInput.
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- m.Register(context.Background(), p.reg) }()
	waitFor(t, "successor installed during mid-restart trap", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.plugins["custom-behavior"] != p
	})
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	flushed(t, ops)
}

// Sparing input-loss cleanup applies only the sourceless-group removal delta
// and preserves the reconciler stamp so neither the cleanup nor the following
// recovery replay falls back to a full map scan.
func TestSparingCleanupAppliesDeltaWithoutFullScan(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	recovered := func() bool {
		m.mu.Lock()
		idle := !p.isDead() && !p.snapshotting && p.pendingSnapshots == 0 && !p.ops.inputRecoveryPending() && p.worker.idle()
		m.mu.Unlock()
		ready, _, pending := p.ops.InputState()
		return idle && ready && !pending
	}
	ops.resetLists()

	// First drop: sourceless group "s" (10.1.8.0/24) is removed via delta while
	// sourced groups stay untouched and the stamp stays valid for the replay.
	release := fillQueue(t, src, p, vpnPath(t, "10.1.1.0/24", "fd00:2::2"))
	changed := vpnPath(t, "10.1.1.0/24", "fd00:2::99")
	src.setRib(r0, changed)
	src.emit("custom-behavior", changed)
	release()
	waitFor(t, "first sparing cleanup and replay", func() bool {
		return recovered() && !installed(ops, "10.1.8.0/24")
	})
	for _, prefix := range []string{"10.1.0.0/24", "10.1.1.0/24"} {
		if !installed(ops, prefix) {
			t.Fatalf("sourced prefix %s missing after first sparing cleanup: %v", prefix, v4(ops))
		}
	}
	if n := ops.lists(); n != 0 {
		t.Fatalf("first sparing cleanup + replay triggered %d full map scans, want 0", n)
	}

	// Second drop with 0 sourceless groups: no-op delta avoids BPF map scans and preserves stamp.
	ops.resetLists()
	release2 := fillQueue(t, src, p, changed)
	changed2 := vpnPath(t, "10.1.1.0/24", "fd00:2::77")
	src.setRib(r0, changed2)
	src.emit("custom-behavior", changed2)
	release2()
	waitFor(t, "second sparing cleanup and replay", recovered)
	if n := ops.lists(); n != 0 {
		t.Fatalf("second sparing cleanup + replay triggered %d full map scans, want 0", n)
	}
}

// Use the real VPN policy and group apply path with the in-memory map fixture.
func lossOps(t *testing.T, loss v1.CplaneInputLoss) (*PluginOps, *serviceFake, *inputDelivery) {
	t.Helper()
	p, f := compositionOps(t)
	policy, err := parseInputPolicy(inputPolicyWith(loss, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	p.policy = policy
	p.groups.sources = newSourceTracker(policy, zap.NewNop())
	return p, f, &inputDelivery{policy: policy, sources: p.groups.sources}
}

func handVPNRoute(t *testing.T, d *inputDelivery, r *v1.PluginRoute, seq uint64) uint64 {
	t.Helper()
	e, err := d.prepareRoute(&v1.PluginEvent{Route: r, Sequence: seq, Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE})
	if err != nil || e == nil {
		t.Fatalf("prepare %d returned %v, %v", seq, e, err)
	}
	d.sources.delivered()
	return e.Route.SourceHandle
}

func lossRoute(t *testing.T, sid string) *v1.PluginRoute {
	return EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", sid))
}

func installVPNGroup(t *testing.T, p *PluginOps, h uint64) {
	t.Helper()
	g := vpnGroup("g", "vpn", "10.1.0.0/24", h)
	g.Headends[0].Segments = []string{"fd00:2::1"}
	if err := putGroups(p, g); err != nil {
		t.Fatal(err)
	}
}

// A withdrawal and reannouncement while the declaration waits cannot
// make the pending value current again before the worker sees either.
func TestPendingGroupWhoseSourceLeftAndReturned(t *testing.T) {
	p, f, d := lossOps(t, lossRemove)
	tr := d.sources
	p.beginInputReplay()
	tr.beginReplay(1)
	installVPNGroup(t, p, handVPNRoute(t, d, lossRoute(t, "fd00:2::1"), 2))
	tr.see(EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24")), 3)
	tr.see(lossRoute(t, "fd00:2::2"), 4)
	publishReplay(t, p)
	wantOwned(t, p, f)
}

// A replay replaces the source of a key. A withdrawal for its old source
// is still in the queue when the replay installs the replacement, whose own
// source may have changed since.
func TestPendingGroupOutlivesAWithdrawalForItsOldSource(t *testing.T) {
	for _, when := range []string{"pending", "writing"} {
		t.Run(when, func(t *testing.T) {
			p, f, tr := trackedOps(t)
			w, one := pathKeyOf("one")
			_, two := pathKeyOf("two")
			handPath(tr, "one", 1, "mobile")
			if err := putGroups(p, withSources(grp("g", [2]byte{1, 1}), one)); err != nil {
				t.Fatal(err)
			}
			p.beginInputReplay()
			tr.beginReplay(2)
			handPath(tr, "one", 3, "mobile")
			handPath(tr, "two", 4, "mobile")
			if err := putGroups(p, withSources(grp("g", [2]byte{1, 2}), two)); err != nil {
				t.Fatal(err)
			}
			r, _ := pathKeyOf("two")
			key, _ := inputSDKRoute(r).BGPKey()
			events := func(string) {
				tr.hand(key, 5, []string{"mobile"}, "k", [32]byte{1})
				tr.see(w, 6)
			}
			if when == "pending" {
				events("")
			} else {
				f.beforeCreate = events
			}
			publishReplay(t, p)
			wantOwned(t, p, f, "10.0.0.1/32/2")
			handPath(tr, "one", 6)
			p.sweepDelivered()
			wantOwned(t, p, f, "10.0.0.1/32/2")
		})
	}
}

// A plugin need not declare a group again when a source changes and the
// group does not: the retry of what it declared completes a partial write.
func TestPendingGroupStandsWhenItsSourceChanges(t *testing.T) {
	p, f, d := lossOps(t, lossRemove)
	h := handVPNRoute(t, d, lossRoute(t, "fd00:2::1"), 1)
	g := vpnGroup("g", "vpn", "10.1.0.0/24", h)
	f.failOn = "10.1.9.0/24"
	g.Headends = append(g.Headends, vpnGroup("", "vpn", f.failOn).Headends...)
	if putGroupsKept(t, p, g) == "" {
		t.Fatal("expected the second write to fail")
	}
	wantOwned(t, p, f, "10.1.0.0/24/1")
	b := lossRoute(t, "fd00:2::2")
	d.sources.see(b, 2)
	handVPNRoute(t, d, b, 2)
	f.failOn = ""
	p.RetryPending()
	wantOwned(t, p, f, "10.1.0.0/24/1", "10.1.9.0/24/1")
}

// A held withdrawal and reannouncement reach the plugin within the replay,
// and the host refuses what it declares from the new route. The tracker has
// forgotten the withdrawn path, but the old declaration is void.
func TestPendingGroupWhoseSourceWasForgottenInTheReplay(t *testing.T) {
	p, f, d := lossOps(t, lossRemove)
	p.beginInputReplay()
	d.sources.beginReplay(1)
	h := handVPNRoute(t, d, lossRoute(t, "fd00:2::1"), 2)
	other := handVPNRoute(t, d, EncodeRouteEvent(vpnPath(t, "10.1.8.0/24", "fd00:2::1")), 2)
	if err := putGroups(p, vpnGroup("g", "vpn", "10.1.0.0/24", h), vpnGroup("other", "vpn", "10.1.8.0/24", other)); err != nil {
		t.Fatal(err)
	}
	w := EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24"))
	d.sources.see(w, 3)
	handVPNRoute(t, d, w, 3)
	b := lossRoute(t, "fd00:2::2")
	d.sources.see(b, 4)
	handVPNRoute(t, d, b, 4)
	p.maxEntries = 2
	replacement := vpnGroup("g", "vpn", "10.1.0.0/24", h)
	replacement.Headends = append(replacement.Headends, vpnGroup("", "vpn", "10.1.2.0/24").Headends...)
	if err := putGroups(p, replacement); err == nil {
		t.Fatal("replacement should have been refused")
	}
	publishReplay(t, p)
	wantOwned(t, p, f, "10.1.8.0/24/1")
}

// The replay returns to the value from before it began, and the plugin
// leaves its declaration from B as it is: the last one it made stands.
func TestPendingGroupWhenAReplayReturnsToTheOldRoute(t *testing.T) {
	p, f, d := lossOps(t, lossRemove)
	a, b := lossRoute(t, "fd00:2::1"), lossRoute(t, "fd00:2::2")
	handVPNRoute(t, d, a, 1)
	p.beginInputReplay()
	d.sources.beginReplay(2)
	h := handVPNRoute(t, d, b, 3)
	g := vpnGroup("g", "vpn", "10.1.0.0/24", h)
	g.Headends[0].Segments = []string{"fd00:2::2"}
	if err := putGroups(p, g); err != nil {
		t.Fatal(err)
	}
	d.sources.see(a, 4)
	handVPNRoute(t, d, a, 4)
	publishReplay(t, p)
	wantOwned(t, p, f, "10.1.0.0/24/2")
}

// The tracker sees a drop before the manager marks the input lost. Even
// in between, the replay cannot judge a lost path as one it never showed.
func TestLossBeforePruningLeavesTheReplayUnpublished(t *testing.T) {
	p, f, d := lossOps(t, lossKeep)
	a, b := lossRoute(t, "fd00:2::1"), lossRoute(t, "fd00:2::2")
	tr := d.sources
	tr.see(a, 1)
	installVPNGroup(t, p, handVPNRoute(t, d, a, 1))
	p.beginInputReplay()
	tr.beginReplay(2)
	handVPNRoute(t, d, b, 3)
	epoch, err := p.markInputReady()
	if err != nil {
		t.Fatal(err)
	}
	tr.see(a, 4)
	tr.dropped(a, 4)
	if err := p.removeUnshownSources(epoch); err == nil || !tr.unpublished {
		t.Error("published the replay after a drop")
	}
	p.noteInputLoss()
	p.sweepCondemned(false, false)
	wantOwned(t, p, f, "10.1.0.0/24/1")

	// Another attempt still compares a drop with the installed A.
	p.beginInputReplay()
	tr.beginReplay(5)
	handVPNRoute(t, d, b, 6)
	if _, err := p.markInputReady(); err != nil {
		t.Fatal(err)
	}
	if err := p.removeUnshownSources(epoch); err == nil || !tr.unpublished {
		t.Error("an old publication pruned a new replay")
	}
	tr.see(a, 7)
	tr.dropped(a, 7)
	p.noteInputLoss()
	if err := p.finishInputReplay(); err == nil {
		t.Error("published a failed replay")
	}
	p.sweepCondemned(false, false)
	wantOwned(t, p, f, "10.1.0.0/24/1")
}

// A replay that a loss kept from being published leaves nothing to apply,
// also before the loss itself is marked: it would remove the KEEP groups.
func TestReplayNotPublishedIsNotApplied(t *testing.T) {
	p, f, d := lossOps(t, lossKeep)
	a := lossRoute(t, "fd00:2::1")
	b := EncodeRouteEvent(vpnPath(t, "10.1.8.0/24", "fd00:2::2"))
	tr := d.sources
	tr.see(a, 1)
	installVPNGroup(t, p, handVPNRoute(t, d, a, 1))
	p.recovery.failures = 1
	p.beginInputReplay()
	tr.beginReplay(2)
	hb := handVPNRoute(t, d, b, 3)
	if err := completeGroups(p, vpnGroup("b", "vpn", "10.1.8.0/24", hb)); err != nil {
		t.Fatal(err)
	}
	epoch, err := p.markInputReady()
	if err != nil {
		t.Fatal(err)
	}
	a2 := lossRoute(t, "fd00:2::9")
	tr.see(a2, 4)
	tr.dropped(a2, 4)
	if err := p.removeUnshownSources(epoch); err == nil || !tr.unpublished {
		t.Fatalf("published the replay after a drop: err=%v unpublished=%v", err, tr.unpublished)
	}
	if p.recovery.recovered {
		t.Fatal("a replay that was not published counts as a recovery")
	}
	p.RetryPending()
	p.noteInputLoss()
	p.sweepCondemned(false, false)
	wantOwned(t, p, f, "10.1.0.0/24/1")
}

func TestCleanupDoesNotExtendTStale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, f, d := lossOps(t, lossKeep)
		a, b := lossRoute(t, "fd00:2::1"), lossRoute(t, "fd00:2::2")
		tr := d.sources
		tr.see(a, 1)
		installVPNGroup(t, p, handVPNRoute(t, d, a, 1))
		if err := putGroups(p, vpnGroup("no-source", "vpn", "10.1.9.0/24")); err != nil {
			t.Fatal(err)
		}
		f.beforeDelete = func(prefix string) {
			if prefix == "10.1.9.0/24" {
				time.Sleep(3 * time.Second)
			}
		}
		tr.see(b, 2)
		tr.dropped(b, 2)
		p.noteInputLoss()
		// The two wakeups coalesced while the worker was blocked. No more input.
		s := startSweeper(func() time.Time {
			next := p.sweepCondemned(false, false)
			if !next.IsZero() {
				time.Sleep(time.Second) // other work before the timer is reset
			}
			return next
		})
		defer s.close()
		tr.wake = s.wake
		s.wake()
		time.Sleep(tr.stale + time.Millisecond)
		synctest.Wait()
		wantOwned(t, p, f)
	})
}

func TestDroppedExclusionsKeepOneDueRemovalPerGroup(t *testing.T) {
	p, _, d := lossOps(t, lossKeep)
	a := lossRoute(t, "fd00:2::1")
	tr := d.sources
	tr.see(a, 1)
	installVPNGroup(t, p, handVPNRoute(t, d, a, 1))

	// No sweep between drops, as while the sweeper waits for applyMu.
	var last uint64
	for i := uint64(2); i < 66; i++ {
		w := EncodeRouteEvent(customInputRoute(t, "10.1.0.0/24", fmt.Sprintf("fd00:3::%x", i), "65000:2", false))
		tr.see(w, i)
		last = tr.gen
		tr.dropped(w, i)
		p.noteInputLoss()
	}
	if len(tr.condemned) != 1 || !tr.condemned[0].due || tr.condemned[0].gen != last || tr.condemned[0].seq != 0 {
		t.Fatalf("one group, %d due context-exit records and %d loss records", len(tr.condemned), len(tr.lossCondemned))
	}
}
