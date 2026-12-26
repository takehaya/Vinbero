package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

const (
	lossKeep   = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP
	lossRemove = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE
	lossStrict = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
)

// deletedV4 records the v4 headends deleted from here on.
func deletedV4(ops *fakeHeadendOps) func() []string {
	var mu sync.Mutex
	var deleted []string
	ops.mu.Lock()
	defer ops.mu.Unlock()
	ops.beforeDelete = func(prefix string) {
		mu.Lock()
		defer mu.Unlock()
		deleted = append(deleted, prefix)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(deleted)
	}
}

// overflow drops one live event of a route of the rib at a full queue.
func overflow(t *testing.T, r *restartRig, p *plugin) {
	t.Helper()
	ev := vpnPath(t, "10.1.0.0/24", "fd00:2::1")
	release := fillQueue(t, r.src, p, ev)
	dropped := p.worker.droppedCount()
	r.src.emit("custom-behavior", ev)
	if p.worker.droppedCount() == dropped {
		t.Fatal("the event was not dropped")
	}
	release()
}

func snapshotsOf(t *testing.T, m *Manager, name string) uint64 {
	t.Helper()
	st, ok := m.StatsFor(name)
	if !ok {
		t.Fatalf("no stats for %s", name)
	}
	return uint64(st.Snapshots)
}

// liveRecord is the record of owner's current local SID name.
func liveRecord(l *LocalSIDSet, owner bpf.OwnerTag, name string) (AllocatedSID, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	got, ok := l.live[owner][name]
	return got, ok
}

// quietReplays makes the plugin state nothing at the end of a replay, so no
// replay's declaration removes a restored output.
func quietReplays(t *testing.T, p *plugin) {
	t.Helper()
	script(t, p, func(b *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		if hasEventKind(b, v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY) {
			return nil, nil
		}
		return call()
	})
}

func setRestoredHold(p *plugin, d time.Duration) {
	p.ops.applyMu.Lock()
	p.ops.restoredHoldOverride = d
	p.ops.applyMu.Unlock()
}

// Under keep, a queue loss or a trap while restored groups are held leaves
// them: the replay it owes and the restart's decision end them. Under remove
// and strict the loss removes them at once.
func TestLossAndRestoredGroups(t *testing.T) {
	trap := func(t *testing.T, r *restartRig, p *plugin) {
		var once sync.Once
		script(t, p, func(_ *v1.PluginEventBatch, call func() ([]byte, error)) (out []byte, err error) {
			once.Do(func() { err = errors.New("trap") })
			if err != nil {
				return nil, err
			}
			return call()
		})
		r.src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::2"))
	}
	for _, tc := range []struct {
		name  string
		loss  v1.CplaneInputLoss
		cause func(*testing.T, *restartRig, *plugin)
		kept  bool
	}{
		{"keep, overflow", lossKeep, overflow, true},
		{"unspecified, overflow", v1.CplaneInputLoss_CPLANE_INPUT_LOSS_UNSPECIFIED, overflow, true},
		{"keep, trap", lossKeep, trap, true},
		{"remove, overflow", lossRemove, overflow, false},
		{"strict, overflow", lossStrict, overflow, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRestartRig(t, customGroupsConfig, 0)
			r.reg.Input.OnInputLoss = tc.loss
			m, p := r.restart(t, r.firstRun(t), true)
			setRestoredHold(p, time.Hour)
			if keys := p.ops.restoredKeys(); len(keys) != 1 || !installed(r.ops, "10.1.9.0/24") {
				t.Fatalf("restored %q", keys)
			}
			deleted := deletedV4(r.ops)
			before := snapshotsOf(t, m, "custom-behavior")
			tc.cause(t, r, p)
			if !tc.kept {
				waitFor(t, "the restored group to go with the loss", func() bool { return !installed(r.ops, "10.1.9.0/24") })
				return
			}
			waitFor(t, "the replay the loss owes", func() bool {
				ready, _, pending := p.ops.InputState()
				return snapshotsOf(t, m, "custom-behavior") > before && ready && !pending
			})
			waitDelivered(t, m, "custom-behavior")
			if got := deleted(); len(got) != 0 {
				t.Fatalf("the loss removed %v", got)
			}
			if keys := p.ops.restoredKeys(); len(keys) != 1 {
				t.Fatalf("restored after the loss: %q", keys)
			}
			m.RestartDecided()
			waitFor(t, "the restored group to go with the replay after the decision", func() bool { return !installed(r.ops, "10.1.9.0/24") })
			if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
				t.Fatalf("entries after the replay: %v", got)
			}
		})
	}
}

// A restored output a group naming no source took over survives a loss under
// keep with its value and is restored again; what that plugin added goes.
func TestLossGivesBackRestoredOutputs(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m, p := r.restart(t, r.firstRun(t), true)
	both := vpnGroup("y", "vpn", "10.1.9.0/24")
	both.Headends = append(both.Headends, vpnGroup("", "vpn", "10.1.7.0/24").Headends...)
	both.Headends[0].Segments = []string{"fd00:9::77"}
	if err := putGroups(p.ops, both); err != nil {
		t.Fatal(err)
	}
	if keys := p.ops.restoredKeys(); len(keys) != 0 {
		t.Fatalf("restored after the takeover: %q", keys)
	}
	taken := r.ops.v4Entry(t, "10.1.9.0/24")
	deleted := deletedV4(r.ops)
	overflow(t, r, p)
	waitFor(t, "the new output of the group to go", func() bool { return !installed(r.ops, "10.1.7.0/24") })
	waitDelivered(t, m, "custom-behavior")
	if got := deleted(); !slices.Equal(got, []string{"10.1.7.0/24"}) {
		t.Fatalf("the loss removed %v, want only what the earlier run did not leave", got)
	}
	if got := r.ops.v4Entry(t, "10.1.9.0/24"); got != taken {
		t.Fatalf("the output given back changed: %+v, want %+v", got, taken)
	}
	if keys := p.ops.restoredKeys(); len(keys) != 1 {
		t.Fatalf("restored after the loss: %q", keys)
	}
	// The plugin can take it over once more.
	if err := putGroups(p.ops, vpnGroup("y", "vpn", "10.1.9.0/24")); err != nil {
		t.Fatal(err)
	}
	if keys := p.ops.restoredKeys(); len(keys) != 0 {
		t.Fatalf("restored after the second takeover: %q", keys)
	}
}

// An output the earlier run left that a declaration of this run removed is
// this run's when it is declared again: a loss under keep removes it.
func TestLossRemovesAnOutputDeclaredAnew(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m, p := r.restart(t, r.firstRun(t), true)
	for _, prefix := range []string{"10.1.9.0/24", "10.1.7.0/24", "10.1.9.0/24"} {
		if err := putGroups(p.ops, vpnGroup("y", "vpn", prefix)); err != nil {
			t.Fatal(err)
		}
		if got := installed(r.ops, "10.1.9.0/24"); got != (prefix == "10.1.9.0/24") {
			t.Fatalf("with %s declared, 10.1.9.0/24 is installed: %v", prefix, got)
		}
	}
	overflow(t, r, p)
	waitFor(t, "the output to go", func() bool { return !installed(r.ops, "10.1.9.0/24") })
	waitDelivered(t, m, "custom-behavior")
	if keys := p.ops.restoredKeys(); len(keys) != 0 {
		t.Fatalf("restored after the loss: %q", keys)
	}
}

// So is one whose removal went through while the declaration's apply failed
// at another output: the cleanup does not write it back.
func TestLossDoesNotRestoreAHalfRemovedOutput(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m, p := r.restart(t, r.firstRun(t), true)
	both := vpnGroup("y", "vpn", "10.1.9.0/24")
	both.Headends = append(both.Headends, vpnGroup("", "vpn", "10.1.99.0/24").Headends...)
	if err := putGroups(p.ops, both); err != nil {
		t.Fatal(err)
	}
	// Removals go in key order and stop at one that fails.
	r.ops.failDelete("10.1.99.0/24")
	if err := putGroups(p.ops, vpnGroup("y", "vpn", "10.1.7.0/24")); err != nil {
		t.Fatal(err)
	}
	if installed(r.ops, "10.1.9.0/24") || !installed(r.ops, "10.1.99.0/24") {
		t.Fatalf("the declaration was to stop between its two removals: %v", sortedV4(r.ops))
	}
	r.ops.takeWrites()
	overflow(t, r, p)
	waitFor(t, "the cleanup to fail", func() bool {
		tracker := p.ops.groups.sources
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.cleanupOwed && tracker.cleanupDelay > 0
	})
	r.ops.failDelete("203.0.113.0/24") // none the plugin holds
	waitFor(t, "the cleanup to succeed", func() bool {
		_, _, pending := p.ops.InputState()
		return !pending
	})
	waitDelivered(t, m, "custom-behavior")
	if slices.Contains(r.ops.takeWrites(), "create v4 10.1.9.0/24") || len(p.ops.restoredKeys()) != 0 {
		t.Fatalf("the cleanup wrote the removed output back; restored %q", p.ops.restoredKeys())
	}
	if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
		t.Fatalf("entries after the loss: %v", got)
	}
}

// What a loss gave back goes at the bound after the decision though the
// decision found nothing restored and no replay states anything, and a loss
// after the bound keeps nothing.
func TestWhatALossGaveBackGoesAtTheBound(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m, p := r.restart(t, r.firstRun(t), true)
	if err := putGroups(p.ops, vpnGroup("y", "vpn", "10.1.9.0/24")); err != nil {
		t.Fatal(err)
	}
	quietReplays(t, p)
	decided := time.Now()
	m.RestartDecided()
	overflow(t, r, p)
	waitFor(t, "the loss to give the output back", func() bool { return len(p.ops.restoredKeys()) == 1 })
	waitFor(t, "the bound", func() bool { return !installed(r.ops, "10.1.9.0/24") })
	if since := time.Since(decided); since < restoredHoldAfterDecision {
		t.Fatalf("the output went %v after the decision, before the bound", since)
	}
	waitDelivered(t, m, "custom-behavior")
	if err := putGroups(p.ops, vpnGroup("y", "vpn", "10.1.9.0/24")); err != nil {
		t.Fatal(err)
	}
	overflow(t, r, p)
	waitFor(t, "the loss after the bound to remove the group", func() bool { return !installed(r.ops, "10.1.9.0/24") })
}

// The bound removes the restored groups although the cleanup a loss owes
// keeps failing.
func TestRestoredGroupsGoAtTheBoundWhileACleanupFails(t *testing.T) {
	r := newRestartRig(t, customGroupsConfig, 0)
	m, p := r.restart(t, r.firstRun(t), true)
	setRestoredHold(p, 500*time.Millisecond)
	// Removals go in key order and stop at one that fails.
	if err := putGroups(p.ops, vpnGroup("z", "vpn", "10.1.99.0/24")); err != nil {
		t.Fatal(err)
	}
	r.ops.failDelete("10.1.99.0/24")
	overflow(t, r, p)
	waitFor(t, "the cleanup to fail", func() bool {
		tracker := p.ops.groups.sources
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.cleanupOwed && tracker.cleanupDelay > 0
	})
	if !installed(r.ops, "10.1.9.0/24") {
		t.Fatal("the failed cleanup removed the restored output")
	}
	m.RestartDecided()
	waitFor(t, "the bound", func() bool { return !installed(r.ops, "10.1.9.0/24") })
}

// A loss under keep leaves the local SID an earlier run installed in place,
// whether the plugin declared it again or not, and releases one of this run;
// a strict loss releases both.
func TestLossAndRestoredLocalSIDs(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{lossKeep, lossStrict} {
		t.Run(loss.String(), func(t *testing.T) {
			r := newSIDRestartRig(t, customGroupsSIDConfig, 0)
			r.reg.Input.OnInputLoss = loss
			m1 := r.firstRun(t)
			owner := current(m1).ops.owner
			before, ok := liveRecord(m1.localSIDs, owner, "self")
			if !ok {
				t.Fatal("the first run has no local SID")
			}
			m, p := r.restart(t, m1, true)
			if p.ops.hasUnadoptedSIDs() {
				t.Fatal("the local SID was not declared again")
			}
			if _, _, err := m.localSIDs.Apply(owner, []LocalSID{before.declaration(), {Name: "extra", Locator: "main", Slot: 33}}, unlimited); err != nil {
				t.Fatal(err)
			}
			r.takeSIDOps()
			// The loss releases it, not the declaration of the replay after.
			_, releaseReplay := stallReplay(t, p)
			overflow(t, r.restartRig, p)
			waitFor(t, "the local SID of this run to go", func() bool {
				_, held := liveRecord(m.localSIDs, owner, "extra")
				return !held
			})
			releaseReplay()
			waitDelivered(t, m, "custom-behavior")
			ops := r.takeSIDOps()
			if loss == lossStrict {
				if !slices.ContainsFunc(ops, func(op string) bool { return op == "delete "+before.dispatchPrefix() }) {
					t.Fatalf("the strict loss kept the restored local SID: %v", ops)
				}
				return
			}
			if len(ops) != 1 {
				t.Fatalf("local SID writes of a loss under keep: %v, want the removal of the new one", ops)
			}
			if after, ok := liveRecord(m.localSIDs, owner, "self"); !ok || after.SID != before.SID {
				t.Fatalf("local SID after the loss: %s (held %v), want %s", after.SID, ok, before.SID)
			}
			if p.ops.hasUnadoptedSIDs() {
				t.Fatal("the replay's declaration did not take the local SID over again")
			}
		})
	}
}

// A local SID a loss gave back that no replay declares again goes at the
// bound.
func TestLocalSIDALossGaveBackGoesAtTheBound(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 0)
	m, p := r.restart(t, r.firstRun(t), true)
	setRestoredHold(p, time.Second)
	quietReplays(t, p)
	// The replay the decision owes would take places in the queue: the loss
	// comes first.
	overflow(t, r.restartRig, p)
	waitFor(t, "the loss to give the local SID back", p.ops.hasUnadoptedSIDs)
	waitDelivered(t, m, "custom-behavior")
	if !p.ops.hasUnadoptedSIDs() || p.ops.localSIDs.LiveCount(p.ops.owner) != 1 {
		t.Fatal("the local SID did not wait for the decision")
	}
	m.RestartDecided()
	waitFor(t, "the bound", func() bool { return p.ops.localSIDs.LiveCount(p.ops.owner) == 0 })
}

// A local SID an earlier run installed stays when a declaration of this run
// changed what it does, at once or after the SID was adopted, as long as it
// kept its address.
func TestReleaseNotLeftKeepsAChangedLocalSID(t *testing.T) {
	changed := decapSelf("main", 33)
	changed.AuxRaw = []byte{9}
	moved := decapSelf("second", 33)
	for _, tc := range []struct {
		name     string
		declared []LocalSID
		held     bool
	}{
		{"changed by the first declaration", []LocalSID{changed}, true},
		{"adopted, then changed", []LocalSID{decapSelf("main", 33), changed}, true},
		{"moved to another address", []LocalSID{moved}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandoverFixture(t)
			f.apply([]LocalSID{decapSelf("main", 33)})
			before, _ := liveRecord(f.set, ownerA, "self")
			f.restart()
			for _, d := range tc.declared {
				f.apply([]LocalSID{d})
			}
			if got, _ := liveRecord(f.set, ownerA, "self"); (got.SID == before.SID) != tc.held {
				t.Fatalf("address before the loss: %s, of the earlier run %s", got.SID, before.SID)
			}
			if err := f.set.ReleaseNotLeftIf(ownerA, nil); err != nil {
				t.Fatal(err)
			}
			if after, held := liveRecord(f.set, ownerA, "self"); held != tc.held || held && !after.awaitingRedeclare {
				t.Fatalf("held after the release: %v (waits to be declared: %v), want %v", held, after.awaitingRedeclare, tc.held)
			}
			if f.set.HasUnadopted(ownerA) != tc.held {
				t.Fatalf("something waits for the bound: %v, want %v", !tc.held, tc.held)
			}
		})
	}
}

// The peers may still send to the address of a local SID an earlier run
// installed, whatever a declaration changed there since: its drain after a
// move waits for their routes as that of an unchanged one does.
func TestDrainOfAChangedLocalSIDWaitsForThePeers(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{decapSelf("main", 33)})
	f.restart()
	held := drainGrace + 3*time.Second
	f.set.peerRoutesHeldUntil = f.clock.Add(held)
	changed, moved := decapSelf("main", 33), decapSelf("second", 33)
	changed.AuxRaw, moved.AuxRaw = []byte{9}, []byte{9}
	f.apply([]LocalSID{changed})
	f.apply([]LocalSID{moved})
	f.set.MarkRoutesReplayed(ownerA)
	step := func(d time.Duration) bool {
		t.Helper()
		f.clock = f.clock.Add(d)
		if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err != nil {
			t.Fatal(err)
		}
		return f.set.HoldsDraining(ownerA)
	}
	if !step(time.Second) || !step(drainGrace+time.Second) {
		t.Fatal("the drain ended while peers may still hold routes to the address")
	}
	step(2 * time.Second)
	if step(drainGrace + time.Second) {
		t.Fatal("the drain did not end after the peers' routes were gone")
	}
}

// ReleaseNotLeftIf keeps the drain an earlier run left and force-drains the
// one of this run. A held drain left waits for its declaration again.
func TestReleaseNotLeftKeepsRestoredDrains(t *testing.T) {
	f := newHandoverFixture(t)
	other := LocalSID{Name: "z", Locator: "main", Slot: 35, AuxRaw: []byte{3}, DecapVRF: "tenant-b"}
	f.apply([]LocalSID{decapSelf("main", 33), other})
	f.apply([]LocalSID{decapSelf("second", 33), other})
	left := f.set.drainsOf(ownerA)
	if len(left) != 1 {
		t.Fatalf("drains of the first run: %+v", left)
	}
	f.restart()
	movedZ := other
	movedZ.Locator = "second"
	f.apply([]LocalSID{decapSelf("second", 33), movedZ})
	if n := len(f.set.drainsOf(ownerA)); n != 2 {
		t.Fatalf("%d drains, want the restored one and this run's", n)
	}
	f.set.mu.Lock()
	for i := range f.set.draining[ownerA] {
		if f.set.draining[ownerA][i].SID == left[0].SID {
			f.set.draining[ownerA][i].drain = drainState{phase: drainHeld}
		}
	}
	f.set.mu.Unlock()

	if err := f.set.ReleaseNotLeftIf(ownerA, nil); err != nil {
		t.Fatal(err)
	}
	drains := f.set.drainsOf(ownerA)
	// z's old SID was loaded from the inventory as well: it drains on.
	if len(drains) != 2 {
		t.Fatalf("drains after the release: %+v", drains)
	}
	for _, d := range drains {
		if d.SID == left[0].SID && !d.awaitingRedeclare {
			t.Error("the held drain does not wait for its declaration")
		}
	}
	if self, ok := liveRecord(f.set, ownerA, "self"); !ok || !self.awaitingRedeclare || f.set.LiveCount(ownerA) != 1 {
		t.Fatalf("live after the release: %+v, want only the restored self", f.set.LiveSIDs(ownerA))
	}
	if !f.set.HasUnadopted(ownerA) {
		t.Fatal("nothing waits for the bound")
	}
}

// EVPN entries under a loss with keep: those the earlier run left stay with
// the peer they point at, taken over or not; a MAC and the uplinks of this
// run go. The declaration after the replay finds the same peers.
func TestFlushNotLeftKeepsRestoredEVPN(t *testing.T) {
	const macD, pe4 = "02:00:00:00:00:0d", "fd00:c::4"
	f := earlierEVPNComposition(t)
	idxPE2 := fdbPeer(t, f, restoredMACA)
	p := restartedEVPNOps(t, f, true)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	again := []*v1.PluginEvpnForward{evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, pe4), evpnForward(macD, pe4)}
	if err := putComposition(p, evpnSet(1, again...)); err != nil {
		t.Fatal(err)
	}
	idxPE4 := fdbPeer(t, f, restoredMACB)
	peers := maps.Clone(f.peers)

	p.noteInputLoss()
	if err := p.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	if hasFdb(f, macD) {
		t.Error("the MAC of this run is left")
	}
	for mac, idx := range map[string]uint16{restoredMACA: idxPE2, restoredMACB: idxPE4} {
		if !hasFdb(f, mac) || fdbPeer(t, f, mac) != idx {
			t.Errorf("restored MAC %s went or moved", mac)
		}
	}
	if !hasFdb(f, restoredMACC) || !maps.Equal(f.peers, peers) {
		t.Fatalf("peers after the loss: %v, want %v", f.peers, peers)
	}

	p.decideRestored(time.Now())
	p.beginInputReplay()
	publishComposition(t, p)
	f.fdbDeletes, f.peerDeletes = 0, 0
	if err := putComposition(p, evpnSet(2, again...)); err != nil {
		t.Fatal(err)
	}
	if fdbPeer(t, f, restoredMACA) != idxPE2 || fdbPeer(t, f, restoredMACB) != idxPE4 || fdbPeer(t, f, macD) != idxPE4 {
		t.Error("the declaration after the loss moved a peer")
	}
	if hasFdb(f, restoredMACC) || len(f.peers) != 2 || f.fdbDeletes != 1 || f.peerDeletes != 1 || p.services.holdsRestoredEVPN(p.owner) {
		t.Fatalf("after the replay: C left %v, peers %v, %d FDB and %d peer removals; want only C and its peer gone",
			hasFdb(f, restoredMACC), f.peers, f.fdbDeletes, f.peerDeletes)
	}
}

// A MAC and a peer index the earlier run left that a declaration of this run
// removed are this run's when they are written again: a loss under keep
// removes both.
func TestFlushNotLeftRemovesEVPNDeclaredAnew(t *testing.T) {
	const pe4 = "fd00:c::4"
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	left := maps.Clone(f.peers)
	for i, set := range [][]*v1.PluginEvpnForward{
		{evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3)}, // takes all over
		nil, // removes it
		{evpnForward(restoredMACA, pe4)},
	} {
		if err := putComposition(p, evpnSet(uint64(i+1), set...)); err != nil {
			t.Fatal(err)
		}
		if i == 1 && len(f.fdb)+len(f.peers) != 0 {
			t.Fatalf("the empty declaration left FDB %v, peers %v", f.fdb, f.peers)
		}
	}
	for pk := range f.peers {
		if _, reused := left[pk]; !reused {
			t.Fatalf("the new peer is at %v, not at an index the earlier run used (%v)", pk, left)
		}
	}
	p.noteInputLoss()
	if err := p.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 {
		t.Errorf("the loss kept entries this run wrote: FDB %v, peers %v", f.fdb, f.peers)
	}
}

// A MAC the earlier run left that a declaration moves to another peer stays
// under a loss with keep, also when its old peer goes with the declaration
// and the host removes the entry to write it anew.
func TestFlushNotLeftKeepsAMovedMAC(t *testing.T) {
	for _, tc := range []struct{ name, peerB string }{
		{"its old peer goes", restoredPE3},
		{"its old peer stays", restoredPE2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := earlierEVPNComposition(t)
			p := restartedEVPNOps(t, f, true)
			p.groups.sources = newSourceTracker(p.policy, p.logger)
			c := evpnForward(restoredMACC, restoredPE3)
			for i, set := range [][]*v1.PluginEvpnForward{
				{evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), c},
				{evpnForward(restoredMACA, restoredPE3), evpnForward(restoredMACB, tc.peerB), c},
			} {
				if err := putComposition(p, evpnSet(uint64(i+1), set...)); err != nil {
					t.Fatal(err)
				}
			}
			fdb, peers := maps.Clone(f.fdb), maps.Clone(f.peers)
			p.noteInputLoss()
			if err := p.cleanupInput(); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(f.fdb, fdb) || !maps.Equal(f.peers, peers) {
				t.Fatalf("the loss left FDB %v and peers %v, want %v and %v", f.fdb, f.peers, fdb, peers)
			}
		})
	}
}

// refusingFdbWrites fails FDB writes while refuse is set.
type refusingFdbWrites struct {
	*serviceFake
	refuse bool
}

func (w *refusingFdbWrites) CreateFdbOwned(bd uint16, mac net.HardwareAddr, e *bpf.FdbEntry, o bpf.OwnerTag) error {
	if w.refuse {
		return errors.New("FDB write failed")
	}
	return w.serviceFake.CreateFdbOwned(bd, mac, e, o)
}

// A MAC the earlier run left whose move to another peer failed after its
// entry was removed is this run's once a declaration dropped it and another
// one names it anew.
func TestFlushNotLeftRemovesAMACLostInAMove(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	w := &refusingFdbWrites{serviceFake: f}
	p.services.maps = w
	c := evpnForward(restoredMACC, restoredPE3)
	a, moved := evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACA, restoredPE3)
	for i, step := range []struct {
		set    []*v1.PluginEvpnForward
		refuse bool
		holdsA bool
		left   int // MACs the earlier run left, still counted as such
	}{
		{set: []*v1.PluginEvpnForward{a, evpnForward(restoredMACB, restoredPE2), c}, holdsA: true, left: 3},
		{set: []*v1.PluginEvpnForward{moved, c}, refuse: true, left: 2},
		{set: []*v1.PluginEvpnForward{c}, left: 1},
		{set: []*v1.PluginEvpnForward{moved, c}, holdsA: true, left: 1},
	} {
		w.refuse = step.refuse
		if err := putComposition(p, evpnSet(uint64(i+1), step.set...)); (err != nil) != step.refuse {
			t.Fatalf("declaration %d: %v", i+1, err)
		}
		if n := len(p.services.restored[p.owner].leftFdb); hasFdb(f, restoredMACA) != step.holdsA || n != step.left {
			t.Fatalf("after declaration %d: A held %v (want %v), %d MACs of the earlier run (want %d)", i+1, hasFdb(f, restoredMACA), step.holdsA, n, step.left)
		}
	}
	p.noteInputLoss()
	if err := p.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	if hasFdb(f, restoredMACA) || !hasFdb(f, restoredMACC) {
		t.Fatalf("after the loss: A held %v, C held %v, want only C", hasFdb(f, restoredMACA), hasFdb(f, restoredMACC))
	}
}

// A strict loss that arrives while a sparing cleanup waits to release the
// local SIDs removes the restored state that cleanup had kept, too.
func TestStrictEscalationRemovesTheRestoredState(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 0)
	_, p := r.restart(t, r.firstRun(t), true)
	f := newServiceFake()
	mac, err := net.ParseMAC(restoredMACA)
	if err != nil {
		t.Fatal(err)
	}
	f.fdb[fk(100, mac)] = p.ops.owner
	services, err := newCompositionMaps(f, p.ops.headend)
	if err != nil {
		t.Fatal(err)
	}
	if err := services.holdRestoredEVPN(p.ops.owner, func(uint16) bool { return true }); err != nil {
		t.Fatal(err)
	}
	_, releaseReplay := stallReplay(t, p)
	defer releaseReplay()
	p.ops.applyMu.Lock()
	p.ops.services = services
	p.ops.applyMu.Unlock()
	if err := putGroups(p.ops, vpnGroup("z", "vpn", "10.1.7.0/24")); err != nil {
		t.Fatal(err)
	}
	p.ops.localSIDs.opMu.Lock()
	p.ops.noteInputLoss()
	waitFor(t, "the sparing removal", func() bool { return !installed(r.ops, "10.1.7.0/24") })
	if !installed(r.ops, "10.1.9.0/24") || !hasFdb(f, restoredMACA) {
		p.ops.localSIDs.opMu.Unlock()
		t.Fatal("the sparing cleanup removed restored state")
	}
	p.ops.noteStrictInputLoss()
	p.ops.localSIDs.opMu.Unlock()
	waitFor(t, "the strict removal", func() bool {
		return len(sortedV4(r.ops)) == 0 && p.ops.localSIDs.LiveCount(p.ops.owner) == 0
	})
	if hasFdb(f, restoredMACA) || services.holdsRestoredEVPN(p.ops.owner) {
		t.Fatal("the strict removal left the restored EVPN entries")
	}
}

// burstSession is a BGP session as the demux sees one: a rib to list, and
// one goroutine delivering live updates.
type burstSession struct {
	mu  sync.Mutex
	rib []bgp.RouteEvent
	h   bgp.RouteHandler
}

func (s *burstSession) Subscribe(_ bgp.Family, h bgp.RouteHandler) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.h = h
	return func() {}, nil
}

func (s *burstSession) ListRoutes(f bgp.Family, h bgp.RouteHandler) error {
	s.mu.Lock()
	rib := slices.Clone(s.rib)
	s.mu.Unlock()
	for _, ev := range rib {
		if ev.Family == f {
			h(ev)
		}
	}
	return nil
}

func (s *burstSession) put(ev bgp.RouteEvent) {
	s.mu.Lock()
	s.rib = append(s.rib, ev)
	h := s.h
	s.mu.Unlock()
	if h != nil {
		h(ev)
	}
}

const burstWriters = 2

func burstWriter(i int) string { return fmt.Sprintf("writer-%d", i) }

// burstRoute is route i, of the writer whose behavior it carries.
func burstRoute(t *testing.T, i int) bgp.RouteEvent {
	t.Helper()
	w := i % burstWriters
	behavior, sid := uint16(0x8001+w), fmt.Sprintf("fd00:200:%x::1", w+1)
	prefix := fmt.Sprintf("10.1.%d.%d/32", i/256, i%256)
	nlri, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix(prefix), *gp.NewMPLSLabelStack(0), gp.NewRouteDistinguisherTwoOctetAS(65000, 1))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := gobgppath.Encode(gp.RF_IPv4_VPN, nlri, []gp.PathAttributeInterface{rtAttribute("65000:1"),
		gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(netip.MustParseAddr(sid), gp.SRBehavior(behavior))))})
	if err != nil {
		t.Fatal(err)
	}
	return bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}, EndpointBehavior: behavior,
		VPN:     &bgp.VPNRoute{RD: "65000:1", Prefix: prefix, SRv6SID: sid, RTs: []string{"65000:1"}},
		BGPPath: &bgp.EncodedBGPPath{Codec: enc.Codec, AFI: enc.AFI, SAFI: enc.SAFI, NLRI: enc.NLRI, RouteKey: []byte(nlri.String()), Attributes: enc.Attributes}}
}

func burstManager(t *testing.T, s *burstSession, ops *fakeHeadendOps, store *Store, await bool) (*Manager, func()) {
	t.Helper()
	claims := demux.NewClaimRegistry(nil)
	d := demux.New(s, s, zap.NewNop())
	d.SetClaimRegistry(claims)
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: d, Claims: claims, Headend: ops, EncapSource: testEncapSource,
		LocatorInfo: testLocators(), VRFBindings: testBindings(), Store: store, AwaitRestartDecision: await})
	if err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { m.Close(context.Background()); d.Stop() })
	t.Cleanup(stop)
	return m, stop
}

// Two plugins claim a behavior each behind one demux, which hands every
// route to both. After a daemon restart the session delivers all routes but
// two again, live, while neither plugin returns from its call: both queues
// overflow, and the session's goroutine is not held up. Under keep no row
// goes, whoever holds it, until the plugins have read the routes again and
// the restart is decided; then the two routes that did not come back go.
// Every plugin counts its dropped events and is handed another snapshot.
func TestBurstAfterARestartKeepsEveryPluginsRows(t *testing.T) {
	const routes, gone = 400, 2
	ctx := context.Background()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ops, first := newFakeHeadendOps(), &burstSession{}
	for i := range routes {
		first.put(burstRoute(t, i))
	}
	m, stop := burstManager(t, first, ops, store, false)
	for w := range burstWriters {
		scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.1.0.0/16"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Register(ctx, Registration{Name: burstWriter(w), Behaviors: []uint16{uint16(0x8001 + w)}, Families: []bgp.Family{bgp.FamilyVPNv4},
			Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}, Scope: scope, Input: customInputPolicy(16, 0),
			Config:  fmt.Appendf(nil, `{"schema_version":1,"routing":{"behavior":%d,"headend_source":"fd00:feed::1","headend_groups":true}}`, 0x8001+w),
			Backend: BackendNative, NativeID: native.CustomBehavior, NativeVersion: native.ImplementationVersion}); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "the first run's rows", func() bool { return ops.countV4() == routes })
	stop()

	second := &burstSession{}
	m, _ = burstManager(t, second, ops, store, true)
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	snapshots := make([]uint64, burstWriters)
	var releases []func()
	for w := range burstWriters {
		waitDelivered(t, m, burstWriter(w))
		snapshots[w] = snapshotsOf(t, m, burstWriter(w))
		m.mu.Lock()
		p := m.plugins[burstWriter(w)]
		m.mu.Unlock()
		// The replay after the decision removes the rows, not the bound.
		setRestoredHold(p, time.Hour)
		_, release := stall(t, p)
		releases = append(releases, release)
	}
	deleted := deletedV4(ops)
	for i := gone; i < routes; i++ {
		second.put(burstRoute(t, i))
	}
	for w := range burstWriters {
		if m.DroppedEvents(burstWriter(w)) == 0 {
			t.Fatalf("the queue of %s did not overflow", burstWriter(w))
		}
	}
	for _, release := range releases {
		release()
	}
	for w := range burstWriters {
		waitFor(t, "the snapshot owed to "+burstWriter(w), func() bool {
			st, _ := m.StatsFor(burstWriter(w))
			return uint64(st.Snapshots) > snapshots[w] && st.InputReady && st.DeliveryIdle
		})
	}
	if got := deleted(); len(got) != 0 || ops.countV4() != routes {
		t.Fatalf("the burst removed %d rows (%v...), %d are left", len(got), got[:min(len(got), 3)], ops.countV4())
	}
	m.RestartDecided()
	waitFor(t, "the rows of the routes that did not come back to go", func() bool { return ops.countV4() == routes-gone })
	got := deleted()
	slices.Sort(got)
	if !slices.Equal(got, []string{"10.1.0.0/32", "10.1.0.1/32"}) {
		t.Fatalf("removed after the decision: %v", got)
	}
}

// A partial removal ends restart protection only for the keys actually
// removed. A later declaration of a freed key belongs to this run.
func TestLossAfterPartialRemovalKeepsOnlyTheSurvivingRestoredHeadend(t *testing.T) {
	p, f, _ := lossOps(t, lossKeep)
	const gone, held = "10.1.0.0/24", "10.1.1.0/24"
	g := vpnGroup("g", "vpn", gone)
	g.Headends = append(g.Headends, vpnGroup("", "vpn", held).Headends...)
	if err := putGroups(p, g); err != nil {
		t.Fatal(err)
	}
	if _, err := p.adoptRestored(context.Background(), false, true); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, g); err != nil {
		t.Fatal(err)
	}
	f.failDelete(held)
	if putGroupsKept(t, p, vpnGroup("g", "vpn", "10.1.9.0/24")) == "" {
		t.Fatal("expected the second removal to fail")
	}
	wantOwned(t, p, f, held+"/1")
	f.failDelete("")
	p.noteInputLoss()
	if err := p.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, held+"/1")
	p.beginInputReplay()
	p.groups.sources.beginReplay(1)
	if err := putGroups(p, vpnGroup("new", "vpn", gone)); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f, gone+"/1", held+"/1")
	p.noteInputLoss()
	if err := p.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, held+"/1")
}
