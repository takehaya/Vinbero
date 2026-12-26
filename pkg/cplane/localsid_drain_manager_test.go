package cplane

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
)

// drainManager is a manager with a SID inventory, both locators and a
// native plugin "hp" that has handed its SID over: the old SID drains, and
// the plugin's route still names it.
type drainManager struct {
	f       *handoverFixture
	m       *Manager
	adv     *fakeAdvertiser
	reg     Registration
	owner   bpf.OwnerTag
	old     AllocatedSID
	routeOn string
}

func newDrainManager(t *testing.T) *drainManager {
	t.Helper()
	f := newHandoverFixture(t)
	adv := &fakeAdvertiser{}
	m := startDrainManager(t, f, adv, time.Time{})
	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID), string(wasm.CapAdvertise)})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{Locators: []string{"main", "second"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32, 33}})
	if err != nil {
		t.Fatal(err)
	}
	reg := Registration{Backend: BackendNative, NativeID: "custom-behavior", Name: "hp",
		Config: []byte(`{"schema_version":1}`), Behaviors: []uint16{0x8001}, Capabilities: caps, Scope: scope}
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "hp")
	d := &drainManager{f: f, m: m, adv: adv, reg: reg, owner: bpf.OwnerPluginBundle("hp"), routeOn: "10.7.0.0/24"}
	ops := d.ops(t)
	apply := func(txn *applyTxn) {
		t.Helper()
		if err := ops.applyTransaction(txn); err != nil {
			t.Fatal(err)
		}
	}
	apply(&applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, sids: []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, seq: 100})
	m.localSIDs.mu.Lock()
	d.old = m.localSIDs.live[d.owner]["self"]
	m.localSIDs.mu.Unlock()
	apply(&applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, routes: []AdvertisedRoute{vpnRoute(d.routeOn, d.old.SID.String())}, seq: 101})
	apply(&applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, sids: []LocalSID{{Name: "self", Locator: "second", Slot: 33}}, seq: 102})
	if drains := m.localSIDs.drainsOf(d.owner); len(drains) != 1 || drains[0].SID != d.old.SID {
		t.Fatalf("drains %+v, want the old SID draining", drains)
	}
	return d
}

// startDrainManager starts a manager over f's inventory and maps, as the
// daemon does at each start.
func startDrainManager(t *testing.T, f *handoverFixture, adv *fakeAdvertiser, peerRoutesHeldUntil time.Time) *Manager {
	t.Helper()
	locs := locator.NewManager()
	for _, l := range []locator.Locator{inventoryLocator(), secondLocator()} {
		if err := locs.Add(&l); err != nil {
			t.Fatal(err)
		}
	}
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Store: reopenInventory(t, f.store), Source: newFakeSource(),
		Headend: newFakeHeadendOps(), Locators: locs, SIDFunctions: f.maps, Advertiser: adv, Claims: newFakeClaims(),
		LocatorInfo: &fakeLocatorSource{byName: map[string]locator.Locator{"main": inventoryLocator(), "second": secondLocator()}},
		VRFBindings: testBindings(), EncapSource: testEncapSource, PeerRoutesHeldUntil: peerRoutesHeldUntil,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m
}

func (d *drainManager) ops(t *testing.T) *PluginOps {
	t.Helper()
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, ok := d.m.plugins[d.reg.Name]
	if !ok {
		t.Fatal("plugin not running")
	}
	return p.ops
}

// advance runs the drain loop well past the drain's deadline and grace.
func (d *drainManager) advance() {
	now := time.Now()
	for _, at := range []time.Duration{drainDeadline + time.Minute, drainDeadline + 2*time.Minute, drainDeadline + 2*time.Minute + drainGrace} {
		d.m.DrainLocalSIDs(context.Background(), now.Add(at))
	}
}

// The v4-R4 sequence: a re-registration narrows the scope off the old
// SID's locator, the withdrawal of the route naming it fails, and the
// plugin is stopped and recorded as unrestored with that route still
// advertised. It ran in this daemon run, so the drain loop never advances
// its drain without routes: the SID the live route names keeps its entry.
func TestDrainOfAPluginStoppedByAFailedPruneIsKept(t *testing.T) {
	d := newDrainManager(t)
	d.adv.mu.Lock()
	d.adv.failWithdraw = d.routeOn
	d.adv.mu.Unlock()
	narrow := d.reg
	scope, err := ParseScope(ScopeSpec{Locators: []string{"second"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32, 33}})
	if err != nil {
		t.Fatal(err)
	}
	narrow.Scope = scope
	if err := d.m.Register(context.Background(), narrow); err == nil {
		t.Fatal("a prune whose withdrawal failed reported success")
	}
	if u := d.m.Unrestored(); len(u) != 1 || u[0].Name != "hp" {
		t.Fatalf("unrestored %+v, want the stopped plugin", u)
	}
	if routes := d.m.advertise.LiveRoutes(d.owner); len(routes) != 1 || routes[0].SRv6SID != d.old.SID.String() {
		t.Fatalf("routes %+v, want the route the failed withdrawal left", routes)
	}
	d.advance()
	if _, ok := d.f.maps.entryFor(d.old.dispatchPrefix()); !ok || !d.m.localSIDs.HoldsDraining(d.owner) {
		t.Fatal("the drain a live route names was removed")
	}
	// It ran in this run, so the drain has no time it ends by itself.
	if u := d.m.Unrestored(); len(u) != 1 || len(u[0].Waiting) != 1 || !u[0].Waiting[0].NotBefore.IsZero() {
		t.Fatalf("unrestored %+v, want the drain shown without an end time", u)
	}
	// Registered again with the withdrawal working, the plugin runs, the
	// prune withdraws the route, and the drain ends.
	d.adv.mu.Lock()
	d.adv.failWithdraw = ""
	d.adv.mu.Unlock()
	if err := d.m.Register(context.Background(), narrow); err != nil {
		t.Fatalf("register again: %v", err)
	}
	if routes := d.m.advertise.LiveRoutes(d.owner); len(routes) != 0 {
		t.Fatalf("routes %+v after the prune succeeded", routes)
	}
	d.advance()
	if _, ok := d.f.maps.entryFor(d.old.dispatchPrefix()); ok || d.m.localSIDs.HoldsDraining(d.owner) {
		t.Fatal("the drain did not end once the plugin ran again")
	}
}

// F16 through Manager.Unregister, the path operators use: a running
// plugin's drain goes with its routes first, then the drain's entry and
// record, and only then the plugin's registration.
func TestUnregisterRemovesDrainsThroughTheManager(t *testing.T) {
	d := newDrainManager(t)
	if err := d.m.Unregister(context.Background(), "hp"); err != nil {
		t.Fatal(err)
	}
	if d.m.localSIDs.HoldsDraining(d.owner) || d.m.localSIDs.LiveCount(d.owner) != 0 {
		t.Fatal("unregistering left local SIDs")
	}
	if _, ok := d.f.maps.entryFor(d.old.dispatchPrefix()); ok {
		t.Fatal("the drain's entry is left")
	}
	if routes := d.m.advertise.LiveRoutes(d.owner); len(routes) != 0 {
		t.Fatalf("routes %+v left", routes)
	}
	if inv := d.f.records(); len(inv.Records) != 0 {
		t.Fatalf("inventory %+v after unregistering", inv)
	}
	if regs, err := d.m.store.List(); err != nil || len(regs) != 0 {
		t.Fatalf("store %+v %v after unregistering", regs, err)
	}
}

// F16 through Manager.Unregister when the inventory cannot be written: the
// unregister is refused before any route is withdrawn, the drain keeps its
// entry and the plugin stays registered in the store, so it can be
// retried.
func TestUnregisterRefusedBeforeWithdrawingWhenTheInventoryIsBehind(t *testing.T) {
	d := newDrainManager(t)
	d.m.localSIDs.mu.Lock()
	d.m.localSIDs.behind = true
	d.m.localSIDs.mu.Unlock()
	d.m.store.sids.write = scriptedInventoryWrites("fail", "fail", "fail", "fail")
	if err := d.m.Unregister(context.Background(), "hp"); err == nil {
		t.Fatal("unregister acted while the inventory may be past memory")
	}
	if routes := d.m.advertise.LiveRoutes(d.owner); len(routes) != 1 {
		t.Fatalf("routes %+v, want the route kept", routes)
	}
	if _, ok := d.f.maps.entryFor(d.old.dispatchPrefix()); !ok {
		t.Fatal("the drain's entry was removed")
	}
	if regs, err := d.m.store.List(); err != nil || len(regs) != 1 {
		t.Fatalf("store %+v %v, want the registration kept for a retry", regs, err)
	}
	d.m.store.sids.write = writeFileAtomic
	if err := d.m.Unregister(context.Background(), "hp"); err != nil {
		t.Fatalf("retried unregister: %v", err)
	}
	if d.m.localSIDs.HoldsDraining(d.owner) {
		t.Fatal("the retried unregister left the drain")
	}
}

// A graceful restart while a route names a drain: the peers keep that route
// as stale for the Restart Time, so the drain of a plugin that was not
// restored is not advanced without routes before the start plus that time,
// even past its deadline and grace. After that horizon it ends.
func TestRoutelessDrainWaitsForThePeerRouteHorizon(t *testing.T) {
	d := newDrainManager(t)
	if routes := d.m.advertise.LiveRoutes(d.owner); len(routes) != 1 || routes[0].SRv6SID != d.old.SID.String() {
		t.Fatalf("routes %+v before the restart, want one naming the drain", routes)
	}
	d.m.Close(context.Background())
	start := time.Now()
	horizon := start.Add(drainDeadline + time.Hour)
	m := startDrainManager(t, d.f, &fakeAdvertiser{}, horizon)
	if !m.ownersThatHaveNotRun()[d.owner] {
		t.Fatal("the plugin is not recorded as not restored after the restart")
	}
	// What an operator sees: the drain under the unrestored plugin, with
	// the earliest it can end, and one line at start naming it.
	u := m.Unrestored()
	if len(u) != 1 || len(u[0].Waiting) != 1 {
		t.Fatalf("unrestored %+v, want the plugin with its one drain", u)
	}
	w := u[0].Waiting[0]
	if want := horizon.Add(drainInterval + drainGrace); w.SID != d.old.SID || w.Phase != "draining" || !w.NotBefore.Equal(want) {
		t.Fatalf("waiting drain %+v, want %s draining, not before %s", w, d.old.SID, want)
	}
	core, logs := observer.New(zap.InfoLevel)
	m.logger = zap.New(core)
	m.logWaitingDrains()
	if entries := logs.All(); len(entries) != 1 || !strings.Contains(fmt.Sprint(entries[0].ContextMap()["drains"]), d.old.SID.String()) {
		t.Fatalf("start log %+v, want one line naming the drain", entries)
	}
	for _, at := range []time.Duration{drainDeadline, drainDeadline + drainInterval, drainDeadline + drainInterval + drainGrace} {
		m.DrainLocalSIDs(context.Background(), start.Add(at))
	}
	if _, ok := d.f.maps.entryFor(d.old.dispatchPrefix()); !ok || !m.localSIDs.HoldsDraining(d.owner) {
		t.Fatal("a drain a peer may still route to was removed before the horizon")
	}
	if got := m.localSIDs.drainsOf(d.owner)[0].drain.phase; got != drainDraining {
		t.Fatalf("drain %s before the horizon, want draining", got)
	}
	for _, at := range []time.Duration{0, drainInterval, drainInterval + drainGrace} {
		m.DrainLocalSIDs(context.Background(), horizon.Add(at))
	}
	if _, ok := d.f.maps.entryFor(d.old.dispatchPrefix()); ok || m.localSIDs.HoldsDraining(d.owner) {
		t.Fatal("the drain outlived the horizon")
	}
}

// A plugin cannot start between the drain loop classifying its owner as
// not having run and advancing that owner's drains without routes: a route
// it applied in between would not be seen. Here the plugin is registered
// at exactly that point; the registration waits until the step is done, so
// the step is taken only while the plugin has not run.
func TestPluginStartWaitsForARoutelessDrainStep(t *testing.T) {
	d := newDrainManager(t)
	d.m.Close(context.Background())
	m := startDrainManager(t, d.f, &fakeAdvertiser{}, time.Time{})
	registered := make(chan error, 1)
	var finishedInside bool
	m.routelessClassified = func() {
		m.routelessClassified = nil
		go func() { registered <- m.Register(context.Background(), d.reg) }()
		select {
		case err := <-registered:
			finishedInside = true
			registered <- err
		case <-time.After(300 * time.Millisecond):
		}
	}
	m.DrainLocalSIDs(context.Background(), time.Now().Add(drainDeadline+time.Minute))
	if finishedInside {
		t.Fatal("the plugin started between being classified as not having run and its drains being advanced")
	}
	if err := <-registered; err != nil {
		t.Fatalf("register: %v", err)
	}
	if got := m.localSIDs.drainsOf(d.owner)[0].drain.phase; got != drainExpired {
		t.Fatalf("drain %s, want expired by the one step taken before the plugin ran", got)
	}
}

// Registering a plugin without an input policy again keeps its draining SID
// although an event the old instance accepted was never handed to it: the
// new instance's replay brings what the event said.
func TestReplacementKeepsADrainPastAnUndeliveredEvent(t *testing.T) {
	for _, undelivered := range []bool{false, true} {
		t.Run(fmt.Sprintf("undelivered=%t", undelivered), func(t *testing.T) {
			d := newDrainManager(t)
			// The move that began the drain queued a LOCAL_SID notice.
			waitDelivered(t, d.m, d.reg.Name)
			if undelivered {
				d.m.mu.Lock()
				w := d.m.plugins[d.reg.Name].worker
				d.m.mu.Unlock()
				w.mu.Lock()
				w.holding = true
				w.mu.Unlock()
				if !w.submit(&v1.PluginEventBatch{}) {
					t.Fatal("event not accepted")
				}
			}
			if err := d.m.Register(context.Background(), d.reg); err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, d.m, d.reg.Name)
			if _, serves := d.f.maps.entryFor(d.old.dispatchPrefix()); !serves || !d.m.localSIDs.HoldsDraining(d.owner) {
				t.Fatalf("the draining SID %s went with the registration (entry %v)", d.old.SID, serves)
			}
		})
	}
}
