package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"testing"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// declareAdvertise commits routes as the plugin's ADVERTISE set.
func declareAdvertise(t *testing.T, ops *PluginOps, routes ...*v1.PluginAdvertisedRoute) error {
	t.Helper()
	gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE))
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{AdvertisedRoutes: routes})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := ops.ApplyPut(gen, chunk); err != nil {
		t.Fatalf("put: %v", err)
	}
	return ops.ApplyCommit(gen)
}

// advertiseOps is a published plugin without an input policy, holding the
// local SID fd00:1::1 its routes name, with bindings to edit.
func advertiseOps(t *testing.T, leases *Leases) (*PluginOps, *AdvertiseSet, *fakeBindingSource) {
	t.Helper()
	set := NewAdvertiseSet(&fakeAdvertiser{}, leases)
	sids := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	if _, _, err := sids.Apply(ownerA, []LocalSID{{Name: "s", Locator: "main", Slot: 33}}, unlimited); err != nil {
		t.Fatalf("allocate sid: %v", err)
	}
	bindings := testBindings()
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner:        ownerA,
		Headend:      newFakeHeadendOps(),
		Leases:       NewLeases(),
		Advertise:    set,
		LocalSIDs:    sids,
		Capabilities: testCaps(),
		Guard:        NewGuard(narrowScope(t), testLocators(), bindings),
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	return ops, set, bindings
}

// fixtureSID is the address the fake allocator hands out first.
var fixtureSID = netip.MustParseAddr("fd00:1::1")

func declaredVPNRoute(prefix string) *v1.PluginAdvertisedRoute {
	return &v1.PluginAdvertisedRoute{Family: "vpnv4", Vrf: testVRF, Prefix: prefix, Srv6Sid: "fd00:1::1", NextHop: "2001:db8::1"}
}

// An unbind withdraws the routes in the VRF, and binding it again with the
// same values puts them back: the plugin declared them and has no reason to
// declare them again.
func TestRebindRestoresWhatAnUnbindWithdrew(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)

	bindings.remove(testVRF)
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile after unbind: %v", err)
	}
	if set.LiveCount(ownerA) != 0 {
		t.Fatal("the route is still originated into a VRF with no binding")
	}

	bindings.set(testVRF, blue)
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile after rebind: %v", err)
	}
	live := set.LiveRoutes(ownerA)
	if len(live) != 1 || live[0].Prefix != "10.7.0.0/24" || live[0].RD != testRD {
		t.Fatalf("after the rebind the plugin originates %+v, want its declared route back", live)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after a reconcile that succeeded", n)
	}
}

// A route whose new key another producer holds cannot move, and it was
// withdrawn under the old RD. The re-derivation is retried, so the route
// comes back once the key is free, and it shows as pending meanwhile.
func TestAFailedRDMoveIsRetried(t *testing.T) {
	leases := NewLeases()
	ops, set, bindings := advertiseOps(t, leases)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	moved := set.LiveRoutes(ownerA)[0]
	moved.RD = "65000:2"
	if err := leases.Acquire(LeaseAdvertise, moved.key(), ownerB); err != nil {
		t.Fatalf("taking the new key: %v", err)
	}
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: "65000:2", ExportRTs: []string{testRD}}.Normalize())

	if _, err := ops.ReconcileAdvertised(context.Background()); err == nil {
		t.Fatal("a reconcile onto a key another producer holds reported success")
	}
	if set.LiveCount(ownerA) != 0 {
		t.Fatal("the route is still originated under the RD the binding no longer says")
	}
	if n := ops.PendingDeclarations(); n != 1 {
		t.Fatalf("%d declarations pending after a failed reconcile, want the re-derivation", n)
	}

	// Still held: the retry fails again and stays owed.
	ops.RetryPending()
	if set.LiveCount(ownerA) != 0 || ops.PendingDeclarations() != 1 {
		t.Fatalf("while the key is held: live %d, pending %d", set.LiveCount(ownerA), ops.PendingDeclarations())
	}

	leases.Release(LeaseAdvertise, moved.key(), ownerB)
	ops.RetryPending()
	live := set.LiveRoutes(ownerA)
	if len(live) != 1 || live[0].RD != "65000:2" {
		t.Fatalf("after the key was freed the plugin originates %+v, want the route under the new RD", live)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after the retry succeeded", n)
	}
}

// A route the plugin stopped advertising because its local SID went away is
// not put back by a later binding edit, though the declaration named it.
func TestRebindDoesNotRestoreARouteWithdrawnForItsSID(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	ops.applyMu.Lock()
	err := ops.withdrawAddressesLocked(context.Background(), map[netip.Addr]struct{}{netip.MustParseAddr("fd00:1::1"): {}})
	ops.applyMu.Unlock()
	if err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:999"}}.Normalize())
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := set.LiveCount(ownerA); n != 0 {
		t.Fatalf("a binding edit put back %d routes withdrawn for their SID", n)
	}
}

// A withdrawal for a SID that fails leaves the route in the declaration: the
// SID stays, and the plugin may keep it, so a later binding edit does not
// take the route away.
func TestAFailedSIDWithdrawalKeepsTheDeclaration(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	adv := set.adv.(*fakeAdvertiser)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	ops.applyMu.Lock()
	err := ops.withdrawAddressesLocked(context.Background(), map[netip.Addr]struct{}{fixtureSID: {}})
	ops.applyMu.Unlock()
	if err == nil {
		t.Fatal("a withdrawal that failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:999"}}.Normalize())
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := set.LiveCount(ownerA); n != 1 {
		t.Fatalf("a binding edit left %d routes, want the route whose SID stayed", n)
	}
}

// twoVRFOps is advertiseOps with a second VRF, vpn-b (RD 65000:2), in scope
// and bound.
func twoVRFOps(t *testing.T) (*PluginOps, *AdvertiseSet, *fakeBindingSource) {
	t.Helper()
	ops, set, bindings := advertiseOps(t, NewLeases())
	scope := narrowScope(t)
	scope.VRFs = []string{testVRF, "vpn-b"}
	ops.guard = NewGuard(scope, testLocators(), bindings)
	bindings.set("vpn-b", vrfbgp.Binding{VRFName: "vpn-b", RD: "65000:2", ExportRTs: []string{"65000:2"}}.Normalize())
	return ops, set, bindings
}

func routeInB(prefix string) *v1.PluginAdvertisedRoute {
	r := declaredVPNRoute(prefix)
	r.Vrf = "vpn-b"
	return r
}

// Two VRFs an operator gave one RD resolve a prefix both declare to one key.
// The re-derivation keeps the route already live under it rather than fail
// as a whole, which would also keep every route the edit withdraws.
func TestTwoVRFsSharingAnRDDoNotBlockTheReDerivation(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), routeInB("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("unbind: %v", err)
	}
	blue.RD = "65000:2"
	bindings.set(testVRF, blue)
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("a rebind onto another VRF's RD failed: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 1 || live[0].VRF != "vpn-b" {
		t.Fatalf("the plugin originates %+v, want the route live under the shared RD kept", live)
	}
}

// A route its VRF's cap drops does not displace the same prefix another VRF
// keeps under the RD they share.
func TestACapDoesNotDropTheRouteAnotherVRFKeeps(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.0.0.0/24"), declaredVPNRoute("10.1.0.0/24"), routeInB("10.1.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	blue.MaxPrefixes = 1
	bindings.set(testVRF, blue)
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("lowering the cap: %v", err)
	}
	b, _ := bindings.Get("vpn-b")
	b.RD = testRD
	bindings.set("vpn-b", b)
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("moving vpn-b onto vpn-a's RD: %v", err)
	}
	for _, r := range set.LiveRoutes(ownerA) {
		if r.Prefix == "10.1.0.0/24" && r.VRF == "vpn-b" {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want vpn-b's 10.1.0.0/24 kept", set.LiveRoutes(ownerA))
}

// A declaration that fails part way does not cancel a re-derivation a binding
// edit still owes: it is owed for what the declaration left on the wire.
func TestAPartlyFailedDeclarationKeepsAnOwedReDerivation(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	adv := set.adv.(*fakeAdvertiser)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), routeInB("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.8.0.0/24"
	adv.mu.Unlock()
	bindings.remove("vpn-b")
	if _, err := ops.ReconcileAdvertised(context.Background()); err == nil {
		t.Fatal("an unbind whose withdrawal failed reported success")
	}
	if err := declareAdvertise(t, ops); err == nil {
		t.Fatal("a declaration whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	ops.RetryPending()
	if live := set.LiveRoutes(ownerA); len(live) != 0 {
		t.Fatalf("after the retry the plugin originates %+v in a VRF with no binding", live)
	}
}

// A drain's re-resolution only takes routes away: a declared route the
// binding withdrew stays off the wire until a binding edit puts it back.
func TestADrainDoesNotPutBackADeclaredRoute(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	// Bound again, but the edit has not reached the plugin yet.
	bindings.set(testVRF, blue)
	ops.applyMu.Lock()
	_, err := ops.reconcileAdvertisedLocked(context.Background(), reconcileMode{})
	ops.applyMu.Unlock()
	if err != nil {
		t.Fatalf("re-resolve: %v", err)
	}
	if n := set.LiveCount(ownerA); n != 0 {
		t.Fatalf("a drain's re-resolution originated %d routes", n)
	}
}

// strictAdvertiseOps is a plugin with an input policy that originates its
// routes through ADVERTISE rather than a composition.
func strictAdvertiseOps(t *testing.T) (*PluginOps, *fakeAdvertiser, *fakeBindingSource) {
	t.Helper()
	p, adv, _, sid := compositionVPNFixture(t)
	if sid != fixtureSID {
		t.Fatalf("fixture allocated %s, want %s", sid, fixtureSID)
	}
	// The fixture's own composition is not part of this plugin's history.
	p.mu.Lock()
	p.latestComposition = nil
	delete(p.lastApplied, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	delete(p.lastDesired, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	p.mu.Unlock()
	p.compositionValid = false
	return p, adv, p.guard.bindings.(*fakeBindingSource)
}

// strictRoute is a route in testVRF naming the SID the composition fixture
// allocated (fixtureSID).
func strictRoute(prefix string) *v1.PluginAdvertisedRoute {
	return &v1.PluginAdvertisedRoute{Family: "vpnv4", Vrf: testVRF, Prefix: prefix, Srv6Sid: fixtureSID.String(), NextHop: "2001:db8::1"}
}

// A declaration whose advertisement failed for one route still stands: a
// binding edit re-derives every route of it, the one that failed included,
// and the plugin was told that route waits.
func TestAFailedDeclarationIsReDerived(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	adv := set.adv.(*fakeAdvertiser)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failOn = "10.8.0.0/24"
	adv.mu.Unlock()
	err := declareAdvertise(t, ops, declaredVPNRoute("10.8.0.0/24"))
	var waiting *RoutesWaitingError
	if !errors.As(err, &waiting) || waiting.Waiting != 1 {
		t.Fatalf("a declaration whose advertisement failed: err = %v, want it accepted with its route waiting", err)
	}
	adv.mu.Lock()
	adv.failOn = ""
	adv.mu.Unlock()

	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:999"}}.Normalize())
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	live := set.LiveRoutes(ownerA)
	if len(live) != 1 || live[0].Prefix != "10.8.0.0/24" || !slices.Equal(live[0].RouteTargets, []string{"65000:999"}) {
		t.Fatalf("after the binding edit the plugin originates %+v, want the declared route under the new RT", live)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after every route was advertised", n)
	}
}

// A plugin that stopped and keeps its state follows binding edits though it
// is not published, so a failed re-derivation is retried for it too.
func TestAStoppedPluginRetriesAFailedReDerivation(t *testing.T) {
	leases := NewLeases()
	ops, set, bindings := advertiseOps(t, leases)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	ops.die("")
	if got := ops.generation(); got != genDeadKept {
		t.Fatalf("after the death mark: state %d", got)
	}
	ops.mu.Lock()
	ops.published = false
	ops.mu.Unlock()

	moved := set.LiveRoutes(ownerA)[0]
	moved.RD = "65000:2"
	if err := leases.Acquire(LeaseAdvertise, moved.key(), ownerB); err != nil {
		t.Fatalf("taking the new key: %v", err)
	}
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: "65000:2", ExportRTs: []string{testRD}}.Normalize())
	if _, err := ops.ReconcileAdvertised(context.Background()); err == nil {
		t.Fatal("a reconcile onto a key another producer holds reported success")
	}
	leases.Release(LeaseAdvertise, moved.key(), ownerB)
	ops.RetryPending()
	if live := set.LiveRoutes(ownerA); len(live) != 1 || live[0].RD != "65000:2" {
		t.Fatalf("after the retry the plugin originates %+v, want the route under the new RD", live)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after the retry succeeded", n)
	}
}

// An input cleanup whose withdrawal fails part way still drops the
// declaration, so nothing re-derives a route it already withdrew before the
// cleanup is retried.
func TestAFailedInputCleanupDropsTheDeclaration(t *testing.T) {
	p, adv, _ := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24"), strictRoute("10.10.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.10.0.0/24"
	adv.mu.Unlock()
	if err := p.failInput("malformed input"); err == nil {
		t.Fatal("a cleanup whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()

	p.applyMu.Lock()
	_, err := p.reconcileBindingAdvertisedLocked(context.Background())
	p.applyMu.Unlock()
	if err != nil {
		t.Fatalf("re-resolve: %v", err)
	}
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" {
			t.Fatal("a route the input cleanup withdrew was originated again")
		}
	}
}

// A plugin with an input policy that advertises through ADVERTISE keeps its
// routes across an edit of another VRF's binding, and follows an edit of
// its own VRF's, as a plugin without one does.
func TestBindingEditKeepsAStrictPluginsAdvertisement(t *testing.T) {
	p, adv, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	_, withdrawals := adv.counts()

	bindings.set("red", vrfbgp.Binding{VRFName: "red", RD: "65000:99"}.Normalize())
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, w := adv.counts(); w != withdrawals || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatalf("an edit of another VRF withdrew the route: withdrawals %d -> %d, live %d",
			withdrawals, w, p.advertise.LiveCount(p.owner))
	}

	blue, _ := bindings.Get(testVRF)
	moved := blue
	moved.RD = "65000:77"
	bindings.set(testVRF, moved)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 1 || live[0].RD != "65000:77" {
		t.Fatalf("after the RD change the plugin originates %+v", live)
	}

	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if p.advertise.LiveCount(p.owner) != 0 {
		t.Fatal("the route is still originated into a VRF with no binding")
	}
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 1 || live[0].RD != testRD {
		t.Fatalf("after the rebind the plugin originates %+v, want its route back", live)
	}
}

// A composition re-applied for a binding edit withdraws every route first.
// Routes a later ADVERTISE declaration originates are the plugin's still,
// and come back re-derived.
func TestCompositionReapplyKeepsAdvertiseRoutes(t *testing.T) {
	p, _, _, sid := compositionVPNFixture(t, "10.7.0.0/24")
	if sid != fixtureSID {
		t.Fatalf("fixture allocated %s, want %s", sid, fixtureSID)
	}
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 1 || live[0].Prefix != "10.9.0.0/24" || live[0].RD != "65000:77" {
		t.Fatalf("after the edit the plugin originates %+v, want its ADVERTISE route under the new RD", live)
	}
}

// A binding edit during a replay leaves the routes as they are, and is
// applied once the replay is published.
func TestBindingEditDuringAReplayWaitsForThePublication(t *testing.T) {
	p, adv, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	pl := &plugin{name: "p", ops: p}
	m := &Manager{logger: zap.NewNop(), plugins: map[string]*plugin{"p": pl}}

	p.beginInputReplay()
	_, withdrawals := adv.counts()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	m.ReconcileAdvertised(t.Context())
	if _, w := adv.counts(); w != withdrawals || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatalf("an edit during the replay withdrew the route: withdrawals %d -> %d, live %d",
			withdrawals, w, p.advertise.LiveCount(p.owner))
	}

	// The replay restates the same composition, and is published.
	desired.DesiredRevision++
	if err := putComposition(p, desired); err != nil {
		t.Fatalf("replayed declaration: %v", err)
	}
	m.publish(pl, nil)
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 1 || live[0].RD != "65000:77" {
		t.Fatalf("after the publication the plugin originates %+v, want the route under the new RD", live)
	}
	if p.bindingReconcileOwed {
		t.Fatal("the edit is still owed after the publication")
	}
}

// Without a composition nothing waits for the replay: the ADVERTISE routes
// follow the edit at once, so a replay that never completes cannot hold a
// route in a VRF the operator unbound.
func TestBindingEditDuringAReplayReachesAdvertiseRoutesAtOnce(t *testing.T) {
	p, _, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	m := &Manager{logger: zap.NewNop(), plugins: map[string]*plugin{"p": {name: "p", ops: p}}}

	p.beginInputReplay()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	m.ReconcileAdvertised(t.Context())
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 1 || live[0].RD != "65000:77" {
		t.Fatalf("during the replay the plugin originates %+v, want the route under the new RD", live)
	}
	bindings.remove(testVRF)
	m.ReconcileAdvertised(t.Context())
	if n := p.advertise.LiveCount(p.owner); n != 0 {
		t.Fatalf("during the replay an unbind left %d routes", n)
	}
}

// A composition retried after a later ADVERTISE declaration keeps the
// ADVERTISE routes.
func TestACompositionRetryKeepsALaterAdvertise(t *testing.T) {
	p, _, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	// Without its binding the composition cannot be rebuilt, and is held
	// for retry.
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a composition that could not be applied reported success")
	}
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	p.RetryPending()
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 1 || live[0].Prefix != "10.9.0.0/24" || live[0].RD != "65000:77" {
		t.Fatalf("after the edit the plugin originates %+v, want its ADVERTISE route under the new RD", live)
	}
}

// An empty ADVERTISE declaration after a composition withdrew the
// composition's routes, and a binding edit that rebuilds the composition does
// not put them back.
func TestAnEmptyAdvertiseStaysEmptyAcrossARebuild(t *testing.T) {
	p, _, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("a rebuild put back %+v, which a later empty ADVERTISE withdrew", live)
	}
}

// A composition committed after an ADVERTISE declaration, and applied only
// when its binding appears, replaces the ADVERTISE routes for good.
func TestALaterCompositionIsNotUndoneByAnOlderAdvertise(t *testing.T) {
	p, _, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	desired.DesiredRevision++
	if err := putComposition(p, desired); err == nil {
		t.Fatal("a composition naming a VRF without a binding was applied")
	}
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 1 || live[0].Prefix != "10.7.0.0/24" {
		t.Fatalf("the plugin originates %+v, want the later composition's route", live)
	}
}

// An instance that takes over the routes of one it replaced also takes over
// its declaration: a route an unbind withdrew before the replacement comes
// back when the VRF is bound again, and an edit the old instance owed is
// owed by the new one.
func TestAHandoffCarriesTheDeclaration(t *testing.T) {
	old, _, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, old, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := old.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if old.advertise.LiveCount(old.owner) != 0 {
		t.Fatal("the unbind did not withdraw the route")
	}
	// The rebind reaches old while it hands over, which leaves it owed.
	forceGeneration(old, genHandingOver)
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	// The successor runs over the same owner, routes and bindings.
	succ, _, _ := strictAdvertiseOps(t)
	succ.owner, succ.advertise, succ.localSIDs, succ.guard = old.owner, old.advertise, old.localSIDs, old.guard
	succ.inheritAdvertiseDecl(old)
	if !succ.bindingReconcileOwed {
		t.Fatal("the successor does not owe the edit its predecessor owed")
	}
	if _, err := succ.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := succ.advertise.LiveRoutes(succ.owner); len(live) != 1 || live[0].Prefix != "10.9.0.0/24" {
		t.Fatalf("after the rebind the successor originates %+v, want the declared route back", live)
	}
}

// A rebuild leaves the composition's routes to a later ADVERTISE declaration
// without advertising them in between: peers would see them come and go.
func TestARebuildDoesNotAdvertiseSupersededRoutes(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adds, _ := adv.counts()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if a, _ := adv.counts(); a != adds {
		t.Fatalf("a rebuild advertised %d routes a later empty ADVERTISE had withdrawn", a-adds)
	}
}

// The replay can begin after ReconcileAdvertised saw the input ready. The
// composition's own look at it then leaves the edit owed rather than
// withdrawing every route.
func TestAReplayBegunDuringTheEditDefersIt(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	_, withdrawals := adv.counts()
	p.holdInputReplay()
	p.applyMu.Lock()
	_, err := p.reconcileCompositionLocked(t.Context(), unreadyDefers)
	p.applyMu.Unlock()
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, w := adv.counts(); w != withdrawals || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatalf("the edit withdrew the route during the replay: withdrawals %d -> %d", withdrawals, w)
	}
	if !p.bindingReconcileOwed {
		t.Fatal("the edit is not owed to the replay's publication")
	}
}

// A rebuild whose withdrawal fails holds the composition for retry, so the
// retry finishes it once BGP recovers.
func TestAFailedRebuildWithdrawalIsRetried(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.8.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	if n := p.PendingDeclarations(); n == 0 {
		t.Fatal("nothing is pending after a rebuild whose withdrawal failed")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	p.RetryPending()
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 2 || live[0].RD != "65000:77" || live[1].RD != "65000:77" {
		t.Fatalf("after the retry the plugin originates %+v, want both routes under the new RD", live)
	}
}

// A composition committed again unchanged after an ADVERTISE declaration is
// still the newer statement: it takes the routes back.
func TestARecommittedCompositionSupersedesAnOlderAdvertise(t *testing.T) {
	p, _, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	desired.DesiredRevision++
	if err := putComposition(p, desired); err != nil {
		t.Fatalf("composition: %v", err)
	}
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 1 || live[0].Prefix != "10.7.0.0/24" {
		t.Fatalf("the plugin originates %+v, want the newer composition's route", live)
	}
	if p.advertiseDeclHeld {
		t.Fatal("the older ADVERTISE declaration is still kept")
	}
}

// An ADVERTISE declaration held for retry does not undo a composition the
// plugin committed and the host applied after it.
func TestAnOlderAdvertiseRetryDoesNotUndoANewerComposition(t *testing.T) {
	p, _, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	held := AdvertisedRoute{Family: bgp.FamilyVPNv4, VRF: testVRF, RD: testRD, Prefix: "10.9.0.0/24"}
	if err := p.leases.Acquire(LeaseAdvertise, held.key(), ownerB); err != nil {
		t.Fatalf("taking the key: %v", err)
	}
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err == nil {
		t.Fatal("an advertisement onto a key another producer holds was applied")
	}
	desired.DesiredRevision++
	if err := putComposition(p, desired); err != nil {
		t.Fatalf("composition: %v", err)
	}
	p.leases.Release(LeaseAdvertise, held.key(), ownerB)
	p.RetryPending()
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 1 || live[0].Prefix != "10.7.0.0/24" {
		t.Fatalf("the plugin originates %+v, want the newer composition's route", live)
	}
}

// A rebuild for an unbind whose withdrawal failed repeats the withdrawal on
// retry, though the composition still cannot be applied without its binding.
func TestARetriedRebuildRepeatsTheWithdrawal(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	p.RetryPending()
	if n := p.advertise.LiveCount(p.owner); n != 0 {
		t.Fatalf("after the retry %d routes stay in a VRF with no binding", n)
	}
}

// The replay can also begin after the composition's own look at the input
// and before the withdrawal; the edit is then owed, and nothing withdrawn.
func TestAReplayBegunBeforeTheWithdrawalDefersIt(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	_, withdrawals := adv.counts()
	p.holdInputReplay()
	p.applyMu.Lock()
	_, deferred, err := p.withdrawAndReapplyLocked(t.Context(), p.latestComposition, true, unreadyDefers, p.advertiseDeclStateLocked())
	p.applyMu.Unlock()
	if err != nil || !deferred {
		t.Fatalf("deferred %v, err %v; want the edit deferred", deferred, err)
	}
	if _, w := adv.counts(); w != withdrawals || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatalf("the edit withdrew the route during the replay: withdrawals %d -> %d", withdrawals, w)
	}
	if !p.bindingReconcileOwed {
		t.Fatal("the edit is not owed to the replay's publication")
	}
}

// A rebuild's withdrawal that failed is the successor's to repeat when the
// plugin is re-registered before the retry.
func TestAHandoffCarriesAFailedRebuildWithdrawal(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	bindings.remove(testVRF)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	old.retire()
	if n := old.PendingDeclarations(); n != 0 {
		t.Fatalf("the retired generation counts %d pending declarations, which are its successor's", n)
	}

	succ, _, _ := strictAdvertiseOps(t)
	succ.owner, succ.advertise, succ.localSIDs, succ.guard = old.owner, old.advertise, old.localSIDs, old.guard
	succ.inheritAdvertiseDecl(old)
	succ.RetryPending()
	if n := succ.advertise.LiveCount(succ.owner); n != 0 {
		t.Fatalf("after the successor's retry %d routes stay in a VRF with no binding", n)
	}
}

// A plugin with an input policy whose routes come from ADVERTISE alone
// retries a failed re-derivation during a replay too, as the edit itself did
// not wait for the replay.
func TestAFailedReDerivationDuringAReplayIsRetried(t *testing.T) {
	p, adv, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	p.beginInputReplay()
	adv.mu.Lock()
	adv.failWithdraw = "10.9.0.0/24"
	adv.mu.Unlock()
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a re-derivation whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	p.RetryPending()
	if n := p.advertise.LiveCount(p.owner); n != 0 {
		t.Fatalf("after the retry %d routes stay in a VRF with no binding", n)
	}
}

// The routes a successor takes over from its predecessor's composition wait
// for its replay, as its own composition's would: the successor has not
// declared one yet, and they are not ADVERTISE routes to re-derive.
func TestASuccessorWaitsForTheReplayOfAnInheritedComposition(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	// A registration retires the old generation before the successor
	// takes the routes over.
	old.retire()
	succ, _, _ := strictAdvertiseOps(t)
	succ.owner, succ.advertise, succ.localSIDs, succ.guard = old.owner, old.advertise, old.localSIDs, old.guard
	succ.inheritAdvertiseDecl(old)
	succ.beginInputReplay()
	_, withdrawals := adv.counts()
	bindings.remove(testVRF)
	if _, err := succ.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, w := adv.counts(); w != withdrawals || succ.advertise.LiveCount(succ.owner) != 1 {
		t.Fatalf("the edit withdrew the inherited route during the replay: withdrawals %d -> %d", withdrawals, w)
	}
	if !succ.bindingReconcileOwed {
		t.Fatal("the edit is not owed to the replay's publication")
	}
}

// A replay that restates no composition leaves the edit to withdraw every
// route; a failure of that withdrawal is retried.
func TestAFailedWithdrawalWithNothingToReapplyIsRetried(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	pl := &plugin{name: "p", ops: p}
	m := &Manager{logger: zap.NewNop(), plugins: map[string]*plugin{"p": pl}}
	p.beginInputReplay()
	bindings.remove(testVRF)
	m.ReconcileAdvertised(t.Context())
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	m.publish(pl, nil)
	if n := p.advertise.LiveCount(p.owner); n != 1 {
		t.Fatalf("the withdrawal at the publication did not fail: %d routes", n)
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	if n := p.PendingDeclarations(); n == 0 {
		t.Fatal("nothing is pending after a withdrawal that failed")
	}
	p.RetryPending()
	if n := p.advertise.LiveCount(p.owner); n != 0 {
		t.Fatalf("after the retry %d routes stay in a VRF with no binding", n)
	}
}

// Routes a rebuild still owes withdrawing are not taken for an ADVERTISE
// declaration by the next binding edit: that edit withdraws them too.
func TestAWithdrawalStillOwedIsNotTakenForADeclaration(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	pl := &plugin{name: "p", ops: p}
	m := &Manager{logger: zap.NewNop(), plugins: map[string]*plugin{"p": pl}}
	p.beginInputReplay()
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	m.ReconcileAdvertised(t.Context())
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	m.publish(pl, nil)
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	bindings.set(testVRF, blue)
	m.ReconcileAdvertised(t.Context())
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the plugin originates %+v, which the replay did not declare again", live)
	}
}

// A commit that turns out stale when it applies -- a later one of its kind
// was committed and held for retry meanwhile -- leaves that retry held.
// (An ADVERTISE declaration is not held this way: it stands, and what of it
// is not advertised is owed route by route.)
func TestAStaleCommitKeepsANewerRetry(t *testing.T) {
	p, _, _ := strictAdvertiseOps(t)
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4
	p.mu.Lock()
	p.commits = 2
	if p.lastDesired == nil {
		p.lastDesired = map[v1.PluginApplyKind]uint64{}
	}
	p.lastDesired[kind] = 2
	epoch := p.inputEpoch
	p.mu.Unlock()
	newer := &applyTxn{kind: kind, seq: 2, inputEpoch: epoch}
	p.holdForRetry(newer)
	if err := p.applySuperseding(&applyTxn{kind: kind, seq: 1, inputEpoch: epoch}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	p.mu.Lock()
	held := p.pending[kind]
	p.mu.Unlock()
	if held != newer {
		t.Fatal("a stale commit dropped the newer declaration held for retry")
	}
}

// Composition routes the host no longer tracks -- the composition failed part
// way, and a replay began -- still wait for the replay: without an ADVERTISE
// declaration they are not taken for one.
func TestAReplayKeepsCompositionRoutesTheHostNoLongerTracks(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	p.applyMu.Lock()
	p.compositionValid = false
	p.applyMu.Unlock()
	p.beginInputReplay()
	_, withdrawals := adv.counts()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, w := adv.counts(); w != withdrawals || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatalf("the edit moved the composition's route during the replay: withdrawals %d -> %d", withdrawals, w)
	}
	if !p.bindingReconcileOwed {
		t.Fatal("the edit is not owed to the replay's publication")
	}
}

// A declaration taken over from the instance replaced outlives the
// withdrawal a failed rebuild left owed: the new instance has declared no
// composition, so the declaration is still what the routes come from.
func TestAnInheritedDeclarationOutlivesAnOwedWithdrawal(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, old, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.9.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	old.retire()

	succ, _, _ := strictAdvertiseOps(t)
	succ.owner, succ.advertise, succ.localSIDs, succ.guard = old.owner, old.advertise, old.localSIDs, old.guard
	succ.inheritAdvertiseDecl(old)
	if _, err := succ.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	live := succ.advertise.LiveRoutes(succ.owner)
	if len(live) != 1 || live[0].Prefix != "10.9.0.0/24" || live[0].RD != "65000:77" {
		t.Fatalf("the successor originates %+v, want the declared route under the new RD", live)
	}
}

// An ADVERTISE declaration held for retry does not undo a newer composition
// that failed part way either: the composition is the plugin's newer
// statement of its routes.
func TestAnOlderAdvertiseRetryDoesNotUndoAFailedNewerComposition(t *testing.T) {
	p, adv, desired, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	held := AdvertisedRoute{Family: bgp.FamilyVPNv4, VRF: testVRF, RD: testRD, Prefix: "10.9.0.0/24"}
	if err := p.leases.Acquire(LeaseAdvertise, held.key(), ownerB); err != nil {
		t.Fatalf("taking the key: %v", err)
	}
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err == nil {
		t.Fatal("an advertisement onto a key another producer holds reported it advertised")
	}
	p.mu.Lock()
	owed := p.advertiseReconcileOwed
	p.mu.Unlock()
	if !owed {
		t.Fatal("the ADVERTISE route the lease refused is not owed")
	}
	// The newer composition drops 10.8.0.0/24 and fails advertising the rest.
	adv.mu.Lock()
	adv.failOn = "10.7.0.0/24"
	adv.mu.Unlock()
	desired.BgpAdvertisements = desired.BgpAdvertisements[:1]
	desired.DesiredRevision++
	if err := putComposition(p, desired); err == nil {
		t.Fatal("a composition whose advertisement failed was applied")
	}
	p.leases.Release(LeaseAdvertise, held.key(), ownerB)
	// The retry of the ADVERTISE declaration's route runs before the
	// composition's.
	p.retryAdvertiseReconcile()
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" {
			t.Fatal("the older ADVERTISE declaration was applied over the newer composition")
		}
	}
}

// A failed re-derivation of an ADVERTISE declaration is not retried once
// the plugin committed a newer composition, though that cannot be applied
// yet: the composition is the newer statement of the routes.
func TestARetriedReDerivationDoesNotUndoANewerComposition(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failOn = "10.9.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose ADVERTISE routes could not be put back reported success")
	}
	if n := p.PendingDeclarations(); n == 0 {
		t.Fatal("the failed re-derivation is not owed")
	}
	adv.mu.Lock()
	adv.failOn = ""
	adv.mu.Unlock()
	// The plugin commits a newer composition, held for want of something it
	// names (recordCommitLocked).
	p.mu.Lock()
	p.commits++
	p.lastDesired[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION] = p.commits
	p.latestComposition = &applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, seq: p.commits}
	p.mu.Unlock()
	p.RetryPending()
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" {
			t.Fatal("the retry advertised the older ADVERTISE declaration over the newer composition")
		}
	}
}

// An input cleanup that withdrew every route also pays a rebuild's
// withdrawal still owed: nothing is left pending.
func TestAnInputCleanupPaysAnOwedWithdrawal(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	if err := p.failInput("malformed input"); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if n := p.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after the cleanup withdrew every route", n)
	}
}

// A composition a replay discarded does not hold back an edit of the
// ADVERTISE routes: the replay published without it.
func TestADiscardedCompositionDoesNotHoldBackAnEdit(t *testing.T) {
	p, _, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	// A replay committed a composition; the next replay discarded it and
	// declared none (beginInputReplay clears latestComposition).
	p.mu.Lock()
	p.commits++
	p.lastDesired[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION] = p.commits
	p.mu.Unlock()
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := p.advertise.LiveCount(p.owner); n != 0 {
		t.Fatalf("an unbind left %d routes", n)
	}
}

// A rebuild that succeeds ends the retry an earlier one held.
func TestASuccessfulRebuildEndsAHeldRetry(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	blue.RD = "65000:78"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := p.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after a rebuild that succeeded", n)
	}
}

// A re-derivation a newer composition supersedes still takes away what an
// unbind refuses, though it does not advertise the declaration again.
func TestASupersededDeclarationStillLosesUnboundRoutes(t *testing.T) {
	p, adv, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.9.0.0/24"
	adv.mu.Unlock()
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("an unbind whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	// A newer composition is committed and cannot be applied yet.
	p.mu.Lock()
	p.commits++
	p.latestComposition = &applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, seq: p.commits}
	p.mu.Unlock()
	p.RetryPending()
	if n := p.advertise.LiveCount(p.owner); n != 0 {
		t.Fatalf("after the retry %d routes stay in a VRF with no binding", n)
	}
}

// hookAdvertiser runs onWithdraw, once, as the first withdrawal starts.
type hookAdvertiser struct {
	*fakeAdvertiser
	onWithdraw func()
}

func (h *hookAdvertiser) Withdraw(ctx context.Context, key bgp.RouteKey) error {
	if f := h.onWithdraw; f != nil {
		h.onWithdraw = nil
		f()
	}
	return h.fakeAdvertiser.Withdraw(ctx, key)
}

// The input can be lost while a rebuild withdraws; the composition of the
// lost input is not applied again.
func TestAnInputLostDuringTheWithdrawalIsNotReapplied(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: func() { p.markInputLost(true) }}
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the plugin originates %+v from an input lost during the rebuild", live)
	}
}

// A replay can begin while a rebuild withdraws. The edit is then owed to the
// replay's publication, and the later ADVERTISE declaration is kept and put
// back, as ADVERTISE routes follow an edit during a replay.
func TestAReplayBegunDuringTheWithdrawalKeepsTheDeclaration(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: p.holdInputReplay}
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !p.advertiseDeclHeld || !p.bindingReconcileOwed {
		t.Fatalf("declaration kept %v, edit owed %v; want both", p.advertiseDeclHeld, p.bindingReconcileOwed)
	}
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 1 || live[0].Prefix != "10.9.0.0/24" || live[0].RD != "65000:77" {
		t.Fatalf("the plugin originates %+v, want the declared route under the new RD", live)
	}
}

// The input can be lost while an ADVERTISE route moves to a new RD; the route
// is not advertised again from the lost input.
func TestAnInputLostDuringAnRDMoveIsNotAdvertisedFrom(t *testing.T) {
	p, adv, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: func() { p.markInputLost(true) }}
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	_, _ = p.ReconcileAdvertised(t.Context())
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the plugin originates %+v from an input lost during the move", live)
	}
}

// A composition whose withdrawal of the routes before it fails owes that
// withdrawal on its own, so a replay that discards the composition does not
// leave an unbound route on the wire.
func TestAFailedWithdrawalOutlivesTheCompositionThatOwedIt(t *testing.T) {
	p, adv, desired, _ := compositionVPNFixture(t)
	// Until the composition below, the plugin advertises through ADVERTISE
	// alone (strictAdvertiseOps).
	p.mu.Lock()
	p.latestComposition = nil
	delete(p.lastApplied, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	delete(p.lastDesired, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	p.mu.Unlock()
	p.compositionValid = false
	bindings := p.guard.bindings.(*fakeBindingSource)
	pl := &plugin{name: "p", ops: p}
	m := &Manager{logger: zap.NewNop(), plugins: map[string]*plugin{"p": pl}}
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.9.0.0/24"
	adv.mu.Unlock()
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("an unbind whose withdrawal failed reported success")
	}
	desired.DesiredRevision++
	if err := putComposition(p, desired); err == nil {
		t.Fatal("a composition whose withdrawal failed was applied")
	}
	p.beginInputReplay()
	m.publish(pl, nil)
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	p.RetryPending()
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("after the retry the plugin originates %+v in a VRF with no binding", live)
	}
}

// The retry of a rebuild repeats its withdrawal first; an input lost while
// it runs is not applied from.
func TestARetriedRebuildDoesNotApplyALostInput(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: func() { p.markInputLost(true) }}
	p.RetryPending()
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the retry originates %+v from an input lost while it withdrew", live)
	}
}

// failingWithdrawals fails the withdrawal of every prefix in fail.
type failingWithdrawals struct {
	*fakeAdvertiser
	fail map[string]bool
}

func (f *failingWithdrawals) Withdraw(ctx context.Context, key bgp.RouteKey) error {
	if f.fail[key.Prefix] {
		return errors.New("simulated withdraw failure")
	}
	return f.fakeAdvertiser.Withdraw(ctx, key)
}

// What a failed ADVERTISE declaration leaves on the wire while a rebuild
// still owes withdrawing it is not taken for a declaration: a later rebind
// does not put it back.
func TestAPartlyFailedDeclarationDoesNotKeepRoutesOwedWithdrawing(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	failing := &failingWithdrawals{fakeAdvertiser: adv, fail: map[string]bool{"10.7.0.0/24": true, "10.8.0.0/24": true}}
	p.advertise.adv = failing
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	// The plugin declares an empty ADVERTISE set, which withdraws one route
	// and fails on the other, and a replay discards its retry.
	delete(failing.fail, "10.7.0.0/24")
	if err := declareAdvertise(t, p); err == nil {
		t.Fatal("a declaration whose withdrawal failed reported success")
	}
	p.beginInputReplay()
	if err := p.finishInputReplay(); err != nil {
		t.Fatalf("finish replay: %v", err)
	}
	delete(failing.fail, "10.8.0.0/24")
	p.RetryPending()
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the rebind put back %+v, which the rebuild owed withdrawing", live)
	}
}

// A re-derivation retried after a newer composition was committed only takes
// away: a route whose withdrawal failed as it moved RD is not originated under
// the new RD, which the composition may not declare.
func TestASupersededRetryDoesNotMoveARoute(t *testing.T) {
	p, adv, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.9.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("an RD move whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	// A newer composition is committed and cannot be applied yet.
	p.mu.Lock()
	p.commits++
	p.latestComposition = &applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, seq: p.commits}
	p.mu.Unlock()
	p.RetryPending()
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the retry originates %+v, which only the newer composition may", live)
	}
}

// The input can be lost while an edit withdraws a route that it dropped and
// moved nothing; the routes that stay are not updated from the lost input.
func TestAnInputLostDuringADropIsNotAdvertisedFrom(t *testing.T) {
	p, adv, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24"), strictRoute("10.10.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: func() { p.markInputLost(true) }}
	advertised, _ := adv.counts()
	blue, _ := bindings.Get(testVRF)
	bindings.set(testVRF, vrfbgp.Binding{
		VRFName: testVRF, RD: blue.RD, ImportRTs: blue.ImportRTs, ExportRTs: []string{"65000:88"}, MaxPrefixes: 1,
	}.Normalize())
	_, _ = p.ReconcileAdvertised(t.Context())
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if slices.Contains(r.RouteTargets, "65000:88") {
			t.Fatalf("the plugin originates %+v from an input lost during the edit", r)
		}
	}
	if a, _ := adv.counts(); a != advertised {
		t.Fatalf("the edit sent %d advertisements from an input lost while it withdrew", a-advertised)
	}
}

// A route whose new key another producer holds does not hold back an edit of
// the routes of another VRF, which keep their keys.
func TestAHeldKeyDoesNotHoldBackAnotherVRFsEdit(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), routeInB("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	for _, r := range set.LiveRoutes(ownerA) {
		if r.VRF == testVRF {
			r.RD = "65000:9"
			if err := set.leases.Acquire(LeaseAdvertise, r.key(), ownerB); err != nil {
				t.Fatalf("taking the new key: %v", err)
			}
		}
	}
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: "65000:9", ExportRTs: []string{testRD}}.Normalize())
	if _, err := ops.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a reconcile onto a key another producer holds reported success")
	}
	bindings.set("vpn-b", vrfbgp.Binding{VRFName: "vpn-b", RD: "65000:2", ExportRTs: []string{"65000:88"}}.Normalize())
	_, _ = ops.ReconcileAdvertised(t.Context())
	for _, r := range set.LiveRoutes(ownerA) {
		if r.VRF == "vpn-b" && slices.Equal(r.RouteTargets, []string{"65000:88"}) {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want vpn-b's route with its new route target", set.LiveRoutes(ownerA))
}

// A retried composition whose input was lost while it withdrew does not put
// back a later ADVERTISE declaration either.
func TestARetriedRebuildDoesNotPutBackALostInputsAdvertise(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.9.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: func() { p.markInputLost(true) }}
	p.RetryPending()
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the retry originates %+v from an input lost while it withdrew", live)
	}
}

// Any re-derivation -- a drain's, say -- withdraws the routes a rebuild still
// owes withdrawing rather than moving them to a binding's new RD.
func TestAReDerivationWithdrawsWhatARebuildOwes(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	p.applyMu.Lock()
	_, err := p.reconcileAdvertisedLocked(t.Context(), reconcileMode{})
	p.applyMu.Unlock()
	if err != nil {
		t.Fatalf("re-derive: %v", err)
	}
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the re-derivation originates %+v, which the rebuild owed withdrawing", live)
	}
}

// strictTwoVRFOps is strictAdvertiseOps with a second VRF, vpn-b (RD
// 65000:2), in scope and bound.
func strictTwoVRFOps(t *testing.T, p *PluginOps) *fakeBindingSource {
	t.Helper()
	bindings := p.guard.bindings.(*fakeBindingSource)
	scope := testScope()
	scope.VRFs = []string{testVRF, "vpn-b"}
	p.guard = NewGuard(scope, testLocators(), bindings)
	bindings.set("vpn-b", vrfbgp.Binding{VRFName: "vpn-b", RD: "65000:2", ExportRTs: []string{"65000:2"}}.Normalize())
	return bindings
}

// strictRouteInB is strictRoute in vpn-b.
func strictRouteInB(prefix string) *v1.PluginAdvertisedRoute {
	r := strictRoute(prefix)
	r.Vrf = "vpn-b"
	return r
}

// A rebuild that puts back an ADVERTISE declaration puts back the routes of a
// VRF whose keys did not move, though another VRF's route has a new key
// another producer holds.
func TestARebuildPutsBackRoutesBesideAHeldKey(t *testing.T) {
	p, _, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := strictTwoVRFOps(t, p)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24"), strictRouteInB("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" {
			r.RD = "65000:9"
			if err := p.advertise.leases.Acquire(LeaseAdvertise, r.key(), ownerB); err != nil {
				t.Fatalf("taking the new key: %v", err)
			}
		}
	}
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:9"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild onto a key another producer holds reported success")
	}
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.8.0.0/24" {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want vpn-b's route back", p.advertise.LiveRoutes(p.owner))
}

// A re-derivation retried after a newer composition was committed withdraws a
// route whose route targets the binding changed, rather than keep it with the
// old ones.
func TestASupersededRetryDoesNotKeepARevokedRouteTarget(t *testing.T) {
	p, adv, bindings := strictAdvertiseOps(t)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failOn = "10.9.0.0/24"
	adv.mu.Unlock()
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:88"}}.Normalize())
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("an update whose advertisement failed reported success")
	}
	adv.mu.Lock()
	adv.failOn = ""
	adv.mu.Unlock()
	p.mu.Lock()
	p.commits++
	p.latestComposition = &applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, seq: p.commits}
	p.mu.Unlock()
	p.RetryPending()
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if slices.Contains(r.RouteTargets, testRD) {
			t.Fatalf("after the retry the plugin originates %+v with a route target the binding revoked", r)
		}
	}
}

// advertiseHookAdvertiser runs onAdvertise, once, as the first advertisement
// starts.
type advertiseHookAdvertiser struct {
	*fakeAdvertiser
	onAdvertise func()
}

func (h *advertiseHookAdvertiser) Advertise(ctx context.Context, r bgp.VPNRoute) error {
	if f := h.onAdvertise; f != nil {
		h.onAdvertise = nil
		f()
	}
	return h.fakeAdvertiser.Advertise(ctx, r)
}

// The input can be lost while an edit advertises the routes it moved; the
// routes after the one in flight are not advertised from it.
func TestAnInputLostDuringAnUpdateIsNotAdvertisedFrom(t *testing.T) {
	p, adv, _ := strictAdvertiseOps(t)
	bindings := strictTwoVRFOps(t, p)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24"), strictRouteInB("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	calls := 0
	p.advertise.adv = &advertiseHookAdvertiser{fakeAdvertiser: adv, onAdvertise: func() {
		calls++
		p.markInputLost(true)
	}}
	for _, vrf := range []string{testVRF, "vpn-b"} {
		b, _ := bindings.Get(vrf)
		b.RD = "65000:7" + vrf[len(vrf)-1:]
		bindings.set(vrf, b)
	}
	_, _ = p.ReconcileAdvertised(t.Context())
	if calls != 1 {
		t.Fatalf("the edit advertised %d routes, the ones after the input was lost included", calls)
	}
}

// The input can be lost while a composition declared again after an
// ADVERTISE declaration withdraws its routes; the composition's routes are
// not advertised from it.
func TestAnInputLostDuringARecommitIsNotAdvertisedFrom(t *testing.T) {
	p, adv, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: func() { p.markInputLost(true) }}
	_ = putComposition(p, desired)
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 0 {
		t.Fatalf("the plugin originates %+v from an input lost while the composition withdrew", live)
	}
}

// A key a rebuild withdrew, and another producer took since, is not counted
// as the plugin's: it does not hold back the routes whose keys are.
func TestAReleasedKeyDoesNotHoldBackARebuild(t *testing.T) {
	p, _, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := strictTwoVRFOps(t, p)
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24"), strictRouteInB("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	var before AdvertisedRoute
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" {
			before = r
		}
	}
	moved := before
	moved.RD = "65000:9"
	if err := p.advertise.leases.Acquire(LeaseAdvertise, moved.key(), ownerB); err != nil {
		t.Fatalf("taking the new key: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	away := blue
	away.RD = "65000:9"
	bindings.set(testVRF, away)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild onto a key another producer holds reported success")
	}
	// Another producer takes the key the route had, and the RD comes back.
	if err := p.advertise.leases.Acquire(LeaseAdvertise, before.key(), ownerB); err != nil {
		t.Fatalf("taking the old key: %v", err)
	}
	bindings.set(testVRF, blue)
	_, _ = p.ReconcileAdvertised(t.Context())
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.8.0.0/24" {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want vpn-b's route back", p.advertise.LiveRoutes(p.owner))
}

// drainOps is a plugin with an input policy holding two local SIDs, "self"
// and "kept", whose composition advertises one route in testVRF per prefix in
// composed, each naming the SID mapped to it.
func drainOps(t *testing.T, composed map[string]string) (*PluginOps, *handoverFixture, map[string]netip.Addr) {
	t.Helper()
	f := newHandoverFixture(t)
	p, _ := compositionOps(t)
	p.guard = handoverGuard()
	p.caps[wasm.CapAdvertise] = struct{}{}
	p.caps[wasm.CapLocalSID] = struct{}{}
	p.policy.contexts[0].families = append(p.policy.contexts[0].families, "vpnv4")
	p.localSIDs = f.set
	p.advertise = NewAdvertiseSet(&fakeAdvertiser{}, p.leases)
	alloc, _, err := f.set.Apply(p.owner, []LocalSID{selfDecl("main", 33, 0), drainKept}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	sids := map[string]netip.Addr{}
	for _, a := range alloc {
		sids[a.Name] = a.SID
	}
	m := &v1.PluginApplyChunk{DesiredRevision: 1}
	for prefix, name := range composed {
		attr := gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(sids[name], gp.END_DT4)))
		n, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix(prefix), *gp.NewMPLSLabelStack(0), gp.NewRouteDistinguisherTwoOctetAS(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		mp, err := gp.NewPathAttributeMpReachNLRI(gp.RF_IPv4_VPN, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("2001:db8::1"))
		if err != nil {
			t.Fatal(err)
		}
		a := rawAdvertisement(t, gp.RF_IPv4_VPN, n, gp.NewPathAttributeOrigin(0), mp, attr)
		a.Vrf = testVRF
		m.BgpAdvertisements = append(m.BgpAdvertisements, a)
	}
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	return p, f, sids
}

// drainKept is the local SID drainOps keeps across the handover.
var drainKept = LocalSID{Name: "kept", Locator: "main", Slot: 34}

// drainDuringAnEdit moves "self" to another locator, so the SID it had
// drains, begins a replay, edits testVRF's RD, which waits for the replay, and
// runs the drain past its deadline.
func drainDuringAnEdit(t *testing.T, p *PluginOps, f *handoverFixture) {
	t.Helper()
	applySIDs(t, p, 100, selfDecl("second", 33, 0), drainKept)
	if !f.set.HoldsDraining(p.owner) {
		t.Fatal("the handover left nothing draining")
	}
	p.holdInputReplay()
	bindings := p.guard.bindings.(*fakeBindingSource)
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	_ = p.DrainLocalSIDs(t.Context(), f.clock.Add(drainDeadline))
}

// A drain during a replay withdraws the ADVERTISE routes naming the SID it
// expires, but does not apply a binding edit that waits for the replay.
func TestADrainDuringAReplayDoesNotApplyAWaitingEdit(t *testing.T) {
	p, f, sids := drainOps(t, map[string]string{"10.7.0.0/24": "self"})
	route := func(prefix string, sid netip.Addr) *v1.PluginAdvertisedRoute {
		return &v1.PluginAdvertisedRoute{Family: "vpnv4", Vrf: testVRF, Prefix: prefix, Srv6Sid: sid.String(), NextHop: "2001:db8::1"}
	}
	if err := declareAdvertise(t, p, route("10.9.0.0/24", sids["kept"]), route("10.8.0.0/24", sids["self"])); err != nil {
		t.Fatalf("declare: %v", err)
	}
	drainDuringAnEdit(t, p, f)
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.RD == "65000:77" || r.Prefix == "10.8.0.0/24" {
			t.Fatalf("after the drain the plugin originates %+v", p.advertise.LiveRoutes(p.owner))
		}
	}
	if p.advertise.LiveCount(p.owner) == 0 {
		t.Fatal("the drain withdrew the route that names no expiring SID")
	}
}

// So does a drain of a composition's SID: the composition's other routes stay
// as they are until the replay is published.
func TestADrainDuringAReplayKeepsTheCompositionsOtherRoutes(t *testing.T) {
	p, f, _ := drainOps(t, map[string]string{"10.7.0.0/24": "self", "10.9.0.0/24": "kept"})
	drainDuringAnEdit(t, p, f)
	live := p.advertise.LiveRoutes(p.owner)
	if len(live) != 1 || live[0].Prefix != "10.9.0.0/24" || live[0].RD == "65000:77" {
		t.Fatalf("after the drain the plugin originates %+v, want only the route naming the kept SID, as it was", live)
	}
}

// A route whose new key another producer holds does not hold back another
// VRF's route that moves to a free key.
func TestAHeldKeyDoesNotHoldBackAnotherMove(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), routeInB("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	for _, r := range set.LiveRoutes(ownerA) {
		if r.VRF == testVRF {
			r.RD = "65000:9"
			if err := set.leases.Acquire(LeaseAdvertise, r.key(), ownerB); err != nil {
				t.Fatalf("taking the new key: %v", err)
			}
		}
	}
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: "65000:9", ExportRTs: []string{testRD}}.Normalize())
	if _, err := ops.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a reconcile onto a key another producer holds reported success")
	}
	bindings.set("vpn-b", vrfbgp.Binding{VRFName: "vpn-b", RD: "65000:3", ExportRTs: []string{"65000:2"}}.Normalize())
	_, _ = ops.ReconcileAdvertised(t.Context())
	for _, r := range set.LiveRoutes(ownerA) {
		if r.VRF == "vpn-b" && r.RD == "65000:3" {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want vpn-b's route under its new RD", set.LiveRoutes(ownerA))
}

// A rebuild withdraws every route before it puts back the later ADVERTISE
// declaration, so under an RD two VRFs come to share no route is live: the
// one of the VRF whose name sorts first is kept, whatever the order of the
// declaration.
func TestARebuildKeepsTheFirstVRFUnderASharedRD(t *testing.T) {
	p, _, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := strictTwoVRFOps(t, p)
	if err := declareAdvertise(t, p, strictRouteInB("10.9.0.0/24"), strictRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:2"
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("moving vpn-a onto vpn-b's RD: %v", err)
	}
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" {
			if r.VRF != testVRF {
				t.Fatalf("the rebuild put %+v under the shared RD, want vpn-a's route", r)
			}
			return
		}
	}
	t.Fatal("the rebuild did not put the ADVERTISE route back")
}

// A key that passes from an unbound VRF's route to another VRF's under the RD
// they share loses the unbound VRF's route, though the other one cannot go out
// yet.
func TestAnUnboundVRFsRouteGoesThoughTheNextOneFails(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), routeInB("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	b, _ := bindings.Get("vpn-b")
	b.RD = testRD
	bindings.set("vpn-b", b)
	if _, err := ops.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("moving vpn-b onto vpn-a's RD: %v", err)
	}
	adv := set.adv.(*fakeAdvertiser)
	adv.mu.Lock()
	adv.failOn = "10.7.0.0/24"
	adv.mu.Unlock()
	bindings.remove(testVRF)
	_, _ = ops.ReconcileAdvertised(t.Context())
	for _, r := range set.LiveRoutes(ownerA) {
		if r.VRF == testVRF {
			t.Fatalf("after the unbind the plugin originates %+v from the unbound VRF", r)
		}
	}
}

// A drain re-derives nothing: an ADVERTISE route a newer composition replaced
// is not moved to its binding's new RD by a drain of another route's SID.
func TestADrainDoesNotMoveASupersededRoute(t *testing.T) {
	p, f, sids := drainOps(t, map[string]string{"10.7.0.0/24": "self"})
	route := func(prefix string, sid netip.Addr) *v1.PluginAdvertisedRoute {
		return &v1.PluginAdvertisedRoute{Family: "vpnv4", Vrf: testVRF, Prefix: prefix, Srv6Sid: sid.String(), NextHop: "2001:db8::1"}
	}
	if err := declareAdvertise(t, p, route("10.9.0.0/24", sids["kept"]), route("10.8.0.0/24", sids["self"])); err != nil {
		t.Fatalf("declare: %v", err)
	}
	applySIDs(t, p, 100, selfDecl("second", 33, 0), drainKept)
	// The binding changes but the edit has not reached the plugin yet.
	bindings := p.guard.bindings.(*fakeBindingSource)
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	_ = p.DrainLocalSIDs(t.Context(), f.clock.Add(drainDeadline))
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.RD == "65000:77" || r.Prefix == "10.8.0.0/24" {
			t.Fatalf("after the drain the plugin originates %+v", p.advertise.LiveRoutes(p.owner))
		}
	}
}

// A plugin registered while a binding edit is being applied -- the generation
// that replaced one the edit had not reached yet -- sees the edit too.
func TestABindingEditReachesAReplacingGeneration(t *testing.T) {
	old := &plugin{name: "p"}
	succ := &plugin{name: "p"}
	m := &Manager{logger: zap.NewNop(), plugins: map[string]*plugin{"p": old}}
	var seen []*plugin
	m.eachPluginUntilStable(func(p *plugin) {
		seen = append(seen, p)
		if p == old {
			m.mu.Lock()
			m.plugins["p"] = succ
			m.mu.Unlock()
		}
	})
	if len(seen) != 2 || seen[1] != succ {
		t.Fatalf("the edit reached %d generations, want the old one and its successor", len(seen))
	}
}

// successorOps is a new instance of the plugin advertiseOps built, over the
// same routes and local SIDs, with guard.
func successorOps(t *testing.T, old *PluginOps, guard *Guard) *PluginOps {
	t.Helper()
	succ, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: old.advertise,
		LocalSIDs: old.localSIDs, Capabilities: testCaps(), Guard: guard,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	succ.applyMu = old.applyMu
	return succ
}

// takeOver has succ take over the owner's state from old, as a
// re-registration does.
func takeOver(t *testing.T, succ, old *PluginOps) {
	t.Helper()
	m := &Manager{logger: zap.NewNop()}
	reg := Registration{Name: "p"}
	if err := m.takeOverOwnerState(context.Background(), reg, &plugin{name: "p", ops: succ}, &plugin{name: "p", ops: old}, false); err != nil {
		t.Fatalf("takeover: %v", err)
	}
}

// Without an input policy a re-registration keeps the routes, and the new
// instance takes over the declaration they came from: a route an unbind
// withdrew before the re-registration comes back when the VRF is bound
// again, though the new instance has not declared yet.
func TestAReRegistrationCarriesTheDeclaration(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, old, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := old.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	succ := successorOps(t, old, old.guard)
	takeOver(t, succ, old)
	bindings.set(testVRF, blue)
	if _, err := succ.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 1 || live[0].Prefix != "10.7.0.0/24" {
		t.Fatalf("after the rebind the new instance originates %+v, want the declared route back", live)
	}
}

// A route a re-registration withdrew because its scope no longer covers it
// is not carried over: a later re-registration whose scope covers it again
// does not put it back on a binding edit, as the plugin has not declared it
// since.
func TestANarrowedReRegistrationDoesNotCarryWhatItPruned(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, old, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	narrow := narrowScope(t)
	narrow.VRFs = nil
	mid := successorOps(t, old, NewGuard(narrow, testLocators(), bindings))
	takeOver(t, mid, old)
	if n := set.LiveCount(ownerA); n != 0 {
		t.Fatalf("a scope without the VRF kept %d routes", n)
	}

	succ := successorOps(t, mid, old.guard)
	takeOver(t, succ, mid)
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:999"}}.Normalize())
	if _, err := succ.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 0 {
		t.Fatalf("a binding edit put back %+v, which a narrowed scope had withdrawn", live)
	}
}

// A route an unbind failed to withdraw, which the re-registration's prune
// then withdrew for want of a binding, is still the plugin's: it comes back
// when the VRF is bound again.
func TestAReRegistrationKeepsARouteOnlyItsBindingRefuses(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	adv := set.adv.(*fakeAdvertiser)
	if err := declareAdvertise(t, old, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := old.ReconcileAdvertised(context.Background()); err == nil {
		t.Fatal("an unbind whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()

	succ := successorOps(t, old, old.guard)
	takeOver(t, succ, old)
	if n := set.LiveCount(ownerA); n != 0 {
		t.Fatalf("the prune left %d routes in a VRF with no binding", n)
	}
	bindings.set(testVRF, blue)
	if _, err := succ.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := set.LiveCount(ownerA); n != 1 {
		t.Fatalf("after the rebind the new instance originates %d routes, want the declared route back", n)
	}
}

// A route off the wire through a re-registration that does not claim its
// endpoint behavior is not carried over that re-registration, so one that
// claims it again does not put the route back without a declaration.
func TestARevokedBehaviorIsNotCarriedOver(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	old.behaviors = []uint16{0x8001}
	route := declaredVPNRoute("10.7.0.0/24")
	route.EndpointBehavior = 0x8001
	if err := declareAdvertise(t, old, route); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := old.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	mid := successorOps(t, old, old.guard)
	takeOver(t, mid, old)
	succ := successorOps(t, mid, old.guard)
	succ.behaviors = []uint16{0x8001}
	takeOver(t, succ, mid)
	bindings.set(testVRF, blue)
	if _, err := succ.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 0 {
		t.Fatalf("a binding edit put back %+v, whose behavior a re-registration had not claimed", live)
	}
}

// A unicast route a re-registration withdrew because its locators no longer
// cover the prefix is not carried over, so one granted the locator again
// does not put it back without a declaration.
func TestANarrowedLocatorIsNotCarriedOver(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	route := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, route); err != nil {
		t.Fatalf("declare: %v", err)
	}
	narrow := narrowScope(t)
	narrow.Locators = []string{"second"}
	mid := successorOps(t, old, NewGuard(narrow, testLocators(), bindings))
	takeOver(t, mid, old)
	if n := set.LiveCount(ownerA); n != 0 {
		t.Fatalf("a scope without the locator kept %d routes", n)
	}

	succ := successorOps(t, mid, old.guard)
	takeOver(t, succ, mid)
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:999"}}.Normalize())
	if _, err := succ.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 0 {
		t.Fatalf("a binding edit put back %+v, which a narrowed locator grant had withdrawn", live)
	}
}

// A successor without an input policy does not take routes its predecessor's
// rebuild owed withdrawing for its own declaration: they are withdrawn.
func TestAnOwedWithdrawalIsNotTakenOverAsADeclaration(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	old.retire()

	succ, err := NewPluginOps(PluginOpsConfig{
		Owner: old.owner, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: old.advertise,
		LocalSIDs: old.localSIDs, Capabilities: testCaps(), Guard: old.guard,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	succ.applyMu = old.applyMu
	if err := succ.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	succ.inheritAdvertiseDeclInScope(old)
	blue.RD = testRD
	bindings.set(testVRF, blue)
	if _, err := succ.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := succ.advertise.LiveCount(succ.owner); n != 0 {
		t.Fatalf("the successor keeps %d routes its predecessor owed withdrawing", n)
	}
}

// A successor that is not published yet, or stopped keeping its state,
// retries the withdrawal its predecessor owed.
func TestAnUnpublishedSuccessorRetriesAnOwedWithdrawal(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	old.retire()

	succ, err := NewPluginOps(PluginOpsConfig{
		Owner: old.owner, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: old.advertise,
		LocalSIDs: old.localSIDs, Capabilities: testCaps(), Guard: old.guard,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	succ.applyMu = old.applyMu
	succ.inheritAdvertiseDeclInScope(old)
	succ.RetryPending()
	if n := succ.advertise.LiveCount(succ.owner); n != 0 {
		t.Fatalf("after the retry the successor keeps %d routes its predecessor owed withdrawing", n)
	}
}

// A re-registration without an input policy withdraws the routes its
// predecessor still owed withdrawing before it re-derives what it took over:
// they are not moved to the binding's new RD.
func TestAReRegistrationWithdrawsWhatItsPredecessorOwed(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	old.retire()

	succ, err := NewPluginOps(PluginOpsConfig{
		Owner: old.owner, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: old.advertise,
		LocalSIDs: old.localSIDs, Capabilities: old.caps, Guard: old.guard,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	succ.applyMu = old.applyMu
	takeOver(t, succ, old)
	if live := succ.advertise.LiveRoutes(succ.owner); len(live) != 0 {
		t.Fatalf("the successor originates %+v, which its predecessor owed withdrawing", live)
	}
	if succ.withdrawalOwed() {
		t.Fatal("the withdrawal is still owed after the successor paid it")
	}
}

// A re-registration whose predecessor's owed withdrawal still fails is not
// reported as one that removed what the new grants refuse.
func TestAReRegistrationFailsWhileAnOwedWithdrawalDoes(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	old.retire()

	succ, err := NewPluginOps(PluginOpsConfig{
		Owner: old.owner, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: old.advertise,
		LocalSIDs: old.localSIDs, Capabilities: old.caps, Guard: old.guard,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	succ.applyMu = old.applyMu
	if _, err := succ.PruneOutOfScope(t.Context()); err == nil {
		t.Fatal("the prune reported success with a route its predecessor owed withdrawing still on the wire")
	}
	if !succ.withdrawalOwed() {
		t.Fatal("the failed withdrawal is no longer owed")
	}
}

// A withdrawal a failed re-registration still owed is owed by the owner, so
// a later registration, with no instance left to take it from, withdraws the
// routes rather than moving them to the binding's new RD.
func TestALaterRegistrationPaysAWithdrawalAFailedOneOwed(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	old.retire()
	instance := func() *PluginOps {
		ops, err := NewPluginOps(PluginOpsConfig{
			Owner: old.owner, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: old.advertise,
			LocalSIDs: old.localSIDs, Capabilities: old.caps, Guard: old.guard,
		})
		if err != nil {
			t.Fatalf("ops: %v", err)
		}
		ops.applyMu = old.applyMu
		return ops
	}
	failed := instance()
	failed.inheritAdvertiseDeclInScope(old)
	if _, err := failed.PruneOutOfScope(t.Context()); err == nil {
		t.Fatal("the prune reported success with the owed withdrawal still failing")
	}
	// The failed registration is gone; BGP recovers, and the plugin is
	// registered again.
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	if _, err := instance().PruneOutOfScope(t.Context()); err != nil {
		t.Fatalf("prune: %v", err)
	}
	if live := old.advertise.LiveRoutes(old.owner); len(live) != 0 {
		t.Fatalf("the later registration originates %+v, which a failed one owed withdrawing", live)
	}
}

// A generation still taking the owner over does not do the owner's owed
// withdrawal: its registration can fail, and the predecessor still runs.
func TestATakingOverGenerationLeavesTheOwedWithdrawal(t *testing.T) {
	old, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := old.guard.bindings.(*fakeBindingSource)
	adv.mu.Lock()
	adv.failWithdraw = "10.7.0.0/24"
	adv.mu.Unlock()
	blue, _ := bindings.Get(testVRF)
	blue.RD = "65000:77"
	bindings.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a rebuild whose withdrawal failed reported success")
	}
	adv.mu.Lock()
	adv.failWithdraw = ""
	adv.mu.Unlock()
	succ, err := NewPluginOps(PluginOpsConfig{
		Owner: old.owner, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: old.advertise,
		LocalSIDs: old.localSIDs, Capabilities: old.caps, Guard: old.guard,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	succ.applyMu = old.applyMu
	forceGeneration(succ, genTakingOver)
	succ.RetryPending()
	if n := old.advertise.LiveCount(old.owner); n != 1 {
		t.Fatalf("a generation taking the owner over withdrew its routes: %d left", n)
	}
}

// A route BGP refuses under its new RD -- another producer, such as the
// built-in exporter, originates the NLRI, which no lease shows -- does not
// hold back the move of the plugin's other routes, and is retried.
func TestARefusedRouteDoesNotHoldBackAnRDMove(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), declaredVPNRoute("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv := set.adv.(*fakeAdvertiser)
	adv.mu.Lock()
	adv.failOn = "10.7.0.0/24"
	adv.mu.Unlock()
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: "65000:2", ExportRTs: []string{testRD}}.Normalize())
	if _, err := ops.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a reconcile BGP refused a route of reported success")
	}
	live := set.LiveRoutes(ownerA)
	if len(live) != 1 || live[0].Prefix != "10.8.0.0/24" || live[0].RD != "65000:2" {
		t.Fatalf("the plugin originates %+v, want the route BGP took under the new RD", live)
	}
	if n := ops.PendingDeclarations(); n != 1 {
		t.Fatalf("%d declarations pending, want the re-derivation", n)
	}
	adv.mu.Lock()
	adv.failOn = ""
	adv.mu.Unlock()
	ops.RetryPending()
	if live := set.LiveRoutes(ownerA); len(live) != 2 || ops.PendingDeclarations() != 0 {
		t.Fatalf("after the retry the plugin originates %+v with %d pending, want both routes", live, ops.PendingDeclarations())
	}
}

// A composition committed while an edit moves an ADVERTISE route replaces the
// declaration the route comes from: the move stops before it advertises the
// route again, though the composition cannot be applied yet.
func TestACompositionCommittedDuringAnRDMoveStopsIt(t *testing.T) {
	p, adv, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	p.mu.Lock()
	p.latestComposition = nil
	delete(p.lastApplied, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	delete(p.lastDesired, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	p.mu.Unlock()
	p.compositionValid = false
	bindings := strictTwoVRFOps(t, p)
	if err := declareAdvertise(t, p, strictRouteInB("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	// The composition names vpn-a, which the edit unbinds, so it fails.
	desired.DesiredRevision = 2
	committed := make(chan error, 1)
	p.advertise.adv = &hookAdvertiser{fakeAdvertiser: adv, onWithdraw: func() {
		go func() { committed <- putComposition(p, desired) }()
		for {
			p.mu.Lock()
			c := p.latestComposition
			p.mu.Unlock()
			if c != nil {
				return
			}
			runtime.Gosched()
		}
	}}
	bindings.remove(testVRF)
	b, _ := bindings.Get("vpn-b")
	b.RD = "65000:77"
	bindings.set("vpn-b", b)
	_, _ = p.ReconcileAdvertised(t.Context())
	if err := <-committed; err == nil {
		t.Fatal("a composition naming an unbound VRF applied")
	}
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" {
			t.Fatalf("the plugin originates %+v from a declaration a newer composition replaced", r)
		}
	}
}

// With the route live under a shared key one of a VRF that no longer declares
// it, the route of the VRF whose name sorts first takes the key, whatever the
// order of the declaration.
func TestOnePerKeyFallsBackToTheFirstVRFWhenTheLiveOneLeft(t *testing.T) {
	route := func(vrf string) AdvertisedRoute {
		return AdvertisedRoute{Family: bgp.FamilyVPNv4, RD: "65000:3", Prefix: "10.7.0.0/24", VRF: vrf}
	}
	held := []AdvertisedRoute{route("vpn-c")}
	if got := onePerKey([]AdvertisedRoute{route("vpn-b"), route("vpn-a")}, held); len(got) != 1 || got[0].VRF != "vpn-a" {
		t.Fatalf("kept %+v, want vpn-a's route", got)
	}
	if got := onePerKey([]AdvertisedRoute{route("vpn-a"), route("vpn-c")}, held); len(got) != 1 || got[0].VRF != "vpn-c" {
		t.Fatalf("kept %+v, want the live vpn-c route", got)
	}
}

// A route its binding made invalid -- more route targets than a route carries
// -- fails on its own: it does not hold back the RD move of a route in another
// VRF.
func TestAnInvalidRouteDoesNotHoldBackAnotherVRFsMove(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), routeInB("10.8.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	var rts []string
	for i := range maxRouteTargets + 1 {
		rts = append(rts, fmt.Sprintf("65001:%d", i))
	}
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: rts}.Normalize())
	b, _ := bindings.Get("vpn-b")
	b.RD = "65000:77"
	bindings.set("vpn-b", b)
	if _, err := ops.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a reconcile with a route over the route target limit reported success")
	}
	for _, r := range set.LiveRoutes(ownerA) {
		if r.VRF == "vpn-b" && r.RD == "65000:77" {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want vpn-b's route under its new RD", set.LiveRoutes(ownerA))
}

// A route its binding made invalid does not take a key two VRFs share from
// the other VRF's valid route, though it was the one live under the key.
func TestAnInvalidRouteDoesNotTakeASharedKey(t *testing.T) {
	ops, set, bindings := twoVRFOps(t)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), routeInB("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	b, _ := bindings.Get("vpn-b")
	b.RD = testRD
	bindings.set("vpn-b", b)
	if _, err := ops.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("moving vpn-b onto vpn-a's RD: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 1 || live[0].VRF != testVRF {
		t.Fatalf("the plugin originates %+v, want vpn-a's route kept under the shared key", live)
	}
	var rts []string
	for i := range maxRouteTargets + 1 {
		rts = append(rts, fmt.Sprintf("65001:%d", i))
	}
	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: rts}.Normalize())
	if _, err := ops.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a reconcile with a route over the route target limit reported success")
	}
	if live := set.LiveRoutes(ownerA); len(live) != 1 || live[0].VRF != "vpn-b" {
		t.Fatalf("the plugin originates %+v, want vpn-b's route under the shared key", live)
	}
}

// A drain is not a binding edit: one that runs while the generation hands
// over owes none.
func TestADrainDuringTheHandoverOwesNoEdit(t *testing.T) {
	p, f, _ := drainOps(t, map[string]string{"10.7.0.0/24": "self", "10.9.0.0/24": "kept"})
	applySIDs(t, p, 100, selfDecl("second", 33, 0), drainKept)
	p.mu.Lock()
	p.gen = genHandingOver
	p.mu.Unlock()
	_ = p.DrainLocalSIDs(t.Context(), f.clock.Add(drainDeadline))
	p.mu.Lock()
	owed := p.bindingReconcileOwed
	p.mu.Unlock()
	if owed {
		t.Fatal("a drain during the handover left a binding edit owed")
	}
}

// A composition reconcile that is not a binding edit (a drain) leaves the
// routes as they are while the input is not ready, and owes nothing.
func TestAnUnreadyInputSkipsADrainsRebuild(t *testing.T) {
	p, _, _ := drainOps(t, map[string]string{"10.7.0.0/24": "self", "10.9.0.0/24": "kept"})
	p.holdInputReplay()
	p.applyMu.Lock()
	_, err := p.reconcileCompositionLocked(t.Context(), unreadySkips)
	p.applyMu.Unlock()
	if !errors.Is(err, errInputNotReady) {
		t.Fatalf("reconcile: %v, want errInputNotReady", err)
	}
	p.mu.Lock()
	owed := p.bindingReconcileOwed
	p.mu.Unlock()
	if owed || p.advertise.LiveCount(p.owner) != 2 {
		t.Fatalf("edit owed %v, %d routes live; want none owed and both routes", owed, p.advertise.LiveCount(p.owner))
	}
}

// A failed re-derivation of a declaration a newer composition replaced stays
// owed until the composition is applied: a replay can discard the
// composition, and the declaration's routes then come back.
func TestAReDerivationStaysOwedUntilTheCompositionApplies(t *testing.T) {
	p, adv, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	p.mu.Lock()
	p.latestComposition = nil
	delete(p.lastApplied, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	delete(p.lastDesired, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	p.mu.Unlock()
	p.compositionValid = false
	bindings := strictTwoVRFOps(t, p)
	if err := declareAdvertise(t, p, strictRouteInB("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failOn = "10.9.0.0/24"
	adv.mu.Unlock()
	b, _ := bindings.Get("vpn-b")
	b.RD = "65000:77"
	bindings.set("vpn-b", b)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("a move BGP refused reported success")
	}
	// A composition naming vpn-a, which is unbound, is committed and fails.
	bindings.remove(testVRF)
	desired.DesiredRevision = 2
	if err := putComposition(p, desired); err == nil {
		t.Fatal("a composition naming an unbound VRF applied")
	}
	p.RetryPending()
	// The replay discards the composition and restates none.
	p.mu.Lock()
	p.latestComposition = nil
	delete(p.pending, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	p.mu.Unlock()
	adv.mu.Lock()
	adv.failOn = ""
	adv.mu.Unlock()
	p.RetryPending()
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" && r.RD == "65000:77" {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want the declared route under its new RD", p.advertise.LiveRoutes(p.owner))
}

// A replay that begins while a drain rebuilds a composition, before anything
// is withdrawn, leaves the composition's routes as they are and owes nothing.
func TestAReplayBegunBeforeADrainsWithdrawalSkipsIt(t *testing.T) {
	p, _, _ := drainOps(t, map[string]string{"10.7.0.0/24": "self", "10.9.0.0/24": "kept"})
	p.mu.Lock()
	txn := p.latestComposition
	p.mu.Unlock()
	p.holdInputReplay()
	p.applyMu.Lock()
	_, deferred, err := p.withdrawAndReapplyLocked(t.Context(), txn, true, unreadySkips, p.advertiseDeclStateLocked())
	p.applyMu.Unlock()
	p.mu.Lock()
	owed := p.bindingReconcileOwed
	p.mu.Unlock()
	if err != nil || !deferred || owed || p.advertise.LiveCount(p.owner) != 2 {
		t.Fatalf("err %v, deferred %v, owed %v, %d routes live; want it deferred, nothing owed and both routes",
			err, deferred, owed, p.advertise.LiveCount(p.owner))
	}
}

// A drain that withdraws a composition's route during a replay leaves the
// composition no longer applied as a whole: declaring it again does not take
// the shortcut that would leave the route off the wire.
func TestADrainedCompositionRouteDropsTheShortcut(t *testing.T) {
	p, f, _ := drainOps(t, map[string]string{"10.7.0.0/24": "self", "10.9.0.0/24": "kept"})
	drainDuringAnEdit(t, p, f)
	if p.compositionHash != ([32]byte{}) {
		t.Fatal("the composition is still taken for applied as a whole after a drain withdrew its route")
	}
}

// An ADVERTISE declaration that only withdrew a composition's routes before
// it failed leaves the rest as an ADVERTISE declaration: a drain then takes
// the ADVERTISE path.
func TestAPartlyWithdrawingDeclarationAdvertisesIndependently(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	adv.mu.Lock()
	adv.failWithdraw = "10.8.0.0/24"
	adv.mu.Unlock()
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err == nil {
		t.Fatal("a declaration whose withdrawal failed reported success")
	}
	if !p.advertiseDeclHeld || !p.advertisedIndependently {
		t.Fatalf("declaration kept %v, advertised independently %v; want both", p.advertiseDeclHeld, p.advertisedIndependently)
	}
}

// A binding edit that rebuilds a newer composition, which still cannot be
// applied, keeps the ADVERTISE declaration it replaced: a replay can discard
// the composition, and the declaration's routes then come back.
func TestARebuildOfAnUnappliedCompositionKeepsTheDeclaration(t *testing.T) {
	p, _, desired, _ := compositionVPNFixture(t, "10.7.0.0/24")
	p.mu.Lock()
	p.latestComposition = nil
	delete(p.lastApplied, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	delete(p.lastDesired, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	p.mu.Unlock()
	p.compositionValid = false
	bindings := strictTwoVRFOps(t, p)
	if err := declareAdvertise(t, p, strictRouteInB("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	bindings.remove(testVRF)
	desired.DesiredRevision = 2
	if err := putComposition(p, desired); err == nil {
		t.Fatal("a composition naming an unbound VRF applied")
	}
	b, _ := bindings.Get("vpn-b")
	b.RD = "65000:77"
	bindings.set("vpn-b", b)
	_, _ = p.ReconcileAdvertised(t.Context())
	// The replay discards the composition and restates none.
	p.mu.Lock()
	p.latestComposition = nil
	delete(p.pending, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
	p.mu.Unlock()
	p.RetryPending()
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if r.Prefix == "10.9.0.0/24" && r.RD == "65000:77" {
			return
		}
	}
	t.Fatalf("the plugin originates %+v, want the declared route under its new RD", p.advertise.LiveRoutes(p.owner))
}

// A drain counts what it withdraws by key: the route of one VRF goes, though
// another VRF's route of the prefix stays, and the composition is no longer
// taken for applied as a whole.
func TestADrainCountsWhatItWithdrawsByKey(t *testing.T) {
	p, f, sids := drainOps(t, map[string]string{"10.7.0.0/24": "self"})
	scope := testScope()
	scope.VRFs = []string{testVRF, "vpn-b"}
	p.guard = handoverGuardFor(scope)
	live := p.advertise.LiveRoutes(p.owner)
	other := live[0]
	other.VRF, other.RD, other.SRv6SID = "vpn-b", "65000:2", sids["kept"].String()
	if _, err := p.advertise.Apply(t.Context(), p.owner, append(live, other), unlimited); err != nil {
		t.Fatalf("adding vpn-b's route: %v", err)
	}
	drainDuringAnEdit(t, p, f)
	if live := p.advertise.LiveRoutes(p.owner); len(live) != 1 || live[0].VRF != "vpn-b" {
		t.Fatalf("after the drain the plugin originates %+v, want vpn-b's route alone", live)
	}
	if p.compositionHash != ([32]byte{}) {
		t.Fatal("the composition is still taken for applied as a whole after a drain withdrew its route")
	}
}

func TestATakeoverKeepsAUnicastRouteWaitingForItsLocator(t *testing.T) {
	old, set, _ := advertiseOps(t, NewLeases())
	locs := old.guard.locators.(*fakeLocatorSource)
	main := locs.byName["main"]
	delete(locs.byName, "main")
	route := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, route); !acceptedWaiting(err) {
		t.Fatalf("declare: %v", err)
	}
	succ := successorOps(t, old, old.guard)
	succ.inheritAdvertiseDeclInScope(old)
	locs.byName["main"] = main
	if _, err := succ.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := set.LiveCount(ownerA); got != 1 {
		t.Fatalf("after registering locator got %d routes, want one", got)
	}
}

func TestAFailedAdvertiseUpdateCountsAsWaiting(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	r := declaredVPNRoute("10.0.8.0/24")
	if err := declareAdvertise(t, ops, r); err != nil {
		t.Fatal(err)
	}
	set.adv.(*fakeAdvertiser).failOn = r.Prefix
	r.NextHop = "2001:db8::2"
	err := declareAdvertise(t, ops, r)
	var waiting *RoutesWaitingError
	if !errors.As(err, &waiting) || waiting.Waiting != 1 {
		t.Fatalf("wanted one update waiting, got %v", err)
	}
}
