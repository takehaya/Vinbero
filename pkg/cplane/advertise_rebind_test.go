package cplane

import (
	"context"
	"net/netip"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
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
	if _, _, err := sids.Apply(ownerA, []LocalSID{{Name: "s", Locator: "main", Slot: 32}}, unlimited); err != nil {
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
	_, err := ops.reconcileAdvertisedLocked(context.Background(), false)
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

// A declaration that failed part way is not what a binding edit re-derives:
// the plugin was told it failed, and only what it left on the wire is the
// plugin's.
func TestAFailedDeclarationIsNotReDerived(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	adv := set.adv.(*fakeAdvertiser)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failOn = "10.8.0.0/24"
	adv.mu.Unlock()
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.8.0.0/24")); err == nil {
		t.Fatal("a declaration whose advertisement failed reported success")
	}
	adv.mu.Lock()
	adv.failOn = ""
	adv.mu.Unlock()

	bindings.set(testVRF, vrfbgp.Binding{VRFName: testVRF, RD: testRD, ExportRTs: []string{"65000:999"}}.Normalize())
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 0 {
		t.Fatalf("a binding edit originated %+v from a declaration that failed", live)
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
