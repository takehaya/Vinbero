package cplane

import (
	"net/netip"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestOwnerNarrowToMissingLocator(t *testing.T) {
	old, set, b := advertiseOps(t, NewLeases())
	r := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, r); err != nil {
		t.Fatal(err)
	}
	scope := narrowScope(t)
	scope.Locators = []string{"second", "future"}
	succ := successorOps(t, old, NewGuard(scope, testLocators(), b))
	old.retire()
	if set.LiveCount(ownerA) != 1 {
		t.Fatal("route was never advertised")
	}
	if _, err := succ.PruneOutOfScope(t.Context()); err != nil {
		t.Fatalf("live=%d error=%v", set.LiveCount(ownerA), err)
	}
	if set.LiveCount(ownerA) != 0 || len(succ.advertiseDecl) != 0 {
		t.Fatal("still live")
	}
}

func TestOwnerRegisterChangedLocators(t *testing.T) {
	src := newFakeSource()
	m, _ := newTestManagerWithStoreAndClaims(t, src, newTestStore(t), newFakeClaims())
	m.advertise.adv = &fakeAdvertiser{}
	reg := Registration{Name: "declare", Module: declareModule(t), Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope()}
	if err := m.Register(t.Context(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, reg.Name)
	m.mu.Lock()
	old := m.plugins[reg.Name].ops
	m.mu.Unlock()
	r := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, r); err != nil {
		t.Fatal(err)
	}
	if n := m.advertise.LiveCount(old.owner); n != 1 {
		t.Fatalf("before=%d", n)
	}
	reg.Scope.Locators = []string{"second", "late"}
	if err := m.Register(t.Context(), reg); err != nil {
		t.Fatalf("live=%d running=%v unrestored=%d err=%v", m.advertise.LiveCount(old.owner), m.List(), len(m.Unrestored()), err)
	}
}

func TestOwnerWidenAfterTimedNarrowing(t *testing.T) {
	old, _, _ := strictAdvertiseOps(t)
	old.guard = testGuard()
	r := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, r); err != nil {
		t.Fatal(err)
	}
	replace := func(p *PluginOps, guard *Guard) *PluginOps {
		p.retire()
		next := compositionOpsWithRoutes(t, p.services.maps.(*serviceFake), p.advertise)
		next.applyMu = p.applyMu
		next.services, next.headend, next.localSIDs = p.services, p.headend, p.localSIDs
		next.policy, next.caps, next.guard = p.policy, p.caps, guard
		next.groups.sources = newSourceTracker(next.policy, next.logger)
		if _, err := next.keepOutputs(t.Context(), p, time.Now()); err != nil {
			t.Fatal(err)
		}
		publishComposition(t, next)
		return next
	}
	scope := testScope()
	scope.Locators = []string{"second", "late"}
	mid := replace(old, NewGuard(scope, testLocators(), testBindings()))
	if mid.advertise.LiveCount(mid.owner) != 0 {
		t.Fatal("not withdrawn")
	}
	if len(mid.advertiseDecl) != 0 {
		t.Fatal("revoked route still declared")
	}
	next := replace(mid, testGuard())
	if _, err := next.ReconcileAdvertised(t.Context(), testVRF); err != nil {
		t.Fatal(err)
	}
	if n := next.advertise.LiveCount(next.owner); n != 0 {
		t.Fatalf("old route returned without declaration: live=%d", n)
	}
}

func TestOwnerUnboundRouteLosesItsLocatorGrant(t *testing.T) {
	old, _, bindings := advertiseOps(t, NewLeases())
	bindings.remove(testVRF)
	if err := declareAdvertise(t, old, declaredVPNRoute("10.7.0.0/24")); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	scope := narrowScope(t)
	scope.Locators = []string{"second", "late"}
	next := successorOps(t, old, NewGuard(scope, testLocators(), bindings))
	next.restrictOwnerRoutesLocked()
	if len(next.advertiseDecl) != 0 {
		t.Fatal("missing binding hid the revoked SID locator")
	}
}

func TestOwnerLocatorWaitSurvivesAChangeOfScope(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	locs := old.guard.locators.(*fakeLocatorSource)
	main := locs.byName["main"]
	delete(locs.byName, "main")
	r := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, r); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	next := successorOps(t, old, NewGuard(testScope(), locs, bindings))
	takeOver(t, next, old)
	if _, err := next.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if set.LiveCount(ownerA) != 0 || len(next.advertiseDecl) != 1 {
		t.Fatal("lost the waiting declaration or originated it too soon")
	}
	locs.byName["main"] = main
	if _, err := next.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if set.LiveCount(ownerA) != 1 {
		t.Fatal("route did not recover with its locator")
	}
}

func TestOwnerRevokesAnUnregisteredCoveringLocator(t *testing.T) {
	old, _, bindings := advertiseOps(t, NewLeases())
	locs := old.guard.locators.(*fakeLocatorSource)
	old.guard = NewGuard(testScope(), locs, bindings)
	r := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, r); err != nil {
		t.Fatal(err)
	}
	delete(locs.byName, "main")
	if _, err := old.ReconcileAdvertised(t.Context()); err != nil || len(old.advertiseDecl) != 1 {
		t.Fatalf("lost a grant waiting for its locator: %v", err)
	}
	scope := testScope()
	scope.Locators = []string{"second", "late"}
	next := successorOps(t, old, NewGuard(scope, locs, bindings))
	takeOver(t, next, old)
	if len(next.advertiseDecl) != 0 {
		t.Fatal("an unrelated missing locator kept a revoked route")
	}
}

func TestOwnerDropsRouteOnceAllLocatorsExcludeItsSID(t *testing.T) {
	old, _, bindings := advertiseOps(t, NewLeases())
	locs := old.guard.locators.(*fakeLocatorSource)
	old.guard = NewGuard(testScope(), locs, bindings)
	r := declaredVPNRoute("10.7.0.0/24")
	r.Srv6Sid = "fd00:3::1"
	if err := declareAdvertise(t, old, r); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	locs.byName["late"] = locs.byName["second"]
	if _, err := old.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(old.advertiseDecl) != 0 || old.PendingDeclarations() != 0 {
		t.Fatal("kept a route outside all registered grants")
	}
	if err := declareAdvertise(t, old, r); err == nil || acceptedWaiting(err) {
		t.Fatal("accepted an out-of-scope SID")
	}
}

func TestOwnerLastCoveringGrant(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	locs := testLocators()
	old.guard = NewGuard(testScope(), locs, bindings)
	r := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, old, r); err != nil {
		t.Fatal(err)
	}
	// Only the covering grant changes. The live path stays the same.
	second := locs.byName["second"]
	second.Prefix = netip.MustParsePrefix("fd00:1::/56")
	locs.byName["second"] = second
	delete(locs.byName, "main")
	if n, err := old.ReconcileAdvertised(t.Context()); err != nil || n != 0 || set.LiveCount(ownerA) != 1 {
		t.Fatalf("switching locators withdrew %d routes: %v", n, err)
	}
	next := successorOps(t, old, NewGuard(narrowScope(t), locs, bindings))
	takeOver(t, next, old)
	if len(next.advertiseDecl) != 0 {
		t.Fatal("revoking the last covering locator left the route declared")
	}
}

func TestOwnerFailedPruneStillNarrowsRoutes(t *testing.T) {
	w := newModelWorld(t, false)
	const trigger = "10.99.0.0/24"
	if err := declareV4(w.p, &v1.PluginHeadendEntry{TriggerPrefix: trigger, Segments: []string{"fd00:a::1"}, SrcAddr: "fd00:feed::1"}); err != nil {
		t.Fatal(err)
	}
	if err := w.commit(declA1); err != nil {
		t.Fatal(err)
	}
	w.scope = modelScope(mVRFA)
	w.scope.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	mid := w.newPlainOps(w.p.advertise, false, w.p.applyMu)
	w.p.retire()
	w.fwd.failDel = trigger
	if _, err := mid.PruneOutOfScope(t.Context()); err == nil {
		t.Fatal("expected headend prune error")
	}
	if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP1)] == "" {
		t.Fatalf("narrowed routes: %v", got)
	}
	mid.retire()
	w.fwd.failDel = ""
	w.scope = modelScope(mVRFA, mVRFB)
	wide := w.newPlainOps(w.p.advertise, false, w.p.applyMu)
	if _, err := wide.PruneOutOfScope(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := wide.reconcileRouteEdits(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP1)] == "" || len(wide.advertiseDecl) != 1 {
		t.Fatalf("wider registration revived a revoked route: %v", got)
	}
}
