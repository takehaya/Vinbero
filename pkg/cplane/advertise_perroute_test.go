package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"github.com/takehaya/vinbero/sdk/go/cplane/opaquecontroller"
)

// commitLocalSIDs commits a LOCAL_SID declaration through the host calls.
func commitLocalSIDs(t *testing.T, ops *PluginOps, sids ...*v1.PluginLocalSid) error {
	t.Helper()
	gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID))
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{LocalSids: sids})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := ops.ApplyPut(gen, chunk); err != nil {
		t.Fatalf("put: %v", err)
	}
	return ops.ApplyCommit(gen)
}

// livePrefixes is what the owner originates, by prefix and next hop.
func livePrefixes(set *AdvertiseSet, owner bpf.OwnerTag) map[string]string {
	out := map[string]string{}
	for _, r := range set.LiveRoutes(owner) {
		out[r.Prefix] = r.NextHop
	}
	return out
}

// One route BGP refuses -- another producer that takes no lease, such as an
// operator's RPC, originates the same NLRI -- does not stop the rest of the
// declaration: the routes after it are advertised and updated, the one
// refused waits and is retried, and the commit says the declaration was
// accepted.
func TestAnAdvertiseCommitGoesOnPastARefusedRoute(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	adv := set.adv.(*fakeAdvertiser)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.0.1.0/24"), declaredVPNRoute("10.0.8.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failOn = "10.0.2.0/24"
	adv.mu.Unlock()
	moved := declaredVPNRoute("10.0.8.0/24")
	moved.NextHop = "2001:db8::2"
	err := declareAdvertise(t, ops, declaredVPNRoute("10.0.2.0/24"), declaredVPNRoute("10.0.3.0/24"), moved)
	var waiting *RoutesWaitingError
	if !errors.As(err, &waiting) || !waiting.Accepted() || waiting.Declared != 3 || waiting.Waiting != 1 {
		t.Fatalf("commit: err = %v, want it accepted with one route waiting", err)
	}
	want := map[string]string{"10.0.3.0/24": "2001:db8::1", "10.0.8.0/24": "2001:db8::2"}
	if got := livePrefixes(set, ownerA); !maps.Equal(got, want) {
		t.Fatalf("the plugin originates %v, want %v", got, want)
	}
	if n := ops.PendingDeclarations(); n != 1 {
		t.Fatalf("%d declarations pending, want the one with a refused route", n)
	}
	adv.mu.Lock()
	adv.failOn = ""
	adv.mu.Unlock()
	ops.RetryPending()
	want["10.0.2.0/24"] = "2001:db8::1"
	if got := livePrefixes(set, ownerA); !maps.Equal(got, want) {
		t.Fatalf("after the retry the plugin originates %v, want %v", got, want)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after the retry advertised every route", n)
	}
}

// A local SID declaration that drops a SID withdraws every route naming it,
// each on its own: one withdrawal that fails does not keep the others on the
// wire.
func TestALocalSIDApplyWithdrawsEachReferenceOnItsOwn(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	sid := &v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33}
	if err := commitLocalSIDs(t, ops, sid); err != nil {
		t.Fatal(err)
	}
	adv := set.adv.(*fakeAdvertiser)
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), declaredVPNRoute("10.8.0.0/24"), declaredVPNRoute("10.9.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	adv.mu.Lock()
	adv.failWithdraw = "10.8.0.0/24"
	adv.mu.Unlock()
	if err := commitLocalSIDs(t, ops); err == nil {
		t.Fatal("a local SID apply whose withdrawal failed reported success")
	}
	if got := livePrefixes(set, ownerA); len(got) != 1 || got["10.8.0.0/24"] == "" {
		t.Fatalf("the plugin originates %v, want only the route whose withdrawal failed", got)
	}
	if err := commitLocalSIDs(t, ops, sid); err != nil {
		t.Fatal(err)
	}
	if got := livePrefixes(set, ownerA); len(got) != 3 {
		t.Fatalf("keeping the original SID left %v, want all three routes", got)
	}
}

// A route naming a SID the plugin has not been allocated yet waits, and goes
// out when the plugin's next local SID declaration allocates it: the commit
// is accepted, not refused, and the plugin need not declare the route again.
func TestARouteWaitsForItsSIDUntilTheNextLocalSIDApply(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	early := declaredVPNRoute("10.6.0.0/24")
	early.Srv6Sid = "fd00:1::2" // the fake allocator's next address
	err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), early)
	var waiting *RoutesWaitingError
	if !errors.As(err, &waiting) || waiting.Waiting != 1 {
		t.Fatalf("commit: err = %v, want it accepted with the route on the unallocated SID waiting", err)
	}
	if got := livePrefixes(set, ownerA); len(got) != 1 || got["10.7.0.0/24"] == "" {
		t.Fatalf("the plugin originates %v, want only the route on its SID", got)
	}
	if n := ops.PendingDeclarations(); n != 1 {
		t.Fatalf("%d declarations pending, want 1 while a route waits", n)
	}
	ops.RetryPending()
	if got := livePrefixes(set, ownerA); len(got) != 1 {
		t.Fatalf("a retry advertised %v before the SID was allocated", got)
	}
	if err := commitLocalSIDs(t, ops,
		&v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33},
		&v1.PluginLocalSid{Name: "t", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	if !ops.localSIDs.OwnsSID(ownerA, netip.MustParseAddr("fd00:1::2")) {
		t.Fatalf("the fixture's allocation moved: the plugin holds %v", ops.localSIDs.LiveSIDs(ownerA))
	}
	if got := livePrefixes(set, ownerA); len(got) != 2 || got["10.6.0.0/24"] == "" {
		t.Fatalf("after the SID was allocated the plugin originates %v, want both routes", got)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after every route went out", n)
	}
}

// An opaque route of a family that carries an RD, declared before
// publication and refused by another producer's lease at the publication,
// is advertised once the lease is released: the declaration kept is the one
// the plugin wrote, with the RD bytes zero, not one with the RD the host
// stamped, which a check of the plugin's input would refuse.
func TestAnOpaqueRouteHeldThroughAFailedPublicationIsAdvertisedLater(t *testing.T) {
	spec := registerTestSliceSessionFamily(t)
	bindings := testBindings()
	blue, _ := bindings.Get(testVRF)
	blue.Families = map[bgp.Family]vrfbgp.FamilyPolicy{
		spec.Name: {RouteTargets: []vrfbgp.RouteTarget{{RT: testRD, Direction: vrfbgp.DirectionBoth}}},
	}
	bindings.set(testVRF, blue)
	scope := testScope()
	scope.OpaqueFamilies = []string{string(spec.Name)}
	guard := NewGuard(scope, testLocators(), bindings)
	nlri, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{
		Prefix: netip.MustParsePrefix("10.200.1.0/24"), QFI: 5, SessionArg: 0x11112222,
	})
	if err != nil {
		t.Fatal(err)
	}
	leases := NewLeases()
	adv := &fakeOpaqueAdvertiser{fakeAdvertiser: &fakeAdvertiser{}}
	set := NewAdvertiseSet(adv, leases)
	caps, err := wasm.ParseCapabilities([]string{"advertise"})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: set,
		Capabilities: caps, Guard: guard,
	})
	if err != nil {
		t.Fatal(err)
	}
	declared := AdvertisedRoute{Family: spec.Name, VRF: testVRF, NextHop: "fd00:1::1", OpaqueNLRI: nlri}
	resolved, err := guard.resolveAdvertised(declared)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if err := leases.Acquire(LeaseAdvertise, resolved.key(), ownerB); err != nil {
		t.Fatalf("taking the key: %v", err)
	}
	ops.mu.Lock()
	ops.published = false
	ops.mu.Unlock()
	if err := declareAdvertise(t, ops, &v1.PluginAdvertisedRoute{
		Family: string(spec.Name), Vrf: testVRF, NextHop: "fd00:1::1", OpaqueNlri: nlri,
	}); err != nil {
		t.Fatalf("a commit before publication: %v", err)
	}
	_ = ops.Publish()
	if n := set.LiveCount(ownerA); n != 0 {
		t.Fatalf("the plugin originates %d routes on a key another producer holds", n)
	}
	leases.Release(LeaseAdvertise, resolved.key(), ownerB)
	ops.RetryPending()
	live := set.LiveRoutes(ownerA)
	if len(live) != 1 || live[0].OpaqueRouteKey != resolved.OpaqueRouteKey {
		t.Fatalf("after the lease was released the plugin originates %+v, want the opaque route", live)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after the route went out", n)
	}
}

// Two opaque routes whose NLRIs differ only past the family's key bytes are
// one key on the wire, so a declaration naming both declares one key twice
// and is refused whole, as two unicast routes of one prefix are, rather than
// accepted with one of them waiting for ever.
func TestTwoOpaqueRoutesOfOneKeyAreRefused(t *testing.T) {
	spec := registerTestSliceSessionFamily(t)
	bindings := testBindings()
	blue, _ := bindings.Get(testVRF)
	blue.Families = map[bgp.Family]vrfbgp.FamilyPolicy{
		spec.Name: {RouteTargets: []vrfbgp.RouteTarget{{RT: testRD, Direction: vrfbgp.DirectionBoth}}},
	}
	bindings.set(testVRF, blue)
	scope := testScope()
	scope.OpaqueFamilies = []string{string(spec.Name)}
	set := NewAdvertiseSet(&fakeOpaqueAdvertiser{fakeAdvertiser: &fakeAdvertiser{}}, NewLeases())
	caps, err := wasm.ParseCapabilities([]string{"advertise"})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: set,
		Capabilities: caps, Guard: NewGuard(scope, testLocators(), bindings),
	})
	if err != nil {
		t.Fatal(err)
	}
	var routes []*v1.PluginAdvertisedRoute
	for _, arg := range []uint32{1, 2} {
		nlri, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{
			Prefix: netip.MustParsePrefix("10.200.1.0/24"), QFI: 5, SessionArg: arg,
		})
		if err != nil {
			t.Fatal(err)
		}
		routes = append(routes, &v1.PluginAdvertisedRoute{
			Family: string(spec.Name), Vrf: testVRF, NextHop: "fd00:1::1", OpaqueNlri: nlri,
		})
	}
	if err := ops.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	err = declareAdvertise(t, ops, routes...)
	if err == nil || acceptedWaiting(err) {
		t.Fatalf("commit: err = %v, want the declaration refused", err)
	}
	if n := set.LiveCount(ownerA); n != 0 {
		t.Fatalf("the plugin originates %d routes from a refused declaration", n)
	}

	// Changing only the session argument still moves the same route.
	// The fake refuses withdrawals with an empty prefix (opaque keys).
	if err := declareAdvertise(t, ops, routes[0]); err != nil {
		t.Fatal(err)
	}
	blue.RD = "65000:987"
	bindings.set(testVRF, blue)
	if err := declareAdvertise(t, ops, routes[1]); !acceptedWaiting(err) {
		t.Fatalf("RD change: %v", err)
	}
	if got := set.LiveRoutes(ownerA); len(got) != 1 || got[0].RD == blue.RD {
		t.Fatalf("old withdrawal failed, got %+v, want only the original RD", got)
	}
}

// A declaration staged before the publication was taken as far as the
// plugin knows, so one the host refuses at the publication is held and
// counted pending, not dropped: the plugin is never told of the refusal.
// A newer declaration of its kind replaces it.
func TestAStagedDeclarationRefusedAtThePublicationIsHeld(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	ops.quotas.MaxAdvertisedRoutes = 1
	ops.mu.Lock()
	ops.published = false
	ops.mu.Unlock()
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.0.1.0/24"), declaredVPNRoute("10.0.2.0/24")); err != nil {
		t.Fatalf("a commit before publication: %v", err)
	}
	if err := ops.Publish(); err == nil {
		t.Fatal("the publication applied a declaration over the quota")
	}
	if n := ops.PendingDeclarations(); n != 1 {
		t.Fatalf("%d declarations pending, want the refused one held", n)
	}
	ops.quotas.MaxAdvertisedRoutes = 2
	ops.RetryPending()
	if got := livePrefixes(set, ownerA); len(got) != 2 {
		t.Fatalf("after the quota grew the plugin originates %v, want both routes", got)
	}
	if n := ops.PendingDeclarations(); n != 0 {
		t.Fatalf("%d declarations pending after the held one applied", n)
	}
}

// A binding edit that moves one route onto a key another producer leases
// leaves that route to be retried, and a retry advertises only it: the
// routes already on the wire as they resolve are not originated again, one
// BGP update each, before every batch for as long as the key is held.
func TestARetryAdvertisesOnlyTheRoutesNotOnTheWire(t *testing.T) {
	const unchanged = 200
	ops, set, bindings := twoVRFOps(t)
	adv := set.adv.(*fakeAdvertiser)
	routes := []*v1.PluginAdvertisedRoute{routeInB("10.200.0.0/24")}
	for i := range unchanged {
		routes = append(routes, declaredVPNRoute(fmt.Sprintf("10.7.%d.0/24", i)))
	}
	if err := declareAdvertise(t, ops, routes...); err != nil {
		t.Fatalf("declare: %v", err)
	}
	var moved AdvertisedRoute
	for _, r := range set.LiveRoutes(ownerA) {
		if r.VRF == "vpn-b" {
			moved = r
		}
	}
	moved.RD = "65000:3"
	if err := set.leases.Acquire(LeaseAdvertise, moved.key(), ownerB); err != nil {
		t.Fatalf("taking the new key: %v", err)
	}
	bindings.set("vpn-b", vrfbgp.Binding{VRFName: "vpn-b", RD: "65000:3", ExportRTs: []string{"65000:3"}}.Normalize())
	if _, err := ops.ReconcileAdvertised(context.Background()); err == nil {
		t.Fatal("a reconcile onto a key another producer holds reported success")
	}
	count := func() int {
		adv.mu.Lock()
		defer adv.mu.Unlock()
		return len(adv.advertise)
	}
	before := count()
	for range 5 {
		ops.RetryPending()
	}
	if n := count() - before; n != 0 {
		t.Fatalf("5 retries made %d advertisements while the only route left out stays leased", n)
	}
	if n := set.LiveCount(ownerA); n != unchanged {
		t.Fatalf("the plugin originates %d routes, want the %d unchanged ones", n, unchanged)
	}
}

// A re-registration without an input policy takes over a route that waits
// for a SID its predecessor was never given: the declaration naming it was
// accepted, so the successor's next local SID apply advertises it, as the
// predecessor's would have.
func TestATakeoverKeepsARouteWaitingForItsSID(t *testing.T) {
	old, set, _ := advertiseOps(t, NewLeases())
	early := declaredVPNRoute("10.6.0.0/24")
	early.Srv6Sid = "fd00:1::2" // the fake allocator's next address
	if err := declareAdvertise(t, old, declaredVPNRoute("10.7.0.0/24"), early); !acceptedWaiting(err) {
		t.Fatalf("commit: err = %v, want it accepted with a route waiting", err)
	}
	old.retire()
	succ, err := NewPluginOps(PluginOpsConfig{
		Owner: old.owner, Headend: newFakeHeadendOps(), Leases: NewLeases(), Advertise: set,
		LocalSIDs: old.localSIDs, Capabilities: testCaps(), Guard: old.guard,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	succ.applyMu = old.applyMu
	// The manager takes the owner's state over before the publication.
	succ.restrictOwnerRoutesLocked()
	if err := succ.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if got := succ.PendingDeclarations(); got != 1 {
		t.Fatalf("after takeover got %d pending declarations, want 1", got)
	}
	if err := commitLocalSIDs(t, succ,
		&v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33},
		&v1.PluginLocalSid{Name: "t", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	if got := livePrefixes(set, ownerA); len(got) != 2 || got["10.6.0.0/24"] == "" {
		t.Fatalf("after the SID was allocated the successor originates %v, want both routes", got)
	}
}

// A local SID declaration and an ADVERTISE declaration staged together are
// applied in commit order at the publication: the local SID apply does not
// advertise, from the declaration the ADVERTISE one replaces, a route that
// waited for its SID and that the newer declaration leaves out.
func TestALocalSIDApplyDoesNotAdvertiseFromAReplacedDeclaration(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	adv := set.adv.(*fakeAdvertiser)
	early := declaredVPNRoute("10.6.0.0/24")
	early.Srv6Sid = "fd00:1::2"
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), early); !acceptedWaiting(err) {
		t.Fatalf("commit: err = %v, want it accepted with a route waiting", err)
	}
	ops.mu.Lock()
	ops.published = false
	ops.mu.Unlock()
	if err := commitLocalSIDs(t, ops,
		&v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33},
		&v1.PluginLocalSid{Name: "t", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("staged local SIDs: %v", err)
	}
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("staged advertise: %v", err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	adv.mu.Lock()
	defer adv.mu.Unlock()
	for _, r := range adv.advertise {
		if r.Prefix == "10.6.0.0/24" {
			t.Fatalf("advertised 10.6.0.0/24, which the newer declaration leaves out")
		}
	}
}

// A commit's error names a bounded number of the routes that fail, however
// many fail.
func TestJoinBoundedCountsTheRest(t *testing.T) {
	var errs []error
	for i := range 20 {
		errs = append(errs, fmt.Errorf("route %d", i))
	}
	got := joinBounded(errs).Error()
	if want := fmt.Sprintf("and %d more", 20-maxWaitReasons); !strings.HasSuffix(got, want) || strings.Contains(got, "route 19") {
		t.Fatalf("joined: %q, want the first %d and %q", got, maxWaitReasons, want)
	}
}

// A newer ADVERTISE declaration that was discarded before it applied -- the
// instance that staged it restarted before its publication -- does not keep
// the standing declaration from its local SID apply: a route waiting for its
// SID goes out once the SID is allocated.
func TestADiscardedStagedDeclarationDoesNotHoldBackASIDWait(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	early := declaredVPNRoute("10.6.0.0/24")
	early.Srv6Sid = "fd00:1::2"
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), early); !acceptedWaiting(err) {
		t.Fatalf("commit: err = %v, want it accepted with a route waiting", err)
	}
	ops.BeginInstance()
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("staged advertise: %v", err)
	}
	ops.BeginInstance()
	if err := ops.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if err := commitLocalSIDs(t, ops,
		&v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33},
		&v1.PluginLocalSid{Name: "t", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	if got := livePrefixes(set, ownerA); got["10.6.0.0/24"] == "" {
		t.Fatalf("after the SID was allocated the plugin originates %v, want 10.6.0.0/24 too", got)
	}
}

// While a newer ADVERTISE declaration is held for retry -- refused at the
// publication, which the plugin was not told -- a binding edit does not put
// back a route of the kept declaration that the newer one leaves out.
func TestABindingEditDoesNotAdvertiseFromADeclarationAHeldOneReplaces(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := ops.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatalf("unbind: %v", err)
	}
	ops.quotas.MaxAdvertisedRoutes = 1
	ops.mu.Lock()
	ops.published = false
	ops.mu.Unlock()
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.0.1.0/24"), declaredVPNRoute("10.0.2.0/24")); err != nil {
		t.Fatalf("staged advertise: %v", err)
	}
	if err := ops.Publish(); err == nil {
		t.Fatal("the publication applied a declaration over the quota")
	}
	bindings.set(testVRF, blue)
	_, _ = ops.ReconcileAdvertised(t.Context())
	ops.RetryPending()
	if got := livePrefixes(set, ownerA); got["10.7.0.0/24"] != "" {
		t.Fatalf("the plugin originates %v, with 10.7.0.0/24 from the declaration the held one replaces", got)
	}
}

// A local SID declaration and a newer ADVERTISE declaration both refused at
// the publication are held, and retried in no set order. Retried first, the
// local SID set does not advertise, from the declaration the held one
// replaces, a route that waited for the SID it allocates.
func TestARetriedLocalSIDApplyDoesNotAdvertiseFromADeclarationAHeldOneReplaces(t *testing.T) {
	for trial := range 16 {
		ops, set, _ := advertiseOps(t, NewLeases())
		early := declaredVPNRoute("10.6.0.0/24")
		early.Srv6Sid = "fd00:1::2"
		if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), early); !acceptedWaiting(err) {
			t.Fatalf("commit: err = %v, want it accepted with a route waiting", err)
		}
		ops.quotas.MaxAdvertisedRoutes, ops.quotas.MaxLocalSIDs = 1, 1
		ops.mu.Lock()
		ops.published = false
		ops.mu.Unlock()
		if err := commitLocalSIDs(t, ops,
			&v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33},
			&v1.PluginLocalSid{Name: "t", Locator: "main", Slot: 33}); err != nil {
			t.Fatalf("staged local SIDs: %v", err)
		}
		if err := declareAdvertise(t, ops, declaredVPNRoute("10.0.1.0/24"), declaredVPNRoute("10.0.2.0/24")); err != nil {
			t.Fatalf("staged advertise: %v", err)
		}
		if err := ops.Publish(); err == nil {
			t.Fatal("the publication applied declarations over the quotas")
		}
		ops.quotas.MaxLocalSIDs = 2
		ops.RetryPending()
		if got := livePrefixes(set, ownerA); got["10.6.0.0/24"] != "" {
			t.Fatalf("trial %d: the plugin originates %v, with 10.6.0.0/24 from the declaration the held one replaces", trial, got)
		}
	}
}

// A binding edit while a newer declaration is held only withdraws, and stays
// owed: once the held declaration goes without being applied -- a newer
// commit refused when it is made drops it -- the retry puts back the routes
// of the kept declaration the edit took away.
func TestABindingEditStaysOwedWhileANewerDeclarationIsHeld(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatalf("declare: %v", err)
	}
	ops.quotas.MaxAdvertisedRoutes = 1
	ops.mu.Lock()
	ops.published = false
	ops.mu.Unlock()
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.0.1.0/24"), declaredVPNRoute("10.0.2.0/24")); err != nil {
		t.Fatalf("staged advertise: %v", err)
	}
	if err := ops.Publish(); err == nil {
		t.Fatal("the publication applied a declaration over the quota")
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	_, _ = ops.ReconcileAdvertised(t.Context())
	bindings.set(testVRF, blue)
	_, _ = ops.ReconcileAdvertised(t.Context())
	if got := livePrefixes(set, ownerA); len(got) != 0 {
		t.Fatalf("while the newer declaration is held the plugin originates %v", got)
	}
	if err := declareAdvertise(t, ops, declaredVPNRoute("10.0.3.0/24"), declaredVPNRoute("10.0.4.0/24")); err == nil || acceptedWaiting(err) {
		t.Fatalf("commit over the quota: err = %v, want it refused", err)
	}
	ops.RetryPending()
	if got := livePrefixes(set, ownerA); got["10.7.0.0/24"] == "" {
		t.Fatalf("after the held declaration went the plugin originates %v, want 10.7.0.0/24 back", got)
	}
}

// attemptCounter counts the advertisements tried per prefix, the refused
// ones included. It refuses the prefixes in refuse as well as the fake's
// failOn.
type attemptCounter struct {
	*fakeAdvertiser
	attempts map[string]int
	refuse   map[string]bool
}

func (a *attemptCounter) Advertise(ctx context.Context, r bgp.VPNRoute) error {
	a.mu.Lock()
	a.attempts[r.Prefix]++
	refused := a.refuse[r.Prefix]
	a.mu.Unlock()
	if refused {
		return errors.New("refused")
	}
	return a.fakeAdvertiser.Advertise(ctx, r)
}

// Changing a SID can unblock its routes without retrying an unrelated
// BGP operation before its deadline.
func TestALocalSIDChangeKeepsTheRetryDelayOfARefusedKey(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	adv := &attemptCounter{fakeAdvertiser: &fakeAdvertiser{failOn: "10.8.0.0/24"}, attempts: map[string]int{}}
	set.adv = adv
	// The plugin states its SID set first, as a plugin does on every event.
	if err := commitLocalSIDs(t, ops, &v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	early := declaredVPNRoute("10.6.0.0/24")
	early.Srv6Sid = "fd00:1::2" // the fake allocator's next address
	err := declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), declaredVPNRoute("10.8.0.0/24"), early)
	var waiting *RoutesWaitingError
	if !errors.As(err, &waiting) {
		t.Fatalf("commit: err = %v, want it accepted with routes waiting", err)
	}
	if adv.attempts["10.8.0.0/24"] != 1 {
		t.Fatalf("10.8 tried %d times at the commit", adv.attempts["10.8.0.0/24"])
	}
	if err := commitLocalSIDs(t, ops,
		&v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33},
		&v1.PluginLocalSid{Name: "t", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	if got := livePrefixes(set, ownerA); len(got) != 2 || got["10.6.0.0/24"] == "" {
		t.Fatalf("after its SID arrived the plugin originates %v, want 10.6 and 10.7", got)
	}
	if n := adv.attempts["10.8.0.0/24"]; n != 1 {
		t.Fatalf("the local SID change tried the refused 10.8 again at once (%d attempts)", n)
	}
	if err := commitLocalSIDs(t, ops, &v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	if got := livePrefixes(set, ownerA); len(got) != 1 || got["10.7.0.0/24"] == "" {
		t.Fatalf("after its SID left the plugin originates %v, want only 10.7", got)
	}
	if n := adv.attempts["10.8.0.0/24"]; n != 1 {
		t.Fatalf("the SID's departure tried the refused 10.8 again at once (%d attempts)", n)
	}
	if n := adv.attempts["10.7.0.0/24"]; n != 1 {
		t.Fatalf("10.7, whose SID stayed, was advertised %d times", n)
	}
	ops.applyMu.Lock()
	failed := len(ops.delays)
	ops.applyMu.Unlock()
	if failed != 1 {
		t.Fatalf("%d keys keep a retry delay, want 10.8's", failed)
	}
}

// A SID given up none of whose routes is on the wire, here because BGP
// refused the one naming it, withdraws nothing. The other refused key keeps
// its retry delay all the same.
func TestALocalSIDLeavingWithNoLiveRouteKeepsTheRetryDelay(t *testing.T) {
	ops, set, _ := advertiseOps(t, NewLeases())
	adv := &attemptCounter{fakeAdvertiser: &fakeAdvertiser{}, attempts: map[string]int{},
		refuse: map[string]bool{"10.6.0.0/24": true, "10.8.0.0/24": true}}
	set.adv = adv
	if err := commitLocalSIDs(t, ops,
		&v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33},
		&v1.PluginLocalSid{Name: "t", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	onT := declaredVPNRoute("10.6.0.0/24")
	onT.Srv6Sid = "fd00:1::2"
	_ = declareAdvertise(t, ops, declaredVPNRoute("10.7.0.0/24"), declaredVPNRoute("10.8.0.0/24"), onT)
	if adv.attempts["10.8.0.0/24"] != 1 {
		t.Fatalf("10.8 tried %d times at the commit", adv.attempts["10.8.0.0/24"])
	}
	if err := commitLocalSIDs(t, ops, &v1.PluginLocalSid{Name: "s", Locator: "main", Slot: 33}); err != nil {
		t.Fatalf("local SIDs: %v", err)
	}
	if n := adv.attempts["10.8.0.0/24"]; n != 1 {
		t.Errorf("the SID's departure tried the refused 10.8 again at once (%d attempts)", n)
	}
	if n := adv.attempts["10.7.0.0/24"]; n != 1 {
		t.Errorf("10.7, whose SID stayed, was advertised %d times", n)
	}
	ops.applyMu.Lock()
	failed := len(ops.delays)
	ops.applyMu.Unlock()
	if failed != 1 {
		t.Errorf("%d keys keep a retry delay, want 10.8's", failed)
	}
}

func TestAdvertiseRequiresSIDAllocation(t *testing.T) {
	for _, missing := range []string{"capability", "local SID set", "allocator", "binding source"} {
		t.Run(missing, func(t *testing.T) {
			p, set, _ := advertiseOps(t, NewLeases())
			switch missing {
			case "capability":
				delete(p.caps, wasm.CapLocalSID)
			case "local SID set":
				p.localSIDs = nil
			case "allocator":
				p.localSIDs = NewLocalSIDSet(nil, nil, nil, nil)
			case "binding source":
				p.guard.bindings = nil
			}
			live := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1:0:1::/64", NextHop: "2001:db8::1"}
			if err := declareAdvertise(t, p, live); err != nil {
				t.Fatal(err)
			}
			r := declaredVPNRoute(mP1)
			r.Srv6Sid = "fd00:1::99"
			if err := declareAdvertise(t, p, r); err == nil || acceptedWaiting(err) {
				t.Fatalf("expected refusal without %s, got %v", missing, err)
			}
			if got := set.LiveRoutes(ownerA); len(got) != 1 || got[0].Prefix != live.Prefix || p.PendingDeclarations() != 0 {
				t.Fatalf("previous route changed: %v, pending %d", got, p.PendingDeclarations())
			}
		})
	}
}

func TestOwnerRevokedLocalSIDDropsWaitingRoute(t *testing.T) {
	p, _, _ := advertiseOps(t, NewLeases())
	r := declaredVPNRoute(mP1)
	r.Srv6Sid = "fd00:1::99"
	if err := declareAdvertise(t, p, r); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	next := successorOps(t, p, p.guard)
	delete(next.caps, wasm.CapLocalSID)
	p.retire()
	if _, err := next.PruneOutOfScope(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(next.advertiseDecl) != 0 || next.PendingDeclarations() != 0 {
		t.Fatalf("still waiting without local_sid: %v", next.advertiseDecl)
	}
}

func TestRouteWaitingForPartiallyAppliedLocalSIDs(t *testing.T) {
	f := newHandoverFixture(t)
	p, set := handoverOps(t, f)
	early := declaredVPNRoute("10.6.0.0/24")
	early.Srv6Sid = "fd00:1:1:1::"
	if err := declareAdvertise(t, p, early); err != nil {
		t.Fatal(err)
	}
	f.maps.failOn = "fd00:1:1:2::/128"
	if err := commitLocalSIDs(t, p, &v1.PluginLocalSid{Name: "self", Locator: "main", Slot: 33},
		&v1.PluginLocalSid{Name: "z", Locator: "main", Slot: 34}); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil || !f.set.OwnsSID(ownerA, netip.MustParseAddr(early.Srv6Sid)) {
		t.Fatalf("expected a partial local SID apply, got %v", err)
	}
	p.RetryPending()
	if set.LiveCount(ownerA) != 1 {
		t.Fatal("a route still waits for an installed SID while an unrelated name fails")
	}
}

func TestRouteWaitingForAdoptedSIDAfterFailedMove(t *testing.T) {
	f := newHandoverFixture(t)
	self := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	f.restart()
	for i := 0; i < 16; i++ {
		if _, _, err := f.allocator().AllocateReservedSID(fmt.Sprintf("held-%d", i), "second"); err != nil {
			t.Fatal(err)
		}
	}
	p, set := handoverOps(t, f)
	p.onLocalSIDs = func(sids []AllocatedSID) bool {
		t.Errorf("reported an address for a failed move: %v", sids)
		return true
	}
	early := declaredVPNRoute("10.6.0.0/24")
	early.Srv6Sid = self.SID.String()
	if err := declareAdvertise(t, p, early); err != nil {
		t.Fatal(err)
	}
	if err := commitLocalSIDs(t, p, &v1.PluginLocalSid{Name: "self", Locator: "second", Slot: 33}); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil || !f.set.OwnsSID(ownerA, self.SID) {
		t.Fatalf("expected adoption followed by a failed move, got %v", err)
	}
	p.RetryPending()
	if set.LiveCount(ownerA) != 1 {
		t.Fatal("a route still waits for the adopted SID")
	}
}
