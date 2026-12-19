package demux

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// An event that carries no decoded NLRI has no forwarding key. Its fate is
// then decided by the event's own behavior: a claimed one is withheld, a
// plain one is delivered, and a locally originated one never is.
func TestBuiltinDeliveryStateUndecodedEvent(t *testing.T) {
	claimed := func(ev bgp.RouteEvent) bool { return ev.EndpointBehavior == 0x8001 }
	state := newBuiltinDeliveryState(forwardingKey)

	claimedRoute := peerEvent(bgp.FamilyVPNv4, "192.0.2.1")
	claimedRoute.EndpointBehavior = 0x8001
	if got := state.handle(claimedRoute, false, claimed); got != nil {
		t.Fatalf("claimed keyless event reached the applier: %+v", got)
	}
	if got := state.handle(claimedRoute, true, claimed); got != nil {
		t.Fatalf("claimed keyless withdraw reached the applier: %+v", got)
	}

	ordinary := peerEvent(bgp.FamilyVPNv4, "192.0.2.1")
	assertDeliveryActions(t, state.handle(ordinary, false, claimed), ordinary)

	if got := state.handle(localEvent(bgp.FamilyVPNv4), false, claimed); got != nil {
		t.Fatalf("locally originated event reached the applier: %+v", got)
	}
}

// Retracting a claimed keyless route still tells the applier to let go of it,
// because an independent replay may have installed it.
func TestBuiltinDeliveryStateRetractsKeylessClaimedEvent(t *testing.T) {
	claimed := func(ev bgp.RouteEvent) bool { return ev.EndpointBehavior == 0x8001 }
	state := newBuiltinDeliveryState(forwardingKey)
	scan := state.beginScan()
	defer state.endScan(scan)

	route := peerEvent(bgp.FamilyVPNv4, "192.0.2.1")
	route.EndpointBehavior = 0x8001
	assertDeliveryActions(t, state.retract(scan, route, claimed), withdrawal(route))

	plain := peerEvent(bgp.FamilyVPNv4, "192.0.2.2")
	if got := state.retract(scan, plain, claimed); got != nil {
		t.Fatalf("retraction of an unclaimed keyless event produced %+v, want none", got)
	}
}

// A retraction is only meaningful for a claimed path; an unclaimed one is
// left alone so the applier keeps whatever it holds.
func TestBuiltinDeliveryStateRetractOfUnclaimedIsDropped(t *testing.T) {
	state := newBuiltinDeliveryState(forwardingKey)
	route := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	unclaimed := func(bgp.RouteEvent) bool { return false }
	if got := state.update(route, true, forwardingKey(route), false, unclaimed); got != nil {
		t.Fatalf("retraction of an unclaimed path produced %+v, want none", got)
	}
}

// retract must run the update as a retraction. Were it a plain update, an
// unclaimed path the walk happened to see would be installed, and retained
// for later events, instead of being left alone.
func TestBuiltinDeliveryStateRetractOfUnclaimedKeyedPath(t *testing.T) {
	state := newBuiltinDeliveryState(forwardingKey)
	scan := state.beginScan()
	defer state.endScan(scan)

	route := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	unclaimed := func(bgp.RouteEvent) bool { return false }
	if got := state.retract(scan, route, unclaimed); got != nil {
		t.Fatalf("retraction of an unclaimed path produced %+v, want none", got)
	}
	if len(state.groups) != 0 {
		t.Fatal("retraction retained the unclaimed path")
	}
}

// A claimed path whose VRFs are known withholds its prefix only where the
// applier would place it. An unclaimed sibling whose placement is unknown
// cannot be told apart from one that would land there, so it is withheld too.
func TestBuiltinDeliveryStateWithholdsSiblingWithoutPlacement(t *testing.T) {
	placement := map[string][]uint32{"65000:1": {7}}
	state := newBuiltinDeliveryState(forwardingKey)
	state.vrfs = func(ev bgp.RouteEvent) ([]uint32, bool) {
		vrfs, ok := placement[ev.VPN.RD]
		return vrfs, ok
	}
	claimed := func(ev bgp.RouteEvent) bool { return ev.EndpointBehavior == 0x8001 }
	ordinary := vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x0013)
	private := vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x8001)

	assertDeliveryActions(t, state.handle(ordinary, false, claimed), ordinary)
	assertDeliveryActions(t, state.handle(private, false, claimed), withdrawal(ordinary), withdrawal(private))
}

// An empty NLRI key never names a claimed path: the ledger has nothing to
// key on, and the caller falls back to the event's behavior.
func TestClaimLedgerIgnoresEmptyKey(t *testing.T) {
	ledger := newClaimLedger()
	src := peerEvent(bgp.FamilyVPNv4, "192.0.2.1").Source
	ledger.recordAdvertise("", src)
	if ledger.isClaimed("") {
		t.Fatal("an empty key was reported as claimed")
	}
	if got := ledger.size(); got != 0 {
		t.Fatalf("ledger holds %d entries, want 0", got)
	}
	ledger.forget("", src) // must not panic or create an entry
	if got := ledger.size(); got != 0 {
		t.Fatalf("ledger holds %d entries after forgetting an empty key, want 0", got)
	}
}
