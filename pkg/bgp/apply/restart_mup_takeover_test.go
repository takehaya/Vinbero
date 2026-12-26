package apply

import (
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// The graceful restart sweep leaves the earlier run's MUP entry of a session
// that was delivered again but whose write has not succeeded yet: the entry
// forwards until the session writes it. A session whose SID no longer
// resolves lets it go, as it would an entry it wrote itself.
func TestMUPGR_SweepKeepsTheEntryOfASessionDeliveredAgainButNotWritten(t *testing.T) {
	const asn = 65000
	owner := bpf.OwnerBGPMUP(asn, "65000:100")
	earlier, _ := buildHeadendEntryFrom(netip.MustParseAddr("fd00:1:1::").As16(), "fd00:2:2:a::", false)
	gateEntry := &bpf.HeadendEntry{Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)}
	uplinkKey := mupUplinkKey{0, "192.0.2.10", 0x10, 32}

	dp := newMUPGRFake()
	_ = dp.CreateHeadendV4In(0, "10.0.0.1/32", earlier, owner)
	_ = dp.CreateHeadendV4In(0, "10.0.0.2/32", earlier, owner)
	_ = dp.CreateHeadendV4In(0, "192.0.2.10/32", gateEntry, bpf.OwnerBGPMUPGate(asn))
	_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.10", 0x10, 32, earlier, owner)
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	a.SetTrackedRetry(func() {})

	// Both sessions are delivered again while writes fail; 10.0.0.2/32 has
	// no SID that resolves.
	dp.createErr = errors.New("transient")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32",
		Endpoint: "203.0.113.5", TEID: 0x10, QFI: 9, SRv6SID: "fd00:2:2:b::",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.2/32",
		Endpoint: "203.0.113.5", TEID: 0x20, QFI: 9,
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", Endpoint: "192.0.2.10",
		TEID: 0x10, TEIDLen: 32, SRv6SID: "fd00:2:2:c::",
	}})

	if _, err := a.SweepRetained(); err != nil {
		t.Logf("SweepRetained: %v", err)
	}
	if dp.v4created["10.0.0.1/32"] != earlier {
		t.Error("the sweep removed the earlier downlink of a session delivered again whose write failed")
	}
	if dp.v4created["10.0.0.2/32"] != nil {
		t.Error("the earlier downlink of a session whose SID does not resolve survived the sweep")
	}
	if dp.mupUplink[uplinkKey] != earlier || dp.v4created["192.0.2.10/32"] == nil {
		t.Error("the sweep removed the earlier uplink, or its gate, of a session delivered again whose write failed")
	}

	dp.createErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if e := dp.v4created["10.0.0.1/32"]; e == nil || e == earlier || dp.v4owners["10.0.0.1/32"] != owner {
		t.Fatal("the downlink was not written again by its session")
	}
	if e := dp.mupUplink[uplinkKey]; e == nil || netip.AddrFrom16(e.DstAddr) != netip.MustParseAddr("fd00:2:2:c::") {
		t.Fatal("the uplink was not written again by its session")
	}
	if n := a.mupGateRefs[mupGateKey{vrf: 0, prefix: "192.0.2.10/32"}]; n != 1 || dp.v4created["192.0.2.10/32"] == nil {
		t.Fatalf("gate references = %d (gate present %v), want 1", n, dp.v4created["192.0.2.10/32"] != nil)
	}

	// The session goes, and the entry with it.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, IsWithdraw: true, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", Endpoint: "192.0.2.10", TEID: 0x10, TEIDLen: 32,
	}})
	if dp.mupUplink[uplinkKey] != nil || dp.v4created["192.0.2.10/32"] != nil {
		t.Fatal("uplink or gate left after the withdraw")
	}
}

// A session that took over the earlier entry and is withdrawn before it
// could write removes the entry.
func TestMUPGR_TakenOverEntryGoesWithItsSession(t *testing.T) {
	const asn = 65000
	owner := bpf.OwnerBGPMUP(asn, "65000:100")
	earlier, _ := buildHeadendEntryFrom(netip.MustParseAddr("fd00:1:1::").As16(), "fd00:2:2:a::", false)
	dp := newMUPGRFake()
	_ = dp.CreateHeadendV4In(0, "10.0.0.1/32", earlier, owner)
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	a.SetTrackedRetry(func() {})
	t1st := bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32",
		Endpoint: "203.0.113.5", TEID: 0x10, QFI: 9, SRv6SID: "fd00:2:2:b::",
	}}
	dp.createErr = errors.New("transient")
	a.Apply(t1st)
	_, _ = a.SweepRetained()
	if dp.v4created["10.0.0.1/32"] != earlier {
		t.Fatal("the sweep removed the earlier downlink of a session delivered again")
	}
	dp.createErr = nil
	t1st.IsWithdraw = true
	a.Apply(t1st)
	if dp.v4created["10.0.0.1/32"] != nil {
		t.Fatal("the earlier downlink stayed after its session was withdrawn")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
}

// An uplink that took over the earlier run's entry and then moves to another
// VRF removes that entry and writes its own there.
func TestMUPGR_TakenOverUplinkMovesVRF(t *testing.T) {
	const asn = 65000
	owner := bpf.OwnerBGPMUP(asn, "65000:100")
	earlier, _ := buildHeadendEntryFrom(netip.MustParseAddr("fd00:1:1::").As16(), "fd00:2:2:a::", false)
	gateEntry := &bpf.HeadendEntry{Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)}
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:1"}, "vrf-b": {"100:2"}})
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	vrfB, _ := vm.VRF().IDForName("vrf-b")
	dp := newMUPGRFake()
	_ = dp.CreateHeadendV4In(vrfA, "192.0.2.10/32", gateEntry, bpf.OwnerBGPMUPGate(asn))
	_ = dp.CreateMupUplinkV4Owned(vrfA, "192.0.2.10", 0x10, 32, earlier, owner)
	a := NewApplier(dp, testLocatorManager(t), vm, &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	a.SetTrackedRetry(func() {})
	dp.createErr = errors.New("transient")
	a.Apply(withRTs(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", Endpoint: "192.0.2.10",
		TEID: 0x10, TEIDLen: 32, SRv6SID: "fd00:2:2:c::",
	}}, "100:1", "100:2"))
	_, _ = a.SweepRetained()
	if dp.mupUplink[mupUplinkKey{vrfA, "192.0.2.10", 0x10, 32}] != earlier {
		t.Fatal("the sweep removed the earlier uplink of a session delivered again")
	}
	dp.createErr = nil
	rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:9"}, "vrf-b": {"100:2"}})
	a.ReconcileMUPUplinkInstances()
	if dp.mupUplink[mupUplinkKey{vrfA, "192.0.2.10", 0x10, 32}] != nil {
		t.Error("the earlier uplink stayed in the VRF its session left")
	}
	if e := dp.mupUplink[mupUplinkKey{vrfB, "192.0.2.10", 0x10, 32}]; e == nil || netip.AddrFrom16(e.DstAddr) != netip.MustParseAddr("fd00:2:2:c::") {
		t.Error("the session did not write its uplink in the VRF it moved to")
	}
}

// A downlink that took over the earlier run's entry and moves to another VRF
// before it could write removes that entry, also while the source locator is
// missing and it cannot write its own.
func TestMUPGR_TakenOverDownlinkMovesVRFWithoutLocator(t *testing.T) {
	const asn = 65000
	owner := bpf.OwnerBGPMUP(asn, "65000:100")
	earlier, _ := buildHeadendEntryFrom(netip.MustParseAddr("fd00:1:1::").As16(), "fd00:2:2:a::", false)
	dp := newMUPGRFake()
	_ = dp.CreateHeadendV4In(0, "10.0.0.1/32", earlier, owner)
	vm := vrfbgp.NewManager()
	lm := testLocatorManager(t)
	a := NewApplier(dp, lm, vm, &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	a.SetTrackedRetry(func() {})
	if err := lm.Delete("LOC1", true); err != nil {
		t.Fatalf("delete locator: %v", err)
	}
	a.Apply(withRTs(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32",
		Endpoint: "203.0.113.5", TEID: 0x10, QFI: 9, SRv6SID: "fd00:2:2:b::",
	}}, "100:2"))
	_, _ = a.SweepRetained()
	if dp.v4created["10.0.0.1/32"] != earlier {
		t.Fatal("the sweep removed the earlier downlink of a session delivered again")
	}
	rebindMUP(t, vm, map[string][]string{"vrf-b": {"100:2"}})
	a.ReconcileMUPUplinkInstances()
	_ = a.ReconcileTracked()
	if dp.v4created["10.0.0.1/32"] != nil {
		t.Error("the earlier downlink stayed in the VRF its session left")
	}
}

// Of two uplink sessions of one owner that share the earlier run's entry
// (TEIDs that differ past the prefix length), the one whose SID resolves
// takes it over, whatever their order: the other would only remove it.
func TestMUPGR_TakeOverByTheSessionThatResolves(t *testing.T) {
	const asn = 65000
	owner := bpf.OwnerBGPMUP(asn, "65000:100")
	earlier, _ := buildHeadendEntryFrom(netip.MustParseAddr("fd00:1:1::").As16(), "fd00:2:2:a::", false)
	gateEntry := &bpf.HeadendEntry{Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)}
	for _, withSID := range []uint32{0x10000000, 0x10000001} {
		dp := newMUPOwnedUplinkFake()
		_ = dp.CreateHeadendV4In(0, "192.0.2.10/32", gateEntry, bpf.OwnerBGPMUPGate(asn))
		_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.10", 0x10000000, 24, earlier, owner)
		lm := testLocatorManager(t)
		a := NewApplier(dp, lm, vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
		a.SetTrackedRetry(func() {})
		if err := lm.Delete("LOC1", true); err != nil {
			t.Fatalf("delete locator: %v", err)
		}
		for _, teid := range []uint32{0x10000000, 0x10000001} {
			r := &bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", Endpoint: "192.0.2.10", TEID: teid, TEIDLen: 24}
			if teid == withSID {
				r.SRv6SID = "fd00:2:2:c::"
			}
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: r})
		}
		_, _ = a.SweepRetained()
		if dp.uplinkOwner("192.0.2.10", 0x10000000, 24) != owner {
			t.Errorf("SID on TEID %#x: the sweep removed the earlier uplink of a session delivered again", withSID)
		}
	}
}

// A shared gate is rewritten even when it is already present. Failure to
// acquire a new reference must leave both the old reference and uplink live.
func TestMUPGR_SharedGateWriteFailsAtSweep(t *testing.T) {
	const rd, ep = "65000:100", "192.0.2.10"
	dp := newMUPGRFake()
	key := mupUplinkKey{0, ep, 16, 32}
	earlier := &bpf.HeadendEntry{}
	_ = dp.CreateMupUplinkV4Owned(0, ep, 16, 32, earlier, bpf.OwnerBGPMUP(65000, rd))
	writer, err := headend.NewReconciler(&recoveryMaps{fakeHeadend: dp.fakeHeadend}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart(), WithHeadendWriter(writer))
	a.SetTrackedRetry(func() {})
	if dp.v4created[ep+"/32"] == nil {
		t.Fatal("missing retained gate")
	}
	dp.createErr = errors.New("gate write failed")
	ev := mupAnchorT2ST(rd, ep, 16, 32)
	a.Apply(ev)
	_, _ = a.SweepRetained()
	if dp.mupUplink[key] != earlier || dp.v4created[ep+"/32"] == nil {
		t.Fatal("sweep removed the earlier uplink or its gate")
	}
	var failed *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &failed) || failed.MUP != 1 || dp.mupUplink[key] != earlier || dp.v4created[ep+"/32"] == nil {
		t.Fatalf("want one failed session with its entry and gate retained, got %v", err)
	}
	dp.createErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if dp.mupUplink[key] == nil || dp.mupUplink[key] == earlier || a.mupRetained != nil {
		t.Fatal("retry did not finish the handover")
	}
	ev.IsWithdraw = true
	a.Apply(ev)
	if dp.mupUplink[key] != nil || dp.v4created[ep+"/32"] != nil {
		t.Error("withdraw left an uplink or gate behind")
	}
}

// Replay first selects a different VRF. The routes move back before the
// sweep, but the writes in the earlier run's VRF fail.
func TestMUPGR_SweepDuringFailedMoveBack(t *testing.T) {
	const rd, ep, ue = "65000:100", "192.0.2.10", "10.1.0.1/32"
	dp := newMUPGRFake()
	key := mupUplinkKey{0, ep, 16, 32}
	earlier := &bpf.HeadendEntry{}
	owner := bpf.OwnerBGPMUP(65000, rd)
	_ = dp.CreateMupUplinkV4Owned(0, ep, 16, 32, earlier, owner)
	_ = dp.CreateHeadendV4In(0, ue, earlier, owner)
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:1"}})
	other, _ := vm.VRF().IDForName("vrf-a")
	a := NewApplier(dp, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.SetTrackedRetry(func() {})
	a.Apply(withRTs(mupAnchorT1ST(rd, ue, "203.0.113.1", 16), "100:1"))
	a.Apply(withRTs(mupAnchorT2ST(rd, ep, 16, 32), "100:1"))
	otherKey := mupUplinkKey{other, ep, 16, 32}
	if dp.mupUplink[otherKey] == nil || dp.v4created[fakeHeadendKey(other, ue)] == nil {
		t.Fatal("replay did not write both entries in vrf-a")
	}
	dp.createErr = errors.New("move failed")
	if err := vm.Unbind("vrf-a"); err != nil {
		t.Fatal(err)
	}
	a.ReconcileMUPUplinkInstances()
	_, _ = a.SweepRetained()
	if dp.mupUplink[key] != earlier || dp.v4created[ep+"/32"] == nil || dp.v4created[ue] != earlier {
		t.Fatal("sweep removed the earlier entries while their sessions were moving back")
	}
	dp.createErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if dp.mupUplink[key] == nil || dp.mupUplink[key] == earlier || dp.v4created[ue] == nil || dp.v4created[ue] == earlier {
		t.Error("retry did not rewrite both entries")
	}
	if dp.mupUplink[otherKey] != nil || dp.v4created[fakeHeadendKey(other, ue)] != nil || a.mupRetained != nil {
		t.Error("retry left earlier state or entries in vrf-a")
	}
}

// The gate recovers on a tracked pass, but the stale session cannot
// remove its newly acquired entry for the fresh session yet.
func TestMUPGR_RetryFailedYieldAfterGateRecovers(t *testing.T) {
	const rd, ep = "65000:100", "192.0.2.10"
	dp := newMUPGRFake()
	key := mupUplinkKey{0, ep, 16, 32}
	earlier := &bpf.HeadendEntry{}
	_ = dp.CreateMupUplinkV4Owned(0, ep, 16, 32, earlier, bpf.OwnerBGPMUP(65000, rd))
	writer, err := headend.NewReconciler(&recoveryMaps{fakeHeadend: dp.fakeHeadend}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart(), WithHeadendWriter(writer))
	a.SetTrackedRetry(func() {})
	dp.createErr = errors.New("gate write failed")
	a.Apply(mupAnchorT2ST("65000:200", ep, 16, 32))
	a.Apply(stale(mupAnchorT2ST(rd, ep, 16, 32)))
	_, _ = a.SweepRetained()
	dp.createErr = nil
	dp.failUplinkDel[key] = errors.New("delete failed")
	var failed *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &failed) || failed.MUP != 1 || dp.mupUplink[key] != earlier {
		t.Fatalf("expected a failed yield with the earlier uplink intact, got %v", err)
	}
	delete(dp.failUplinkDel, key)
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if owner := dp.uplinkV4Owners[mupV4MapKey(0, ep, 16, 32)]; owner != bpf.OwnerBGPMUP(65000, "65000:200") {
		t.Fatalf("after retry the fresh session did not take the entry, owner = %q", owner)
	}
}
