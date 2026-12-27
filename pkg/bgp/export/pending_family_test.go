package export

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// pendingFamilyBinding is testBinding restored from the state file with
// families: gone, a family this run does not have, and the others given.
func pendingFamilyBinding(t *testing.T, e *Exporter, others map[bgp.Family]vrfbgp.FamilyPolicy) vrfbgp.Binding {
	t.Helper()
	const gone bgp.Family = "zz_gone_opaque"
	if vrfbgp.PendingFamilyReason(gone) == "" {
		t.Fatalf("%s is a family of this run", gone)
	}
	b := testBinding()
	b.Redistribute = []string{"connected"}
	b.Families = map[bgp.Family]vrfbgp.FamilyPolicy{
		gone: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:7", Direction: vrfbgp.DirectionBoth}}},
	}
	for fam, fp := range others {
		b.Families[fam] = fp
	}
	b.ImportRTs, b.ExportRTs = nil, nil
	for _, fam := range vrfbgp.CanonicalFamilyOrder(b.Families) {
		for _, rt := range b.Families[fam].RouteTargets {
			b.ImportRTs = append(b.ImportRTs, rt.RT)
			b.ExportRTs = append(b.ExportRTs, rt.RT)
		}
	}
	if err := e.vrfBindings.Restore([]vrfbgp.Binding{b}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got, _ := e.vrfBindings.Get(b.VRFName)
	return got
}

// A restored binding whose only family this run does not have waits: auto-
// advertise installs no End.DT4 / End.DT6 for it at the start or at a runtime
// re-add, advertises none of its prefixes, and it imports no route.
func TestPendingFamilyOnlyBindingWaits(t *testing.T) {
	e, adv, sid := newTestExporter(t)
	b := pendingFamilyBinding(t, e, nil)
	if !b.FamiliesPending() {
		t.Fatal("the binding does not wait")
	}
	enabled, err := e.enableBindings()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.AddVRF(b); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.1.1.0/24"), true)
	if len(enabled) != 0 || len(sid.created) != 0 || adv.attempted() != 0 {
		t.Errorf("enabled %v, %d SIDs installed, %d advertisements; want none for a binding that waits", enabled, len(sid.created), adv.attempted())
	}
	for _, fam := range []bgp.Family{"zz_gone_opaque", bgp.FamilyVPNv4} {
		if targets, _ := e.vrfBindings.ImportTargetsForFamily([]string{"65000:7"}, fam); len(targets) != 0 {
			t.Errorf("a %s route with the binding's RT goes to %v, want nowhere", fam, targets)
		}
	}
	if _, ok := e.vrfBindings.BindingByRD(b.RD); ok {
		t.Error("the RD of a binding that waits resolves to it")
	}
}

// A restored binding with a family of this run besides the pending one
// works for that family: its SIDs are installed and it imports that
// family's route targets, not the pending family's.
func TestPendingFamilyOfAMixedBindingIsLeftOut(t *testing.T) {
	e, _, sid := newTestExporter(t)
	b := pendingFamilyBinding(t, e, map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
	})
	if b.FamiliesPending() {
		t.Fatal("a binding with vpnv4 waits")
	}
	enabled, err := e.enableBindings()
	if err != nil {
		t.Fatal(err)
	}
	if len(enabled) != 1 || len(sid.created) != 2 {
		t.Errorf("enabled %v with %d SIDs, want vrf1 with End.DT4 and End.DT6", enabled, len(sid.created))
	}
	if targets, _ := e.vrfBindings.ImportTargetsForFamily([]string{"65000:100"}, bgp.FamilyVPNv4); len(targets) != 1 {
		t.Errorf("a vpnv4 route with the binding's RT goes to %v, want vrf1", targets)
	}
	if targets, defaultAllow := e.vrfBindings.ImportTargetsForFamily([]string{"65000:7"}, "zz_gone_opaque"); len(targets) != 0 || !defaultAllow {
		t.Errorf("the pending family's RT imports into %v (default allow %v), want it in no index", targets, defaultAllow)
	}
	if _, ok := e.vrfBindings.BindingByRD(b.RD); !ok {
		t.Error("the RD of a mixed binding does not resolve to it")
	}
}
