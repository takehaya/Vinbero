package vrfbgp

import (
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// irbPE builds the bindings of a PE with a symmetric IRB bridge domain
// evi100 (EVPN RT 65000:100) routing into the L3 VRF tenant, bound as l3.
func irbPE(t *testing.T, l3 Binding) *Manager {
	t.Helper()
	m := NewManager()
	if _, err := m.VRF().SetDevice("tenant", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VRF().SetIRB("evi100", vrf.IRB{L3VRF: "tenant", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(Binding{VRFName: "evi100", RD: "65000:100", Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []RouteTarget{{RT: "65000:100", Direction: DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	l3.VRFName = "tenant"
	if err := m.Bind(l3); err != nil {
		t.Fatal(err)
	}
	return m
}

func targetNames(targets []ImportTarget) []string {
	var names []string
	for _, tg := range targets {
		names = append(names, tg.Name)
	}
	return names
}

// The L3 VRF of a symmetric IRB bridge domain without EVPN RTs takes the
// host routes of IP family F by its F import RTs, the RTs the exporter puts
// on its RT2s; it does not take RT5s by them, and a VRF without such a facet
// does not take host routes by them either.
func TestImportTargetsForEVPNL3_IRBL3VRFByVPNImportRTs(t *testing.T) {
	m := irbPE(t, Binding{RD: "65000:10", ImportRTs: []string{"65000:10"}, ExportRTs: []string{"65000:10"}})
	if _, err := m.VRF().SetDevice("plain", vrf.Device{TableID: 200}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(Binding{VRFName: "plain", RD: "65000:20", ImportRTs: []string{"65000:10"}}); err != nil {
		t.Fatal(err)
	}
	wire := []string{"65000:100", "65000:10"}
	for _, fam := range []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6} {
		got, allow := m.ImportTargetsForEVPNL3(wire, fam)
		if names := targetNames(got); allow || !slices.Equal(names, []string{"evi100", "tenant"}) {
			t.Errorf("host route %s: targets %v (default-allow %v), want [evi100 tenant]", fam, names, allow)
		}
	}
	if got, _ := m.ImportTargetsForEVPNL3(wire, ""); slices.Contains(targetNames(got), "tenant") {
		t.Errorf("RT5: targets %v, want no tenant (no EVPN import RT)", targetNames(got))
	}

	// Once the facet is gone, tenant takes no host route by its vpnv4 RTs.
	m.VRF().RemoveIRB("evi100")
	if got, _ := m.ImportTargetsForEVPNL3(wire, bgp.FamilyVPNv4); slices.Contains(targetNames(got), "tenant") {
		t.Errorf("after the IRB detach: targets %v, want no tenant", targetNames(got))
	}
}

// With an EVPN import RT the L3 VRF takes host routes by it alone.
func TestImportTargetsForEVPNL3_EVPNImportRTWins(t *testing.T) {
	m := irbPE(t, Binding{RD: "65000:10", Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{{RT: "65000:10", Direction: DirectionBoth}}},
		bgp.FamilyEVPN:  {RouteTargets: []RouteTarget{{RT: "65000:11", Direction: DirectionImport}}},
	}})
	if got, _ := m.ImportTargetsForEVPNL3([]string{"65000:10"}, bgp.FamilyVPNv4); len(got) != 0 {
		t.Errorf("vpnv4 RT on a VRF with an EVPN import RT: targets %v, want none", targetNames(got))
	}
	if got, _ := m.ImportTargetsForEVPNL3([]string{"65000:11"}, bgp.FamilyVPNv4); !slices.Equal(targetNames(got), []string{"tenant"}) {
		t.Errorf("EVPN import RT: targets %v, want [tenant]", targetNames(got))
	}
}

// A change of an IRB L3 VRF's vpnv4 import RTs changes where host routes go,
// so it changes the EVPN import filter key, and the loc-rib is replayed.
func TestImportFilterKey_EVPNFollowsIRBL3VPNImportRTs(t *testing.T) {
	m := irbPE(t, Binding{RD: "65000:10", ImportRTs: []string{"65000:10"}})
	var changed []bgp.Family
	m.SetImportFilterHook(func(cs []ImportFilterChange) {
		for _, c := range cs {
			changed = append(changed, c.Family)
		}
	})
	if err := m.Bind(Binding{VRFName: "tenant", RD: "65000:10", ImportRTs: []string{"65000:10", "65000:12"}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(changed, bgp.FamilyEVPN) {
		t.Errorf("import filter changes %v, want evpn among them", changed)
	}
}

// The binding of a bridge-only VRF ends the default that places EVPN L3
// routes in the global VRF, as every binding with an EVPN route target does:
// a PE that only bridges EVPN installs no tenant's RT5 or host route in its
// global VRF. EVPNImporters says then that no VRF that routes has an EVPN
// import RT, also with the L3 VRF of a symmetric IRB that takes host routes
// by vpnv4 RTs, which takes no RT5 and alone does not end the default.
func TestImportTargetsForEVPNL3_BridgeOnlyBindingEndsDefault(t *testing.T) {
	m := NewManager()
	if _, err := m.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, allow := m.ImportTargetsForEVPNL3([]string{"65000:1"}, ""); !allow {
		t.Fatal("no binding: not default-allow")
	}
	if err := m.Bind(Binding{VRFName: "evi100", Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []RouteTarget{{RT: "65000:100", Direction: DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	if got, allow := m.ImportTargetsForEVPNL3([]string{"65000:1"}, ""); allow || len(got) != 0 {
		t.Errorf("L2-only EVI bound: targets %v (default-allow %v), want none", targetNames(got), allow)
	}
	if routes, bridgeOnly := m.EVPNImporters(); routes || !slices.Equal(bridgeOnly, []string{"evi100"}) {
		t.Errorf("EVPNImporters = %v, %v; want false, [evi100]", routes, bridgeOnly)
	}

	// The L3 VRF of a symmetric IRB bound by vpnv4 RTs only.
	if _, err := m.VRF().SetDevice("tenant", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VRF().SetIRB("evi100", vrf.IRB{L3VRF: "tenant", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(Binding{VRFName: "tenant", RD: "65000:10", ImportRTs: []string{"65000:10"}}); err != nil {
		t.Fatal(err)
	}
	if routes, bridgeOnly := m.EVPNImporters(); routes || !slices.Equal(bridgeOnly, []string{"evi100"}) {
		t.Errorf("with the IRB L3 VRF: EVPNImporters = %v, %v; want false (it takes no RT5), [evi100]", routes, bridgeOnly)
	}
	if err := m.Unbind("evi100"); err != nil {
		t.Fatal(err)
	}
	if got, allow := m.ImportTargetsForEVPNL3([]string{"65000:10"}, bgp.FamilyVPNv4); !allow || !slices.Equal(targetNames(got), []string{vrf.GlobalVRFName}) {
		t.Errorf("only the IRB L3 VRF bound: targets %v (default-allow %v), want the global VRF", targetNames(got), allow)
	}
}
