package vrfbgp

import (
	"slices"
	"strings"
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

func evpnBinding(name, rt string) Binding {
	return Binding{VRFName: name, RD: rt, Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []RouteTarget{{RT: rt, Direction: DirectionBoth}}},
	}}
}

// EVPN L3 routes go to the global VRF until a binding imports them: the
// binding of a bridge-only VRF (an L2-only EVPN instance) does not end that
// default, the binding of a VRF that routes does, and unbinding it restores
// it. Each end and return changes the EVPN import filter key.
func TestImportTargetsForEVPNL3_DefaultEndsOnlyWithAnL3Binding(t *testing.T) {
	m := NewManager()
	var keys []string
	m.SetImportFilterHook(func(cs []ImportFilterChange) {
		for _, c := range cs {
			if c.Family == bgp.FamilyEVPN {
				keys = append(keys, c.After)
			}
		}
	})
	global := []string{vrf.GlobalVRFName}
	check := func(step string, wantAllow bool, want []string) {
		t.Helper()
		got, allow := m.ImportTargetsForEVPNL3([]string{"65000:100", "65000:10"}, "")
		if allow != wantAllow || !slices.Equal(targetNames(got), want) {
			t.Errorf("%s: RT5 targets %v (default-allow %v), want %v (%v)", step, targetNames(got), allow, want, wantAllow)
		}
	}
	check("no binding", true, global)
	if _, err := m.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(evpnBinding("evi100", "65000:100")); err != nil {
		t.Fatal(err)
	}
	check("an L2-only EVI bound", true, global)
	if _, err := m.VRF().SetDevice("tenant", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(evpnBinding("tenant", "65000:10")); err != nil {
		t.Fatal(err)
	}
	check("an L3 VRF bound", false, []string{"evi100", "tenant"})
	if err := m.Unbind("tenant"); err != nil {
		t.Fatal(err)
	}
	check("the L3 VRF unbound", true, global)
	evi := "evi100" + ImportFilterBridgeOnly + "=65000:100"
	want := []string{"import:" + evi + ImportFilterEVPNL3DefaultAllow,
		"import:" + evi + ",tenant=65000:10", "import:" + evi + ImportFilterEVPNL3DefaultAllow}
	if !slices.Equal(keys, want) {
		t.Errorf("EVPN import filter keys after each change %q, want %q", keys, want)
	}
}

// The default follows the VRFs' facets, not only the bindings: a bound VRF
// that becomes bridge-only stops counting, and one that gets a device again
// counts.
func TestImportTargetsForEVPNL3_DefaultFollowsVRFFacets(t *testing.T) {
	m := NewManager()
	if err := m.Bind(evpnBinding("evi100", "65000:100")); err != nil {
		t.Fatal(err)
	}
	if _, allow := m.ImportTargetsForEVPNL3(nil, ""); allow {
		t.Error("bound VRF without a facet: default-allow, want it ended (the VRF may route)")
	}
	if _, err := m.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100}); err != nil {
		t.Fatal(err)
	}
	if _, allow := m.ImportTargetsForEVPNL3(nil, ""); !allow {
		t.Error("the VRF is bridge-only now: default ended, want default-allow")
	}
	if _, err := m.VRF().SetDevice("evi100", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if _, allow := m.ImportTargetsForEVPNL3(nil, ""); allow {
		t.Error("the VRF has a device now: default-allow, want it ended")
	}
}

// In a symmetric IRB setup whose L3 VRF has only vpnv4 / vpnv6 RTs, the L3
// VRF imports host routes, so the default is over: a host route goes to
// it, and an RT5 none of whose RTs a VRF imports as an EVPN RT goes nowhere.
func TestImportTargetsForEVPNL3_IRBL3VRFEndsDefault(t *testing.T) {
	m := irbPE(t, Binding{RD: "65000:10", ImportRTs: []string{"65000:10"}, ExportRTs: []string{"65000:10"}})
	if got, allow := m.ImportTargetsForEVPNL3([]string{"65000:100", "65000:10"}, bgp.FamilyVPNv4); allow || !slices.Equal(targetNames(got), []string{"evi100", "tenant"}) {
		t.Errorf("host route: targets %v (default-allow %v), want [evi100 tenant]", targetNames(got), allow)
	}
	if got, allow := m.ImportTargetsForEVPNL3([]string{"65000:10"}, ""); allow || len(got) != 0 {
		t.Errorf("RT5: targets %v (default-allow %v), want none", targetNames(got), allow)
	}
}

// A change of VRF facets that moves the EVPN L3 default reaches the import
// filter hook through VRFFacetsChanged; one that changes nothing does not.
func TestVRFFacetsChanged_ReportsEVPNKeyChanges(t *testing.T) {
	m := NewManager()
	var changes []ImportFilterChange
	m.SetImportFilterHook(func(cs []ImportFilterChange) { changes = append(changes, cs...) })
	if _, err := m.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(evpnBinding("evi100", "65000:100")); err != nil {
		t.Fatal(err)
	}
	changes = nil
	m.VRFFacetsChanged()
	if len(changes) != 0 {
		t.Fatalf("no facet change: reported %+v", changes)
	}
	if _, err := m.VRF().SetDevice("evi100", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	m.VRFFacetsChanged()
	if len(changes) != 1 || changes[0].Family != bgp.FamilyEVPN ||
		!strings.HasSuffix(changes[0].Before, ImportFilterEVPNL3DefaultAllow) || strings.HasSuffix(changes[0].After, ImportFilterEVPNL3DefaultAllow) {
		t.Fatalf("evi100 got a device: reported %+v, want the end of the EVPN L3 default", changes)
	}
}

// A Bind reports from the EVPN key last reported, so a facet change that was
// not reported yet is reported with it rather than lost.
func TestImportFilterHook_BindReportsAnUnreportedFacetChange(t *testing.T) {
	m := NewManager()
	var changes []ImportFilterChange
	m.SetImportFilterHook(func(cs []ImportFilterChange) { changes = append(changes, cs...) })
	for i, name := range []string{"evi100", "evi200"} {
		if _, err := m.VRF().SetBridge(name, vrf.Bridge{Name: "br" + name, BdID: uint16(100 + i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Bind(evpnBinding("evi100", "65000:100")); err != nil {
		t.Fatal(err)
	}
	// evi100 gets an AC, so it routes; nobody calls VRFFacetsChanged.
	if _, err := m.VRF().AddAC("evi100", vrf.AC{Interface: "eth0"}); err != nil {
		t.Fatal(err)
	}
	changes = nil
	if err := m.Bind(evpnBinding("evi200", "65000:200")); err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || !strings.HasSuffix(changes[0].Before, ImportFilterEVPNL3DefaultAllow) || strings.HasSuffix(changes[0].After, ImportFilterEVPNL3DefaultAllow) {
		t.Fatalf("reported %+v, want one change that ends the EVPN L3 default", changes)
	}
}

// The hook is installed after the bindings at a start: the first facet
// change after it, a bind of a family other than EVPN or L3VPN before it, and
// a second EVPN-bound VRF that stops being bridge-only while the default is
// already over are all reported.
func TestVRFFacetsChanged_ReportsAfterStartAndOtherBindsAndBridgeOnlyFlips(t *testing.T) {
	m := irbPE(t, Binding{RD: "65000:10", ImportRTs: []string{"65000:10"}})
	m.VRF().RemoveIRB("evi100")
	if _, err := m.VRF().AddAC("evi100", vrf.AC{Interface: "eth0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VRF().SetBridge("evi200", vrf.Bridge{Name: "br200", BdID: 200}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(evpnBinding("evi200", "65000:200")); err != nil {
		t.Fatal(err)
	}
	var changes []ImportFilterChange
	m.SetImportFilterHook(func(cs []ImportFilterChange) {
		for _, c := range cs {
			if c.Family == bgp.FamilyEVPN {
				changes = append(changes, c)
			}
		}
	})
	expect := func(step string) {
		t.Helper()
		if len(changes) != 1 {
			t.Errorf("%s: %d EVPN changes reported (%+v), want 1", step, len(changes), changes)
		}
		changes = nil
	}
	if _, err := m.VRF().SetIRB("evi100", vrf.IRB{L3VRF: "tenant", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24"}); err != nil {
		t.Fatal(err)
	}
	m.VRFFacetsChanged()
	expect("first IRB attach after the hook is installed")

	if err := m.Bind(Binding{VRFName: "mup", Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: []RouteTarget{{RT: "65000:7", Direction: DirectionImport}}},
	}}); err != nil {
		t.Fatal(err)
	}
	m.VRF().RemoveIRB("evi100")
	m.VRFFacetsChanged()
	expect("IRB detach after a MUP-only bind")

	if _, err := m.VRF().AddAC("evi200", vrf.AC{Interface: "eth1"}); err != nil {
		t.Fatal(err)
	}
	m.VRFFacetsChanged()
	expect("first AC of the bridge-only evi200 while the default is over")
}
