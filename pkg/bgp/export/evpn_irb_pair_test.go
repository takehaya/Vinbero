package export

import (
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// irbPairPE is one PE of a symmetric IRB pair: bridge domain evi100 (EVPN
// RT 65000:100) routing into the L3 VRF tenant, bound as l3.
func irbPairPE(t *testing.T, l3 vrfbgp.Binding) *vrfbgp.Manager {
	t.Helper()
	m := vrfbgp.NewManager()
	if _, err := m.VRF().SetDevice("tenant", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VRF().SetIRB("evi100", vrf.IRB{L3VRF: "tenant", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(vrfbgp.Binding{VRFName: "evi100", RD: "65000:100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	l3.VRFName, l3.DefaultLocator = "tenant", "LOC1"
	if err := m.Bind(l3); err != nil {
		t.Fatal(err)
	}
	return m
}

// Two PEs bound alike: the route targets PE1 puts on the Dual-TLV RT2 of a
// host behind its IRB (the bridge domain's EVPN export RTs and those
// resolveIRBL3ExportRTs gives) place the host route in PE2's L3 VRF, for an
// IPv4 and an IPv6 host, whichever families the L3 VRF is bound with.
func TestIRBHostRouteRTs_ExportingPEReachesImportingPE(t *testing.T) {
	both := vrfbgp.DirectionBoth
	cases := []struct {
		name string
		l3   vrfbgp.Binding
	}{
		{"flat import and export RTs", vrfbgp.Binding{RD: "65000:10", ImportRTs: []string{"65000:10"}, ExportRTs: []string{"65000:10"}}},
		{"vpnv4 and vpnv6 RTs apart", vrfbgp.Binding{RD: "65000:10", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:14", Direction: both}}},
			bgp.FamilyVPNv6: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:16", Direction: both}}},
		}}},
		{"evpn RT beside vpnv4", vrfbgp.Binding{RD: "65000:10", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:10", Direction: both}}},
			bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:30", Direction: both}}},
		}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pe1, pe2 := irbPairPE(t, tc.l3), irbPairPE(t, tc.l3)
			tenant, _ := pe1.Get("tenant")
			evi, _ := pe1.Get("evi100")
			l3RTs := resolveIRBL3ExportRTs(tenant)
			if len(l3RTs) == 0 {
				t.Fatal("PE1 exports no L3 route target, so it sends no Dual-TLV RT2")
			}
			wire := append(evi.ExportRTsForFamily(bgp.FamilyEVPN), l3RTs...)
			for _, fam := range []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6} {
				targets, _ := pe2.ImportTargetsForEVPNL3(wire, fam)
				var routed []string
				for _, tg := range targets {
					if !pe2.VRF().IsBridgeOnly(tg.Name) {
						routed = append(routed, tg.Name)
					}
				}
				if !slices.Equal(routed, []string{"tenant"}) {
					t.Errorf("RT2 with RTs %v, %s host: PE2 routes it in %v, want [tenant]", wire, fam, routed)
				}
			}
		})
	}
}
