package vrfbgp

import (
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// benchImportManager has n bindings, each the bridge VRF evi-<i> importing
// EVPN RT 65000:<i> and the L3VPN VRF l3-<i> importing VPNv4 RT 65001:<i>
// with RD 10.0.0.1:<i>, as a PE with n bridge domains and n tenants has.
func benchImportManager(b *testing.B, n int) *Manager {
	b.Helper()
	m := NewManager()
	for i := 1; i <= n; i++ {
		evi := fmt.Sprintf("evi-%d", i)
		if _, err := m.VRF().SetBridge(evi, vrf.Bridge{Name: fmt.Sprintf("br%d", i), BdID: uint16(i), Ifindex: uint32(1000 + i)}); err != nil {
			b.Fatalf("SetBridge: %v", err)
		}
		if err := m.Bind(Binding{VRFName: evi, Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []RouteTarget{{RT: fmt.Sprintf("65000:%d", i), Direction: DirectionImport}}},
		}}); err != nil {
			b.Fatalf("Bind: %v", err)
		}
		if err := m.Bind(Binding{VRFName: fmt.Sprintf("l3-%d", i), RD: fmt.Sprintf("10.0.0.1:%d", i), Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{{RT: fmt.Sprintf("65001:%d", i), Direction: DirectionBoth}}},
		}}); err != nil {
			b.Fatalf("Bind: %v", err)
		}
	}
	return m
}

var benchImportSizes = []int{1, 100, 1000, 4000}

// BenchmarkMatchImportForFamily is one received route's lookup, as the number
// of bindings grows: an EVPN RT2's bridge domain, a VPN route's VRFs and a
// MUP route's binding by RD.
func BenchmarkMatchImportForFamily(b *testing.B) {
	for _, n := range benchImportSizes {
		m := benchImportManager(b, n)
		evpnRTs := []string{fmt.Sprintf("65000:%d", n/2+1)}
		vpnRTs := []string{fmt.Sprintf("65001:%d", n/2+1)}
		rd := fmt.Sprintf("10.0.0.1:%d", n/2+1)
		b.Run(fmt.Sprintf("evpn/bindings=%d", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, _, ok := m.MatchImportForFamily(evpnRTs, bgp.FamilyEVPN); !ok {
					b.Fatal("no match")
				}
			}
		})
		b.Run(fmt.Sprintf("vpnv4-targets/bindings=%d", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if t, _ := m.ImportTargetsForFamily(vpnRTs, bgp.FamilyVPNv4); len(t) != 1 {
					b.Fatal("no target")
				}
			}
		})
		b.Run(fmt.Sprintf("rd/bindings=%d", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, ok := m.BindingByRD(rd); !ok {
					b.Fatal("no binding")
				}
			}
		})
	}
}
