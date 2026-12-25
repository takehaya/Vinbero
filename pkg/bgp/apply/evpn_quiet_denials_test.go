package apply

import (
	"fmt"
	"net/netip"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// A loc-rib replay delivers every per-EVI RT1, RT2 and RT3 of the EVIs a route
// reflector carries for others. Those no bridge domain imports are counted in
// one line, as VPN routes no VRF imports are, and warned about one by one only
// on live delivery.
func TestQuietVPNDenials_SummarizesEVPNRoutesNoBridgeDomainImports(t *testing.T) {
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	core, logs := observer.New(zapcore.InfoLevel)
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.New(core))
	src := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	foreign := []bgp.RouteEvent{
		{Family: bgp.FamilyEVPN, Source: src, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:7", RTs: []string{"65000:700"},
			MAC: "02:00:00:00:07:01", SRv6SID: "fd00:7::1", NextHop: "fd00::7",
		}},
		{Family: bgp.FamilyEVPN, Source: src, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:7", RTs: []string{"65000:700"},
			MAC: "02:00:00:00:07:02", IPAddr: "10.7.0.2", SRv6SID: "fd00:7::1", NextHop: "fd00::7",
		}},
		{Family: bgp.FamilyEVPN, Source: src, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:7", RTs: []string{"65000:700"},
			ESI: [10]byte{0x00, 0x07, 0, 0, 0, 0, 0, 0, 0, 0x01}, SRv6SID: "fd00:7::3", NextHop: "fd00::7",
		}},
		{Family: bgp.FamilyEVPN, Source: src, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:7", RTs: []string{"65000:700"},
			IPAddr: "fd00::7", SRv6SID: "fd00:7::2", NextHop: "fd00::7",
		}},
	}
	err := a.QuietVPNDenials(func() error {
		for _, ev := range foreign {
			a.Apply(ev)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("QuietVPNDenials: %v", err)
	}
	if n := logs.FilterLevelExact(zapcore.WarnLevel).Len(); n != 0 {
		t.Fatalf("replay warned %d times for routes no bridge domain imports, want 0: %v", n, logs.All())
	}
	sum := logs.FilterMessage("EVPN loc-rib replay dropped routes no bridge domain imports").All()
	if len(sum) != 1 || fmt.Sprint(sum[0].ContextMap()["routes"]) != "4" {
		t.Fatalf("summary lines = %v, want one with routes=4", sum)
	}

	// Live delivery still warns for each.
	a.Apply(foreign[0])
	if n := logs.FilterLevelExact(zapcore.WarnLevel).Len(); n != 1 {
		t.Fatalf("live delivery warned %d times, want 1", n)
	}
}
