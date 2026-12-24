package apply

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

// evpnScalePEs is the number of remote PEs with a MAC in each bridge domain
// of the scale benchmarks.
const evpnScalePEs = 10

// evpnScaleApplier is an applier with bds bridge domains (1..bds, each the
// bridge of its own VRF importing RT 65000:<bd>) and one MAC of each of
// evpnScalePEs remote PEs in each, so every PE holds a unicast peer there.
func evpnScaleApplier(b *testing.B, bds int) *Applier {
	b.Helper()
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xFFFF,
	}); err != nil {
		b.Fatalf("locator Add: %v", err)
	}
	vm := vrfbgp.NewManager()
	for bd := 1; bd <= bds; bd++ {
		name := fmt.Sprintf("evi-%d", bd)
		if _, err := vm.VRF().SetBridge(name, vrf.Bridge{Name: fmt.Sprintf("br%d", bd), BdID: uint16(bd), Ifindex: uint32(1000 + bd)}); err != nil {
			b.Fatalf("SetBridge: %v", err)
		}
		if err := vm.Bind(vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: evpnScaleRT(bd), Direction: vrfbgp.DirectionImport}}},
		}}); err != nil {
			b.Fatalf("Bind: %v", err)
		}
	}
	a := NewApplier(newFakeHeadend(), locs, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for bd := 1; bd <= bds; bd++ {
		for pe := 1; pe <= evpnScalePEs; pe++ {
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: evpnScaleRT2(bd, pe, 0)})
		}
	}
	return a
}

func evpnScaleRT(bd int) string { return fmt.Sprintf("65000:%d", bd) }

// evpnScaleRT2 is RT2 number n of PE pe in bridge domain bd.
func evpnScaleRT2(bd, pe, n int) *bgp.EVPNRoute {
	return &bgp.EVPNRoute{
		Type:      bgp.EVPNRouteTypeMACIP,
		RD:        fmt.Sprintf("10.0.%d.%d:%d", pe/256, pe%256, bd),
		RTs:       []string{evpnScaleRT(bd)},
		MAC:       fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", pe, bd>>8, bd&0xff, n>>8, n&0xff),
		SRv6SID:   fmt.Sprintf("fd00:%x:%x:d2::", 0x100+pe, bd),
		RemoteSrc: fmt.Sprintf("fd00:%x::", 0x100+pe),
	}
}

// BenchmarkEVPNRT2AddWithdraw is one RT2 of a PE that already has a peer in
// its bridge domain, advertised and withdrawn, as the number of bridge
// domains grows.
func BenchmarkEVPNRT2AddWithdraw(b *testing.B) {
	for _, bds := range []int{100, 1000, 4000} {
		b.Run(fmt.Sprintf("bds=%d", bds), func(b *testing.B) {
			a := evpnScaleApplier(b, bds)
			r := evpnScaleRT2(bds/2, evpnScalePEs/2, 1)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r})
			}
		})
	}
}

// BenchmarkEVPNTrackedPassIdle is a tracked pass with nothing to do, as the
// number of bridge domains grows.
func BenchmarkEVPNTrackedPassIdle(b *testing.B) {
	for _, bds := range []int{100, 1000, 4000} {
		b.Run(fmt.Sprintf("bds=%d", bds), func(b *testing.B) {
			a := evpnScaleApplier(b, bds)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := a.ReconcileTracked(); err != nil {
					b.Fatalf("ReconcileTracked: %v", err)
				}
			}
		})
	}
}
