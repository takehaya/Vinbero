package apply

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func evpnRT5Event(prefix, rd, sid, nh string, rts []string, withdraw bool) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family:     bgp.FamilyEVPN,
		IsWithdraw: withdraw,
		Source:     bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeIPPrefix,
			RD:        rd,
			RTs:       rts,
			Prefix:    prefix,
			L3SRv6SID: sid,
			NextHop:   nh,
		},
	}
}

func TestApplier_EVPNRT5_SharedPrefixECMPAndWithdrawIsolation(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-blue",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, ok := vm.VRF().IDForName("vrf-blue")
	if !ok || vrfID == 0 {
		t.Fatalf("vrf-blue ID = %d (ok=%v)", vrfID, ok)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	const pfx = "10.10.0.0/24"
	// Install EVPN RT5 (with uSID structure -> H.Encaps.Red).
	rt5 := evpnRT5Event(pfx, "65000:1", "fd00:1:1:10::", "fd00::1", []string{"65000:200"}, false)
	rt5.EVPN.L3SIDStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	a.Apply(rt5)

	key := fmt.Sprintf("vrf %d %s", vrfID, pfx)
	tr := fh.v4created[key]
	if tr == nil {
		t.Fatalf("RT5 trigger not installed in vrf %d", vrfID)
	}
	if tr.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED) {
		t.Errorf("RT5 uSID mode = %d, want H_ENCAPS_RED", tr.Mode)
	}

	// Install VPNv4 for the SAME prefix, SAME RD, SAME peer -> distinct origin -> 2-path ECMP.
	vpn := bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		Source: rt5.Source,
		VPN: &bgp.VPNRoute{
			Family:  bgp.FamilyVPNv4,
			Prefix:  pfx,
			RD:      "65000:1",
			RTs:     []string{"65000:200"},
			SRv6SID: "fd00:2:2:20::",
			NextHop: "fd00::2",
		},
	}
	a.Apply(vpn)
	tr = fh.v4created[key]
	if g := fh.ecmpGroups[tr.GroupId]; len(g) != 2 {
		t.Fatalf("ECMP group len = %d, want 2 (RT5 + VPNv4)", len(g))
	}

	// Withdraw VPNv4 -> RT5 path survives intact.
	vpnWd := vpn
	vpnWd.IsWithdraw = true
	a.Apply(vpnWd)
	tr = fh.v4created[key]
	if tr == nil {
		t.Fatal("trigger deleted when only VPNv4 was withdrawn")
	}
	if g := fh.ecmpGroups[tr.GroupId]; len(g) != 1 || netip.AddrFrom16(g[0].Entry.DstAddr) != netip.MustParseAddr("fd00:1:1:10::") {
		t.Fatalf("surviving group = %+v, want only RT5 SID fd00:1:1:10::", g)
	}

	// Withdraw RT5 -> trigger & group retired.
	rt5Wd := rt5
	rt5Wd.IsWithdraw = true
	a.Apply(rt5Wd)
	if fh.v4created[key] != nil {
		t.Fatal("trigger survived after both VPNv4 and RT5 were withdrawn")
	}
}

func TestApplier_EVPNRT5_GWIPOverlayIndexResolution(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, _ := vm.VRF().IDForName("evi-100")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	// RT5 with GW-IP 10.0.0.1 and NO direct SID arrives before RT2 -> pending, not installed.
	rt5 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type:     bgp.EVPNRouteTypeIPPrefix,
			RD:       "65000:100",
			RTs:      []string{"65000:100"},
			Prefix:   "10.88.0.0/24",
			GWIPAddr: "10.0.0.1",
			NextHop:  "fd00::1",
		},
	}
	a.Apply(rt5)
	key := fmt.Sprintf("vrf %d 10.88.0.0/24", vrfID)
	if fh.v4created[key] != nil {
		t.Fatal("GW-IP RT5 installed before matching RT2 arrived")
	}

	// RT2 with mismatched RT must NOT resolve tenant's pending RT5.
	rt2WrongRT := bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: rt5.Source,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeMACIP,
			RD:        "65000:999",
			RTs:       []string{"65000:999"},
			MAC:       "02:00:00:00:00:99",
			IPAddr:    "10.0.0.1",
			L3SRv6SID: "fd00:9:9:99::",
			NextHop:   "fd00::9",
		},
	}
	a.Apply(rt2WrongRT)
	if fh.v4created[key] != nil {
		t.Fatal("cross-tenant RT2 resolved pending RT5")
	}

	// Matching RT2 arrives -> RT5 resolves and installs!
	rt2Match := bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: rt5.Source,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeMACIP,
			RD:        "65000:100",
			RTs:       []string{"65000:100"},
			MAC:       "02:00:00:00:00:01",
			IPAddr:    "10.0.0.1",
			SRv6SID:   "fd00:1:1:d2::",
			L3SRv6SID: "fd00:1:1:d4::",
			NextHop:   "fd00::1",
		},
	}
	a.Apply(rt2Match)
	tr := fh.v4created[key]
	if tr == nil || netip.AddrFrom16(tr.DstAddr) != netip.MustParseAddr("fd00:1:1:d4::") {
		t.Fatalf("GW-IP RT5 did not resolve via matching RT2: trigger=%+v", tr)
	}

	// Withdraw RT2 -> RT5 is removed from headend map (remains pending).
	rt2Wd := rt2Match
	rt2Wd.IsWithdraw = true
	a.Apply(rt2Wd)
	if fh.v4created[key] != nil {
		t.Fatal("GW-IP RT5 survived after its backing RT2 was withdrawn")
	}
	if len(a.rt5GW.pending) != 1 {
		t.Fatalf("pending count = %d, want 1", len(a.rt5GW.pending))
	}

	// Withdraw RT5 -> pending entry cleaned up.
	rt5Wd := rt5
	rt5Wd.IsWithdraw = true
	a.Apply(rt5Wd)
	if len(a.rt5GW.pending) != 0 {
		t.Fatalf("pending count = %d after RT5 withdraw, want 0", len(a.rt5GW.pending))
	}
}

func TestApplier_EVPNRT5_GWIPPendingBoundedAt4096(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for i := range maxRT5PendingGW + 10 {
		pfx := fmt.Sprintf("10.%d.%d.0/24", (i>>8)&0xff, i&0xff)
		a.Apply(bgp.RouteEvent{
			Family: bgp.FamilyEVPN,
			Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
			EVPN: &bgp.EVPNRoute{
				Type:     bgp.EVPNRouteTypeIPPrefix,
				RD:       "65000:1",
				Prefix:   pfx,
				GWIPAddr: "10.255.255.1",
				NextHop:  "fd00::1",
			},
		})
	}
	if got := len(a.rt5GW.pending); got != maxRT5PendingGW {
		t.Fatalf("pending len = %d, want bounded at %d", got, maxRT5PendingGW)
	}
}

func TestApplier_EVPNRT5_ConcurrentApplyAndReplayNoLockNesting(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-1", vrf.Bridge{Name: "br1", BdID: 1, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:1", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	rt2 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", RTs: []string{"65000:1"},
			MAC: "02:00:00:00:00:01", IPAddr: "10.0.0.1", SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		},
	}
	rt5 := evpnRT5Event("10.1.0.0/24", "65000:1", "fd00:1:1:10::", "fd00::1", []string{"65000:1"}, false)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 100 {
			a.Apply(rt2)
			a.Apply(rt5)
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			_ = a.ReplayEVPN(func(h bgp.RouteHandler) error {
				h(rt2)
				h(rt5)
				return nil
			})
		}
	}()
	wg.Wait()
}

func BenchmarkApplyEVPNRT5_1000Prefixes(b *testing.B) {
	events := make([]bgp.RouteEvent, 1000)
	for i := range events {
		pfx := fmt.Sprintf("10.%d.%d.0/24", (i>>8)&0xff, i&0xff)
		events[i] = evpnRT5Event(pfx, "65000:1", "fd00:1:1:10::", "fd00::1", []string{"65000:200"}, false)
	}

	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		b.Fatalf("add locator: %v", err)
	}

	b.ResetTimer()
	for range b.N {
		fh := newFakeHeadend()
		vm := vrfbgp.NewManager()
		if err := vm.Bind(vrfbgp.Binding{
			VRFName: "vrf-bench",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
			},
		}); err != nil {
			b.Fatalf("Bind: %v", err)
		}
		a := NewApplier(fh, locs, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
		for _, ev := range events {
			a.Apply(ev)
		}
		if len(fh.v4created) != 1000 {
			b.Fatalf("installed = %d, want 1000", len(fh.v4created))
		}
	}
}
