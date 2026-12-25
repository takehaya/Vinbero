package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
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
	// A device makes evi-100 a VRF that routes: a bridge-only VRF takes no RT5.
	if _, err := vm.VRF().SetDevice("evi-100", vrf.Device{TableID: 100}); err != nil {
		t.Fatalf("SetDevice: %v", err)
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

	// L2-only RT2 (no L3SRv6SID) must NOT resolve an L3 RT5 GW-IP route.
	a.Apply(rt5)
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: rt5.Source,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
			MAC: "02:00:00:00:00:02", IPAddr: "10.0.0.1", SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		},
	})
	if fh.v4created[key] != nil {
		t.Fatal("L2-only RT2 (SRv6SID without L3SRv6SID) must not resolve L3 RT5 GW-IP")
	}
	a.Apply(rt5Wd)
}

func TestApplier_EVPNRT5_DistinctEthernetTagsAndDualStackMultiPeerRT2(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-tag",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:300", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, _ := vm.VRF().IDForName("vrf-tag")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	// Two RT5 routes with same peer, RD, prefix, distinct EthernetTag -> distinct ECMP paths.
	r1 := evpnRT5Event("10.30.0.0/24", "65000:300", "fd00:1:1:31::", "fd00::1", []string{"65000:300"}, false)
	r1.EVPN.EthernetTag = 10
	r2 := evpnRT5Event("10.30.0.0/24", "65000:300", "fd00:1:1:32::", "fd00::2", []string{"65000:300"}, false)
	r2.EVPN.EthernetTag = 20
	a.Apply(r1)
	a.Apply(r2)
	k := fmt.Sprintf("vrf %d 10.30.0.0/24", vrfID)
	tr := fh.v4created[k]
	if tr == nil || len(fh.ecmpGroups[tr.GroupId]) != 2 {
		t.Fatalf("distinct EthernetTag RT5 paths = %+v, want 2-path ECMP", fh.ecmpGroups[tr.GroupId])
	}
	r1Wd := r1
	r1Wd.IsWithdraw = true
	a.Apply(r1Wd)
	tr = fh.v4created[k]
	if tr == nil || len(fh.ecmpGroups[tr.GroupId]) != 1 || netip.AddrFrom16(fh.ecmpGroups[tr.GroupId][0].Entry.DstAddr) != netip.MustParseAddr("fd00:1:1:32::") {
		t.Fatalf("after withdrawing etag=10, etag=20 must survive: %+v", tr)
	}

	// Dual-stack IPv4 + IPv6 RT2 for same MAC and multi-peer partial withdraw.
	peer1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	peer2 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: peer1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:300", RTs: []string{"65000:300"},
			Prefix: "10.31.0.0/24", GWIPAddr: "10.0.0.10", NextHop: "fd00::1",
		},
	})
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: peer1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:300", RTs: []string{"65000:300"},
			Prefix: "2001:db8:31::/48", GWIPAddr: "2001:db8::10", NextHop: "fd00::1",
		},
	})
	rt2v4p1 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: peer1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:300", RTs: []string{"65000:300"},
			MAC: "02:00:00:00:00:10", IPAddr: "10.0.0.10", L3SRv6SID: "fd00:1:1:40::", NextHop: "fd00::1",
		},
	}
	rt2v4p2 := rt2v4p1
	rt2v4p2.Source = peer2
	rt2v6p1 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: peer1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:300", RTs: []string{"65000:300"},
			MAC: "02:00:00:00:00:10", IPAddr: "2001:db8::10", L3SRv6SID: "fd00:1:1:60::", NextHop: "fd00::1",
		},
	}
	a.Apply(rt2v4p1)
	a.Apply(rt2v4p2)
	a.Apply(rt2v6p1)
	if fh.v4created[fmt.Sprintf("vrf %d 10.31.0.0/24", vrfID)] == nil {
		t.Fatal("IPv4 RT5 lost after IPv6 RT2 with same MAC arrived")
	}
	if fh.v6created[fmt.Sprintf("vrf %d 2001:db8:31::/48", vrfID)] == nil {
		t.Fatal("IPv6 RT5 not resolved via IPv6 RT2")
	}
	// Withdrawing peer1's IPv4 RT2 leaves peer2's IPv4 RT2 active.
	rt2v4p1Wd := rt2v4p1
	rt2v4p1Wd.IsWithdraw = true
	a.Apply(rt2v4p1Wd)
	if fh.v4created[fmt.Sprintf("vrf %d 10.31.0.0/24", vrfID)] == nil {
		t.Fatal("IPv4 RT5 lost while peer2's RT2 still advertises GW IP")
	}
}

func TestApplier_EVPNRT5_GWIPPerVRFIsolationAndTargetNextHop(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "blue",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:10", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind blue: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "red",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:20", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind red: %v", err)
	}
	blueID, _ := vm.VRF().IDForName("blue")
	redID, _ := vm.VRF().IDForName("red")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	// RT5 carries both RTs (blue + red) with GW IP 10.0.0.1 and color 100.
	// Its own NextHop is fd00::1, while the resolving RT2 comes from fd00::2.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:100",
			RTs: []string{"65000:10", "65000:20"}, Prefix: "10.60.0.0/24",
			GWIPAddr: "10.0.0.1", NextHop: "fd00::1", Color: 100,
		},
	})
	// Only red's RT2 (65000:20) arrives first with a lexically lower SID.
	// blue must NOT resolve using red's RT2 SID.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:20", RTs: []string{"65000:20"},
			MAC: "02:00:00:00:00:20", IPAddr: "10.0.0.1",
			L3SRv6SID: "fd00:1:1:10::", NextHop: "fd00::2",
		},
	})
	if fh.v4created[fmt.Sprintf("vrf %d 10.60.0.0/24", blueID)] != nil {
		t.Fatal("blue VRF resolved RT5 GW using red's RT2 SID")
	}
	redKey := fmt.Sprintf("vrf %d 10.60.0.0/24", redID)
	if fh.v4created[redKey] == nil {
		t.Fatal("red VRF should have resolved RT5 GW using red's RT2")
	}
	// Verify resolved path's nextHop and SR Policy steering endpoint point to
	// target.nextHop (fd00::2), not the RT5 originator (fd00::1).
	a.vpnMu.Lock()
	redDest := a.vpnGroups.dests[vpnDestKey{vrf: redID, family: bgp.FamilyVPNv4, prefix: "10.60.0.0/24"}]
	if redDest == nil || len(redDest.paths) != 1 {
		a.vpnMu.Unlock()
		t.Fatalf("unexpected redDest: %+v", redDest)
	}
	for _, p := range redDest.paths {
		if p.nh != "fd00::2" {
			a.vpnMu.Unlock()
			t.Fatalf("resolved path nh = %q, want fd00::2 (RT2 nextHop)", p.nh)
		}
		if p.steer == nil || p.steer.endpoint != netip.MustParseAddr("fd00::2") || p.steer.color != 100 {
			a.vpnMu.Unlock()
			t.Fatalf("resolved path steer = %+v, want color=100 endpoint=fd00::2", p.steer)
		}
	}
	a.vpnMu.Unlock()

	// Now blue's RT2 arrives with its own SID -> blue resolves to its own SID.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.3")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:10", RTs: []string{"65000:10"},
			MAC: "02:00:00:00:00:10", IPAddr: "10.0.0.1",
			L3SRv6SID: "fd00:1:1:90::", NextHop: "fd00::3",
		},
	})
	blueKey := fmt.Sprintf("vrf %d 10.60.0.0/24", blueID)
	if fh.v4created[blueKey] == nil {
		t.Fatal("blue VRF should resolve once blue's RT2 arrives")
	}
	if got := fh.v4created[blueKey].Segments[0]; got != netip.MustParseAddr("fd00:1:1:90::").As16() {
		t.Fatalf("blue VRF got wrong SID %v, want fd00:1:1:90::", netip.AddrFrom16(got))
	}
}

func TestApplier_EVPNRT5_MACOnlyRT2WithdrawPreservesMACIPGW(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "tenant-macip",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:400", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, _ := vm.VRF().IDForName("tenant-macip")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	src := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}

	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:400", RTs: []string{"65000:400"},
			Prefix: "10.70.0.0/24", GWIPAddr: "10.0.0.70", NextHop: "fd00::1",
		},
	})
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:400", RTs: []string{"65000:400"},
			MAC: "02:00:00:00:00:70", IPAddr: "10.0.0.70", L3SRv6SID: "fd00:1:1:70::", NextHop: "fd00::1",
		},
	})
	key := fmt.Sprintf("vrf %d 10.70.0.0/24", vrfID)
	if fh.v4created[key] == nil {
		t.Fatal("RT5 GW route was not installed")
	}
	// Withdraw a MAC-only RT2 (IPAddr == "") with the same RD/ETag/MAC/Source.
	// Per RFC 7432 §7.2 this is a distinct NLRI and must NOT drop the MAC+IP GW.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src, IsWithdraw: true,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:400",
			MAC: "02:00:00:00:00:70", IPAddr: "",
		},
	})
	if fh.v4created[key] == nil {
		t.Fatal("MAC-only RT2 withdraw erroneously removed active MAC+IP GW-resolved RT5")
	}
}

func TestApplier_EVPNRT5_ReplaySerializedAgainstConcurrentWithdraw(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "tenant-replay",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:500", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, _ := vm.VRF().IDForName("tenant-replay")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	adv := evpnRT5Event("10.80.0.0/24", "65000:500", "fd00:1:1:80::", "fd00::1", []string{"65000:500"}, false)
	wd := evpnRT5Event("10.80.0.0/24", "65000:500", "", "", nil, true)

	inSnapshot := make(chan struct{})
	wdDone := make(chan struct{})
	go func() {
		<-inSnapshot
		a.Apply(wd)
		close(wdDone)
	}()

	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
		h(adv)
		close(inSnapshot)
		return nil
	}); err != nil {
		t.Fatalf("ReplayEVPN: %v", err)
	}
	<-wdDone

	if fh.v4created[fmt.Sprintf("vrf %d 10.80.0.0/24", vrfID)] != nil {
		t.Fatal("stale RT5 snapshot survived concurrent live withdraw")
	}
}

func TestApplier_EVPNRT5_GWIPDisjointRTsSameVRF(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "multi-rt",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: "65000:10", Direction: vrfbgp.DirectionImport},
				{RT: "65000:20", Direction: vrfbgp.DirectionImport},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, _ := vm.VRF().IDForName("multi-rt")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	src := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}

	// RT5 carries 65000:10, RT2 carries 65000:20; both are imported by multi-rt.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:10", RTs: []string{"65000:10"},
			Prefix: "10.90.0.0/24", GWIPAddr: "10.0.0.90", NextHop: "fd00::1",
		},
	})
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:20", RTs: []string{"65000:20"},
			MAC: "02:00:00:00:00:90", IPAddr: "10.0.0.90", L3SRv6SID: "fd00:1:1:90::", NextHop: "fd00::2",
		},
	})
	key := fmt.Sprintf("vrf %d 10.90.0.0/24", vrfID)
	if fh.v4created[key] == nil {
		t.Fatal("RT5 GW route did not resolve when RT5 and RT2 had disjoint RTs imported into the same VRF")
	}

	// RFC 9136 §3.2/§4.4: non-zero GW IP takes precedence over RT5 L3SRv6SID
	// and must wait for recursive RT2 resolution instead of installing RT5 SID.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:10", RTs: []string{"65000:10"},
			Prefix: "10.91.0.0/24", GWIPAddr: "10.0.0.91", L3SRv6SID: "fd00:1:1:91::", NextHop: "fd00::1",
		},
	})
	if fh.v4created[fmt.Sprintf("vrf %d 10.91.0.0/24", vrfID)] != nil {
		t.Fatal("RT5 with non-zero GW IP and L3SRv6SID must not install directly without resolving GW IP via RT2")
	}

	// Deterministic tie-breaking across same-SID RT2 candidates with different nextHop/reduced.
	if !rt5GWTargetBetter(
		rt5GWTarget{sid: "fd00:1::1", nextHop: "fd00::1", reduced: false},
		rt5GWTarget{sid: "fd00:1::1", nextHop: "fd00::2", reduced: true},
	) {
		t.Fatal("expected lower nextHop to win when SID is equal")
	}
	if !rt5GWTargetBetter(
		rt5GWTarget{sid: "fd00:1::1", nextHop: "fd00::1", reduced: true},
		rt5GWTarget{sid: "fd00:1::1", nextHop: "fd00::1", reduced: false},
	) {
		t.Fatal("expected reduced=true to win deterministically when SID and nextHop are equal")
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

func TestEVPNRT5_RefusedAtDestBoundReplaysEVPN(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-bound",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, _ := vm.VRF().IDForName("vrf-bound")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	var replays [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { replays = append(replays, slices.Clone(f)) })

	vpn := func(i int, withdraw bool) bgp.RouteEvent {
		return bgp.RouteEvent{
			Family:     bgp.FamilyVPNv4,
			Source:     bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
			IsWithdraw: withdraw,
			VPN: &bgp.VPNRoute{
				Family:  bgp.FamilyVPNv4,
				Prefix:  fmt.Sprintf("10.%d.%d.0/24", i>>8, i&0xff),
				RD:      "65000:1",
				RTs:     []string{"65000:100"},
				SRv6SID: "fd00:1:1:1::",
				NextHop: "fd00::1",
			},
		}
	}
	for i := range maxTrackedVPNDests {
		a.Apply(vpn(i, false))
	}
	rt5 := evpnRT5Event("10.250.0.0/24", "65000:2", "fd00:1:1:2::", "fd00::2", []string{"65000:100"}, false)
	a.Apply(rt5)
	if fh.v4created[fmt.Sprintf("vrf %d 10.250.0.0/24", vrfID)] != nil {
		t.Fatal("RT5 prefix installed beyond maxTrackedVPNDests")
	}
	if len(replays) != 0 {
		t.Fatalf("unexpected replays before room freed: %v", replays)
	}

	a.Apply(vpn(0, true))
	if len(replays) != 1 || !slices.Equal(replays[0], []bgp.Family{bgp.FamilyEVPN}) {
		t.Fatalf("replays after retiring one dest = %v, want [[evpn]]", replays)
	}
	a.Apply(rt5)
	if fh.v4created[fmt.Sprintf("vrf %d 10.250.0.0/24", vrfID)] == nil {
		t.Fatal("RT5 prefix was not installed after replay")
	}
}

func TestEVPNRT5_RefusedAndEvictedAtPathBoundReplaysEVPN(t *testing.T) {
	setup := func(t *testing.T) (*Applier, *fakeHeadend, uint32, *[][]bgp.Family) {
		t.Helper()
		fh := newFakeHeadend()
		vm := vrfbgp.NewManager()
		if err := vm.Bind(vrfbgp.Binding{
			VRFName: "vrf-paths",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
				bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
			},
		}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		vrfID, _ := vm.VRF().IDForName("vrf-paths")
		a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
		var replays [][]bgp.Family
		a.SetCapacityRetry(func(f []bgp.Family) { replays = append(replays, slices.Clone(f)) })
		return a, fh, vrfID, &replays
	}
	const pfx = "10.50.0.0/24"
	vpnPathEv := func(i int, sid string, withdraw bool) bgp.RouteEvent {
		return bgp.RouteEvent{
			Family:     bgp.FamilyVPNv4,
			Source:     bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
			IsWithdraw: withdraw,
			VPN: &bgp.VPNRoute{
				Family:  bgp.FamilyVPNv4,
				Prefix:  pfx,
				RD:      fmt.Sprintf("65000:%03d", i),
				RTs:     []string{"65000:200"},
				SRv6SID: sid,
				NextHop: "fd00::1",
			},
		}
	}

	t.Run("refused EVPN RT5 replays evpn", func(t *testing.T) {
		a, _, _, replays := setup(t)
		for i := range maxPathsPerDest {
			a.Apply(vpnPathEv(i, fmt.Sprintf("fd00:1::%04x", i+1), false))
		}
		a.Apply(evpnRT5Event(pfx, "65000:900", "fd00:9::1", "fd00::2", []string{"65000:200"}, false))
		if len(*replays) != 0 {
			t.Fatalf("replays before room freed = %v, want none", *replays)
		}
		a.Apply(vpnPathEv(0, "", true))
		if len(*replays) != 1 || !slices.Equal((*replays)[0], []bgp.Family{bgp.FamilyEVPN}) {
			t.Fatalf("replays after withdraw = %v, want [[evpn]]", *replays)
		}
	})

	t.Run("evicted EVPN RT5 replays on worse update and RT5 withdraw replays vpnv4", func(t *testing.T) {
		a, _, vrfID, replays := setup(t)
		for i := range maxPathsPerDest - 1 {
			a.Apply(vpnPathEv(i, fmt.Sprintf("fd00:1::%04x", i+1), false))
		}
		rt5 := evpnRT5Event(pfx, "65000:900", "fd00:8::1", "fd00::2", []string{"65000:200"}, false)
		a.Apply(rt5)
		// Better VPNv4 path evicts the EVPN RT5 path.
		a.Apply(vpnPathEv(maxPathsPerDest, "fd00:1::00ff", false))
		// Moving a tracked VPNv4 path to a worse SID triggers roomAfterMove -> replays evpn.
		a.Apply(vpnPathEv(0, "fd00:9::1", false))
		if len(*replays) != 1 || !slices.Equal((*replays)[0], []bgp.Family{bgp.FamilyEVPN}) {
			t.Fatalf("replays after worse update = %v, want [[evpn]]", *replays)
		}
		// Replay brings RT5 back, evicting the worse VPNv4 path (fd00:9::1).
		a.Apply(rt5)
		// Withdrawing the RT5 path must flush replay of vpnv4.
		rt5Wd := rt5
		rt5Wd.IsWithdraw = true
		a.Apply(rt5Wd)
		if len(*replays) != 2 || !slices.Equal((*replays)[1], []bgp.Family{bgp.FamilyVPNv4}) {
			t.Fatalf("replays after RT5 withdraw = %v, want second [vpnv4]", *replays)
		}
		dk := vpnDestKey{vrf: vrfID, family: bgp.FamilyVPNv4, prefix: pfx}
		if got := len(a.vpnGroups.dests[dk].paths); got != maxPathsPerDest-1 {
			t.Fatalf("tracked paths = %d, want %d", got, maxPathsPerDest-1)
		}
	})

	t.Run("mixed refused families both replay", func(t *testing.T) {
		a, _, _, replays := setup(t)
		for i := range maxPathsPerDest {
			a.Apply(vpnPathEv(i, fmt.Sprintf("fd00:1::%04x", i+1), false))
		}
		a.Apply(vpnPathEv(999, "fd00:9::1", false))
		a.Apply(evpnRT5Event(pfx, "65000:900", "fd00:9::2", "fd00::2", []string{"65000:200"}, false))
		a.Apply(vpnPathEv(0, "", true))
		want := []bgp.Family{bgp.FamilyEVPN, bgp.FamilyVPNv4}
		if len(*replays) != 1 || !slices.Equal((*replays)[0], want) {
			t.Fatalf("replays after withdraw = %v, want [%v]", *replays, want)
		}
	})
}

func TestEVPNRT5_CompareOrderOriginAndEtagAtPathBound(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-order",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:300", Direction: vrfbgp.DirectionImport}}},
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:300", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	vrfID, _ := vm.VRF().IDForName("vrf-order")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	const pfx = "10.55.0.0/24"
	const sid = "fd00:1:1:1::"
	peer := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}

	for i := 1; i <= maxPathsPerDest; i++ {
		ev := evpnRT5Event(pfx, "65000:1", sid, "fd00::1", []string{"65000:300"}, false)
		ev.EVPN.EthernetTag = uint32(i)
		a.Apply(ev)
	}
	// Same SID, same RD, same peer: L3VPN (origin 0) beats EVPN RT5 (origin 1) and evicts etag=32.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		Source: peer,
		VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: pfx, RD: "65000:1",
			RTs: []string{"65000:300"}, SRv6SID: sid, NextHop: "fd00::1",
		},
	})
	// Lower etag (0) beats etag=31 and evicts it.
	ev0 := evpnRT5Event(pfx, "65000:1", sid, "fd00::1", []string{"65000:300"}, false)
	ev0.EVPN.EthernetTag = 0
	a.Apply(ev0)

	dk := vpnDestKey{vrf: vrfID, family: bgp.FamilyVPNv4, prefix: pfx}
	d := a.vpnGroups.dests[dk]
	if _, ok := d.paths[vpnPathKey{origin: vpnOriginL3VPN, rd: "65000:1", source: peer}]; !ok {
		t.Error("L3VPN path was not admitted ahead of EVPN RT5 paths sharing the same SID")
	}
	if _, ok := d.paths[vpnPathKey{origin: vpnOriginEVPNRT5, rd: "65000:1", etag: 0, source: peer}]; !ok {
		t.Error("EVPN RT5 etag=0 was not admitted ahead of higher etags")
	}
	for _, evictedTag := range []uint32{maxPathsPerDest - 1, maxPathsPerDest} {
		if _, ok := d.paths[vpnPathKey{origin: vpnOriginEVPNRT5, rd: "65000:1", etag: evictedTag, source: peer}]; ok {
			t.Errorf("EVPN RT5 etag=%d was not evicted at path bound", evictedTag)
		}
	}
}

func TestEVPNRT5_WithdrawFreesRoomForWaitingWrite(t *testing.T) {
	for _, mode := range []string{"direct RT5 withdraw", "GW-IP RT2 withdraw"} {
		t.Run(mode, func(t *testing.T) {
			fh := newFakeHeadend()
			vm := vrfbgp.NewManager()
			if err := vm.Bind(vrfbgp.Binding{
				VRFName: "vrf-free",
				Families: map[bgp.Family]vrfbgp.FamilyPolicy{
					bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:400", Direction: vrfbgp.DirectionImport}}},
					bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:400", Direction: vrfbgp.DirectionImport}}},
				},
			}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
			asked := 0
			a.SetCapacityRetry(countTrackedOnly(t, &asked))

			src := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
			rt5Direct := evpnRT5Event("10.61.0.0/24", "65000:1", "fd00:1:1:1::", "fd00::1", []string{"65000:400"}, false)
			rt2 := bgp.RouteEvent{
				Family: bgp.FamilyEVPN, Source: src,
				EVPN: &bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", RTs: []string{"65000:400"},
					MAC: "02:00:00:00:00:61", IPAddr: "10.0.0.61",
					L3SRv6SID: "fd00:1:1:1::", NextHop: "fd00::1",
				},
			}
			if mode == "direct RT5 withdraw" {
				a.Apply(rt5Direct)
			} else {
				a.Apply(bgp.RouteEvent{
					Family: bgp.FamilyEVPN, Source: src,
					EVPN: &bgp.EVPNRoute{
						Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:1", RTs: []string{"65000:400"},
						Prefix: "10.61.0.0/24", GWIPAddr: "10.0.0.61", NextHop: "fd00::1",
					},
				})
				a.Apply(rt2)
			}

			fh.putEcmpErr = errors.New("ecmp_group_map full")
			a.Apply(bgp.RouteEvent{
				Family: bgp.FamilyVPNv4, Source: src,
				VPN: &bgp.VPNRoute{
					Family: bgp.FamilyVPNv4, Prefix: "10.62.0.0/24", RD: "65000:1",
					RTs: []string{"65000:400"}, SRv6SID: "fd00:1:1:2::", NextHop: "fd00::1",
				},
			})
			fh.putEcmpErr = nil

			if mode == "direct RT5 withdraw" {
				wd := rt5Direct
				wd.IsWithdraw = true
				a.Apply(wd)
			} else {
				wd := rt2
				wd.IsWithdraw = true
				a.Apply(wd)
			}
			if asked != 1 {
				t.Fatalf("capacity retry asked %d times after %s freed group/trigger, want 1", asked, mode)
			}
		})
	}
}

func TestEVPNRT5_GWIPTablesRefusedReplayEVPN(t *testing.T) {
	t.Run("pending table", func(t *testing.T) {
		fh := newFakeHeadend()
		vm := vrfbgp.NewManager()
		if err := vm.Bind(vrfbgp.Binding{
			VRFName: "vrf-pend",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:500", Direction: vrfbgp.DirectionImport}}},
			},
		}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
		var replays [][]bgp.Family
		a.SetCapacityRetry(func(f []bgp.Family) { replays = append(replays, slices.Clone(f)) })

		ev := func(i int, withdraw bool) bgp.RouteEvent {
			return bgp.RouteEvent{
				Family:     bgp.FamilyEVPN,
				IsWithdraw: withdraw,
				Source:     bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
				EVPN: &bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:1", RTs: []string{"65000:500"},
					Prefix: fmt.Sprintf("10.%d.%d.0/24", i>>8, i&0xff), GWIPAddr: "10.255.255.1", NextHop: "fd00::1",
				},
			}
		}
		for i := range maxRT5PendingGW + 1 {
			a.Apply(ev(i, false))
		}
		if len(replays) != 0 {
			t.Fatalf("unexpected replays before withdraw: %v", replays)
		}
		a.Apply(ev(0, true))
		if len(replays) != 1 || !slices.Equal(replays[0], []bgp.Family{bgp.FamilyEVPN}) {
			t.Fatalf("replays after freeing pending slot = %v, want [[evpn]]", replays)
		}
	})

	t.Run("rt2 table", func(t *testing.T) {
		fh := newFakeHeadend()
		a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
		var replays [][]bgp.Family
		a.SetCapacityRetry(func(f []bgp.Family) { replays = append(replays, slices.Clone(f)) })

		ev := func(i int, withdraw bool) bgp.RouteEvent {
			return bgp.RouteEvent{
				Family:     bgp.FamilyEVPN,
				IsWithdraw: withdraw,
				Source:     bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
				EVPN: &bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", RTs: []string{"65000:500"},
					MAC:       fmt.Sprintf("02:00:00:00:%02x:%02x", (i>>8)&0xff, i&0xff),
					IPAddr:    fmt.Sprintf("10.%d.%d.1", (i>>8)&0xff, i&0xff),
					L3SRv6SID: "fd00:1:1:1::", NextHop: "fd00::1",
				},
			}
		}
		for i := range maxRT5PendingGW + 1 {
			a.Apply(ev(i, false))
		}
		if len(replays) != 0 {
			t.Fatalf("unexpected replays before withdraw: %v", replays)
		}
		a.Apply(ev(0, true))
		if len(replays) != 1 || !slices.Equal(replays[0], []bgp.Family{bgp.FamilyEVPN}) {
			t.Fatalf("replays after freeing rt2 slot = %v, want [[evpn]]", replays)
		}
	})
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
