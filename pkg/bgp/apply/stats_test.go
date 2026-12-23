package apply

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestApplier_StatsSnapshot_AllSubsystems(t *testing.T) {
	fh := newFakeHeadend()
	ff := &fakeFib{}
	fi := newFakeIRBNeighOps()
	bindings := vrfbgp.NewManager()

	// L3 VRF for VPN / RT5 / IRB host routes.
	if _, err := bindings.VRF().SetDevice("vrf-tenant", vrf.Device{TableID: 100, Ifindex: 10}); err != nil {
		t.Fatalf("SetDevice vrf-tenant: %v", err)
	}
	if err := bindings.Bind(vrfbgp.Binding{
		VRFName: "vrf-tenant",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
			bgp.FamilyVPNv6: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
			bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("bind vrf-tenant: %v", err)
	}

	// L2 BD with IRB + ARP/ND suppression.
	if _, err := bindings.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 20}); err != nil {
		t.Fatalf("SetBridge evi-100: %v", err)
	}
	if _, err := bindings.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF:            "vrf-tenant",
		AnycastMAC:       "00:00:5e:00:01:01",
		AnycastIPv4:      "10.10.0.1/24",
		Mode:             vrf.IRBModeSymmetric,
		ArpNdSuppression: true,
	}); err != nil {
		t.Fatalf("SetIRB evi-100: %v", err)
	}
	if err := bindings.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:1000", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("bind evi-100: %v", err)
	}

	a := NewApplier(fh, testLocatorManager(t), bindings, ff, "LOC1", 65100, zap.NewNop(), WithIRBNeighOps(fi))
	p1 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::2")}

	// 1. Stale VPNv4 & VPNv6 L3VPN routes.
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyVPNv4,
		Source:    p1,
		LLGRStale: true,
		VPN: &bgp.VPNRoute{
			Family:  bgp.FamilyVPNv4,
			Prefix:  "10.30.0.0/24",
			RD:      "65100:30",
			RTs:     []string{"65000:100"},
			SRv6SID: "fd00:2::1",
			NextHop: "2001:db8::2",
		},
	})
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyVPNv6,
		Source:    p1,
		LLGRStale: true,
		VPN: &bgp.VPNRoute{
			Family:  bgp.FamilyVPNv6,
			Prefix:  "2001:db8:30::/48",
			RD:      "65100:30",
			RTs:     []string{"65000:100"},
			SRv6SID: "fd00:2::2",
			NextHop: "2001:db8::2",
		},
	})

	// 2. Direct EVPN RT5 IPv4 (fresh) + IPv6 (stale) + unresolved GW-IP RT5 (stale).
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: p1,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeIPPrefix,
			RD:        "65100:50",
			RTs:       []string{"65000:100"},
			Prefix:    "10.50.0.0/24",
			L3SRv6SID: "fd00:2::54",
			NextHop:   "2001:db8::2",
		},
	})
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyEVPN,
		Source:    p1,
		LLGRStale: true,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeIPPrefix,
			RD:        "65100:50",
			RTs:       []string{"65000:100"},
			Prefix:    "2001:db8:50::/48",
			L3SRv6SID: "fd00:2::56",
			NextHop:   "2001:db8::2",
		},
	})
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyEVPN,
		Source:    p1,
		LLGRStale: true,
		EVPN: &bgp.EVPNRoute{
			Type:     bgp.EVPNRouteTypeIPPrefix,
			RD:       "65100:51",
			RTs:      []string{"65000:100"},
			Prefix:   "10.51.0.0/24",
			GWIPAddr: "10.10.0.99",
			NextHop:  "2001:db8::2",
		},
	})

	// 3. Dual-TLV EVPN RT2 MAC+IP (fresh): creates L2 FDB + SVI neigh + IRB v4 host route.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: p1,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeMACIP,
			RD:        "65100:100",
			RTs:       []string{"65000:1000", "65000:100"},
			MAC:       "02:00:00:00:00:20",
			IPAddr:    "10.10.0.20",
			SRv6SID:   "fd00:2::d2",
			L3SRv6SID: "fd00:2::d4",
			NextHop:   "2001:db8::2",
		},
	})

	// 4. Stale SR Policy, Stale Unicast v4/v6, Stale MUP ISD.
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilySRPolicyIPv6,
		Source:    p1,
		LLGRStale: true,
		SRPolicy: &bgp.SRPolicy{
			Color:    100,
			Endpoint: netip.MustParseAddr("2001:db8::2"),
			Candidates: []bgp.CandidatePath{{
				Origin:        bgp.OriginBGP,
				Distinguisher: 1,
				Preference:    100,
				SegmentList:   []netip.Addr{netip.MustParseAddr("fd00:9::1")},
			}},
		},
	})
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyIPv4Unicast,
		Source:    p1,
		LLGRStale: true,
		Unicast:   &bgp.UnicastRoute{Prefix: "198.51.100.0/24", NextHop: "192.0.2.1"},
	})
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyIPv6Unicast,
		Source:    p1,
		LLGRStale: true,
		Unicast:   &bgp.UnicastRoute{Prefix: "2001:db8:99::/48", NextHop: "2001:db8::2"},
	})
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyMUPIPv4,
		Source:    p1,
		LLGRStale: true,
		MUP: &bgp.MUPRoute{
			Type:    bgp.MUPRouteTypeISD,
			RD:      "65100:80",
			RTs:     []string{"65000:80"},
			Prefix:  "172.16.0.0/24",
			SRv6SID: "fd00:2:80::",
		},
	})

	got := a.StatsSnapshot()
	want := ApplierStats{
		LLGRStaleVPNv4:         1,
		LLGRStaleVPNv6:         1,
		LLGRStaleEVPN:          2, // stale IPv6 RT5 + unresolved stale GW-IP RT5
		LLGRStaleSRPolicyIPv6:  1,
		LLGRStaleMUP:           1,
		LLGRStaleIPv4Unicast:   1,
		LLGRStaleIPv6Unicast:   1,
		EVPNRT5RoutesV4:        1,
		EVPNRT5RoutesV6:        1,
		EVPNRT5PendingGWRoutes: 1,
		EVPNIRBHostRoutesV4:    1,
		EVPNIRBHostRoutesV6:    0,
		EVPNIRBSVINeighbors:    1,
	}
	if got != want {
		t.Fatalf("StatsSnapshot() =\n  %+v\nwant:\n  %+v", got, want)
	}

	// Resolving the GW-IP RT5 via matching RT2 moves pending_gw from 1 -> 0 and
	// active EVPN RT5 IPv4 routes from 1 -> 2.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: p1,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeMACIP,
			RD:        "65100:100",
			RTs:       []string{"65000:1000", "65000:100"},
			MAC:       "02:00:00:00:00:99",
			IPAddr:    "10.10.0.99",
			SRv6SID:   "fd00:2::d2",
			L3SRv6SID: "fd00:2::d4",
			NextHop:   "2001:db8::2",
		},
	})
	gotAfter := a.StatsSnapshot()
	if gotAfter.EVPNRT5PendingGWRoutes != 0 {
		t.Errorf("EVPNRT5PendingGWRoutes after RT2 resolve = %d, want 0", gotAfter.EVPNRT5PendingGWRoutes)
	}
	if gotAfter.EVPNRT5RoutesV4 != 2 {
		t.Errorf("EVPNRT5RoutesV4 after RT2 resolve = %d, want 2", gotAfter.EVPNRT5RoutesV4)
	}
	if gotAfter.EVPNIRBHostRoutesV4 != 2 || gotAfter.EVPNIRBSVINeighbors != 2 {
		t.Errorf("IRB counts after 2nd RT2 = (hosts=%d, svi=%d), want (2, 2)",
			gotAfter.EVPNIRBHostRoutesV4, gotAfter.EVPNIRBSVINeighbors)
	}

	// Concurrent snapshot reads alongside writes must stay race-free.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 50 {
			_ = a.StatsSnapshot()
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			a.Apply(bgp.RouteEvent{
				Family:  bgp.FamilyIPv6Unicast,
				Source:  p1,
				Unicast: &bgp.UnicastRoute{Prefix: "2001:db8:99::/48", NextHop: "2001:db8::2"},
			})
		}
	}()
	wg.Wait()
}

func TestRestartSync_RestartMetricsSnapshot(t *testing.T) {
	p1 := netip.MustParseAddr("2001:db8::1")
	p2 := netip.MustParseAddr("2001:db8::2")
	rs := NewRestartSync([]RestartPeer{
		{Peer: p1, Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}},
		{Peer: p2, Families: []bgp.Family{bgp.FamilyVPNv4}},
	}, 10*time.Second, func(string, time.Duration) {}, zap.NewNop())
	defer rs.Stop()

	// Before Arm: Active is false, all 3 pairs pending.
	snap := rs.RestartMetricsSnapshot()
	if snap.Active {
		t.Fatal("Active before Arm = true, want false")
	}
	if len(snap.Phases) != 2 {
		t.Fatalf("Phases before Arm = %+v, want 2 buckets", snap.Phases)
	}

	rs.Arm()
	snap = rs.RestartMetricsSnapshot()
	if !snap.Active {
		t.Fatal("Active after Arm = false, want true")
	}

	rs.EndOfRIB(p1, bgp.FamilyEVPN)
	rs.MarkLLGRStale(p2, bgp.FamilyVPNv4)
	snap = rs.RestartMetricsSnapshot()
	if !snap.Active {
		t.Fatal("Active while p1/vpnv4 pending = false, want true")
	}
	wantPhases := []RestartPhaseCount{
		{Family: bgp.FamilyEVPN, Phase: SyncConverged, Count: 1},
		{Family: bgp.FamilyVPNv4, Phase: SyncPending, Count: 1},
		{Family: bgp.FamilyVPNv4, Phase: SyncLLGRStale, Count: 1},
	}
	if len(snap.Phases) != len(wantPhases) {
		t.Fatalf("Phases = %+v, want %+v", snap.Phases, wantPhases)
	}
	for i := range wantPhases {
		if snap.Phases[i] != wantPhases[i] {
			t.Errorf("Phases[%d] = %+v, want %+v", i, snap.Phases[i], wantPhases[i])
		}
	}

	// Final EoR triggers sweep -> Active transitions to false, phases retained.
	rs.EndOfRIB(p1, bgp.FamilyVPNv4)
	snap = rs.RestartMetricsSnapshot()
	if snap.Active {
		t.Fatal("Active after sweep = true, want false")
	}
}

func TestApplier_StatsSnapshot_MultiVRFAndStaleDualTLVRT2(t *testing.T) {
	fh := newFakeHeadend()
	ff := &fakeFib{}
	fi := newFakeIRBNeighOps()
	bindings := vrfbgp.NewManager()

	for i, name := range []string{"vrf-a", "vrf-b"} {
		if _, err := bindings.VRF().SetDevice(name, vrf.Device{TableID: uint32(100 + i), Ifindex: uint32(10 + i)}); err != nil {
			t.Fatalf("SetDevice %s: %v", name, err)
		}
		if err := bindings.Bind(vrfbgp.Binding{
			VRFName: name,
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
				bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
			},
		}); err != nil {
			t.Fatalf("bind %s: %v", name, err)
		}
	}

	if _, err := bindings.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 20}); err != nil {
		t.Fatalf("SetBridge evi-100: %v", err)
	}
	if _, err := bindings.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF:            "vrf-a",
		AnycastMAC:       "00:00:5e:00:01:01",
		AnycastIPv4:      "10.10.0.1/24",
		Mode:             vrf.IRBModeSymmetric,
		ArpNdSuppression: true,
	}); err != nil {
		t.Fatalf("SetIRB evi-100: %v", err)
	}
	if err := bindings.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:1000", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("bind evi-100: %v", err)
	}

	a := NewApplier(fh, testLocatorManager(t), bindings, ff, "LOC1", 65100, zap.NewNop(), WithIRBNeighOps(fi))
	p1 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::2")}

	// One stale VPNv4 path imported into both vrf-a and vrf-b -> counts as 1.
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyVPNv4,
		Source:    p1,
		LLGRStale: true,
		VPN: &bgp.VPNRoute{
			Family:  bgp.FamilyVPNv4,
			Prefix:  "10.30.0.0/24",
			RD:      "65100:30",
			RTs:     []string{"65000:100"},
			SRv6SID: "fd00:2::1",
			NextHop: "2001:db8::2",
		},
	})

	// One fresh EVPN RT5 path imported into both vrf-a and vrf-b -> counts as 1.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: p1,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeIPPrefix,
			RD:        "65100:50",
			RTs:       []string{"65000:100"},
			Prefix:    "10.50.0.0/24",
			L3SRv6SID: "fd00:2::54",
			NextHop:   "2001:db8::2",
		},
	})

	// One stale Dual-TLV RT2 imported into evi-100 (L2) + vrf-a & vrf-b (L3) ->
	// must count as 1 IRB host route and 1 LLGR stale EVPN path (never 2 or 3).
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyEVPN,
		Source:    p1,
		LLGRStale: true,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeMACIP,
			RD:        "65100:100",
			RTs:       []string{"65000:1000", "65000:100"},
			MAC:       "02:00:00:00:00:20",
			IPAddr:    "10.10.0.20",
			SRv6SID:   "fd00:2::d2",
			L3SRv6SID: "fd00:2::d4",
			NextHop:   "2001:db8::2",
		},
	})

	got := a.StatsSnapshot()
	want := ApplierStats{
		LLGRStaleVPNv4:      1,
		LLGRStaleEVPN:       1,
		EVPNRT5RoutesV4:     1,
		EVPNIRBHostRoutesV4: 1,
		EVPNIRBSVINeighbors: 1,
	}
	if got != want {
		t.Fatalf("multi-VRF stale Dual-TLV StatsSnapshot() =\n  %+v\nwant:\n  %+v", got, want)
	}

	// An L3-only stale RT2 (only L3 RT, no L2 BD import) imported into both
	// vrf-a and vrf-b must still contribute exactly +1 IRB host route and +1
	// LLGR stale EVPN path.
	a.Apply(bgp.RouteEvent{
		Family:    bgp.FamilyEVPN,
		Source:    p1,
		LLGRStale: true,
		EVPN: &bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeMACIP,
			RD:        "65100:200",
			RTs:       []string{"65000:100"},
			MAC:       "02:00:00:00:00:21",
			IPAddr:    "10.20.0.21",
			SRv6SID:   "fd00:2::e2",
			L3SRv6SID: "fd00:2::e4",
			NextHop:   "2001:db8::2",
		},
	})

	got2 := a.StatsSnapshot()
	want2 := ApplierStats{
		LLGRStaleVPNv4:      1,
		LLGRStaleEVPN:       2,
		EVPNRT5RoutesV4:     1,
		EVPNIRBHostRoutesV4: 2,
		EVPNIRBSVINeighbors: 1,
	}
	if got2 != want2 {
		t.Fatalf("with L3-only stale RT2 StatsSnapshot() =\n  %+v\nwant:\n  %+v", got2, want2)
	}
}
