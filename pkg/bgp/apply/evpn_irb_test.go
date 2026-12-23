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

func setupIRBApplier(t *testing.T) (*Applier, *fakeHeadend, *vrfbgp.Manager, uint32) {
	t.Helper()
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100}); err != nil {
		t.Fatalf("SetDevice: %v", err)
	}
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24", AnycastIPv6: "2001:db8:10::1/64",
	}); err != nil {
		t.Fatalf("SetIRB: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind evi-100: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "tenant-a",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind tenant-a: %v", err)
	}
	l3ID, ok := vm.VRF().IDForName("tenant-a")
	if !ok || l3ID == 0 {
		t.Fatalf("tenant-a id = %d ok=%v", l3ID, ok)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	return a, fh, vm, l3ID
}

func TestApplier_EVPNIRB_DualStackAndMACMoveAndColor(t *testing.T) {
	a, fh, vm, l3ID := setupIRBApplier(t)
	eviID, _ := vm.VRF().IDForName("evi-100")
	src1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	src2 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}

	a.ApplyLocalSRPolicy(bgp.SRPolicy{
		Color:    100,
		Endpoint: netip.MustParseAddr("fd00::1"),
		Candidates: []bgp.CandidatePath{{
			Origin:      bgp.OriginLocal,
			Preference:  100,
			SegmentList: []netip.Addr{netip.MustParseAddr("fd00:99::1")},
		}},
	}, false)

	// Dual-stack IPv4 + IPv6 Dual-TLV RT2 on the same MAC.
	rt2V4 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:01", IPAddr: "10.10.0.10",
			SRv6SID:        "fd00:1:1:d2::",
			L3SRv6SID:      "fd00:1:1:d4::",
			L3SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
			Color:          100, NextHop: "fd00::1",
		},
	}
	rt2V6 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:01", IPAddr: "2001:db8:10::10",
			SRv6SID:   "fd00:1:1:d2::",
			L3SRv6SID: "fd00:1:1:d6::",
			NextHop:   "fd00::1",
		},
	}
	a.Apply(rt2V4)
	a.Apply(rt2V6)

	// L3 host routes installed ONLY in tenant-a (not bridge-only evi-100).
	kV4 := fmt.Sprintf("vrf %d 10.10.0.10/32", l3ID)
	kV6 := fmt.Sprintf("vrf %d 2001:db8:10::10/128", l3ID)
	tr4 := fh.v4created[kV4]
	if tr4 == nil {
		t.Fatalf("missing IPv4 IRB host route %s", kV4)
	}
	if tr4.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED) {
		t.Errorf("uSID L3 mode = %d, want H_ENCAPS_RED", tr4.Mode)
	}
	if tr4.PolicyId == 0 {
		t.Errorf("colored Dual-TLV RT2 PolicyId = 0, want non-zero")
	}
	if fh.v4created[fmt.Sprintf("vrf %d 10.10.0.10/32", eviID)] != nil {
		t.Errorf("bridge-only evi-100 must not receive L3 IRB host routes")
	}
	if tr6 := fh.v6created[kV6]; tr6 == nil || netip.AddrFrom16(tr6.DstAddr) != netip.MustParseAddr("fd00:1:1:d6::") {
		t.Fatalf("missing or wrong IPv6 IRB host route %s: %+v", kV6, tr6)
	}

	// Host MAC move for IPv4 (same RD/ETag/IP, new MAC on src2 -> 2-path ECMP -> withdraw old MAC leaves new MAC intact).
	rt2Moved := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src2,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:02", IPAddr: "10.10.0.10",
			SRv6SID:   "fd00:2:2:d2::",
			L3SRv6SID: "fd00:2:2:d4::",
			NextHop:   "fd00::2",
		},
	}
	a.Apply(rt2Moved)
	if g := fh.ecmpGroups[fh.v4created[kV4].GroupId]; len(g) != 2 {
		t.Fatalf("ECMP group during host move len = %d, want 2", len(g))
	}
	rt2V4Wd := rt2V4
	rt2V4Wd.IsWithdraw = true
	a.Apply(rt2V4Wd)
	tr4 = fh.v4created[kV4]
	if tr4 == nil {
		t.Fatal("host route disappeared when only old MAC was withdrawn")
	}
	g := fh.ecmpGroups[tr4.GroupId]
	if len(g) != 1 || netip.AddrFrom16(g[0].Entry.DstAddr) != netip.MustParseAddr("fd00:2:2:d4::") {
		t.Fatalf("surviving path after old MAC withdraw = %+v, want fd00:2:2:d4::", g)
	}
	// IPv6 host route on original MAC must be untouched.
	if fh.v6created[kV6] == nil {
		t.Fatal("IPv6 host route lost when IPv4 RT2 was withdrawn")
	}

	// Ignore link-local / multicast / loopback host IPs.
	for _, badIP := range []string{"fe80::1", "ff02::1", "::1", "127.0.0.1", "224.0.0.1", "255.255.255.255"} {
		a.Apply(bgp.RouteEvent{
			Family: bgp.FamilyEVPN, Source: src1,
			EVPN: &bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
				RTs: []string{"65000:200"}, MAC: "02:aa:bb:cc:dd:99", IPAddr: badIP,
				SRv6SID: "fd00:1:1:d2::", L3SRv6SID: "fd00:1:1:d4::", NextHop: "fd00::1",
			},
		})
	}
	if len(fh.v4created) != 1 || len(fh.v6created) != 1 {
		t.Fatalf("unusable host IPs installed: v4=%d v6=%d", len(fh.v4created), len(fh.v6created))
	}
}

func TestApplier_EVPNIRB_ReplayRescueAfterL3BindingAdded(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind evi-100: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	rt2 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:01", IPAddr: "10.10.0.10",
			SRv6SID: "fd00:1:1:d2::", L3SRv6SID: "fd00:1:1:d4::", NextHop: "fd00::1",
		},
	}
	// Arrives before tenant-a L3 binding exists -> L2 FDB installed, L3 host route skipped.
	a.Apply(rt2)
	if len(fh.v4created) != 0 {
		t.Fatalf("unexpected L3 host route before L3 VRF binding: %+v", fh.v4created)
	}

	// Bind tenant-a L3 VRF and run ReplayEVPN -> host route rescued!
	if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100}); err != nil {
		t.Fatalf("SetDevice: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "tenant-a",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind tenant-a: %v", err)
	}
	l3ID, _ := vm.VRF().IDForName("tenant-a")
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
		h(rt2)
		return nil
	}); err != nil {
		t.Fatalf("ReplayEVPN: %v", err)
	}
	if fh.v4created[fmt.Sprintf("vrf %d 10.10.0.10/32", l3ID)] == nil {
		t.Fatal("ReplayEVPN did not rescue Dual-TLV RT2 L3 host route after tenant-a binding was added")
	}
}

func TestApplier_EVPNIRB_ReplaceCSIDNotFalselyReduced(t *testing.T) {
	a, fh, _, l3ID := setupIRBApplier(t)
	src := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	f3216 := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	f4816 := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}

	// REPLACE-C-SID IPv4 (End.DT4 REPLACE-C-SID) with F3216 structure must stay H.Encaps (reduced=false).
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:11", IPAddr: "10.10.0.21",
			SRv6SID: "fd00:1:1:d2::", SIDStructure: f3216, EndpointBehavior: bgp.BehaviorEndDT2UReplaceCSID,
			L3SRv6SID: "fd00:1:1:d4::", L3SIDStructure: f3216, L3EndpointBehavior: bgp.BehaviorEndDT4ReplaceCSID,
			NextHop: "fd00::1",
		},
	})
	kV4 := fmt.Sprintf("vrf %d 10.10.0.21/32", l3ID)
	tr4 := fh.v4created[kV4]
	if tr4 == nil {
		t.Fatalf("missing IPv4 REPLACE-C-SID IRB host route %s", kV4)
	}
	if tr4.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
		t.Errorf("IPv4 REPLACE-C-SID IRB mode = %d, want H.Encaps (%d)",
			tr4.Mode, v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
	}
	if g := fh.ecmpGroups[tr4.GroupId]; len(g) != 1 || g[0].Entry.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
		t.Errorf("IPv4 REPLACE-C-SID IRB ecmp member mode = %+v, want H.Encaps", g)
	}

	// REPLACE-C-SID IPv6 (End.DT6 REPLACE-C-SID) with F4816 structure must stay H.Encaps.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:11", IPAddr: "2001:db8:10::21",
			SRv6SID: "fd00:1:1:d2::", SIDStructure: f4816, EndpointBehavior: bgp.BehaviorEndDT2UReplaceCSID,
			L3SRv6SID: "fd00:1:1:d6::", L3SIDStructure: f4816, L3EndpointBehavior: bgp.BehaviorEndDT6ReplaceCSID,
			NextHop: "fd00::1",
		},
	})
	kV6 := fmt.Sprintf("vrf %d 2001:db8:10::21/128", l3ID)
	tr6 := fh.v6created[kV6]
	if tr6 == nil {
		t.Fatalf("missing IPv6 REPLACE-C-SID IRB host route %s", kV6)
	}
	if tr6.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
		t.Errorf("IPv6 REPLACE-C-SID IRB mode = %d, want H.Encaps (%d)",
			tr6.Mode, v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
	}

	// REPLACE-C-SID End.DT46 with F3216 structure must also stay H.Encaps.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:12", IPAddr: "10.10.0.22",
			SRv6SID: "fd00:1:1:d2::", SIDStructure: f3216, EndpointBehavior: bgp.BehaviorEndDT2UReplaceCSID,
			L3SRv6SID: "fd00:1:1:46::", L3SIDStructure: f3216, L3EndpointBehavior: bgp.BehaviorEndDT46ReplaceCSID,
			NextHop: "fd00::1",
		},
	})
	kV4DT46 := fmt.Sprintf("vrf %d 10.10.0.22/32", l3ID)
	tr46 := fh.v4created[kV4DT46]
	if tr46 == nil || tr46.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
		t.Errorf("DT46 REPLACE-C-SID IRB entry = %+v, want H.Encaps", tr46)
	}

	// Control check: NEXT-C-SID F3216 (non-REPLACE behavior) still uses H.Encaps.Red.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
			RTs: []string{"65000:100", "65000:200"},
			MAC: "02:aa:bb:cc:dd:13", IPAddr: "10.10.0.23",
			SRv6SID: "fd00:1:1:d2::", SIDStructure: f3216,
			L3SRv6SID: "fd00:1:1:d5::", L3SIDStructure: f3216,
			NextHop: "fd00::1",
		},
	})
	kV4Next := fmt.Sprintf("vrf %d 10.10.0.23/32", l3ID)
	trNext := fh.v4created[kV4Next]
	if trNext == nil || trNext.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED) {
		t.Errorf("NEXT-C-SID IRB entry = %+v, want H.Encaps.Red", trNext)
	}
}

func TestApplier_EVPNIRB_ConcurrentEVPNAndVPNNoDeadlock(t *testing.T) {
	a, _, _, _ := setupIRBApplier(t)
	src := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range 200 {
			ev := bgp.RouteEvent{
				Family: bgp.FamilyEVPN, Source: src, IsWithdraw: i%2 == 1,
				EVPN: &bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
					RTs: []string{"65000:100", "65000:200"},
					MAC: "02:aa:bb:cc:dd:01", IPAddr: "10.10.0.10",
					SRv6SID: "fd00:1:1:d2::", L3SRv6SID: "fd00:1:1:d4::", NextHop: "fd00::1",
				},
			}
			a.Apply(ev)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 200 {
			ev := bgp.RouteEvent{
				Family: bgp.FamilyVPNv4, Source: src, IsWithdraw: i%2 == 1,
				VPN: &bgp.VPNRoute{
					Family: bgp.FamilyVPNv4, Prefix: "10.10.0.10/32", RD: "65000:200",
					RTs: []string{"65000:200"}, SRv6SID: "fd00:2:2:d4::", NextHop: "fd00::2",
				},
			}
			a.Apply(ev)
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			_ = a.ReplayEVPN(func(h bgp.RouteHandler) error {
				h(bgp.RouteEvent{
					Family: bgp.FamilyEVPN, Source: src,
					EVPN: &bgp.EVPNRoute{
						Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
						RTs: []string{"65000:100", "65000:200"},
						MAC: "02:aa:bb:cc:dd:01", IPAddr: "10.10.0.10",
						SRv6SID: "fd00:1:1:d2::", L3SRv6SID: "fd00:1:1:d4::", NextHop: "fd00::1",
					},
				})
				return nil
			})
		}
	}()
	wg.Wait()
}

func BenchmarkApplyEVPNIRB_1000Hosts(b *testing.B) {
	events := make([]bgp.RouteEvent, 1000)
	src := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	for i := range events {
		events[i] = bgp.RouteEvent{
			Family: bgp.FamilyEVPN, Source: src,
			EVPN: &bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100",
				RTs:            []string{"65000:100", "65000:200"},
				MAC:            fmt.Sprintf("02:aa:bb:cc:%02x:%02x", (i>>8)&0xff, i&0xff),
				IPAddr:         fmt.Sprintf("10.10.%d.%d", i/250, (i%250)+1),
				SRv6SID:        "fd00:1:1:d2::",
				L3SRv6SID:      "fd00:1:1:d4::",
				L3SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
				NextHop:        "fd00::1",
			},
		}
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
		if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100}); err != nil {
			b.Fatalf("SetDevice: %v", err)
		}
		if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
			b.Fatalf("SetBridge: %v", err)
		}
		if err := vm.Bind(vrfbgp.Binding{
			VRFName: "evi-100",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
			},
		}); err != nil {
			b.Fatalf("Bind evi-100: %v", err)
		}
		if err := vm.Bind(vrfbgp.Binding{
			VRFName: "tenant-a",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
			},
		}); err != nil {
			b.Fatalf("Bind tenant-a: %v", err)
		}
		a := NewApplier(fh, locs, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
		for _, ev := range events {
			a.Apply(ev)
		}
		if len(fh.v4created) != 1000 {
			b.Fatalf("installed L3 hosts = %d, want 1000", len(fh.v4created))
		}
	}
}
