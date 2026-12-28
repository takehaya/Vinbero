package apply

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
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
	WithImportStats()(a)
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

	if n := a.ImportStats().IRBHosts; n != 2 {
		t.Fatalf("IRB hosts = %d, want 2", n)
	}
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
	rt2Moved.IsWithdraw = true
	rt2V6.IsWithdraw = true
	a.Apply(rt2Moved)
	a.Apply(rt2V6)
	if n := a.ImportStats().IRBHosts; n != 0 {
		t.Fatalf("IRB hosts after withdrawal = %d", n)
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

type fakeIRBNeighKey struct {
	ifindex int
	ip      netip.Addr
}

type fakeIRBNeighOps struct {
	mu       sync.Mutex
	entries  map[fakeIRBNeighKey]net.HardwareAddr
	manual   map[fakeIRBNeighKey]net.HardwareAddr // operator manual NUD_PERMANENT (not returned by ListPermanentLearnedNeigh)
	setCalls int
	delCalls int
	setErr   error
	delErr   error
}

func newFakeIRBNeighOps() *fakeIRBNeighOps {
	return &fakeIRBNeighOps{
		entries: make(map[fakeIRBNeighKey]net.HardwareAddr),
		manual:  make(map[fakeIRBNeighKey]net.HardwareAddr),
	}
}

func (f *fakeIRBNeighOps) SetPermanentNeigh(sviIfindex int, ip netip.Addr, mac net.HardwareAddr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setCalls++
	if f.setErr != nil {
		return f.setErr
	}
	f.entries[fakeIRBNeighKey{sviIfindex, ip.Unmap()}] = append(net.HardwareAddr(nil), mac...)
	return nil
}

func (f *fakeIRBNeighOps) DelPermanentNeigh(sviIfindex int, ip netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delCalls++
	if f.delErr != nil {
		return f.delErr
	}
	delete(f.entries, fakeIRBNeighKey{sviIfindex, ip.Unmap()})
	return nil
}

func (f *fakeIRBNeighOps) ListPermanentLearnedNeigh(sviIfindex int) (map[netip.Addr]net.HardwareAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[netip.Addr]net.HardwareAddr)
	for k, mac := range f.entries {
		if k.ifindex == sviIfindex {
			out[k.ip] = append(net.HardwareAddr(nil), mac...)
		}
	}
	return out, nil
}

func (f *fakeIRBNeighOps) get(ifindex int, ip string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	mac, ok := f.entries[fakeIRBNeighKey{ifindex, netip.MustParseAddr(ip).Unmap()}]
	if !ok {
		return "", false
	}
	return mac.String(), true
}

func TestApplier_EVPNIRB_SVINeighborLifecycleAndTieBreak(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100, Ifindex: 40}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00",
		AnycastIPv4: "10.10.0.1/24", AnycastIPv6: "2001:db8:10::1/64",
		Mode: vrf.IRBModeAsymmetric,
	}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	neighOps := newFakeIRBNeighOps()
	// Simulate an operator manual permanent neighbor (must never be touched by Clear/CleanupFIB).
	neighOps.manual[fakeIRBNeighKey{50, netip.MustParseAddr("10.10.0.250")}] = net.HardwareAddr{0x02, 0x99, 0x99, 0x99, 0x99, 0x99}

	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithIRBNeighOps(neighOps), WithImportStats())
	src1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	src2 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}

	// 1. L2-only RT2 MAC+IP (NO L3SRv6SID!) installs SVI permanent neighbor + FDB, zero L3 host routes.
	rt2PE1 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65001:100",
			RTs: []string{"65000:100"}, MAC: "02:aa:bb:cc:dd:01", IPAddr: "10.10.0.10",
			SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		},
	}
	a.Apply(rt2PE1)
	if got, ok := neighOps.get(50, "10.10.0.10"); !ok || got != "02:aa:bb:cc:dd:01" {
		t.Fatalf("SVI neigh for L2-only RT2 = (%q, %v), want 02:aa:bb:cc:dd:01", got, ok)
	}
	if len(fh.v4created) != 0 {
		t.Fatalf("L2-only RT2 must not install headend_v4_map entry: %+v", fh.v4created)
	}

	// 2. IPv6 L2-only RT2 MAC+IP also installs cleanly.
	rt2V6 := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src1,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65001:100",
			RTs: []string{"65000:100"}, MAC: "02:aa:bb:cc:dd:01", IPAddr: "2001:0db8:10::0010",
			SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		},
	}
	a.Apply(rt2V6)
	if n := a.ImportStats().SVINeighbors; n != 2 {
		t.Fatalf("SVI neighbours = %d, want 2", n)
	}
	if got, ok := neighOps.get(50, "2001:db8:10::10"); !ok || got != "02:aa:bb:cc:dd:01" {
		t.Fatalf("SVI IPv6 neigh = (%q, %v), want 02:aa:bb:cc:dd:01", got, ok)
	}

	// 3. Anycast GW IP and Anycast GW MAC must NEVER be installed as SVI neighbors.
	for _, gwEv := range []bgp.RouteEvent{
		{Family: bgp.FamilyEVPN, Source: src1, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65001:100", RTs: []string{"65000:100"},
			MAC: "02:aa:bb:cc:dd:88", IPAddr: "10.10.0.1", SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		}},
		{Family: bgp.FamilyEVPN, Source: src1, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65001:100", RTs: []string{"65000:100"},
			MAC: "02:aa:bb:cc:dd:88", IPAddr: "2001:db8:10::1", SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		}},
		{Family: bgp.FamilyEVPN, Source: src1, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65001:100", RTs: []string{"65000:100"},
			MAC: "02:00:00:00:01:00", IPAddr: "10.10.0.77", SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		}},
	} {
		a.Apply(gwEv)
	}
	if _, ok := neighOps.get(50, "10.10.0.1"); ok {
		t.Error("Anycast GW IPv4 installed as SVI neighbor")
	}
	if _, ok := neighOps.get(50, "2001:db8:10::1"); ok {
		t.Error("Anycast GW IPv6 installed as SVI neighbor")
	}
	if _, ok := neighOps.get(50, "10.10.0.77"); ok {
		t.Error("Anycast GW MAC installed as SVI neighbor")
	}

	// 4. Host MAC move: newer advertisement on PE2 (higher macPlace seq) updates SVI neighbor immediately.
	rt2PE2Moved := bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src2,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65002:100",
			RTs: []string{"65000:100"}, MAC: "02:aa:bb:cc:dd:02", IPAddr: "10.10.0.10",
			SRv6SID: "fd00:2:2:d2::", NextHop: "fd00::2",
		},
	}
	a.Apply(rt2PE2Moved)
	if got, ok := neighOps.get(50, "10.10.0.10"); !ok || got != "02:aa:bb:cc:dd:02" {
		t.Fatalf("after MAC move SVI neigh = (%q, %v), want 02:aa:bb:cc:dd:02", got, ok)
	}

	// Withdrawing old PE1 route keeps PE2's neighbor intact.
	rt2PE1Wd := rt2PE1
	rt2PE1Wd.IsWithdraw = true
	a.Apply(rt2PE1Wd)
	if got, ok := neighOps.get(50, "10.10.0.10"); !ok || got != "02:aa:bb:cc:dd:02" {
		t.Fatalf("after old PE1 withdraw SVI neigh = (%q, %v), want 02:aa:bb:cc:dd:02", got, ok)
	}

	// Withdrawing last PE2 route deletes the SVI neighbor.
	rt2PE2Wd := rt2PE2Moved
	rt2PE2Wd.IsWithdraw = true
	a.Apply(rt2PE2Wd)
	if _, ok := neighOps.get(50, "10.10.0.10"); ok {
		t.Fatal("SVI neigh not deleted after last RT2 withdraw")
	}

	// 5. All-Active multi-PE (same MAC + IP from 2 PEs): per-ES mass withdraw of PE1 keeps PE2's SVI neighbor without flap.
	esi := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	for _, s := range []struct {
		src bgp.PathSource
		rd  string
		sid string
		nh  string
	}{
		{src1, "65001:100", "fd00:1:1:d2::", "fd00::1"},
		{src2, "65002:100", "fd00:2:2:d2::", "fd00::2"},
	} {
		a.Apply(bgp.RouteEvent{
			Family: bgp.FamilyEVPN, Source: s.src,
			EVPN: &bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetAD, RD: s.rd,
				EthernetTag: bgp.EVPNMaxEthernetTag, ESI: esi, NextHop: s.nh,
			},
		})
		a.Apply(bgp.RouteEvent{
			Family: bgp.FamilyEVPN, Source: s.src,
			EVPN: &bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeMACIP, RD: s.rd, RTs: []string{"65000:100"},
				ESI: esi, MAC: "02:aa:bb:cc:dd:03", IPAddr: "10.10.0.30",
				SRv6SID: s.sid, NextHop: s.nh,
			},
		})
	}
	if got, ok := neighOps.get(50, "10.10.0.30"); !ok || got != "02:aa:bb:cc:dd:03" {
		t.Fatalf("All-Active SVI neigh = (%q, %v), want 02:aa:bb:cc:dd:03", got, ok)
	}
	delBefore := neighOps.delCalls
	// Per-ES mass withdraw from PE1 -> PE2 still backs it, zero delete flap.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src1, IsWithdraw: true,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: "65001:100",
			EthernetTag: bgp.EVPNMaxEthernetTag, ESI: esi, NextHop: "fd00::1",
		},
	})
	if neighOps.delCalls != delBefore {
		t.Errorf("All-Active PE1 mass withdraw flapped SVI neighbor (delCalls %d -> %d)", delBefore, neighOps.delCalls)
	}
	if got, ok := neighOps.get(50, "10.10.0.30"); !ok || got != "02:aa:bb:cc:dd:03" {
		t.Fatalf("All-Active SVI neigh lost after PE1 mass withdraw: (%q, %v)", got, ok)
	}

	// 6. ClearIRBNeighborsForBD removes all learned permanent entries and preserves active contribs for SyncIRBNeighborsForBD.
	a.ClearIRBNeighborsForBD(100, 50)
	if n := a.ImportStats().SVINeighbors; n != 0 {
		t.Fatalf("SVI neighbours after cleanup = %d", n)
	}
	if len(neighOps.entries) != 0 {
		t.Fatalf("ClearIRBNeighborsForBD left entries: %+v", neighOps.entries)
	}
	if len(neighOps.manual) != 1 {
		t.Fatal("ClearIRBNeighborsForBD touched manual entry")
	}
	a.SyncIRBNeighborsForBD(100)
	if _, ok := neighOps.get(50, "2001:db8:10::10"); !ok {
		t.Fatal("SyncIRBNeighborsForBD did not repopulate IPv6 neighbor")
	}
	if _, ok := neighOps.get(50, "10.10.0.30"); !ok {
		t.Fatal("SyncIRBNeighborsForBD did not repopulate All-Active IPv4 neighbor")
	}

	// 7. Transient SetPermanentNeigh failure retries via ReconcileTracked and converges.
	neighOps.mu.Lock()
	neighOps.setErr = errors.New("netlink busy")
	neighOps.mu.Unlock()
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, Source: src2,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65002:100", RTs: []string{"65000:100"},
			MAC: "02:aa:bb:cc:dd:44", IPAddr: "10.10.0.44", SRv6SID: "fd00:2:2:d2::", NextHop: "fd00::2",
		},
	})
	if _, ok := neighOps.get(50, "10.10.0.44"); ok {
		t.Fatal("expected SetPermanentNeigh failure to leave 10.10.0.44 uninstalled")
	}
	neighOps.mu.Lock()
	neighOps.setErr = nil
	neighOps.mu.Unlock()
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked retry: %v", err)
	}
	if got, ok := neighOps.get(50, "10.10.0.44"); !ok || got != "02:aa:bb:cc:dd:44" {
		t.Fatalf("after ReconcileTracked SVI neigh = (%q, %v), want 02:aa:bb:cc:dd:44", got, ok)
	}

	// 8. CleanupFIB removes every learned SVI neighbor cleanly.
	if err := a.CleanupFIB(); err != nil {
		t.Fatalf("CleanupFIB: %v", err)
	}
	if len(neighOps.entries) != 0 {
		t.Fatalf("CleanupFIB left SVI neighbors: %+v", neighOps.entries)
	}
}

// TestApplier_EVPNIRB_SyncReinstallsAfterKernelFlush verifies that
// SyncIRBNeighborsForBD re-installs all remote SVI permanent neighbors even
// when the applier ledger already records the same {ifindex, mac} — e.g. after
// VrfIrbAttach re-enslaves the bridge to another L3 VRF and the kernel flushes
// the SVI's neighbor table. Also verifies retry recovery when that forced
// reinstall fails transiently.
func TestApplier_EVPNIRB_SyncReinstallsAfterKernelFlush(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100, Ifindex: 40}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetDevice("tenant-b", vrf.Device{TableID: 101, Ifindex: 41}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00",
		AnycastIPv4: "10.10.0.1/24", Mode: vrf.IRBModeAsymmetric,
	}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	neighOps := newFakeIRBNeighOps()
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithIRBNeighOps(neighOps))

	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65001:100",
			RTs: []string{"65000:100"}, MAC: "02:aa:bb:cc:dd:01", IPAddr: "10.10.0.10",
			SRv6SID: "fd00:1:1:d2::", NextHop: "fd00::1",
		},
	})
	if got, ok := neighOps.get(50, "10.10.0.10"); !ok || got != "02:aa:bb:cc:dd:01" {
		t.Fatalf("initial SVI neigh = (%q, %v), want 02:aa:bb:cc:dd:01", got, ok)
	}

	// Simulate kernel neighbor flush caused by re-attaching IRB to tenant-b.
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF: "tenant-b", AnycastMAC: "02:00:00:00:01:00",
		AnycastIPv4: "10.10.0.1/24", Mode: vrf.IRBModeAsymmetric,
	}); err != nil {
		t.Fatal(err)
	}
	neighOps.mu.Lock()
	clear(neighOps.entries)
	neighOps.mu.Unlock()

	a.SyncIRBNeighborsForBD(100)
	if got, ok := neighOps.get(50, "10.10.0.10"); !ok || got != "02:aa:bb:cc:dd:01" {
		t.Fatalf("after kernel flush + SyncIRBNeighborsForBD: SVI neigh = (%q, %v), want 02:aa:bb:cc:dd:01", got, ok)
	}

	// Simulate kernel flush + transient netlink error during forced Sync ->
	// ReconcileTracked must NOT short-circuit and must reinstall once error clears.
	neighOps.mu.Lock()
	clear(neighOps.entries)
	neighOps.setErr = errors.New("temporary netlink error")
	neighOps.mu.Unlock()

	a.SyncIRBNeighborsForBD(100)
	if _, ok := neighOps.get(50, "10.10.0.10"); ok {
		t.Fatal("expected failed forced sync to leave entry absent")
	}
	neighOps.mu.Lock()
	neighOps.setErr = nil
	neighOps.mu.Unlock()

	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked after failed forced sync: %v", err)
	}
	if got, ok := neighOps.get(50, "10.10.0.10"); !ok || got != "02:aa:bb:cc:dd:01" {
		t.Fatalf("after ReconcileTracked: SVI neigh = (%q, %v), want 02:aa:bb:cc:dd:01", got, ok)
	}
}
