package bpf

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func TestStatsCounterNamesSync(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatalf("LoadBpf: %v", err)
	}
	statsSpec, ok := spec.Maps["stats_map"]
	if !ok {
		t.Fatal("stats_map missing from BPF collection spec")
	}
	if int(statsSpec.MaxEntries) != StatsMax {
		t.Fatalf("StatsMax = %d, BPF stats_map max_entries = %d", StatsMax, statsSpec.MaxEntries)
	}
	seen := make(map[string]int, StatsMax)
	for i, name := range StatsCounterName {
		if name == "" {
			t.Errorf("StatsCounterName[%d] is empty", i)
		}
		if prev, dup := seen[name]; dup {
			t.Errorf("StatsCounterName[%d] duplicates [%d]: %q", i, prev, name)
		}
		seen[name] = i
	}
}

func TestDropReasonStats_VrfDenyAndVlanUnmapped(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	if err := h.mapOps.ResetStats(); err != nil {
		t.Fatalf("ResetStats: %v", err)
	}

	t.Run("vrf_default_deny", func(t *testing.T) {
		if err := h.mapOps.SetIngressPolicy(true, true, 0); err != nil {
			t.Fatalf("SetIngressPolicy: %v", err)
		}
		ret, _ := h.runOnIfindex(buildPlainIPv4(t), 1)
		if ret != XDP_DROP {
			t.Fatalf("default-deny action = %d, want XDP_DROP", ret)
		}
		got := readStatPackets(t, h)
		if got["VRF_DENY_DROP"] != 1 || got["DROP"] != 1 {
			t.Errorf("VRF_DENY_DROP=%d DROP=%d, want 1/1", got["VRF_DENY_DROP"], got["DROP"])
		}
	})

	t.Run("tenant_unmapped_vlan", func(t *testing.T) {
		if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
			t.Fatalf("SetIngressPolicy: %v", err)
		}
		if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: 0}: 1}); err != nil {
			t.Fatalf("SetIngressVrf: %v", err)
		}
		vlanPkt, err := buildVlanTaggedIPv4Packet(200, net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1"))
		if err != nil {
			t.Fatalf("buildVlanTaggedIPv4Packet: %v", err)
		}
		ret, _ := h.runOnIfindex(vlanPkt, 1)
		if ret != XDP_DROP {
			t.Fatalf("unmapped VLAN action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["VLAN_UNMAPPED_DROP"]; got != 1 {
			t.Errorf("VLAN_UNMAPPED_DROP = %d, want 1", got)
		}
	})
}

func TestDropReasonStats_HopLimitAndInvalidSRH(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	if err := h.mapOps.ResetStats(); err != nil {
		t.Fatalf("ResetStats: %v", err)
	}
	h.createSidFunction("fd00:1:100::2/128", actionEnd)

	t.Run("hop_limit_exhausted", func(t *testing.T) {
		pkt := endTestPacket(t, 1)
		setPktHopLimit(t, pkt, 1)
		ret, _ := h.run(pkt)
		if ret != XDP_DROP {
			t.Fatalf("hop-limit drop action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["HOP_LIMIT_DROP"]; got != 1 {
			t.Errorf("HOP_LIMIT_DROP = %d, want 1", got)
		}
	})

	t.Run("srh_invalid_sl", func(t *testing.T) {
		badSL := endTestPacket(t, 5)
		ret, _ := h.run(badSL)
		if ret != XDP_DROP {
			t.Fatalf("invalid SL action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["SRH_INVALID_DROP"]; got != 1 {
			t.Errorf("SRH_INVALID_DROP = %d, want 1", got)
		}
	})
}

func TestDropReasonStats_DecapProtoAndDx2vMiss(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	if err := h.mapOps.ResetStats(); err != nil {
		t.Fatalf("ResetStats: %v", err)
	}

	t.Run("dt46_unsupported_proto", func(t *testing.T) {
		h.createSidFunction("fd00:1:200::46/128", actionEndDT46)
		segs := []net.IP{net.ParseIP("fd00:1:200::46")}
		dt46Pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:200::46"), segs, 0)
		if err != nil {
			t.Fatalf("buildSRv6Packet: %v", err)
		}
		ret, _ := h.run(dt46Pkt)
		if ret != XDP_DROP {
			t.Fatalf("End.DT46 bad proto action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["DECAP_PROTO_DROP"]; got != 1 {
			t.Errorf("DECAP_PROTO_DROP = %d, want 1", got)
		}
	})

	t.Run("dx2v_unmapped_vlan", func(t *testing.T) {
		h.createSidFunctionWithTableID("fd00:1:200::22/128", actionEndDX2V, 7)
		dx2vPkt, err := buildL2EncapsulatedPacket(
			net.ParseIP("fd00:1:1::1"),
			net.ParseIP("fd00:1:200::22"),
			[]net.IP{net.ParseIP("fd00:1:200::22")},
			0,
			999,
			net.ParseIP("192.0.2.1"),
			net.ParseIP("192.0.2.2"),
			true,
		)
		if err != nil {
			t.Fatalf("buildL2EncapsulatedPacket: %v", err)
		}
		ret, _ := h.run(dx2vPkt)
		if ret != XDP_DROP {
			t.Fatalf("End.DX2V missing VLAN action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["VLAN_UNMAPPED_DROP"]; got != 1 {
			t.Errorf("VLAN_UNMAPPED_DROP = %d, want 1", got)
		}
	})
}

func TestDropReasonStats_FeatureDropCounters(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	if err := h.mapOps.ResetStats(); err != nil {
		t.Fatalf("ResetStats: %v", err)
	}

	t.Run("usid_invalid_aux", func(t *testing.T) {
		entry := &SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN)}
		if err := h.mapOps.CreateSidFunction("fd00:aaaa:b001::/48", entry, nil, OwnerRPC); err != nil {
			t.Fatalf("CreateSidFunction uN: %v", err)
		}
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP("fd00:aaaa:b001:b002::"), []net.IP{net.ParseIP("fd00:aaaa:b001:b002::")}, 0)
		if err != nil {
			t.Fatalf("buildSRv6Packet: %v", err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Fatalf("uN missing aux action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["USID_DROP"]; got != 1 {
			t.Errorf("USID_DROP = %d, want 1", got)
		}
	})

	t.Run("replace_csid_invalid_aux", func(t *testing.T) {
		entry := &SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE)}
		if err := h.mapOps.CreateSidFunction("fd00:bbbb:b001::/48", entry, nil, OwnerRPC); err != nil {
			t.Fatalf("CreateSidFunction End(REP): %v", err)
		}
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP("fd00:bbbb:b001::1"), []net.IP{net.ParseIP("fd00:bbbb:b001::1")}, 0)
		if err != nil {
			t.Fatalf("buildSRv6Packet: %v", err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Fatalf("End(REP) missing aux action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["REPLACE_CSID_DROP"]; got != 1 {
			t.Errorf("REPLACE_CSID_DROP = %d, want 1", got)
		}
	})

	t.Run("gtp_missing_aux", func(t *testing.T) {
		entry := &SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E)}
		if err := h.mapOps.CreateSidFunction("fd00:1:300::6e/128", entry, nil, OwnerRPC); err != nil {
			t.Fatalf("CreateSidFunction End.M.GTP6.E: %v", err)
		}
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP("fd00:1:300::6e"), []net.IP{net.ParseIP("fd00:1:300::6e")}, 0)
		if err != nil {
			t.Fatalf("buildSRv6Packet: %v", err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Fatalf("End.M.GTP6.E missing aux action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["GTP_DROP"]; got != 1 {
			t.Errorf("GTP_DROP = %d, want 1", got)
		}
	})

	t.Run("service_proxy_missing_aux", func(t *testing.T) {
		entry := &SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM)}
		if err := h.mapOps.CreateSidFunction("fd00:1:300::a1/128", entry, nil, OwnerRPC); err != nil {
			t.Fatalf("CreateSidFunction End.AM: %v", err)
		}
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP("fd00:1:300::a1"), []net.IP{net.ParseIP("fd00:1:300::a1")}, 0)
		if err != nil {
			t.Fatalf("buildSRv6Packet: %v", err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Fatalf("End.AM missing aux action = %d, want XDP_DROP", ret)
		}
		if got := readStatPackets(t, h)["SERVICE_PROXY_DROP"]; got != 1 {
			t.Errorf("SERVICE_PROXY_DROP = %d, want 1", got)
		}
	})
}

func TestDropReasonStats_DisabledStaysZero(t *testing.T) {
	h := newXDPTestHelper(t)
	if err := h.mapOps.ResetStats(); err != nil {
		t.Fatalf("ResetStats: %v", err)
	}
	h.createSidFunction("fd00:1:100::2/128", actionEnd)
	pkt := endTestPacket(t, 1)
	setPktHopLimit(t, pkt, 1)
	ret, _ := h.run(pkt)
	if ret != XDP_DROP {
		t.Fatalf("action = %d, want XDP_DROP", ret)
	}
	got := readStatPackets(t, h)
	if got["HOP_LIMIT_DROP"] != 0 || got["DROP"] != 0 {
		t.Errorf("HOP_LIMIT_DROP=%d DROP=%d with enable_stats=0, want 0/0", got["HOP_LIMIT_DROP"], got["DROP"])
	}
}

func TestDropReasonStats_EncapNoNeigh(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	enableIPv6Forwarding(t)

	dum := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "drnn-dum0"}}
	if err := netlink.LinkAdd(dum); err != nil {
		t.Skipf("cannot create dummy link: %v", err)
	}
	defer func() { _ = netlink.LinkDel(dum) }()
	if err := netlink.LinkSetUp(dum); err != nil {
		t.Fatalf("dummy up: %v", err)
	}
	addr, _ := netlink.ParseAddr("fd00:7777::1/64")
	if err := netlink.AddrAdd(dum, addr); err != nil {
		t.Fatalf("addr add: %v", err)
	}
	_, dstNet, _ := net.ParseCIDR("fd00:8888::/48")
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: dum.Attrs().Index,
		Dst:       dstNet,
		Gw:        net.ParseIP("fd00:7777::2"), // unresolved neighbor -> NO_NEIGH
	}); err != nil {
		t.Fatalf("route add: %v", err)
	}

	srcAddr, err := ParseIPv6("fd00:7777::1")
	if err != nil {
		t.Fatalf("ParseIPv6: %v", err)
	}
	segs, numSegs, err := ParseSegments([]string{"fd00:8888::1"})
	if err != nil {
		t.Fatalf("ParseSegments: %v", err)
	}

	t.Run("l3_headend_no_neigh_pass", func(t *testing.T) {
		if err := h.mapOps.ResetStats(); err != nil {
			t.Fatalf("ResetStats: %v", err)
		}
		entry := &HeadendEntry{
			Mode:        uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
			NumSegments: numSegs,
			SrcAddr:     srcAddr,
			Segments:    segs,
		}
		if err := h.mapOps.CreateHeadendV4("203.0.113.0/24", entry, OwnerRPC); err != nil {
			t.Fatalf("CreateHeadendV4: %v", err)
		}
		ret, _ := h.runOnIfindex(buildPlainIPv4(t), uint32(dum.Attrs().Index))
		if ret != XDP_PASS {
			t.Fatalf("L3 Headend NO_NEIGH action = %d, want XDP_PASS", ret)
		}
		got := readStatPackets(t, h)
		if got["ENCAP_NO_NEIGH_PASS"] != 1 || got["ENCAP_FIB_DROP"] != 0 {
			t.Errorf("ENCAP_NO_NEIGH_PASS=%d ENCAP_FIB_DROP=%d, want 1/0", got["ENCAP_NO_NEIGH_PASS"], got["ENCAP_FIB_DROP"])
		}
	})

	t.Run("l2_headend_strict_no_neigh_drop", func(t *testing.T) {
		if err := h.mapOps.ResetStats(); err != nil {
			t.Fatalf("ResetStats: %v", err)
		}
		entry := &HeadendEntry{
			Mode:        uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
			NumSegments: numSegs,
			SrcAddr:     srcAddr,
			Segments:    segs,
		}
		if err := h.mapOps.CreateHeadendL2(uint32(dum.Attrs().Index), 0, entry, [10]byte{}); err != nil {
			t.Fatalf("CreateHeadendL2: %v", err)
		}
		ret, _ := h.runOnIfindex(buildPlainIPv4(t), uint32(dum.Attrs().Index))
		if ret != XDP_DROP {
			t.Fatalf("L2 Headend NO_NEIGH action = %d, want XDP_DROP", ret)
		}
		got := readStatPackets(t, h)
		if got["ENCAP_FIB_DROP"] != 1 || got["ENCAP_NO_NEIGH_PASS"] != 0 {
			t.Errorf("ENCAP_FIB_DROP=%d ENCAP_NO_NEIGH_PASS=%d, want 1/0", got["ENCAP_FIB_DROP"], got["ENCAP_NO_NEIGH_PASS"])
		}
	})
}
