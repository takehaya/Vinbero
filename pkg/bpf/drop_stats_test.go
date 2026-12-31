package bpf

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf/btf"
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
	var counters *btf.Enum
	if err := spec.Types.TypeByName("stats_counter", &counters); err != nil {
		t.Fatal(err)
	}
	if len(counters.Values) != StatsMax+1 {
		t.Fatalf("stats_counter has %d values, want %d including STATS_MAX", len(counters.Values), StatsMax+1)
	}
	for i, v := range counters.Values {
		want := "STATS_MAX"
		if i < StatsMax {
			want = "STATS_" + StatsCounterName[i]
		}
		if v.Name != want || v.Value != uint64(i) {
			t.Errorf("stats_counter[%d] = %s (%d), want %s (%d)", i, v.Name, v.Value, want, i)
		}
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

// On L2 and service return circuits the target counts the final action.
// An empty slot leaves the fallback drop to vinbero_main.
func TestCircuitActionCountedOnce(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	src, _ := ParseIPv6("fc00:2::100")
	segs, n, _ := ParseSegments([]string{"fc00:3::3"})
	const l2 = uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	check := func(vlan uint16, kind string, slot uint32, emptyReason string) {
		t.Helper()
		pkt := buildPlainIPv4(t)
		if vlan != 0 {
			var err error
			pkt, err = buildVlanTaggedIPv4Packet(vlan, net.ParseIP("10.0.0.9").To4(), net.ParseIP("172.0.2.1").To4())
			must(t, "build packet", err)
		}
		before := slotStatPackets(t, h.mapOps, kind, slot)
		delta := statDelta(t, h)
		ret, _ := h.runOnIfindex(pkt, 1)
		want := uint64(1)
		if emptyReason != "" {
			want = 0
			if got := delta(emptyReason); got != 1 || ret != XDP_DROP {
				t.Errorf("%s VLAN %d: empty slot returned %d, %s=%d, want DROP and 1", kind, vlan, ret, emptyReason, got)
			}
		}
		if got := slotStatPackets(t, h.mapOps, kind, slot) - before; got != want {
			t.Errorf("%s VLAN %d: slot %d ran %d times, want %d", kind, vlan, slot, got, want)
		}
		counter := map[uint32]string{XDP_DROP: "DROP", XDP_REDIRECT: "REDIRECT"}[ret]
		if rx, got := delta("RX_PACKETS"), delta(counter); rx != 1 || got != 1 {
			t.Errorf("VLAN %d: action %d, RX_PACKETS=%d %s=%d, want 1/1", vlan, ret, rx, counter, got)
		}
	}
	for _, vlan := range []uint16{0, 100} {
		h.createHeadendL2Entry(1, vlan, src, segs, n, 0)
		check(vlan, MapTypeHeadendL2, l2, "")
	}
	must(t, "empty L2 slot", h.objs.HeadendL2Progs.Delete(l2))
	check(0, MapTypeHeadendL2, l2, "SLOT_EMPTY_DROP")
	check(100, MapTypeHeadendL2, l2, "SLOT_EMPTY_DROP")

	// A service circuit takes precedence over an L2 circuit on the same port.
	for _, vlan := range []uint16{0, 100} {
		_, err := h.mapOps.CreateServiceIngress(1, vlan, &ServiceIngressEntry{
			Behavior: SvcRetAS, InnerTypeMask: SvcInnerIPv4,
			Encap: HeadendEntry{Mode: modeHEncaps, NumSegments: n, SrcAddr: src, Segments: segs},
		})
		must(t, "create service ingress", err)
		check(vlan, MapTypeServiceReturn, SvcRetAS, "")
	}
	must(t, "empty service slot", h.objs.ServiceReturnProgs.Delete(uint32(SvcRetAS)))
	check(100, MapTypeServiceReturn, SvcRetAS, "SERVICE_PROXY_DROP")
}

// A circuit selects a built-in L2 mode, but a known unicast destination
// can select a remote peer whose mode names an unregistered plugin.
func TestCircuitEmptyPeerSlot(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	src, _ := ParseIPv6("fc00:2::100")
	segs, n, _ := ParseSegments([]string{"fc00:3::3"})
	h.createHeadendL2Entry(1, 100, src, segs, n, 100)
	peer := &HeadendEntry{Mode: emptyHeadendSlot, NumSegments: n, SrcAddr: src, Segments: segs}
	must(t, "create peer", h.mapOps.CreateBdPeer(100, 1, peer, [ESILen]byte{}, segs[0], false))
	dst := net.HardwareAddr{0x02, 1, 2, 3, 4, 5}
	must(t, "remote FDB entry", h.mapOps.CreateFdb(100, dst, &FdbEntry{IsRemote: 1, PeerIndex: 1}))
	pkt := withVlanTag(buildPlainIPv4(t), 100)
	overrideDstMAC(pkt, dst)
	checkEmptyHeadendDrop(t, h, pkt, 1, MapTypeHeadendL2)
}

func checkEmptyHeadendDrop(t *testing.T, h *xdpTestHelper, pkt []byte, in uint32, kind string) {
	t.Helper()
	before := slotStatPackets(t, h.mapOps, kind, emptyHeadendSlot)
	delta := statDelta(t, h)
	ret, _ := h.runOnIfindex(pkt, in)
	if ret != XDP_DROP || delta("DROP") != 1 || delta("SLOT_EMPTY_DROP") != 1 || delta("PKT_PARSE_DROP") != 0 {
		t.Errorf("%s: action %d, DROP +%d, SLOT_EMPTY_DROP +%d, PKT_PARSE_DROP +%d, want DROP and 1/1/0",
			kind, ret, delta("DROP"), delta("SLOT_EMPTY_DROP"), delta("PKT_PARSE_DROP"))
	}
	if got := slotStatPackets(t, h.mapOps, kind, emptyHeadendSlot) - before; got != 0 {
		t.Errorf("%s: empty slot ran %d times", kind, got)
	}
}

// The tail-call epilogue counts DROP once. The decapsulator also records
// why it refused the packet, with or without an SRH.
func TestDropReasonStatsDecapHeaders(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	sid := vrfSelSID(1)
	prefix := sid.String() + "/128"
	check := func(name string, pkt []byte, reason string) {
		t.Helper()
		delta := statDelta(t, h)
		ret, _ := h.run(pkt)
		if ret != XDP_DROP || delta("DROP") != 1 || delta(reason) != 1 {
			t.Errorf("%s: action %d, DROP +%d, %s +%d, want drop and +1 each", name, ret, delta("DROP"), reason, delta(reason))
		}
	}
	adj, _ := ParseIPv6("fd00:5e::2")
	for _, c := range []struct {
		name           string
		action, flavor uint8
		aux            *SidAuxEntry
		wantProto      byte // 0 accepts both families
	}{
		{"DT4", actionEndDT4, 0, nil, 4},
		{"DT6", actionEndDT6, 0, nil, 41},
		{"DT46", actionEndDT46, 0, nil, 0},
		{"DX4", actionEndDX4, 0, nil, 4},
		{"DX6", actionEndDX6, 0, nil, 41},
		{"DX4 adjacency", actionEndDX4, 0, NewSidAuxDx4Nexthop([4]byte{10, 9, 0, 2}), 4},
		{"DX6 adjacency", actionEndDX6, 0, NewSidAuxNexthop(adj), 41},
		{"End USD", actionEnd, flavorUSD, nil, 0},
		{"End.X USD", actionEndX, flavorUSD, NewSidAuxNexthop(adj), 0},
	} {
		entry := &SidFunctionEntry{Action: c.action, Flavor: c.flavor}
		must(t, c.name, h.mapOps.CreateSidFunction(prefix, entry, c.aux, OwnerRPC))
		for _, form := range []struct {
			name  string
			noSRH bool
		}{{" SRH", false}, {" reduced", true}} {
			for _, proto := range []byte{4, 41} {
				pkt, _, _ := decapPacket(t, sid, proto == 4, form.noSRH)
				if c.wantProto != 0 && c.wantProto != proto {
					check(c.name+form.name+" wrong IP version", pkt, "DECAP_PROTO_DROP")
					continue
				}
				check(c.name+form.name+" short inner", pkt[:innerOffset(t, pkt)+12], "PKT_PARSE_DROP")
				if !form.noSRH {
					shortReason := "PKT_PARSE_DROP"
					if c.aux != nil || (c.action == actionEnd && c.flavor == flavorUSD) {
						shortReason = "SRH_INVALID_DROP"
					}
					check(c.name+" short SRH", pkt[:innerOffset(t, pkt)-1], shortReason)
					// Keep a valid inner packet at the declared offset, but
					// claim a second segment that would overlap it.
					pkt[ethHeaderLen+ipv6HeaderLen+4] = 1
					reason := "PKT_PARSE_DROP"
					if c.aux != nil || (c.action == actionEnd && c.flavor == flavorUSD) {
						reason = "SRH_INVALID_DROP" // checked before adjacency resolution
					}
					check(c.name+" Last Entry past SRH", pkt, reason)
					badPayload := append([]byte(nil), pkt...)
					binary.BigEndian.PutUint16(badPayload[ethHeaderLen+4:], srhBaseLen+ipv6AddrLen-1)
					check(c.name+" SRH past IPv6 Payload Length", badPayload, reason)
				}
			}
		}
		must(t, "delete "+c.name, h.mapOps.DeleteSidFunction(prefix, OwnerRPC))
	}

	frame, err := buildL2EncapsulatedPacket(net.ParseIP("fd00:1::1"), sid, []net.IP{sid}, 0, 100,
		net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), true)
	must(t, "build L2 packet", err)
	reduced, err := buildL2EncapsulatedPacketNoSRH(net.ParseIP("fd00:1::1"), sid, 100,
		net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), true)
	must(t, "build reduced L2 packet", err)
	for _, c := range []struct {
		name    string
		install func()
	}{
		{"DX2", func() { h.createSidFunctionWithOIF(prefix, actionEndDX2, 1) }},
		{"DX2V", func() { h.createSidFunctionWithTableID(prefix, actionEndDX2V, 10) }},
		{"DT2", func() { h.createSidFunctionWithBD(prefix, actionEndDT2, 100) }},
		{"DT2M", func() { h.createSidFunctionWithBD(prefix, actionEndDT2M, 100) }},
	} {
		c.install()
		check(c.name+" short SRH", frame[:innerOffset(t, frame)-1], "PKT_PARSE_DROP")
		check(c.name+" short Ethernet", frame[:innerOffset(t, frame)+12], "PKT_PARSE_DROP")
		check(c.name+" reduced short Ethernet", reduced[:innerOffset(t, reduced)+12], "PKT_PARSE_DROP")
		bad := append([]byte(nil), frame...)
		bad[ethHeaderLen+ipv6HeaderLen+4] = 1
		check(c.name+" Last Entry past SRH", bad, "PKT_PARSE_DROP")
		must(t, "delete "+c.name, h.mapOps.DeleteSidFunction(prefix, OwnerRPC))
	}
}
