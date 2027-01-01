package bpf

import (
	"bytes"
	"fmt"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestXDPProgEmptySlotMatrix(t *testing.T) {
	for _, action := range []string{"auto", "linux", "drop"} {
		for _, stats := range []uint8{0, 1} {
			t.Run(fmt.Sprintf("%s/stats%d", action, stats), func(t *testing.T) {
				port := slotEmptyEnv(t)
				constants := map[string]any{"enable_stats": stats}
				if action != "auto" {
					mode := map[string]uint64{"drop": 1, "linux": 2}[action]
					constants["empty_endpoint_slots"] = mode << (2 * (emptyEndpointSlot - EndpointPluginBase))
					constants["empty_headend_v4_slots"] = mode << (2 * (emptyHeadendSlot - HeadendPluginBase))
					constants["empty_headend_v6_slots"] = mode << (2 * (emptyHeadendSlot - HeadendPluginBase))
				}
				h := newXDPTestHelperWithConstants(t, constants)
				// The existing routes via .2 and ::2 lack neighbours. Add a resolved
				// route via .3 and ::3, and blackholes distinct from the local addresses.
				for _, r := range []struct{ prefix, gw string }{
					{"198.51.101.0/24", "10.95.0.3"}, {"2001:db8:5f::/48", "fd00:5e::3"},
					{"198.51.102.0/24", ""}, {"2001:db8:60::/48", ""},
				} {
					_, dst, err := net.ParseCIDR(r.prefix)
					must(t, "parse prefix", err)
					route := netlink.Route{Dst: dst, Type: unix.RTN_BLACKHOLE}
					if r.gw != "" {
						route = netlink.Route{Dst: dst, LinkIndex: int(port), Gw: net.ParseIP(r.gw)}
						must(t, "add neighbour", netlink.NeighAdd(&netlink.Neigh{LinkIndex: int(port), IP: route.Gw, State: netlink.NUD_PERMANENT, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 3}}))
					}
					must(t, "add route", netlink.RouteAdd(&route))
				}
				for _, c := range []struct {
					name, v4, v6 string
					forward      bool
				}{
					{"SUCCESS", "198.51.101.1", "2001:db8:5f::1", true},
					{"NO_NEIGH", "198.51.100.1", "2001:db8:5e::1", true},
					{"NOT_FWDED", "10.95.0.1", "fd00:5e::1", false},
					{"BLACKHOLE", "198.51.102.1", "2001:db8:60::1", false},
				} {
					checkEmptyDispatch(t, h, port, c.name, c.v4, c.v6, action == "drop", action == "auto" && c.forward, stats != 0)
				}
				for _, kind := range []string{MapTypeEndpoint, MapTypeHeadendV4, MapTypeHeadendV6} {
					if counts := slotCounts(t, h, kind); len(counts) != 0 {
						t.Errorf("empty %s slots recorded invocations: %v", kind, counts)
					}
				}
			})
		}
	}
}

func checkEmptyDispatch(t *testing.T, h *xdpTestHelper, port uint32, fib, v4, v6 string, drop, autoDrop, stats bool) {
	src, dst := net.ParseIP("2001:db8:1::1"), net.ParseIP(v6)
	check := func(path string, pkt []byte, tenant bool) {
		for tags := 0; tags <= 2; tags++ {
			name := fmt.Sprintf("%s/%s/%d", fib, path, tags)
			checkEmptyPacket(t, h, port, name, pkt, drop || (!tenant && autoDrop), stats)
			pkt = append(append([]byte{}, pkt[:12]...), append([]byte{0x81, 0, 0, 7}, pkt[12:]...)...)
		}
	}
	sid := v6 + "/128"
	h.createSidFunction(sid, emptyEndpointSlot)
	pkt, err := buildSRv6Packet(src, dst, []net.IP{net.ParseIP("fd00:1::9"), dst}, 1)
	must(t, "build SRH", err)
	check("SRH", pkt, false)
	pkt, err = buildEncapsulatedPacketNoSRH(src, dst, net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), innerTypeIPv4)
	must(t, "build no SRH", err)
	check("noSRH", pkt, false)
	must(t, "remove SID", h.mapOps.DeleteSidFunction(sid, OwnerRPC))
	for _, vrf := range []uint32{0, 7} {
		tenant := vrf != 0
		must(t, "set ingress VRF", h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: port}: vrf, {Ifindex: port, VlanId: 7}: vrf}))
		must(t, "set ingress policy", h.mapOps.SetIngressPolicy(tenant, false, 0))
		entry := &HeadendEntry{Mode: emptyHeadendSlot}
		must(t, "install IPv4", h.mapOps.CreateHeadendV4In(vrf, v4+"/32", entry, OwnerRPC))
		must(t, "install IPv6", h.mapOps.CreateHeadendV6In(vrf, sid, entry, OwnerRPC))
		pkt, err = buildSimpleIPv4Packet(net.ParseIP("10.1.1.1"), net.ParseIP(v4))
		must(t, "build IPv4", err)
		check(fmt.Sprintf("v4-vrf%d", vrf), pkt, tenant)
		pkt, err = buildSimpleIPv6Packet(src, dst)
		must(t, "build IPv6", err)
		check(fmt.Sprintf("v6-vrf%d", vrf), pkt, tenant)
		must(t, "remove IPv4", h.mapOps.DeleteHeadendV4In(vrf, v4+"/32", OwnerRPC))
		must(t, "remove IPv6", h.mapOps.DeleteHeadendV6In(vrf, sid, OwnerRPC))
	}
	must(t, "disable ingress policy", h.mapOps.SetIngressPolicy(false, false, 0))
}

func checkEmptyPacket(t *testing.T, h *xdpTestHelper, port uint32, name string, pkt []byte, drop, stats bool) {
	before, err := h.mapOps.ReadStats()
	must(t, "read stats", err)
	ret, out := h.runOnIfindex(pkt, port)
	want := uint32(XDP_PASS)
	if drop {
		want = XDP_DROP
	}
	if ret != want || !bytes.Equal(out, pkt) {
		t.Errorf("%s: action=%d want %d, lengths %d/%d, unchanged=%v", name, ret, want, len(out), len(pkt), bytes.Equal(out, pkt))
	}
	after, err := h.mapOps.ReadStats()
	must(t, "read stats", err)
	for i, s := range after {
		var n uint64
		if stats && (s.Name == "RX_PACKETS" || (!drop && s.Name == "PASS") || (drop && (s.Name == "DROP" || s.Name == "SLOT_EMPTY_DROP"))) {
			n = 1
		}
		if s.Packets-before[i].Packets != n || s.Bytes-before[i].Bytes != n*uint64(len(pkt)) {
			t.Errorf("%s: %s grew by %d packets, %d bytes, want %d packets of %d bytes", name, s.Name, s.Packets-before[i].Packets, s.Bytes-before[i].Bytes, n, len(pkt))
		}
	}
}

// Only linux bypasses the covering headend. A registered program runs
// before the empty-slot policy, which applies again after removal.
func TestXDPProgEmptySlotCoverAndReuse(t *testing.T) {
	port := slotEmptyEnv(t)
	h := newXDPTestHelperWithConstants(t, map[string]any{
		"enable_stats":           uint8(1),
		"empty_endpoint_slots":   uint64(2 | 1<<4),
		"empty_headend_v4_slots": uint64(1),
		"empty_headend_v6_slots": uint64(1),
	})
	dst := net.ParseIP("fd00:5e::1")
	pkt, err := buildSRv6Packet(net.ParseIP("2001:db8:1::1"), dst, []net.IP{net.ParseIP("fd00:1::9"), dst}, 1)
	must(t, "build SRH", err)
	must(t, "install covering entry", h.mapOps.CreateHeadendV6In(0, "fd00:5e::/64", &HeadendEntry{Mode: HeadendPluginBase}, OwnerRPC))
	const sid = "fd00:5e::1/128"
	h.createSidFunction(sid, EndpointPluginBase+1)
	checkEmptyPacket(t, h, port, "auto reaches headend", pkt, true, true)
	must(t, "remove SID", h.mapOps.DeleteSidFunction(sid, OwnerRPC))
	h.createSidFunction(sid, EndpointPluginBase)
	checkEmptyPacket(t, h, port, "linux skips headend", pkt, false, true)
	must(t, "remove SID", h.mapOps.DeleteSidFunction(sid, OwnerRPC))
	pass := newSlotFloorProgram(t)
	checkReuse := func(kind string, slot uint32, pkt []byte) {
		t.Helper()
		for range 2 {
			must(t, "register", h.mapOps.RegisterPlugin(kind, slot, pass.FD()))
			if ret, _ := h.runOnIfindex(pkt, port); ret != XDP_PASS {
				t.Fatalf("occupied %s slot %d: action %d", kind, slot, ret)
			}
			must(t, "unregister", h.mapOps.UnregisterPlugin(kind, slot))
			checkEmptyPacket(t, h, port, kind+" empty again", pkt, true, true)
		}
	}
	checkReuse(MapTypeHeadendV6, HeadendPluginBase, pkt)
	must(t, "remove covering entry", h.mapOps.DeleteHeadendV6In(0, "fd00:5e::/64", OwnerRPC))
	h.createSidFunction(sid, EndpointPluginBase+2)
	checkReuse(MapTypeEndpoint, EndpointPluginBase+2, pkt)
	noSRH, err := buildEncapsulatedPacketNoSRH(net.ParseIP("2001:db8:1::1"), dst, net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), innerTypeIPv4)
	must(t, "build no SRH", err)
	checkReuse(MapTypeEndpoint, EndpointPluginBase+2, noSRH)
	must(t, "install IPv4", h.mapOps.CreateHeadendV4In(0, "10.95.0.1/32", &HeadendEntry{Mode: HeadendPluginBase}, OwnerRPC))
	v4, err := buildSimpleIPv4Packet(net.ParseIP("10.1.1.1"), net.ParseIP("10.95.0.1"))
	must(t, "build IPv4", err)
	checkReuse(MapTypeHeadendV4, HeadendPluginBase, v4)
}

// The ingress port belongs to a bridge. Only the bridge is in the VRF.
// A FIB lookup on the port sees the main table's route even though Linux
// owns the SID on the bridge in the VRF.
func TestXDPProgEmptySlotStackedVRF(t *testing.T) {
	inNewNetns(t)
	if !ipTry("link", "add", "blue", "type", "vrf", "table", "101") {
		t.Skip("VRF unavailable")
	}
	ipCmd(t, "link", "add", "br0", "type", "bridge")
	ipCmd(t, "link", "add", "slot-tx", "type", "veth", "peer", "name", "slot-rx")
	ipCmd(t, "link", "set", "br0", "master", "blue")
	ipCmd(t, "link", "set", "slot-rx", "master", "br0")
	ipCmd(t, "link", "add", "slot-out", "type", "veth", "peer", "name", "slot-sink")
	for _, dev := range []string{"blue", "br0", "slot-rx", "slot-tx", "slot-out", "slot-sink"} {
		ipCmd(t, "link", "set", dev, "up")
	}
	ipCmd(t, "addr", "add", "fd00:1::1/64", "dev", "br0", "nodad")
	ipCmd(t, "addr", "add", "fd00:2::1/64", "dev", "slot-out", "nodad")
	ipCmd(t, "neigh", "add", "fd00:2::2", "lladdr", "02:01:02:03:04:05", "dev", "slot-out")
	ipCmd(t, "-6", "route", "add", "2001:db8::/32", "via", "fd00:2::2")
	attrs := func(name string) *netlink.LinkAttrs {
		l, err := netlink.LinkByName(name)
		must(t, name, err)
		return l.Attrs()
	}
	port := uint32(attrs("slot-rx").Index)
	src := net.ParseIP("fd00:1::2")
	h := newXDPTestHelperWithConstants(t, map[string]any{
		"enable_stats": uint8(1), "empty_endpoint_slots": uint64(2<<2 | 1<<4), "empty_headend_v6_slots": uint64(2),
	})
	for i, action := range []string{"auto", "linux", "drop"} {
		sid := fmt.Sprintf("2001:db8::%d", i+1)
		ipCmd(t, "addr", "add", sid+"/128", "dev", "br0", "nodad")
		h.createSidFunction(sid+"/128", uint8(EndpointPluginBase+i))
		dst := net.ParseIP(sid)
		pkt, err := buildSRv6Packet(src, dst, []net.IP{net.ParseIP("fd00:1::9"), dst}, 1)
		must(t, "build SID", err)
		checkEmptyPacket(t, h, port, action, pkt, action != "linux", true)
	}

	// Exercise Linux after a tenant headend pass on the wire. An open VRF
	// falls through to main, an unreachable default closes it.
	must(t, "set policy", h.mapOps.SetIngressPolicy(true, false, 0))
	must(t, "set VRF", h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: port}: 7}))
	must(t, "install headend", h.mapOps.CreateHeadendV6In(7, "2001:db8::/32", &HeadendEntry{Mode: HeadendPluginBase}, OwnerRPC))
	x, err := link.AttachXDP(link.XDPOptions{Program: h.objs.VinberoMain, Interface: int(port), Flags: link.XDPGenericMode})
	must(t, "attach XDP", err)
	t.Cleanup(func() { _ = x.Close() })
	pkt, err := buildSimpleIPv6Packet(src, net.ParseIP("2001:db8::99"))
	must(t, "build IPv6", err)
	copy(pkt, attrs("br0").HardwareAddr)
	copy(pkt[6:], attrs("slot-tx").HardwareAddr)
	proto := htons(unix.ETH_P_IPV6)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, int(proto))
	must(t, "packet socket", err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	must(t, "bind sink", unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: attrs("slot-sink").Index, Protocol: proto}))
	for _, closed := range []bool{false, true} {
		if closed {
			ipCmd(t, "-6", "route", "add", "unreachable", "default", "table", "101")
		}
		before := readStatPackets(t, h)["PASS"]
		must(t, "send frame", unix.Sendto(fd, pkt, 0, &unix.SockaddrLinklayer{Ifindex: attrs("slot-tx").Index, Protocol: proto}))
		out := rhRecv(t, fd, func(f []byte) bool { return len(f) == len(pkt) && bytes.Equal(f[22:], pkt[22:]) })
		if (out == nil) != closed || out != nil && out[21] != pkt[21]-1 {
			t.Errorf("closed=%t, frame on main egress=%x", closed, out)
		}
		if readStatPackets(t, h)["PASS"] <= before {
			t.Errorf("closed=%t, XDP did not pass the packet", closed)
		}
	}
}

// Exercise the error edge of all four context writers. A missing key in a
// hash stands in for a failed lookup of the per-CPU array's single element.
func TestXDPProgEmptySlotMissingContext(t *testing.T) {
	// With linux, even an erroneous fallthrough to the policy would
	// re-read the missing context and count the same parse drop.
	for _, policy := range []string{"auto", "linux"} {
		t.Run(policy, func(t *testing.T) {
			checkMissingSlotContext(t, policy)
		})
	}
}

func checkMissingSlotContext(t *testing.T, policy string) {
	spec, err := LoadBpf()
	must(t, "load spec", err)
	spec.Maps["tailcall_ctx_map"].Type = ebpf.PerCPUHash
	must(t, "stats", spec.Variables["enable_stats"].Set(uint8(1)))
	if policy == "linux" {
		for _, name := range []string{"empty_endpoint_slots", "empty_headend_v4_slots", "empty_headend_v6_slots"} {
			must(t, "set linux", spec.Variables[name].Set(uint64(2)))
		}
	}
	objs := &BpfObjects{}
	must(t, "load dispatcher", spec.LoadAndAssign(objs, nil))
	t.Cleanup(func() { _ = objs.Close() })
	h := &xdpTestHelper{t: t, objs: objs, mapOps: NewMapOperations(objs)}
	dst := net.ParseIP("2001:db8::1")
	src := net.ParseIP("fd00::1")
	h.createSidFunction("2001:db8::1/128", EndpointPluginBase)
	entry := &HeadendEntry{Mode: HeadendPluginBase}
	must(t, "v4", h.mapOps.CreateHeadendV4In(0, "192.0.2.1/32", entry, OwnerRPC))
	must(t, "v6", h.mapOps.CreateHeadendV6In(0, "2001:db8::2/128", entry, OwnerRPC))
	check := func(pkt []byte, err error) {
		t.Helper()
		must(t, "build packet", err)
		before := readStatPackets(t, h)
		ret, _ := h.run(pkt)
		after := readStatPackets(t, h)
		if ret != XDP_DROP || after["PKT_PARSE_DROP"] != before["PKT_PARSE_DROP"]+1 || after["SLOT_EMPTY_DROP"] != 0 {
			t.Fatalf("action=%d parse=%d empty=%d", ret, after["PKT_PARSE_DROP"], after["SLOT_EMPTY_DROP"])
		}
	}
	check(buildSRv6Packet(src, dst, []net.IP{src, dst}, 1))
	check(buildEncapsulatedPacketNoSRH(src, dst, net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), innerTypeIPv4))
	check(buildSimpleIPv4Packet(net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.1")))
	check(buildSimpleIPv6Packet(src, net.ParseIP("2001:db8::2")))
}
