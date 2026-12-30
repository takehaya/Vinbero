package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
)

// tagFrame inserts an 802.1Q tag with vid after the MAC addresses of an
// untagged frame.
func tagFrame(pkt []byte, vid uint16) []byte {
	out := make([]byte, 0, len(pkt)+4)
	out = append(out, pkt[:12]...)
	out = append(out, 0x81, 0x00, byte(vid>>8), byte(vid))
	return append(out, pkt[12:]...)
}

// DT2 and DT2M share the same strip path at all three L3 offsets. Only
// the outer tags disappear, including when there is no SRH to strip.
func TestXDPProgDT2UnderlayTags(t *testing.T) {
	const src, sid = "fd00:1::1", "fd00:1:100::10"
	reduced, err := buildL2EncapsulatedPacketNoSRH(net.ParseIP(src), net.ParseIP(sid), 300,
		net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100"), true)
	must(t, "build reduced packet", err)
	inner := reduced[ethHeaderLen+ipv6HeaderLen:]
	full := encapInnerFrame(t, src, sid, inner)
	h := newXDPTestHelper(t)
	h.createFdbEntry(100, net.HardwareAddr(inner[:6]), 1)
	for _, action := range []uint8{actionEndDT2, actionEndDT2M} {
		h.createSidFunctionWithBD(sid+"/128", action, 100)
		for _, tc := range gtpTagCases {
			for _, pkt := range [][]byte{full, reduced} {
				ret, out := h.run(tc.tag(pkt))
				if ret != XDP_REDIRECT || !bytes.Equal(out, inner) {
					t.Errorf("action %d, %s, next header %d: got %d, want redirect with inner VLAN 300 intact",
						action, tc.name, pkt[ethHeaderLen+6], ret)
				}
			}
		}
		must(t, "delete SID", h.mapOps.DeleteSidFunction(sid+"/128", OwnerRPC))
	}
}

// A decapsulating SID on a VLAN-tagged underlay strips the tag with the
// outer headers; the Ethernet header it puts back must carry the inner
// packet's EtherType, not the tag's.
func TestXDPProgDecapOnTaggedUnderlaySetsEtherType(t *testing.T) {
	src := net.ParseIP("fd00:1::1")
	in6s, in6d := net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
	in4s, in4d := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")
	for _, c := range []struct {
		name    string
		install func(h *xdpTestHelper, sid string)
		inner   innerPacketType
		noSRH   bool
	}{
		{"End.DT6", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT6, 0) }, innerTypeIPv6, false},
		{"End.DT46 inner IPv6", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT46, 0) }, innerTypeIPv6, false},
		{"End.DX6", func(h *xdpTestHelper, sid string) { h.createSidFunction(sid+"/128", actionEndDX6) }, innerTypeIPv6, false},
		{"End USD inner IPv6", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithFlavor(sid+"/128", actionEnd, flavorUSD) }, innerTypeIPv6, false},
		{"End.DT6 without an SRH", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT6, 0) }, innerTypeIPv6, true},
		{"End.DT4", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT4, 0) }, innerTypeIPv4, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			sid := "fc00:d::1"
			c.install(h, sid)
			s, d := in6s, in6d
			if c.inner == innerTypeIPv4 {
				s, d = in4s, in4d
			}
			var pkt []byte
			var err error
			if c.noSRH {
				pkt, err = buildEncapsulatedPacketNoSRH(src, net.ParseIP(sid), s, d, c.inner)
			} else {
				pkt, err = buildEncapsulatedPacket(src, net.ParseIP(sid), []net.IP{net.ParseIP(sid)}, 0, s, d, c.inner)
			}
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(tagFrame(pkt, 100))
			if ret == XDP_DROP || ret == XDP_ABORTED {
				t.Fatalf("expected the decapsulated packet to be forwarded or passed, got %d", ret)
			}
			verifyDecapsulated(t, out, s, d, c.inner == innerTypeIPv4)
		})
	}
}

func etherTypeOf(pkt []byte) uint16 { return binary.BigEndian.Uint16(pkt[12:14]) }

// expectUntaggedRedirect checks that a forwarded frame left untagged: the
// Ethernet header, with the next hop's MACs dmac and smac, is followed by
// the IPv6 header whose destination is da.
func expectUntaggedRedirect(t *testing.T, ret uint32, out []byte, da net.IP, dmac, smac string) {
	t.Helper()
	if ret != XDP_REDIRECT {
		t.Fatalf("expected XDP_REDIRECT, got %d", ret)
	}
	if et := etherTypeOf(out); et != 0x86DD {
		t.Fatalf("EtherType = %#04x, want 0x86dd (the ingress VLAN tag popped)", et)
	}
	if got := outPktDA(t, out); !got.Equal(da) {
		t.Fatalf("DA at offset 14 = %v, want %v", got, da)
	}
	if d, s := net.HardwareAddr(out[0:6]).String(), net.HardwareAddr(out[6:12]).String(); d != dmac || s != smac {
		t.Fatalf("MACs %s <- %s, want %s <- %s", d, s, dmac, smac)
	}
}

// The MACs of the adjacencyEnv next hop and of the port towards it.
const (
	adjPeerMAC = "02:11:22:33:44:55"
	adjPortMAC = "02:ad:00:00:00:0a"
)

// Transit behaviors forward the packet they received without a new outer
// header. Received on a VLAN of the uplink, the frame leaves without that
// tag: the next hop is on whatever device the lookup chose.
func TestXDPProgTransitPopsIngressVlan(t *testing.T) {
	h := newXDPTestHelper(t)
	nexthop, _ := adjacencyEnv(t)
	linkA, err := netlink.LinkByName("uadj-a")
	if err != nil {
		t.Fatal(err)
	}
	_, shifted, _ := net.ParseCIDR("fd00:ad:2::/48")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: linkA.Attrs().Index, Dst: shifted, Gw: nexthop}); err != nil {
		t.Fatalf("route add: %v", err)
	}
	src := net.ParseIP("fd00:1:1::1")

	endSID := net.ParseIP("fd00:1:100::5")
	h.createSidFunction(endSID.String()+"/128", actionEnd)
	endXSID := net.ParseIP("fd00:1:100::8")
	var nh [16]byte
	copy(nh[:], nexthop.To16())
	h.createSidFunctionWithNexthop(endXSID.String()+"/128", actionEndX, nh)
	h.createSidFunctionUsid("fd00:ad:1::/48", actionEndUn, 0, [16]byte{}, usidBlockLenBytes)

	t.Run("End", func(t *testing.T) {
		pkt, err := buildSRv6Packet(src, endSID, []net.IP{nexthop, endSID}, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(tagFrame(pkt, 100))
		expectUntaggedRedirect(t, ret, out, nexthop, adjPeerMAC, adjPortMAC)
	})
	t.Run("End under two tags", func(t *testing.T) {
		pkt, err := buildSRv6Packet(src, endSID, []net.IP{nexthop, endSID}, 1)
		if err != nil {
			t.Fatal(err)
		}
		qinq := tagFrame(tagFrame(pkt, 100), 200)
		qinq[12], qinq[13] = 0x88, 0xa8 // outer tag 802.1ad
		ret, out := h.run(qinq)
		expectUntaggedRedirect(t, ret, out, nexthop, adjPeerMAC, adjPortMAC)
	})
	t.Run("End.X", func(t *testing.T) {
		next := net.ParseIP("fd00:1:200::1")
		pkt, err := buildSRv6Packet(src, endXSID, []net.IP{next, endXSID}, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(tagFrame(pkt, 100))
		expectUntaggedRedirect(t, ret, out, next, adjPeerMAC, adjPortMAC)
	})
	t.Run("uN shift", func(t *testing.T) {
		pkt, err := buildUsidIPv6Packet(src, net.ParseIP("fd00:ad:1:2::"), 64)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(tagFrame(pkt, 100))
		expectUntaggedRedirect(t, ret, out, net.ParseIP("fd00:ad:2::"), adjPeerMAC, adjPortMAC)
	})
	t.Run("handed to the kernel keeps its tag", func(t *testing.T) {
		unrouted := net.ParseIP("fd00:1:300::1")
		pkt, err := buildSRv6Packet(src, endSID, []net.IP{unrouted, endSID}, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(tagFrame(pkt, 100))
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS for an unrouted next segment, got %d", ret)
		}
		// The whole tagged frame as it came, but for the DA and the Segments
		// Left that End advanced (the hop limit is the kernel's to spend).
		want := tagFrame(pkt, 100)
		ip6 := ethHeaderLen + 4
		copy(want[ip6+24:ip6+40], unrouted.To16())
		want[ip6+ipv6HeaderLen+3] = 0
		if !bytes.Equal(out[:len(want)], want) {
			t.Fatalf("frame = % x\nwant    % x", out[:len(want)], want)
		}
	})
}

// End.AM forward hands the masqueraded packet to the service over its
// untagged circuit, so the underlay's tag stays behind.
func TestXDPProgEndAMForwardPopsIngressVlan(t *testing.T) {
	h := newXDPTestHelper(t)
	svc := &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, VlanIn: 7, InnerType: SvcInnerIPv6,
		Flags: SvcAuxFStaticMac, Dmac: [6]byte{0x02, 0, 0, 0, 0, 0x21}, Smac: [6]byte{0x02, 0, 0, 0, 0, 0x22},
	}
	if err := h.mapOps.CreateSidFunction("fc00:a15a::1/128", &SidFunctionEntry{Action: actionEndAM}, NewSidAuxService(svc), OwnerRPC); err != nil {
		t.Fatal(err)
	}
	final := net.ParseIP("fc00:3::3")
	segments := []net.IP{final, net.ParseIP("fc00:4::4"), net.ParseIP("fc00:a15a::1")}
	pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:a15a::1"), segments, 2,
		net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(tagFrame(pkt, 100))
	expectUntaggedRedirect(t, ret, out, final, "02:00:00:00:00:21", "02:00:00:00:00:22")
}

// H.Insert and End.B6 (insert) keep the packet's own IPv6 header and put
// its Ethernet header and tags back for the kernel; redirected to the
// uplink, the frame leaves without the customer's tag, as an H.Encaps does.
func TestXDPProgInsertPopsIngressVlan(t *testing.T) {
	h := newXDPTestHelper(t)
	nexthop, _ := adjacencyEnv(t)
	src, _ := ParseIPv6("fc00::1")
	segments, n, _ := ParseSegments([]string{nexthop.String()})

	t.Run("H.Insert", func(t *testing.T) {
		h.createHeadendEntryWithMode("2001:db8:99::/64", src, [16]byte{}, segments, n, false,
			vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT)
		pkt, err := buildSimpleIPv6Packet(net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:99::1"))
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(tagFrame(pkt, 100))
		expectUntaggedRedirect(t, ret, out, nexthop, adjPeerMAC, adjPortMAC)
		if nh := out[ethHeaderLen+6]; nh != 43 {
			t.Fatalf("next header = %d, want 43 (the inserted SRH)", nh)
		}
	})
	t.Run("End.B6", func(t *testing.T) {
		sid := net.ParseIP("fd00:1:100::b6")
		h.createSidFunctionB6(sid.String()+"/128", actionEndB6,
			uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT), src, segments, n)
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), sid, []net.IP{net.ParseIP("fd00:1:200::1"), sid}, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(tagFrame(pkt, 100))
		expectUntaggedRedirect(t, ret, out, nexthop, adjPeerMAC, adjPortMAC)
	})
}

// End.AM's return path de-masquerades the packet the service sends back on
// its circuit {port, VLAN 7} and forwards it; the uplink gets it without
// the circuit's tag.
func TestXDPProgEndAMReturnPopsCircuitVlan(t *testing.T) {
	h := newXDPTestHelper(t)
	nexthop, _ := adjacencyEnv(t)
	if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{
		Behavior: SvcRetAM, InnerTypeMask: SvcInnerIPv6,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.mapOps.DeleteServiceIngress(1, 7) })
	final := net.ParseIP("fc00:3::3")
	// As the forward direction left it: SL 1, DA masqueraded as
	// Segment List[0]. De-masquerading restores DA = Segment List[1].
	segments := []net.IP{final, nexthop, net.ParseIP("fc00:a15a::1")}
	pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), final, segments, 1,
		net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.runOnIfindex(tagFrame(pkt, 7), 1)
	expectUntaggedRedirect(t, ret, out, nexthop, adjPeerMAC, adjPortMAC)
}

// An unresolved adjacency neighbour hands the packet to tc, which sends it
// out of the adjacency's device: it must leave without the ingress tag,
// as a redirect does. uA and End.X(REP) rewrite the packet in place; the
// decapsulating paths drop the tag with the outer headers. A link-local
// adjacency, which every path hands over, classic End.X included, does the
// same.
func TestXDPProgAdjacencyHandOverPopsIngressVlan(t *testing.T) {
	requireScratchNetns(t)
	adjacencyEnv(t)
	veth, err := netlink.LinkByName("uadj-a")
	must(t, "uadj-a", err)
	type adjCase struct {
		path    adjPath
		nexthop string
		oif     uint32
	}
	var cases []adjCase
	for _, p := range adjPaths() {
		cases = append(cases, adjCase{p, adjUnresolved, 0})
	}
	for _, p := range append(adjPaths(), classicEndXPath()) {
		p.name += " link-local"
		cases = append(cases, adjCase{p, "fe80::99", uint32(veth.Attrs().Index)})
	}
	for _, c := range cases {
		p := c.path
		t.Run(p.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			var nh [16]byte
			copy(nh[:], net.ParseIP(c.nexthop).To16())
			p.install(h, nh, c.oif)
			pkt, err := p.build()
			must(t, "build", err)
			ret, out := h.run(tagFrame(pkt, 100))
			if ret != XDP_PASS {
				t.Fatalf("got %d, want XDP_PASS with the hand-over", ret)
			}
			_, frame := splitDecapMeta(t, out, decapKindAdj)
			want := uint16(0x86dd)
			if p.inner4 {
				want = 0x0800
			}
			if got := etherTypeOf(frame); got != want {
				t.Fatalf("EtherType = %#04x, want %#04x (ingress tag removed)", got, want)
			}
			p.checkLeaving(t, frame)
		})
	}
}
