package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// A SID that ends the segment list (a decapsulation or a cross-connect)
// discards a packet whose SRH still has Segments Left above 0 (RFC 8986
// Sec.4.4-4.12, S02-S04), and counts it. Passing it would have the kernel
// forward it unchanged, or advance its segment list as an End would.
func TestXDPProgTerminalSIDDropsSegmentsLeft(t *testing.T) {
	const sid = "fd00:1:5e::10"
	segs := []net.IP{net.ParseIP("fd00:1:5e::20"), net.ParseIP(sid)}
	l3 := func(inner innerPacketType) func(t *testing.T) []byte {
		return func(t *testing.T) []byte {
			src, dst := net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100")
			if inner == innerTypeIPv6 {
				src, dst = net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:2::1")
			}
			pkt, err := buildEncapsulatedPacket(net.ParseIP("fd00:1:1::1"), net.ParseIP(sid), segs, 1, src, dst, inner)
			must(t, "build the packet", err)
			return pkt
		}
	}
	l2 := func(t *testing.T) []byte {
		pkt, err := buildL2EncapsulatedPacket(net.ParseIP("fd00:1:1::1"), net.ParseIP(sid), segs, 1, 100,
			net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100"), true)
		must(t, "build the packet", err)
		return pkt
	}

	for _, c := range []struct {
		name    string
		install func(h *xdpTestHelper)
		build   func(t *testing.T) []byte
	}{
		{"End.DX4", func(h *xdpTestHelper) { h.createSidFunction(sid+"/128", actionEndDX4) }, l3(innerTypeIPv4)},
		{"End.DX6", func(h *xdpTestHelper) { h.createSidFunction(sid+"/128", actionEndDX6) }, l3(innerTypeIPv6)},
		{"End.DT4", func(h *xdpTestHelper) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT4, 0) }, l3(innerTypeIPv4)},
		{"End.DT6", func(h *xdpTestHelper) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT6, 0) }, l3(innerTypeIPv6)},
		{"End.DT46", func(h *xdpTestHelper) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT46, 0) }, l3(innerTypeIPv4)},
		{"End.DX2", func(h *xdpTestHelper) { h.createSidFunctionWithOIF(sid+"/128", actionEndDX2, 1) }, l2},
		{"End.DX2V", func(h *xdpTestHelper) {
			h.createSidFunctionWithTableID(sid+"/128", actionEndDX2V, 10)
			h.createDx2vVlanEntry(10, 100, 1)
		}, l2},
		{"End.DT2", func(h *xdpTestHelper) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2, 100) }, l2},
		{"End.DT2M", func(h *xdpTestHelper) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2M, 100) }, l2},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			c.install(h)
			pkt := c.build(t)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != XDP_DROP {
				t.Fatalf("action = %d, want XDP_DROP", ret)
			}
			if got := delta("SEGMENTS_LEFT_DROP"); got != 1 {
				t.Errorf("SEGMENTS_LEFT_DROP grew by %d, want 1", got)
			}
			if !bytes.Equal(out[:len(pkt)], pkt) {
				t.Errorf("the dropped packet was changed")
			}
		})
	}
}

// Without an SRH, End.DT2, End.DT2M, End.DX2V and End.DX2 take an Ethernet frame
// only. Another tunnel payload (IPv4 or IPv6 behind the IPv6 header) that
// the kernel would forward, unchanged towards the route covering the SID,
// is dropped, as with an SRH. One for an address of this node goes to the
// kernel, which may serve it (a tunnel device of its own, say).
func TestXDPProgL2SIDTakesNoL3PayloadWithoutSRH(t *testing.T) {
	port := slotEmptyEnv(t)
	h := newXDPTestHelperWithStats(t)
	for _, c := range []struct {
		name    string
		install func(sid string)
	}{
		{"End.DT2", func(sid string) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2, 100) }},
		{"End.DT2M", func(sid string) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2M, 100) }},
		{"End.DX2V", func(sid string) { h.createSidFunctionWithTableID(sid+"/128", actionEndDX2V, 10) }},
		{"End.DX2", func(sid string) { h.createSidFunctionWithOIF(sid+"/128", actionEndDX2, 1) }},
	} {
		for _, d := range []struct {
			sid  string
			want uint32
		}{
			{"fd00:5e:5e::30", XDP_DROP}, // routed through the port
			{"fd00:5e::1", XDP_PASS},     // the port's own address
		} {
			c.install(d.sid)
			for _, inner := range []innerPacketType{innerTypeIPv4, innerTypeIPv6} {
				src, dst := net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100")
				if inner == innerTypeIPv6 {
					src, dst = net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:2::1")
				}
				pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("fd00:1:1::1"), net.ParseIP(d.sid), src, dst, inner)
				must(t, "build the packet", err)
				// Not a subtest: the namespace belongs to this goroutine's thread.
				delta := statDelta(t, h)
				ret, _ := h.runOnIfindex(pkt, port)
				var wantDrops uint64
				if d.want == XDP_DROP {
					wantDrops = 1
				}
				if ret != d.want || delta("DECAP_PROTO_DROP") != wantDrops {
					t.Errorf("%s at %s, inner %v: action %d, DECAP_PROTO_DROP +%d; want %d, +%d",
						c.name, d.sid, inner, ret, delta("DECAP_PROTO_DROP"), d.want, wantDrops)
				}
			}
			must(t, "delete the SID", h.mapOps.DeleteSidFunction(d.sid+"/128", OwnerRPC))
		}
	}
}

// An incoming SRH can carry more entries than a locally configured policy.
// The received SRH must still contain the next segment.
func TestXDPProgTransitLongSRH(t *testing.T) {
	port := slotEmptyEnv(t)
	neighAdd(t, int(port), "fd00:5e::2")
	h := newXDPTestHelperWithStats(t)
	adj, _ := ParseIPv6("fd00:5e::2")
	h.createSidFunction("fd00:1::1/128", actionEnd)
	h.createSidFunctionWithNexthop("fd00:1::2/128", actionEndX, adj)
	const off = ethHeaderLen + ipv6HeaderLen
	for _, address := range []string{"fd00:1::1", "fd00:1::2"} {
		sid := net.ParseIP(address)
		for _, sl := range []byte{10, 11, 20} {
			segs := make([]net.IP, sl+1)
			for i := range segs {
				segs[i] = net.ParseIP("fd00:5e:5e::")
				segs[i][15] = byte(i + 1)
			}
			segs[sl] = sid
			pkt, err := buildSRv6Packet(net.ParseIP("2001:db8::1"), sid, segs, sl)
			must(t, "build long SRH", err)
			ret, out := h.runOnIfindex(pkt, port)
			if ret != XDP_REDIRECT || out[off+3] != sl-1 || !bytes.Equal(out[off-16:off], segs[sl-1]) {
				t.Errorf("%s SL=%d: action %d, SL %d, DA %s, want redirect to %s with SL %d",
					sid, sl, ret, out[off+3], net.IP(out[off-16:off]), segs[sl-1], sl-1)
			}
			// A reduced SRH can have SL = Last Entry + 1.
			reduced, err := buildSRv6Packet(net.ParseIP("2001:db8::1"), sid, segs[:sl], sl)
			must(t, "build long reduced SRH", err)
			ret, out = h.runOnIfindex(reduced, port)
			if ret != XDP_REDIRECT || out[off+3] != sl-1 || !bytes.Equal(out[off-16:off], segs[sl-1]) {
				t.Errorf("%s SL=%d: reduced SRH did not advance to %s", sid, sl, segs[sl-1])
			}
			short := reduced[:off+srhBaseLen+int(sl)*ipv6AddrLen-1]
			delta := statDelta(t, h)
			ret, _ = h.runOnIfindex(short, port)
			if ret != XDP_DROP || delta("SRH_INVALID_DROP") != 1 {
				t.Errorf("%s SL=%d: incomplete next segment, want SRH_INVALID_DROP", sid, sl)
			}
		}
	}
}

// Segment[1] is readable even when the rest of the declared SRH is missing.
// Neither the inner payload nor Ethernet padding can supply the missing bytes.
func TestXDPProgTransitSRHBounds(t *testing.T) {
	port := slotEmptyEnv(t)
	neighAdd(t, int(port), "fd00:5e::2")
	h := newXDPTestHelperWithStats(t)
	sid := net.ParseIP("fd00:1::1")
	h.createSidFunction(sid.String()+"/128", actionEnd)
	segs := []net.IP{net.ParseIP("fd00:5e:5e::1"), net.ParseIP("fd00:5e:5e::2"), sid}
	frame, err := buildSRv6Packet(net.ParseIP("2001:db8::1"), sid, segs, 2)
	must(t, "build SRH", err)
	const off = ethHeaderLen + ipv6HeaderLen
	check := func(name string, pkt []byte) {
		t.Helper()
		delta := statDelta(t, h)
		ret, out := h.runOnIfindex(pkt, port)
		if got := delta("SRH_INVALID_DROP"); ret != XDP_DROP || got != 1 || !bytes.Equal(out, pkt) {
			t.Errorf("%s: action %d, SRH_INVALID_DROP +%d, want one drop before advancing the SRH", name, ret, got)
		}
	}
	for _, c := range []struct {
		name             string
		hdrLen, last, sl byte
	}{
		{"declared list past frame", 32, 15, 2},
		{"list past Hdr Ext Len", 4, 2, 2},
		{"next index past Last Entry", 4, 1, 3},
		{"list needs 256 units", 255, 127, 2},
	} {
		pkt := bytes.Clone(frame)
		pkt[off+1], pkt[off+4], pkt[off+3] = c.hdrLen, c.last, c.sl
		check(c.name, pkt)
	}
	pkt := bytes.Clone(frame)
	pkt[off+1], pkt[off+4], pkt[off+3] = 32, 1, 0
	check("SL=0 declared SRH past frame", pkt)

	// Include eight bytes of Pad1 TLVs after the list. Test each bound
	// independently, then admit the exact fit.
	const size = srhBaseLen + 3*ipv6AddrLen + 8
	pkt = frame[:off+size]
	pkt[off], pkt[off+1] = 59, 7 // No Next Header
	clear(pkt[off+size-8:])
	binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], size-1)
	check("SRH past IPv6 payload", pkt)
	binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], size)
	check("SRH past frame", pkt[:len(pkt)-1])
	if ret, out := h.runOnIfindex(pkt, port); ret != XDP_REDIRECT || out[off+3] != 1 || !bytes.Equal(out[off-16:off], segs[1]) {
		t.Errorf("exact fit: action %d, want redirect to %s with SL 1", ret, segs[1])
	}

	// REPLACE-C-SID can still advance within a container at SL=0.
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	installBinding(t, h, "fd00:1:a:b::/64", B6CSID{B6Replace, 4, 4}, bindingRed, 2)
	for _, dst := range []string{replDA(0x11112222, 2).String(), "fd00:1:a:b::82"} {
		pkt := bindingPacket(t, dst, 0, "0:0:aa:bb::cc:dd")
		binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], srhBaseLen+ipv6AddrLen-1)
		check(dst+" container past IPv6 payload", pkt)
	}
}

// RFC 9433 Sec.6.3 and 6.4 discard a packet with Segments Left above 0 at
// End.M.GTP6.D and End.M.GTP6.D.Di. The first converts GTP-U with segments
// left, an extension of Vinbero's; the second converts nothing and leaves the
// packet to the kernel's SRv6 stack. Any packet that is not converted and
// that the kernel would forward, unchanged, back towards the route covering
// the SID, is dropped, whatever its payload. The kernel gets it when it would
// not forward it: one for an address of this node, or without a route.
func TestXDPProgEndMGtp6DSegmentsLeftNotConverted(t *testing.T) {
	port := slotEmptyEnv(t) // routes fd00:5e:5e::/48, owns fd00:5e::1
	neighAdd(t, int(port), "fd00:5e::2")
	h := newXDPTestHelperWithStats(t)
	const routed, own, noRoute = "fd00:5e:5e::d6", "fd00:5e::1", "fd00:7f::d6"
	outer := net.ParseIP("2001:db8:1::1")
	in4s, in4d := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")
	// segs[0] is the last segment; the SID is the one Segments Left names.
	segments := func(sid net.IP, sl uint8, n int) []net.IP {
		segs := make([]net.IP, n)
		for i := range segs {
			segs[i] = net.ParseIP("fd00:5e:5e::100")
			segs[i][15] = byte(i + 1)
		}
		segs[sl] = sid
		return segs
	}
	// payload puts body, of the protocol nh, behind an SRH of n segments
	// (0 for the shortest that Segments Left allows).
	payload := func(nh byte, n int, body []byte) func(net.IP, uint8) ([]byte, error) {
		return func(sid net.IP, sl uint8) ([]byte, error) {
			segs := segments(sid, sl, max(n, int(sl)+1))
			pkt, err := buildSRv6Packet(outer, sid, segs, sl)
			if err != nil {
				return nil, err
			}
			const srh = ethHeaderLen + ipv6HeaderLen
			end := srh + srhBaseLen + len(segs)*ipv6AddrLen
			pkt = append(pkt[:end:end], body...)
			pkt[srh] = nh
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], uint16(len(pkt)-srh))
			return pkt, nil
		}
	}
	gtpu := func(sid net.IP, sl uint8) ([]byte, error) {
		return buildSRv6WithGTPUPayloadSegs(outer, sid, segments(sid, sl, int(sl)+1)[:sl], 0x12345678, 9, in4s.To4(), in4d.To4())
	}
	// The UDP and GTP-U headers and the inner packet of gtpu.
	gpdu := func(edit func([]byte)) []byte {
		pkt, err := gtpu(net.ParseIP(routed), 1)
		must(t, "build GTP-U", err)
		body := bytes.Clone(pkt[ethHeaderLen+ipv6HeaderLen+srhBaseLen+2*ipv6AddrLen:])
		edit(body)
		return body
	}
	ip4 := gpdu(func([]byte) {})[8+16:] // behind UDP and GTP-U with its PDU Session Container
	if ip4[0] != 0x45 {
		t.Fatalf("no IPv4 header behind GTP-U: %x", ip4[:4])
	}
	type packet struct {
		name  string
		build func(sid net.IP, sl uint8) ([]byte, error)
	}
	notGTPU := []packet{
		{"IPv4", payload(4, 0, ip4)},
		{"IPv6", func(sid net.IP, sl uint8) ([]byte, error) {
			return buildEncapsulatedPacket(outer, sid, segments(sid, sl, int(sl)+1), sl,
				net.ParseIP("2001:db8:9::1"), net.ParseIP("2001:db8:9::2"), innerTypeIPv6)
		}},
		{"Ethernet", func(sid net.IP, sl uint8) ([]byte, error) {
			return buildL2EncapsulatedPacket(outer, sid, segments(sid, sl, int(sl)+1), sl, 100, in4s, in4d, true)
		}},
		{"ICMPv6", func(sid net.IP, sl uint8) ([]byte, error) {
			return buildSRv6Packet(outer, sid, segments(sid, sl, int(sl)+1), sl)
		}},
		{"TCP", payload(6, 0, make([]byte, 20))},
		{"GRE", payload(47, 0, append([]byte{0, 0, 8, 0}, ip4...))},
		{"No Next Header", payload(59, 0, nil)},
		{"IPv4 behind Destination Options", payload(60, 0, append([]byte{4, 0, 1, 4, 0, 0, 0, 0}, ip4...))},
		{"UDP to another port", payload(17, 0, gpdu(func(b []byte) { binary.BigEndian.PutUint16(b[2:], 2153) }))},
		{"a cut UDP header", payload(17, 0, gpdu(func([]byte) {})[:7])},
		{"a cut GTP-U header", payload(17, 0, gpdu(func([]byte) {})[:8+7])},
		{"GTP-U Echo Request", payload(17, 0, gpdu(func(b []byte) { b[8+1] = 1 }))},
	}
	longSRH := packet{"GTP-U behind an SRH of 10 segments", payload(17, 10, gpdu(func([]byte) {}))}
	policySrc, _ := ParseIPv6("fd00:200::1")
	policy, n, _ := ParseSegments([]string{"fd00:d1::100"})

	for _, c := range []struct {
		name    string
		action  uint8
		aux     func() *SidAuxEntry
		packets []packet
	}{
		{"End.M.GTP6.D", actionEndMGTP6D, func() *SidAuxEntry { return NewSidAuxGtp6d(8) }, []packet{longSRH}},
		{"End.M.GTP6.D bound to a policy", actionEndMGTP6D, func() *SidAuxEntry { return NewSidAuxGtp6dPolicy(8, policySrc, policy, n) }, []packet{longSRH}},
		{"End.M.GTP6.D.Di", actionEndMGTP6DDI, func() *SidAuxEntry { return nil }, []packet{longSRH, {"GTP-U", gtpu}}},
	} {
		for _, sid := range []string{routed, own, noRoute} {
			must(t, "create "+sid, h.mapOps.CreateSidFunction(sid+"/128", &SidFunctionEntry{Action: c.action}, c.aux(), OwnerRPC))
			for _, sl := range []uint8{1, 2} {
				want, drops := uint32(XDP_PASS), uint64(0)
				if sid == routed {
					want, drops = XDP_DROP, 1
				}
				for _, p := range append(notGTPU[:len(notGTPU):len(notGTPU)], c.packets...) {
					// Not subtests: the namespace belongs to this goroutine's thread.
					for _, tag := range gtpTagCases {
						pkt, err := p.build(net.ParseIP(sid), sl)
						must(t, "build "+p.name, err)
						pkt = tag.tag(pkt)
						delta := statDelta(t, h)
						ret, out := h.runOnIfindex(pkt, port)
						if ret != want || delta("SEGMENTS_LEFT_DROP") != drops || delta("DROP") != drops || !bytes.Equal(out, pkt) {
							t.Errorf("%s at %s, SL=%d, %s, %s: action %d, SEGMENTS_LEFT_DROP +%d, DROP +%d, changed %v; want %d, +%d, +%d, unchanged",
								c.name, sid, sl, p.name, tag.name, ret, delta("SEGMENTS_LEFT_DROP"), delta("DROP"), !bytes.Equal(out, pkt), want, drops, drops)
						}
					}
				}
				if c.action == actionEndMGTP6DDI {
					continue
				}
				pkt, err := gtpu(net.ParseIP(sid), sl)
				must(t, "build GTP-U", err)
				ret, out := h.runOnIfindex(pkt, port)
				if ret != XDP_REDIRECT || len(out) >= len(pkt) || out[ethHeaderLen+ipv6HeaderLen+3] != sl-1 {
					t.Errorf("%s at %s, SL=%d, GTP-U: action %d, %d of %d bytes; want it converted and redirected",
						c.name, sid, sl, ret, len(out), len(pkt))
				}
			}
			must(t, "delete "+sid, h.mapOps.DeleteSidFunction(sid+"/128", OwnerRPC))
		}
	}
}
