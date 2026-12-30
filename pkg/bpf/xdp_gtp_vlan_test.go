package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
)

// gtpInnerLen is the length of the inner packet the GTP-U builders put
// last in the frame: IPv4 (20) + ICMP echo (8) + 32 bytes of payload.
const gtpInnerLen = 20 + 8 + 32

// gtpTagCases are the tag stacks the front door accepts in front of the L3
// header, as l3 offsets 14, 18 and 22.
var gtpTagCases = []struct {
	name string
	tag  func([]byte) []byte
	l3   int
}{
	{"untagged", func(p []byte) []byte { return append([]byte(nil), p...) }, ethHeaderLen},
	{"802.1Q", func(p []byte) []byte { return tagFrame(p, 100) }, ethHeaderLen + 4},
	{"QinQ", func(p []byte) []byte {
		q := tagFrame(tagFrame(p, 100), 200)
		q[12], q[13] = 0x88, 0xa8 // outer tag 802.1ad
		return q
	}, ethHeaderLen + 8},
}

// verifyGTPHeadendOutput checks the frame an H.M.GTP4.D / H.M.GTP6.D headend
// built from in: an untagged Ethernet header carrying IPv6, an SRH of n SIDs,
// and then exactly the inner packet of in, byte for byte. The SIDs and the
// destination are verifyGTPArgsInLastSID's.
func verifyGTPHeadendOutput(t *testing.T, ret uint32, in, out []byte, n int) {
	t.Helper()
	if ret != XDP_PASS && ret != XDP_REDIRECT {
		t.Fatalf("expected XDP_PASS or XDP_REDIRECT, got %d", ret)
	}
	if et := etherTypeOf(out); et != 0x86DD {
		t.Fatalf("EtherType = %#04x, want 0x86dd (no tag in front of the outer IPv6)", et)
	}
	srhLen := srhBaseLen + 16*n
	innerOff := ethHeaderLen + ipv6HeaderLen + srhLen
	if len(out) != innerOff+gtpInnerLen {
		t.Fatalf("output is %d bytes, want %d (Ethernet, IPv6, SRH of %d SIDs, inner %d)",
			len(out), innerOff+gtpInnerLen, n, gtpInnerLen)
	}
	if pl := binary.BigEndian.Uint16(out[ethHeaderLen+4:]); int(pl) != srhLen+gtpInnerLen {
		t.Errorf("Payload Length = %d, want %d", pl, srhLen+gtpInnerLen)
	}
	srh := ethHeaderLen + ipv6HeaderLen
	if nh, typ, sl := out[ethHeaderLen+6], out[srh+2], int(out[srh+3]); nh != 43 || typ != 4 || sl != n-1 {
		t.Errorf("Next Header %d, routing type %d, Segments Left %d; want 43, 4, %d", nh, typ, sl, n-1)
	}
	// The SRH says where it ends: Hdr Ext Len, Last Entry, and the inner
	// IPv4 packet as its Next Header.
	if inner, hel, last := out[srh], int(out[srh+1]), int(out[srh+4]); inner != 4 || hel != 2*n || last != n-1 {
		t.Errorf("SRH Next Header %d, Hdr Ext Len %d, Last Entry %d; want 4, %d, %d", inner, hel, last, 2*n, n-1)
	}
	if got, want := out[innerOff:], in[len(in)-gtpInnerLen:]; !bytes.Equal(got, want) {
		t.Errorf("inner packet = % x\nwant           % x", got, want)
	}
}

// The GTP-U headends replace the outer headers of a frame received with
// VLAN tags as they do for an untagged one: the tags go with the outer IP,
// UDP and GTP-U headers, and the SRH ends where the inner packet starts.
func TestXDPProgGTPHeadendTaggedFrames(t *testing.T) {
	h := newXDPTestHelper(t)
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00:2::1", "fc00:3::3"})
	one, n1, _ := ParseSegments([]string{"fc00:a::1"})

	h.createHeadendEntryGTP("192.0.2.0/24", src, segs, n, 7)
	h.createHeadendEntryGTP6("2001:db8:e1::/64", src, segs, n, 8)
	h.createMupUplinkGate("192.0.3.0/24")
	h.createMupUplinkSession("192.0.3.100", 0x12345678, 32, src, one, n1, MupArgsOffsetNone)
	h.createMupUplinkGateV6("2001:db8:e::/64")
	h.createMupUplinkSessionV6("2001:db8:e::1", 0x12345678, 32, src, one, n1, MupArgsOffsetNone)

	gtp4 := func(dst string, qfi uint8) func() ([]byte, error) {
		return func() ([]byte, error) {
			return buildGTPUv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP(dst).To4(), 0x12345678, qfi,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
		}
	}
	gtp6 := func(dst string, qfi uint8) func() ([]byte, error) {
		return func() ([]byte, error) {
			return buildGTPUv6Packet(net.ParseIP("2001:db8:1::9"), net.ParseIP(dst), 0x12345678, qfi,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
		}
	}
	// Args.Mob.Session in the last SID: the IPv4 destination (H.M.GTP4.D
	// only), QFI and the TEID. The TEID-keyed sessions carry no arguments.
	args4 := func(dst string, qfi uint8) []byte {
		a := append(append([]byte(nil), net.ParseIP(dst).To4()...), qfi<<2, 0, 0, 0, 0)
		binary.BigEndian.PutUint32(a[5:], 0x12345678)
		return a
	}
	args6 := func(qfi uint8) []byte {
		a := []byte{qfi << 2, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(a[1:], 0x12345678)
		return a
	}
	two := []string{"fc00:2::1", "fc00:3::3"}
	for _, m := range []struct {
		name  string
		build func() ([]byte, error)
		segs  []string // the SIDs in order; the first is the outer destination
		off   int
		args  []byte
	}{
		// QFI 9 adds the 8-byte PDU Session Container to the GTP-U header.
		{"H.M.GTP4.D", gtp4("192.0.2.100", 0), two, 7, args4("192.0.2.100", 0)},
		{"H.M.GTP4.D with a PDU Session Container", gtp4("192.0.2.100", 9), two, 7, args4("192.0.2.100", 9)},
		{"H.M.GTP6.D", gtp6("2001:db8:e1::1", 0), two, 8, args6(0)},
		{"H.M.GTP6.D with a PDU Session Container", gtp6("2001:db8:e1::1", 9), two, 8, args6(9)},
		{"H.M.GTP4.D TEID", gtp4("192.0.3.100", 9), []string{"fc00:a::1"}, 0, nil},
		{"H.M.GTP6.D TEID", gtp6("2001:db8:e::1", 9), []string{"fc00:a::1"}, 0, nil},
	} {
		for _, tc := range gtpTagCases {
			t.Run(m.name+"/"+tc.name, func(t *testing.T) {
				pkt, err := m.build()
				if err != nil {
					t.Fatal(err)
				}
				in := tc.tag(pkt)
				ret, out := h.run(in)
				verifyGTPHeadendOutput(t, ret, in, out, len(m.segs))
				verifyGTPArgsInLastSID(t, out, m.segs, m.off, m.args)
			})
		}
	}
}

// withSRHPadTLV returns a copy of an untagged SRv6 frame whose SRH carries
// two 4-byte PadN TLVs (RFC 8754 §2.1.1.2) after its segments, with Hdr Ext
// Len and the IPv6 Payload Length grown by 8 to match.
func withSRHPadTLV(pkt []byte) []byte {
	srh := ethHeaderLen + ipv6HeaderLen
	end := srh + 8 + 8*int(pkt[srh+1])
	out := make([]byte, 0, len(pkt)+8)
	out = append(out, pkt[:end]...)
	out = append(out, 4, 2, 0, 0, 4, 2, 0, 0) // two PadN, 2 bytes of padding each
	out = append(out, pkt[end:]...)
	out[srh+1]++
	pl := binary.BigEndian.Uint16(out[ethHeaderLen+4:])
	binary.BigEndian.PutUint16(out[ethHeaderLen+4:], pl+8)
	return out
}

// End.M.GTP6.D removes the UDP and GTP-U headers from behind the SRH of a
// tagged frame, or of one whose SRH carries a TLV, as it does for the plain
// form: the outer headers move up to the inner packet, which stays as it
// was. A frame handed to the kernel keeps its tags; a redirected one leaves
// without them, as from the other endpoints.
func TestXDPProgEndMGtp6DTaggedFramesAndSRHTLV(t *testing.T) {
	h := newXDPTestHelper(t)
	nexthop := net.ParseIP("fd00:ad::2") // adjacencyEnv's resolved neighbour
	const argsOffset = 8
	h.createSidFunctionGTP6D("fc00:1::1/128", argsOffset)

	sid := net.ParseIP("fc00:1::1")
	unrouted := net.ParseIP("fd00:1:300::1")
	last := net.ParseIP("fc00:3::3")
	teid := uint32(0xAABBCCDD)

	for _, c := range []struct {
		name     string
		rest     []net.IP // segments after the SID, in the order they are visited
		tlv      bool
		redirect bool
		qfi      uint8 // 9 adds the 8-byte PDU Session Container; 0 leaves it out
	}{
		{"one SID after", []net.IP{unrouted}, false, false, 9},
		{"two SIDs after", []net.IP{unrouted, last}, false, false, 9},
		{"without a PDU Session Container", []net.IP{unrouted, last}, false, false, 0},
		{"SRH TLV", []net.IP{unrouted}, true, false, 9},
		{"redirected", []net.IP{nexthop, last}, false, true, 9},
	} {
		for _, tc := range gtpTagCases {
			if c.tlv && tc.l3 != ethHeaderLen {
				continue
			}
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				pkt, err := buildSRv6WithGTPUPayloadSegs(net.ParseIP("fc00::1"), sid, c.rest, teid, c.qfi,
					net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
				if err != nil {
					t.Fatal(err)
				}
				if c.tlv {
					pkt = withSRHPadTLV(pkt)
				}
				var nbrMAC net.HardwareAddr
				if c.redirect {
					var nh net.IP
					if nh, nbrMAC = adjacencyEnv(t); !nh.Equal(nexthop) {
						t.Fatalf("adjacencyEnv next hop %v, want %v", nh, nexthop)
					}
				}
				in := tc.tag(pkt)
				ret, out := h.run(in)

				l3 := tc.l3
				if c.redirect {
					if ret != XDP_REDIRECT {
						t.Fatalf("expected XDP_REDIRECT, got %d", ret)
					}
					if et := etherTypeOf(out); et != 0x86DD {
						t.Fatalf("EtherType = %#04x, want 0x86dd (the ingress tags popped)", et)
					}
					if dst := net.HardwareAddr(out[0:6]); dst.String() != nbrMAC.String() {
						t.Errorf("destination MAC = %v, want the neighbour's %v", dst, nbrMAC)
					}
					l3 = ethHeaderLen
				} else {
					if ret != XDP_PASS {
						t.Fatalf("expected XDP_PASS for an unrouted next segment, got %d", ret)
					}
					if !bytes.Equal(out[:l3], in[:l3]) {
						t.Fatalf("MACs, tags and EtherType = % x, want % x", out[:l3], in[:l3])
					}
				}

				inSRH := tc.l3 + ipv6HeaderLen
				srhLen := 8 + 8*int(in[inSRH+1])
				innerOff := l3 + ipv6HeaderLen + srhLen
				if len(out) != innerOff+gtpInnerLen {
					t.Fatalf("output is %d bytes, want %d", len(out), innerOff+gtpInnerLen)
				}
				if pl := binary.BigEndian.Uint16(out[l3+4:]); int(pl) != srhLen+gtpInnerLen {
					t.Errorf("Payload Length = %d, want %d", pl, srhLen+gtpInnerLen)
				}
				// Everything in the SRH but Next Header and Segments Left is
				// as received, the TLV included, but for the arguments in
				// SRH[0].
				outSRH := l3 + ipv6HeaderLen
				wantSRH := append([]byte(nil), in[inSRH:inSRH+srhLen]...)
				wantSRH[0] = 4 // IPv4 inner
				wantSRH[3] = byte(len(c.rest) - 1)
				wantSRH[8+argsOffset] = c.qfi << 2
				binary.BigEndian.PutUint32(wantSRH[8+argsOffset+1:], teid)
				if got := out[outSRH : outSRH+srhLen]; !bytes.Equal(got, wantSRH) {
					t.Errorf("SRH = % x\nwant  % x", got, wantSRH)
				}
				wantDA := append([]byte(nil), c.rest[0].To16()...)
				if len(c.rest) == 1 {
					copy(wantDA, wantSRH[8:24])
				}
				if da := out[l3+24 : l3+40]; !bytes.Equal(da, wantDA) {
					t.Errorf("DA = %x, want %x", da, wantDA)
				}
				// The rest of the IPv6 header is as received, but for the
				// Payload Length and the hop a redirect spends.
				wantIP6 := append([]byte(nil), in[tc.l3:tc.l3+ipv6HeaderLen]...)
				binary.BigEndian.PutUint16(wantIP6[4:], uint16(srhLen+gtpInnerLen))
				if c.redirect {
					wantIP6[7]--
				}
				copy(wantIP6[24:], wantDA)
				if got := out[l3 : l3+ipv6HeaderLen]; !bytes.Equal(got, wantIP6) {
					t.Errorf("IPv6 header = % x\nwant          % x", got, wantIP6)
				}
				if got, want := out[innerOff:], in[len(in)-gtpInnerLen:]; !bytes.Equal(got, want) {
					t.Errorf("inner packet = % x\nwant           % x", got, want)
				}
			})
		}
	}
}

// End.M.GTP6.D handles an IPv6 header and SRH of up to 200 bytes together,
// which fits the scratch buffer behind two tags: a QinQ frame with nine
// SIDs and 8 bytes of TLVs is the largest, and 8 more bytes of TLVs pass
// the frame to the kernel untouched.
func TestXDPProgEndMGtp6DScratchLimit(t *testing.T) {
	h := newXDPTestHelper(t)
	const argsOffset = 8
	h.createSidFunctionGTP6D("fc00:1::1/128", argsOffset)

	sid := net.ParseIP("fc00:1::1")
	var rest []net.IP // eight SIDs after the endpoint's own
	for i := 1; i <= 8; i++ {
		rest = append(rest, net.ParseIP(fmt.Sprintf("fd00:1:300::%d", i)))
	}
	qinq := gtpTagCases[2]
	for _, c := range []struct {
		name   string
		tlvs   int // 8-byte TLV blocks added to the SRH
		accept bool
	}{
		{"200 bytes", 1, true},
		{"208 bytes", 2, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkt, err := buildSRv6WithGTPUPayloadSegs(net.ParseIP("fc00::1"), sid, rest, 0xAABBCCDD, 9,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < c.tlvs; i++ {
				pkt = withSRHPadTLV(pkt)
			}
			in := qinq.tag(pkt)
			srhLen := 8 + 8*int(in[qinq.l3+ipv6HeaderLen+1])
			if got, want := ipv6HeaderLen+srhLen, 192+8*c.tlvs; got != want {
				t.Fatalf("IPv6 header and SRH are %d bytes, want %d", got, want)
			}
			ret, out := h.run(in)
			if ret != XDP_PASS {
				t.Fatalf("expected XDP_PASS for an unrouted next segment, got %d", ret)
			}
			if !c.accept {
				if !bytes.Equal(out, in) {
					t.Fatalf("frame changed; want it passed to the kernel untouched")
				}
				return
			}
			innerOff := qinq.l3 + ipv6HeaderLen + srhLen
			if len(out) != innerOff+gtpInnerLen {
				t.Fatalf("output is %d bytes, want %d (the UDP and GTP-U headers removed)", len(out), innerOff+gtpInnerLen)
			}
			srh := qinq.l3 + ipv6HeaderLen
			if sl := out[srh+3]; sl != 7 {
				t.Errorf("Segments Left = %d, want 7", sl)
			}
			// SRH[8], the endpoint's own SID, and the TLVs behind it are
			// the last bytes of the outer headers; they arrive as sent.
			tail := srh + 8 + 8*16
			if got, want := out[tail:innerOff], in[tail:innerOff]; !bytes.Equal(got, want) {
				t.Errorf("own SID and TLVs = % x, want % x", got, want)
			}
			if got, want := out[innerOff:], in[len(in)-gtpInnerLen:]; !bytes.Equal(got, want) {
				t.Errorf("inner packet = % x\nwant           % x", got, want)
			}
		})
	}
}

// End.M.GTP6.D forwards the packet it received and spends one hop of its
// Hop Limit, as the other endpoints that advance the segment list do: a
// packet with Hop Limit 1 is dropped, also when its SRH is too long to be
// processed, a redirected one leaves with one hop less, and one handed to
// the kernel keeps its Hop Limit for the kernel's own forwarding to spend.
func TestXDPProgEndMGtp6DHopLimit(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionGTP6D("fc00:1::1/128", 8)
	sid := net.ParseIP("fc00:1::1")
	nexthop := net.ParseIP("fd00:ad::2") // adjacencyEnv's resolved neighbour
	last := net.ParseIP("fc00:3::3")
	unrouted := net.ParseIP("fd00:1:300::1")
	const gtpStrip = 8 + 16 // UDP and a GTP-U header with a PDU Session Container

	for _, c := range []struct {
		name     string
		next     net.IP
		hop      byte
		tlvs     int // 8-byte TLV blocks; 14 make the SRH too long to process
		wantRet  uint32
		wantHop  byte
		redirect bool
	}{
		{"Hop Limit 0", unrouted, 0, 0, XDP_DROP, 0, false},
		{"Hop Limit 1", unrouted, 1, 0, XDP_DROP, 0, false},
		{"Hop Limit 1 with an SRH too long to process", unrouted, 1, 14, XDP_DROP, 0, false},
		{"handed to the kernel", unrouted, 64, 0, XDP_PASS, 64, false},
		{"redirected", nexthop, 64, 0, XDP_REDIRECT, 63, true},
		{"redirected with Hop Limit 2", nexthop, 2, 0, XDP_REDIRECT, 1, true},
	} {
		for _, tc := range gtpTagCases {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				if c.redirect {
					if nh, _ := adjacencyEnv(t); !nh.Equal(nexthop) {
						t.Fatalf("adjacencyEnv next hop %v, want %v", nh, nexthop)
					}
				}
				pkt, err := buildSRv6WithGTPUPayloadSegs(net.ParseIP("fc00::1"), sid, []net.IP{c.next, last}, 0xAABBCCDD, 9,
					net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < c.tlvs; i++ {
					pkt = withSRHPadTLV(pkt)
				}
				pkt[ethHeaderLen+7] = c.hop
				in := tc.tag(pkt)
				before := readStatPackets(t, h)["HOP_LIMIT_DROP"]
				ret, out := h.run(in)
				if ret != c.wantRet {
					t.Fatalf("got action %d, want %d", ret, c.wantRet)
				}
				drops := readStatPackets(t, h)["HOP_LIMIT_DROP"] - before
				if ret == XDP_DROP {
					if drops != 1 {
						t.Errorf("HOP_LIMIT_DROP rose by %d, want 1", drops)
					}
					return
				}
				if drops != 0 {
					t.Errorf("HOP_LIMIT_DROP rose by %d, want 0", drops)
				}
				l3 := tc.l3
				if c.redirect {
					l3 = ethHeaderLen
				}
				if want := len(in) - gtpStrip - (tc.l3 - l3); len(out) != want {
					t.Fatalf("output is %d bytes, want %d (the UDP and GTP-U headers removed)", len(out), want)
				}
				if sl := out[l3+ipv6HeaderLen+3]; sl != 1 {
					t.Errorf("Segments Left = %d, want 1", sl)
				}
				if hop := out[l3+7]; hop != c.wantHop {
					t.Errorf("Hop Limit = %d, want %d", hop, c.wantHop)
				}
			})
		}
	}
}

// End.M.GTP6.D measures the frame behind the IPv6 header from the L3
// offset: a tagged frame one byte shorter than its Payload Length is
// dropped and counted, as an untagged one is.
func TestXDPProgEndMGtp6DTaggedFrameShorterThanPayloadLength(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionGTP6D("fc00:1::1/128", 8)
	unrouted := net.ParseIP("fd00:1:300::1")
	for _, tc := range gtpTagCases {
		t.Run(tc.name, func(t *testing.T) {
			pkt, err := buildSRv6WithGTPUPayloadSegs(net.ParseIP("fc00::1"), net.ParseIP("fc00:1::1"),
				[]net.IP{unrouted, net.ParseIP("fc00:3::3")}, 0xAABBCCDD, 9,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			if err != nil {
				t.Fatal(err)
			}
			in := tc.tag(pkt)
			if ret, _ := h.run(in); ret != XDP_PASS {
				t.Fatalf("whole frame: got action %d, want XDP_PASS for an unrouted next segment", ret)
			}
			before := readStatPackets(t, h)["GTP_DROP"]
			if ret, _ := h.run(in[:len(in)-1]); ret != XDP_DROP {
				t.Fatalf("frame one byte short: got action %d, want XDP_DROP", ret)
			}
			if d := readStatPackets(t, h)["GTP_DROP"] - before; d != 1 {
				t.Errorf("GTP_DROP rose by %d, want 1", d)
			}
		})
	}
}

// SRH-present GTP endpoints validate the complete SRH before deriving the
// UDP offset. Both a short frame and a too-small IPv6 Payload Length are
// malformed even when the first eight SRH bytes are readable.
func TestXDPProgEndMGtp6DRejectsMalformedSRH(t *testing.T) {
	for _, c := range []struct {
		name    string
		install func(*xdpTestHelper)
	}{
		{"End.M.GTP6.D", func(h *xdpTestHelper) { h.createSidFunctionGTP6D("fc00:1::1/128", 8) }},
		{"End.M.GTP6.D.Di", func(h *xdpTestHelper) {
			entry := &SidFunctionEntry{Action: actionEndMGTP6DDI}
			if err := h.mapOps.CreateSidFunction("fc00:1::1/128", entry, nil, OwnerRPC); err != nil {
				h.t.Fatalf("create End.M.GTP6.D.Di: %v", err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			c.install(h)
			sid := net.ParseIP("fc00:1::1")
			pkt, err := buildSRv6WithGTPUPayloadSegs(net.ParseIP("fc00::1"), sid,
				[]net.IP{net.ParseIP("fd00:1:300::1"), net.ParseIP("fc00:3::3")},
				0xAABBCCDD, 9, net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name string
				pkt  []byte
			}{
				{"frame shorter than declared SRH", func() []byte {
					bad := append([]byte(nil), pkt[:len(pkt)-1]...)
					const srhOffset = ethHeaderLen + ipv6HeaderLen
					bad[srhOffset+1] = 32
					bad[srhOffset+4] = 1
					return bad
				}()},
				{"IPv6 Payload Length shorter than SRH", func() []byte {
					bad := append([]byte(nil), pkt...)
					binary.BigEndian.PutUint16(bad[ethHeaderLen+4:], srhBaseLen+2*ipv6AddrLen-1)
					return bad
				}()},
			} {
				t.Run(tc.name, func(t *testing.T) {
					delta := statDelta(t, h)
					ret, out := h.run(tc.pkt)
					if ret != XDP_DROP || delta("SRH_INVALID_DROP") != 1 || !bytes.Equal(out, tc.pkt) {
						t.Fatalf("action %d, SRH_INVALID_DROP +%d, want unchanged drop", ret, delta("SRH_INVALID_DROP"))
					}
				})
			}
		})
	}
}
