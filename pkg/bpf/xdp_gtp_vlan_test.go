package bpf

import (
	"bytes"
	"encoding/binary"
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
