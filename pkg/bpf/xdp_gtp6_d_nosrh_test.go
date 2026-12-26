package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// createSidFunctionGTP6DPolicy creates an End.M.GTP6.D SID bound to the SR
// Policy B segs and the source src (RFC 9433 §6.3).
func (h *xdpTestHelper) createSidFunctionGTP6DPolicy(prefix string, argsOffset uint8, src string, segs []string) {
	h.t.Helper()
	srcAddr, err := ParseIPv6(src)
	if err != nil {
		h.t.Fatal(err)
	}
	segments, n, err := ParseSegments(segs)
	if err != nil {
		h.t.Fatal(err)
	}
	entry := &SidFunctionEntry{Action: actionEndMGTP6D}
	aux := NewSidAuxGtp6dPolicy(argsOffset, srcAddr, segments, n)
	if err := h.mapOps.CreateSidFunction(prefix, entry, aux, OwnerRPC); err != nil {
		h.t.Fatalf("Failed to create SID function entry for End.M.GTP6.D: %v", err)
	}
	h.t.Cleanup(func() { _ = h.mapOps.DeleteSidFunction(prefix, OwnerRPC) })
}

// End.M.GTP6.D takes the GTP-U/IPv6 a legacy gNB sends to the SID without an
// SRH (RFC 9433 §6.3): the IPv6, UDP and GTP-U headers, and any VLAN tags,
// are replaced with a new IPv6 header from the bound source and an SRH of
// the bound SR Policy B, whose first SID is the destination and whose last
// SID carries Args.Mob.Session. Before, the packet went to the kernel
// unconverted.
func TestXDPProgEndMGtp6DWithoutSRH(t *testing.T) {
	const argsOffset = 8
	const src = "fd00:200::1"
	sid := "fc00:1::d6"
	for _, c := range []struct {
		name string
		segs []string
		qfi  uint8
	}{
		{"two SIDs", []string{"fd00:d1::100", "fd00:d2::200"}, 9},
		{"one SID", []string{"fd00:d7::300"}, 0},
		{"three SIDs", []string{"fd00:d4::400", "fd00:d5::500", "fd00:d6::600"}, 63},
	} {
		for _, tc := range gtpTagCases {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				h := newXDPTestHelper(t)
				h.createSidFunctionGTP6DPolicy(sid+"/128", argsOffset, src, c.segs)
				pkt, err := buildGTPUv6Packet(net.ParseIP("2001:db8:1::9"), net.ParseIP(sid), 0x12345678, c.qfi,
					net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
				must(t, "build", err)
				pkt = tc.tag(pkt)
				in := append([]byte(nil), pkt...)
				ret, out := h.run(pkt)
				verifyGTPHeadendOutput(t, ret, in, out, len(c.segs))
				if got := net.IP(out[ethHeaderLen+8 : ethHeaderLen+24]); !got.Equal(net.ParseIP(src)) {
					t.Errorf("outer source %v, want the bound source %s", got, src)
				}
				args := make([]byte, 5)
				args[0] = c.qfi << 2
				binary.BigEndian.PutUint32(args[1:], 0x12345678)
				verifyGTPArgsInLastSID(t, out, c.segs, argsOffset, args)
			})
		}
	}
}

// Without a policy bound, End.M.GTP6.D leaves GTP-U/IPv6 without an SRH to
// the kernel as before; with one, a UDP packet that is not GTP-U to the SID
// goes there too (RFC 9433 §6.3 S10-S11). Both unchanged.
func TestXDPProgEndMGtp6DWithoutSRHLeftAlone(t *testing.T) {
	sid := "fc00:1::d6"
	gtpu := func(t *testing.T) []byte {
		pkt, err := buildGTPUv6Packet(net.ParseIP("2001:db8:1::9"), net.ParseIP(sid), 0x12345678, 9,
			net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
		must(t, "build", err)
		return pkt
	}
	t.Run("no policy", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionGTP6D(sid+"/128", 8)
		pkt := gtpu(t)
		in := append([]byte(nil), pkt...)
		if ret, out := h.run(pkt); ret != XDP_PASS || !bytes.Equal(out, in) {
			t.Fatalf("got %d, changed %v; want XDP_PASS and the packet as it was", ret, !bytes.Equal(out, in))
		}
	})
	// The dispatcher tells the two apart, so a packet to a SID with no
	// policy still reaches a headend whose prefix covers the SID.
	t.Run("no policy, under an H.M.GTP6.D prefix", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionGTP6D(sid+"/128", 8)
		src, _ := ParseIPv6("fd00:200::1")
		segs, n, _ := ParseSegments([]string{"fd00:d1::100"})
		h.createHeadendEntryGTP6("fc00:1::/64", src, segs, n, 8)
		pkt := gtpu(t)
		in := append([]byte(nil), pkt...)
		ret, out := h.run(pkt)
		verifyGTPHeadendOutput(t, ret, in, out, 1)
	})
	// A UDP packet to another port does not run the SID: it still reaches
	// a headend whose prefix covers the SID, here an H.Encaps.
	t.Run("not GTP-U, under an H.Encaps prefix", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionGTP6DPolicy(sid+"/128", 8, "fd00:200::1", []string{"fd00:d1::100"})
		src, _ := ParseIPv6("fd00:200::1")
		segs, n, _ := ParseSegments([]string{"fd00:e1::1"})
		h.createHeadendEntry("fc00:1::/64", src, [16]byte{}, segs, n, false)
		pkt := gtpu(t)
		binary.BigEndian.PutUint16(pkt[ethHeaderLen+ipv6HeaderLen+2:], 2153) // destination port
		ret, out := h.run(pkt)
		if ret == XDP_DROP || etherTypeOf(out) != 0x86DD {
			t.Fatalf("got %d, EtherType %#04x", ret, etherTypeOf(out))
		}
		if got := outPktDA(t, out); !got.Equal(net.ParseIP("fd00:e1::1")) {
			t.Errorf("DA = %v, want the H.Encaps segment fd00:e1::1", got)
		}
	})
	// To the GTP-U port but not a G-PDU (an Echo Request): the SID runs and
	// hands it to the kernel as it was (S10-S11).
	t.Run("Echo Request", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionGTP6DPolicy(sid+"/128", 8, "fd00:200::1", []string{"fd00:d1::100"})
		pkt := gtpu(t)
		pkt[ethHeaderLen+ipv6HeaderLen+8+1] = 1 // GTP-U message type: Echo Request
		in := append([]byte(nil), pkt...)
		if ret, out := h.run(pkt); ret != XDP_PASS || !bytes.Equal(out, in) {
			t.Fatalf("got %d, changed %v; want XDP_PASS and the packet as it was", ret, !bytes.Equal(out, in))
		}
	})
	t.Run("not GTP-U", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionGTP6DPolicy(sid+"/128", 8, "fd00:200::1", []string{"fd00:d1::100"})
		pkt := gtpu(t)
		udp := ethHeaderLen + ipv6HeaderLen
		binary.BigEndian.PutUint16(pkt[udp+2:], 2153) // destination port
		in := append([]byte(nil), pkt...)
		if ret, out := h.run(pkt); ret != XDP_PASS || !bytes.Equal(out, in) {
			t.Fatalf("got %d, changed %v; want XDP_PASS and the packet as it was", ret, !bytes.Equal(out, in))
		}
	})
}

// A bound policy does not change the SRv6 form End.M.GTP6.D took before:
// GTP-U behind an SRH with Segments Left 1 still advances to the next SID.
func TestXDPProgEndMGtp6DPolicyKeepsSRv6Form(t *testing.T) {
	h := newXDPTestHelper(t)
	sid, next := net.ParseIP("fc00:1::d6"), net.ParseIP("fc00:3::3")
	h.createSidFunctionGTP6DPolicy("fc00:1::d6/128", 8, "fd00:200::1", []string{"fd00:d1::100"})
	pkt, err := buildSRv6WithGTPUPayload(net.ParseIP("fc00::1"), sid, next, 0x12345678, 9, 8,
		net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
	must(t, "build", err)
	ret, out := h.run(pkt)
	if ret == XDP_DROP {
		t.Fatal("dropped")
	}
	// The next SID is the last one, so it carries Args.Mob.Session from
	// byte 8 on: compare the locator part.
	locator := net.IPNet{IP: next, Mask: net.CIDRMask(64, 128)}
	if got := outPktDA(t, out); !locator.Contains(got) {
		t.Errorf("DA = %v, want the next SID %v", got, next)
	}
}

// The outer flow label of a converted packet carries the flow's entropy, as
// for H.M.GTP6.D: the received header's hash with the TEID mixed in, so two
// sessions of one gNB get different labels.
func TestXDPProgEndMGtp6DWithoutSRHFlowLabel(t *testing.T) {
	h := newXDPTestHelper(t)
	sid := "fc00:1::d6"
	h.createSidFunctionGTP6DPolicy(sid+"/128", 8, "fd00:200::1", []string{"fd00:d1::100", "fd00:d2::200"})
	label := func(teid uint32) uint32 {
		pkt, err := buildGTPUv6Packet(net.ParseIP("2001:db8:1::9"), net.ParseIP(sid), teid, 9,
			net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
		must(t, "build", err)
		_, out := h.run(pkt)
		return binary.BigEndian.Uint32(out[ethHeaderLen:]) & 0xFFFFF
	}
	a, b := label(0x11111111), label(0x22222222)
	if a == 0 || b == 0 || a == b {
		t.Errorf("flow labels %#x and %#x: want two different non-zero labels", a, b)
	}
}

// A GTP-U/IPv6 packet whose Payload Length runs past the frame, or ends
// before a whole inner IP header, is dropped by the build End.M.GTP6.D and
// H.M.GTP6.D share, instead of leaving with a Payload Length that counts
// bytes it does not have or a truncated inner packet.
func TestXDPProgGtp6DPayloadLengthPastFrame(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionGTP6DPolicy("fc00:1::d6/128", 8, "fd00:200::1", []string{"fd00:d1::100"})
	src, _ := ParseIPv6("fd00:200::1")
	segs, n, _ := ParseSegments([]string{"fd00:d1::100"})
	h.createHeadendEntryGTP6("2001:db8:e1::/64", src, segs, n, 8)
	for _, dst := range []string{"fc00:1::d6", "2001:db8:e1::1"} {
		t.Run(dst, func(t *testing.T) {
			pkt, err := buildGTPUv6Packet(net.ParseIP("2001:db8:1::9"), net.ParseIP(dst), 0x12345678, 9,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			must(t, "build", err)
			pl := binary.BigEndian.Uint16(pkt[ethHeaderLen+4:])
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], pl+8)
			short := append([]byte(nil), pkt...)
			// A Payload Length that ends inside the inner IPv4 header.
			binary.BigEndian.PutUint16(short[ethHeaderLen+4:], pl-gtpInnerLen+10)
			delta := statDelta(t, h)
			for _, p := range [][]byte{pkt, short} {
				if ret, _ := h.run(p); ret != XDP_DROP {
					t.Fatalf("got %d, want XDP_DROP", ret)
				}
			}
			if got := delta("GTP_DROP"); got != 2 {
				t.Errorf("GTP_DROP +%d, want +2", got)
			}
		})
	}
}

// GTP-U without an SRH can reach a bound End.M.GTP6.D after a SID of this
// node advanced to it: an End with PSP popped the SRH, or uN shifted the
// End.M.GTP6.D's uSID into place. It runs that SID, as when the packet
// arrives so, instead of going to the kernel unconverted.
func TestXDPProgEndMGtp6DWithoutSRHAfterLocalSID(t *testing.T) {
	const src = "fd00:200::1"
	segs := []string{"fd00:d1::100", "fd00:d2::200"}
	in4s, in4d := net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4()
	t.Run("uN shift", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionUsid("fd00:1:100::/48", actionEndUn, 0, [16]byte{}, usidBlockLenBytes)
		h.createSidFunctionGTP6DPolicy("fd00:1:d6::/48", 8, src, segs)
		pkt, err := buildGTPUv6Packet(net.ParseIP("2001:db8:1::9"), net.ParseIP("fd00:1:100:d6::"), 0x12345678, 9, in4s, in4d)
		must(t, "build", err)
		in := append([]byte(nil), pkt...)
		ret, out := h.run(pkt)
		verifyGTPHeadendOutput(t, ret, in, out, len(segs))
	})
	t.Run("End with PSP", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor("fc00:1::e/128", actionEnd, flavorPSP)
		h.createSidFunctionGTP6DPolicy("fc00:3::d6/128", 8, src, segs)
		pkt, err := buildSRv6WithGTPUPayload(net.ParseIP("fc00::1"), net.ParseIP("fc00:1::e"), net.ParseIP("fc00:3::d6"),
			0x12345678, 9, 8, in4s, in4d)
		must(t, "build", err)
		in := append([]byte(nil), pkt...)
		ret, out := h.run(pkt)
		verifyGTPHeadendOutput(t, ret, in, out, len(segs))
	})
}
