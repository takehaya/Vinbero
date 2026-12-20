package bpf

import (
	"bytes"
	"net"
	"testing"
)

// The no-SRH dispatcher hands a tunnel payload (IPv4 or IPv6 behind the
// outer IPv6 header, no SRH) to whatever behavior the SID has. End, End.AN,
// End.T, End.B6 and the other Pattern A targets used to parse the inner
// header as an SRH; they now decapsulate for the USD flavor and hand
// everything else to the kernel.
func TestXDPProgEndNoSRH(t *testing.T) {
	outerSrc := net.ParseIP("fd00:1::1")
	in4s, in4d := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")
	in6s, in6d := net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")

	build := func(t *testing.T, sid string, inner innerPacketType) []byte {
		t.Helper()
		s, d := in4s, in4d
		if inner == innerTypeIPv6 {
			s, d = in6s, in6d
		}
		pkt, err := buildEncapsulatedPacketNoSRH(outerSrc, net.ParseIP(sid), s, d, inner)
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	expectUntouchedPass := func(t *testing.T, h *xdpTestHelper, pkt []byte) {
		t.Helper()
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS, got %d", ret)
		}
		if !bytes.Equal(out[:len(pkt)], pkt) {
			t.Fatalf("the packet was modified: DA %v", outPktDA(t, out))
		}
	}

	t.Run("End USD decapsulates an IPv4 payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor("fc00:e::1/128", actionEnd, flavorUSD)
		ret, out := h.run(build(t, "fc00:e::1", innerTypeIPv4))
		if ret != XDP_PASS && ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_PASS or XDP_REDIRECT (lookup on the ingress device), got %d", ret)
		}
		verifyDecapsulated(t, out, in4s, in4d, true)
	})

	t.Run("End USD decapsulates an IPv6 payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor("fc00:e::1/128", actionEnd, flavorUSD)
		ret, out := h.run(build(t, "fc00:e::1", innerTypeIPv6))
		if ret != XDP_PASS && ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_PASS or XDP_REDIRECT (lookup on the ingress device), got %d", ret)
		}
		verifyDecapsulated(t, out, in6s, in6d, false)
	})

	t.Run("End without USD passes an IPv4 payload to the kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunction("fc00:e::1/128", actionEnd)
		// The inner 45 00 00 xx was read as an SRH with Segments Left xx.
		expectUntouchedPass(t, h, build(t, "fc00:e::1", innerTypeIPv4))
	})

	t.Run("End without USD does not take a segment from an IPv6 payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunction("fc00:e::1/128", actionEnd)
		pkt := build(t, "fc00:e::1", innerTypeIPv6)
		// Inner IPv6 header 60 00 00 04 03 00 ..: read as an SRH, that is
		// Segments Left 4 and Last Entry 3, which took bytes 56-71 of the
		// inner packet as the next segment.
		inner := ethHeaderLen + ipv6HeaderLen
		pkt[inner+3] = 0x04
		pkt[inner+4] = 0x03
		expectUntouchedPass(t, h, pkt)
	})

	t.Run("End.T without USD passes to the kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithVRF("fc00:e::7/128", actionEndT, 0)
		expectUntouchedPass(t, h, build(t, "fc00:e::7", innerTypeIPv4))
	})

	t.Run("End.B6.Encaps passes to the kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		src, _ := ParseIPv6("fc00::1")
		segs, n, _ := ParseSegments([]string{"fc00:9::1"})
		h.createSidFunctionB6("fc00:e::b6/128", actionEndB6Encaps, modeHEncaps, src, segs, n)
		expectUntouchedPass(t, h, build(t, "fc00:e::b6", innerTypeIPv6))
	})
}

// A REPLACE-CSID SID whose PSP removed the SRH re-dispatches the bare packet
// to the local SID its new DA names. A classic End SID there must treat the
// ICMPv6 behind the IPv6 header as the upper-layer header it is.
func TestXDPProgEndReplacePSPThenClassicEnd(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorPSP, [16]byte{}, 4)
	h.createSidFunction(replDA(0x33334444, 0).String()+"/128", actionEnd)

	segs := []net.IP{mkContainer32(0x33334444, 0, 0, 0)}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 1), segs, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Make the ICMPv6 header, read as an SRH, claim Segments Left 1 and
	// Last Entry 0, which the old End followed to a segment of payload.
	icmp := ethHeaderLen + ipv6HeaderLen + srhBaseLen + len(segs)*ipv6AddrLen
	pkt[icmp+3] = 0x01
	pkt[icmp+4] = 0x00
	ret, out := h.run(pkt)
	if ret != XDP_PASS {
		t.Fatalf("expected XDP_PASS (End without an SRH delivers locally), got %d", ret)
	}
	if got, want := outPktDA(t, out), replDA(0x33334444, 0); !got.Equal(want) {
		t.Errorf("DA = %v, want %v", got, want)
	}
	if nh := out[ethHeaderLen+6]; nh != 58 {
		t.Errorf("next header = %d, want 58 (ICMPv6 after the pop)", nh)
	}
}
