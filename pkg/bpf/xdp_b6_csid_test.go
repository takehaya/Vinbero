package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

const (
	bindingSrc   = "fc00:bb::1"
	bindingFirst = "fc00:bb::2"
	bindingLast  = "fc00:bb::3"
	bindingRed   = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED)
)

func installBinding(t *testing.T, h *xdpTestHelper, prefix string, shape B6CSID, mode, n uint8) {
	t.Helper()
	segs, _, err := ParseSegments([]string{bindingFirst, bindingLast})
	if err != nil {
		t.Fatal(err)
	}
	aux := NewSidAuxB6Policy(&HeadendEntry{Mode: mode, NumSegments: n, SrcAddr: netip.MustParseAddr(bindingSrc).As16(), Segments: segs})
	*SidAuxB6CSID(aux) = shape
	entry := &SidFunctionEntry{Action: actionEndB6Encaps, Flavor: B6CSIDFlag}
	if err := h.mapOps.CreateSidFunction(prefix, entry, aux, OwnerRPC); err != nil {
		t.Fatal(err)
	}
}

func bindingPacket(t *testing.T, da string, sl byte, segments ...string) []byte {
	t.Helper()
	src, dst := net.ParseIP("fd00:1::1"), net.ParseIP(da)
	var pkt []byte
	var err error
	if len(segments) == 0 {
		pkt, err = buildUsidIPv6Packet(src, dst, 64)
	} else {
		var list []net.IP
		for _, s := range segments {
			list = append(list, net.ParseIP(s))
		}
		pkt, err = buildSRv6Packet(src, dst, list, sl)
	}
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// Construct the expected wire image independently of the policy builder.
// Compare the whole frame, including every byte of the original payload.
func bindingFrame(pkt []byte, da string, sl byte, mode, n uint8) []byte {
	inner := bytes.Clone(pkt[14:])
	inner[7]--
	copy(inner[24:40], net.ParseIP(da))
	if inner[6] == 43 {
		inner[43] = sl
	}
	outer := make([]byte, 40)
	outer[0], outer[6], outer[7] = 0x60, 41, 64
	copy(outer[8:24], net.ParseIP(bindingSrc))
	copy(outer[24:40], net.ParseIP(bindingFirst))
	count := n
	if mode == bindingRed {
		count--
	}
	if count != 0 {
		outer[6] = 43
		outer = append(outer, 41, count*2, 4, n-1, count-1, 0, 0, 0)
		if n == 2 {
			outer = append(outer, net.ParseIP(bindingLast)...)
		}
		if mode != bindingRed {
			outer = append(outer, net.ParseIP(bindingFirst)...)
		}
	}
	binary.BigEndian.PutUint16(outer[4:], uint16(len(outer)-40+len(inner)))
	return append(append(bytes.Clone(pkt[:14]), outer...), inner...)
}

func checkBinding(t *testing.T, h *xdpTestHelper, pkt, want []byte, action uint32) {
	t.Helper()
	got, out := h.run(pkt)
	if got != action || !bytes.Equal(out, want) {
		t.Fatalf("action %d, want %d\n got %x\nwant %x", got, action, out, want)
	}
}

func TestB6CSIDNext(t *testing.T) {
	for _, c := range []struct {
		name, prefix, da, next string
		shape                  B6CSID
	}{
		{"F3216", "fd00:1:a:b::/64", "fd00:1:a:b:c:d:e:f", "fd00:1:c:d:e:f::", B6CSID{B6Next, 4, 2}},
		{"F4816", "fd00:1:2:a:b::/80", "fd00:1:2:a:b:c:d:e", "fd00:1:2:c:d:e::", B6CSID{B6Next, 6, 2}},
		{"F3232", "fd00:1:2:a:3:b::/96", "fd00:1:2:a:3:b:4:c", "fd00:1:4:c::", B6CSID{B6Next, 4, 4}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			// A local inner next SID must remain untouched until decap.
			h.createSidFunction(c.next+"/128", actionEnd)
			installBinding(t, h, c.prefix, c.shape, modeHEncaps, 2)
			pkt := bindingPacket(t, c.da, 1, "fd00:2::1", c.da)
			checkBinding(t, h, pkt, bindingFrame(pkt, c.next, 1, modeHEncaps, 2), XDP_PASS)
			bad := bindingPacket(t, c.da, 1, "fd00:2::1", c.da)
			bad[ethHeaderLen+ipv6HeaderLen+1] = 32 // the SRH extends past the frame
			bad[ethHeaderLen+ipv6HeaderLen+4] = 1  // Last Entry fits that declaration
			checkBinding(t, h, bad, bad, XDP_DROP)
			pkt = bindingPacket(t, c.da, 0, "fd00:2::1")
			checkBinding(t, h, pkt, bindingFrame(pkt, c.next, 0, modeHEncaps, 2), XDP_PASS)
			pkt = bindingPacket(t, c.da, 0)
			checkBinding(t, h, pkt, bindingFrame(pkt, c.next, 0, modeHEncaps, 2), XDP_PASS)
			pkt[21] = 1
			checkBinding(t, h, pkt, pkt, XDP_DROP)
			installBinding(t, h, c.prefix, c.shape, bindingRed, 1)
			zero := netip.MustParsePrefix(c.prefix).Addr().String()
			pkt = bindingPacket(t, zero, 0)
			checkBinding(t, h, pkt, pkt, XDP_PASS)
			pkt = bindingPacket(t, zero, 0, zero)
			checkBinding(t, h, pkt, pkt, XDP_PASS)
			pkt = bindingPacket(t, zero, 1, "fd00:2::1", zero)
			checkBinding(t, h, pkt, bindingFrame(pkt, "fd00:2::1", 0, bindingRed, 1), XDP_PASS)
		})
	}
}

func TestB6CSIDReplace(t *testing.T) {
	for _, c := range []struct {
		name, prefix, base, active, container, next, cross string
		shape                                              B6CSID
	}{
		{"16", "fd00:1:a::/48", "fd00:1:a::", "fd00:1:a::82", "0:bb::cc", "fd00:1:bb::81", "fd00:1:cc::7", B6CSID{B6Replace, 4, 2}},
		{"32", "fd00:1:a:b::/64", "fd00:1:a:b::", "fd00:1:a:b::82", "0:0:aa:bb::cc:dd", "fd00:1:aa:bb::81", "fd00:1:cc:dd::3", B6CSID{B6Replace, 4, 4}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			installBinding(t, h, c.prefix, c.shape, bindingRed, 2)
			pkt := bindingPacket(t, c.active, 0)
			checkBinding(t, h, pkt, pkt, XDP_PASS)
			pkt = bindingPacket(t, c.active, 0, c.container)
			checkBinding(t, h, pkt, bindingFrame(pkt, c.next, 0, bindingRed, 2), XDP_PASS)
			pkt[21] = 1
			checkBinding(t, h, pkt, pkt, XDP_DROP)
			pkt = bindingPacket(t, c.base, 1, c.container)
			checkBinding(t, h, pkt, bindingFrame(pkt, c.cross, 0, bindingRed, 2), XDP_PASS)
			pkt = bindingPacket(t, c.base, 0, c.container)
			checkBinding(t, h, pkt, pkt, XDP_PASS)
			pkt = bindingPacket(t, c.active, 0, "::1")
			checkBinding(t, h, pkt, pkt, XDP_PASS)
			installBinding(t, h, c.prefix, c.shape, modeHEncaps, 1)
			pkt = bindingPacket(t, c.active, 1, "fd00:2::1", "::1")
			checkBinding(t, h, pkt, bindingFrame(pkt, "fd00:2::1", 0, modeHEncaps, 1), XDP_PASS)
			pkt = bindingPacket(t, c.active, 1, c.container)
			checkBinding(t, h, pkt, pkt, XDP_DROP)
			pkt = bindingPacket(t, c.active, 0, c.container)
			pkt[55] = 1 // Last Entry would extend beyond Hdr Ext Len.
			checkBinding(t, h, pkt, pkt, XDP_DROP)
		})
	}
}

func TestB6CSIDLocal(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionUsid("fd00:1:f::/48", actionEndUn, 0, [16]byte{}, 4)
	installBinding(t, h, "fd00:1:a:b::/64", B6CSID{B6Next, 4, 2}, bindingRed, 1)
	pkt := bindingPacket(t, "fd00:1:f:a:b:c::", 0)
	want := bindingFrame(pkt, "fd00:1:c::", 0, bindingRed, 1)
	want[14+40+7]-- // uN spent the first hop.
	checkBinding(t, h, pkt, want, XDP_PASS)

	// A spent-looking SRH is still part of the inner list at a C-SID.
	pkt = bindingPacket(t, "fd00:1:a:b:c::", 0, "fd00:2::1")
	pkt[54] = 43
	copy(pkt[78:], pkt[54:78])
	pkt[78] = 58
	checkBinding(t, h, pkt, bindingFrame(pkt, "fd00:1:c::", 0, bindingRed, 1), XDP_PASS)

	h.createSidFunction(bindingFirst+"/128", actionEnd)
	installBinding(t, h, "fd00:1:a:b::/64", B6CSID{B6Next, 4, 2}, modeHEncaps, 2)
	pkt = bindingPacket(t, "fd00:1:a:b:c::", 0)
	want = bindingFrame(pkt, "fd00:1:c::", 0, modeHEncaps, 2)
	copy(want[38:54], net.ParseIP(bindingLast))
	want[57] = 0
	// End hands a FIB miss back to the kernel with its hop restored.
	checkBinding(t, h, pkt, want, XDP_PASS)
}

func TestB6CSIDInvalidPolicy(t *testing.T) {
	h := newXDPTestHelper(t)
	const prefix = "fd00:1:a:b::/64"
	pkt := bindingPacket(t, "fd00:1:a:b:c::", 0, "fd00:2::1")
	if err := h.mapOps.CreateSidFunction(prefix, &SidFunctionEntry{Action: actionEndB6Encaps, Flavor: B6CSIDFlag}, nil, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	packets := [][]byte{pkt, bindingPacket(t, "fd00:1:a:b:c::", 0)}
	for _, p := range packets {
		if got, _ := h.run(p); got != XDP_DROP {
			t.Fatalf("missing policy passed: %d", got)
		}
	}
	for _, n := range []uint8{0, MaxSegments + 1} {
		installBinding(t, h, prefix, B6CSID{B6Next, 4, 2}, modeHEncaps, n)
		for _, p := range packets {
			if got, _ := h.run(p); got != XDP_DROP {
				t.Fatalf("policy with %d segments passed: %d", n, got)
			}
		}
	}
}

func TestB6ClassicHeadendFallback(t *testing.T) {
	h := newXDPTestHelper(t)
	const sid = "fd00:1:a:b::"
	src, _ := ParseIPv6(bindingSrc)
	list, n, _ := ParseSegments([]string{bindingFirst})
	h.createSidFunctionB6(sid+"/128", actionEndB6Encaps, modeHEncaps, src, list, n)
	h.createHeadendEntry("fd00:1::/32", src, list[0], list, n, false)
	pkt := bindingPacket(t, sid, 0)
	ret, out := h.run(pkt)
	if ret != XDP_PASS || !outPktDA(t, out).Equal(net.ParseIP(bindingFirst)) {
		t.Fatalf("headend fallback: %d %x", ret, out)
	}
}

func TestB6CSIDCounter(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	installBinding(t, h, "fd00:1:a:b::/64", B6CSID{B6Next, 4, 2}, bindingRed, 1)
	checkCSIDStats(t, h, bindingPacket(t, "fd00:1:a:b::", 0), "CSID_END")
	checkCSIDStats(t, h, bindingPacket(t, "fd00:1:a:b::", 1, "fc00:1::1"), "CSID_END")
	checkCSIDStats(t, h, bindingPacket(t, "fd00:1:a:b:c::", 0))
}

// S02-S03 of RFC 9800 A.4 and A.9: when the first SRH is exhausted,
// pop it as for classic B6 and continue with the SRH behind it.
func TestB6CSIDSecondSRH(t *testing.T) {
	const sid = "fd00:1:a:b::"
	for _, c := range []struct {
		shape         B6CSID
		segment, next string
	}{
		{B6CSID{B6Next, 4, 2}, "fd00:2::1", "fd00:2::1"},
		{B6CSID{B6Replace, 4, 4}, "::cc:dd", "fd00:1:cc:dd::3"},
	} {
		h := newXDPTestHelper(t)
		installBinding(t, h, sid+"/64", c.shape, bindingRed, 1)
		original := bindingPacket(t, sid, 1, c.segment)
		pkt := insertSRH(t, original, []net.IP{net.ParseIP(sid)}, 0)
		want := bindingFrame(original, c.next, 0, bindingRed, 1)
		checkBinding(t, h, pkt, want, XDP_PASS)
	}
}

// A local shift to a classic B6 with no SRH or tunnel payload leaves
// the packet for the kernel without spending a tail call on slot 11.
func TestB6ClassicAfterShift(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionUsid("fd00:1:f::/48", actionEndUn, 0, [16]byte{}, 4)
	src, _ := ParseIPv6(bindingSrc)
	segs, n, _ := ParseSegments([]string{bindingFirst})
	h.createSidFunctionB6("fd00:1:a:b::/128", actionEndB6Encaps, modeHEncaps, src, segs, n)
	if err := h.mapOps.ResetSlotStats(MapTypeEndpoint); err != nil {
		t.Fatal(err)
	}
	pkt := bindingPacket(t, "fd00:1:f:a:b::", 0)
	want := bytes.Clone(pkt)
	want[21]--
	copy(want[38:54], net.ParseIP("fd00:1:a:b::"))
	checkBinding(t, h, pkt, want, XDP_PASS)
	if got := slotCounts(t, h, MapTypeEndpoint)[uint32(actionEndB6Encaps)]; got != 0 {
		t.Errorf("classic B6 invoked %d times without an SRH", got)
	}
}
