package bpf

import (
	"encoding/binary"
	"net"
	"testing"
)

// insertSRH puts an SRH with segs and Segments Left sl in front of the
// header behind the IPv6 header of pkt, as End.B6.Insert does.
func insertSRH(t *testing.T, pkt []byte, segs []net.IP, sl uint8) []byte {
	t.Helper()
	off := ethHeaderLen + ipv6HeaderLen
	if pkt[ethHeaderLen+6] != 43 {
		t.Fatalf("next header %d, want an SRH to insert in front of", pkt[ethHeaderLen+6])
	}
	srh := []byte{43, uint8(2 * len(segs)), 4, sl, uint8(len(segs) - 1), 0, 0, 0}
	for _, s := range segs {
		srh = append(srh, s.To16()...)
	}
	out := append(append(append([]byte{}, pkt[:off]...), srh...), pkt[off:]...)
	plen := binary.BigEndian.Uint16(out[ethHeaderLen+4:])
	binary.BigEndian.PutUint16(out[ethHeaderLen+4:], plen+uint16(len(srh)))
	return out
}

// A policy inserted in front of an SRH (End.B6.Insert) whose last node does
// not pop it (no PSP) leaves a spent SRH, Segments Left 0, in front of the
// SRH it was inserted into. The SID of the DA serves that SRH (RFC 8986
// Sec.4.1 S02): the spent one is popped first, at the front door and when
// an End hands the packet to a local SID.
func TestXDPProgSIDServesTheSRHBehindASpentOne(t *testing.T) {
	src := net.ParseIP("fd00:1:1::1")
	x := net.ParseIP("fd00:1:5f::10")  // the SID the policy ends at
	b1 := net.ParseIP("fd00:1:5f::20") // the policy's first segment, done
	innerSrc, innerDst := net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100")

	t.Run("End.DT4", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithVRF(x.String()+"/128", actionEndDT4, 0)
		pkt, err := buildEncapsulatedPacket(src, x, []net.IP{x}, 0, innerSrc, innerDst, innerTypeIPv4)
		must(t, "build the packet", err)
		pkt = insertSRH(t, pkt, []net.IP{x, b1}, 0)
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT && ret != XDP_PASS {
			t.Fatalf("action %d, want the decapsulated packet forwarded", ret)
		}
		verifyDecapsulated(t, out, innerSrc, innerDst, true)
	})

	t.Run("End", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunction(x.String()+"/128", actionEnd)
		y := net.ParseIP("fd00:1:200::9")
		pkt, err := buildEncapsulatedPacket(src, x, []net.IP{y, x}, 1, innerSrc, innerDst, innerTypeIPv4)
		must(t, "build the packet", err)
		inner := len(pkt)
		pkt = insertSRH(t, pkt, []net.IP{x, b1}, 0)
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Fatalf("action %d, want XDP_PASS (no route to the next segment on lo)", ret)
		}
		if got := outPktDA(t, out); !got.Equal(y) {
			t.Fatalf("DA %v, want %v (End advanced the SRH behind the spent one)", got, y)
		}
		if len(out) < inner || out[ethHeaderLen+6] != 43 {
			t.Fatalf("length %d, next header %d: want the spent SRH popped", len(out), out[ethHeaderLen+6])
		}
		srh := out[ethHeaderLen+ipv6HeaderLen:]
		if srh[0] != 4 || srh[3] != 0 || !net.IP(srh[8:24]).Equal(y) {
			t.Fatalf("SRH next header %d, segments left %d, segment 0 %v: want the inner SRH advanced", srh[0], srh[3], net.IP(srh[8:24]))
		}
	})

	t.Run("End hands over to End.DT4", func(t *testing.T) {
		h := newXDPTestHelper(t)
		e := net.ParseIP("fd00:1:5f::30")
		h.createSidFunction(e.String()+"/128", actionEnd)
		h.createSidFunctionWithVRF(x.String()+"/128", actionEndDT4, 0)
		pkt, err := buildEncapsulatedPacket(src, e, []net.IP{x}, 0, innerSrc, innerDst, innerTypeIPv4)
		must(t, "build the packet", err)
		// The policy [e, x] at e: End sets its Segments Left to 0 and the DA
		// to x, a local SID.
		pkt = insertSRH(t, pkt, []net.IP{x, e}, 1)
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT && ret != XDP_PASS {
			t.Fatalf("action %d, want the decapsulated packet forwarded", ret)
		}
		verifyDecapsulated(t, out, innerSrc, innerDst, true)
	})

	// uN keeps the spent SRH (its DA holds the rest of the list) and pops
	// it when its shift names another local SID.
	t.Run("uN hands over to End.DT4", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionUsid("fd00:aaaa:bbbb::/48", actionEndUn, 0, [16]byte{}, usidBlockLenBytes)
		h.createSidFunctionWithVRF("fd00:aaaa:cccc::/48", actionEndDT4, 0)
		da := net.ParseIP("fd00:aaaa:bbbb:cccc::")
		pkt, err := buildEncapsulatedPacket(src, da, []net.IP{da}, 0, innerSrc, innerDst, innerTypeIPv4)
		must(t, "build the packet", err)
		pkt = insertSRH(t, pkt, []net.IP{da, b1}, 0)
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT && ret != XDP_PASS {
			t.Fatalf("action %d, want the decapsulated packet forwarded", ret)
		}
		verifyDecapsulated(t, out, innerSrc, innerDst, true)
	})

	t.Run("a Routing header of another type stays", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunction(x.String()+"/128", actionEnd)
		pkt, err := buildEncapsulatedPacket(src, x, []net.IP{x}, 0, innerSrc, innerDst, innerTypeIPv4)
		must(t, "build the packet", err)
		pkt = insertSRH(t, pkt, []net.IP{x, b1}, 0)
		pkt[ethHeaderLen+ipv6HeaderLen+8+32+2] = 2 // the SRH behind: type 2
		want := append([]byte{}, pkt...)
		ret, out := h.run(pkt)
		if ret != XDP_PASS || len(out) < len(want) || string(out[:len(want)]) != string(want) {
			t.Fatalf("action %d: want the packet passed unchanged", ret)
		}
	})
}
