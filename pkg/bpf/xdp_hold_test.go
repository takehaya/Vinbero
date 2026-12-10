package bpf

import (
	"errors"
	"net"
	"testing"
)

// putHeld writes the held marker at prefix, as a removal does while a hold
// time is set.
func (h *xdpTestHelper) putHeld(prefix string) {
	h.t.Helper()
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.objs.SidFunctionMap.Put(key, &heldSidEntry); err != nil {
		h.t.Fatalf("put the held marker at %s: %v", prefix, err)
	}
}

// R17: a packet to a held SID address is dropped by every dispatcher, never
// handed to the kernel or to a covering headend entry, and a uSID shift that
// lands on a held address drops too.
func TestXDPHeldAddressDrops(t *testing.T) {
	const held = "fd00:1:100::8"
	src := net.ParseIP("fd00:1:1::1")

	t.Run("with an SRH", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.putHeld(held + "/128")
		pkt, err := buildSRv6Packet(src, net.ParseIP(held), []net.IP{net.ParseIP("fd00:1:100::9"), net.ParseIP(held)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Errorf("got %d, want XDP_DROP", ret)
		}
	})

	t.Run("no SRH, a tunnel payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.putHeld(held + "/128")
		pkt, err := buildEncapsulatedPacketNoSRH(src, net.ParseIP(held), net.ParseIP("fd00:2::1"), net.ParseIP("fd00:2::2"), innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Errorf("got %d, want XDP_DROP", ret)
		}
	})

	// Before: the no-SRH dispatcher passed a non-tunnel packet on, and the
	// headend entry covering the address encapsulated it.
	t.Run("no SRH, under a covering headend entry", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.putHeld(held + "/128")
		srcAddr, _ := ParseIPv6("fd00:1:1::1")
		dstAddr, _ := ParseIPv6("fd00:9::1")
		var segments [10][16]byte
		segments[0] = dstAddr
		h.createHeadendEntry("fd00:1:100::/64", srcAddr, dstAddr, segments, 1, false)
		pkt, err := buildUsidIPv6Packet(src, net.ParseIP(held), 64)
		if err != nil {
			t.Fatal(err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Errorf("got %d, want XDP_DROP", ret)
		}
	})

	// Before: the shifted DA was a local address needing an SRH, so the
	// packet went to the kernel (XDP_PASS).
	t.Run("a uN shift onto a held address", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionUsid("fd00:aaaa:bbbb::/48", actionEndUn, 0, [16]byte{}, usidBlockLenBytes)
		h.putHeld("fd00:aaaa:cccc::/128")
		pkt, err := buildUsidIPv6Packet(src, net.ParseIP("fd00:aaaa:bbbb:cccc::"), 64)
		if err != nil {
			t.Fatal(err)
		}
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Errorf("got %d, want XDP_DROP", ret)
		}
	})

	// The REPLACE re-dispatch onto a held address drops: the step at the
	// first entry runs (one hop), none at the held one. (It failed closed on
	// the empty slot 0 before as well; the check makes that explicit.)
	t.Run("a REPLACE step onto a held address", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
		h.putHeld("fd00:aabb:ccdd:3333:4444::/80")
		segs := []net.IP{mkContainer32(0x510500aa, 0x33334444, 0, 0)}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 2), segs, 0)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("got %d, want XDP_DROP", ret)
		}
		if hl := outPktHopLimit(t, out); hl != 63 {
			t.Errorf("hop limit = %d, want 63 (no step at the held address)", hl)
		}
	})

	// Only the marker is held: a live action-0 SID that is not the marker
	// (the API accepts action 0) is served as before, by no endpoint
	// program, so the packet passes on.
	t.Run("an action-0 SID that is not the marker passes as before", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if err := h.mapOps.CreateSidFunction(held+"/128", &SidFunctionEntry{}, nil, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		pkt, err := buildSRv6Packet(src, net.ParseIP(held), []net.IP{net.ParseIP("fd00:1:100::9"), net.ParseIP(held)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if ret, _ := h.run(pkt); ret != XDP_PASS {
			t.Errorf("got %d, want XDP_PASS", ret)
		}
	})
}

// No install may store the held marker's value: it would be a held address
// with no hold behind it.
func TestCreateSidFunctionRefusesTheHeldMarker(t *testing.T) {
	h := newXDPTestHelper(t)
	marker := heldSidEntry
	if err := h.mapOps.CreateSidFunction("fd00:1:100::7/128", &marker, nil, OwnerRPC); !errors.Is(err, ErrHeldMarkerEntry) {
		t.Fatalf("CreateSidFunction(the marker) = %v, want ErrHeldMarkerEntry", err)
	}
}
