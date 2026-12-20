package bpf

import (
	"net"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// End, End.T and End.AN whose next segment is another SID of this node run
// that SID's behavior in the same pass, instead of looking the SID up in
// the FIB (which reaches the kernel or leaves the node without the
// behavior running).
func TestXDPProgEndNextSegmentIsLocalSID(t *testing.T) {
	src := net.ParseIP("fd00:1:1::1")
	first := net.ParseIP("fd00:1:100::5")
	second := net.ParseIP("fd00:1:100::6")
	last := net.ParseIP("fd00:1:200::9") // not a local SID

	for _, c := range []struct {
		name    string
		install func(h *xdpTestHelper)
	}{
		{"End", func(h *xdpTestHelper) { h.createSidFunction(first.String()+"/128", actionEnd) }},
		{"End.AN", func(h *xdpTestHelper) {
			h.createSidFunction(first.String()+"/128", uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN))
		}},
		{"End.T", func(h *xdpTestHelper) { h.createSidFunctionWithVRF(first.String()+"/128", actionEndT, 0) }},
	} {
		t.Run(c.name+" then End", func(t *testing.T) {
			h := newXDPTestHelper(t)
			c.install(h)
			h.createSidFunction(second.String()+"/128", actionEnd)
			pkt, err := buildSRv6Packet(src, first, []net.IP{last, second, first}, 2)
			if err != nil {
				t.Fatal(err)
			}
			_, out := h.run(pkt)
			if got := outPktDA(t, out); !got.Equal(last) {
				t.Fatalf("DA = %v, want %v (both local SIDs processed)", got, last)
			}
			if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 0 {
				t.Errorf("segments left = %d, want 0", sl)
			}
		})
	}

	// [End, End.DT6] on one node: the End.DT6 decapsulates in the same
	// pass.
	t.Run("End then End.DT6 decapsulates", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunction(first.String()+"/128", actionEnd)
		h.createSidFunctionWithVRF(second.String()+"/128", actionEndDT6, 0)
		innerSrc, innerDst := net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
		pkt, err := buildEncapsulatedPacket(src, first, []net.IP{second, first}, 1, innerSrc, innerDst, innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		_, out := h.run(pkt)
		verifyDecapsulated(t, out, innerSrc, innerDst, false)
	})

	// A PSP End pops the SRH before the next SID runs: that SID gets the
	// packet without one.
	t.Run("PSP End then End.DT6 without an SRH", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor(first.String()+"/128", actionEnd, flavorPSP)
		h.createSidFunctionWithVRF(second.String()+"/128", actionEndDT6, 0)
		innerSrc, innerDst := net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
		pkt, err := buildEncapsulatedPacket(src, first, []net.IP{second, first}, 1, innerSrc, innerDst, innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		_, out := h.run(pkt)
		verifyDecapsulated(t, out, innerSrc, innerDst, false)
	})

	// After the pop the upper-layer header is not a tunnel payload, so the
	// next SID has nothing to decapsulate: the packet is the kernel's, as
	// when it arrives without an SRH from the wire.
	t.Run("PSP End then End.DT6 leaves an ICMPv6 payload to the kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor(first.String()+"/128", actionEnd, flavorPSP)
		h.createSidFunctionWithVRF(second.String()+"/128", actionEndDT6, 0)
		pkt, err := buildSRv6Packet(src, first, []net.IP{second, first}, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS, got %d", ret)
		}
		verifySRHAbsent(t, out)
		if got := outPktDA(t, out); !got.Equal(second) {
			t.Errorf("DA = %v, want %v", got, second)
		}
	})
}

// USP at SL=0 strips the SRH and leaves the next header to the kernel. It
// used to look the SID itself up in the FIB, which in End.T's VRF has no
// route and dropped the packet.
func TestXDPProgEndTUSPPassesToKernel(t *testing.T) {
	h := newXDPTestHelper(t)
	sid := net.ParseIP("fd00:1:100::7")
	entry := &SidFunctionEntry{Action: actionEndT, Flavor: flavorUSP}
	if err := h.mapOps.CreateSidFunction(sid.String()+"/128", entry, NewSidAuxL3Vrf(999), OwnerRPC); err != nil {
		t.Fatal(err)
	}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), sid, []net.IP{sid}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_PASS {
		t.Fatalf("expected XDP_PASS, got %d", ret)
	}
	verifySRHAbsent(t, out)
	if got := outPktDA(t, out); !got.Equal(sid) {
		t.Errorf("DA = %v, want %v", got, sid)
	}
}
