package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf"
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
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("expected XDP_PASS (no route to the last segment on lo), got %d", ret)
			}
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
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS (no route to the inner destination on lo), got %d", ret)
		}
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
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS (no route to the inner destination on lo), got %d", ret)
		}
		verifyDecapsulated(t, out, innerSrc, innerDst, false)
	})

	// After the pop the upper-layer header is not a tunnel payload, so the
	// next SID has nothing to decapsulate: the packet goes to the kernel.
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
		// A FIB lookup that misses also passes the packet, but gives the
		// hop limit back for the kernel's forwarding.
		if hl, want := out[ethHeaderLen+7], pkt[ethHeaderLen+7]-1; hl != want {
			t.Errorf("hop limit = %d, want %d (End's hop is spent)", hl, want)
		}
	})

	// An endpoint plugin can tail-call the built-in End. The hand-off then
	// counts the plugin slot that ran, not the built-in End slot.
	t.Run("End run from an endpoint plugin slot counts the plugin slot", func(t *testing.T) {
		const slot = uint32(40) // an endpoint plugin slot (>= ENDPOINT_PLUGIN_BASE)
		h := newXDPTestHelperWithStats(t)
		if err := h.objs.SidEndpointProgs.Update(slot, h.objs.TailcallEndpointEnd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.objs.SidEndpointProgs.Delete(slot) })
		h.createSidFunction(first.String()+"/128", uint8(slot))
		h.createSidFunctionWithVRF(second.String()+"/128", actionEndDT6, 0)
		pkt, err := buildEncapsulatedPacket(src, first, []net.IP{second, first}, 1,
			net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.mapOps.ResetSlotStats(MapTypeEndpoint); err != nil {
			t.Fatal(err)
		}
		_, out := h.run(pkt)
		verifyDecapsulated(t, out, net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), false)
		got := slotCounts(t, h, MapTypeEndpoint)
		if len(got) != 2 || got[slot] != 1 || got[uint32(actionEndDT6)] != 1 {
			t.Errorf("endpoint slot counts = %v, want 1 for plugin slot %d and 1 for End.DT6 (%d)",
				got, slot, actionEndDT6)
		}
	})

	// Built-in endpoint programs refuse a headend dispatch context (#453):
	// End installed in a headend slot drops without handing off to End.DT6.
	t.Run("End run from a headend slot drops without handing off", func(t *testing.T) {
		const slot = uint32(25) // a headend plugin slot; as an endpoint slot, End.AN
		h := newXDPTestHelperWithStats(t)
		if err := h.objs.HeadendV6Progs.Update(slot, h.objs.TailcallEndpointEnd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.objs.HeadendV6Progs.Delete(slot) })
		hsrc, _ := ParseIPv6("fc00::1")
		hsegs, n, _ := ParseSegments([]string{"fc00::200"})
		h.createHeadendEntryWithMode(first.String()+"/128", hsrc, [16]byte{}, hsegs, n, false, vinberov1.Srv6HeadendBehavior(slot))
		h.createSidFunctionWithVRF(second.String()+"/128", actionEndDT6, 0)
		pkt, err := buildEncapsulatedPacket(src, first, []net.IP{second, first}, 1,
			net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{MapTypeEndpoint, MapTypeHeadendV6} {
			if err := h.mapOps.ResetSlotStats(m); err != nil {
				t.Fatal(err)
			}
		}
		ret, out := h.run(pkt)
		if ret != XDP_DROP || !bytes.Equal(out, pkt) {
			t.Fatalf("ret = %d (%d bytes -> %d bytes), want untouched XDP_DROP", ret, len(pkt), len(out))
		}
		if got := slotCounts(t, h, MapTypeHeadendV6); len(got) != 1 || got[slot] != 1 {
			t.Errorf("headend slot counts = %v, want 1 for slot %d only", got, slot)
		}
		if got := slotCounts(t, h, MapTypeEndpoint); len(got) != 0 {
			t.Errorf("endpoint slot counts = %v, want empty", got)
		}
	})

	// The next SID's slot holds no program: the packet drops, and only the
	// slot that ran is counted.
	t.Run("End then an empty slot drops and counts End only", func(t *testing.T) {
		const emptySlot = uint8(63)
		// An explicit linux action must never release a partially processed packet.
		h := newXDPTestHelperWithConstants(t, map[string]any{
			"enable_stats": uint8(1), "empty_endpoint_slots": uint64(2) << (2 * (emptySlot - EndpointPluginBase)),
		})
		h.createSidFunction(first.String()+"/128", actionEnd)
		h.createSidFunction(second.String()+"/128", emptySlot)
		pkt, err := buildSRv6Packet(src, first, []net.IP{last, second, first}, 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.mapOps.ResetSlotStats(MapTypeEndpoint); err != nil {
			t.Fatal(err)
		}
		before := readStatPackets(t, h)["LOCAL_HANDOFF_DROP"]
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP, got %d", ret)
		}
		if got := readStatPackets(t, h)["LOCAL_HANDOFF_DROP"]; got != before+1 {
			t.Errorf("LOCAL_HANDOFF_DROP = %d, want %d", got, before+1)
		}
		if got := slotCounts(t, h, MapTypeEndpoint); len(got) != 1 || got[uint32(actionEnd)] != 1 {
			t.Errorf("slot counts = %v, want 1 for End (%d) only", got, actionEnd)
		}
	})

	// Both behaviors ran, so both slots count an invocation.
	t.Run("End.AN then End.DT6 counts both slots", func(t *testing.T) {
		const endAN = uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN)
		h := newXDPTestHelperWithStats(t)
		h.createSidFunction(first.String()+"/128", endAN)
		h.createSidFunctionWithVRF(second.String()+"/128", actionEndDT6, 0)
		pkt, err := buildEncapsulatedPacket(src, first, []net.IP{second, first}, 1,
			net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.mapOps.ResetSlotStats(MapTypeEndpoint); err != nil {
			t.Fatal(err)
		}
		_, out := h.run(pkt)
		verifyDecapsulated(t, out, net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), false)
		got := slotCounts(t, h, MapTypeEndpoint)
		if len(got) != 2 || got[uint32(endAN)] != 1 || got[uint32(actionEndDT6)] != 1 {
			t.Errorf("slot counts = %v, want 1 for End.AN (%d) and 1 for End.DT6 (%d)", got, endAN, actionEndDT6)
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

// USP makes no lookup even when the SID's own address has a route with a
// resolved next hop, which used to redirect the packet out of the node.
func TestXDPProgUSPIgnoresRouteToSID(t *testing.T) {
	h := newXDPTestHelper(t)
	newVrfSelectEnv(t) // the main table routes both SIDs below
	src := net.ParseIP("fd00:1:1::1")
	endSID := net.ParseIP("fd00:5e:1f0::1")
	h.createSidFunctionWithFlavor(endSID.String()+"/128", actionEnd, flavorUSP)
	repSID := replDA(0x5e0001f0, 0)
	h.createSidFunctionReplace(repSID.String()+"/80", actionEndReplace, flavorUSP, [16]byte{}, 4)
	for _, c := range []struct {
		name string
		sid  net.IP
		seg  net.IP
	}{{"End", endSID, endSID}, {"End(REP)", repSID, mkContainer32(0, 0, 0, 0)}} {
		t.Run(c.name, func(t *testing.T) {
			pkt, err := buildSRv6Packet(src, c.sid, []net.IP{c.seg}, 0)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("expected XDP_PASS, got %d", ret)
			}
			verifySRHAbsent(t, out)
		})
	}
}

// A pop leaves the upper-layer payload whatever its size: an empty UDP
// datagram (8 bytes) is shorter than an Ethernet header, the least
// bpf_xdp_adjust_head leaves of a frame.
func TestXDPProgPopSRHShortPayload(t *testing.T) {
	src, sid, next := net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:100::7"), net.ParseIP("fd00:1:200::9")
	for _, c := range []struct {
		name   string
		flavor uint8
		sl     uint8
		wantDA net.IP
	}{{"PSP", flavorPSP, 1, next}, {"USP", flavorUSP, 0, sid}} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithFlavor(sid.String()+"/128", actionEnd, c.flavor)
			pkt, err := buildSRv6Packet(src, sid, []net.IP{next, sid}, c.sl)
			if err != nil {
				t.Fatal(err)
			}
			srhLen := srhBaseLen + 2*ipv6AddrLen
			udp := []byte{0x13, 0x88, 0x13, 0x89, 0, 8, 0, 0}
			l4 := ethHeaderLen + ipv6HeaderLen + srhLen
			pkt = append(pkt[:l4], udp...)
			pkt[ethHeaderLen+ipv6HeaderLen] = 17
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], uint16(srhLen+len(udp)))
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("expected XDP_PASS, got %d", ret)
			}
			if got := outPktDA(t, out); !got.Equal(c.wantDA) {
				t.Errorf("DA = %v, want %v", got, c.wantDA)
			}
			if nh, plen := out[ethHeaderLen+6], binary.BigEndian.Uint16(out[ethHeaderLen+4:]); nh != 17 || plen != 8 {
				t.Errorf("next header %d, payload length %d, want 17 and 8", nh, plen)
			}
			if end := ethHeaderLen + ipv6HeaderLen; !bytes.Equal(out[end:end+len(udp)], udp) {
				t.Errorf("payload = % x, want % x", out[end:end+len(udp)], udp)
			}
		})
	}
}

// A pop that would leave a negative payload length drops the packet.
func TestXDPProgPopSRHRefusesShortPayloadLength(t *testing.T) {
	sid, next := net.ParseIP("fd00:1:100::7"), net.ParseIP("fd00:1:200::9")
	h := newXDPTestHelper(t)
	h.createSidFunctionWithFlavor(sid.String()+"/128", actionEnd, flavorPSP)
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), sid, []net.IP{next, sid}, 1)
	if err != nil {
		t.Fatal(err)
	}
	srhLen := srhBaseLen + 2*ipv6AddrLen
	for _, c := range []struct {
		plen int
		want uint32
	}{{srhLen, XDP_PASS}, {srhLen - 8, XDP_DROP}} {
		binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], uint16(c.plen))
		if ret, _ := h.run(pkt); ret != c.want {
			t.Errorf("payload length %d: ret = %d, want %d", c.plen, ret, c.want)
		}
	}
}

// slotCounts returns the non-zero packet counts of the slots of mapType by
// slot number.
func slotCounts(t *testing.T, h *xdpTestHelper, mapType string) map[uint32]uint64 {
	t.Helper()
	stats, err := h.mapOps.ReadSlotStats(mapType)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint32]uint64{}
	for _, s := range stats {
		if s.Packets != 0 {
			got[s.Slot] = s.Packets
		}
	}
	return got
}
