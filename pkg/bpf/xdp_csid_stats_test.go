package bpf

import (
	"net"
	"slices"
	"strings"
	"testing"
)

// Check every C-SID counter for one frame, including the ones that must stay zero.
func checkCSIDStats(t *testing.T, h *xdpTestHelper, pkt []byte, want ...string) {
	t.Helper()
	if err := h.mapOps.ResetStats(); err != nil {
		t.Fatal(err)
	}
	h.run(pkt)
	stats, err := h.mapOps.ReadStats()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range stats {
		if !strings.HasPrefix(s.Name, "CSID_") || (s.Packets == 0 && s.Bytes == 0) {
			continue
		}
		if s.Packets != 1 || s.Bytes != uint64(len(pkt)) {
			t.Errorf("%s: got %d packets, %d bytes, want 1 packet, %d bytes", s.Name, s.Packets, s.Bytes, len(pkt))
		}
		got = append(got, s.Name)
	}
	if !slices.Equal(got, want) {
		t.Errorf("C-SID counters = %v, want %v", got, want)
	}
}

func TestCSIDStatsNext(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionUsid("fd00:1:a::/48", actionEndUn, 0, [16]byte{}, 4)
	h.createSidFunctionUsid("fd00:1:b::/48", actionEndUn, 0, [16]byte{}, 4)
	h.createSidFunctionUsidVrf("fd00:1:c::/48", 0, 0, 4)
	h.createSidFunctionUsid("fd00:1:d:1::/64", actionEndUa, 0, [16]byte{}, 4)
	packet := func(dst string, hl uint8) []byte {
		t.Helper()
		pkt, err := buildUsidIPv6Packet(net.ParseIP("fd00:2::1"), net.ParseIP(dst), hl)
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	checkCSIDStats(t, h, packet("fd00:1:a:f::", 1))
	checkCSIDStats(t, h, packet("fd00:1:a:f::", 64), "CSID_SHIFT")
	checkCSIDStats(t, h, packet("fd00:1:a::", 64), "CSID_END")
	checkCSIDStats(t, h, packet("fd00:1:d:1:f::", 64), "CSID_SHIFT")
	checkCSIDStats(t, h, packet("fd00:1:d:1::", 64), "CSID_END")
	checkCSIDStats(t, h, packet("fd00:1:a:a:a:f::", 64), "CSID_SHIFT", "CSID_LOCAL_LOOP")
	checkCSIDStats(t, h, packet("fd00:1:a:b:f::", 64), "CSID_SHIFT", "CSID_REDISPATCH")
	// Both uN and uT loop. The two handoffs and all shifts count once each.
	checkCSIDStats(t, h, packet("fd00:1:a:a:b:c:c::", 64), "CSID_SHIFT", "CSID_LOCAL_LOOP", "CSID_REDISPATCH", "CSID_END")
	if err := h.objs.SidEndpointProgs.Delete(uint32(actionEndUt)); err != nil {
		t.Fatal(err)
	}
	checkCSIDStats(t, h, packet("fd00:1:a:c::", 64), "CSID_SHIFT")
	// A failed second handoff must not erase the first successful one.
	checkCSIDStats(t, h, packet("fd00:1:a:b:c::", 64), "CSID_SHIFT", "CSID_REDISPATCH")
}

// Run the receiving slot alone. Publishing the count in the caller and
// rolling it back on failure would let readers see a spurious increment.
func TestCSIDStatsReceivingSlot(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	pkt, err := buildUsidIPv6Packet(net.ParseIP("fd00:2::1"), net.ParseIP("fd00:1:a::"), 64)
	if err != nil {
		t.Fatal(err)
	}
	pending := struct {
		Entry        BpfSidFunctionEntry
		HandoffBytes uint32
	}{BpfSidFunctionEntry{Action: actionEnd}, uint32(len(pkt))}
	h.setTailcallContext(t, dispatchNoSRH, pending)
	if _, _, err := runXDPProg(h.objs.TailcallEndpointEnd, pkt, xdpMdCtx{}); err != nil {
		t.Fatal(err)
	}
	if got := readStatPackets(t, h)["CSID_REDISPATCH"]; got != 1 {
		t.Fatalf("receiving slot counted %d redispatches, want 1", got)
	}
}

func TestCSIDStatsReplace(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	segs := []net.IP{mkContainer32(0x510500aa, 0x11112222, 0, 0)}
	for idx, want := range [][]string{nil, {"CSID_SHIFT"}, {"CSID_SHIFT", "CSID_REDISPATCH"}} {
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, uint8(idx)), segs, 0)
		if err != nil {
			t.Fatal(err)
		}
		checkCSIDStats(t, h, pkt, want...)
	}
}

func TestCSIDStatsFold(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	e := foldRoute("fd00:1:3:4::", 2, 0x42)
	f := PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}
	installFold(t, h, e, f, "fd00:1:1:2::")
	checkCSIDStats(t, h, foldPacket(t), "CSID_FOLD")
	// The initial check passes, but the copy's last slot is occupied.
	installFold(t, h, e, f, "fd00:1:1:2::1")
	checkCSIDStats(t, h, foldPacket(t), "CSID_FOLD_FALLBACK")
	// Different blocks are ineligible from the start.
	installFold(t, h, e, f, "fd00:2:1:2::")
	checkCSIDStats(t, h, foldPacket(t))
}
