package bpf

import (
	"net"
	"slices"
	"strings"
	"testing"
)

// Check every C-SID counter for one frame, including the ones that must stay zero.
func checkCSIDStats(t *testing.T, h *xdpTestHelper, pkt []byte, want ...string) []byte {
	t.Helper()
	if err := h.mapOps.ResetStats(); err != nil {
		t.Fatal(err)
	}
	_, out := h.run(pkt)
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
	return out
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
	checkCSIDStats(t, h, packet("fd00:1:a:f::", 64))
	checkCSIDStats(t, h, packet("fd00:1:a::", 64), "CSID_END")
	checkCSIDStats(t, h, packet("fd00:1:d:1:f::", 64))
	checkCSIDStats(t, h, packet("fd00:1:d:1::", 64), "CSID_END")
	checkCSIDStats(t, h, packet("fd00:1:a:a:b:c:c::", 64), "CSID_END")

	// Both local containers end. The second uN advances to the last SID
	// without counting the packet again.
	first, second := net.ParseIP("fd00:1:a::"), net.ParseIP("fd00:1:b::")
	last := net.ParseIP("fd00:2:1::")
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:2::1"), first, []net.IP{last, second, first}, 2)
	if err != nil {
		t.Fatal(err)
	}
	out := checkCSIDStats(t, h, pkt, "CSID_END")
	if got := outPktDA(t, out); !got.Equal(last) {
		t.Errorf("DA = %v, want %v after both local SIDs", got, last)
	}
}

func TestCSIDStatsServiceReturn(t *testing.T) {
	s := newSvcLocalEnv(t)
	s.h.createSidFunctionUsid("fd00:1:a::/48", actionEndUn, 0, [16]byte{}, 4)
	// The circuit VLAN overlaps csid_end_seen. Set both bytes so a missing
	// reset on the first endpoint would suppress CSID_END on either endian.
	const vlan = 0x101
	s.bindAS(vlan, SvcInnerIPv4, "fd00:1:a::")
	r := s.runOn(s.returnedIPv4(vlan), true)
	if got := r.endpoint[uint32(actionEndUn)]; got != 1 {
		t.Fatalf("uN slot ran %d times, want 1: %s", got, s.describe(r))
	}
	if got := r.stats["CSID_END"]; got != 1 {
		t.Errorf("CSID_END = %d after a service return into uN, want 1", got)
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
