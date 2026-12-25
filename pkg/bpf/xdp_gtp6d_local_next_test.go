package bpf

import (
	"net"
	"testing"
)

// End.M.GTP6.D whose next segment is a SID of this node (an SRGW that is
// also the PE) runs that SID in the same pass.
func TestXDPProgEndMGtp6DNextSegmentIsLocalSID(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionGTP6D("fc00:1::1/128", 8)
	const localEnd = "fd00:77:8::e"
	h.createSidFunction(localEnd+"/128", actionEnd)
	last := net.ParseIP("fc00:3::3")
	if err := h.mapOps.ResetSlotStats(MapTypeEndpoint); err != nil {
		t.Fatal(err)
	}
	pkt, err := buildSRv6WithGTPUPayloadSegs(net.ParseIP("fc00::1"), net.ParseIP("fc00:1::1"),
		[]net.IP{net.ParseIP(localEnd), last}, 0xAABBCCDD, 9,
		net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	slots := slotCounts(t, h, MapTypeEndpoint)
	// No route on lo for the last segment: End's FIB lookup passes.
	if ret != XDP_PASS {
		t.Fatalf("action = %d, want XDP_PASS; endpoint slots %v", ret, slots)
	}
	// The last segment carries the session's arguments from byte 8 on.
	prefix := net.CIDRMask(64, 128)
	if got := outPktDA(t, out); !got.Mask(prefix).Equal(last.Mask(prefix)) {
		t.Errorf("DA = %v, want the last segment %v (the End of this node ran); endpoint slots %v", got, last, slots)
	}
	if slots[uint32(actionEndMGTP6D)] != 1 || slots[uint32(actionEnd)] != 1 {
		t.Errorf("endpoint slots %v, want one End.M.GTP6.D and one End invocation", slots)
	}
}
