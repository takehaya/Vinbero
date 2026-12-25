package bpf

import (
	"net"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// An End.B6 policy whose first segment is a SID of this node runs that SID
// in the same pass, instead of looking it up in the FIB (which passes the
// packet to a kernel without a behavior for it, or sends it out of the
// node).
func TestXDPProgEndB6PolicyStartsAtLocalSID(t *testing.T) {
	src, _ := ParseIPv6("fc00::1")
	const sid, localEnd, remote = "fd00:b6::30", "fd00:77:8::e", "fd00:1:300::1"
	policy, n, err := ParseSegments([]string{localEnd, remote})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		action uint8
		mode   vinberov1.Srv6HeadendBehavior
	}{
		{"End.B6.Insert", actionEndB6, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT},
		{"End.B6.Insert.Red", actionEndB6, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED},
		{"End.B6.Encaps", actionEndB6Encaps, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS},
		{"End.B6.Encaps.Red", actionEndB6Encaps, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			h.createSidFunction(localEnd+"/128", actionEnd)
			h.createSidFunctionB6(sid+"/128", c.action, uint8(c.mode), src, policy, n)
			if err := h.mapOps.ResetSlotStats(MapTypeEndpoint); err != nil {
				t.Fatal(err)
			}
			pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP(sid),
				[]net.IP{net.ParseIP("fd00:1:100::3"), net.ParseIP(sid)}, 1)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(pkt)
			slots := slotCounts(t, h, MapTypeEndpoint)
			// No route on lo for the remote segment: End's FIB lookup passes.
			if ret != XDP_PASS {
				t.Fatalf("action = %d, want XDP_PASS; endpoint slots %v", ret, slots)
			}
			if got := outPktDA(t, out); !got.Equal(net.ParseIP(remote)) {
				t.Errorf("DA = %v, want %s (the End of this node ran); endpoint slots %v", got, remote, slots)
			}
			if slots[uint32(actionEnd)] != 1 || slots[uint32(c.action)] != 1 {
				t.Errorf("endpoint slots %v, want one End.B6 and one End invocation", slots)
			}
		})
	}
}
