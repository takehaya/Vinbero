package gobgp

import (
	"net/netip"
	"testing"
)

// A Type B segment whose SID names no node another headend can send to
// (::, ::1, link-local, multicast, IPv4-mapped) makes its Segment List
// unusable, as an IPv4 SID does; the candidate's other lists stay.
func TestDecodeSRPolicy_UnusableSegmentSIDInvalidatesItsList(t *testing.T) {
	for _, bad := range []string{"::", "::1", "fe80::1", "ff02::1", "::ffff:10.0.0.1"} {
		t.Run(bad, func(t *testing.T) {
			p := srPolicyPath(t, 1, 100, "2001:db8::2",
				segList(t, 1, "fd00:1::1", bad, "fd00:1::2"),
				segList(t, 2, "fd00:2::1"),
			)
			got := decodeSRPolicy(p)
			if got == nil || len(got.Candidates) != 1 {
				t.Fatalf("decodeSRPolicy = %+v", got)
			}
			cp := got.Candidates[0]
			if len(cp.SegmentLists) != 1 || cp.SegmentLists[0].Weight != 2 {
				t.Fatalf("lists = %+v, want only the list without %s", cp.SegmentLists, bad)
			}
			if len(cp.SegmentList) != 1 || cp.SegmentList[0] != netip.MustParseAddr("fd00:2::1") {
				t.Errorf("SegmentList = %v, want [fd00:2::1]", cp.SegmentList)
			}
		})
	}
}
