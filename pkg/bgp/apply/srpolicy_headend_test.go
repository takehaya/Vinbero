package apply

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func otherHeadendCand(dist, pref uint32, sids ...string) bgp.CandidatePath {
	c := bgpCand(dist, pref, sids...)
	c.RouteTargets = segs("192.0.2.1")
	c.NotForThisHeadend = true
	return c
}

// A controller sends one candidate per headend for the same {color,
// endpoint}, each with its own distinguisher and route target. The one for
// another headend is kept and listed but never active here, whatever its
// preference (RFC 9830 Section 4.2.2).
func TestSRPolicyTable_CandidateForAnotherHeadendIsNotUsed(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::3")

	tbl.apply(policy(100, ep.String(), otherHeadendCand(1, 200, "fd00:1::")), testSource, false)
	id := tbl.idOf(100, ep)
	if got, ok := fm.current[id]; ok {
		t.Fatalf("map[%d] = %v with only a candidate for another headend, want no entry", id, got)
	}

	tbl.apply(policy(100, ep.String(), bgpCand(2, 100, "fd00:2::")), testSource, false)
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:2::") {
		t.Fatalf("active = %v, want this headend's fd00:2:: over the higher-preference one for another headend", got)
	}

	snaps := tbl.list()
	if len(snaps) != 1 || len(snaps[0].Candidates) != 2 {
		t.Fatalf("list = %+v, want both candidates", snaps)
	}
	for _, c := range snaps[0].Candidates {
		other := c.Distinguisher == 1
		if c.NotForThisHeadend != other || c.Active == other {
			t.Errorf("candidate dist %d: NotForThisHeadend=%v Active=%v", c.Distinguisher, c.NotForThisHeadend, c.Active)
		}
	}

	// The other headend's candidate does not take over when this one goes.
	tbl.apply(policy(100, ep.String(), bgpCand(2, 100, "fd00:2::")), testSource, true)
	if got, ok := fm.current[id]; ok {
		t.Errorf("after withdrawing this headend's candidate map[%d] = %v, want no entry", id, got)
	}
}

// Of the paths received for one NLRI, one meant for this headend stands for
// the candidate before one that is not.
func TestSRPolicyTable_PathForThisHeadendIsSelected(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::3")
	low := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")}
	high := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::9")}

	tbl.apply(policy(100, ep.String(), otherHeadendCand(1, 100, "fd00:1::")), low, false)
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:9::")), high, false)
	id := tbl.idOf(100, ep)
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:9::") {
		t.Fatalf("active = %v, want fd00:9:: from the path meant for this headend", got)
	}
}
