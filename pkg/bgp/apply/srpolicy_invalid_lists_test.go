package apply

import (
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A candidate path whose every Segment List is invalid is never active: the
// next candidate by preference is. Its refused lists are listed with it and
// logged once per path and change, not on every re-announcement.
func TestSRPolicyTable_CandidateWithOnlyInvalidListsIsListedAndLoggedOnce(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	fm := newFakePolicyMap()
	tbl := newSRPolicyTable(fm, zap.New(core))
	ep := netip.MustParseAddr("2001:db8::3")
	refused := []bgp.InvalidSegmentList{{Index: 1, Reason: "segment 2 is of Type A, an SR-MPLS label, which an SRv6 headend cannot carry"}}
	invalid := bgpCand(1, 200)
	invalid.InvalidSegmentLists = refused

	tbl.apply(policy(100, ep.String(), invalid), testSource, false)
	tbl.apply(policy(100, ep.String(), invalid), testSource, false)
	tbl.apply(policy(100, ep.String(), bgpCand(2, 100, "fd00:2::")), testSource, false)
	id := tbl.idOf(100, ep)
	if got := fm.current[id]; !slices.Equal(got, segs("fd00:2::")) {
		t.Fatalf("active = %v, want the lower-preference candidate with a valid list", got)
	}
	msg := "SR Policy candidate path has segment lists that cannot be used; they are refused"
	if n := logs.FilterMessage(msg).Len(); n != 1 {
		t.Errorf("refusal logged %d times for one path sent twice, want 1", n)
	}
	if n := logs.FilterMessage("SR Policy candidate path is not installable").Len(); n != 0 {
		t.Errorf("a path with only refused lists was also logged %d times as not installable, want 0", n)
	}

	for _, c := range tbl.list()[0].Candidates {
		want := []bgp.InvalidSegmentList(nil)
		if c.Distinguisher == 1 {
			want = refused
		}
		if !slices.Equal(c.InvalidSegmentLists, want) || (c.Distinguisher == 1 && c.Active) {
			t.Errorf("candidate dist %d: InvalidSegmentLists=%v Active=%v", c.Distinguisher, c.InvalidSegmentLists, c.Active)
		}
	}

	// A different refusal is logged again.
	again := invalid
	again.InvalidSegmentLists = []bgp.InvalidSegmentList{{Index: 1, Reason: "its weight is 0"}}
	tbl.apply(policy(100, ep.String(), again), testSource, false)
	if n := logs.FilterMessage(msg).Len(); n != 2 {
		t.Errorf("refusal logged %d times after it changed, want 2", n)
	}

	// A path meant for other headends only is not logged.
	other := bgpCand(3, 300)
	other.InvalidSegmentLists = refused
	other.NotForThisHeadend = true
	tbl.apply(policy(100, ep.String(), other), testSource, false)
	if n := logs.FilterMessage(msg).Len(); n != 2 {
		t.Errorf("refusal logged %d times after a path for another headend, want still 2", n)
	}

	// The same path sent again for this headend is logged.
	other.NotForThisHeadend = false
	tbl.apply(policy(100, ep.String(), other), testSource, false)
	if n := logs.FilterMessage(msg).Len(); n != 3 {
		t.Errorf("refusal logged %d times after the path became one for this headend, want 3", n)
	}
}

func TestWeightedPolicyLimit(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	tbl := newSRPolicyTable(newFakePolicyMap(), zap.New(core))
	c := bgpCand(1, 100, "fd00::1")
	for i := range 17 {
		c.SegmentLists = append(c.SegmentLists, bgp.WeightedSegmentList{Segments: c.SegmentList, Weight: uint32(i + 1)})
	}
	tbl.apply(policy(1, "2001:db8::1", c), testSource, false)
	ls := tbl.list()[0].Candidates[0].Lists
	if len(ls) != 17 || !ls[15].Installed || ls[16].Installed || ls[16].Reason == "" || logs.FilterMessage("SR Policy segment list limit reached").Len() != 1 {
		t.Fatal(ls, logs.All())
	}
}
