package apply

import (
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// srcA has the lowest peer address and the highest ADD-PATH identifier: the
// address is compared first.
var (
	srcA  = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::a"), PathID: 9}
	srcB  = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::b")}
	srcB2 = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::b"), PathID: 2}
)

// installedTransport is what the policy map holds for {100, 2001:db8::2}, the
// policy the tests here use, or nil.
func installedTransport(tbl *srPolicyTable, fm *fakePolicyMap) []netip.Addr {
	return fm.current[tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))]
}

// Two peers announce the same NLRI. The policy stays while one of them still
// does, and goes with the last one.
func TestSRPolicyTable_WithdrawKeepsOtherPeersPath(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second bgp.PathSource
	}{
		{"the selected path first", srcA, srcB},
		{"the other path first", srcB, srcA},
		{"two paths of one peer", srcB, srcB2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tbl, fm := newTestTable()
			p := policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::"))
			gone := policy(100, "2001:db8::2", bgpCand(1, 100)) // a withdraw carries no segments
			tbl.apply(p, srcA, false)
			tbl.apply(p, srcB, false)
			tbl.apply(p, srcB2, false)
			for _, src := range []bgp.PathSource{srcA, srcB, srcB2} {
				if src != tc.first && src != tc.second {
					tbl.apply(gone, src, true)
				}
			}

			tbl.apply(gone, tc.first, true)
			if got := installedTransport(tbl, fm); !slices.Equal(got, segs("fd00:1::")) {
				t.Fatalf("transport = %v after one withdraw, want the path still announced", got)
			}
			if len(fm.deletes) != 0 || len(fm.upserts) != 1 {
				t.Errorf("a withdraw that changes no transport wrote the map: upserts=%v deletes=%v", fm.upserts, fm.deletes)
			}

			tbl.apply(gone, tc.second, true)
			if len(fm.current) != 0 {
				t.Errorf("map = %v after the last withdraw, want it empty", fm.current)
			}
			if id := tbl.idOf(100, p.Endpoint); id != 0 {
				t.Errorf("policy id %d still held after the last withdraw", id)
			}
		})
	}
}

// The transport of an NLRI its peers announce differently does not depend on
// which path arrived last, and moves to the next path when the selected one is
// withdrawn.
func TestSRPolicyTable_PathOfOneCandidateIgnoresArrivalOrder(t *testing.T) {
	paths := map[bgp.PathSource]bgp.SRPolicy{
		srcA:  policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:a::")),
		srcB:  policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:b::")),
		srcB2: policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:b2::")),
	}
	for _, order := range [][]bgp.PathSource{
		{srcA, srcB, srcB2}, {srcA, srcB2, srcB}, {srcB, srcA, srcB2},
		{srcB, srcB2, srcA}, {srcB2, srcA, srcB}, {srcB2, srcB, srcA},
	} {
		tbl, fm := newTestTable()
		for _, src := range order {
			tbl.apply(paths[src], src, false)
		}
		for _, want := range []struct {
			src     bgp.PathSource
			segment string
		}{{srcA, "fd00:a::"}, {srcB, "fd00:b::"}, {srcB2, "fd00:b2::"}} {
			if got := installedTransport(tbl, fm); !slices.Equal(got, segs(want.segment)) {
				t.Errorf("arrival order %v: transport = %v, want %s of %s", order, got, want.segment, want.src)
			}
			tbl.apply(paths[want.src], want.src, true)
		}
	}
}

// Two controllers announce the same NLRI: the lower Originator is preferred, as
// it is between two candidates, whichever peer address its path came over.
func TestSRPolicyTable_PathOfOneCandidatePrefersLowerOriginator(t *testing.T) {
	high, low := bgpCand(1, 100, "fd00:a::"), bgpCand(1, 100, "fd00:b::")
	high.Originator = bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.2")}
	low.Originator = bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.1")}
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", low), srcB, false)
	tbl.apply(policy(100, "2001:db8::2", high), srcA, false)
	if got := installedTransport(tbl, fm); !slices.Equal(got, segs("fd00:b::")) {
		t.Errorf("transport = %v, want the lower originator's fd00:b::", got)
	}
}

// An NLRI is stood for by the path of its lowest Originator, whatever the
// preferences of its paths; only then do candidates compare by preference.
func TestSRPolicyTable_PreferenceComparesCandidatesNotPaths(t *testing.T) {
	path := func(node string, dist, pref uint32, sid string) bgp.SRPolicy {
		c := bgpCand(dist, pref, sid)
		c.Originator = bgp.Originator{ASN: 65001, Node: netip.MustParseAddr(node)}
		return policy(100, "2001:db8::2", c)
	}
	tbl, fm := newTestTable()
	expect := func(step, segment string) {
		t.Helper()
		if got := installedTransport(tbl, fm); !slices.Equal(got, segs(segment)) {
			t.Errorf("%s: transport = %v, want %s", step, got, segment)
		}
	}
	tbl.apply(path("192.0.2.1", 1, 400, "fd00:a::"), srcA, false)
	tbl.apply(path("192.0.2.2", 1, 300, "fd00:b::"), srcB, false)
	tbl.apply(path("192.0.2.3", 2, 200, "fd00:c::"), srcB, false)
	expect("all announced", "fd00:a::")
	tbl.apply(path("192.0.2.1", 1, 100, "fd00:a::"), srcA, false)
	expect("the first candidate's path at preference 100", "fd00:c::")
	tbl.apply(path("192.0.2.1", 1, 100, "fd00:a::"), srcA, true)
	expect("the first candidate over its other path", "fd00:b::")
}

// A path that cannot be installed does not stand in for one of the same NLRI
// that can.
func TestSRPolicyTable_UninstallablePathYieldsToOtherPeers(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:b::")), srcB, false)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100)), srcA, false)
	if got := installedTransport(tbl, fm); !slices.Equal(got, segs("fd00:b::")) {
		t.Errorf("transport = %v, want the installable path of the other peer", got)
	}
}

// An UPDATE replaces the path its own peer sent before, and a withdraw from a
// peer that announced nothing changes nothing.
func TestSRPolicyTable_UpdateAndWithdrawActOnOwnPath(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:a::")), srcA, false)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:a2::")), srcA, false)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100)), srcB, true)
	if got := installedTransport(tbl, fm); !slices.Equal(got, segs("fd00:a2::")) {
		t.Fatalf("transport = %v, want the peer's latest path", got)
	}
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100)), srcA, true)
	if len(fm.current) != 0 {
		t.Errorf("map = %v after the only peer withdrew, want it empty", fm.current)
	}
}

// Apply hands the table the peer and the ADD-PATH identifier each route event
// came with. The snapshot shows an NLRI announced over several paths as one
// candidate.
func TestApplier_SRPolicySurvivesUntilLastPathIsWithdrawn(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	p := policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::"))
	event := func(src bgp.PathSource, withdraw bool) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, Source: src, SRPolicy: &p, IsWithdraw: withdraw}
	}
	// In this order each withdraw leaves a path that shares the peer address or
	// the ADD-PATH identifier of the one withdrawn.
	sources := []bgp.PathSource{srcB2, {Peer: srcA.Peer}, srcB}
	for _, src := range sources {
		a.Apply(event(src, false))
	}
	if snap := activeSnapshot(t, a.ListSRPolicies(), 100); len(snap.Candidates) != 1 {
		t.Fatalf("snapshot = %+v, want one candidate for the one NLRI", snap)
	}
	for i, src := range sources {
		if got := activeSegments(t, activeSnapshot(t, a.ListSRPolicies(), 100)); !slices.Equal(got, segs("fd00:1::")) {
			t.Fatalf("active transport = %v after %d withdraws, want the path still announced", got, i)
		}
		a.Apply(event(src, true))
	}
	if snaps := a.ListSRPolicies(); len(snaps) != 0 {
		t.Errorf("policies = %+v after every path was withdrawn, want none", snaps)
	}
}
