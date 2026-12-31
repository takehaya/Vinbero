package apply

import (
	"net"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const mobilityMAC = "aa:bb:cc:00:00:01"

// mobilityRT2 is an RT2 for mobilityMAC from the PE of rd, with the MAC
// Mobility sequence number seq.
func mobilityRT2(rd, sid, nh string, seq uint32) *bgp.EVPNRoute {
	r := rt2(mobilityMAC, sid)
	r.RD, r.NextHop, r.MobilitySeq = rd, nh, seq
	return r
}

func applyRT2(a *Applier, r *bgp.EVPNRoute) {
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
}

func mobilityEntry(t *testing.T, fh *fakeHeadend) *bpf.FdbEntry {
	t.Helper()
	e := fh.fdb[fdbKey{100, mobilityMAC}]
	if e == nil {
		t.Fatalf("no FDB entry for %s", mobilityMAC)
	}
	return e
}

// sidPeer returns the index of the bd_peer for sid.
func sidPeer(t *testing.T, fh *fakeHeadend, sid string) uint16 {
	t.Helper()
	for k, p := range fh.bdPeers {
		if p.Segments[0] == [16]byte(net.ParseIP(sid).To16()) {
			return k.index
		}
	}
	t.Fatalf("no bd_peer for %s", sid)
	return 0
}

// Of two RT2s for one MAC, the one with the higher MAC Mobility sequence
// number holds the entry whatever order they arrive in, and when it is
// withdrawn the other takes the entry.
func TestEVPNHigherSequenceNumberHoldsTheMAC(t *testing.T) {
	high := func() *bgp.EVPNRoute { return mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 2) }
	low := func() *bgp.EVPNRoute { return mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 1) }
	for name, order := range map[string][]func() *bgp.EVPNRoute{
		"higher_first": {high, low},
		"lower_first":  {low, high},
	} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			for _, r := range order {
				applyRT2(a, r())
			}
			if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:3:3:d2::") {
				t.Fatalf("FDB entry points at peer %d, want the PE with the higher sequence number", e.PeerIndex)
			}
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: high()})
			if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
				t.Fatalf("FDB entry points at peer %d after the withdrawal, want the remaining PE", e.PeerIndex)
			}
		})
	}
}

// An RT2 that holds the entry and comes again with a lower sequence number
// (its PE restarted) gives the entry to an RT2 that now has a higher one.
func TestEVPNSequenceNumberDropGivesTheMACUp(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 10))
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:3:3:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the PE with sequence number 10", e.PeerIndex)
	}
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 3))
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the PE with sequence number 8 once the other drops to 3", e.PeerIndex)
	}
}

func TestEVPNMixedSegmentElection(t *testing.T) {
	a, fh := evpnApplier(t)
	low := mobilityRT2("65000:1", "fd00:1:1:d2::", "2001:db8::1", 4)
	mid := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 4)
	high := mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 4)
	low.ESI, mid.ESI, high.ESI = testESI, testESI, testESI
	applyRT2(a, low)
	applyRT2(a, mid)
	if macSID(t, fh, mobilityMAC).String() != mid.SRv6SID {
		t.Fatal("single segment lost recency")
	}
	fallback := *mid
	fallback.ESI = [10]byte{}
	applyRT2(a, &fallback)
	if macSID(t, fh, mobilityMAC).String() != low.SRv6SID {
		t.Fatal("incumbent did not relinquish a tie on opt-out")
	}
	applyRT2(a, high)
	winner := mobilityRT2("65000:4", "fd00:4:4:d2::", "2001:db8::4", 5)
	for range 32 {
		applyRT2(a, winner)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: winner})
		if macSID(t, fh, mobilityMAC).String() != low.SRv6SID {
			t.Fatal("inconsistent tie after withdrawal")
		}
	}
}

func TestEVPNRestoredSequenceFromZero(t *testing.T) {
	for _, taken := range []bool{false, true} {
		a, fh := evpnApplier(t)
		fh.esis[testESI] = &bpf.EsiEntry{LocalAttached: 1}
		fh.esis[testESI].SetAutoESIRoutes(true)
		r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
		r.ESI = testESI
		if !taken {
			learnLocal(fh)
		}
		applyRT2(a, r)
		if taken && !claim(t, a, fh) {
			t.Fatal("takeover failed")
		}
		a.RecordRestoredMACSeq(100, hw(t), 0, 6)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r})
		applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 1))
		if a.LocalMACSeq(100, hw(t)) != 6 || mobilityEntry(t, fh).IsRemote != 0 {
			t.Fatalf("restored sequence lost, takeover=%v", taken)
		}
		delete(fh.fdb, fdbKey{100, mobilityMAC})
		a.ReleaseLocalMAC(100, hw(t))
		a.RecordRestoredMACSeq(100, hw(t), 0, 9)
		if a.LocalMACSeq(100, hw(t)) != 0 {
			t.Fatal("late restore after release")
		}
	}
}

func TestEVPNTieAfterLastSegmentWithdrawal(t *testing.T) {
	a, fh := evpnApplier(t)
	low := mobilityRT2("65000:1", "fd00:1:1:d2::", "2001:db8::1", 4)
	recent := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 4)
	applyRT2(a, low)
	applyRT2(a, recent)
	if got := macSID(t, fh, mobilityMAC).String(); got != recent.SRv6SID {
		t.Fatalf("before adding the segment: SID %s, want %s", got, recent.SRv6SID)
	}
	// Even a route that loses on sequence or freshness changes the
	// tie breaker between the two zero ESIs while it is present.
	const segmentSID = "fd00:3:3:d2::"
	for _, tt := range []struct {
		seq   uint32
		stale bool
		want  string
	}{
		{5, false, segmentSID},
		{4, false, low.SRv6SID},
		{1, false, low.SRv6SID},
		{5, true, low.SRv6SID},
	} {
		segment := mobilityRT2("65000:3", segmentSID, "2001:db8::3", tt.seq)
		segment.ESI = testESI
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: segment, LLGRStale: tt.stale})
		if got := macSID(t, fh, mobilityMAC).String(); got != tt.want {
			t.Fatalf("adding sequence %d stale=%v: SID %s, want %s", tt.seq, tt.stale, got, tt.want)
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: segment})
		if got := macSID(t, fh, mobilityMAC).String(); got != recent.SRv6SID {
			t.Fatalf("withdrawing sequence %d stale=%v: SID %s, want %s", tt.seq, tt.stale, got, recent.SRv6SID)
		}
	}
}

// The reflector with the lower address sends the higher PE next hop.
// Neither reflector order nor a string comparison of ::9 and ::10
// should decide which PE gets the MAC.
func TestEVPNEqualSequenceAcrossNLRIs(t *testing.T) {
	var zero [bpf.ESILen]byte
	other := testESI
	other[9]++
	for _, tt := range []struct {
		name   string
		lo, hi [bpf.ESILen]byte
		seq    uint32
	}{
		{"no mobility community", zero, zero, 0},
		{"both zero", zero, zero, 4},
		{"shared segment", testESI, testESI, 4},
		{"one zero", zero, testESI, 4},
		{"different segments", testESI, other, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, lowFirst := range []bool{true, false} {
				a, fh := evpnApplier(t)
				low := mobilityRT2("65000:2", "fd00:1:1:d2::", "2001:db8::9", tt.seq)
				high := mobilityRT2("65000:1", "fd00:2:2:d2::", "2001:db8::10", tt.seq)
				low.ESI, high.ESI = tt.lo, tt.hi
				first, last := evpnFrom(evpnPeerB, low), evpnFrom(evpnPeerA, high)
				if !lowFirst {
					first, last = last, first
				}
				a.Apply(first)
				a.Apply(last)
				want := last.EVPN.SRv6SID
				if tt.lo != tt.hi {
					want = low.SRv6SID
				}
				check := func(step string) {
					t.Helper()
					if got := macSID(t, fh, mobilityMAC).String(); got != want {
						t.Fatalf("%s, low first=%v: SID %s, want %s", step, lowFirst, got, want)
					}
				}
				check("arrival")
				a.Apply(first)
				check("identical replay")
			}
		})
	}
}

func TestEVPNEqualSequenceFreshness(t *testing.T) {
	// Freshness takes precedence over both the lower PE address at
	// equal sequence and a higher sequence on the stale path.
	for _, seq := range []uint32{4, 5} {
		a, fh := evpnApplier(t)
		low := mobilityRT2("65000:1", "fd00:1:1:d2::", "2001:db8::1", seq)
		low.ESI = testESI
		high := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 4)
		applyRT2(a, high)
		stale := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: low, LLGRStale: true}
		a.Apply(stale)
		if got := macSID(t, fh, mobilityMAC).String(); got != high.SRv6SID {
			t.Fatalf("stale sequence %d won over fresh sequence 4: %s", seq, got)
		}
		applyRT2(a, low)
		if got := macSID(t, fh, mobilityMAC).String(); got != low.SRv6SID {
			t.Fatalf("fresh lower PE at sequence %d did not win: %s", seq, got)
		}
		a.Apply(stale)
		if got := macSID(t, fh, mobilityMAC).String(); got != high.SRv6SID {
			t.Fatalf("stale incumbent at sequence %d kept the MAC: %s", seq, got)
		}
	}
}

func TestEVPNLocalClaimAtEqualSequence(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	if !claim(t, a, fh) || a.LocalMACSeq(100, hw(t)) != 4 {
		t.Fatal("expected local takeover at sequence 4")
	}
	peer := mobilityRT2("65000:1", "fd00:1:1:d2::", "2001:db8::1", 4)
	peer.ESI = testESI
	applyRT2(a, peer)
	if e := mobilityEntry(t, fh); e.IsRemote != 0 || e.Oif != 7 {
		t.Fatalf("equal remote sequence displaced local learn: %+v", e)
	}
	delete(fh.fdb, fdbKey{100, mobilityMAC})
	a.ReleaseLocalMAC(100, hw(t))
	if got := macSID(t, fh, mobilityMAC).String(); got != peer.SRv6SID {
		t.Fatalf("release lost the waiting RT2: %s", got)
	}
}
