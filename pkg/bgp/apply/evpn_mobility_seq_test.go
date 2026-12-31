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
	for _, seq := range []uint32{5, 4} {
		segment := mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", seq)
		segment.ESI = testESI
		applyRT2(a, segment)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: segment})
		if macSID(t, fh, mobilityMAC).String() != recent.SRv6SID {
			t.Fatalf("withdrawing sequence %d changed the legacy winner", seq)
		}
	}
}
