package apply

import (
	"errors"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

func retryTracked(a *Applier) {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	a.retryEVPNRoutes()
}

// A claim that removed the RT2's entry and could write neither the local
// entry nor the RT2's again leaves the entry to the tracked pass, which
// writes it.
func TestEVPNFailedClaimRollbackIsRetried(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	fh.fdbErr = errors.New("boom")
	if a.ClaimLocalMAC(100, hw(t), func() bool { return false }) {
		t.Fatal("the claim succeeded although the local entry was not written")
	}
	if _, ok := fh.fdb[fdbKey{100, mobilityMAC}]; ok {
		t.Fatal("the RT2's entry was written back although writes fail")
	}
	fh.fdbErr = nil
	retryTracked(a)
	if e := fh.fdb[fdbKey{100, mobilityMAC}]; e == nil || e.IsRemote != 1 {
		t.Fatalf("entry after the tracked pass = %+v, want the RT2's", e)
	}
}

// An RT2 that holds the entry comes again with a lower sequence number, and
// the handoff to the RT2 that now has the higher one fails. The tracked pass
// hands the entry over.
func TestEVPNFailedHandoffAfterASequenceDropIsRetried(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 10))
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	fh.fdbErr = errors.New("boom")
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 3))
	fh.fdbErr = nil
	retryTracked(a)
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d after the tracked pass, want the PE with sequence number 8", e.PeerIndex)
	}
}

// One RT2 reaches this PE from two neighbors with different sequence
// numbers. A takeover goes above both, as GoBGP checks the number against
// every path it holds.
func TestEVPNTakeoverGoesAboveEveryPath(t *testing.T) {
	for name, order := range map[string][2]uint32{"low_from_A": {3, 9}, "low_from_B": {9, 3}} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			a.Apply(evpnFrom(evpnPeerA, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", order[0])))
			a.Apply(evpnFrom(evpnPeerB, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", order[1])))
			if !claim(t, a, fh) {
				t.Fatal("claim refused")
			}
			if got := a.LocalMACSeq(100, hw(t)); got != 10 {
				t.Errorf("local sequence number = %d, want 10", got)
			}
		})
	}
}

// This PE advertised a MAC with 10; an RT2 with 11 took it, and its PE
// restarted and advertised it again with 2. A takeover goes above 10: GoBGP
// refuses a lower number while it still holds the RT2 with 10, and the
// exporter pushes the same number again only if it differs from the one it
// last pushed (GoBGP may have withdrawn that RT2 itself).
func TestEVPNTakeoverGoesAboveTheLastAdvertised(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 9))
	if !claim(t, a, fh) {
		t.Fatal("first claim refused")
	}
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 11))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("the RT2 with 11 did not take the MAC: %+v", e)
	}
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 2))
	if !claim(t, a, fh) {
		t.Fatal("second claim refused")
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 11 {
		t.Errorf("local sequence number = %d, want 11", got)
	}
}

// The RT2 of a segment this PE attaches holds the MAC, and another PE's RT2
// with a lower number is in the ledger. Taking the MAC from the holder is
// not a move.
func TestEVPNTakeoverFromALocalSegmentIsNoMoveBesideAnotherRT2(t *testing.T) {
	esi := [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	a, fh := evpnApplier(t)
	fh.esis[esi] = &bpf.EsiEntry{LocalAttached: 1}
	shared := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 9)
	shared.ESI = esi
	applyRT2(a, shared)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 3))
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the segment's PE", e.PeerIndex)
	}
	if !claim(t, a, fh) {
		t.Fatal("claim refused")
	}
	if m := a.evpn.mobility.macs[macDPKey{100, mobilityMAC}]; m == nil || len(m.moves) != 0 {
		t.Errorf("the takeover from a local segment counted a move: %+v", m)
	}
}

// An RT2 of a duplicate MAC that comes again with another SID while the
// unicast peer range is full is withdrawn to free its index and installed
// again. The MAC had its RT2 throughout and stays a duplicate.
func TestEVPNReplacedRT2KeepsADuplicateInAFullRange(t *testing.T) {
	a, fh := evpnApplier(t)
	now := time.Unix(1000, 0)
	a.evpn.mobility.now = func() time.Time { return now }
	a.evpn.mobility.macs[macDPKey{100, mobilityMAC}] = &macMobility{duplicate: true}
	a.evpn.mobility.watch(macDPKey{100, mobilityMAC})
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0))
	fillUnicast(a, fh, 0)
	now = now.Add(macDupWindow)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d3::", "2001:db8::2", 0))
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d3::") {
		t.Fatalf("FDB entry points at peer %d, want the new SID", e.PeerIndex)
	}
	if claim(t, a, fh) {
		t.Error("replacing the RT2 in a full range ended a duplicate")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: mobilityRT2("65000:2", "fd00:2:2:d3::", "2001:db8::2", 0)})
	if m := a.evpn.mobility.macs[macDPKey{100, mobilityMAC}]; m != nil && m.duplicate {
		t.Error("the duplicate stayed after its last RT2 was withdrawn")
	}
}

// A drops from 10 to 3 and the handoff to B (8) fails; C (5) comes again
// before the tracked pass. C does not take the MAC from A, which B outranks,
// and the tracked pass gives it to B.
func TestEVPNHandoffToTheHighestSurvivesAnotherRT2(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 10))
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	applyRT2(a, mobilityRT2("65000:4", "fd00:4:4:d2::", "2001:db8::4", 5))
	fh.fdbErr = errors.New("boom")
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 3))
	fh.fdbErr = nil
	applyRT2(a, mobilityRT2("65000:4", "fd00:4:4:d2::", "2001:db8::4", 5))
	if e := mobilityEntry(t, fh); e.PeerIndex == sidPeer(t, fh, "fd00:4:4:d2::") {
		t.Fatalf("the RT2 with 5 took the MAC although one with 8 is installed")
	}
	retryTracked(a)
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the PE with sequence number 8", e.PeerIndex)
	}
}

// An RT2 that holds the entry and drops to the number of another RT2 that
// arrived after it gives the entry to that one: arrival order decides
// between equal numbers.
func TestEVPNSequenceNumberDropToATieGivesTheMACUp(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 10))
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 8))
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the RT2 that arrived later", e.PeerIndex)
	}
}

// A claim whose delete and write-back both fail leaves no holder recorded.
// The holder then comes again over another SID with a number below another
// RT2's: that RT2 writes the entry.
func TestEVPNRT2WritesAnEntryNoHolderHas(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 10))
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	fh.fdbDelErr, fh.fdbErr = errors.New("boom"), errors.New("boom")
	if claim(t, a, fh) {
		t.Fatal("the claim succeeded although the entry could not be removed")
	}
	fh.fdbDelErr, fh.fdbErr = nil, nil
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d3::", "2001:db8::3", 3))
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the PE with sequence number 8", e.PeerIndex)
	}
}

// One RT2 reaches this PE from two neighbors, sticky from only the one not
// chosen. A local port does not take the MAC.
func TestEVPNStickyPathOfAnotherNeighborKeepsTheMAC(t *testing.T) {
	for name, stickyFromA := range map[string]bool{"sticky_from_A": true, "sticky_from_B": false} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			ra := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
			rb := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
			ra.Sticky, rb.Sticky = stickyFromA, !stickyFromA
			a.Apply(evpnFrom(evpnPeerA, ra))
			a.Apply(evpnFrom(evpnPeerB, rb))
			if claim(t, a, fh) {
				t.Error("a local port took a MAC a path marks sticky")
			}
		})
	}
}

// A drops from 10 to the 8 of B, which arrived after it, and the handoff
// fails. The tracked pass hands the entry to B.
func TestEVPNFailedHandoffAfterADropToATieIsRetried(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 10))
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	fh.fdbErr = errors.New("boom")
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 8))
	fh.fdbErr = nil
	retryTracked(a)
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d after the tracked pass, want the RT2 that arrived later", e.PeerIndex)
	}
}

// The same with every RT2 LLGR_STALE: the sequence numbers still decide.
func TestEVPNHandoffToTheHighestAmongStaleRT2s(t *testing.T) {
	a, fh := evpnApplier(t)
	stale := func(r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r, LLGRStale: true}) }
	stale(mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 10))
	stale(mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	stale(mobilityRT2("65000:4", "fd00:4:4:d2::", "2001:db8::4", 5))
	fh.fdbErr = errors.New("boom")
	stale(mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 3))
	fh.fdbErr = nil
	stale(mobilityRT2("65000:4", "fd00:4:4:d2::", "2001:db8::4", 5))
	retryTracked(a)
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the PE with sequence number 8", e.PeerIndex)
	}
}

// A MAC taken over with 4 from the path of the preferred neighbor (3) is
// taken back when the other neighbor sends the same RT2 with 9: the RT2's
// number is the highest of its paths.
func TestEVPNHigherNumberFromAnotherNeighborTakesALocalMAC(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(evpnFrom(evpnPeerA, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3)))
	if !claim(t, a, fh) {
		t.Fatal("claim refused")
	}
	a.Apply(evpnFrom(evpnPeerB, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 9)))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("entry = %+v, want the RT2's: a path has a higher number than the local RT2", e)
	}
}

// A MAC learned locally first is written over by an RT2 that only the
// neighbor not chosen sends sticky.
func TestEVPNStickyPathOfAnotherNeighborWritesOverALocalMAC(t *testing.T) {
	a, fh := evpnApplier(t)
	learnLocal(fh)
	rb := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
	rb.Sticky = true
	a.Apply(evpnFrom(evpnPeerA, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)))
	a.Apply(evpnFrom(evpnPeerB, rb))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("entry = %+v, want the sticky RT2's", e)
	}
}

// The sole RT2 of a duplicate MAC comes again with another SID and its
// bd_peer cannot be written. The MAC keeps its RT2, which the tracked pass
// installs, and stays a duplicate.
func TestEVPNFailedReplacementKeepsADuplicate(t *testing.T) {
	a, fh := evpnApplier(t)
	now := time.Unix(1000, 0)
	a.evpn.mobility.now = func() time.Time { return now }
	a.evpn.mobility.macs[macDPKey{100, mobilityMAC}] = &macMobility{duplicate: true}
	a.evpn.mobility.watch(macDPKey{100, mobilityMAC})
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0))
	now = now.Add(macDupWindow)
	fh.bdPeerErr = errors.New("boom")
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d3::", "2001:db8::2", 0))
	fh.bdPeerErr = nil
	retryTracked(a)
	if e := mobilityEntry(t, fh); e.PeerIndex != sidPeer(t, fh, "fd00:2:2:d3::") {
		t.Fatalf("FDB entry points at peer %d, want the new SID", e.PeerIndex)
	}
	if claim(t, a, fh) {
		t.Error("a failed replacement of the RT2 ended a duplicate")
	}
}

// An RT2 comes again over another SID, sticky and with a higher number, and
// its entry cannot be written: the old state stays installed until the
// tracked pass. A local port does not take the MAC in between, and the
// number a takeover would use is above the new one.
func TestEVPNClaimCountsTheNewPathsOfAFailedReplacement(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	r := mobilityRT2("65000:2", "fd00:2:2:d3::", "2001:db8::2", 9)
	r.Sticky = true
	fh.fdbErr = errors.New("boom")
	applyRT2(a, r)
	fh.fdbErr = nil
	if claim(t, a, fh) {
		t.Error("a local port took a MAC whose new path is sticky")
	}
	if seq, _ := func() (uint32, bool) {
		a.evpnMu.Lock()
		defer a.evpnMu.Unlock()
		return a.remoteMobility(macDPKey{100, mobilityMAC})
	}(); seq != 9 {
		t.Errorf("sequence number counted for a takeover = %d, want 9", seq)
	}
}
