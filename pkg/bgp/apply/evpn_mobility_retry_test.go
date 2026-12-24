package apply

import (
	"errors"
	"testing"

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
// restarted and advertised it again with 2. A takeover before the exporter
// withdrew the RT2 with 10 does not go below 10, which GoBGP would refuse.
func TestEVPNTakeoverDoesNotGoBelowTheLastAdvertised(t *testing.T) {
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
	if got := a.LocalMACSeq(100, hw(t)); got != 10 {
		t.Errorf("local sequence number = %d, want 10", got)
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
