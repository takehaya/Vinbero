package apply

import (
	"errors"
	"testing"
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
