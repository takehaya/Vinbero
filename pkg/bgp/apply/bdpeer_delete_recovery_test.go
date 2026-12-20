package apply

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// DeleteBdPeer failure recovery must distinguish "delete failed, entry still
// installed" (existed=true with an error: keep the ledger so a retry works)
// from "the slot is already free" (existed=false: drop the ledger; keeping
// it would collide with the next peer the free-index scan hands the slot
// to).

func TestApplier_EVPNRT2DeleteErrorRepinsIndex(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(mac, "fd00:2:2:d2::")})

	fh.bdPeerDelErr = fmt.Errorf("map is wedged")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2(mac, "fd00:2:2:d2::")})
	// The bd_peer entry survived the failed delete; the re-pinned index must
	// make a re-learn of the same PE reuse it rather than allocate a second.
	if len(fh.bdPeers) != 1 {
		t.Fatalf("bd_peer count after failed delete = %d, want 1", len(fh.bdPeers))
	}
	fh.bdPeerDelErr = nil
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(mac, "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 1 {
		t.Errorf("re-learn after failed delete allocated a duplicate: %d peers", len(fh.bdPeers))
	}
}

func TestApplier_EVPNRT2DeleteMissingKeyDropsLedger(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(mac, "fd00:2:2:d2::")})

	// The slot is already free (an external flush, a restart): the withdraw's
	// delete reports existed=false and the ledger must NOT re-pin it.
	for k := range fh.bdPeers {
		delete(fh.bdPeers, k)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2(mac, "fd00:2:2:d2::")})
	if len(a.evpn.peers) != 0 {
		t.Errorf("ledger re-pinned an already-free slot: %v", a.evpn.peers)
	}
	// A fresh learn must allocate cleanly.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(mac, "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 1 {
		t.Errorf("fresh learn after free-slot withdraw installed %d peers, want 1", len(fh.bdPeers))
	}
}

func TestApplier_EVPNRT3DeleteMissingKeyDropsLedger(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})

	for k := range fh.bdPeers {
		delete(fh.bdPeers, k)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt3("fd00:2:2:24::")})
	if len(a.evpn.mcast) != 0 {
		t.Errorf("mcast ledger kept for an already-free slot: %v", a.evpn.mcast)
	}
	// Without the existed=false handling the ledger would be wedged: every
	// retry keeps failing, and once the slot is reused the retry deletes an
	// unrelated peer. A fresh RT3 must install cleanly instead.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})
	if len(fh.bdPeers) != 1 {
		t.Errorf("fresh RT3 after free-slot withdraw installed %d peers, want 1", len(fh.bdPeers))
	}
}

// A failed removal can have taken the forward entry and left its owner record
// (DeleteBdPeerOwned reports existed=true then). An RT3 that names the SID
// again must write the peer anew, not count on what is left of it.
func TestApplier_EVPNRT3RewritesPeerAfterFailedDelete(t *testing.T) {
	a, fh := evpnApplier(t)
	first, second := rt3From("65000:1", "fd00::2", "fd00:2:2:24::"), rt3From("65000:2", "fd00::2", "fd00:2:2:24::")
	a.Apply(first)

	fh.bdPeerDelErr = errors.New("owner record not removed")
	a.Apply(withdrawn(first))
	fh.bdPeerDelErr = nil
	clear(fh.bdPeers) // the forward entry went before the failure
	a.Apply(second)
	if got := floodSIDs(fh); len(got) != 1 {
		t.Fatalf("flood peers = %v, want the second RT3's written again", got)
	}
	a.Apply(withdrawn(second))
	if len(a.evpn.floods) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("after the last withdrawal: records=%v peers=%v, want none", a.evpn.floods, fh.bdPeers)
	}
}

// When both the FDB install and its bd_peer rollback fail, the peer entry
// is still installed: the ledger must re-pin the index so a later re-learn
// reuses the surviving entry instead of allocating a duplicate slot.
func TestApplier_EVPNRT2FdbRollbackDeleteErrorRepinsIndex(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	fh.fdbErr = errors.New("fdb boom")
	fh.bdPeerDelErr = errors.New("rollback boom")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(mac, "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 1 {
		t.Fatalf("bd_peer count after failed rollback = %d, want 1 (still installed)", len(fh.bdPeers))
	}

	fh.fdbErr = nil
	fh.bdPeerDelErr = nil
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(mac, "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 1 || len(fh.fdb) != 1 {
		t.Errorf("re-learn after failed rollback: peers=%d fdb=%d, want 1/1 (reuse, no duplicate)",
			len(fh.bdPeers), len(fh.fdb))
	}
}

// An RT3 SID move whose teardown fails installs the new peer and keeps the
// record of the old one, which is still replicating, for the tracked pass.
func TestApplier_EVPNRT3SIDMoveRetriesOldPeer(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})

	fh.bdPeerDelErr = errors.New("map is wedged")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:25::")})
	if got, want := floodSIDs(fh), []string{"fd00:2:2:24::", "fd00:2:2:25::"}; !slices.Equal(got, want) {
		t.Fatalf("flood peers = %v, want the new one and the one that could not be removed", got)
	}

	fh.bdPeerDelErr = nil
	reconcileTracked(t, a)
	if got, want := floodSIDs(fh), []string{"fd00:2:2:25::"}; !slices.Equal(got, want) {
		t.Errorf("flood peers after the retry = %v, want %v", got, want)
	}
}

// The MAC-only RT2 is withdrawn and its FDB entry cannot be removed. It must
// not back the MAC for the MAC+IP route that comes and goes after it, and the
// tracked pass removes what is left of it.
func TestApplier_EVPNRT2FailedWithdrawDoesNotBackTheMac(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	macOnly := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2IP("65000:100", mac, "", "fd00:2:2:d2::", "fd00::2")}
	macIP := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2IP("65000:100", mac, "10.0.0.5", "fd00:2:2:d2::", "fd00::2")}
	requests := 0
	a.SetTrackedRetry(func() { requests++ })
	a.Apply(macOnly)
	fh.fdbDelErr = errors.New("busy")
	a.Apply(withdrawn(macOnly))
	fh.fdbDelErr = nil
	if requests != 1 {
		t.Errorf("retry requests after a failed withdrawal = %d, want 1", requests)
	}
	a.Apply(macIP)
	a.Apply(withdrawn(macIP))
	if fh.HasFdb(100, mac) {
		t.Error("a withdrawn route kept the MAC")
	}
	reconcileTracked(t, a)
	if len(a.evpn.fdb) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("after the tracked pass: ledger=%v peers=%v, want none", a.evpn.fdb, fh.bdPeers)
	}
}

// A MAC moves from PE2 to PE3 and the removal of the old entry fails. The
// ledger keeps what is installed, the tracked pass finishes the move, and
// PE2 leaving the segment later does not take the MAC away.
func TestApplier_EVPNRT2MoveResumesAfterFailedDelete(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2, pe3 := segPE{2}, segPE{3}
	a, fh := evpnApplier(t)
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe2.host("65000:100", mac)))
	fh.fdbDelErr = errors.New("busy")
	a.Apply(evpnFrom(evpnPeerA, pe3.host("65000:100", mac)))
	fh.fdbDelErr = nil
	if got := macSID(t, fh, mac).String(); got != pe2.sid() {
		t.Fatalf("MAC forwards to %s, want the entry that could not be removed", got)
	}
	reconcileTracked(t, a)
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	if got := macSID(t, fh, mac).String(); got != pe3.sid() {
		t.Fatalf("MAC forwards to %s after the retry, want PE3", got)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe3.host("65000:100", mac)))
	if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("after the withdrawal: fdb=%v peers=%v, want none", fh.fdb, fh.bdPeers)
	}
}

// The replacement of a route fails, so it stops backing the MAC, and the MAC
// goes with the other route that did. Then the replacement is withdrawn: the
// first route is the one in the ledger, but its FDB entry has to come back.
func TestApplier_EVPNRT2EntryReturnsWithTheOldPath(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	other := rt2IP("65000:2", mac, "", "fd00:3:3:d2::", "fd00::3")
	kept := rt2IP("65000:1", mac, "", "fd00:2:2:d2::", "fd00::2")
	better := rt2IP("65000:1", mac, "", "fd00:2:2:d3::", "fd00::2")
	a.Apply(evpnFrom(evpnPeerB, other))
	a.Apply(evpnFrom(evpnPeerB, kept))
	fh.fdbErr = errors.New("busy")
	a.Apply(evpnFrom(evpnPeerA, better))
	fh.fdbErr = nil
	a.Apply(evpnWithdrawFrom(evpnPeerB, other))
	a.Apply(evpnWithdrawFrom(evpnPeerA, better))
	if got := macSID(t, fh, mac).String(); got != "fd00:2:2:d2::" {
		t.Errorf("MAC forwards to %s, want the route that is still announced", got)
	}
}

// The path in use is withdrawn and the one that takes over cannot be written.
// BGP sends nothing more, so the tracked pass installs it.
func TestApplier_EVPNFailedTakeoverIsRetried(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	for name, build := range map[string]func(sid, pe string) *bgp.EVPNRoute{
		"RT2": func(sid, pe string) *bgp.EVPNRoute { return rt2IP("65000:100", mac, "", sid, pe) },
		"RT3": func(sid, pe string) *bgp.EVPNRoute {
			r := rt3From("65000:100", "fd00::2", sid).EVPN
			r.NextHop = pe
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			requests := 0
			a.SetTrackedRetry(func() { requests++ })
			inUse := build("fd00:2:2:1::", "fd00::2")
			a.Apply(evpnFrom(evpnPeerA, inUse))
			a.Apply(evpnFrom(evpnPeerB, build("fd00:3:3:1::", "fd00::3")))
			fh.FailBdPeerWrites(1)
			a.Apply(evpnWithdrawFrom(evpnPeerA, inUse))
			if len(fh.bdPeers) != 0 || requests != 1 {
				t.Fatalf("after the failed takeover: peers=%v retry requests=%d, want none and 1", fh.bdPeers, requests)
			}
			reconcileTracked(t, a)
			if len(fh.bdPeers) != 1 {
				t.Errorf("peers after the tracked pass = %v, want the other path's", fh.bdPeers)
			}
		})
	}
}
