package apply

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Removing a peer removes the MACs the data plane learned behind it, at the
// sweep and when a route's withdrawal removes the peer: one left there
// would be sent to whichever peer is given the index next.
func TestGracefulRestartEVPN_LearnedMACsGoWithTheirPeer(t *testing.T) {
	dp := earlierEVPNRun(t)
	idxPE2, idxPE3 := peerOf(t, dp, macA), peerOf(t, dp, macC)
	const learnedPE2, learnedPE3 = "aa:bb:cc:00:00:f2", "aa:bb:cc:00:00:f3"
	dp.fdb[fdbKey{100, learnedPE2}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: idxPE2, BdId: 100}
	dp.fdb[fdbKey{100, learnedPE3}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: idxPE3, BdId: 100}
	const learnedNowhere = "aa:bb:cc:00:00:ff"
	dp.fdb[fdbKey{100, learnedNowhere}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: bpf.UnicastPeerRange.End() - 1, BdId: 100}
	a := runOn(t, dp, WithGracefulRestart())
	if dp.fdb[fdbKey{100, learnedPE2}] == nil || dp.fdb[fdbKey{100, learnedPE3}] == nil {
		t.Fatal("a learned MAC behind a kept peer went at the start")
	}
	if dp.fdb[fdbKey{100, learnedNowhere}] != nil {
		t.Error("a MAC learned behind a peer that is gone is left after the start")
	}

	// PE2's routes come again; PE3's do not.
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})))
	a.Apply(evpnEvent(rt2From("65000:100:2", macB, sidPE2, "fd00::2", [10]byte{})))
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if dp.fdb[fdbKey{100, learnedPE3}] != nil {
		t.Error("the MAC learned behind PE3's peer is left after the sweep removed the peer")
	}
	if dp.fdb[fdbKey{100, learnedPE2}] == nil {
		t.Fatal("the sweep removed a MAC learned behind a peer that stays")
	}

	// PE2 withdraws both: its peer goes, and the MAC learned behind it. The
	// bridge FDB is asked for again: the MAC may be on a local port by now.
	asked := 0
	a.SetEarlierFDBRemoved(func() { asked++ })
	a.Apply(withdrawn(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{}))))
	a.Apply(withdrawn(evpnEvent(rt2From("65000:100:2", macB, sidPE2, "fd00::2", [10]byte{}))))
	if asked != 1 {
		t.Errorf("removing the MAC learned behind PE2's peer asked for the bridge FDB %d times, want once", asked)
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, idxPE2}]; ok {
		t.Fatal("PE2's peer is left after its last route was withdrawn")
	}
	if dp.fdb[fdbKey{100, learnedPE2}] != nil {
		t.Error("the MAC learned behind PE2's peer is left after the peer was removed")
	}
}

// A MAC learned behind a peer that a local observation turns local between
// the listing and the removal (the host moved here) keeps its local entry
// when the peer goes.
func TestEVPNLearnedMACThatTurnedLocalStaysWhenItsPeerGoes(t *testing.T) {
	dp := newEVPNRestartDP()
	a := runOn(t, dp)
	r := rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})
	a.Apply(evpnEvent(r))
	const learned = "aa:bb:cc:00:00:f2"
	dp.fdb[fdbKey{100, learned}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: peerOf(t, dp, macA), BdId: 100}
	local := bpf.FdbEntry{Oif: 7, BdId: 100, LastSeen: 1}
	dp.afterListFdb = func() { dp.fdb[fdbKey{100, learned}] = &local }
	a.Apply(withdrawn(evpnEvent(r)))
	if e := dp.fdb[fdbKey{100, learned}]; e == nil || *e != local {
		t.Fatalf("entry after the peer went = %+v, want the local one", e)
	}
}

// A peer whose index is handed out again in the same event takes none of
// the MACs learned behind it along: they go with the peer, before the index
// is allocated again.
func TestEVPNLearnedMACsGoBeforeTheIndexIsReused(t *testing.T) {
	dp := newEVPNRestartDP()
	a := runOn(t, dp)
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})))
	idx := peerOf(t, dp, macA)
	// Every other unicast index of the bridge domain is taken.
	for i := bpf.UnicastPeerRange.Base; i < bpf.UnicastPeerRange.End(); i++ {
		if _, ok := dp.bdPeers[bdPeerKey{100, i}]; !ok {
			dp.bdPeers[bdPeerKey{100, i}] = &bpf.HeadendEntry{Flags: bpf.HeadendFlagFloodExclude, BdId: 100}
			dp.bdPeerOwners[bpf.BdPeerKey{BdId: 100, Index: i}] = bpf.OwnerRPC
		}
	}
	const learned = "aa:bb:cc:00:00:f2"
	dp.fdb[fdbKey{100, learned}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: idx, BdId: 100}

	// The same route now names PE3: its peer can only take PE2's index.
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE3, "fd00::3", [10]byte{})))
	want := netip.MustParseAddr(sidPE3).As16()
	if e := dp.bdPeers[bdPeerKey{100, peerOf(t, dp, macA)}]; peerOf(t, dp, macA) != idx || e == nil || e.Segments[0] != want {
		t.Fatalf("A points at peer %d (%+v), want PE3's peer at the freed index %d", peerOf(t, dp, macA), e, idx)
	}
	if dp.fdb[fdbKey{100, learned}] != nil {
		t.Error("the MAC learned behind PE2's peer points at PE3's peer now")
	}
	if dp.reusedUnderLearned != 0 {
		t.Error("the index was taken while the MAC learned behind PE2's peer still pointed at it")
	}
}

// While the MACs learned behind a removed peer cannot be removed, the
// applier takes no free index: it could be the one they point at. The
// tracked pass removes them and then writes the route that waited.
func TestEVPNNoFreeIndexWhileLearnedMACsAreOwed(t *testing.T) {
	dp := newEVPNRestartDP()
	a := runOn(t, dp)
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})))
	idx := peerOf(t, dp, macA)
	// Every other unicast index is taken, so PE3's peer can only take PE2's.
	for i := bpf.UnicastPeerRange.Base; i < bpf.UnicastPeerRange.End(); i++ {
		if _, ok := dp.bdPeers[bdPeerKey{100, i}]; !ok {
			dp.bdPeers[bdPeerKey{100, i}] = &bpf.HeadendEntry{Flags: bpf.HeadendFlagFloodExclude, BdId: 100}
			dp.bdPeerOwners[bpf.BdPeerKey{BdId: 100, Index: i}] = bpf.OwnerRPC
		}
	}
	const learned = "aa:bb:cc:00:00:f2"
	dp.fdb[fdbKey{100, learned}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: idx, BdId: 100}

	dp.listFdbErr = errors.New("fdb not listed")
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE3, "fd00::3", [10]byte{})))
	if _, ok := dp.bdPeers[bdPeerKey{100, idx}]; ok {
		t.Fatalf("index %d holds a peer while the MAC learned behind PE2's peer points at it", idx)
	}
	if dp.reusedUnderLearned != 0 || dp.fdb[fdbKey{100, learned}] == nil {
		t.Fatalf("reused under a learned MAC %d times, learned MAC %+v; want none and the MAC still there",
			dp.reusedUnderLearned, dp.fdb[fdbKey{100, learned}])
	}

	dp.listFdbErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	want := netip.MustParseAddr(sidPE3).As16()
	if e := dp.bdPeers[bdPeerKey{100, peerOf(t, dp, macA)}]; e == nil || e.Segments[0] != want {
		t.Fatalf("A points at %+v after the retry, want PE3's peer", e)
	}
	if dp.fdb[fdbKey{100, learned}] != nil || dp.reusedUnderLearned != 0 {
		t.Errorf("learned MAC %+v, reused under a learned MAC %d times; want it gone before the index was taken",
			dp.fdb[fdbKey{100, learned}], dp.reusedUnderLearned)
	}
}

type learnedWalkCounter struct {
	*evpnRestartDP
	ownerLists, candidates int
	fail                   bool
}

func (d *learnedWalkCounter) ListFdbOwners() (map[bpf.FdbKey]bpf.OwnerTag, error) {
	d.ownerLists++
	return d.evpnRestartDP.ListFdbOwners()
}

func (d *learnedWalkCounter) DeleteLearnedRemoteFdb(bd uint16, mac net.HardwareAddr, peer uint16) (bool, error) {
	d.candidates++
	if d.fail {
		return false, errors.New("owner lookup failed")
	}
	return d.evpnRestartDP.DeleteLearnedRemoteFdb(bd, mac, peer)
}

func TestEVPNLastMACChecksOnlyLearnedCandidates(t *testing.T) {
	dp := &learnedWalkCounter{evpnRestartDP: newEVPNRestartDP()}
	a := runOn(t, dp.evpnRestartDP)
	a.fdbBd = dp
	r := evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{}))
	a.Apply(r)
	idx := peerOf(t, dp.evpnRestartDP, macA)
	for bd := uint16(101); bd < 201; bd++ {
		dp.fdb[fdbKey{bd, macA}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: idx, BdId: bd}
		dp.fdbOwners[fdbKeyOf(bd, macA)] = bpf.OwnerRPC
	}
	a.Apply(withdrawn(r))
	if dp.ownerLists != 0 || dp.candidates != 0 {
		t.Fatalf("no candidates, got %d owner walks and %d checks", dp.ownerLists, dp.candidates)
	}

	a.Apply(r)
	idx = peerOf(t, dp.evpnRestartDP, macA)
	k := fdbKey{100, macB}
	dp.fdb[k] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: idx, BdId: 100}
	dp.fail = true
	a.Apply(withdrawn(r))
	if _, held := a.evpn.learnedBehind[bpf.BdPeerKey{BdId: 100, Index: idx}]; !held {
		t.Fatal("failed ownership check released the peer index")
	}
	// An owner takes the entry after the retry lists it.
	dp.fail = false
	dp.afterListFdb = func() { dp.fdbOwners[fdbKeyOf(100, macB)] = bpf.OwnerRPC }
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if dp.fdb[k] == nil || len(a.evpn.learnedBehind) != 0 || dp.candidates != 2 || dp.ownerLists != 0 {
		t.Fatalf("entry %v, holds %v, checks %d, owner walks %d", dp.fdb[k], a.evpn.learnedBehind, dp.candidates, dp.ownerLists)
	}
}

// A writer without a conditional delete still needs the ownership snapshot.
func TestEVPNLearnedCleanupWithBasicWriter(t *testing.T) {
	dp := newESSweepDP()
	a, _ := evpnApplier(t)
	a.fdbBd = dp
	for _, mac := range []string{macA, macB} {
		dp.fdb[fdbKeyOf(100, mac)] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: 1, BdId: 100}
	}
	dp.fdbOwners[fdbKeyOf(100, macA)] = bpf.OwnerRPC
	a.noteLearnedBehind(100, 1)
	dp.listFdbOwnersErr = errors.New("owner listing failed")
	if a.removeLearnedBehind() || len(a.evpn.learnedBehind) != 1 || len(dp.fdb) != 2 {
		t.Fatal("failed listing must retain the hold and both entries")
	}
	dp.listFdbOwnersErr = nil
	if !a.removeLearnedBehind() || len(dp.fdb) != 1 || dp.fdb[fdbKeyOf(100, macA)] == nil {
		t.Fatal("cleanup must keep only the owned entry")
	}
}
