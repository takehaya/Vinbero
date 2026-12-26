package apply

import (
	"errors"
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// peerWriteCounter counts the writes of a bd_peer at an index it names
// (CreateBdPeerOwned) and the walks of the whole FDB (ListFdb). When
// breakNext is set, the next such write fails and takes the slot's entries
// with it, as a write whose rollback also failed may.
type peerWriteCounter struct {
	*fakeHeadend
	rewrites  int
	fdbWalks  int
	breakNext bool
	listErr   error // ListFdb fails with it while set
}

func (c *peerWriteCounter) CreateBdPeerOwned(bdID, index uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) error {
	c.rewrites++
	if c.breakNext {
		c.breakNext = false
		_, _ = c.DeleteBdPeer(bdID, index)
		return errors.New("injected bd_peer write failure, rollback failed")
	}
	return c.fakeHeadend.CreateBdPeerOwned(bdID, index, e, esi, remoteSrc, writeReverse, owner)
}

func (c *peerWriteCounter) ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error) {
	c.fdbWalks++
	if c.listErr != nil {
		return nil, c.listErr
	}
	return c.fakeHeadend.ListFdb()
}

func peerWriteApplier(t *testing.T) (*Applier, *peerWriteCounter) {
	t.Helper()
	a, fh := evpnApplier(t)
	dp := &peerWriteCounter{fakeHeadend: fh}
	a.fdbBd = dp
	return a, dp
}

// The RT2s behind one PE that change nothing about its bd_peer do not write
// it again: each write takes a dozen map operations.
func TestEVPNRT2sBehindOnePEDoNotRewriteItsPeer(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const macs = 100
	for i := range macs {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(fmt.Sprintf("aa:bb:cc:00:00:%02x", i), "fd00:2:2:d2::")})
	}
	if len(dp.fdb) != macs || len(dp.bdPeers) != 1 {
		t.Fatalf("%d MACs over %d peers installed, want %d over 1", len(dp.fdb), len(dp.bdPeers), macs)
	}
	if dp.rewrites != 0 {
		t.Errorf("%d RT2s behind one PE rewrote its unchanged bd_peer %d times, want 0", macs, dp.rewrites)
	}
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:d2::"}]
	if st == nil || st.refs != macs {
		t.Fatalf("peer state = %+v, want %d references", st, macs)
	}
	if len(dp.reverse) != 1 {
		t.Errorf("reverse entries = %v, want the PE's one", dp.reverse)
	}
}

// An RT2 that changes what the peer carries (here the ESI of its side and
// reverse entries) still writes it.
func TestEVPNRT2WithANewESIRewritesThePeer(t *testing.T) {
	a, dp := peerWriteApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	r := rt2("aa:bb:cc:00:00:02", "fd00:2:2:d2::")
	r.ESI = [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	if dp.rewrites == 0 {
		t.Fatal("an RT2 with a new ESI did not write the peer")
	}
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:d2::"}]
	if got := dp.bdPeerESI[bdPeerKey{100, st.index}]; got != r.ESI {
		t.Errorf("peer ESI = %x, want %x", got, r.ESI)
	}
}

// A write of a peer that failed leaves it unsure: the next RT2 behind it
// writes it again even though it asks for what the peer was last written
// with, so a slot the failed write emptied is filled again. The PE uses two
// SIDs, and the reverse entry they share is held by the other peer, so the
// settlement of that entry does not write this one.
func TestEVPNPeerAFailedWriteEmptiedIsWrittenByTheNextRT2(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const sid1, sid2 = "fd00:2:2:d1::", "fd00:2:2:d2::"
	esiX := [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	esiY := [bpf.ESILen]byte{0, 2, 2, 3, 4, 5, 6, 7, 8, 9}
	with := func(r *bgp.EVPNRoute, esi [bpf.ESILen]byte) *bgp.EVPNRoute { r.ESI = esi; return r }
	install := func(r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}) }

	install(rt2("aa:bb:cc:00:00:01", sid2)) // the lower index
	install(rt2("aa:bb:cc:00:00:02", sid1))
	install(with(rt2("aa:bb:cc:00:00:03", sid2), esiY)) // the reverse entry goes to sid2's peer
	p1 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid1}]
	p2 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid2}]
	if p1 == nil || p2 == nil || p2.index >= p1.index || p1.esi != esiY {
		t.Fatalf("setup: peers %+v and %+v, want sid2's at the lower index and both with ESI Y", p1, p2)
	}
	key := bdPeerKey{100, p1.index}

	// An RT2 with a lower ESI needs a write of sid1's peer, and that write
	// fails and empties its slot.
	lower := with(rt2("aa:bb:cc:00:00:04", sid1), esiX)
	dp.breakNext = true
	install(lower)
	if _, ok := dp.bdPeers[key]; ok {
		t.Fatal("the injected failure left the slot filled")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: lower})

	// The next RT2 asks for what the peer was last written with.
	install(rt2("aa:bb:cc:00:00:05", sid1))
	if _, ok := dp.bdPeers[key]; !ok {
		t.Errorf("after a failed write emptied bd_peer %d, the next RT2 behind it did not write it again", p1.index)
	}
}

// Removing a flood peer does not walk the FDB: no reverse entry points at
// one, so the data plane learned no MAC behind it.
func TestEVPNFloodPeerRemovalDoesNotWalkTheFDB(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const pes = 16
	route := func(i int) *bgp.EVPNRoute {
		r := rt3(fmt.Sprintf("fd00:2:%x:24::", i+1))
		r.RD = fmt.Sprintf("65000:%d", 1000+i)
		return r
	}
	for i := range pes {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: route(i)})
	}
	if len(dp.bdPeers) != pes {
		t.Fatalf("%d flood peers installed, want %d", len(dp.bdPeers), pes)
	}
	dp.fdbWalks = 0
	for i := range pes {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: route(i)})
	}
	if len(dp.bdPeers) != 0 {
		t.Fatalf("%d flood peers left", len(dp.bdPeers))
	}
	if dp.fdbWalks != 0 {
		t.Errorf("removing %d flood peers walked the FDB %d times, want 0", pes, dp.fdbWalks)
	}
}

// The unicast peers one event removes share one walk of the FDB, and the
// MACs the data plane learned behind each of them go.
func TestEVPNUnicastPeersOneEventRemovesShareOneWalk(t *testing.T) {
	a, dp := peerWriteApplier(t)
	esi := [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	sids := []string{"fd00:2:2:d1::", "fd00:2:2:d2::"}
	for i, sid := range sids {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2FromES(fmt.Sprintf("aa:bb:cc:00:00:%02x", i), sid, "fd00::2", esi)})
	}
	learned := make([]fdbKey, len(sids))
	for i, sid := range sids {
		st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid}]
		if st == nil {
			t.Fatalf("no peer for %s", sid)
		}
		learned[i] = fdbKey{100, fmt.Sprintf("aa:bb:cc:00:01:%02x", i)}
		dp.fdb[learned[i]] = &bpf.FdbEntry{BdId: 100, IsRemote: 1, PeerIndex: st.index}
	}
	dp.fdbWalks = 0
	a.Apply(perESWithdraw("fd00::2", esi))
	if len(dp.bdPeers) != 0 {
		t.Fatalf("the per-ES withdraw left %d peers", len(dp.bdPeers))
	}
	for _, k := range learned {
		if _, ok := dp.fdb[k]; ok {
			t.Errorf("learned MAC %s behind a removed peer is still there", k.mac)
		}
	}
	if dp.fdbWalks != 1 {
		t.Errorf("removing %d unicast peers in one event walked the FDB %d times, want 1", len(sids), dp.fdbWalks)
	}
	if a.evpn.learnedLater || a.evpn.learnedNoted {
		t.Error("the event left the removals put off for the next caller")
	}
}

// A removal of learned MACs still owed from an earlier event (the FDB could
// not be read) does not make every later event read the FDB: only an event
// that removed a peer itself does, and the tracked pass.
func TestEVPNOwedLearnedRemovalDoesNotWalkPerEvent(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const gone, stays = "fd00:2:2:d1::", "fd00:3:3:d1::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", gone)})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:02", stays)})
	idx := a.evpn.peers[evpnPeerKey{bdID: 100, sid: gone}].index
	dp.fdb[fdbKey{100, "aa:bb:cc:00:01:01"}] = &bpf.FdbEntry{BdId: 100, IsRemote: 1, PeerIndex: idx}
	dp.listErr = errors.New("injected FDB listing failure")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", gone)})
	if len(a.evpn.learnedBehind) == 0 {
		t.Fatal("the failed removal of the learned MAC is not owed")
	}

	dp.fdbWalks = 0
	for i := range 20 {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(fmt.Sprintf("aa:bb:cc:00:02:%02x", i), stays)})
	}
	if dp.fdbWalks != 0 {
		t.Errorf("20 RT2s behind a PE whose peer is written read the FDB %d times, want 0", dp.fdbWalks)
	}
	dp.listErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if _, ok := dp.fdb[fdbKey{100, "aa:bb:cc:00:01:01"}]; ok || len(a.evpn.learnedBehind) != 0 {
		t.Error("the tracked pass did not remove the learned MAC still owed")
	}
}

// The unicast peers the tracked pass removes share one walk of the FDB too,
// and the MACs the data plane learned behind each of them go.
func TestEVPNUnicastPeersTheTrackedPassRemovesShareOneWalk(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const pes = 8
	route := func(i int) *bgp.EVPNRoute {
		return rt2(fmt.Sprintf("aa:bb:cc:00:00:%02x", i), fmt.Sprintf("fd00:2:%x:d1::", i+1))
	}
	learned := make([]fdbKey, pes)
	for i := range pes {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: route(i)})
		st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: fmt.Sprintf("fd00:2:%x:d1::", i+1)}]
		if st == nil {
			t.Fatalf("no peer for PE %d", i)
		}
		learned[i] = fdbKey{100, fmt.Sprintf("aa:bb:cc:00:01:%02x", i)}
		dp.fdb[learned[i]] = &bpf.FdbEntry{BdId: 100, IsRemote: 1, PeerIndex: st.index}
	}
	dp.bdPeerDelErr = errors.New("injected bd_peer delete failure")
	for i := range pes {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: route(i)})
	}
	if len(dp.bdPeers) != pes {
		t.Fatalf("%d peers left after the failed removals, want %d", len(dp.bdPeers), pes)
	}
	dp.bdPeerDelErr = nil
	dp.fdbWalks = 0
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if len(dp.bdPeers) != 0 {
		t.Fatalf("the tracked pass left %d peers", len(dp.bdPeers))
	}
	for _, k := range learned {
		if _, ok := dp.fdb[k]; ok {
			t.Errorf("learned MAC %s behind a removed peer is still there", k.mac)
		}
	}
	if dp.fdbWalks != 1 {
		t.Errorf("the tracked pass removing %d unicast peers walked the FDB %d times, want 1", pes, dp.fdbWalks)
	}
	if a.evpn.learnedLater || a.evpn.learnedNoted {
		t.Error("the tracked pass left the removals put off for the next caller")
	}
}

// Fail the listing after the peer has gone, while another writer can
// allocate from the same range.
type failedPeerWalk struct {
	*bpf.MapOperations
	fail       bool
	beforeList func()
}

func (d *failedPeerWalk) ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error) {
	if d.beforeList != nil {
		d.beforeList()
		d.beforeList = nil
	}
	if d.fail {
		return nil, errors.New("injected FDB listing failure")
	}
	return d.MapOperations.ListFdb()
}

func TestEVPNPeerSlotWaitsForLearnedMACs(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("loading BPF maps requires privileges: %v", err)
	}
	defer objs.Close()
	a, _ := evpnApplier(t)
	d := &failedPeerWalk{MapOperations: bpf.NewMapOperations(objs)}
	a.fdbBd = d
	r := rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")
	r.RemoteSrc = "fd00:2:2::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	st := a.evpn.peers[evpnPeerKey{100, r.SRv6SID}]
	if st == nil {
		t.Fatal("RT2 peer not installed")
	}
	k := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 2}}
	v := bpf.FdbEntry{BdId: 100, IsRemote: 1, PeerIndex: st.index}
	if err := objs.FdbMap.Put(&k, &v); err != nil {
		t.Fatal(err)
	}
	owner := bpf.OwnerPluginBundle("other")
	peer := &bpf.HeadendEntry{BdId: 100, Flags: bpf.HeadendFlagFloodExclude, NumSegments: 1}
	peer.Segments[0] = [16]byte{0xfd, 15: 9}
	create := func() (uint16, error) {
		return d.CreateBdPeerAtFreeIndexOwned(100, peer, [10]byte{}, [16]byte{}, false, owner)
	}
	// Fill the range, then make BGP wait for the freed hook.
	for i := 1; i < bpf.MaxUnicastPeersPerBd; i++ {
		if _, err := create(); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	d.SetBdPeerFreedHook(func() { calls++ })
	if _, err := create(); !errors.Is(err, bpf.ErrBdPeerRangeFull) {
		t.Fatalf("full range: %v", err)
	}
	d.fail = true
	d.beforeList = func() {
		if idx, err := create(); !errors.Is(err, bpf.ErrBdPeerRangeFull) || calls != 0 {
			t.Fatalf("during cleanup, plugin got index %d, err %v, freed notices %d", idx, err, calls)
		}
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r, IsWithdraw: true})
	if d.beforeList != nil {
		t.Fatal("withdrawal did not walk the FDB")
	}
	if _, err := d.GetBdPeer(100, st.index); err == nil {
		t.Fatal("withdrawal left its peer installed")
	}
	if idx, err := create(); !errors.Is(err, bpf.ErrBdPeerRangeFull) || calls != 0 {
		t.Fatalf("before cleanup, plugin got index %d, err %v, freed notices %d", idx, err, calls)
	}
	if err := d.CreateBdPeerOwned(100, st.index, peer, [10]byte{}, [16]byte{}, false, owner); !errors.Is(err, bpf.ErrBdPeerRangeFull) {
		t.Fatalf("named write to held index: %v", err)
	}
	if err := a.ReconcileTracked(); err == nil || calls != 0 {
		t.Fatalf("failed retry: %v, freed notices %d", err, calls)
	}
	d.fail = false
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if entries, err := d.ListFdb(); err != nil || len(entries) != 0 {
		t.Fatalf("after retry: FDB %v, err %v", entries, err)
	}
	if idx, err := create(); err != nil || idx != st.index || calls != 1 {
		t.Fatalf("after cleanup, plugin got index %d, err %v, freed notices %d", idx, err, calls)
	}
}

// A segment still covers the MACs of departed PEs until the last per-EVI
// route goes. Retry a failed teardown with all their peers still installed.
func TestEVPNRetriedSegmentTeardownSharesOneFDBWalk(t *testing.T) {
	a, dp := peerWriteApplier(t)
	keep := segPE{3}
	a.Apply(evpnFrom(evpnPeerA, keep.perES()))
	a.Apply(evpnFrom(evpnPeerA, keep.perEVI()))
	for i := 4; i < 12; i++ {
		pe := segPE{i}
		a.Apply(evpnFrom(evpnPeerA, pe.perES()))
		a.Apply(evpnFrom(evpnPeerA, pe.host(pe.rd(), fmt.Sprintf("aa:bb:cc:00:00:%02x", i))))
		a.Apply(evpnWithdrawFrom(evpnPeerA, pe.perES()))
	}
	dp.fdbDelErr = errors.New("busy")
	a.Apply(evpnWithdrawFrom(evpnPeerA, keep.perEVI()))
	if len(a.evpn.peers) != 8 || len(a.evpn.esPending) != 1 {
		t.Fatalf("setup peers=%d pending=%d", len(a.evpn.peers), len(a.evpn.esPending))
	}
	dp.fdbDelErr = nil
	dp.fdbWalks = 0
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if len(dp.bdPeers) != 0 || len(dp.fdb) != 0 {
		t.Fatal("state remains")
	}
	if dp.fdbWalks != 1 {
		t.Errorf("retry of segment teardown removed 8 unicast peers and walked the FDB %d times, want 1", dp.fdbWalks)
	}
}
