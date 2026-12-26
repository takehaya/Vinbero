package apply

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// evpnRestartDP is evpnGRFake with two things the real maps do: a write by
// another owner is refused, and the owner tables can fail to list. The
// tables survive from one applier to the next as the pinned maps survive a
// restart.
type evpnRestartDP struct {
	*evpnGRFake
	// listFdbOwnersErr fails ListFdbOwners when set, listPeerOwnersErr
	// ListBdPeerOwners, listFdbErr ListFdb, listGroupsErr ListEcmpGroups.
	listFdbOwnersErr, listPeerOwnersErr, listFdbErr, listGroupsErr error
	// afterListFdb, when set, runs after each ListFdb, as a learner that
	// writes between a listing and what the applier does with it.
	afterListFdb func()
	// reusedUnderLearned counts the peers created at a free index that a
	// learned MAC (remote, no owner, not static) pointed at just then.
	reusedUnderLearned int
}

func newEVPNRestartDP() *evpnRestartDP {
	return &evpnRestartDP{evpnGRFake: newEVPNGRFake()}
}

func (d *evpnRestartDP) CreateFdbOwned(bdID uint16, mac net.HardwareAddr, e *bpf.FdbEntry, owner bpf.OwnerTag) error {
	if cur, held := d.fdbOwners[fdbKeyOf(bdID, mac.String())]; held && cur != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	return d.evpnGRFake.CreateFdbOwned(bdID, mac, e, owner)
}

func (d *evpnRestartDP) CreateBdPeerOwned(bdID, index uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) error {
	if cur, held := d.bdPeerOwners[bpf.BdPeerKey{BdId: bdID, Index: index}]; held && cur != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	return d.evpnGRFake.CreateBdPeerOwned(bdID, index, e, esi, remoteSrc, writeReverse, owner)
}

func (d *evpnRestartDP) ListEcmpGroups() (map[uint32]*bpf.EcmpGroupInfo, error) {
	if d.listGroupsErr != nil {
		return nil, d.listGroupsErr
	}
	return d.evpnGRFake.ListEcmpGroups()
}

func (d *evpnRestartDP) ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error) {
	if d.listFdbErr != nil {
		return nil, d.listFdbErr
	}
	fdbs, err := d.evpnGRFake.ListFdb()
	if d.afterListFdb != nil {
		d.afterListFdb()
	}
	return fdbs, err
}

// DeleteLearnedRemoteFdb deletes the entry only if it is still the unowned
// learned remote entry behind peerIndex, as the map operations do.
func (d *evpnRestartDP) DeleteLearnedRemoteFdb(bdID uint16, mac net.HardwareAddr, peerIndex uint16) (bool, error) {
	k := fdbKeyOf(bdID, mac.String())
	e := d.fdb[fdbKey{bdID, mac.String()}]
	if _, owned := d.fdbOwners[k]; owned || e == nil || e.IsRemote == 0 || e.IsStatic != 0 || e.PeerIndex != peerIndex {
		return false, nil
	}
	return true, d.DeleteFdb(bdID, mac)
}

func (d *evpnRestartDP) CreateBdPeerAtFreeIndexOwned(bdID uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) (uint16, error) {
	idx, err := d.evpnGRFake.CreateBdPeerAtFreeIndexOwned(bdID, e, esi, remoteSrc, writeReverse, owner)
	if err != nil {
		return idx, err
	}
	fdbs, _ := d.evpnGRFake.ListFdb()
	for k, fe := range fdbs {
		_, owned := d.fdbOwners[k]
		if k.BdId == bdID && fe.PeerIndex == idx && fe.IsRemote != 0 && fe.IsStatic == 0 && !owned {
			d.reusedUnderLearned++
		}
	}
	return idx, nil
}

func (d *evpnRestartDP) ListFdbOwners() (map[bpf.FdbKey]bpf.OwnerTag, error) {
	if d.listFdbOwnersErr != nil {
		return nil, d.listFdbOwnersErr
	}
	return d.evpnGRFake.ListFdbOwners()
}

func (d *evpnRestartDP) ListBdPeerOwners() (map[bpf.BdPeerKey]bpf.OwnerTag, error) {
	if d.listPeerOwnersErr != nil {
		return nil, d.listPeerOwnersErr
	}
	return d.evpnGRFake.ListBdPeerOwners()
}

// runOn starts an applier of asn 65000 over dp, importing 65000:100 into
// bridge domain 100: one run of the daemon over the maps dp models.
func runOn(t *testing.T, dp *evpnRestartDP, opts ...Option) *Applier {
	t.Helper()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	return NewApplier(dp, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), opts...)
}

func evpnEvent(r *bgp.EVPNRoute) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}
}

func imetOf(rd, sid string) *bgp.EVPNRoute {
	r := rt3(sid)
	r.RD = rd
	return r
}

const (
	macA, macB, macC = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03"
	sidPE2, sidPE3   = "fd00:2:2:d2::", "fd00:3:3:d2::"
	imetPE2, imetPE3 = "fd00:2:2:24::", "fd00:3:3:24::"
)

// earlierEVPNRun leaves what a run's applier wrote for two PEs: MACs A and
// B behind PE2, MAC C behind PE3, and a flood peer for each.
func earlierEVPNRun(t *testing.T) *evpnRestartDP {
	t.Helper()
	dp := newEVPNRestartDP()
	a := runOn(t, dp)
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})))
	a.Apply(evpnEvent(rt2From("65000:100:2", macB, sidPE2, "fd00::2", [10]byte{})))
	a.Apply(evpnEvent(rt2From("65000:100:3", macC, sidPE3, "fd00::3", [10]byte{})))
	a.Apply(evpnEvent(imetOf("65000:100:2", imetPE2)))
	a.Apply(evpnEvent(imetOf("65000:100:3", imetPE3)))
	if len(dp.fdb) != 3 || len(dp.bdPeers) != 4 {
		t.Fatalf("earlier run wrote %d FDB entries and %d peers, want 3 and 4", len(dp.fdb), len(dp.bdPeers))
	}
	return dp
}

func peerOf(t *testing.T, dp *evpnRestartDP, mac string) uint16 {
	t.Helper()
	e := dp.fdb[fdbKey{100, mac}]
	if e == nil {
		t.Fatalf("no FDB entry for %s; fdb=%v", mac, dp.fdb)
	}
	return e.PeerIndex
}

func peersAt(dp *evpnRestartDP) map[uint16][bpf.IPv6AddrLen]byte {
	out := map[uint16][bpf.IPv6AddrLen]byte{}
	for k, e := range dp.bdPeers {
		out[k.index] = e.Segments[0]
	}
	return out
}

// Under graceful restart the earlier run's FDB entries and peers stay at
// construction and while routes arrive. A route delivered again writes its
// FDB entry in place and its peer at the index the earlier run gave it; a
// MAC that moved is written at the peer of its new PE. The sweep removes
// only what no route named, an FDB entry before its peer.
func TestGracefulRestartEVPN_KeepsEarlierRunUntilSweep(t *testing.T) {
	dp := earlierEVPNRun(t)
	before := peersAt(dp)
	idxPE2, idxPE3 := peerOf(t, dp, macA), peerOf(t, dp, macC)

	a := runOn(t, dp, WithGracefulRestart())
	if len(dp.fdb) != 3 || len(dp.bdPeers) != 4 || dp.fdbDeletes != 0 {
		t.Fatalf("construction left %d FDB entries and %d peers, want the earlier run's 3 and 4", len(dp.fdb), len(dp.bdPeers))
	}

	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})))
	// B moved to PE3 while the daemon was down.
	a.Apply(evpnEvent(rt2From("65000:100:3", macB, sidPE3, "fd00::3", [10]byte{})))
	a.Apply(evpnEvent(imetOf("65000:100:2", imetPE2)))
	if got := peersAt(dp); len(got) != 4 {
		t.Fatalf("delivered routes changed the peers to %v, want the earlier run's %v", got, before)
	}
	for idx, sid := range peersAt(dp) {
		if before[idx] != sid {
			t.Errorf("peer %d now leads to %x, the earlier run's led to %x", idx, sid, before[idx])
		}
	}
	if got := peerOf(t, dp, macA); got != idxPE2 {
		t.Errorf("A points at peer %d, want the earlier run's %d", got, idxPE2)
	}
	if got := peerOf(t, dp, macB); got != idxPE3 {
		t.Errorf("moved B points at peer %d, want PE3's %d", got, idxPE3)
	}
	if dp.fdb[fdbKey{100, macC}] == nil {
		t.Fatal("C, not delivered yet, was removed before the sweep")
	}

	got, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got.EVPNFDB != 1 || got.EVPNPeers != 1 || got.EVPNGroups != 0 || got.Failed != 0 {
		t.Errorf("sweep = %+v, want C and PE3's flood peer removed", got)
	}
	if dp.fdb[fdbKey{100, macC}] != nil {
		t.Error("the sweep left C, which no route named")
	}
	after := peersAt(dp)
	if len(after) != 3 {
		t.Fatalf("peers after the sweep = %v, want PE2's two and PE3's unicast peer", after)
	}
	if _, ok := after[idxPE3]; !ok {
		t.Error("the sweep removed the peer the moved MAC points at")
	}
	if a.evpn.retained != nil {
		t.Errorf("retained state not dropped after a complete sweep: %+v", a.evpn.retained)
	}
	if again, err := a.SweepRetained(); err != nil || again != (RetainedSweep{}) {
		t.Errorf("second sweep = %+v, %v; want a no-op", again, err)
	}

	// The routes taken over are this run's: their withdrawal removes them.
	a.Apply(withdrawn(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{}))))
	if dp.fdb[fdbKey{100, macA}] != nil {
		t.Error("withdrawing a route taken over left its FDB entry")
	}
	if _, ok := peersAt(dp)[idxPE2]; ok {
		t.Error("withdrawing the last MAC behind a peer taken over left the peer")
	}
}

// Without graceful restart the earlier run's entries go at construction.
func TestGracefulRestartEVPN_DisabledSweepsAtBoot(t *testing.T) {
	dp := earlierEVPNRun(t)
	a := runOn(t, dp)
	if len(dp.fdb) != 0 || len(dp.bdPeers) != 0 {
		t.Fatalf("construction left %d FDB entries and %d peers, want none", len(dp.fdb), len(dp.bdPeers))
	}
	if a.evpn.retained != nil {
		t.Error("retained state recorded without graceful restart")
	}
}

// Entries of other owners are neither recorded nor swept, and a route for a
// MAC another owner holds does not change its owner.
func TestGracefulRestartEVPN_LeavesOtherOwners(t *testing.T) {
	dp := earlierEVPNRun(t)
	plugin := bpf.OwnerPluginBundle("evpn-imet")
	pluginPeer := &bpf.HeadendEntry{NumSegments: 1, Flags: bpf.HeadendFlagFloodExclude}
	pluginIdx, err := dp.CreateBdPeerAtFreeIndexOwned(100, pluginPeer, [bpf.ESILen]byte{}, [bpf.IPv6AddrLen]byte{}, false, plugin)
	if err != nil {
		t.Fatal(err)
	}
	pluginMAC, rpcMAC := "aa:bb:cc:00:00:0a", "aa:bb:cc:00:00:0b"
	for mac, owner := range map[string]bpf.OwnerTag{pluginMAC: plugin, rpcMAC: bpf.OwnerRPC} {
		hw, _ := net.ParseMAC(mac)
		if err := dp.CreateFdbOwned(100, hw, &bpf.FdbEntry{BdId: 100, IsRemote: 1, PeerIndex: pluginIdx}, owner); err != nil {
			t.Fatal(err)
		}
	}

	a := runOn(t, dp, WithGracefulRestart())
	a.Apply(evpnEvent(rt2From("65000:100:2", pluginMAC, sidPE2, "fd00::2", [10]byte{})))
	if got := dp.fdbOwners[fdbKeyOf(100, pluginMAC)]; got != plugin {
		t.Errorf("a route for the plugin's MAC changed its owner to %q", got)
	}
	if got := peerOf(t, dp, pluginMAC); got != pluginIdx {
		t.Errorf("a route for the plugin's MAC moved it to peer %d", got)
	}
	if _, err := a.SweepRetained(); err == nil {
		// The route for the plugin's MAC stays pending; the sweep itself
		// reports only what it could not remove.
		_ = err
	}
	for _, mac := range []string{pluginMAC, rpcMAC} {
		if dp.fdb[fdbKey{100, mac}] == nil {
			t.Errorf("the sweep removed %s, which another owner holds", mac)
		}
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, pluginIdx}]; !ok {
		t.Error("the sweep removed the plugin's peer")
	}
	for _, mac := range []string{macA, macB, macC} {
		if dp.fdb[fdbKey{100, mac}] != nil {
			t.Errorf("the sweep left %s, which no route named", mac)
		}
	}
}

// An RT2 whose write failed and waits for the tracked pass keeps the earlier
// run's FDB entry and its peer through the sweep; the pass writes it, and
// the entry is this run's.
func TestGracefulRestartEVPN_PendingWriteKeepsItsEntry(t *testing.T) {
	dp := earlierEVPNRun(t)
	idxPE3 := peerOf(t, dp, macC)
	a := runOn(t, dp, WithGracefulRestart())

	dp.fdbErr = errors.New("map busy")
	a.Apply(evpnEvent(rt2From("65000:100:3", macC, sidPE3, "fd00::3", [10]byte{})))
	dp.fdbErr = nil
	removedCalls := 0
	a.SetEarlierFDBRemoved(func() { removedCalls++ })
	got, _ := a.SweepRetained()
	if got.EVPNFDB != 2 || removedCalls != 1 {
		t.Errorf("sweep = %+v with %d removal reports, want A and B removed and one report", got, removedCalls)
	}
	if dp.fdb[fdbKey{100, macC}] == nil {
		t.Fatal("the sweep removed the entry of a route waiting for its retry")
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, idxPE3}]; !ok {
		t.Fatal("the sweep removed the peer the waiting entry points at")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if got := peerOf(t, dp, macC); got != idxPE3 {
		t.Errorf("C points at peer %d after the retry, want %d", got, idxPE3)
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, idxPE3}]; !ok {
		t.Error("the peer of the retried route is gone")
	}
	if a.evpn.retained != nil {
		t.Errorf("retained state left after the retry: %+v", a.evpn.retained)
	}
}

// An RT2 that names another PE than the earlier run's entry points at, and
// whose peer cannot be written, does not keep that entry through the sweep:
// the MAC moved, and the entry would hold the earlier peer, which may be
// what the write waits for. The tracked pass then installs the route.
func TestGracefulRestartEVPN_PendingMoveGivesUpItsEarlierEntry(t *testing.T) {
	dp := earlierEVPNRun(t)
	idxPE3 := peerOf(t, dp, macC)
	a := runOn(t, dp, WithGracefulRestart())
	const sidPE4 = "fd00:4:4:d2::"

	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})))
	a.Apply(evpnEvent(rt2From("65000:100:2", macB, sidPE2, "fd00::2", [10]byte{})))
	dp.bdPeerErr = errors.New("map full")
	a.Apply(evpnEvent(rt2From("65000:100:4", macC, sidPE4, "fd00::4", [10]byte{})))
	if got := peerOf(t, dp, macC); got != idxPE3 {
		t.Fatalf("C points at peer %d before the sweep, want the earlier run's %d", got, idxPE3)
	}
	got, _ := a.SweepRetained()
	if got.EVPNFDB != 1 || dp.fdb[fdbKey{100, macC}] != nil {
		t.Fatalf("sweep = %+v, C left = %v; want C's entry of the earlier run removed", got, dp.fdb[fdbKey{100, macC}] != nil)
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, idxPE3}]; ok {
		t.Fatal("the sweep left PE3's peer, which nothing points at")
	}
	dp.bdPeerErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	want := netip.MustParseAddr(sidPE4).As16()
	if e := dp.bdPeers[bdPeerKey{100, peerOf(t, dp, macC)}]; e == nil || e.Segments[0] != want {
		t.Errorf("C's peer after the retry is %+v, want PE4's", e)
	}
	if a.evpn.retained != nil {
		t.Errorf("retained state left after the retry: %+v", a.evpn.retained)
	}
}

// A start that cannot list the earlier run's FDB entries, or its peers,
// records none of its EVPN state: with no FDB entry known a peer would be
// removed under the entries that point at it, and with no peer known a
// segment group under the peer that carries it. The sweep then removes
// nothing of it.
func TestGracefulRestartEVPN_UnlistedStateRecordsNothing(t *testing.T) {
	for name, fail := range map[string]func(*evpnRestartDP, error){
		"FDB owners":  func(dp *evpnRestartDP, err error) { dp.listFdbOwnersErr = err },
		"peer owners": func(dp *evpnRestartDP, err error) { dp.listPeerOwnersErr = err },
	} {
		dp := earlierEVPNRun(t)
		fail(dp, errors.New("map busy"))
		a := runOn(t, dp, WithGracefulRestart())
		fail(dp, nil)
		if a.evpn.retained != nil {
			t.Fatalf("%s unlisted: retained = %+v, want nothing recorded", name, a.evpn.retained)
		}
		got, err := a.SweepRetained()
		if err != nil || got.EVPNFDB+got.EVPNPeers+got.EVPNGroups != 0 {
			t.Fatalf("%s unlisted: sweep = %+v, %v; want nothing of EVPN removed", name, got, err)
		}
		if len(dp.fdb) != 3 || len(dp.bdPeers) != 4 {
			t.Errorf("%s unlisted: %d FDB entries and %d peers left, want the earlier run's 3 and 4", name, len(dp.fdb), len(dp.bdPeers))
		}
	}
}

// A start that cannot read the earlier FDB entries records none of the
// earlier state, but a segment it forms still gets a group id of its own:
// the earlier segment's group is in the map, and its peer points at it.
func TestGracefulRestartEVPN_UnreadStateStillReservesGroupIDs(t *testing.T) {
	esi1 := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	esi2 := [10]byte{0, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	segment := func(a *Applier, esi [10]byte, mac string) {
		a.Apply(perESAD("fd00::2", esi, false))
		a.Apply(perESAD("fd00::3", esi, false))
		a.Apply(perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", esi))
		a.Apply(perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esi))
		a.Apply(evpnEvent(rt2From("65000:100:2", mac, sidPE2, "fd00::2", esi)))
	}
	dp := newEVPNRestartDP()
	segment(runOn(t, dp), esi1, macA)

	dp.listFdbOwnersErr, dp.listGroupsErr = errors.New("map busy"), errors.New("map busy")
	a := runOn(t, dp, WithGracefulRestart())
	dp.listFdbOwnersErr, dp.listGroupsErr = nil, nil
	segment(a, esi2, macC)

	groups := map[uint32]uint16{}
	for k, e := range dp.bdPeers {
		if k.bdID != 100 || !bpf.EsPeerRange.Contains(k.index) {
			continue
		}
		if other, dup := groups[e.GroupId]; dup {
			t.Fatalf("segment peers %d and %d share group %d: the new segment overwrote the earlier one's group", other, k.index, e.GroupId)
		}
		groups[e.GroupId] = k.index
	}
	if len(groups) != 2 {
		t.Fatalf("%d segment peers, want the earlier one and the new one", len(groups))
	}
}

// An RT2 that waits for its write and carries the ESI of a segment nothing
// forms again does not keep the entry that points at the earlier segment
// peer: its write would point at the peer of its own SID.
func TestGracefulRestartEVPN_PendingRouteDoesNotKeepADissolvedSegment(t *testing.T) {
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	dp := newEVPNRestartDP()
	first := runOn(t, dp)
	first.Apply(perESAD("fd00::2", esi, false))
	first.Apply(perESAD("fd00::3", esi, false))
	first.Apply(perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", esi))
	first.Apply(perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esi))
	first.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", esi)))
	esIdx, es := esPeerOf(t, dp.fakeHeadend)
	if got := peerOf(t, dp, macA); got != esIdx {
		t.Fatalf("earlier run: A points at %d, want the segment peer %d", got, esIdx)
	}

	// Only PE2 comes back, so the segment is not formed again.
	a := runOn(t, dp, WithGracefulRestart())
	a.Apply(perESAD("fd00::2", esi, false))
	dp.fdbErr = errors.New("map busy")
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", esi)))
	dp.fdbErr = nil
	// The sweep reports the route that still waits; what it removed is
	// checked below.
	_, _ = a.SweepRetained()
	if _, ok := dp.bdPeers[bdPeerKey{100, esIdx}]; ok {
		t.Fatal("the earlier segment peer is left after the sweep")
	}
	if _, ok := dp.ecmpGroups[es.GroupId]; ok {
		t.Fatal("the earlier segment group is left after the sweep")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	want := netip.MustParseAddr(sidPE2).As16()
	if e := dp.bdPeers[bdPeerKey{100, peerOf(t, dp, macA)}]; e == nil || e.Segments[0] != want || e.GroupId != bpf.EcmpGroupNone {
		t.Fatalf("A's peer after the retry: %+v, want PE2's own peer", e)
	}
}

// A sweep that runs before the capacity retry is installed still owes the
// replay, and hands it over when the retry is installed.
func TestGracefulRestartEVPN_ReplayOwedUntilTheRetryIsInstalled(t *testing.T) {
	dp := earlierEVPNRun(t)
	a := runOn(t, dp, WithGracefulRestart())
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	var replays [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { replays = append(replays, slices.Clone(f)) })
	if want := [][]bgp.Family{{bgp.FamilyEVPN}}; !reflect.DeepEqual(replays, want) {
		t.Fatalf("replays handed over when the retry was installed = %v, want %v", replays, want)
	}
	a.SetCapacityRetry(func(f []bgp.Family) { replays = append(replays, slices.Clone(f)) })
	if len(replays) != 1 {
		t.Errorf("the replay was asked for %d times, want once", len(replays))
	}
}

// A segment that finds every segment peer index of its bridge domain taken
// by the earlier run's segments is formed by the replay the sweep asks for.
func TestGracefulRestartEVPN_RefusedSegmentIsFormedAfterTheSweep(t *testing.T) {
	esiOf := func(i int) [10]byte { return [10]byte{0, 9, 9, 9, 9, 9, 9, 9, 9, byte(i)} }
	segment := func(a *Applier, i int) []bgp.RouteEvent {
		evs := []bgp.RouteEvent{
			perESAD("fd00::2", esiOf(i), false), perESAD("fd00::3", esiOf(i), false),
			perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", esiOf(i)),
			perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esiOf(i)),
		}
		for _, ev := range evs {
			a.Apply(ev)
		}
		return evs
	}
	esPeers := func(dp *evpnRestartDP) int {
		n := 0
		for k := range dp.bdPeers {
			if k.bdID == 100 && bpf.EsPeerRange.Contains(k.index) {
				n++
			}
		}
		return n
	}
	dp := newEVPNRestartDP()
	first := runOn(t, dp)
	for i := 0; i < bpf.MaxEsPeersPerBd; i++ {
		segment(first, i)
	}
	if got := esPeers(dp); got != bpf.MaxEsPeersPerBd {
		t.Fatalf("earlier run formed %d segments, want %d", got, bpf.MaxEsPeersPerBd)
	}

	a := runOn(t, dp, WithGracefulRestart())
	var replayed []bgp.RouteEvent
	asked := 0
	a.SetCapacityRetry(func(f []bgp.Family) { asked += len(f) })
	replayed = segment(a, 200)
	if got := esPeers(dp); got != bpf.MaxEsPeersPerBd {
		t.Fatalf("%d segment peers before the sweep, want the earlier run's %d and no room for the new one", got, bpf.MaxEsPeersPerBd)
	}
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if asked != 1 || esPeers(dp) != 0 {
		t.Fatalf("after the sweep: %d replays asked for, %d segment peers; want 1 and 0", asked, esPeers(dp))
	}
	// The replay delivers the routes again.
	if err := a.ReplayAndReconcile(func(scope ReplayScope) error {
		return scope(func() error {
			for _, ev := range replayed {
				a.Apply(ev)
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("ReplayAndReconcile: %v", err)
	}
	if got := esPeers(dp); got != 1 {
		t.Fatalf("%d segment peers after the replay, want the new segment's", got)
	}
}

// The SVI neighbors the earlier run wrote for RT2 MAC+IP routes stay through
// the start and while routes arrive. The sweep removes the ones no route of
// this run stands behind, and the tracked pass removes what the sweep could
// not.
func TestGracefulRestartEVPN_SweepsEarlierSVINeighbors(t *testing.T) {
	const svi = 50
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100, Ifindex: 40}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: svi}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24",
		Mode: vrf.IRBModeAsymmetric,
	}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatal(err)
	}
	host := func(mac, ip string) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
			EVPN: &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "65001:100", RTs: []string{"65000:100"},
				MAC: mac, IPAddr: ip, SRv6SID: sidPE2, NextHop: "fd00::2"}}
	}
	neigh := newFakeIRBNeighOps()
	dp := newEVPNRestartDP()
	run := func(opts ...Option) *Applier {
		return NewApplier(dp, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(),
			append(opts, WithIRBNeighOps(neigh))...)
	}
	first := run()
	first.Apply(host(macA, "10.10.0.10"))
	first.Apply(host(macB, "10.10.0.11"))
	if _, ok := neigh.get(svi, "10.10.0.11"); !ok || len(neigh.entries) != 2 {
		t.Fatalf("earlier run wrote %d SVI neighbors, want 2", len(neigh.entries))
	}

	a := run(WithGracefulRestart())
	a.Apply(host(macA, "10.10.0.10"))
	if len(neigh.entries) != 2 {
		t.Fatalf("%d SVI neighbors before the sweep, want both of the earlier run", len(neigh.entries))
	}
	neigh.delErr = errors.New("netlink busy")
	got, err := a.SweepRetained()
	if err == nil || got.SVINeighbors != 0 || len(neigh.entries) != 2 {
		t.Fatalf("sweep with a failing removal = %+v, %v, %d neighbors; want a failure and both left", got, err, len(neigh.entries))
	}
	neigh.delErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if _, ok := neigh.get(svi, "10.10.0.11"); ok {
		t.Error("the SVI neighbor of a route that did not come again is left")
	}
	if mac, ok := neigh.get(svi, "10.10.0.10"); !ok || mac != macA {
		t.Errorf("the SVI neighbor of the route that came again = (%q, %v), want %s", mac, ok, macA)
	}
}

// What the sweep cannot remove stays recorded, and the tracked pass removes
// it. A peer stays while an FDB entry that could not be removed points at
// it.
func TestGracefulRestartEVPN_FailedRemovalIsRetried(t *testing.T) {
	dp := earlierEVPNRun(t)
	a := runOn(t, dp, WithGracefulRestart())

	removedCalls := 0
	a.SetEarlierFDBRemoved(func() { removedCalls++ })
	dp.fdbDelErr = errors.New("map busy")
	got, err := a.SweepRetained()
	if err == nil || got.EVPNFDB != 0 || got.Failed == 0 {
		t.Fatalf("sweep = %+v, %v; want failures and nothing removed", got, err)
	}
	if removedCalls != 0 {
		t.Fatalf("a sweep that removed no FDB entry reported %d removals", removedCalls)
	}
	unicast := 0
	for _, e := range dp.bdPeers {
		if e.Flags&bpf.HeadendFlagFloodExclude != 0 {
			unicast++
		}
	}
	if unicast != 2 {
		t.Fatalf("%d unicast peers left, want both: their FDB entries are still there", unicast)
	}
	dp.fdbDelErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if len(dp.fdb) != 0 || len(dp.bdPeers) != 0 {
		t.Errorf("after the retry %d FDB entries and %d peers are left, want none", len(dp.fdb), len(dp.bdPeers))
	}
	// A local MAC refused under one of those entries is learned from the
	// bridge replay the caller runs.
	if removedCalls != 1 {
		t.Errorf("the retry that removed the FDB entries reported %d removals, want 1", removedCalls)
	}
	if a.evpn.retained != nil {
		t.Errorf("retained state left after the retry: %+v", a.evpn.retained)
	}
}

// The peer of an aliased segment is taken over by the segment that forms
// again: the FDB entries of the earlier run keep the index they point at.
// The peer is rewritten onto a group of this run, and the earlier run's
// group goes at the sweep.
func TestGracefulRestartEVPN_SegmentTakenOver(t *testing.T) {
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	dp := newEVPNRestartDP()
	first := runOn(t, dp)
	segment := func(a *Applier) {
		a.Apply(perESAD("fd00::2", esi, false))
		a.Apply(perESAD("fd00::3", esi, false))
		a.Apply(perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", esi))
		a.Apply(perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esi))
	}
	segment(first)
	first.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", esi)))
	first.Apply(evpnEvent(rt2From("65000:100:2", macB, sidPE2, "fd00::2", esi)))
	esIdx, es := esPeerOf(t, dp.fakeHeadend)
	groupID := es.GroupId
	if peerOf(t, dp, macA) != esIdx {
		t.Fatalf("earlier run's MAC points at %d, want the segment peer %d", peerOf(t, dp, macA), esIdx)
	}
	peers := len(dp.bdPeers)

	a := runOn(t, dp, WithGracefulRestart())
	if _, ok := dp.ecmpGroups[groupID]; !ok || len(dp.ecmpDeletes) != 0 {
		t.Fatal("construction removed the earlier run's segment group")
	}
	segment(a)
	idx, again := esPeerOf(t, dp.fakeHeadend)
	if idx != esIdx {
		t.Fatalf("segment formed at peer %d, want the earlier run's %d", idx, esIdx)
	}
	if again.GroupId == groupID || len(dp.ecmpGroups[again.GroupId]) != 2 {
		t.Errorf("the peer points at group %#x with %d members after the take-over, want a group of this run with 2",
			again.GroupId, len(dp.ecmpGroups[again.GroupId]))
	}
	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", esi)))
	if got := peerOf(t, dp, macA); got != esIdx {
		t.Errorf("A points at %d after its route came again, want the segment peer %d", got, esIdx)
	}
	if len(dp.bdPeers) != peers {
		t.Errorf("%d peers after the routes came again, want the earlier run's %d", len(dp.bdPeers), peers)
	}
	got, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got.EVPNFDB != 1 || got.EVPNPeers != 0 || got.EVPNGroups != 1 {
		t.Errorf("sweep = %+v, want B, which no route named, and the earlier run's group", got)
	}
	if _, ok := dp.ecmpGroups[again.GroupId]; !ok {
		t.Error("the sweep removed the group the segment forwards over")
	}
	if _, ok := dp.ecmpGroups[groupID]; ok {
		t.Error("the earlier run's group is left after the sweep")
	}
	if dp.fdb[fdbKey{100, macB}] != nil || peerOf(t, dp, macA) != esIdx {
		t.Error("the sweep left B or moved A")
	}
}

// A segment taken over that dissolves before the sweep takes the earlier
// run's FDB entries behind its peer with it: nothing is left pointing at
// an index that is free again.
func TestGracefulRestartEVPN_SegmentDissolvedBeforeSweep(t *testing.T) {
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	dp := newEVPNRestartDP()
	first := runOn(t, dp)
	segment := func(a *Applier) {
		a.Apply(perESAD("fd00::2", esi, false))
		a.Apply(perESAD("fd00::3", esi, false))
		a.Apply(perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", esi))
		a.Apply(perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esi))
	}
	segment(first)
	first.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", esi)))
	esIdx, _ := esPeerOf(t, dp.fakeHeadend)

	a := runOn(t, dp, WithGracefulRestart())
	removedCalls := 0
	a.SetEarlierFDBRemoved(func() { removedCalls++ })
	segment(a)
	a.Apply(withdrawn(perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esi)))
	a.Apply(withdrawn(perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", esi)))
	if _, ok := dp.bdPeers[bdPeerKey{100, esIdx}]; ok {
		t.Fatal("the segment peer is left after both A-D routes were withdrawn")
	}
	if e := dp.fdb[fdbKey{100, macA}]; e != nil && e.PeerIndex == esIdx {
		t.Errorf("A still points at the removed segment peer %d", esIdx)
	}
	if removedCalls == 0 {
		t.Error("removing the earlier entry behind the segment peer did not ask for the bridge FDB again")
	}
}

// A peer taken over whose route is withdrawn stays while FDB entries of
// the earlier run point at it, and the route that names it again takes it
// over again.
func TestGracefulRestartEVPN_ReleasedPeerKeepsEarlierEntries(t *testing.T) {
	dp := earlierEVPNRun(t)
	idxPE2 := peerOf(t, dp, macA)
	a := runOn(t, dp, WithGracefulRestart())

	a.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{})))
	a.Apply(withdrawn(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", [10]byte{}))))
	if dp.fdb[fdbKey{100, macA}] != nil {
		t.Fatal("withdrawn A is left")
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, idxPE2}]; !ok {
		t.Fatal("PE2's peer was removed while B of the earlier run points at it")
	}
	a.Apply(evpnEvent(rt2From("65000:100:2", macB, sidPE2, "fd00::2", [10]byte{})))
	if got := peerOf(t, dp, macB); got != idxPE2 {
		t.Errorf("B points at %d, want the peer it had, %d", got, idxPE2)
	}
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, idxPE2}]; !ok || dp.fdb[fdbKey{100, macB}] == nil {
		t.Error("the sweep removed B or its peer")
	}
}

// A segment no route forms again goes at the sweep: the FDB entries, then
// its peer, then its group.
func TestGracefulRestartEVPN_SegmentSwept(t *testing.T) {
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	dp := newEVPNRestartDP()
	first := runOn(t, dp)
	first.Apply(perESAD("fd00::2", esi, false))
	first.Apply(perESAD("fd00::3", esi, false))
	first.Apply(perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", esi))
	first.Apply(perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esi))
	first.Apply(evpnEvent(rt2From("65000:100:2", macA, sidPE2, "fd00::2", esi)))
	_, es := esPeerOf(t, dp.fakeHeadend)

	a := runOn(t, dp, WithGracefulRestart())
	var replays [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { replays = append(replays, slices.Clone(f)) })
	got, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got.EVPNFDB != 1 || got.EVPNPeers == 0 || got.EVPNGroups != 1 {
		t.Errorf("sweep = %+v, want the MAC, the segment's peers and its group removed", got)
	}
	if want := [][]bgp.Family{{bgp.FamilyEVPN}}; !reflect.DeepEqual(replays, want) {
		t.Errorf("replays asked for after the sweep removed peers = %v, want %v", replays, want)
	}
	if len(dp.fdb) != 0 || len(dp.bdPeers) != 0 {
		t.Errorf("%d FDB entries and %d peers left, want none", len(dp.fdb), len(dp.bdPeers))
	}
	if _, ok := dp.ecmpGroups[es.GroupId]; ok {
		t.Error("the segment's group is left")
	}
}
