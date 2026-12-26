package cplane

import (
	"errors"
	"maps"
	"net"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// An uplink whose removal keeps failing does not keep the EVPN entries
// forwarding: the cleanup after a lost input and the prune of a
// declaration that names neither remove the FDB entries and BD peers
// anyway, and the uplink stays for the retry.
func TestUplinkRemovalFailureStillRemovesEVPN(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(t *testing.T, p *PluginOps)
	}{
		{"input loss", func(t *testing.T, p *PluginOps) {
			p.noteInputLoss()
			p.RetryPending()
		}},
		{"empty declaration", func(t *testing.T, p *PluginOps) {
			if err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 2}); err == nil {
				t.Fatal("the failed uplink removal was not reported")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, f := compositionOps(t)
			if err := putComposition(p, desiredComposition(1)); err != nil {
				t.Fatal(err)
			}
			if len(f.uplinks) != 1 || len(f.fdb) != 1 || len(f.peers) != 1 {
				t.Fatalf("outputs before: %d uplinks, %d FDB entries, %d BD peers", len(f.uplinks), len(f.fdb), len(f.peers))
			}
			f.failFTDelete = true
			tc.remove(t, p)
			if len(f.fdb) != 0 || len(f.peers) != 0 {
				t.Errorf("after a failed uplink removal: %d FDB entries, %d BD peers left", len(f.fdb), len(f.peers))
			}
			if len(f.uplinks) != 1 {
				t.Errorf("%d uplinks, want the one whose removal failed", len(f.uplinks))
			}
			f.failFTDelete = false
			p.RetryPending()
			if len(f.uplinks) != 0 {
				t.Errorf("the retry left %d uplinks", len(f.uplinks))
			}
		})
	}
}

// planUplink puts an uplink of owner in f, as an earlier composition left
// it.
func planUplink(f *serviceFake, owner bpf.OwnerTag) {
	f.uplinks[serviceKey(7, "192.0.2.1", 256, 32)] = owner
}

// A flush whose uplink removal fails still removes the restored FDB
// entries, and asks for the bridge FDB once they are gone, not only once
// the uplink is.
func TestFlushOfRestoredEVPNAsksForTheBridgeFDBDespiteAnUplink(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	removals := 0
	p.services.fdbRemoved = func() { removals++ }
	planUplink(f, p.owner)
	f.failFTDelete = true
	if err := p.Flush(); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 || len(f.uplinks) != 1 {
		t.Fatalf("flush left %d FDB entries, %d peers and %d uplinks, want 0, 0 and 1", len(f.fdb), len(f.peers), len(f.uplinks))
	}
	if removals != 1 {
		t.Errorf("removing the restored entries asked for the bridge FDB %d times, want once", removals)
	}
	f.failFTDelete = false
	if err := p.Flush(); err != nil || removals != 1 || len(f.uplinks) != 0 {
		t.Errorf("retry: err=%v, asked %d times in all, %d uplinks", err, removals, len(f.uplinks))
	}
}

// The flush of a first start under graceful restart keeps the delegated
// EVPN entries as restored and removes the rest even when an uplink
// cannot be removed.
func TestRestoredEVPNHeldDespiteAnUplink(t *testing.T) {
	f := earlierEVPNComposition(t)
	owner := bpf.OwnerPluginBundle("compose")
	other, _ := net.ParseMAC("02:00:00:00:00:0d")
	idx, err := f.CreateBdPeerAtFreeIndexOwned(200, &bpf.HeadendEntry{NumSegments: 1, Flags: bpf.HeadendFlagFloodExclude}, [bpf.ESILen]byte{}, [16]byte{}, false, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CreateFdbOwned(200, other, &bpf.FdbEntry{BdId: 200, PeerIndex: idx, IsRemote: 1}, owner); err != nil {
		t.Fatal(err)
	}
	planUplink(f, owner)
	p := compositionOpsOn(t, f)
	removals := 0
	p.services.fdbRemoved = func() { removals++ }
	p.keepRestoredEVPN(true)
	f.failFTDelete = true
	if err := p.Flush(); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if _, ok := f.fdb[fk(200, other)]; ok {
		t.Error("the FDB entry of a bridge domain no longer delegated is left")
	}
	if len(f.fdb) != 3 || len(f.peers) != 2 || !p.services.holdsRestoredEVPN(owner) {
		t.Errorf("%d FDB entries and %d peers left, restored %t, want 3 and 2 restored", len(f.fdb), len(f.peers), p.services.holdsRestoredEVPN(owner))
	}
	if removals != 1 {
		t.Errorf("asked for the bridge FDB %d times, want once", removals)
	}
}

// An unregistration's flush whose service entries cannot all be removed
// still removes the plugin's headends, which no group describes any more.
func TestFlushRemovesHeadendsDespiteAnUplink(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	f.failFTDelete = true
	if err := p.Flush(); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if got := owned(p, f); len(got) != 0 {
		t.Errorf("the plugin still owns headends %v", got)
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 {
		t.Errorf("%d FDB entries and %d peers left", len(f.fdb), len(f.peers))
	}
}

// A scope narrowing whose service flush fails still prunes the headends
// the scope no longer covers.
func TestScopePruneRemovesHeadendsDespiteAnUplink(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	r, err := headend.NewReconciler(f, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newCompositionMaps(f, r)
	if err != nil {
		t.Fatal(err)
	}
	narrowed, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewPluginOps(PluginOpsConfig{Owner: p.owner, HeadendReconciler: r, Services: s, Capabilities: p.caps, Guard: NewGuard(narrowed, nil, nil)})
	if err != nil {
		t.Fatal(err)
	}
	f.failFTDelete = true
	if _, err := q.PruneOutOfScope(t.Context()); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if got := owned(q, f); len(got) != 0 {
		t.Errorf("the plugin still owns headends out of scope: %v", got)
	}
}

// A composition whose uplink cannot be written still writes its EVPN
// entries.
func TestCompositionWritesEVPNDespiteAnUplink(t *testing.T) {
	p, f := compositionOps(t)
	f.uplinks[serviceKey(7, "192.0.2.1", 256, 32)] = bpf.OwnerRPC
	if err := putComposition(p, desiredComposition(1)); err == nil {
		t.Fatal("the refused uplink was not reported")
	}
	if len(f.fdb) != 1 || len(f.peers) != 1 {
		t.Errorf("%d FDB entries and %d peers written, want 1 and 1", len(f.fdb), len(f.peers))
	}
}

// failOneFdb is serviceFake with the removal of one FDB entry failing.
type failOneFdb struct {
	*serviceFake
	key bpf.FdbKey
}

func (f *failOneFdb) DeleteFdbOwned(bd uint16, mac net.HardwareAddr, o bpf.OwnerTag) error {
	if fk(bd, mac) == f.key {
		return errors.New("FDB delete failed")
	}
	return f.serviceFake.DeleteFdbOwned(bd, mac, o)
}

// A flush whose removal of one FDB entry fails keeps only the peer that
// entry points at: the other peers and their entries go. The peers are
// pruned in map order, so the flush runs several times to meet both.
func TestFlushKeepsOnlyThePeerOfAnFDBEntryItCannotRemove(t *testing.T) {
	for range 16 {
		flushKeepsOnlyThePeerOfAnFDBEntryItCannotRemove(t)
	}
}

func flushKeepsOnlyThePeerOfAnFDBEntryItCannotRemove(t *testing.T) {
	t.Helper()
	f := newServiceFake()
	owner := bpf.OwnerPluginBundle("compose")
	entry := &bpf.HeadendEntry{NumSegments: 1, Flags: bpf.HeadendFlagFloodExclude}
	mac1, _ := net.ParseMAC("02:00:00:00:00:01")
	mac2, _ := net.ParseMAC("02:00:00:00:00:02")
	var peers [2]bpf.BdPeerKey
	for i, bm := range []struct {
		bd  uint16
		mac net.HardwareAddr
	}{{100, mac1}, {200, mac2}} {
		idx, err := f.CreateBdPeerAtFreeIndexOwned(bm.bd, entry, [bpf.ESILen]byte{}, [16]byte{}, false, owner)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.CreateFdbOwned(bm.bd, bm.mac, &bpf.FdbEntry{BdId: bm.bd, PeerIndex: idx, IsRemote: 1}, owner); err != nil {
			t.Fatal(err)
		}
		peers[i] = bpf.BdPeerKey{BdId: bm.bd, Index: idx}
	}
	maps := &failOneFdb{serviceFake: f, key: fk(100, mac1)}
	r, err := headend.NewReconciler(maps, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newCompositionMaps(maps, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.flush(owner); err == nil {
		t.Fatal("the failed FDB removal was not reported")
	}
	if _, ok := f.peers[peers[1]]; ok {
		t.Error("the peer of bridge domain 200 stays though nothing that failed points at it")
	}
	if _, ok := f.fdb[fk(200, mac2)]; ok {
		t.Error("the FDB entry of bridge domain 200 stays")
	}
	if _, ok := f.peers[peers[0]]; !ok {
		t.Error("the peer an FDB entry that could not be removed points at was removed")
	}
}

// A declaration that moves MACs to another peer and whose removal of an
// unrelated FDB entry fails keeps the old peers: removing them would take
// the moved MACs along, and they are written only after a prune that
// succeeded.
func TestCompositionPruneKeepsMovedMACsPastAFailedFDBRemoval(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := compositionOpsOn(t, f)
	publishComposition(t, p)
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3))); err != nil {
		t.Fatal(err)
	}
	c, _ := net.ParseMAC(restoredMACC)
	p.services.maps = &failOneFdb{serviceFake: f, key: fk(100, c)}
	const pe4 = "fd00:c::4"
	if err := putComposition(p, evpnSet(2, evpnForward(restoredMACA, pe4), evpnForward(restoredMACB, pe4))); err == nil {
		t.Fatal("the failed FDB removal was not reported")
	}
	if !hasFdb(f, restoredMACA) || !hasFdb(f, restoredMACB) {
		t.Errorf("the moved MACs lost their FDB entries: A %t, B %t", hasFdb(f, restoredMACA), hasFdb(f, restoredMACB))
	}
}

// Under graceful restart, the replay after the decision whose uplink cannot
// be written still takes over the restored FDB entries it names: the sweep
// of restored entries that follows does not remove them.
func TestRestoredEVPNTakenOverDespiteAnUplink(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	if !p.decideRestored(time.Now()) {
		t.Fatal("the decision found no restored entries")
	}
	p.beginInputReplay()
	publishComposition(t, p)
	f.uplinks[serviceKey(7, "192.0.2.1", 256, 32)] = bpf.OwnerRPC
	m := evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3))
	m.MupUplinks = desiredComposition(1).MupUplinks
	if err := putComposition(p, m); err == nil {
		t.Fatal("the refused uplink was not reported")
	}
	for _, mac := range []string{restoredMACA, restoredMACB, restoredMACC} {
		if !hasFdb(f, mac) {
			t.Errorf("the restored FDB entry %s the declaration names was removed", mac)
		}
	}
	if p.services.holdsRestoredEVPN(p.owner) {
		t.Error("restored entries are left that the declaration took over")
	}
}

// A composition that names MACs and drops an uplink whose removal fails
// keeps its stale peers: removing one would remove the MACs it moves to
// another peer, and nothing writes them until a prune succeeds.
func TestCompositionKeepsMovedMACsPastAFailedUplinkRemoval(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := compositionOpsOn(t, f)
	publishComposition(t, p)
	m := evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3))
	m.MupUplinks = desiredComposition(1).MupUplinks
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	const pe4 = "fd00:c::4"
	f.failFTDelete = true
	if err := putComposition(p, evpnSet(2, evpnForward(restoredMACA, pe4), evpnForward(restoredMACB, pe4), evpnForward(restoredMACC, restoredPE3))); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if !hasFdb(f, restoredMACA) || !hasFdb(f, restoredMACB) {
		t.Errorf("the moved MACs lost their FDB entries: A %t, B %t", hasFdb(f, restoredMACA), hasFdb(f, restoredMACB))
	}
	f.failFTDelete = false
	p.RetryPending()
	if len(f.uplinks) != 0 || len(f.fdb) != 3 || len(f.peers) != 2 {
		t.Errorf("after the retry: %d uplinks, %d FDB entries, %d BD peers, want 0, 3 and 2", len(f.uplinks), len(f.fdb), len(f.peers))
	}
}

// A flush whose removal of an FDB owner record with no entry (it points at
// no peer) fails still removes the peers of that bridge domain.
func TestFlushRemovesPeersDespiteAnFDBRecordWithoutEntry(t *testing.T) {
	f := newServiceFake()
	owner := bpf.OwnerPluginBundle("compose")
	entry := &bpf.HeadendEntry{NumSegments: 1, Flags: bpf.HeadendFlagFloodExclude}
	for _, m := range []string{"02:00:00:00:00:01", "02:00:00:00:00:02"} {
		mac, _ := net.ParseMAC(m)
		idx, err := f.CreateBdPeerAtFreeIndexOwned(100, entry, [bpf.ESILen]byte{}, [16]byte{}, false, owner)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.CreateFdbOwned(100, mac, &bpf.FdbEntry{BdId: 100, PeerIndex: idx, IsRemote: 1}, owner); err != nil {
			t.Fatal(err)
		}
	}
	orphan, _ := net.ParseMAC("02:00:00:00:00:03")
	f.fdb[fk(100, orphan)] = owner
	maps := &failOneFdb{serviceFake: f, key: fk(100, orphan)}
	r, err := headend.NewReconciler(maps, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newCompositionMaps(maps, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.flush(owner); err == nil {
		t.Fatal("the failed FDB removal was not reported")
	}
	if len(f.peers) != 0 || len(f.fdb) != 1 {
		t.Errorf("%d peers and %d FDB records left, want 0 and the one whose removal failed", len(f.peers), len(f.fdb))
	}
}

// A loss under keep after a restart removes the EVPN entries this run wrote
// even when an uplink cannot be removed.
func TestFlushNotLeftRemovesEVPNDespiteAnUplink(t *testing.T) {
	const pe4 = "fd00:c::4"
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	last := evpnSet(3, evpnForward(restoredMACA, pe4))
	last.MupUplinks = desiredComposition(3).MupUplinks
	for _, m := range []*v1.PluginApplyChunk{
		evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3)),
		evpnSet(2),
		last,
	} {
		if err := putComposition(p, m); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.uplinks) != 1 || len(f.fdb) != 1 || len(f.peers) != 1 {
		t.Fatalf("before the loss: %d uplinks, %d FDB entries, %d peers", len(f.uplinks), len(f.fdb), len(f.peers))
	}
	f.failFTDelete = true
	p.noteInputLoss()
	if err := p.cleanupInput(); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 || len(f.uplinks) != 1 {
		t.Errorf("the loss left %d FDB entries, %d peers and %d uplinks, want 0, 0 and 1", len(f.fdb), len(f.peers), len(f.uplinks))
	}
}

func floodForward(pe string) *v1.PluginEvpnForward {
	f := evpnForward("", pe)
	f.Flood = true
	return f
}

// A composition that replaces its flood peer and drops an uplink whose
// removal fails keeps the old peer: the new one is written only after a
// prune that succeeded, and removing the old one would leave none.
func TestCompositionKeepsAReplacedFloodPeerPastAFailedUplinkRemoval(t *testing.T) {
	p, f := compositionOps(t)
	m := evpnSet(1, floodForward(restoredPE2))
	m.MupUplinks = desiredComposition(1).MupUplinks
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	f.failFTDelete = true
	if err := putComposition(p, evpnSet(2, floodForward("fd00:c::4"))); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if len(f.peers) != 1 {
		t.Errorf("%d BD peers while the uplink cannot be removed, want the old one", len(f.peers))
	}
	f.failFTDelete = false
	p.RetryPending()
	if len(f.peers) != 1 || len(f.uplinks) != 0 {
		t.Errorf("after the retry: %d BD peers and %d uplinks, want 1 and 0", len(f.peers), len(f.uplinks))
	}
}

// A composition whose uplink removal fails still removes the FDB entries it
// no longer names; it keeps its stale peers until the retry.
func TestCompositionRemovesUnnamedMACsPastAFailedUplinkRemoval(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := compositionOpsOn(t, f)
	publishComposition(t, p)
	m := evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3))
	m.MupUplinks = desiredComposition(1).MupUplinks
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	f.failFTDelete = true
	if err := putComposition(p, evpnSet(2, evpnForward(restoredMACA, restoredPE2))); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if !hasFdb(f, restoredMACA) || hasFdb(f, restoredMACB) || hasFdb(f, restoredMACC) || len(f.peers) != 2 {
		t.Errorf("FDB A %t, B %t, C %t and %d BD peers, want only A and both peers",
			hasFdb(f, restoredMACA), hasFdb(f, restoredMACB), hasFdb(f, restoredMACC), len(f.peers))
	}
	f.failFTDelete = false
	p.RetryPending()
	if len(f.fdb) != 1 || len(f.peers) != 1 || len(f.uplinks) != 0 {
		t.Errorf("after the retry: %d FDB entries, %d BD peers, %d uplinks, want 1, 1 and 0", len(f.fdb), len(f.peers), len(f.uplinks))
	}
}

// A composition that names peers but no MAC, and whose removal of an old
// FDB entry fails, keeps its stale peers: its new peer is written only
// after a prune that succeeded.
func TestCompositionOfPeersKeepsStalePeersPastAFailedFDBRemoval(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2), floodForward(restoredPE3))); err != nil {
		t.Fatal(err)
	}
	if len(f.fdb) != 1 || len(f.peers) != 2 {
		t.Fatalf("before: %d FDB entries and %d BD peers, want 1 and 2", len(f.fdb), len(f.peers))
	}
	a, _ := net.ParseMAC(restoredMACA)
	p.services.maps = &failOneFdb{serviceFake: f, key: fk(100, a)}
	if err := putComposition(p, evpnSet(2, floodForward("fd00:c::4"))); err == nil {
		t.Fatal("the failed FDB removal was not reported")
	}
	if len(f.peers) != 2 {
		t.Errorf("%d BD peers while the FDB entry cannot be removed, want both old ones", len(f.peers))
	}
	p.services.maps = f
	p.RetryPending()
	if len(f.fdb) != 0 || len(f.peers) != 1 {
		t.Errorf("after the retry: %d FDB entries and %d BD peers, want 0 and 1", len(f.fdb), len(f.peers))
	}
}

// The strict prune that keeps the persistent local SIDs still removes the
// plugin's headends when its service entries cannot all be removed.
func TestStrictPruneRemovesHeadendsDespiteAnUplink(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	p.strictInputs = true
	p.localSIDs = newHandoverFixture(t).set
	if p.pruneFlushesOwner() {
		t.Fatal("the prune flushes the owner instead of keeping its persistent local SIDs")
	}
	f.failFTDelete = true
	if _, err := p.PruneOutOfScope(t.Context()); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if got := owned(p, f); len(got) != 0 {
		t.Errorf("the plugin still owns headends %v", got)
	}
}

// failOnePeer is serviceFake with the removal of one BD peer failing.
type failOnePeer struct {
	*serviceFake
	key bpf.BdPeerKey
}

func (f *failOnePeer) DeleteBdPeerOwned(bd uint16, index uint16, o bpf.OwnerTag) (bool, error) {
	if (bpf.BdPeerKey{BdId: bd, Index: index}) == f.key {
		return false, errors.New("BD peer delete failed")
	}
	return f.serviceFake.DeleteBdPeerOwned(bd, index, o)
}

// A flush whose removal of one BD peer fails still removes the others.
func TestFlushRemovesThePeersBesideOneItCannotRemove(t *testing.T) {
	f := newServiceFake()
	owner := bpf.OwnerPluginBundle("compose")
	var peers []bpf.BdPeerKey
	for _, bd := range []uint16{100, 200, 300} {
		idx, err := f.CreateBdPeerAtFreeIndexOwned(bd, &bpf.HeadendEntry{NumSegments: 1, Flags: bpf.HeadendFlagFloodExclude}, [bpf.ESILen]byte{}, [16]byte{}, false, owner)
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, bpf.BdPeerKey{BdId: bd, Index: idx})
	}
	for _, failing := range peers {
		g := newServiceFake()
		maps.Copy(g.peers, f.peers)
		maps.Copy(g.peerEntries, f.peerEntries)
		m := &failOnePeer{serviceFake: g, key: failing}
		r, err := headend.NewReconciler(m, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, err := newCompositionMaps(m, r)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.flush(owner); err == nil {
			t.Fatal("the failed peer removal was not reported")
		}
		if _, ok := g.peers[failing]; len(g.peers) != 1 || !ok {
			t.Errorf("with %v failing, peers %v are left, want only it", failing, g.peers)
		}
	}
}

// A sweep of restored EVPN entries whose removal of one FDB entry fails
// keeps only the restored peer that entry points at.
func TestRestoredSweepKeepsOnlyThePeerOfAnFDBEntryItCannotRemove(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	c, _ := net.ParseMAC(restoredMACC)
	idxPE3 := fdbPeer(t, f, restoredMACC)
	p.services.maps = &failOneFdb{serviceFake: f, key: fk(100, c)}
	if left, err := p.services.sweepRestoredEVPN(p.owner); err == nil || !left {
		t.Fatalf("sweep: left=%v err=%v, want C left and its failure", left, err)
	}
	if hasFdb(f, restoredMACA) || hasFdb(f, restoredMACB) || !hasFdb(f, restoredMACC) {
		t.Errorf("FDB A %t, B %t, C %t, want only C", hasFdb(f, restoredMACA), hasFdb(f, restoredMACB), hasFdb(f, restoredMACC))
	}
	if _, ok := f.peers[bpf.BdPeerKey{BdId: 100, Index: idxPE3}]; len(f.peers) != 1 || !ok {
		t.Errorf("peers %v left, want only the one C points at (%d)", f.peers, idxPE3)
	}
}
