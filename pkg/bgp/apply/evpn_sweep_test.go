package apply

import (
	"errors"
	"net"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// fdbKeyOf builds the map key of an FDB entry.
func fdbKeyOf(bd uint16, mac string) bpf.FdbKey {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		panic(err)
	}
	k := bpf.FdbKey{BdId: bd}
	copy(k.Mac[:], hw)
	return k
}

// esSweepDP models the pinned maps the EVPN startup sweep reads: the FDB, the
// bd_peer table, their owner tables, and the ECMP group owner table. It
// records nothing but what the sweep changes, and lets a test make any one
// call fail.
type esSweepDP struct {
	*fakeHeadend
	fdb        map[bpf.FdbKey]*bpf.FdbEntry
	fdbOwners  map[bpf.FdbKey]bpf.OwnerTag
	peers      map[bpf.BdPeerKey]*bpf.HeadendEntry
	peerOwners map[bpf.BdPeerKey]bpf.OwnerTag
	groups     map[uint32]bpf.OwnerTag

	listFdbErr, listFdbOwnersErr, listPeersErr, listPeerOwnersErr error
	getFdbOwnerErr, getPeerOwnerErr                               error
	deleteFdbErr, deletePeerErr, deleteGroupErr                   error

	deletedGroups []uint32
}

func (m *esSweepDP) ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error) {
	if m.listFdbErr != nil {
		return nil, m.listFdbErr
	}
	return m.fdb, nil
}

func (m *esSweepDP) ListFdbOwners() (map[bpf.FdbKey]bpf.OwnerTag, error) {
	if m.listFdbOwnersErr != nil {
		return nil, m.listFdbOwnersErr
	}
	return m.fdbOwners, nil
}

func (m *esSweepDP) ListBdPeers() (map[bpf.BdPeerKey]*bpf.HeadendEntry, error) {
	if m.listPeersErr != nil {
		return nil, m.listPeersErr
	}
	return m.peers, nil
}

func (m *esSweepDP) ListBdPeerOwners() (map[bpf.BdPeerKey]bpf.OwnerTag, error) {
	if m.listPeerOwnersErr != nil {
		return nil, m.listPeerOwnersErr
	}
	return m.peerOwners, nil
}

func (m *esSweepDP) GetFdbOwner(bdID uint16, mac net.HardwareAddr) (bpf.OwnerTag, bool, error) {
	if m.getFdbOwnerErr != nil {
		return "", false, m.getFdbOwnerErr
	}
	k := bpf.FdbKey{BdId: bdID}
	copy(k.Mac[:], mac)
	o, ok := m.fdbOwners[k]
	return o, ok, nil
}

func (m *esSweepDP) GetBdPeerOwner(bdID, index uint16) (bpf.OwnerTag, bool, error) {
	if m.getPeerOwnerErr != nil {
		return "", false, m.getPeerOwnerErr
	}
	o, ok := m.peerOwners[bpf.BdPeerKey{BdId: bdID, Index: index}]
	return o, ok, nil
}

func (m *esSweepDP) DeleteFdbOwned(bdID uint16, mac net.HardwareAddr, owner bpf.OwnerTag) error {
	if m.deleteFdbErr != nil {
		return m.deleteFdbErr
	}
	k := bpf.FdbKey{BdId: bdID}
	copy(k.Mac[:], mac)
	delete(m.fdb, k)
	delete(m.fdbOwners, k)
	return nil
}

func (m *esSweepDP) DeleteBdPeerOwned(bdID, index uint16, owner bpf.OwnerTag) (bool, error) {
	if m.deletePeerErr != nil {
		return true, m.deletePeerErr
	}
	k := bpf.BdPeerKey{BdId: bdID, Index: index}
	_, existed := m.peers[k]
	delete(m.peers, k)
	delete(m.peerOwners, k)
	return existed, nil
}

func (m *esSweepDP) ListEcmpGroupOwners() (map[uint32]bpf.OwnerTag, error) {
	return m.groups, nil
}

func (m *esSweepDP) DeleteEcmpGroup(groupID uint32, requester bpf.OwnerTag) error {
	if m.deleteGroupErr != nil {
		return m.deleteGroupErr
	}
	m.deletedGroups = append(m.deletedGroups, groupID)
	delete(m.groups, groupID)
	return nil
}

func newESSweepDP() *esSweepDP {
	return &esSweepDP{
		fakeHeadend: newFakeHeadend(),
		fdb:         map[bpf.FdbKey]*bpf.FdbEntry{},
		fdbOwners:   map[bpf.FdbKey]bpf.OwnerTag{},
		peers:       map[bpf.BdPeerKey]*bpf.HeadendEntry{},
		peerOwners:  map[bpf.BdPeerKey]bpf.OwnerTag{},
		groups:      map[uint32]bpf.OwnerTag{},
	}
}

// The boot purge removes the EVPN state a previous run left in the pinned
// maps: FDB pointers into the synthetic ES peer range, the ES peers
// themselves, and the segment ECMP groups. It must leave another owner's
// entries alone (they are not ours to rebuild from BGP), and it must stop
// deleting groups as soon as an FDB pointer it could not remove might still
// aim at one of them.
func TestPurgeBuiltinEVPN_ESSweep(t *testing.T) {
	const asn = 65000
	mac := "00:11:22:33:44:55"

	t.Run("the earlier run's pointer, ES peer and group are removed", func(t *testing.T) {
		m := newESSweepDP()
		k := fdbKeyOf(100, mac)
		m.fdb[k] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: bpf.EsPeerIndexBase, BdId: 100}
		m.peers[bpf.BdPeerKey{BdId: 100, Index: bpf.EsPeerIndexBase}] = &bpf.HeadendEntry{}
		m.groups[esGroupIDBase+1] = bpf.OwnerBGPEVPNGroup(asn)

		n, err := PurgeBuiltinEVPN(m, asn, zap.NewNop())
		if err != nil {
			t.Fatalf("PurgeBuiltinEVPN: %v", err)
		}
		if n != 3 {
			t.Errorf("removed %d entries, want the pointer, the peer and the group", n)
		}
		if len(m.fdb) != 0 || len(m.peers) != 0 || len(m.groups) != 0 {
			t.Errorf("left fdb %v peers %v groups %v", m.fdb, m.peers, m.groups)
		}
	})

	t.Run("another owner's pointer, peer and group stay", func(t *testing.T) {
		m := newESSweepDP()
		k := fdbKeyOf(100, mac)
		peer := bpf.BdPeerKey{BdId: 100, Index: bpf.EsPeerIndexBase}
		m.fdb[k] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: peer.Index, BdId: 100}
		m.fdbOwners[k] = bpf.OwnerRPC
		m.peers[peer] = &bpf.HeadendEntry{}
		m.peerOwners[peer] = bpf.OwnerRPC
		m.groups[esGroupIDBase+1] = bpf.OwnerPluginBundle("p")

		n, err := PurgeBuiltinEVPN(m, asn, zap.NewNop())
		if err != nil || n != 0 {
			t.Fatalf("PurgeBuiltinEVPN = %d, %v; want nothing removed", n, err)
		}
		if len(m.fdb) != 1 || len(m.peers) != 1 || len(m.groups) != 1 {
			t.Errorf("left fdb %v peers %v groups %v, want all kept", m.fdb, m.peers, m.groups)
		}
	})

	t.Run("a failed FDB removal keeps the peers and the groups", func(t *testing.T) {
		m := newESSweepDP()
		k := fdbKeyOf(100, mac)
		peer := bpf.BdPeerKey{BdId: 100, Index: bpf.EsPeerIndexBase}
		m.fdb[k] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: peer.Index, BdId: 100}
		m.peers[peer] = &bpf.HeadendEntry{}
		m.groups[esGroupIDBase+1] = bpf.OwnerBGPEVPNGroup(asn)
		m.deleteFdbErr = errors.New("delete failed")

		_, err := PurgeBuiltinEVPN(m, asn, zap.NewNop())
		if err == nil {
			t.Fatal("a failed FDB removal did not fail the purge")
		}
		// The pointer may still aim at the peer, so neither the peer nor the
		// group it references may go.
		if len(m.fdb) != 1 || len(m.peers) != 1 || len(m.groups) != 1 {
			t.Errorf("left fdb %v peers %v groups %v, want all kept", m.fdb, m.peers, m.groups)
		}
	})
}

// A remote MAC the data plane learned points at a peer index. When that peer
// is gone the next peer installed may be handed the index, so the MAC must be
// removed at boot -- unless it is static, local, owned, or its peer still
// exists.
func TestPurgeBuiltinEVPN_DanglingLearnedFDB(t *testing.T) {
	const asn = 65000
	const mac = "02:00:00:00:00:aa"
	peer := bpf.BdPeerKey{BdId: 200, Index: 5}

	cases := []struct {
		name       string
		entry      bpf.FdbEntry
		withPeer   bool
		fdbOwner   bpf.OwnerTag
		wantRemove bool
	}{
		{
			name:       "a learned MAC with no peer is removed",
			entry:      bpf.FdbEntry{IsRemote: 1, PeerIndex: peer.Index, BdId: peer.BdId},
			wantRemove: true,
		},
		{
			name:     "a learned MAC whose peer still exists is kept",
			entry:    bpf.FdbEntry{IsRemote: 1, PeerIndex: peer.Index, BdId: peer.BdId},
			withPeer: true,
		},
		{
			name:  "a static MAC is kept",
			entry: bpf.FdbEntry{IsRemote: 1, IsStatic: 1, PeerIndex: peer.Index, BdId: peer.BdId},
		},
		{
			name:  "a locally learned MAC is kept",
			entry: bpf.FdbEntry{IsRemote: 0, PeerIndex: peer.Index, BdId: peer.BdId},
		},
		{
			name:     "a MAC another owner wrote is kept",
			entry:    bpf.FdbEntry{IsRemote: 1, PeerIndex: peer.Index, BdId: peer.BdId},
			fdbOwner: bpf.OwnerRPC,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newESSweepDP()
			k := fdbKeyOf(peer.BdId, mac)
			m.fdb[k] = &tc.entry
			if tc.fdbOwner != "" {
				m.fdbOwners[k] = tc.fdbOwner
			}
			if tc.withPeer {
				m.peers[peer] = &bpf.HeadendEntry{}
			}
			n, err := PurgeBuiltinEVPN(m, asn, zap.NewNop())
			if err != nil {
				t.Fatalf("PurgeBuiltinEVPN: %v", err)
			}
			_, kept := m.fdb[k]
			switch {
			case tc.wantRemove && (n != 1 || kept):
				t.Errorf("removed %d, kept=%v; want the dangling MAC removed", n, kept)
			case !tc.wantRemove && (n != 0 || !kept):
				t.Errorf("removed %d, kept=%v; want the MAC kept", n, kept)
			}
			// A peer that still exists must never be swept on the account of
			// its index living outside the ES ranges.
			if tc.withPeer && len(m.peers) != 1 {
				t.Errorf("peer %d was swept", peer.Index)
			}
		})
	}
}

// Losing the owner pin leaves ES peers that the graceful restart
// inventory cannot adopt. Only the tagged peer can wait for replay.
func TestGracefulRestartPurgesUnownedESPeer(t *testing.T) {
	const asn = 65000
	m := newESSweepDP()
	lost := bpf.BdPeerKey{BdId: 100, Index: bpf.EsPeerRange.Base}
	kept := bpf.BdPeerKey{BdId: 100, Index: lost.Index + 1}
	m.peers[lost] = &bpf.HeadendEntry{GroupId: esGroupIDBase + 1}
	m.peers[kept] = &bpf.HeadendEntry{GroupId: esGroupIDBase + 2}
	m.peerOwners[kept] = bpf.OwnerBGPEVPN(asn)
	m.peers[bpf.BdPeerKey{BdId: 101, Index: lost.Index}] = &bpf.HeadendEntry{GroupId: esGroupIDBase + 3}
	mac := fdbKeyOf(100, "00:11:22:33:44:55")
	m.fdb[mac] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: lost.Index, BdId: 100}

	m.deleteFdbErr = errors.New("delete failed")
	if _, err := PurgeLegacyFloodRangeESPeers(m, asn, zap.NewNop()); err == nil || m.peers[lost] == nil {
		t.Errorf("failed FDB removal must keep its peer and stop startup: peers %v, %v", m.peers, err)
	}
	m.deleteFdbErr = nil
	if _, err := PurgeLegacyFloodRangeESPeers(m, asn, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	if len(m.fdb) != 0 || len(m.peers) != 1 || m.peers[kept] == nil {
		t.Errorf("expected only the tagged ES peer to survive: fdb %v, peers %v", m.fdb, m.peers)
	}
}

// The earlier ES layout put the synthetic peers inside the flood slots, where
// a flood peer also lives; only the entry's group id tells them apart. An
// index there must be swept when it is an ES peer and kept when it is not.
func TestPurgeBuiltinEVPN_LegacyESPeerRange(t *testing.T) {
	const asn = 65000
	legacy := bpf.BdPeerKey{BdId: 300, Index: bpf.LegacyEsPeerRange.Base + 1}

	cases := []struct {
		name       string
		entry      *bpf.HeadendEntry
		wantRemove bool
	}{
		{"a legacy ES peer carries a group id", &bpf.HeadendEntry{GroupId: 42}, true},
		{"a flood peer in the same slots has none", &bpf.HeadendEntry{GroupId: bpf.EcmpGroupNone}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newESSweepDP()
			m.peers[legacy] = tc.entry
			n, err := PurgeBuiltinEVPN(m, asn, zap.NewNop())
			if err != nil {
				t.Fatalf("PurgeBuiltinEVPN: %v", err)
			}
			_, kept := m.peers[legacy]
			switch {
			case tc.wantRemove && (n != 1 || kept):
				t.Errorf("removed %d, kept=%v; want the legacy ES peer swept", n, kept)
			case !tc.wantRemove && (n != 0 || !kept):
				t.Errorf("removed %d, kept=%v; want the flood peer kept", n, kept)
			}
		})
	}
}

// seedDP reports what a pinned group table holds at construction.
type seedDP struct {
	*fakeHeadend
	groups    map[uint32]*bpf.EcmpGroupInfo
	groupsErr error
}

func (d *seedDP) ListEcmpGroups() (map[uint32]*bpf.EcmpGroupInfo, error) {
	if d.groupsErr != nil {
		return nil, d.groupsErr
	}
	return d.groups, nil
}

// The EVPN group allocator starts above every high-partition id the pinned
// table already holds, so a new segment never reuses an id a surviving entry
// still references; a low id (a VPN-prefix group) must not move it, and an
// unreadable table leaves it at the partition base.
func TestApplier_SeedEVPNGroupIDs(t *testing.T) {
	cases := []struct {
		name string
		dp   *seedDP
		want uint32
	}{
		{
			name: "the first id follows the highest surviving high-partition id",
			dp:   &seedDP{groups: map[uint32]*bpf.EcmpGroupInfo{esGroupIDBase + 7: {}}},
			want: esGroupIDBase + 8,
		},
		{
			name: "ids in the VPN partition do not move the allocator",
			dp:   &seedDP{groups: map[uint32]*bpf.EcmpGroupInfo{5: {}}},
			want: esGroupIDBase,
		},
		{
			name: "an unreadable group table leaves the allocator at the base",
			dp:   &seedDP{groupsErr: errors.New("list failed")},
			want: esGroupIDBase,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.dp.fakeHeadend = newFakeHeadend()
			a := NewApplier(tc.dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			// The allocator has no public caller without an aliasing
			// formation, so the seeding result is read through it.
			got, err := a.evpn.allocESGroupID()
			if err != nil {
				t.Fatalf("allocESGroupID: %v", err)
			}
			if got != tc.want {
				t.Errorf("first EVPN group id = %d, want %d", got, tc.want)
			}
		})
	}
}
