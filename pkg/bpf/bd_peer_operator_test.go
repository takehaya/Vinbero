package bpf

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"
)

// An operator peer created again with the same entry and ESI keeps its one
// slot, so each BUM frame still reaches it once. A peer that differs in its
// segments or ESI, and a peer of the same entry that BGP owns, is another
// peer. The repeat leaves the slot it kept with the reverse entry it names,
// and takes over an identical peer that has no owner record.
func TestCreateOperatorBdPeerKeepsOneSlotPerPeer(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	var noESI [ESILen]byte
	esi := [ESILen]byte{0x01, 0, 0, 0, 0, 0, 0, 0, 0x01, 0}

	create := func(entry *HeadendEntry, esi [ESILen]byte, remote [IPv6AddrLen]byte) (uint16, bool) {
		t.Helper()
		i, created, err := m.CreateOperatorBdPeer(100, entry, esi, remote)
		if err != nil {
			t.Fatal(err)
		}
		return i, created
	}
	if i, created := create(rangeTestPeer(t, 1, false), noESI, rangeTestSrc(1)); i != 0 || !created {
		t.Fatalf("first create: index %d, created %v", i, created)
	}
	if i, created := create(rangeTestPeer(t, 1, false), noESI, rangeTestSrc(1)); i != 0 || created {
		t.Fatalf("repeated create: index %d, created %v, want index 0 kept", i, created)
	}
	if i, created := create(rangeTestPeer(t, 1, false), esi, rangeTestSrc(1)); i != 1 || !created {
		t.Fatalf("same entry, another ESI: index %d, created %v, want a new slot", i, created)
	}
	if i, created := create(rangeTestPeer(t, 1, false), esi, rangeTestSrc(1)); i != 1 || created {
		t.Fatalf("repeated create with the ESI: index %d, created %v, want index 1 kept", i, created)
	}
	if i, created := create(rangeTestPeer(t, 2, false), noESI, rangeTestSrc(2)); i != 2 || !created {
		t.Fatalf("other segments: index %d, created %v, want a new slot", i, created)
	}
	if i, err := m.CreateBdPeerAtFreeIndexOwned(100, rangeTestPeer(t, 3, false), noESI, rangeTestSrc(3), false, OwnerBGPEVPN(65000)); err != nil || i != 3 {
		t.Fatalf("BGP peer: index %d, %v", i, err)
	}
	if i, created := create(rangeTestPeer(t, 3, false), noESI, rangeTestSrc(3)); i != 4 || !created {
		t.Fatalf("entry of a BGP peer: index %d, created %v, want a slot of its own", i, created)
	}
	// The repeat names another remote source: it becomes the slot's only
	// reverse entry, so the source given before teaches no MAC for it.
	if i, created := create(rangeTestPeer(t, 2, false), noESI, rangeTestSrc(9)); i != 2 || created {
		t.Fatalf("repeat with another remote source: index %d, created %v", i, created)
	}
	var rv BdPeerReverseVal
	if err := m.objs.BdPeerReverseMap.Lookup(&BdPeerReverseKey{BdId: 100, SrcAddr: rangeTestSrc(9)}, &rv); err != nil || rv.Index != 2 {
		t.Fatalf("reverse entry of the repeat: %+v, %v, want index 2", rv, err)
	}
	if err := m.objs.BdPeerReverseMap.Lookup(&BdPeerReverseKey{BdId: 100, SrcAddr: rangeTestSrc(2)}, &rv); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("reverse entry of the source given before: %+v, %v, want none", rv, err)
	}

	// A peer left without an owner record, as pins of a version without
	// them hold, is the operator's: the repeat takes it over.
	if err := m.bdPeerOwners.Delete(&BdPeerKey{BdId: 100, Index: 2}); err != nil {
		t.Fatal(err)
	}
	if i, created := create(rangeTestPeer(t, 2, false), noESI, rangeTestSrc(9)); i != 2 || created {
		t.Fatalf("repeat of an ownerless peer: index %d, created %v, want index 2 kept", i, created)
	}
	if tag, ok, err := m.GetBdPeerOwner(100, 2); err != nil || !ok || tag != OwnerRPC {
		t.Fatalf("owner of the kept slot: %q %v %v, want %q", tag, ok, err, OwnerRPC)
	}

	peers, err := m.ListBdPeers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 5 {
		t.Fatalf("%d peers, want 5: %v", len(peers), peers)
	}
	var slots uint32
	if err := m.objs.BdFloodSlotsMap.Lookup(uint32(100), &slots); err != nil {
		t.Fatal(err)
	}
	if want := uint32(0b11111); slots != want {
		t.Fatalf("flood slots %#b, want %#b", slots, want)
	}
}
