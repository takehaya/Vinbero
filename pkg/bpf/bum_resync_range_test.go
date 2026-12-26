package bpf

import (
	"testing"

	"go.uber.org/zap"
)

// Only a write of a flood slot rebuilds the bridge domain's xdp BUM state:
// the devmaps are built from the flood slots alone, so the writes of the
// unicast and Ethernet Segment ranges an RT2 or a segment makes, creates,
// in-place updates and deletes alike, cannot change them.
func TestBumDevmapsRebuiltOnlyForFloodSlotWrites(t *testing.T) {
	h := newXDPBumHelper(t)
	builds := 0
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { builds++; return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: 1}, nil
	}, zap.NewNop())
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	h.bumAC(1)

	var noESI [ESILen]byte
	owner := OwnerBGPEVPN(65000)
	peer := func(flags uint8, last byte) *HeadendEntry {
		e := &HeadendEntry{Mode: uint8(l2EncapMode), NumSegments: 1, Flags: flags}
		e.Segments[0] = [IPv6AddrLen]byte{0xfc, 0, 15: last}
		return e
	}
	remote := [IPv6AddrLen]byte{0xfd, 0, 15: 2}

	builds = 0
	idx, err := h.mapOps.CreateBdPeerAtFreeIndexOwned(bumTestBD, peer(HeadendFlagFloodExclude, 2), noESI, remote, true, owner)
	if err != nil || !UnicastPeerRange.Contains(idx) {
		t.Fatalf("unicast peer at %d: %v", idx, err)
	}
	if err := h.mapOps.CreateBdPeerOwned(bumTestBD, idx, peer(HeadendFlagFloodExclude, 2), [ESILen]byte{1}, remote, true, owner); err != nil {
		t.Fatal(err)
	}
	if errs := h.mapOps.UpdateBdPeersOwned(bumTestBD, []BdPeerUpdate{{Index: idx, Entry: peer(HeadendFlagFloodExclude, 2)}}, owner); errs[0] != nil {
		t.Fatal(errs[0])
	}
	if err := h.mapOps.CreateBdPeerOwned(bumTestBD, EsPeerIndexBase, peer(HeadendFlagFloodExclude, 3), [ESILen]byte{1}, [IPv6AddrLen]byte{}, false, owner); err != nil {
		t.Fatal(err)
	}
	for _, i := range []uint16{idx, EsPeerIndexBase} {
		if _, err := h.mapOps.DeleteBdPeerOwned(bumTestBD, i, owner); err != nil {
			t.Fatal(err)
		}
	}
	if builds != 0 {
		t.Errorf("writes of the unicast and Ethernet Segment ranges rebuilt the BUM state %d times, want 0", builds)
	}
	// The operator's unicast peers, one created twice, removed by segment
	// and by flush.
	builds = 0
	for _, last := range []byte{6, 7, 7} {
		if _, _, err := h.mapOps.CreateOperatorBdPeer(bumTestBD, peer(HeadendFlagFloodExclude, last), noESI, [IPv6AddrLen]byte{0xfd, 15: last}); err != nil {
			t.Fatal(err)
		}
	}
	seg := peer(HeadendFlagFloodExclude, 6).Segments[0]
	if _, matched, err := h.mapOps.DeleteBdPeerIfFirstSegment(bumTestBD, UnicastPeerIndexBase, seg); err != nil || !matched {
		t.Fatalf("delete by segment: matched=%v, %v", matched, err)
	}
	if n, err := h.mapOps.FlushBdPeers(bumTestBD); err != nil || n != 1 {
		t.Fatalf("flush removed %d peers, %v; want 1", n, err)
	}
	if builds != 0 {
		t.Errorf("an operator's unicast peers' creates and removals rebuilt the BUM state %d times, want 0", builds)
	}

	flood, err := h.mapOps.CreateBdPeerAtFreeIndexOwned(bumTestBD, peer(0, 4), noESI, [IPv6AddrLen]byte{}, false, owner)
	if err != nil || !FloodPeerRange.Contains(flood) {
		t.Fatalf("flood peer at %d: %v", flood, err)
	}
	if builds != 1 {
		t.Errorf("a flood peer's create rebuilt the BUM state %d times, want 1", builds)
	}
	if got := len(devmapEntries(t, h.objs.BumFloodMap, bumTestBD)); got != 2 {
		t.Errorf("flood devmap has %d entries, want the AC and the flood peer", got)
	}
	errs := h.mapOps.UpdateBdPeersOwned(bumTestBD, []BdPeerUpdate{{Index: flood, Entry: peer(0, 5)}}, owner)
	if errs[0] != nil {
		t.Fatal(errs[0])
	}
	if _, err := h.mapOps.DeleteBdPeerOwned(bumTestBD, flood, owner); err != nil {
		t.Fatal(err)
	}
	if builds != 3 {
		t.Errorf("a flood peer's create, update and delete rebuilt the BUM state %d times, want 3", builds)
	}
	if _, err := h.mapOps.CreateBdPeerAtFreeIndex(bumTestBD, peer(0, 8), noESI, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	builds = 0
	if n, err := h.mapOps.FlushBdPeers(bumTestBD); err != nil || n != 1 {
		t.Fatalf("flush removed %d peers, %v; want 1", n, err)
	}
	if builds != 1 {
		t.Errorf("a flush of a flood peer rebuilt the BUM state %d times, want 1", builds)
	}
}
