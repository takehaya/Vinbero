package server

import (
	"context"
	stdmaps "maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A freed index of a full peer range asks for a replay of the EVPN routes
// only, through the replayer's request (which does not block).
func TestBdPeerFreedReplayRequestsEVPN(t *testing.T) {
	var got [][]bgp.Family
	bdPeerFreedReplay(func(f []bgp.Family) { got = append(got, f) })()
	if len(got) != 1 || !slices.Equal(got[0], []bgp.Family{bgp.FamilyEVPN}) {
		t.Fatalf("requests = %v, want one EVPN replay", got)
	}
}

// The reverse entry End.DT2 looks a received frame's outer source up in is
// keyed on the peer's remote_src_addr, the source the other PE sends with,
// so its frames teach MACs for this peer. Without one it is keyed on
// src_addr, as before. BdPeerList returns the source each peer's reverse
// entry holds and the ESI the peer was created with.
func TestBdPeerCreateKeysReverseEntryOnRemoteSource(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewBdPeerServer(m)
	const esi = "01:00:00:00:00:00:00:00:01:00"
	peers := []*v1.BdPeer{
		{BdId: 100, SrcAddr: "fc00:1::1", RemoteSrcAddr: "fc00:3::3", Segments: []string{"fc00:2::1", "fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2, Esi: esi},
		{BdId: 200, SrcAddr: "fc00:1::1", Segments: []string{"fc00:2::1", "fc00:4::4"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
	}
	resp, err := s.BdPeerCreate(ctx, connect.NewRequest(&v1.BdPeerCreateRequest{Peers: peers}))
	if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Created) != 2 {
		t.Fatalf("create: %v %v", resp, err)
	}

	remotes, err := m.ListBdPeerRemotes()
	if err != nil {
		t.Fatal(err)
	}
	want := map[bpf.BdPeerKey][][bpf.IPv6AddrLen]byte{
		{BdId: 100, Index: 0}: {mustIPv6(t, "fc00:3::3")},
		{BdId: 200, Index: 0}: {mustIPv6(t, "fc00:1::1")},
	}
	if !stdmaps.EqualFunc(remotes, want, slices.Equal) {
		t.Fatalf("reverse entries = %v, want %v", remotes, want)
	}

	list, err := s.BdPeerList(ctx, connect.NewRequest(&v1.BdPeerListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	got := list.Msg.Peers
	slices.SortFunc(got, func(a, b *v1.BdPeer) int { return int(a.BdId) - int(b.BdId) })
	wantList := []*v1.BdPeer{
		peers[0],
		{BdId: 200, SrcAddr: "fc00:1::1", RemoteSrcAddr: "fc00:1::1", Segments: []string{"fc00:2::1", "fc00:4::4"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
	}
	if !sameMessages(got, wantList) {
		t.Fatalf("list = %v, want %v", got, wantList)
	}

	bad, err := s.BdPeerCreate(ctx, connect.NewRequest(&v1.BdPeerCreateRequest{Peers: []*v1.BdPeer{
		{BdId: 300, SrcAddr: "fc00:1::1", RemoteSrcAddr: "ff02::1", Segments: []string{"fc00:3::3"}},
	}}))
	if err != nil || len(bad.Msg.Errors) != 1 || len(bad.Msg.Created) != 0 {
		t.Fatalf("multicast remote_src_addr: %v %v, want one error", bad, err)
	}
}

func mustIPv6(t *testing.T, s string) [bpf.IPv6AddrLen]byte {
	t.Helper()
	a, err := bpf.ParseIPv6(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// BdPeerList shows the ESI each peer was created with, kept per slot, not
// the ESI of the reverse entry its source names: two peers with one source
// share that entry, which holds the ESI of the one created last.
func TestBdPeerListShowsEachPeersESI(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewBdPeerServer(m)
	peers := []*v1.BdPeer{
		{BdId: 100, SrcAddr: "fc00:1::1", Segments: []string{"fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2, Esi: "01:00:00:00:00:00:00:00:01:00"},
		{BdId: 100, SrcAddr: "fc00:1::1", Segments: []string{"fc00:4::4"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2, Esi: "01:00:00:00:00:00:00:00:02:00"},
		{BdId: 100, SrcAddr: "fc00:1::1", Segments: []string{"fc00:5::5"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
	}
	resp, err := s.BdPeerCreate(ctx, connect.NewRequest(&v1.BdPeerCreateRequest{Peers: peers}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("create: %v %v", resp, err)
	}
	list, err := s.BdPeerList(ctx, connect.NewRequest(&v1.BdPeerListRequest{BdId: 100}))
	if err != nil {
		t.Fatal(err)
	}
	esiBySegment := make(map[string]string)
	for _, p := range list.Msg.Peers {
		esiBySegment[p.Segments[0]] = p.Esi
	}
	want := map[string]string{"fc00:3::3": peers[0].Esi, "fc00:4::4": peers[1].Esi, "fc00:5::5": ""}
	if !stdmaps.Equal(esiBySegment, want) {
		t.Fatalf("ESI by peer = %v, want %v", esiBySegment, want)
	}
}

// A BdPeerCreate the operator repeats, as a client retry or a setup script
// run again over pinned maps does, succeeds and keeps the one peer it
// created: another slot would get its own copy of every BUM frame.
func TestBdPeerCreateRepeatedKeepsOnePeer(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewBdPeerServer(m)
	peer := &v1.BdPeer{BdId: 100, SrcAddr: "fc00:1::1", RemoteSrcAddr: "fc00:3::3", Segments: []string{"fc00:2::1", "fc00:3::3"}, Esi: "01:00:00:00:00:00:00:00:01:00"}
	for range 2 {
		resp, err := s.BdPeerCreate(ctx, connect.NewRequest(&v1.BdPeerCreateRequest{Peers: []*v1.BdPeer{peer}}))
		if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Created) != 1 {
			t.Fatalf("create: %v %v", resp, err)
		}
	}
	list, err := s.BdPeerList(ctx, connect.NewRequest(&v1.BdPeerListRequest{BdId: 100}))
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Msg.Peers) != 1 {
		t.Fatalf("%d peers after the repeat, want 1: %v", len(list.Msg.Peers), list.Msg.Peers)
	}
}

// BdPeerDelete removes the operator's peers of a bridge domain and leaves
// the flood peers BGP holds there (IMET peers) in place without reporting
// them: they are not the operator's to delete, as in BdPeerFlush.
func TestBdPeerDeleteSkipsPeersOfAnotherOwner(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewBdPeerServer(m)
	op := &v1.BdPeer{BdId: 100, SrcAddr: "fc00:1::1", Segments: []string{"fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2}
	if resp, err := s.BdPeerCreate(ctx, connect.NewRequest(&v1.BdPeerCreateRequest{Peers: []*v1.BdPeer{op}})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("create: %v %v", resp, err)
	}
	for _, seg := range []string{"fc00:4::4", "fc00:5::5", "fc00:6::6"} {
		entry, err := bdPeerEntry(&v1.BdPeer{BdId: 100, SrcAddr: "fc00:1::1", Segments: []string{seg}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.CreateBdPeerAtFreeIndexOwned(100, entry, [bpf.ESILen]byte{}, mustIPv6(t, seg), true, bpf.OwnerBGPEVPN(65000)); err != nil {
			t.Fatal(err)
		}
	}

	resp, err := s.BdPeerDelete(ctx, connect.NewRequest(&v1.BdPeerDeleteRequest{BdIds: []uint32{100}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Errors) != 0 || !slices.Equal(resp.Msg.DeletedBdIds, []uint32{100}) {
		t.Fatalf("delete = %v, want bd 100 deleted and no errors", resp.Msg)
	}
	list, err := s.BdPeerList(ctx, connect.NewRequest(&v1.BdPeerListRequest{BdId: 100}))
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, p := range list.Msg.Peers {
		left = append(left, p.Segments[0])
	}
	slices.Sort(left)
	if want := []string{"fc00:4::4", "fc00:5::5", "fc00:6::6"}; !slices.Equal(left, want) {
		t.Fatalf("peers left = %v, want the BGP peers %v", left, want)
	}
}
