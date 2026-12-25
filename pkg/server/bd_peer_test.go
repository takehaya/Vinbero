package server

import (
	"context"
	stdmaps "maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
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
