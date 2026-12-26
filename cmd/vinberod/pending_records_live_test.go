package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
)

// pendingLiveSpeaker starts the speaker of a test as vinberod starts it:
// policies, then peers, then listening, on a free loopback port.
func pendingLiveSpeaker(t *testing.T, cfg *config.Config, res *netresource.ResourceManager) (*gobgp.Session, *server.BgpPeerServer, *bootBGPPolicyPlan, int32) {
	t.Helper()
	ctx := context.Background()
	lg := zap.NewNop()
	pol, err := prepareBootBGPPolicies(cfg, res, lg)
	if err != nil {
		t.Fatalf("prepareBootBGPPolicies: %v", err)
	}
	plan, err := prepareBootBGPPeers(cfg, false, res, pol, fakeBootProber{}, lg)
	if err != nil {
		t.Fatalf("prepareBootBGPPeers: %v", err)
	}
	port := freeLoopbackPort(t)
	hub := gobgp.NewSession(lg)
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: port, DeferListen: true}); err != nil {
		t.Fatalf("speaker Start: %v", err)
	}
	t.Cleanup(func() { _ = hub.Stop(context.Background()) })
	peerSrv := server.NewBgpPeerServer(hub, res, lg)
	if err := applyBootBGPPolicies(ctx, hub, pol); err != nil {
		t.Fatalf("applyBootBGPPolicies: %v", err)
	}
	if err := applyBootBGPPeersThenListen(ctx, hub, plan, peerSrv, nil, lg); err != nil {
		t.Fatalf("applyBootBGPPeersThenListen: %v", err)
	}
	return hub, peerSrv, pol, port
}

// pendingLiveNeighbor starts a neighbor at addr that dials the speaker on
// port with IPv6 unicast.
func pendingLiveNeighbor(t *testing.T, addr string, port int32) *gobgp.Session {
	t.Helper()
	ctx := context.Background()
	n := gobgp.NewSession(zap.NewNop())
	if err := n.Start(ctx, bgp.GlobalConfig{LocalASN: 65481, RouterID: addr, ListenPort: -1}); err != nil {
		t.Fatalf("neighbor %s Start: %v", addr, err)
	}
	t.Cleanup(func() { _ = n.Stop(context.Background()) })
	if err := n.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65480, LocalAddress: addr, RemotePort: uint16(port),
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: []bgp.Family{bgp.FamilyIPv6Unicast},
	}); err != nil {
		t.Fatalf("neighbor %s AddPeer: %v", addr, err)
	}
	return n
}

func hasUnicastRoute(t *testing.T, s *gobgp.Session, prefix string) bool {
	t.Helper()
	found := false
	if err := s.ListRoutes(bgp.FamilyIPv6Unicast, func(ev bgp.RouteEvent) {
		if ev.Unicast != nil && ev.Unicast.Prefix == prefix {
			found = true
		}
	}); err != nil {
		t.Fatalf("ListRoutes: %v", err)
	}
	return found
}

func waitUnicastRoute(t *testing.T, s *gobgp.Session, prefix string, within time.Duration) bool {
	t.Helper()
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if hasUnicastRoute(t, s, prefix) {
			return true
		}
	}
	return false
}

// A saved peer whose peer group is gone waits pending, and its address stays
// shut while it waits: a dynamic neighbor range of the config that covers it
// does not admit it, as the peer it describes (administratively down) would
// not have been. Another address of the range comes up. Deleting the record
// lifts the hold and ends nothing else.
func TestPendingSavedPeerInsideADynamicRangeIsNotAdmitted(t *testing.T) {
	ctx := context.Background()
	const held, other = "127.0.0.21", "127.0.0.22"
	res, _ := resourceManagerAt(t, `{"vrfs":[],"bridges":[],"runtime_bgp_peers":[{"neighbor":"127.0.0.21","peer_group":"gone","admin_down":true}]}`)
	cfg := &config.Config{BGP: config.BGPConfig{
		PeerGroups: []config.BGPPeerGroupConfig{{Name: "accept", Families: []string{"ipv6_unicast"}, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1}},
		DynamicNeighbors: []config.BGPDynamicNeighborConfig{{
			Prefix: "127.0.0.0/24", PeerGroup: "accept", MaxDynamicPeers: 4, AllowOpenImport: true,
		}},
	}}
	hub, peerSrv, _, port := pendingLiveSpeaker(t, cfg, res)
	const prefix = "2001:db8:77::/64"
	if err := hub.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: prefix, NextHop: "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	heldN := pendingLiveNeighbor(t, held, port)
	otherN := pendingLiveNeighbor(t, other, port)

	// The range works: the other address comes up and gets the route.
	if !waitUnicastRoute(t, otherN, prefix, 15*time.Second) {
		t.Fatalf("%s, another address of the range, did not get %s", other, prefix)
	}
	if hasUnicastRoute(t, heldN, prefix) {
		t.Errorf("%s, the address of a pending saved peer, got %s", held, prefix)
	}
	if st, err := hub.GetPeer(ctx, held); err == nil && st.SessionState == "established" {
		t.Errorf("%s, the address of a pending saved peer, is established (dynamic %v)", held, st.Dynamic)
	}

	list, err := peerSrv.PeerList(ctx, connect.NewRequest(&v1.PeerListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, p := range list.Msg.GetPeers() {
		if p.GetNeighbor() == held {
			rows++
			if p.GetPendingReason() == "" {
				t.Errorf("the row of %s has no pending reason", held)
			}
		}
	}
	if rows != 1 {
		t.Errorf("PeerList has %d rows for %s, want one", rows, held)
	}

	if _, err := peerSrv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: held})); err != nil {
		t.Fatalf("PeerDelete of the pending peer: %v", err)
	}
	if st, err := hub.GetPeer(ctx, held); err == nil && !st.Dynamic {
		t.Errorf("the speaker still holds %s after its record was deleted", held)
	}
	if len(res.RuntimeBgpPeers()) != 0 {
		t.Errorf("saved peers after the delete = %+v, want none", res.RuntimeBgpPeers())
	}
	if st, err := hub.GetPeer(ctx, other); err != nil || st.SessionState != "established" {
		t.Errorf("%s after the delete: %+v, %v; want it still established", other, st, err)
	}
}

// A saved assignment whose policy is gone waits pending and lets nothing
// through, though its default action is accept. The import assignment of
// peer .21 keeps it administratively down, with the reason in its row, and
// it cannot be enabled; the one of .25 keeps that address out of the
// dynamic range, while .22 comes up through the range; the global export
// assignment sends nothing. Deleting each assignment ends what it closed.
func TestPendingSavedAssignmentLetsNothingThrough(t *testing.T) {
	ctx := context.Background()
	const addr, ranged, other = "127.0.0.21", "127.0.0.25", "127.0.0.22"
	res, _ := resourceManagerAt(t, `{"vrfs":[],"bridges":[],
"runtime_bgp_peers":[{"neighbor":"127.0.0.21","peer_asn":65481,"passive":true,"families":["ipv6_unicast"]}],
"runtime_bgp_policy_assignments":[
 {"target":"global","direction":"export","policies":["gone"],"default_action":"accept"},
 {"target":"127.0.0.25","direction":"import","policies":["gone"],"default_action":"accept"},
 {"target":"127.0.0.21","direction":"import","policies":["gone"],"default_action":"accept"}]}`)
	cfg := &config.Config{BGP: config.BGPConfig{
		PeerGroups:       []config.BGPPeerGroupConfig{{Name: "accept", Families: []string{"ipv6_unicast"}, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1}},
		DynamicNeighbors: []config.BGPDynamicNeighborConfig{{Prefix: "127.0.0.0/24", PeerGroup: "accept", MaxDynamicPeers: 4, AllowOpenImport: true}},
	}}
	hub, peerSrv, pol, port := pendingLiveSpeaker(t, cfg, res)
	policySrv := server.NewBgpPolicyServer(hub, res, zap.NewNop())
	seedBootBGPPolicyServer(policySrv, pol, peerSrv)
	const sent, taken = "2001:db8:77::/64", "2001:db8:78::/64"
	if err := hub.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: sent, NextHop: "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	neighbors := map[string]*gobgp.Session{}
	for _, a := range []string{addr, ranged, other} {
		neighbors[a] = pendingLiveNeighbor(t, a, port)
		if err := neighbors[a].AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: taken, NextHop: "2001:db8::2"}); err != nil {
			t.Fatal(err)
		}
	}
	if !waitUnicastRoute(t, hub, taken, 15*time.Second) {
		t.Fatalf("%s did not come up through the range", other)
	}
	if hasUnicastRoute(t, neighbors[other], sent) {
		t.Errorf("%s got %s through a pending global export assignment", other, sent)
	}
	if _, err := peerSrv.PeerEnable(ctx, connect.NewRequest(&v1.PeerEnableRequest{Neighbor: addr})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("PeerEnable of the held peer = %v, want FailedPrecondition", err)
	}
	if _, err := peerSrv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: addr})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("PeerDelete of the held peer = %v, want FailedPrecondition", err)
	}
	if _, err := peerSrv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{Neighbor: ranged, PeerAsn: 65481}})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("PeerAdd at a held address = %v, want FailedPrecondition", err)
	}
	for _, a := range []string{addr, ranged} {
		if st, err := hub.GetPeer(ctx, a); err == nil && st.SessionState == "established" {
			t.Fatalf("%s, held by a pending assignment, is established", a)
		}
	}
	got, err := peerSrv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: addr}))
	if err != nil || !strings.Contains(got.Msg.GetPeer().GetPendingReason(), "import policy assignment of 127.0.0.21 is pending") {
		t.Fatalf("held peer = %v, %v; want the assignment as its reason", got, err)
	}

	deleteAssignment := func(target string, dir v1.BgpPolicyDirection) {
		t.Helper()
		if _, err := policySrv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
			Target: target, Direction: dir, SoftReset: true,
		})); err != nil {
			t.Fatalf("delete of the pending assignment %s/%v: %v", target, dir, err)
		}
	}
	for _, a := range []string{addr, ranged} {
		deleteAssignment(a, v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT)
		if !waitEstablished(t, hub, a, 15*time.Second) {
			t.Fatalf("%s did not come up after its import assignment was deleted", a)
		}
	}
	deleteAssignment("global", v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT)
	if !waitUnicastRoute(t, neighbors[addr], sent, 10*time.Second) {
		t.Errorf("%s did not get %s after the export assignment was deleted", addr, sent)
	}
}

func waitEstablished(t *testing.T, s *gobgp.Session, addr string, within time.Duration) bool {
	t.Helper()
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if st, err := s.GetPeer(context.Background(), addr); err == nil && st.SessionState == "established" {
			return true
		}
	}
	return false
}

// The covering range is added after startup. The pending, more specific
// range keeps its addresses until its saved record is deleted.
func TestPendingRangeInsideLaterDynamicRange(t *testing.T) {
	ctx := context.Background()
	res, _ := resourceManagerAt(t, `{"vrfs":[],"bridges":[],"runtime_bgp_dynamic_neighbors":[{"prefix":"127.0.0.16/28","peer_group":"gone","allow_open_import":true}]}`)
	cfg := &config.Config{BGP: config.BGPConfig{
		PeerGroups: []config.BGPPeerGroupConfig{{Name: "accept", Families: []string{"ipv6_unicast"}}},
	}}
	hub, srv, _, port := pendingLiveSpeaker(t, cfg, res)
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
		Prefix: "127.0.0.0/24", PeerGroup: "accept", AllowOpenImport: true,
	}})); err != nil {
		t.Fatal(err)
	}
	const prefix = "2001:db8:77::/64"
	if err := hub.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: prefix, NextHop: "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	held := pendingLiveNeighbor(t, "127.0.0.21", port)
	other := pendingLiveNeighbor(t, "127.0.0.33", port)
	if !waitUnicastRoute(t, other, prefix, 15*time.Second) {
		t.Fatal("address outside the pending range did not receive the prefix")
	}
	if waitUnicastRoute(t, held, prefix, time.Second) {
		t.Error("pending range admitted a session through its covering range")
	}
	if _, err := srv.DynamicNeighborDelete(ctx, connect.NewRequest(&v1.DynamicNeighborDeleteRequest{Prefix: "127.0.0.16/28"})); err != nil {
		t.Fatal(err)
	}
	if !waitUnicastRoute(t, held, prefix, 15*time.Second) {
		t.Error("deleting the pending range did not lift the exclusion")
	}
}
