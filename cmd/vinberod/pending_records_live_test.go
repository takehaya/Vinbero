package main

import (
	"context"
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

// A saved assignment whose policy is gone waits pending and rejects every
// route in its direction for its target, though its default action is
// accept: the global export assignment sends the neighbor nothing, and the
// neighbor's import assignment takes nothing from it. Deleting the
// assignments ends the rejects.
func TestPendingSavedAssignmentRejectsItsDirection(t *testing.T) {
	ctx := context.Background()
	const addr = "127.0.0.21"
	res, _ := resourceManagerAt(t, `{"vrfs":[],"bridges":[],
"runtime_bgp_peers":[{"neighbor":"127.0.0.21","peer_asn":65481,"passive":true,"families":["ipv6_unicast"]}],
"runtime_bgp_policy_assignments":[
 {"target":"global","direction":"export","policies":["gone"],"default_action":"accept"},
 {"target":"127.0.0.21","direction":"import","policies":["gone"],"default_action":"accept"}]}`)
	hub, _, pol, port := pendingLiveSpeaker(t, &config.Config{}, res)
	policySrv := server.NewBgpPolicyServer(hub, res, zap.NewNop())
	seedBootBGPPolicyServer(policySrv, pol)
	const sent, taken = "2001:db8:77::/64", "2001:db8:78::/64"
	if err := hub.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: sent, NextHop: "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	n := pendingLiveNeighbor(t, addr, port)
	if err := n.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: taken, NextHop: "2001:db8::2"}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if st, err := hub.GetPeer(ctx, addr); err == nil && st.SessionState == "established" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the saved peer %s did not come up", addr)
		}
	}
	if waitUnicastRoute(t, n, sent, 2*time.Second) {
		t.Errorf("the neighbor got %s through a pending export assignment", sent)
	}
	if hasUnicastRoute(t, hub, taken) {
		t.Errorf("the speaker took %s through a pending import assignment", taken)
	}

	for _, a := range []struct {
		target string
		dir    v1.BgpPolicyDirection
	}{{"global", v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT}, {addr, v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT}} {
		if _, err := policySrv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
			Target: a.target, Direction: a.dir, SoftReset: true,
		})); err != nil {
			t.Fatalf("delete of the pending assignment %s/%v: %v", a.target, a.dir, err)
		}
	}
	if !waitUnicastRoute(t, n, sent, 10*time.Second) {
		t.Errorf("the neighbor did not get %s after the export assignment was deleted", sent)
	}
	if !waitUnicastRoute(t, hub, taken, 10*time.Second) {
		t.Errorf("the speaker did not take %s after the import assignment was deleted", taken)
	}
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
