package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/bgptest"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
)

// pendingLiveSpeaker starts the speaker of a test as vinberod starts it:
// policies, then peers, then listening, on a free loopback port.
func pendingLiveSpeaker(t *testing.T, cfg *config.Config, res *netresource.ResourceManager) (*gobgp.Session, *server.BgpPeerServer, *bootBGPPolicyPlan, int32) {
	t.Helper()
	return pendingLiveSpeakerOnPort(t, cfg, res, 0)
}

func pendingLiveSpeakerOnPort(t *testing.T, cfg *config.Config, res *netresource.ResourceManager, first int32) (*gobgp.Session, *server.BgpPeerServer, *bootBGPPolicyPlan, int32) {
	t.Helper()
	ctx := context.Background()
	lg := zap.NewNop()
	var hub *gobgp.Session
	var peerSrv *server.BgpPeerServer
	var pol *bootBGPPolicyPlan
	port := bgptest.Listen(t, first, func(port int32) error {
		// Applying a plan records which peers and ranges must wait. Rebuild
		// it with the session if another listener took the port.
		var err error
		pol, err = prepareBootBGPPolicies(cfg, res, lg)
		if err != nil {
			t.Fatalf("prepareBootBGPPolicies: %v", err)
		}
		plan, err := prepareBootBGPPeers(cfg, false, res, pol, fakeBootProber{}, lg)
		if err != nil {
			t.Fatalf("prepareBootBGPPeers: %v", err)
		}
		hub = gobgp.NewSession(lg)
		if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: port, DeferListen: true}); err != nil {
			t.Fatalf("speaker Start: %v", err)
		}
		peerSrv = server.NewBgpPeerServer(hub, res, lg)
		if err := applyBootBGPPolicies(ctx, hub, pol); err != nil {
			_ = hub.Stop(ctx)
			t.Fatalf("applyBootBGPPolicies: %v", err)
		}
		if err := applyBootBGPPeersThenListen(ctx, hub, plan, peerSrv, nil, lg); err != nil {
			_ = hub.Stop(ctx)
			return err
		}
		return nil
	})
	t.Cleanup(func() { _ = hub.Stop(ctx) })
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
// it cannot be enabled; the one of .25 holds that address with an
// administratively down neighbor, which the dynamic range does not take
// over, while .22 comes up through the range; the global export assignment
// sends nothing. Deleting each assignment ends what it closed.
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
	for _, a := range []string{addr, ranged} {
		got, err := peerSrv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: a}))
		if err != nil || !strings.Contains(got.Msg.GetPeer().GetPendingReason(), "import policy assignment of "+a+" is pending") {
			t.Fatalf("held address %s = %v, %v; want the assignment as its reason", a, got, err)
		}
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

// A range that covers a pending range waits, with the reason in its row,
// so that it does not admit the pending range's addresses; a range beside
// it works, and a covering range added later is refused while either
// waits.
func TestRangeCoveringAPendingRangeWaits(t *testing.T) {
	ctx := context.Background()
	res, _ := resourceManagerAt(t, `{"vrfs":[],"bridges":[],"runtime_bgp_dynamic_neighbors":[{"prefix":"127.0.0.16/28","peer_group":"gone","allow_open_import":true}]}`)
	cfg := &config.Config{BGP: config.BGPConfig{
		PeerGroups: []config.BGPPeerGroupConfig{{Name: "accept", Families: []string{"ipv6_unicast"}, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1}},
		DynamicNeighbors: []config.BGPDynamicNeighborConfig{
			{Prefix: "127.0.0.0/24", PeerGroup: "accept", AllowOpenImport: true},
			{Prefix: "127.0.1.0/24", PeerGroup: "accept", AllowOpenImport: true},
		},
	}}
	hub, srv, _, port := pendingLiveSpeaker(t, cfg, res)
	const prefix = "2001:db8:77::/64"
	if err := hub.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: prefix, NextHop: "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	held := pendingLiveNeighbor(t, "127.0.0.21", port)
	beside := pendingLiveNeighbor(t, "127.0.1.33", port)
	if !waitUnicastRoute(t, beside, prefix, 15*time.Second) {
		t.Fatal("an address of the range beside it did not receive the prefix")
	}
	if waitUnicastRoute(t, held, prefix, time.Second) {
		t.Error("an address of the pending range came up through the covering range")
	}
	list, err := srv.DynamicNeighborList(ctx, connect.NewRequest(&v1.DynamicNeighborListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, dn := range list.Msg.GetDynamicNeighbors() {
		if waits := dn.GetPrefix() != "127.0.1.0/24"; waits != (dn.GetPendingReason() != "") {
			t.Errorf("range %s: pending reason %q", dn.GetPrefix(), dn.GetPendingReason())
		}
	}
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
		Prefix: "127.0.0.0/16", PeerGroup: "accept", AllowOpenImport: true,
	}})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a covering range added later = %v, want FailedPrecondition", err)
	}
	if _, err := srv.DynamicNeighborDelete(ctx, connect.NewRequest(&v1.DynamicNeighborDeleteRequest{Prefix: "127.0.0.16/28"})); err != nil {
		t.Fatal(err)
	}
	// The range of the config waits until the next start, and so does a
	// range that covers it.
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
		Prefix: "127.0.0.0/16", PeerGroup: "accept", AllowOpenImport: true,
	}})); err == nil || !strings.Contains(err.Error(), "waiting dynamic neighbor range 127.0.0.0/24") {
		t.Errorf("a range over the waiting range of the config = %v, want it refused, naming that range", err)
	}
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
		Prefix: "127.0.0.16/28", PeerGroup: "accept", AllowOpenImport: true,
	}})); err != nil {
		t.Fatalf("adding the range again in a group that exists: %v", err)
	}
	if !waitUnicastRoute(t, held, prefix, 15*time.Second) {
		t.Error("the range added again did not admit its address")
	}
}

// A saved peer whose group is gone and a saved assignment of its address
// whose policy is gone share one neighbor. Setting or deleting the
// assignment, then deleting the peer, leaves the address free.
func TestPendingPeerAndAssignmentOfOneAddressEndFree(t *testing.T) {
	ctx := context.Background()
	const addr = "127.0.0.21"
	res, _ := resourceManagerAt(t, `{"vrfs":[],"bridges":[],
"runtime_bgp_peers":[{"neighbor":"127.0.0.21","peer_asn":65481,"peer_group":"gone"}],
"runtime_bgp_policy_assignments":[{"target":"127.0.0.21","direction":"import","policies":["gone"],"default_action":"accept"}]}`)
	cfg := &config.Config{BGP: config.BGPConfig{
		PeerGroups: []config.BGPPeerGroupConfig{{Name: "accept", Families: []string{"ipv6_unicast"}}},
	}}
	// Force a failed bind after the first plan installs the pending
	// neighbor. The new session must restore both holds on the address.
	busy := bgptest.BusyPort(t)
	hub, peerSrv, pol, port := pendingLiveSpeakerOnPort(t, cfg, res, busy)
	if port == busy {
		t.Fatalf("speaker used occupied port %d", busy)
	}
	policySrv := server.NewBgpPolicyServer(hub, res, zap.NewNop())
	seedBootBGPPolicyServer(policySrv, pol, peerSrv)

	if _, err := peerSrv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: addr})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerDelete before the assignment = %v, want FailedPrecondition", err)
	}
	if _, err := policySrv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target: addr, Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
	})); err != nil {
		t.Fatalf("assignment delete: %v", err)
	}
	if st, err := hub.GetPeer(ctx, addr); err != nil || !st.AdminDown {
		t.Fatalf("the pending peer lost its hold with the assignment: %+v, %v", st, err)
	}
	if _, err := peerSrv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: addr})); err != nil {
		t.Fatalf("PeerDelete of the pending peer: %v", err)
	}
	if st, err := hub.GetPeer(ctx, addr); err == nil {
		t.Errorf("after both records are deleted the speaker still has a neighbor at %s: admin_down=%v state=%s", addr, st.AdminDown, st.SessionState)
	}
	list, err := peerSrv.PeerList(ctx, connect.NewRequest(&v1.PeerListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list.Msg.GetPeers() {
		if p.GetNeighbor() == addr {
			t.Errorf("PeerList still shows %s with no saved record: admin_state=%s", addr, p.GetAdminState())
		}
	}
	if _, err := peerSrv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{Neighbor: addr, PeerAsn: 65481}})); err != nil {
		t.Errorf("PeerAdd at %s after both records are deleted: %v", addr, err)
	}
}

// A peer group of the config that names a pending policy, or a peer of the
// config that joins a pending group, still stops the start before the
// listener opens: GoBGP refuses the group or the peer.
func TestConfigNamingAPendingRecordStopsTheStart(t *testing.T) {
	ctx := context.Background()
	res, _ := resourceManagerAt(t, `{"vrfs":[],"bridges":[],
"runtime_bgp_policies":[{"name":"rt-pol","statements":[{"name":"10","conditions":{"prefix_set":{"name":"gone-set"}},"actions":{"disposition":"accept"}}]}],
"runtime_bgp_peer_groups":[{"name":"rt-group","peer_asn":65003,"families":["ipv6_unicast"],"import_policies":["gone-policy"]}]}`)
	for _, c := range []struct {
		cfg  *config.Config
		want string
	}{
		{&config.Config{BGP: config.BGPConfig{PeerGroups: []config.BGPPeerGroupConfig{{
			Name: "pg-cfg", PeerASN: 65010, Families: []string{"ipv6_unicast"}, ImportPolicies: []string{"rt-pol"},
		}}}}, `policy not found: import policy "rt-pol"`},
		{&config.Config{BGP: config.BGPConfig{Peers: []config.BGPPeerConfig{{
			Neighbor: "192.0.2.9", PeerGroup: "rt-group",
		}}}}, `peer_group "rt-group" not found`},
	} {
		name, cfg := c.want, c.cfg
		lg := zap.NewNop()
		pol, err := prepareBootBGPPolicies(cfg, res, lg)
		if err != nil {
			t.Fatalf("%s: prepareBootBGPPolicies: %v", name, err)
		}
		plan, err := prepareBootBGPPeers(cfg, false, res, pol, fakeBootProber{}, lg)
		if err == nil {
			hub := gobgp.NewSession(lg)
			if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: -1}); err != nil {
				t.Fatal(err)
			}
			if err = applyBootBGPPolicies(ctx, hub, pol); err == nil {
				err = applyBootBGPPeersThenListen(ctx, hub, plan, nil, nil, lg)
			}
			_ = hub.Stop(ctx)
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("start = %v, want it stopped with %s", err, name)
		}
	}
}

// A saved group that a waiting range of the config names cannot be changed
// or deleted while the range waits: GoBGP does not have the range to check
// the group against, and a group the range does not fit would stop the next
// start. After the refusal the next start works and installs the range.
func TestGroupOfAWaitingConfigRangeIsNotChanged(t *testing.T) {
	ctx := context.Background()
	res, path := resourceManagerAt(t, `{"vrfs":[],"bridges":[],
"runtime_bgp_peer_groups":[{"name":"live","default_import_action":"reject","families":["ipv6_unicast"]}],
"runtime_bgp_dynamic_neighbors":[{"prefix":"127.0.0.16/28","peer_group":"gone","allow_open_import":true}]}`)
	cfg := &config.Config{BGP: config.BGPConfig{
		DynamicNeighbors: []config.BGPDynamicNeighborConfig{{Prefix: "127.0.0.0/24", PeerGroup: "live"}},
	}}
	hub, srv, _, _ := pendingLiveSpeaker(t, cfg, res)
	if _, err := srv.DynamicNeighborDelete(ctx, connect.NewRequest(&v1.DynamicNeighborDeleteRequest{Prefix: "127.0.0.16/28"})); err != nil {
		t.Fatal(err)
	}
	open := &v1.BgpPeerGroupConfig{Name: "live", Families: []string{"ipv6_unicast"}}
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: open})); connect.CodeOf(err) != connect.CodeFailedPrecondition ||
		!strings.Contains(err.Error(), "range 127.0.0.0/24 of the config waits") || !strings.Contains(err.Error(), "restart vinberod") {
		t.Fatalf("put of the group of a waiting config range = %v, want it refused, naming the range", err)
	}
	if _, err := srv.PeerGroupDelete(ctx, connect.NewRequest(&v1.PeerGroupDeleteRequest{Name: "live"})); connect.CodeOf(err) != connect.CodeFailedPrecondition ||
		!strings.Contains(err.Error(), "range 127.0.0.0/24 of the config waits") || !strings.Contains(err.Error(), "restart vinberod") {
		t.Fatalf("delete of the group of a waiting config range = %v, want it refused, naming the range", err)
	}
	if err := hub.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	disk, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	hub, srv, _, _ = pendingLiveSpeaker(t, cfg, disk)
	if ranges, err := hub.ListDynamicNeighbors(ctx); err != nil || len(ranges) != 1 {
		t.Fatalf("ranges after the restart = %v, %v; want the range of the config", ranges, err)
	}
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: open})); !errors.Is(err, bgp.ErrDynamicNeighborOpenImport) {
		t.Errorf("put of the group of an installed range without import protection = %v, want %v", err, bgp.ErrDynamicNeighborOpenImport)
	}
}

// heldPendingPeerState saves a peer whose group is gone, and an import and
// an export assignment of its address whose policy is gone.
const heldPendingPeerState = `{"vrfs":[],"bridges":[],
"runtime_bgp_peers":[{"neighbor":"127.0.0.21","peer_asn":65481,"peer_group":"gone","passive":true}],
"runtime_bgp_policy_assignments":[
 {"target":"127.0.0.21","direction":"import","policies":["gone"],"default_action":"accept"},
 {"target":"127.0.0.21","direction":"export","policies":["gone"],"default_action":"accept"}]}`

// heldPendingPeerConfig has a dynamic neighbor range that covers the
// address of heldPendingPeerState.
func heldPendingPeerConfig() *config.Config {
	return &config.Config{BGP: config.BGPConfig{
		PeerGroups:       []config.BGPPeerGroupConfig{{Name: "accept", Families: []string{"ipv6_unicast"}, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1}},
		DynamicNeighbors: []config.BGPDynamicNeighborConfig{{Prefix: "127.0.0.0/24", PeerGroup: "accept", AllowOpenImport: true}},
	}}
}

// pendingPeerRow is the PeerList row of addr; it fails the test unless the
// row is administratively down and its reason has each of want.
func pendingPeerRow(t *testing.T, srv *server.BgpPeerServer, addr string, want ...string) *v1.BgpPeerStatus {
	t.Helper()
	list, err := srv.PeerList(context.Background(), connect.NewRequest(&v1.PeerListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list.Msg.GetPeers() {
		if p.GetNeighbor() != addr {
			continue
		}
		if p.GetAdminState() != "down" || !p.GetAdminDown() {
			t.Errorf("row of %s: admin_state=%s admin_down=%v, want it down as GoBGP has it", addr, p.GetAdminState(), p.GetAdminDown())
		}
		for _, w := range want {
			if !strings.Contains(p.GetPendingReason(), w) {
				t.Errorf("row of %s: reason %q does not name %q", addr, p.GetPendingReason(), w)
			}
		}
		return p
	}
	t.Fatalf("PeerList has no row of %s", addr)
	return nil
}

// The first way to take in a pending peer held by pending assignments:
// give back what the records name, with the API, and restart. Nothing is
// deleted, and a remote that retries meanwhile does not come in through
// the range that covers the address; after the restart it is the peer.
func TestPendingPeerIsTakenInByGivingBackWhatItNames(t *testing.T) {
	ctx := context.Background()
	const addr = "127.0.0.21"
	res, path := resourceManagerAt(t, heldPendingPeerState)
	cfg := heldPendingPeerConfig()
	hub, peerSrv, pol, port := pendingLiveSpeaker(t, cfg, res)
	policySrv := server.NewBgpPolicyServer(hub, res, zap.NewNop())
	seedBootBGPPolicyServer(policySrv, pol, peerSrv)
	pendingPeerRow(t, peerSrv, addr, `peer group "gone"`, "import policy assignment", "export policy assignment")
	remote := pendingLiveNeighbor(t, addr, port)

	if _, err := peerSrv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: &v1.BgpPeerGroupConfig{
		Name: "gone", Families: []string{"ipv6_unicast"}, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
	}})); err != nil {
		t.Fatalf("PeerGroupPut of the missing group: %v", err)
	}
	if _, err := policySrv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{Policy: &v1.BgpRoutePolicy{
		Name: "gone", Statements: []*v1.BgpPolicyStatement{{Name: "10", Actions: &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT}}},
	}})); err != nil {
		t.Fatalf("BgpPolicyPut of the missing policy: %v", err)
	}
	if waitEstablished(t, hub, addr, 3*time.Second) {
		t.Fatal("the remote came in before the restart")
	}
	_ = remote.Stop(ctx)
	if err := hub.Stop(ctx); err != nil {
		t.Fatal(err)
	}

	disk, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	hub, peerSrv, _, port = pendingLiveSpeaker(t, cfg, disk)
	pendingLiveNeighbor(t, addr, port)
	if !waitEstablished(t, hub, addr, 15*time.Second) {
		t.Fatal("the peer did not come up after the restart")
	}
	if st, err := hub.GetPeer(ctx, addr); err != nil || st.Dynamic || st.PeerGroup != "gone" {
		t.Errorf("after the restart %s = %+v, %v; want the saved peer of group gone", addr, st, err)
	}
	got, err := peerSrv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: addr}))
	if err != nil || got.Msg.GetPeer().GetPendingReason() != "" {
		t.Errorf("after the restart PeerGet = %v, %v; want it no longer pending", got, err)
	}
}

// The second way deletes: with the remote stopped first, delete both
// assignments, then the pending peer, and add the peer again. The row
// names what holds the address at each step, and the remote comes back
// as the peer, not through the range.
func TestPendingPeerIsReplacedAfterTheRemoteStops(t *testing.T) {
	ctx := context.Background()
	const addr = "127.0.0.21"
	res, _ := resourceManagerAt(t, heldPendingPeerState)
	hub, peerSrv, pol, port := pendingLiveSpeaker(t, heldPendingPeerConfig(), res)
	policySrv := server.NewBgpPolicyServer(hub, res, zap.NewNop())
	seedBootBGPPolicyServer(policySrv, pol, peerSrv)
	remote := pendingLiveNeighbor(t, addr, port)
	if waitEstablished(t, hub, addr, 2*time.Second) {
		t.Fatal("the remote came in while the address was held")
	}
	_ = remote.Stop(ctx)

	for _, dir := range []v1.BgpPolicyDirection{v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT, v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT} {
		if _, err := policySrv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{Target: addr, Direction: dir})); err != nil {
			t.Fatalf("delete of the %v assignment: %v", dir, err)
		}
		if dir == v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT {
			if row := pendingPeerRow(t, peerSrv, addr, `peer group "gone"`, "export policy assignment"); strings.Contains(row.GetPendingReason(), "import policy assignment") {
				t.Errorf("row after the import assignment is deleted still names it: %q", row.GetPendingReason())
			}
		}
	}
	pendingPeerRow(t, peerSrv, addr, `peer group "gone"`)
	if _, err := peerSrv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: addr})); err != nil {
		t.Fatalf("PeerDelete of the pending peer: %v", err)
	}
	passive := true
	if _, err := peerSrv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		Neighbor: addr, PeerAsn: 65481, Passive: &passive, Families: []string{"ipv6_unicast"},
	}})); err != nil {
		t.Fatalf("PeerAdd again: %v", err)
	}
	pendingLiveNeighbor(t, addr, port)
	if !waitEstablished(t, hub, addr, 15*time.Second) {
		t.Fatal("the peer added again did not come up")
	}
	if st, err := hub.GetPeer(ctx, addr); err != nil || st.Dynamic {
		t.Errorf("%s = %+v, %v; want the peer added again, not a dynamic peer", addr, st, err)
	}
}
