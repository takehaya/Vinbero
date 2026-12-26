package server

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func newMaskTestServer(t *testing.T) (*BgpPeerServer, *netresource.ResourceManager) {
	t.Helper()
	ctx := context.Background()
	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = sess.Stop(ctx) })
	resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	srv := NewBgpPeerServer(sess, resMgr, zap.NewNop())
	srv.SeedBootState(nil, nil, nil, nil)
	return srv, resMgr
}

func maskedUpdate(peer *v1.BgpPeerConfig, paths ...string) *connect.Request[v1.PeerUpdateRequest] {
	return connect.NewRequest(&v1.PeerUpdateRequest{Peer: peer, UpdateMask: &fieldmaskpb.FieldMask{Paths: paths}})
}

// A masked update changes only the fields it names: families, multihop, BFD,
// auth and admin-down of the stored peer survive a description change, in
// GoBGP and in the persisted runtime state.
func TestPeerUpdateMaskKeepsUnnamedFields(t *testing.T) {
	ctx := context.Background()
	srv, resMgr := newMaskTestServer(t)
	keyRef := "file:" + writeTestKeyFile(t, t.TempDir(), "md5.key", "secret", 0o600)
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		Neighbor: "198.51.100.2", PeerAsn: 65020, Description: "initial",
		Families: []string{"vpnv4", "vpnv6", "evpn"}, EbgpMultihop: proto.Uint32(2),
		HoldTimeSec: 30, KeepaliveSec: 10,
		Auth: &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5, Md5PasswordRef: keyRef},
		Bfd:  &v1.BgpPeerBfdConfig{Enabled: true, MinTxMs: 100, MinRxMs: 100, Multiplier: 3},
	}})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if _, err := srv.PeerDisable(ctx, connect.NewRequest(&v1.PeerDisableRequest{Neighbor: "198.51.100.2"})); err != nil {
		t.Fatalf("PeerDisable: %v", err)
	}
	before := clonePeerConfig(srv.runtimePeers["198.51.100.2"])
	if !before.AdminDown {
		t.Fatal("PeerDisable did not store admin-down")
	}

	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{Neighbor: "198.51.100.2", Description: "spine-1-v2"}, "description")); err != nil {
		t.Fatalf("PeerUpdate: %v", err)
	}

	want := before
	want.Description = "spine-1-v2"
	got := srv.runtimePeers["198.51.100.2"]
	if !peerConfigsEqual(got, want) {
		t.Fatalf("stored peer after a description update:\n got %+v\nwant %+v", got, want)
	}
	persisted := resMgr.RuntimeBgpPeers()
	if len(persisted) != 1 || !slices.Equal(persisted[0].Families, []string{"vpnv4", "vpnv6", "evpn"}) ||
		persisted[0].EbgpMultihop != 2 || !persisted[0].AdminDown || persisted[0].Description != "spine-1-v2" {
		t.Fatalf("persisted peer = %+v", persisted)
	}
	st, err := srv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: "198.51.100.2"}))
	if err != nil {
		t.Fatalf("PeerGet: %v", err)
	}
	p := st.Msg.GetPeer()
	if len(p.GetFamilies()) != 3 || p.GetEbgpMultihop() != 2 || !p.GetBfd().GetEnabled() || !p.GetAdminDown() ||
		p.GetAuth().GetMode() != v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5 || p.GetAuth().GetAuthRef() != keyRef {
		t.Fatalf("live peer after a description update = %+v", p)
	}

	// A nested path changes one BFD setting and keeps the others.
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "198.51.100.2", Bfd: &v1.BgpPeerBfdConfig{MinTxMs: 300},
	}, "bfd.min_tx_ms")); err != nil {
		t.Fatalf("PeerUpdate bfd.min_tx_ms: %v", err)
	}
	if b := srv.runtimePeers["198.51.100.2"].Bfd; b == nil || *b != (bgp.BfdPeerConfig{Enabled: true, MinTxMs: 300, MinRxMs: 100, Multiplier: 3}) {
		t.Fatalf("bfd after bfd.min_tx_ms = %+v", b)
	}

	// admin_down named false brings up a peer that PeerDisable took down.
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{Neighbor: "198.51.100.2"}, "admin_down")); err != nil {
		t.Fatalf("PeerUpdate admin_down: %v", err)
	}
	if srv.runtimePeers["198.51.100.2"].AdminDown {
		t.Fatal("admin_down named false left the peer down")
	}

	// A named field the request leaves unset is cleared.
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{Neighbor: "198.51.100.2"}, "auth", "bfd.enabled")); err != nil {
		t.Fatalf("PeerUpdate clear auth and bfd: %v", err)
	}
	after := srv.runtimePeers["198.51.100.2"]
	if after.Auth.Mode.Normalized() != auth.AuthModeNone || !after.Auth.MD5PasswordRef.IsEmpty() || after.Bfd != nil || after.EbgpMultihop != 2 {
		t.Fatalf("peer after clearing auth and bfd = %+v", after)
	}
}

// A masked update of a peer group member leaves the fields the group fills in
// unset, so the member keeps following the group.
func TestPeerUpdateMaskKeepsPeerGroupInheritance(t *testing.T) {
	ctx := context.Background()
	srv, _ := newMaskTestServer(t)
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: &v1.BgpPeerGroupConfig{
		Name: "spines", PeerAsn: 65030, Families: []string{"vpnv6", "evpn"}, HoldTimeSec: 9, KeepaliveSec: 3,
	}})); err != nil {
		t.Fatalf("PeerGroupPut: %v", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		Neighbor: "2001:db8::3", PeerGroup: "spines",
	}})); err != nil {
		t.Fatalf("PeerAdd member: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{Neighbor: "2001:db8::3", Description: "member"}, "description")); err != nil {
		t.Fatalf("PeerUpdate member: %v", err)
	}
	got := srv.runtimePeers["2001:db8::3"]
	if got.PeerGroup != "spines" || got.PeerASN != 0 || len(got.Families) != 0 ||
		got.HoldTimeSec != 0 || got.KeepaliveSec != 0 || got.ConnectRetrySec != 0 || got.Description != "member" {
		t.Fatalf("member after a description update = %+v, want group fields still unset", got)
	}
}

// A peer that moves into a group through a masked update takes the families
// and timers it does not name from the group, as a peer added to the group
// does; one that only restates its group keeps its own.
func TestPeerUpdateMaskJoiningAGroupInherits(t *testing.T) {
	ctx := context.Background()
	srv, _ := newMaskTestServer(t)
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: &v1.BgpPeerGroupConfig{
		Name: "spines", PeerAsn: 65030, AddPathsReceive: true, Families: []string{"vpnv6", "evpn"}, HoldTimeSec: 9, KeepaliveSec: 3,
	}})); err != nil {
		t.Fatalf("PeerGroupPut: %v", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		Neighbor: "2001:db8::3", PeerAsn: 65030, AddPathsReceive: proto.Bool(false),
	}})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "2001:db8::3", PeerGroup: "spines", ConnectRetrySec: 7,
	}, "peer_group", "connect_retry_sec")); err != nil {
		t.Fatalf("PeerUpdate join: %v", err)
	}
	got := srv.runtimePeers["2001:db8::3"]
	if got.PeerGroup != "spines" || len(got.Families) != 0 || got.HoldTimeSec != 0 || got.KeepaliveSec != 0 ||
		got.ConnectRetrySec != 7 || got.PeerASN != 65030 {
		t.Fatalf("peer after joining spines = %+v, want families and hold/keepalive unset, connect-retry 7, asn kept", got)
	}
	st, err := srv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: "2001:db8::3"}))
	if err != nil {
		t.Fatalf("PeerGet: %v", err)
	}
	if p := st.Msg.GetPeer(); !slices.Equal(p.GetFamilies(), []string{"vpnv6", "evpn"}) || p.GetHoldTimeSec() != 9 {
		t.Fatalf("live peer after joining spines: families %v hold %d, want the group's", p.GetFamilies(), p.GetHoldTimeSec())
	}

	// A standalone peer records no ADD-PATH override. Joining without
	// naming it must inherit both before and after a restart.
	if !st.Msg.GetPeer().GetAddPathsReceive() {
		t.Fatal("peer joining spines did not inherit ADD-PATH receive")
	}

	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "2001:db8::3", Families: []string{"evpn"},
	}, "families")); err != nil {
		t.Fatalf("PeerUpdate families: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "2001:db8::3", PeerGroup: "spines", Description: "same group",
	}, "peer_group", "description")); err != nil {
		t.Fatalf("PeerUpdate same group: %v", err)
	}
	if got := srv.runtimePeers["2001:db8::3"]; !slices.Equal(got.Families, []bgp.Family{bgp.FamilyEVPN}) || got.ConnectRetrySec != 7 {
		t.Fatalf("member after restating its group = %+v, want its own families and connect-retry kept", got)
	}

	// A member that moves to another group (the name padded with spaces)
	// keeps the values it has of its own.
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: &v1.BgpPeerGroupConfig{
		Name: "leaves", PeerAsn: 65030, Families: []string{"vpnv4"},
	}})); err != nil {
		t.Fatalf("PeerGroupPut leaves: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "2001:db8::3", PeerGroup: " leaves ",
	}, "peer_group")); err != nil {
		t.Fatalf("PeerUpdate move: %v", err)
	}
	if got := srv.runtimePeers["2001:db8::3"]; got.PeerGroup != "leaves" || !slices.Equal(got.Families, []bgp.Family{bgp.FamilyEVPN}) || got.ConnectRetrySec != 7 {
		t.Fatalf("member after moving to leaves = %+v, want its own families and connect-retry kept", got)
	}

	// Leaving the group fills in the defaults of a peer outside one.
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{Neighbor: "2001:db8::3"}, "peer_group", "families")); err != nil {
		t.Fatalf("PeerUpdate leave: %v", err)
	}
	if got := srv.runtimePeers["2001:db8::3"]; got.PeerGroup != "" || !slices.Equal(got.Families, []bgp.Family{bgp.FamilyIPv6Unicast}) ||
		got.HoldTimeSec != 90 || got.KeepaliveSec != 30 || got.ConnectRetrySec != 7 || got.PeerASN != 65030 {
		t.Fatalf("peer after leaving its group = %+v", got)
	}

	// An explicit false on the join itself still wins.
	resp, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "2001:db8::3", PeerGroup: "spines", AddPathsReceive: proto.Bool(false),
	}, "peer_group", "add_paths_receive"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetPeer().GetAddPathsReceive() {
		t.Fatal("peer joining spines ignored explicit ADD-PATH receive off")
	}
}

// A peer that joins a group keeps the families and timers it was given;
// only the defaults it got for leaving them out give way to the group's.
func TestPeerUpdateMaskJoiningAGroupKeepsGivenValues(t *testing.T) {
	ctx := context.Background()
	srv, _ := newMaskTestServer(t)
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: &v1.BgpPeerGroupConfig{
		Name: "timers", PeerAsn: 65030, HoldTimeSec: 9, KeepaliveSec: 3, ConnectRetrySec: 2,
	}})); err != nil {
		t.Fatalf("PeerGroupPut: %v", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		Neighbor: "198.51.100.6", PeerAsn: 65030, Families: []string{"vpnv4", "evpn"}, HoldTimeSec: 90, KeepaliveSec: 5,
	}})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{Neighbor: "198.51.100.6", PeerGroup: "timers"}, "peer_group")); err != nil {
		t.Fatalf("PeerUpdate join: %v", err)
	}
	got := srv.runtimePeers["198.51.100.6"]
	if !slices.Equal(got.Families, []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}) || got.HoldTimeSec != 90 || got.KeepaliveSec != 5 ||
		got.ConnectRetrySec != 0 {
		t.Fatalf("peer after joining timers = %+v, want its families and 90/5 kept and connect-retry from the group", got)
	}
}

// A peer joining a group that names only keepalive does not keep the
// default hold, as a peer added to the group with only keepalive is
// rejected; one that names only hold takes keepalive from hold.
func TestPeerUpdateMaskJoiningAGroupPairsTimers(t *testing.T) {
	ctx := context.Background()
	srv, _ := newMaskTestServer(t)
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: &v1.BgpPeerGroupConfig{
		Name: "g", PeerAsn: 65030, HoldTimeSec: 9, KeepaliveSec: 3,
	}})); err != nil {
		t.Fatalf("PeerGroupPut: %v", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.7", PeerAsn: 65030}})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "198.51.100.7", PeerGroup: "g", KeepaliveSec: 2,
	}, "peer_group", "keepalive_sec")); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("join naming only keepalive: err = %v, want InvalidArgument", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "198.51.100.7", PeerGroup: "g", HoldTimeSec: 60,
	}, "peer_group", "hold_time_sec")); err != nil {
		t.Fatalf("join naming only hold: %v", err)
	}
	if got := srv.runtimePeers["198.51.100.7"]; got.HoldTimeSec != 60 || got.KeepaliveSec != 20 {
		t.Fatalf("peer after joining with hold 60 = %+v, want 60/20", got)
	}
}

// A TCP-AO peer keeps its keychain and send ID through an unrelated update,
// and the send ID changes alone.
func TestPeerUpdateMaskKeepsTCPAO(t *testing.T) {
	if err := gobgp.ProbeTCPAO(); err != nil {
		t.Skipf("TCP-AO not available: %v", err)
	}
	ctx := context.Background()
	srv, _ := newMaskTestServer(t)
	dir := t.TempDir()
	keys := make([]*v1.BgpTcpAoKey, 0, 2)
	for _, id := range []uint32{1, 2} {
		ref := "file:" + writeTestKeyFile(t, dir, fmt.Sprintf("ao%d.key", id), fmt.Sprintf("ao-master-key-%d", id), 0o600)
		keys = append(keys, &v1.BgpTcpAoKey{SendId: id, ReceiveId: id, Algorithm: v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96, MasterKeyRef: ref})
	}
	if _, err := srv.TcpAoKeychainPut(ctx, connect.NewRequest(&v1.TcpAoKeychainPutRequest{Keychain: &v1.BgpTcpAoKeychain{Name: "kc1", Keys: keys}})); err != nil {
		t.Fatalf("TcpAoKeychainPut: %v", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		Neighbor: "198.51.100.8", PeerAsn: 65080,
		Auth: &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_TCP_AO, TcpAoKeychain: "kc1", TcpAoSendId: 1},
	}})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{Neighbor: "198.51.100.8", Description: "ao"}, "description")); err != nil {
		t.Fatalf("PeerUpdate description: %v", err)
	}
	if a := srv.runtimePeers["198.51.100.8"].Auth; a.Mode.Normalized() != auth.AuthModeTCPAO || a.TcpAoKeychain != "kc1" || a.TcpAoSendID != 1 {
		t.Fatalf("auth after a description update = %+v", a)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "198.51.100.8", Auth: &v1.BgpPeerAuth{TcpAoSendId: 2},
	}, "auth.tcp_ao_send_id")); err != nil {
		t.Fatalf("PeerUpdate send id: %v", err)
	}
	if a := srv.runtimePeers["198.51.100.8"].Auth; a.Mode.Normalized() != auth.AuthModeTCPAO || a.TcpAoKeychain != "kc1" || a.TcpAoSendID != 2 {
		t.Fatalf("auth after a send id update = %+v", a)
	}

	// Leaving TCP-AO by sub-paths must not keep the send ID behind.
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "198.51.100.8", Auth: &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE},
	}, "auth.mode", "auth.tcp_ao_keychain")); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("leaving tcp-ao with the send id set: err = %v, want InvalidArgument", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{
		Neighbor: "198.51.100.8", Auth: &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE},
	}, "auth.mode", "auth.tcp_ao_keychain", "auth.tcp_ao_send_id")); err != nil {
		t.Fatalf("leaving tcp-ao: %v", err)
	}
	if a := srv.runtimePeers["198.51.100.8"].Auth; a.Mode.Normalized() != auth.AuthModeNone || a.TcpAoKeychain != "" || a.TcpAoSendID != 0 {
		t.Fatalf("auth after leaving tcp-ao = %+v", a)
	}
}

// An unnumbered peer is named by its interface and keeps what the update
// does not name.
func TestPeerUpdateMaskUnnumberedPeer(t *testing.T) {
	ctx := context.Background()
	srv, _ := newMaskTestServer(t)
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		NeighborInterface: "vbnoexist0", PeerAsn: 65050, Families: []string{"evpn"}, AdminDown: true,
	}})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if _, err := srv.PeerUpdate(ctx, maskedUpdate(&v1.BgpPeerConfig{NeighborInterface: "vbnoexist0", Description: "uplink"}, "description")); err != nil {
		t.Fatalf("PeerUpdate: %v", err)
	}
	if got := srv.runtimePeers["vbnoexist0"]; got.Description != "uplink" || !slices.Equal(got.Families, []bgp.Family{bgp.FamilyEVPN}) ||
		got.PeerASN != 65050 || !got.AdminDown {
		t.Fatalf("unnumbered peer after a description update = %+v", got)
	}
}

func TestPeerUpdateMaskRejectsBadPaths(t *testing.T) {
	ctx := context.Background()
	srv, _ := newMaskTestServer(t)
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: &v1.BgpPeerConfig{
		Neighbor: "198.51.100.4", PeerAsn: 65040,
	}})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	before := clonePeerConfig(srv.runtimePeers["198.51.100.4"])
	keyRef := "file:" + writeTestKeyFile(t, t.TempDir(), "md5.key", "secret", 0o600)
	for _, tc := range []struct {
		name  string
		peer  *v1.BgpPeerConfig
		paths []string
		code  connect.Code
	}{
		{"identity", &v1.BgpPeerConfig{Neighbor: "198.51.100.4"}, []string{"neighbor_interface"}, connect.CodeInvalidArgument},
		{"unknown field", &v1.BgpPeerConfig{Neighbor: "198.51.100.4"}, []string{"bogus"}, connect.CodeInvalidArgument},
		{"path through a scalar", &v1.BgpPeerConfig{Neighbor: "198.51.100.4"}, []string{"description.x"}, connect.CodeInvalidArgument},
		{"bfd setting without bfd", &v1.BgpPeerConfig{Neighbor: "198.51.100.4", Bfd: &v1.BgpPeerBfdConfig{MinTxMs: 300}}, []string{"bfd.min_tx_ms"}, connect.CodeInvalidArgument},
		{"tcp-ao send id without tcp-ao", &v1.BgpPeerConfig{Neighbor: "198.51.100.4", Auth: &v1.BgpPeerAuth{TcpAoSendId: 3}}, []string{"auth.tcp_ao_send_id"}, connect.CodeInvalidArgument},
		{"tcp-ao send id in a whole md5 auth", &v1.BgpPeerConfig{Neighbor: "198.51.100.4", Auth: &v1.BgpPeerAuth{
			Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5, Md5PasswordRef: keyRef, TcpAoSendId: 7,
		}}, []string{"auth"}, connect.CodeInvalidArgument},
		{"no identity", &v1.BgpPeerConfig{Description: "x"}, []string{"description"}, connect.CodeInvalidArgument},
		{"unknown peer", &v1.BgpPeerConfig{Neighbor: "198.51.100.5"}, []string{"description"}, connect.CodeNotFound},
	} {
		if _, err := srv.PeerUpdate(ctx, maskedUpdate(tc.peer, tc.paths...)); connect.CodeOf(err) != tc.code {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.code)
		}
	}
	got := srv.runtimePeers["198.51.100.4"]
	if !peerConfigsEqual(got, before) {
		t.Fatalf("rejected updates changed the peer: %+v, was %+v", got, before)
	}
}

func peerConfigsEqual(a, b bgp.PeerConfig) bool {
	return reflect.DeepEqual(a, b)
}

func TestPeerMemberZeroOverrides(t *testing.T) {
	ctx := context.Background()
	srv, store := newMaskTestServer(t)
	group := &v1.BgpPeerGroupConfig{Name: "spines", PeerAsn: 65030, Families: []string{"vpnv6"}, Passive: true, EbgpMultihop: 7, AddPathsReceive: true}
	put := func() {
		t.Helper()
		if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{PeerGroup: group})); err != nil {
			t.Fatal(err)
		}
	}
	put()
	const addr = "192.0.2.2"
	member := &v1.BgpPeerConfig{Neighbor: addr, PeerGroup: group.Name, Families: []string{"vpnv4"}}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{Peer: member})); err != nil {
		t.Fatal(err)
	}
	check := func(on bool, ttl uint32) {
		t.Helper()
		resp, err := srv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: addr}))
		if err != nil {
			t.Fatal(err)
		}
		p := resp.Msg.Peer
		if p.Passive != on || p.EbgpMultihop != ttl || p.AddPathsReceive != on || p.PeerGroup != group.Name {
			t.Errorf("passive=%t ttl=%d add-path=%t group=%q, want %t %d %t %q", p.Passive, p.EbgpMultihop, p.AddPathsReceive, p.PeerGroup, on, ttl, on, group.Name)
		}
	}
	check(true, 7)
	update := func(p *v1.BgpPeerConfig, paths ...string) {
		t.Helper()
		if _, err := srv.PeerUpdate(ctx, maskedUpdate(p, paths...)); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{"passive", "ebgp_multihop", "add_paths_receive"}
	off := &v1.BgpPeerConfig{Neighbor: addr, Passive: proto.Bool(false), EbgpMultihop: proto.Uint32(0), AddPathsReceive: proto.Bool(false)}
	update(off, paths...)
	check(false, 0)
	update(&v1.BgpPeerConfig{Neighbor: addr, Description: "leaf"}, "description")
	group.EbgpMultihop = 9
	put()
	check(false, 0)
	// With the member's own families, an absent marker already means off.
	if saved := store.RuntimeBgpPeers()[0]; !saved.PassiveSet || !saved.EbgpMultihopSet || saved.AddPathsSet != nil || saved.AddPathsReceive {
		t.Fatalf("saved explicit zeros: %+v", saved)
	}
	update(&v1.BgpPeerConfig{Neighbor: addr}, paths...)
	check(true, 9)
	if saved := store.RuntimeBgpPeers()[0]; saved.AddPathsSet == nil || *saved.AddPathsSet {
		t.Fatalf("lost ADD-PATH inheritance: %+v", saved)
	}
	group.Passive, group.EbgpMultihop, group.AddPathsReceive = false, 0, false
	put()
	check(false, 0)
}
