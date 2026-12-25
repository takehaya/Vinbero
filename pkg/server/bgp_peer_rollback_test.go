package server

import (
	"context"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func newRollbackTestPeerServer(t *testing.T) (*BgpPeerServer, *gobgp.Session, *netresource.ResourceManager) {
	t.Helper()
	bg := context.Background()
	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(bg, bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Stop(bg) })
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewBgpPeerServer(sess, res, zap.NewNop())
	srv.SeedBootState(nil, nil, nil, nil)
	return srv, sess, res
}

// A client that gives up while PeerAdd runs must not leave a peer that GoBGP
// runs but no record owns: the add completes and is recorded, so PeerDelete
// can remove it. (The reply may still carry the cancellation.)
func TestPeerAddCancelledByClientLeavesNoUnrecordedPeer(t *testing.T) {
	srv, sess, res := newRollbackTestPeerServer(t)
	bg := context.Background()
	ctx, cancel := context.WithCancel(bg)
	cancel()
	_, addErr := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.7", PeerAsn: 65020, AdminDown: true, Families: []string{"ipv6_unicast"}},
	}))
	_, getErr := sess.GetPeer(bg, "198.51.100.7")
	live := getErr == nil
	recorded := len(res.RuntimeBgpPeers()) == 1
	if live != recorded {
		t.Fatalf("PeerAdd = %v; peer live in GoBGP = %v (GetPeer: %v), recorded = %v", addErr, live, getErr, recorded)
	}
	if !recorded {
		t.Fatalf("PeerAdd with a cancelled request context = %v and recorded nothing, want the add to complete", addErr)
	}
	if _, err := srv.PeerDelete(bg, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "198.51.100.7"})); err != nil {
		t.Fatalf("PeerDelete: %v", err)
	}
}

type keychainPutPeerManager struct {
	bgp.PeerManager
	puts []auth.TcpAoKeychainSpec
}

func (m *keychainPutPeerManager) PutTcpAoKeychain(_ context.Context, kc auth.TcpAoKeychainSpec) error {
	m.puts = append(m.puts, kc)
	return nil
}

// TcpAoKeychainPut must not save a keychain that lacks a send_id a peer or
// peer group uses: the next start refuses such a state. A pending unnumbered
// peer is not in GoBGP, so GoBGP's own check does not see it.
func TestTcpAoKeychainPutKeepsSendIDsInUse(t *testing.T) {
	dir := t.TempDir()
	keyFile := writeTestKeyFile(t, dir, "ao.key", "ao-master-key-1", 0o600)
	ref, err := auth.ParseAuthRef("file:" + keyFile)
	if err != nil {
		t.Fatal(err)
	}
	res, err := netresource.NewResourceManager(filepath.Join(dir, "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	mgr := &keychainPutPeerManager{}
	srv := NewBgpPeerServer(mgr, res, zap.NewNop())
	keychain := func(name string, ids ...uint8) auth.TcpAoKeychainSpec {
		kc := auth.TcpAoKeychainSpec{Name: name}
		for _, id := range ids {
			kc.Keys = append(kc.Keys, auth.TcpAoKeySpec{SendID: id, ReceiveID: id, Algorithm: auth.TcpAoAlgorithmHMACSHA1, MasterKeyRef: ref})
		}
		return kc
	}
	tcpAo := func(kc string, id uint8) auth.PeerAuth {
		return auth.PeerAuth{Mode: auth.AuthModeTCPAO, TcpAoKeychain: kc, TcpAoSendID: id}
	}
	srv.SeedBootState(
		[]bgp.PeerConfig{{Neighbor: "192.0.2.10", PeerASN: 65010, Auth: tcpAo("kc-cfg-peer", 5)}},
		[]bgp.PeerConfig{{NeighborInterface: "vbpending0", PeerASN: 65020, Auth: tcpAo("kc", 1)}},
		nil,
		[]auth.TcpAoKeychainSpec{keychain("kc", 1), keychain("kc-group", 3), keychain("kc-cfg-peer", 5)},
	)
	srv.SeedPeerGroupBootState(nil, []bgp.PeerGroupConfig{{Name: "pg", PeerASN: 65030, Auth: tcpAo("kc-group", 3)}}, nil, nil)

	put := func(kc auth.TcpAoKeychainSpec) error {
		_, err := srv.TcpAoKeychainPut(context.Background(), connect.NewRequest(&v1.TcpAoKeychainPutRequest{
			Keychain: keychainSpecToProto(kc, false),
		}))
		return err
	}
	for _, tc := range []struct {
		kc   auth.TcpAoKeychainSpec
		want connect.Code
	}{
		{keychain("kc", 2), connect.CodeFailedPrecondition},          // runtime pending unnumbered peer uses send_id 1
		{keychain("kc-group", 4), connect.CodeFailedPrecondition},    // runtime peer group uses send_id 3
		{keychain("kc-cfg-peer", 6), connect.CodeFailedPrecondition}, // config peer uses send_id 5
		{keychain("kc", 1, 2), 0},
		{keychain("kc", 1), 0},
		{keychain("kc-unused", 9), 0},
	} {
		err := put(tc.kc)
		if tc.want == 0 && err != nil {
			t.Fatalf("Put %s %v = %v, want success", tc.kc.Name, tc.kc.Keys, err)
		}
		if tc.want != 0 && connect.CodeOf(err) != tc.want {
			t.Fatalf("Put %s that drops a send_id in use = %v, want %v", tc.kc.Name, err, tc.want)
		}
	}
	if len(mgr.puts) != 3 {
		t.Fatalf("keychains pushed to GoBGP = %d, want only the 3 accepted ones", len(mgr.puts))
	}
	saved := map[string][]uint8{}
	for _, kc := range res.RuntimeTcpAoKeychains() {
		for _, k := range kc.Keys {
			saved[kc.Name] = append(saved[kc.Name], k.SendID)
		}
	}
	if got := saved["kc"]; len(got) != 1 || got[0] != 1 {
		t.Fatalf("saved send_ids of kc = %v, want [1]", got)
	}
	if got := saved["kc-group"]; len(got) != 1 || got[0] != 3 {
		t.Fatalf("saved send_ids of kc-group = %v, want [3] (the refused put must not replace it)", got)
	}
}
