package server

import (
	"context"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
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
