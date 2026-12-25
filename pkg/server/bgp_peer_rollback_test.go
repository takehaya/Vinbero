package server

import (
	"context"
	"fmt"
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

// halfApplyPeerManager stands for a GoBGP that takes a peer change and then
// fails a later step of the same call (the admin-state wait, the policy
// overrides): with failNext set, the next UpdatePeer, EnablePeer or
// DisablePeer applies and returns an error; other calls apply and succeed.
// With queueAdmin set, admin-state changes wait in a queue, as GoBGP's FSM
// holds them until it gets to them, and UpdatePeer decides from the admin
// state it sees now whether to ask for a change, as Session.UpdatePeer does.
type halfApplyPeerManager struct {
	bgp.PeerManager
	live       bgp.PeerConfig
	updates    []bgp.PeerConfig
	failNext   bool
	queueAdmin bool
	queued     []bool
}

func (m *halfApplyPeerManager) result(op string) error {
	if !m.failNext {
		return nil
	}
	m.failNext = false
	return fmt.Errorf("%s peer: timed out waiting for admin state", op)
}

func (m *halfApplyPeerManager) setAdmin(down bool) {
	if m.queueAdmin {
		m.queued = append(m.queued, down)
		return
	}
	m.live.AdminDown = down
}

// settle lets the FSM handle the admin-state changes it holds, in order.
func (m *halfApplyPeerManager) settle() {
	for _, down := range m.queued {
		m.live.AdminDown = down
	}
	m.queued = nil
}

func (m *halfApplyPeerManager) GetPeer(_ context.Context, neighbor string) (bgp.PeerStatus, error) {
	if neighbor != m.live.Neighbor {
		return bgp.PeerStatus{}, bgp.ErrPeerNotFound
	}
	return bgp.PeerStatus{Neighbor: m.live.Neighbor, PeerASN: m.live.PeerASN, Description: m.live.Description, AdminDown: m.live.AdminDown}, nil
}

func (m *halfApplyPeerManager) UpdatePeer(_ context.Context, p bgp.PeerConfig, _ bool) (bgp.UpdatePeerResult, error) {
	m.updates = append(m.updates, p)
	liveDown := m.live.AdminDown
	m.live = p
	m.live.AdminDown = liveDown
	if p.AdminDown != liveDown {
		m.setAdmin(p.AdminDown)
	}
	return bgp.UpdatePeerResult{}, m.result("update")
}

func (m *halfApplyPeerManager) EnablePeer(_ context.Context, _ string) error {
	m.setAdmin(false)
	return m.result("enable")
}

func (m *halfApplyPeerManager) DisablePeer(_ context.Context, _, _ string) error {
	m.setAdmin(true)
	return m.result("disable")
}

// A PeerUpdate, PeerEnable or PeerDisable that fails after GoBGP took the
// change reverts the record, and must revert GoBGP too, so that the peer runs
// what PeerGet's record and the next start say.
func TestFailedPeerChangeAfterGoBGPAppliedItIsUndoneInGoBGP(t *testing.T) {
	ctx := context.Background()
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	prev := bgp.PeerConfig{Neighbor: "192.0.2.20", PeerASN: 65020, Description: "old", AdminDown: true}
	mgr := &halfApplyPeerManager{live: prev}
	srv := NewBgpPeerServer(mgr, res, zap.NewNop())
	srv.SeedBootState(nil, []bgp.PeerConfig{prev}, nil, nil)
	recorded := func() netresource.ManagedBgpPeer {
		t.Helper()
		peers := res.RuntimeBgpPeers()
		if len(peers) != 1 {
			t.Fatalf("recorded peers = %+v, want 1", peers)
		}
		return peers[0]
	}

	mgr.failNext = true
	if _, err := srv.PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "192.0.2.20", PeerAsn: 65020, Description: "new", AdminDown: true},
	})); err == nil {
		t.Fatal("PeerUpdate succeeded, want the injected failure")
	}
	if got := recorded().Description; got != "old" {
		t.Fatalf("recorded description after failed update = %q, want old", got)
	}
	if mgr.live.Description != "old" {
		t.Fatalf("GoBGP runs description %q after failed update, want old (updates pushed: %d)", mgr.live.Description, len(mgr.updates))
	}

	mgr.failNext = true
	if _, err := srv.PeerEnable(ctx, connect.NewRequest(&v1.PeerEnableRequest{Neighbor: "192.0.2.20"})); err == nil {
		t.Fatal("PeerEnable succeeded, want the injected failure")
	}
	if !recorded().AdminDown || !mgr.live.AdminDown {
		t.Fatalf("after failed enable: recorded admin_down = %v, GoBGP admin_down = %v, want both true", recorded().AdminDown, mgr.live.AdminDown)
	}

	if _, err := srv.PeerEnable(ctx, connect.NewRequest(&v1.PeerEnableRequest{Neighbor: "192.0.2.20"})); err != nil {
		t.Fatalf("PeerEnable: %v", err)
	}
	mgr.failNext = true
	if _, err := srv.PeerDisable(ctx, connect.NewRequest(&v1.PeerDisableRequest{Neighbor: "192.0.2.20"})); err == nil {
		t.Fatal("PeerDisable succeeded, want the injected failure")
	}
	if recorded().AdminDown || mgr.live.AdminDown {
		t.Fatalf("after failed disable: recorded admin_down = %v, GoBGP admin_down = %v, want both false", recorded().AdminDown, mgr.live.AdminDown)
	}
}

// A PeerUpdate that changes the admin state can time out while GoBGP still
// holds the change queued. Pushing the previous config then sees the old
// admin state and asks for nothing, so the queued change would land after
// the revert unless the revert asks for the previous admin state again.
func TestFailedPeerUpdateUndoesAQueuedAdminStateChange(t *testing.T) {
	ctx := context.Background()
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	prev := bgp.PeerConfig{Neighbor: "192.0.2.21", PeerASN: 65021}
	mgr := &halfApplyPeerManager{live: prev, queueAdmin: true}
	srv := NewBgpPeerServer(mgr, res, zap.NewNop())
	srv.SeedBootState(nil, []bgp.PeerConfig{prev}, nil, nil)

	mgr.failNext = true
	if _, err := srv.PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "192.0.2.21", PeerAsn: 65021, AdminDown: true},
	})); err == nil {
		t.Fatal("PeerUpdate succeeded, want the injected failure")
	}
	mgr.settle()
	peers := res.RuntimeBgpPeers()
	if len(peers) != 1 || peers[0].AdminDown {
		t.Fatalf("recorded peers after failed update = %+v, want one with admin_down false", peers)
	}
	if mgr.live.AdminDown {
		t.Fatal("GoBGP is admin-down after the failed update settled, want the record's admin state (up)")
	}
}
