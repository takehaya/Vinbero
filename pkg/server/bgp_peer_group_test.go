package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func TestBgpPeerGroupAndDynamicNeighborRPC(t *testing.T) {
	ctx := context.Background()
	core, logs := observer.New(zap.DebugLevel)
	obsLogger := zap.New(core)

	sess := gobgp.NewSession(obsLogger)
	if err := sess.Start(ctx, bgp.GlobalConfig{
		LocalASN:   65001,
		RouterID:   "192.0.2.1",
		ListenPort: -1,
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = sess.Stop(ctx) }()

	// Seed a config-owned peer group and dynamic neighbor plus a route policy.
	cfgPG, err := (bgp.PeerGroupConfig{
		Name:                "cfg-spines",
		PeerASN:             65010,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		DefaultImportAction: bgp.RouteDispositionReject,
	}).Normalize()
	if err != nil {
		t.Fatalf("cfgPG.Normalize: %v", err)
	}
	if err := sess.PutPeerGroup(ctx, cfgPG); err != nil {
		t.Fatalf("sess.PutPeerGroup cfg: %v", err)
	}
	cfgDN, err := (bgp.DynamicNeighborConfig{
		Prefix:          "198.51.100.0/24",
		PeerGroup:       "cfg-spines",
		MaxDynamicPeers: 16,
	}).Normalize()
	if err != nil {
		t.Fatalf("cfgDN.Normalize: %v", err)
	}
	if err := sess.AddDynamicNeighbor(ctx, cfgDN); err != nil {
		t.Fatalf("sess.AddDynamicNeighbor cfg: %v", err)
	}

	dir := t.TempDir()
	keyPath := writeTestKeyFile(t, dir, "pg-md5.key", testSentinelSecret+"\n", 0o600)
	statePath := filepath.Join(dir, "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, obsLogger)
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	srv := NewBgpPeerServer(sess, resMgr, obsLogger)
	srv.SeedPeerGroupBootState([]bgp.PeerGroupConfig{cfgPG}, nil, []bgp.DynamicNeighborConfig{cfgDN}, nil)

	// 1. Config-owned peer group and dynamic neighbor reject mutation/delete.
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{
		PeerGroup: &v1.BgpPeerGroupConfig{Name: "cfg-spines", PeerAsn: 65010},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerGroupPut config-owned = %v, want FailedPrecondition", err)
	}
	if _, err := srv.PeerGroupDelete(ctx, connect.NewRequest(&v1.PeerGroupDeleteRequest{Name: "cfg-spines"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerGroupDelete config-owned = %v, want FailedPrecondition", err)
	}
	if _, err := srv.DynamicNeighborDelete(ctx, connect.NewRequest(&v1.DynamicNeighborDeleteRequest{Prefix: "198.51.100.0/24"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("DynamicNeighborDelete config-owned = %v, want FailedPrecondition", err)
	}

	// 2. Runtime peer group CRUD + secret hygiene (MD5 auth ref, never raw secret).
	var pgAuth *v1.BgpPeerAuth
	if gobgp.ProbeTCPMD5() == nil {
		pgAuth = &v1.BgpPeerAuth{
			Mode:           v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5,
			Md5PasswordRef: "file:" + keyPath,
		}
	}
	putResp, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{
		PeerGroup: &v1.BgpPeerGroupConfig{
			Name:        "rt-leaves",
			PeerAsn:     0,
			Description: "dynamic leaves",
			Families:    []string{"ipv4_unicast", "ipv6_unicast"},
			Auth:        pgAuth,
		},
	}))
	if err != nil {
		t.Fatalf("PeerGroupPut(rt-leaves): %v", err)
	}
	if putResp.Msg.GetPeerGroup().GetConfigOwned() {
		t.Fatal("runtime peer group marked config_owned")
	}

	// 3. DynamicNeighborAdd rejects open import when peer group has no import policy or default reject.
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
		DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
			Prefix:          "203.0.113.0/24",
			PeerGroup:       "rt-leaves",
			MaxDynamicPeers: 8,
		},
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("DynamicNeighborAdd open import without flag = %v, want InvalidArgument", err)
	}

	// Reject unknown peer group.
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
		DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
			Prefix:          "203.0.113.0/24",
			PeerGroup:       "no-such-group",
			AllowOpenImport: true,
		},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("DynamicNeighborAdd unknown group = %v, want FailedPrecondition", err)
	}

	// Succeeds with explicit allow_open_import=true and canonicalizes host bits.
	dnAddResp, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
		DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
			Prefix:          "203.0.113.55/24",
			PeerGroup:       "rt-leaves",
			MaxDynamicPeers: 8,
			AllowOpenImport: true,
		},
	}))
	if err != nil {
		t.Fatalf("DynamicNeighborAdd(rt-leaves): %v", err)
	}
	if dnAddResp.Msg.GetDynamicNeighbor().GetPrefix() != "203.0.113.0/24" {
		t.Fatalf("prefix = %q, want 203.0.113.0/24", dnAddResp.Msg.GetDynamicNeighbor().GetPrefix())
	}

	// Duplicate dynamic neighbor prefix rejected.
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
		DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
			Prefix:          "203.0.113.0/24",
			PeerGroup:       "rt-leaves",
			AllowOpenImport: true,
		},
	})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate DynamicNeighborAdd = %v, want AlreadyExists", err)
	}

	// PeerGroupDelete blocked while dynamic neighbor references it.
	if _, err := srv.PeerGroupDelete(ctx, connect.NewRequest(&v1.PeerGroupDeleteRequest{Name: "rt-leaves"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerGroupDelete while referenced = %v, want FailedPrecondition", err)
	}

	// Verify list responses + secret hygiene across state.json, protojson, and logs.
	pgList, err := srv.PeerGroupList(ctx, connect.NewRequest(&v1.PeerGroupListRequest{}))
	if err != nil {
		t.Fatalf("PeerGroupList: %v", err)
	}
	if len(pgList.Msg.GetPeerGroups()) != 2 {
		t.Fatalf("PeerGroupList len = %d, want 2", len(pgList.Msg.GetPeerGroups()))
	}
	dnList, err := srv.DynamicNeighborList(ctx, connect.NewRequest(&v1.DynamicNeighborListRequest{}))
	if err != nil {
		t.Fatalf("DynamicNeighborList: %v", err)
	}
	if len(dnList.Msg.GetDynamicNeighbors()) != 2 {
		t.Fatalf("DynamicNeighborList len = %d, want 2", len(dnList.Msg.GetDynamicNeighbors()))
	}

	diskState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if strings.Contains(string(diskState), testSentinelSecret) {
		t.Fatal("SECURITY VIOLATION: sentinel secret leaked into state.json")
	}
	if strings.Contains(string(mustProtoJSON(t, pgList.Msg)), testSentinelSecret) {
		t.Fatal("SECURITY VIOLATION: sentinel secret leaked into PeerGroupList response")
	}
	memBytes, err := json.Marshal(netresource.ManagedState{
		RuntimeBgpPeerGroups:       resMgr.RuntimeBgpPeerGroups(),
		RuntimeBgpDynamicNeighbors: resMgr.RuntimeBgpDynamicNeighbors(),
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(memBytes), testSentinelSecret) {
		t.Fatal("SECURITY VIOLATION: sentinel secret leaked into ManagedState JSON")
	}
	for _, entry := range logs.All() {
		if strings.Contains(entry.Message, testSentinelSecret) {
			t.Fatalf("SECURITY VIOLATION: sentinel secret in log message: %s", entry.Message)
		}
		for _, f := range entry.Context {
			if strings.Contains(f.String, testSentinelSecret) {
				t.Fatalf("SECURITY VIOLATION: sentinel secret in log field %s", f.Key)
			}
		}
	}

	// Delete dynamic neighbor (mismatch peer group fails first, then clean delete succeeds).
	if _, err := srv.DynamicNeighborDelete(ctx, connect.NewRequest(&v1.DynamicNeighborDeleteRequest{
		Prefix:    "203.0.113.0/24",
		PeerGroup: "cfg-spines",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("DynamicNeighborDelete wrong peer group = %v, want InvalidArgument", err)
	}
	if _, err := srv.DynamicNeighborDelete(ctx, connect.NewRequest(&v1.DynamicNeighborDeleteRequest{
		Prefix:    "203.0.113.0/24",
		PeerGroup: "rt-leaves",
	})); err != nil {
		t.Fatalf("DynamicNeighborDelete: %v", err)
	}
	if _, err := srv.PeerGroupDelete(ctx, connect.NewRequest(&v1.PeerGroupDeleteRequest{Name: "rt-leaves"})); err != nil {
		t.Fatalf("PeerGroupDelete after unreferencing: %v", err)
	}
	if len(resMgr.RuntimeBgpPeerGroups()) != 0 || len(resMgr.RuntimeBgpDynamicNeighbors()) != 0 {
		t.Fatalf("runtime state not cleared: pgs=%+v dns=%+v", resMgr.RuntimeBgpPeerGroups(), resMgr.RuntimeBgpDynamicNeighbors())
	}
}

func TestBgpPeerGroupPersistRollbackAndUnnumberedValidation(t *testing.T) {
	ctx := context.Background()
	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{
		LocalASN:   65001,
		RouterID:   "192.0.2.1",
		ListenPort: -1,
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = sess.Stop(ctx) }()

	store := &failingPeerStore{}
	srv := NewBgpPeerServer(sess, store, zap.NewNop())

	// Persist error on PeerGroupPut never mutates GoBGP.
	store.failPeerGroups = errors.New("ENOSPC")
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{
		PeerGroup: &v1.BgpPeerGroupConfig{
			Name:                "pg-enospc",
			DefaultImportAction: "reject",
		},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("PeerGroupPut ENOSPC = %v, want Internal", err)
	}
	pgs, err := sess.ListPeerGroups(ctx)
	if err != nil {
		t.Fatalf("sess.ListPeerGroups: %v", err)
	}
	if len(pgs) != 0 {
		t.Fatalf("GoBGP peer groups mutated despite persist failure: %+v", pgs)
	}

	// Succeeds after ENOSPC clears, then persist error on DynamicNeighborAdd rolls back GoBGP.
	store.failPeerGroups = nil
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{
		PeerGroup: &v1.BgpPeerGroupConfig{
			Name:                "pg-ok",
			HoldTimeSec:         9,
			KeepaliveSec:        3,
			ConnectRetrySec:     2,
			DefaultImportAction: "reject",
		},
	})); err != nil {
		t.Fatalf("PeerGroupPut(pg-ok): %v", err)
	}
	store.failDynamic = errors.New("ENOSPC")
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
		DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
			Prefix:    "203.0.113.0/24",
			PeerGroup: "pg-ok",
		},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("DynamicNeighborAdd ENOSPC = %v, want Internal", err)
	}
	dns, err := sess.ListDynamicNeighbors(ctx)
	if err != nil {
		t.Fatalf("sess.ListDynamicNeighbors: %v", err)
	}
	if len(dns) != 0 {
		t.Fatalf("GoBGP dynamic neighbor leaked after persist rollback: %+v", dns)
	}

	// Unnumbered peer validation: mutually exclusive neighbor & neighbor_interface.
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor:          "198.51.100.5",
			NeighborInterface: "eth0",
			PeerAsn:           65005,
		},
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("PeerAdd both neighbor and interface = %v, want InvalidArgument", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			PeerAsn: 65005,
		},
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("PeerAdd neither neighbor nor interface = %v, want InvalidArgument", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			NeighborInterface: "too-long-iface-name-123",
			PeerAsn:           65005,
		},
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("PeerAdd overlong interface = %v, want InvalidArgument", err)
	}
	// Static peer referencing unknown peer group is rejected.
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor:  "198.51.100.5",
			PeerGroup: "missing-pg",
		},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerAdd unknown peer group = %v, want FailedPrecondition", err)
	}
	// Static peer referencing valid peer group inherits the group's timers when omitted
	// and blocks peer group delete.
	addPGPeer, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor:  "198.51.100.5",
			PeerAsn:   65005,
			PeerGroup: "pg-ok",
		},
	}))
	if err != nil {
		t.Fatalf("PeerAdd with valid peer_group: %v", err)
	}
	gotPeer := addPGPeer.Msg.GetPeer()
	if gotPeer.GetHoldTimeSec() != 9 || gotPeer.GetKeepaliveSec() != 3 || gotPeer.GetConnectRetrySec() != 2 {
		t.Fatalf("peer group member timers = (%d, %d, %d), want inherited (9, 3, 2)",
			gotPeer.GetHoldTimeSec(), gotPeer.GetKeepaliveSec(), gotPeer.GetConnectRetrySec())
	}
	if _, err := srv.PeerGroupDelete(ctx, connect.NewRequest(&v1.PeerGroupDeleteRequest{Name: "pg-ok"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerGroupDelete while peer references it = %v, want FailedPrecondition", err)
	}
}

type fakeUnnumberedPeerManager struct {
	bgp.PeerManager
	resolvedAddr string
	iface        string
	adminDown    bool
	deleted      []string
}

func (f *fakeUnnumberedPeerManager) AddPeer(_ context.Context, _ bgp.PeerConfig) error { return nil }
func (f *fakeUnnumberedPeerManager) GetPeer(_ context.Context, neighbor string) (bgp.PeerStatus, error) {
	if neighbor == f.iface || neighbor == f.resolvedAddr {
		return bgp.PeerStatus{
			Neighbor:          f.resolvedAddr,
			NeighborInterface: f.iface,
			AdminDown:         f.adminDown,
		}, nil
	}
	return bgp.PeerStatus{}, bgp.ErrPeerNotFound
}
func (f *fakeUnnumberedPeerManager) DisablePeer(_ context.Context, neighbor, _ string) error {
	if neighbor != f.iface && neighbor != f.resolvedAddr {
		return bgp.ErrPeerNotFound
	}
	f.adminDown = true
	return nil
}
func (f *fakeUnnumberedPeerManager) EnablePeer(_ context.Context, neighbor string) error {
	if neighbor != f.iface && neighbor != f.resolvedAddr {
		return bgp.ErrPeerNotFound
	}
	f.adminDown = false
	return nil
}
func (f *fakeUnnumberedPeerManager) DeletePeer(_ context.Context, neighbor string) error {
	f.deleted = append(f.deleted, neighbor)
	return nil
}

func TestBgpPeerServer_UnnumberedEnableDisableDeleteByLinkLocal(t *testing.T) {
	ctx := context.Background()
	statePath := filepath.Join(t.TempDir(), "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	mgr := &fakeUnnumberedPeerManager{
		iface:        "eth0",
		resolvedAddr: "fe80::1%eth0",
	}
	srv := NewBgpPeerServer(mgr, resMgr, zap.NewNop())

	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{NeighborInterface: "eth0", PeerAsn: 65010},
	})); err != nil {
		t.Fatalf("PeerAdd(eth0): %v", err)
	}

	// Disable via resolved link-local address must persist AdminDown=true on eth0.
	if _, err := srv.PeerDisable(ctx, connect.NewRequest(&v1.PeerDisableRequest{
		Neighbor: "fe80::1%eth0",
	})); err != nil {
		t.Fatalf("PeerDisable(fe80::1%%eth0): %v", err)
	}
	reloaded, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload after disable: %v", err)
	}
	if peers := reloaded.RuntimeBgpPeers(); len(peers) != 1 || peers[0].NeighborInterface != "eth0" || !peers[0].AdminDown {
		t.Fatalf("persisted peers after disable by link-local = %+v, want eth0 AdminDown=true", peers)
	}

	// Enable via resolved link-local address must persist AdminDown=false on eth0.
	if _, err := srv.PeerEnable(ctx, connect.NewRequest(&v1.PeerEnableRequest{
		Neighbor: "fe80::1%eth0",
	})); err != nil {
		t.Fatalf("PeerEnable(fe80::1%%eth0): %v", err)
	}
	reloaded2, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload after enable: %v", err)
	}
	if peers := reloaded2.RuntimeBgpPeers(); len(peers) != 1 || peers[0].AdminDown {
		t.Fatalf("persisted peers after enable by link-local = %+v, want eth0 AdminDown=false", peers)
	}

	// Delete via resolved link-local address must remove eth0 from state.json.
	if _, err := srv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{
		Neighbor: "fe80::1%eth0",
	})); err != nil {
		t.Fatalf("PeerDelete(fe80::1%%eth0): %v", err)
	}
	if peers := resMgr.RuntimeBgpPeers(); len(peers) != 0 {
		t.Fatalf("runtime peers after delete by link-local = %+v, want empty", peers)
	}
}

type captureGRPeerMgr struct {
	fakeUnnumberedPeerManager
	addedPeers []bgp.PeerConfig
	putGroups  []bgp.PeerGroupConfig
}

func (m *captureGRPeerMgr) AddPeer(_ context.Context, p bgp.PeerConfig) error {
	m.addedPeers = append(m.addedPeers, p)
	return nil
}

func (m *captureGRPeerMgr) GetPeer(_ context.Context, neighbor string) (bgp.PeerStatus, error) {
	for _, p := range m.addedPeers {
		if p.Neighbor == neighbor || p.NeighborInterface == neighbor {
			return bgp.PeerStatus{Neighbor: p.Neighbor, PeerASN: p.PeerASN, Families: p.Families}, nil
		}
	}
	return bgp.PeerStatus{}, bgp.ErrPeerNotFound
}

func (m *captureGRPeerMgr) PutPeerGroup(_ context.Context, pg bgp.PeerGroupConfig) error {
	m.putGroups = append(m.putGroups, pg)
	return nil
}

func TestBgpPeerServer_RuntimePeerAndGroupInheritActiveGRAndLLGR(t *testing.T) {
	ctx := context.Background()
	mgr := &captureGRPeerMgr{}
	resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	srv := NewBgpPeerServer(mgr, resMgr, zap.NewNop())
	srv.SetGracefulRestart(&bgp.GracefulRestart{
		RestartTimeSec:          90,
		Families:                []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN},
		Restarting:              true, // must be cleared for post-boot RPC adds
		LongLivedEnabled:        true,
		LongLivedRestartTimeSec: 3600,
		LongLivedFamilies:       []bgp.Family{bgp.FamilyEVPN},
	})

	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{
		PeerGroup: &v1.BgpPeerGroupConfig{
			Name:     "pg-llgr",
			PeerAsn:  65010,
			Families: []string{"vpnv4", "evpn"},
		},
	})); err != nil {
		t.Fatalf("PeerGroupPut: %v", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor: "198.51.100.10",
			PeerAsn:  65010,
			Families: []string{"vpnv4", "evpn"},
		},
	})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}

	if len(mgr.putGroups) != 1 || mgr.putGroups[0].GracefulRestart == nil {
		t.Fatalf("PeerGroupPut did not inherit GR: %+v", mgr.putGroups)
	}
	pgGR := mgr.putGroups[0].GracefulRestart
	if pgGR.Restarting || !pgGR.LongLivedEnabled || pgGR.LongLivedRestartTimeSec != 3600 {
		t.Fatalf("PeerGroupPut GR = %+v, want Restarting=false LongLivedEnabled=true 3600", pgGR)
	}
	if len(mgr.addedPeers) != 1 || mgr.addedPeers[0].GracefulRestart == nil {
		t.Fatalf("PeerAdd did not inherit GR: %+v", mgr.addedPeers)
	}
	pGR := mgr.addedPeers[0].GracefulRestart
	if pGR.Restarting || !pGR.LongLivedEnabled || pGR.LongLivedRestartTimeSec != 3600 {
		t.Fatalf("PeerAdd GR = %+v, want Restarting=false LongLivedEnabled=true 3600", pGR)
	}
}
