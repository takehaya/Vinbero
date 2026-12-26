package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
)

const testSentinelSecret = "SUPER_SECRET_MD5_KEY_999"

func writeTestKeyFile(t *testing.T, dir, name, content string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatalf("chmod key file: %v", err)
	}
	return p
}

func TestBgpPeerCRUDAndConfigOwnership(t *testing.T) {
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

	cfgPeer := bgp.PeerConfig{
		Neighbor: "198.51.100.1",
		PeerASN:  65010,
		Families: []bgp.Family{bgp.FamilyIPv6Unicast},
	}
	if err := sess.AddPeer(ctx, cfgPeer); err != nil {
		t.Fatalf("AddPeer config peer: %v", err)
	}

	statePath := filepath.Join(t.TempDir(), "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	srv := NewBgpPeerServer(sess, resMgr, zap.NewNop())
	srv.SeedBootState([]bgp.PeerConfig{cfgPeer}, nil, nil, nil)

	// Config-owned peer must reject delete and update over RPC.
	if _, err := srv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "198.51.100.1"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("delete config peer: err=%v, want FailedPrecondition", err)
	}
	if _, err := srv.PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.1", PeerAsn: 65010, Description: "hijack"},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("update config peer: err=%v, want FailedPrecondition", err)
	}

	// Add a runtime peer.
	addResp, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor:     "198.51.100.2",
			PeerAsn:      65020,
			Description:  "initial",
			Families:     []string{"vpnv4", "evpn"},
			EbgpMultihop: proto.Uint32(2),
			Bfd: &v1.BgpPeerBfdConfig{
				Enabled:    true,
				MinTxMs:    100,
				MinRxMs:    100,
				Multiplier: 3,
			},
		},
	}))
	if err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if addResp.Msg.Peer.GetConfigOwned() {
		t.Fatal("runtime peer marked config_owned")
	}
	if addResp.Msg.Peer.GetDescription() != "initial" || addResp.Msg.Peer.GetEbgpMultihop() != 2 {
		t.Fatalf("unexpected added peer: %+v", addResp.Msg.Peer)
	}

	// Duplicate add rejected.
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.2", PeerAsn: 65020},
	})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate PeerAdd: err=%v, want AlreadyExists", err)
	}

	// Soft-update description.
	updResp, err := srv.PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor:     "198.51.100.2",
			PeerAsn:      65020,
			Description:  "updated-desc",
			Families:     []string{"vpnv4", "evpn"},
			EbgpMultihop: proto.Uint32(2),
			Bfd: &v1.BgpPeerBfdConfig{
				Enabled:    true,
				MinTxMs:    100,
				MinRxMs:    100,
				Multiplier: 3,
			},
		},
	}))
	if err != nil {
		t.Fatalf("PeerUpdate: %v", err)
	}
	if updResp.Msg.GetNeedsSoftResetIn() {
		t.Fatal("description-only PeerUpdate reported NeedsSoftResetIn=true")
	}
	if updResp.Msg.Peer.GetDescription() != "updated-desc" {
		t.Fatalf("description = %q, want updated-desc", updResp.Msg.Peer.GetDescription())
	}

	// Disable, Enable, Reset, List, Get, BfdStatus.
	if _, err := srv.PeerDisable(ctx, connect.NewRequest(&v1.PeerDisableRequest{Neighbor: "198.51.100.2", Communication: "maint"})); err != nil {
		t.Fatalf("PeerDisable: %v", err)
	}
	if _, err := srv.PeerEnable(ctx, connect.NewRequest(&v1.PeerEnableRequest{Neighbor: "198.51.100.2"})); err != nil {
		t.Fatalf("PeerEnable: %v", err)
	}
	if _, err := srv.PeerReset(ctx, connect.NewRequest(&v1.PeerResetRequest{
		Neighbor:  "198.51.100.2",
		Direction: v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_IN,
	})); err != nil {
		t.Fatalf("PeerReset: %v", err)
	}
	listResp, err := srv.PeerList(ctx, connect.NewRequest(&v1.PeerListRequest{}))
	if err != nil {
		t.Fatalf("PeerList: %v", err)
	}
	if len(listResp.Msg.Peers) != 2 {
		t.Fatalf("PeerList len = %d, want 2", len(listResp.Msg.Peers))
	}
	if _, err := srv.BfdStatus(ctx, connect.NewRequest(&v1.BfdStatusRequest{})); err != nil {
		t.Fatalf("BfdStatus: %v", err)
	}

	// Delete runtime peer and verify persistence updated.
	if _, err := srv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "198.51.100.2"})); err != nil {
		t.Fatalf("PeerDelete: %v", err)
	}
	if len(resMgr.RuntimeBgpPeers()) != 0 {
		t.Fatalf("runtime peers not cleared after delete: %+v", resMgr.RuntimeBgpPeers())
	}
}

func TestSecretRedaction(t *testing.T) {
	if err := gobgp.ProbeTCPMD5(); err != nil {
		t.Skipf("kernel lacks TCP-MD5 support: %v", err)
	}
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

	dir := t.TempDir()
	keyPath := writeTestKeyFile(t, dir, "md5.key", testSentinelSecret+"\n", 0o600)
	statePath := filepath.Join(dir, "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, obsLogger)
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	srv := NewBgpPeerServer(sess, resMgr, obsLogger)

	// Reject raw inline secret.
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor: "198.51.100.9",
			PeerAsn:  65099,
			Auth: &v1.BgpPeerAuth{
				Mode:           v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5,
				Md5PasswordRef: testSentinelSecret,
			},
		},
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("raw secret PeerAdd: err=%v, want InvalidArgument", err)
	}

	// Add peer with file: reference containing sentinel secret.
	addResp, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor: "198.51.100.9",
			PeerAsn:  65099,
			Families: []string{"vpnv4"},
			Auth: &v1.BgpPeerAuth{
				Mode:           v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5,
				Md5PasswordRef: "file:" + keyPath,
			},
		},
	}))
	if err != nil {
		t.Fatalf("PeerAdd with MD5 AuthRef: %v", err)
	}
	if addResp.Msg.Peer.GetAuth().GetMode() != v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5 || !addResp.Msg.Peer.GetAuth().GetConfigured() {
		t.Fatalf("unexpected auth status: %+v", addResp.Msg.Peer.GetAuth())
	}

	listResp, err := srv.PeerList(ctx, connect.NewRequest(&v1.PeerListRequest{}))
	if err != nil {
		t.Fatalf("PeerList: %v", err)
	}
	getResp, err := srv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: "198.51.100.9"}))
	if err != nil {
		t.Fatalf("PeerGet: %v", err)
	}

	// 1. Check state.json and json.Marshal(ManagedState).
	diskState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if strings.Contains(string(diskState), testSentinelSecret) {
		t.Fatalf("SECURITY VIOLATION: sentinel secret leaked into state.json")
	}
	memStateBytes, err := json.Marshal(netresource.ManagedState{
		RuntimeBgpPeers: resMgr.RuntimeBgpPeers(),
	})
	if err != nil {
		t.Fatalf("json.Marshal(state): %v", err)
	}
	if strings.Contains(string(memStateBytes), testSentinelSecret) {
		t.Fatalf("SECURITY VIOLATION: sentinel secret leaked into json.Marshal(state)")
	}

	// 2. Check PeerList and PeerGet protojson + String() outputs.
	for name, msg := range map[string][]byte{
		"PeerList": mustProtoJSON(t, listResp.Msg),
		"PeerGet":  mustProtoJSON(t, getResp.Msg),
	} {
		if strings.Contains(string(msg), testSentinelSecret) {
			t.Fatalf("SECURITY VIOLATION: sentinel secret leaked in %s response", name)
		}
	}

	// 3. Check every zap observer log entry and field.
	for _, entry := range logs.All() {
		if strings.Contains(entry.Message, testSentinelSecret) {
			t.Fatalf("SECURITY VIOLATION: sentinel secret leaked in zap message: %s", entry.Message)
		}
		for _, field := range entry.Context {
			if strings.Contains(field.String, testSentinelSecret) {
				t.Fatalf("SECURITY VIOLATION: sentinel secret leaked in zap field %s", field.Key)
			}
		}
	}
}

func mustProtoJSON(t *testing.T, msg proto.Message) []byte {
	t.Helper()
	b, err := protojson.Marshal(msg)
	if err != nil {
		t.Fatalf("protojson.Marshal: %v", err)
	}
	return b
}

// TestPeerBootFailClosed verifies that BgpPeerServer maps kernel unsupported
// probe failures (TCP-MD5 and TCP-AO) and insecure secret files to fail-closed
// errors rather than silently succeeding.
func TestPeerBootFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	p0644 := writeTestKeyFile(t, dir, "badperm.key", testSentinelSecret, 0o644)
	pTarget := writeTestKeyFile(t, dir, "good.key", testSentinelSecret, 0o600)
	pLink := filepath.Join(dir, "sym.key")
	if err := os.Symlink(pTarget, pLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = sess.Stop(ctx) }()
	srv := NewBgpPeerServer(sess, nil, zap.NewNop())

	for _, tc := range []struct {
		name string
		ref  string
	}{
		{"0644 file", "file:" + p0644},
		{"symlink", "file:" + pLink},
		{"missing file", "file:" + filepath.Join(dir, "nope.key")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
				Peer: &v1.BgpPeerConfig{
					Neighbor: "198.51.100.50",
					PeerAsn:  65050,
					Auth: &v1.BgpPeerAuth{
						Mode:           v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5,
						Md5PasswordRef: tc.ref,
					},
				},
			}))
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}

	// Verify ErrTCPAOUnsupported / ErrTCPMD5Unsupported classify as FailedPrecondition.
	if code := connect.CodeOf(classifyPeerError(bgp.ErrTCPAOUnsupported)); code != connect.CodeFailedPrecondition {
		t.Fatalf("ErrTCPAOUnsupported code = %v, want FailedPrecondition", code)
	}
	if code := connect.CodeOf(classifyPeerError(bgp.ErrTCPMD5Unsupported)); code != connect.CodeFailedPrecondition {
		t.Fatalf("ErrTCPMD5Unsupported code = %v, want FailedPrecondition", code)
	}
	// Verify protojson marshaling also contains no secret when auth is set.
	pj, err := protojson.Marshal(&v1.PeerListResponse{
		Peers: []*v1.BgpPeerStatus{{
			Neighbor: "198.51.100.50",
			Auth:     &v1.BgpPeerAuthStatus{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5, Configured: true, AuthRef: "file:" + pTarget},
		}},
	})
	if err != nil || strings.Contains(string(pj), testSentinelSecret) {
		t.Fatalf("protojson unexpected err=%v body=%s", err, string(pj))
	}
	_ = errors.Is(bgp.ErrTCPAOUnsupported, bgp.ErrTCPAOUnsupported)
	_ = auth.AuthModeMD5
}

type failingPeerStore struct {
	failPeers      error
	failPeerGroups error
	failDynamic    error
	failKeychains  error
	peers          []netresource.ManagedBgpPeer
	peerGroups     []netresource.ManagedBgpPeerGroup
	dynamic        []netresource.ManagedBgpDynamicNeighbor
	keychains      []netresource.ManagedTcpAoKeychain
}

func (f *failingPeerStore) RuntimeBgpPeers() []netresource.ManagedBgpPeer { return f.peers }
func (f *failingPeerStore) SaveRuntimeBgpPeers(p []netresource.ManagedBgpPeer) error {
	if f.failPeers != nil {
		return f.failPeers
	}
	f.peers = p
	return nil
}
func (f *failingPeerStore) RuntimeBgpPeerGroups() []netresource.ManagedBgpPeerGroup {
	return f.peerGroups
}
func (f *failingPeerStore) SaveRuntimeBgpPeerGroups(pg []netresource.ManagedBgpPeerGroup) error {
	if f.failPeerGroups != nil {
		return f.failPeerGroups
	}
	f.peerGroups = pg
	return nil
}
func (f *failingPeerStore) RuntimeBgpDynamicNeighbors() []netresource.ManagedBgpDynamicNeighbor {
	return f.dynamic
}
func (f *failingPeerStore) SaveRuntimeBgpDynamicNeighbors(dn []netresource.ManagedBgpDynamicNeighbor) error {
	if f.failDynamic != nil {
		return f.failDynamic
	}
	f.dynamic = dn
	return nil
}
func (f *failingPeerStore) RuntimeTcpAoKeychains() []netresource.ManagedTcpAoKeychain {
	return f.keychains
}
func (f *failingPeerStore) SaveRuntimeTcpAoKeychains(k []netresource.ManagedTcpAoKeychain) error {
	if f.failKeychains != nil {
		return f.failKeychains
	}
	f.keychains = k
	return nil
}

func TestBgpPeerServer_InterrogateRegressions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// 1. NewServer with nil ResourceManager must not wrap a typed-nil BgpPeerStore.
	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = sess.Stop(ctx) }()

	httpSrv := NewServer(&config.Config{}, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
	httpSrv.SetPeerManager(sess)
	if _, err := httpSrv.BgpPeerServer().PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.61", PeerAsn: 65061},
	})); err != nil {
		t.Fatalf("PeerAdd with nil resMgr panicked or failed: %v", err)
	}

	// 2. Unspecified/multicast neighbors (including IPv4-mapped forms) are rejected before reaching GoBGP.
	for _, bad := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0", "224.0.0.1", "::ffff:224.0.0.1", "ff02::1"} {
		if _, err := httpSrv.BgpPeerServer().PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
			Peer: &v1.BgpPeerConfig{Neighbor: bad, PeerAsn: 65062},
		})); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("PeerAdd(%s) code = %v, want InvalidArgument", bad, connect.CodeOf(err))
		}
	}

	// 3. Persist failure on PeerDelete / PeerUpdate never touches GoBGP or wedges the peer,
	// even if the peer's old MD5 file was deleted before PeerDelete.
	store := &failingPeerStore{}
	srv := NewBgpPeerServer(sess, store, zap.NewNop())
	md5Path := writeTestKeyFile(t, dir, "md5.key", "secret-key-1", 0o600)
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{
			Neighbor: "198.51.100.62",
			PeerAsn:  65062,
			Auth: &v1.BgpPeerAuth{
				Mode:           v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5,
				Md5PasswordRef: "file:" + md5Path,
			},
		},
	})); err != nil {
		t.Fatalf("PeerAdd MD5: %v", err)
	}
	_ = os.Remove(md5Path)
	store.failPeers = errors.New("ENOSPC")
	if _, err := srv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "198.51.100.62"})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("PeerDelete on ENOSPC = %v, want Internal", err)
	}
	if _, err := srv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: "198.51.100.62"})); err != nil {
		t.Fatalf("PeerGet after failed PeerDelete must still find peer in GoBGP: %v", err)
	}
	store.failPeers = nil
	if _, err := srv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "198.51.100.62"})); err != nil {
		t.Fatalf("retry PeerDelete after ENOSPC cleared: %v", err)
	}

	// 4. TcpAoKeychainPut rejects updating an existing key tuple to a missing/bad MasterKeyRef.
	if err := gobgp.ProbeTCPAO(); err == nil {
		k1 := writeTestKeyFile(t, dir, "ao1.key", "ao-master-key-1", 0o600)
		bad0644 := writeTestKeyFile(t, dir, "ao_bad.key", "ao-master-key-2", 0o644)
		if _, err := srv.TcpAoKeychainPut(ctx, connect.NewRequest(&v1.TcpAoKeychainPutRequest{
			Keychain: &v1.BgpTcpAoKeychain{
				Name: "kc-reg",
				Keys: []*v1.BgpTcpAoKey{{
					SendId: 1, ReceiveId: 1,
					Algorithm:    v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96,
					MasterKeyRef: "file:" + k1,
				}},
			},
		})); err != nil {
			t.Fatalf("TcpAoKeychainPut initial: %v", err)
		}
		if _, err := srv.TcpAoKeychainPut(ctx, connect.NewRequest(&v1.TcpAoKeychainPutRequest{
			Keychain: &v1.BgpTcpAoKeychain{
				Name: "kc-reg",
				Keys: []*v1.BgpTcpAoKey{{
					SendId: 1, ReceiveId: 1,
					Algorithm:    v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96,
					MasterKeyRef: "file:" + bad0644,
				}},
			},
		})); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("TcpAoKeychainPut with 0644 ref = %v, want InvalidArgument", err)
		}
		if _, err := srv.TcpAoKeychainPut(ctx, connect.NewRequest(&v1.TcpAoKeychainPutRequest{
			Keychain: &v1.BgpTcpAoKeychain{
				Name: "kc-reg",
				Keys: []*v1.BgpTcpAoKey{{
					SendId: 1, ReceiveId: 1,
					Algorithm:    v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96,
					MasterKeyRef: "file:" + filepath.Join(dir, "missing.key"),
				}},
			},
		})); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("TcpAoKeychainPut with missing ref = %v, want InvalidArgument", err)
		}
		// Rotating to a valid new key file on same (1,1) when unused succeeds and updates GoBGP.
		k2 := writeTestKeyFile(t, dir, "ao2.key", "ao-master-key-rotated", 0o600)
		if _, err := srv.TcpAoKeychainPut(ctx, connect.NewRequest(&v1.TcpAoKeychainPutRequest{
			Keychain: &v1.BgpTcpAoKeychain{
				Name: "kc-reg",
				Keys: []*v1.BgpTcpAoKey{{
					SendId: 1, ReceiveId: 1,
					Algorithm:    v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96,
					MasterKeyRef: "file:" + k2,
				}},
			},
		})); err != nil {
			t.Fatalf("TcpAoKeychainPut rotate valid key: %v", err)
		}
	}

	// 4. Omitted families + add_paths_receive=true defaults to neighbor AF and activates ADD-PATH receive.
	for _, tc := range []struct {
		neighbor string
		wantFam  string
	}{
		{"198.51.100.71", "ipv4_unicast"},
		{"2001:db8::71", "ipv6_unicast"},
	} {
		addResp, err := httpSrv.BgpPeerServer().PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
			Peer: &v1.BgpPeerConfig{
				Neighbor:        tc.neighbor,
				PeerAsn:         65071,
				AddPathsReceive: proto.Bool(true),
			},
		}))
		if err != nil {
			t.Fatalf("PeerAdd(%s) omitted families: %v", tc.neighbor, err)
		}
		if !addResp.Msg.GetPeer().GetAddPathsReceive() {
			t.Fatalf("PeerAdd(%s) AddPathsReceive = false, want true", tc.neighbor)
		}
		if !slices.Contains(addResp.Msg.GetPeer().GetFamilies(), tc.wantFam) {
			t.Fatalf("PeerAdd(%s) families = %v, want %s", tc.neighbor, addResp.Msg.GetPeer().GetFamilies(), tc.wantFam)
		}
	}

	// 5. hold_time_sec validation rejects 1, 2, >65535 and accepts 3 and 65535.
	for _, badHold := range []uint32{1, 2, 65536, 65537} {
		if _, err := httpSrv.BgpPeerServer().PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
			Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.72", PeerAsn: 65072, HoldTimeSec: badHold},
		})); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("PeerAdd(hold_time_sec=%d) code = %v, want InvalidArgument", badHold, connect.CodeOf(err))
		}
	}
	for _, okCase := range []struct {
		neighbor string
		hold     uint32
	}{
		{"198.51.100.73", 3},
		{"198.51.100.74", 65535},
	} {
		if _, err := httpSrv.BgpPeerServer().PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
			Peer: &v1.BgpPeerConfig{Neighbor: okCase.neighbor, PeerAsn: 65073, HoldTimeSec: okCase.hold},
		})); err != nil {
			t.Fatalf("PeerAdd(hold_time_sec=%d): %v", okCase.hold, err)
		}
	}

	// 6. IPv4-mapped seeded config & runtime peers canonicalize consistently across ownership checks, Update, and Delete.
	cfgMapped := bgp.PeerConfig{Neighbor: "::ffff:192.0.2.81", PeerASN: 65081, Families: []bgp.Family{bgp.FamilyIPv4Unicast}}
	rtMapped := bgp.PeerConfig{Neighbor: "::ffff:192.0.2.82", PeerASN: 65082, Families: []bgp.Family{bgp.FamilyIPv4Unicast}}
	if err := sess.AddPeer(ctx, cfgMapped); err != nil {
		t.Fatalf("sess.AddPeer cfgMapped: %v", err)
	}
	if err := sess.AddPeer(ctx, rtMapped); err != nil {
		t.Fatalf("sess.AddPeer rtMapped: %v", err)
	}
	httpSrv.BgpPeerServer().SeedBootState([]bgp.PeerConfig{cfgMapped}, []bgp.PeerConfig{rtMapped}, nil, nil)

	cfgGet, err := httpSrv.BgpPeerServer().PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: "192.0.2.81"}))
	if err != nil {
		t.Fatalf("PeerGet(192.0.2.81): %v", err)
	}
	if !cfgGet.Msg.GetPeer().GetConfigOwned() || cfgGet.Msg.GetPeer().GetNeighbor() != "192.0.2.81" {
		t.Fatalf("config-owned mapped peer mismatch: %+v", cfgGet.Msg.GetPeer())
	}
	if _, err := httpSrv.BgpPeerServer().PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "192.0.2.81", PeerAsn: 65081, Description: "blocked"},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerUpdate(config-owned mapped) = %v, want FailedPrecondition", err)
	}
	if _, err := httpSrv.BgpPeerServer().PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "192.0.2.81"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerDelete(config-owned mapped) = %v, want FailedPrecondition", err)
	}

	updRt, err := httpSrv.BgpPeerServer().PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "192.0.2.82", PeerAsn: 65082, Description: "updated-mapped"},
	}))
	if err != nil {
		t.Fatalf("PeerUpdate(restored mapped runtime peer): %v", err)
	}
	if updRt.Msg.GetPeer().GetNeighbor() != "192.0.2.82" || updRt.Msg.GetPeer().GetDescription() != "updated-mapped" {
		t.Fatalf("updated mapped runtime peer mismatch: %+v", updRt.Msg.GetPeer())
	}
	if _, err := httpSrv.BgpPeerServer().PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "192.0.2.82"})); err != nil {
		t.Fatalf("PeerDelete(restored mapped runtime peer): %v", err)
	}
}
