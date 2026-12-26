package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
)

type fakeBootProber struct {
	md5Err error
	aoErr  error
}

func (f fakeBootProber) ProbeTCPMD5() error { return f.md5Err }
func (f fakeBootProber) ProbeTCPAO() error  { return f.aoErr }

type recordingBootSession struct {
	events []string
}

func (r *recordingBootSession) PutTcpAoKeychain(_ context.Context, kc auth.TcpAoKeychainSpec) error {
	r.events = append(r.events, "keychain:"+kc.Name)
	return nil
}

func (r *recordingBootSession) PutPeerGroup(_ context.Context, pg bgp.PeerGroupConfig) error {
	r.events = append(r.events, "peer_group:"+pg.Name)
	return nil
}

func (r *recordingBootSession) AddBootPeer(_ context.Context, p bgp.PeerConfig) error {
	r.events = append(r.events, "peer:"+p.Key())
	return nil
}

func (r *recordingBootSession) AddDynamicNeighbor(_ context.Context, dn bgp.DynamicNeighborConfig) error {
	r.events = append(r.events, "dynamic:"+dn.Prefix+"@"+dn.PeerGroup)
	return nil
}

func (r *recordingBootSession) StartListening(_ context.Context) error {
	r.events = append(r.events, "listen")
	return nil
}

func TestPrepareBootBGPPeers_FailClosedBeforeStartListening(t *testing.T) {
	dir := t.TempDir()
	goodKey := filepath.Join(dir, "good.key")
	if err := os.WriteFile(goodKey, []byte("SUPER_SECRET_MD5_KEY_999\n"), 0o600); err != nil {
		t.Fatalf("write good key: %v", err)
	}
	badPermKey := filepath.Join(dir, "badperm.key")
	if err := os.WriteFile(badPermKey, []byte("SUPER_SECRET_MD5_KEY_999\n"), 0o600); err != nil {
		t.Fatalf("write badperm key: %v", err)
	}
	if err := os.Chmod(badPermKey, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	symKey := filepath.Join(dir, "sym.key")
	if err := os.Symlink(goodKey, symKey); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	cases := []struct {
		name   string
		cfg    *config.Config
		prober bootAuthProber
	}{
		{
			name: "missing MD5 secret file",
			cfg: &config.Config{BGP: config.BGPConfig{Peers: []config.BGPPeerConfig{{
				Neighbor: "192.0.2.2", PeerASN: 65002,
				Auth: &config.BGPPeerAuthConfig{Mode: "md5", MD5PasswordRef: "file:" + filepath.Join(dir, "missing.key")},
			}}}},
			prober: fakeBootProber{},
		},
		{
			name: "0644 MD5 secret file",
			cfg: &config.Config{BGP: config.BGPConfig{Peers: []config.BGPPeerConfig{{
				Neighbor: "192.0.2.2", PeerASN: 65002,
				Auth: &config.BGPPeerAuthConfig{Mode: "md5", MD5PasswordRef: "file:" + badPermKey},
			}}}},
			prober: fakeBootProber{},
		},
		{
			name: "symlink MD5 secret file",
			cfg: &config.Config{BGP: config.BGPConfig{Peers: []config.BGPPeerConfig{{
				Neighbor: "192.0.2.2", PeerASN: 65002,
				Auth: &config.BGPPeerAuthConfig{Mode: "md5", MD5PasswordRef: "file:" + symKey},
			}}}},
			prober: fakeBootProber{},
		},
		{
			name: "kernel lacks TCP_MD5SIG_EXT",
			cfg: &config.Config{BGP: config.BGPConfig{Peers: []config.BGPPeerConfig{{
				Neighbor: "192.0.2.2", PeerASN: 65002,
				Auth: &config.BGPPeerAuthConfig{Mode: "md5", MD5PasswordRef: "file:" + goodKey},
			}}}},
			prober: fakeBootProber{md5Err: bgp.ErrTCPMD5Unsupported},
		},
		{
			name: "kernel lacks CONFIG_TCP_AO",
			cfg: &config.Config{BGP: config.BGPConfig{
				TcpAoKeychains: []config.BGPTcpAoKeychainConfig{{
					Name: "kc1",
					Keys: []config.BGPTcpAoKeyConfig{{SendID: 1, ReceiveID: 1, Algorithm: "hmac-sha-1-96", MasterKeyRef: "file:" + goodKey}},
				}},
				Peers: []config.BGPPeerConfig{{
					Neighbor: "192.0.2.3", PeerASN: 65003,
					Auth: &config.BGPPeerAuthConfig{Mode: "tcp_ao", TcpAoKeychain: "kc1", TcpAoSendID: 1},
				}},
			}},
			prober: fakeBootProber{aoErr: bgp.ErrTCPAOUnsupported},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess := &recordingBootSession{}
			plan, err := prepareBootBGPPeers(tc.cfg, false, nil, tc.prober, zap.NewNop())
			if err == nil {
				_ = applyBootBGPPeersThenListen(context.Background(), sess, plan, nil, nil)
				t.Fatalf("expected fail-closed boot error for %s, got nil", tc.name)
			}
			// Because prepareBootBGPPeers failed, StartListening was never reached.
			if len(sess.events) != 0 {
				t.Fatalf("StartListening/AddPeer invoked despite preflight error: %v", sess.events)
			}
		})
	}
}

func TestPrepareAndApplyBootBGPPeers_RestoresRuntimePeersBeforeListen(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ao.key")
	if err := os.WriteFile(keyPath, []byte("ao-secret-012345\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	statePath := filepath.Join(dir, "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	if err := resMgr.SaveRuntimeTcpAoKeychains([]netresource.ManagedTcpAoKeychain{{
		Name: "kc-rt",
		Keys: []netresource.ManagedTcpAoKey{{
			SendID: 1, ReceiveID: 1, Algorithm: "hmac-sha-1-96", MasterKeyRef: "file:" + keyPath,
		}},
	}}); err != nil {
		t.Fatalf("SaveRuntimeTcpAoKeychains: %v", err)
	}
	if err := resMgr.SaveRuntimeBgpPeers([]netresource.ManagedBgpPeer{
		{
			Neighbor: "192.0.2.10",
			PeerASN:  65010,
			Families: []string{"vpnv4"},
			Auth:     &netresource.ManagedBgpPeerAuth{Mode: "tcp_ao", TcpAoKeychain: "kc-rt", TcpAoSendID: 1},
		},
		// Duplicate of config peer: config must win.
		{
			Neighbor: "192.0.2.2",
			PeerASN:  65999,
			Families: []string{"vpnv4"},
		},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpPeers: %v", err)
	}

	cfg := &config.Config{BGP: config.BGPConfig{
		Peers: []config.BGPPeerConfig{{
			Neighbor: "192.0.2.2",
			PeerASN:  65002,
			Families: []string{"ipv6_unicast"},
		}},
	}}
	plan, err := prepareBootBGPPeers(cfg, false, resMgr, fakeBootProber{}, zap.NewNop())
	if err != nil {
		t.Fatalf("prepareBootBGPPeers: %v", err)
	}
	if len(plan.configPeers) != 1 || len(plan.runtimePeers) != 1 || len(plan.allKeychains) != 1 {
		t.Fatalf("unexpected plan counts: cfg=%d rt=%d kc=%d", len(plan.configPeers), len(plan.runtimePeers), len(plan.allKeychains))
	}

	sess := &recordingBootSession{}
	peerSrv := server.NewBgpPeerServer(nil, resMgr, zap.NewNop())
	if err := applyBootBGPPeersThenListen(context.Background(), sess, plan, peerSrv, nil); err != nil {
		t.Fatalf("applyBootBGPPeersThenListen: %v", err)
	}
	want := []string{"keychain:kc-rt", "peer:192.0.2.2", "peer:192.0.2.10", "listen"}
	if len(sess.events) != len(want) {
		t.Fatalf("events = %v, want %v", sess.events, want)
	}
	for i := range want {
		if sess.events[i] != want[i] {
			t.Fatalf("event[%d] = %q, want %q (all=%v)", i, sess.events[i], want[i], sess.events)
		}
	}

	// Verify config-owned peer 192.0.2.2 was pruned from state.json so removing
	// it from config on a subsequent restart does NOT resurrect the stale entry.
	reloaded, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload ResourceManager: %v", err)
	}
	if got := reloaded.RuntimeBgpPeers(); len(got) != 1 || got[0].Neighbor != "192.0.2.10" {
		t.Fatalf("reloaded RuntimeBgpPeers = %+v, want only 192.0.2.10 (192.0.2.2 pruned)", got)
	}

	// Verify the same pruning applies to a runtime TCP-AO keychain promoted to config.
	if err := reloaded.SaveRuntimeTcpAoKeychains([]netresource.ManagedTcpAoKeychain{
		{
			Name: "kc-rt",
			Keys: []netresource.ManagedTcpAoKey{{SendID: 1, ReceiveID: 1, Algorithm: "hmac-sha-1-96", MasterKeyRef: "file:" + keyPath}},
		},
		{
			Name: "kc-promoted",
			Keys: []netresource.ManagedTcpAoKey{{SendID: 1, ReceiveID: 1, Algorithm: "hmac-sha-1-96", MasterKeyRef: "file:/nonexistent/deleted.key"}},
		},
	}); err != nil {
		t.Fatalf("SaveRuntimeTcpAoKeychains: %v", err)
	}
	cfgPromoteKC := &config.Config{BGP: config.BGPConfig{
		TcpAoKeychains: []config.BGPTcpAoKeychainConfig{{
			Name: "kc-promoted",
			Keys: []config.BGPTcpAoKeyConfig{{SendID: 1, ReceiveID: 1, Algorithm: "hmac-sha-1-96", MasterKeyRef: "file:" + keyPath}},
		}},
	}}
	if _, err := prepareBootBGPPeers(cfgPromoteKC, false, reloaded, fakeBootProber{}, zap.NewNop()); err != nil {
		t.Fatalf("prepareBootBGPPeers promoted keychain: %v", err)
	}
	reloaded2, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload2 ResourceManager: %v", err)
	}
	if got := reloaded2.RuntimeTcpAoKeychains(); len(got) != 1 || got[0].Name != "kc-rt" {
		t.Fatalf("reloaded2 RuntimeTcpAoKeychains = %+v, want only kc-rt (kc-promoted pruned)", got)
	}
	// Removing kc-promoted from config on next boot must not resurrect its stale deleted.key ref.
	if _, err := prepareBootBGPPeers(&config.Config{}, false, reloaded2, fakeBootProber{}, zap.NewNop()); err != nil {
		t.Fatalf("prepareBootBGPPeers after removing promoted keychain from config: %v", err)
	}

	// Verify IPv4-mapped IPv6 addresses canonicalize consistently between config and state.json.
	if err := reloaded2.SaveRuntimeBgpPeers([]netresource.ManagedBgpPeer{
		{Neighbor: "192.0.2.21", PeerASN: 65021, Families: []string{"ipv4_unicast"}},
		{Neighbor: "::ffff:192.0.2.22", PeerASN: 65022, Families: []string{"ipv4_unicast"}},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpPeers mapped: %v", err)
	}
	cfgMapped := &config.Config{BGP: config.BGPConfig{
		Peers: []config.BGPPeerConfig{{
			Neighbor: "::ffff:192.0.2.21",
			PeerASN:  65021,
			Families: []string{"ipv4_unicast"},
		}},
	}}
	planMapped, err := prepareBootBGPPeers(cfgMapped, false, reloaded2, fakeBootProber{}, zap.NewNop())
	if err != nil {
		t.Fatalf("prepareBootBGPPeers mapped: %v", err)
	}
	if len(planMapped.configPeers) != 1 || planMapped.configPeers[0].Neighbor != "192.0.2.21" {
		t.Fatalf("configPeers mapped = %+v, want [192.0.2.21]", planMapped.configPeers)
	}
	if len(planMapped.runtimePeers) != 1 || planMapped.runtimePeers[0].Neighbor != "192.0.2.22" {
		t.Fatalf("runtimePeers mapped = %+v, want [192.0.2.22]", planMapped.runtimePeers)
	}
	_ = errors.New("")
}

func TestPrepareAndApplyBootBGPPeers_PeerGroupsUnnumberedAndDynamicOrder(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "md5.key")
	if err := os.WriteFile(keyPath, []byte("peer-group-secret-123\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	statePath := filepath.Join(dir, "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	if err := resMgr.SaveRuntimeBgpPeerGroups([]netresource.ManagedBgpPeerGroup{
		{
			Name:                "pg-cfg",
			PeerASN:             65999,
			DefaultImportAction: "reject",
		},
		{
			Name:                "pg-rt",
			PeerASN:             0,
			Families:            []string{"ipv4_unicast", "ipv6_unicast"},
			DefaultImportAction: "reject",
			Auth:                &netresource.ManagedBgpPeerAuth{Mode: "md5", MD5PasswordRef: "file:" + keyPath},
		},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpPeerGroups: %v", err)
	}
	if err := resMgr.SaveRuntimeBgpPeers([]netresource.ManagedBgpPeer{
		{
			NeighborInterface: "eth1",
			PeerGroup:         "pg-rt",
			Families:          []string{"ipv4_unicast", "ipv6_unicast"},
		},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpPeers: %v", err)
	}
	if err := resMgr.SaveRuntimeBgpDynamicNeighbors([]netresource.ManagedBgpDynamicNeighbor{
		{
			Prefix:          "198.51.100.0/24",
			PeerGroup:       "pg-cfg",
			MaxDynamicPeers: 99,
		},
		{
			Prefix:          "203.0.113.0/24",
			PeerGroup:       "pg-rt",
			MaxDynamicPeers: 16,
		},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpDynamicNeighbors: %v", err)
	}

	cfg := &config.Config{BGP: config.BGPConfig{
		PeerGroups: []config.BGPPeerGroupConfig{{
			Name:                "pg-cfg",
			PeerASN:             65010,
			Families:            []string{"ipv4_unicast"},
			DefaultImportAction: "reject",
		}},
		Peers: []config.BGPPeerConfig{{
			NeighborInterface: "eth0",
			PeerGroup:         "pg-cfg",
		}},
		DynamicNeighbors: []config.BGPDynamicNeighborConfig{{
			Prefix:          "198.51.100.0/24",
			PeerGroup:       "pg-cfg",
			MaxDynamicPeers: 8,
		}},
	}}

	plan, err := prepareBootBGPPeers(cfg, false, resMgr, fakeBootProber{}, zap.NewNop())
	if err != nil {
		t.Fatalf("prepareBootBGPPeers: %v", err)
	}
	if len(plan.configPeerGroups) != 1 || len(plan.runtimePeerGroups) != 1 {
		t.Fatalf("peer groups: cfg=%d rt=%d, want 1/1", len(plan.configPeerGroups), len(plan.runtimePeerGroups))
	}
	if len(plan.configDynamicNeighbors) != 1 || len(plan.runtimeDynamicNeighbors) != 1 {
		t.Fatalf("dynamic neighbors: cfg=%d rt=%d, want 1/1", len(plan.configDynamicNeighbors), len(plan.runtimeDynamicNeighbors))
	}

	sess := &recordingBootSession{}
	peerSrv := server.NewBgpPeerServer(nil, resMgr, zap.NewNop())
	if err := applyBootBGPPeersThenListen(context.Background(), sess, plan, peerSrv, nil); err != nil {
		t.Fatalf("applyBootBGPPeersThenListen: %v", err)
	}

	want := []string{
		"peer_group:pg-cfg",
		"peer_group:pg-rt",
		"peer:eth0",
		"peer:eth1",
		"dynamic:198.51.100.0/24@pg-cfg",
		"dynamic:203.0.113.0/24@pg-rt",
		"listen",
	}
	if len(sess.events) != len(want) {
		t.Fatalf("events = %v, want %v", sess.events, want)
	}
	for i := range want {
		if sess.events[i] != want[i] {
			t.Fatalf("event[%d] = %q, want %q (all=%v)", i, sess.events[i], want[i], sess.events)
		}
	}

	// Verify config-owned peer group and dynamic neighbor were pruned from state.json.
	reloaded, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload ResourceManager: %v", err)
	}
	if got := reloaded.RuntimeBgpPeerGroups(); len(got) != 1 || got[0].Name != "pg-rt" {
		t.Fatalf("reloaded RuntimeBgpPeerGroups = %+v, want only pg-rt", got)
	}
	if got := reloaded.RuntimeBgpDynamicNeighbors(); len(got) != 1 || got[0].Prefix != "203.0.113.0/24" {
		t.Fatalf("reloaded RuntimeBgpDynamicNeighbors = %+v, want only 203.0.113.0/24", got)
	}

	// Verify open-import dynamic neighbor fails closed during boot preflight.
	badCfg := &config.Config{BGP: config.BGPConfig{
		PeerGroups: []config.BGPPeerGroupConfig{{
			Name:     "pg-open",
			Families: []string{"ipv4_unicast"},
		}},
		DynamicNeighbors: []config.BGPDynamicNeighborConfig{{
			Prefix:    "203.0.113.0/24",
			PeerGroup: "pg-open",
		}},
	}}
	if _, err := prepareBootBGPPeers(badCfg, false, nil, fakeBootProber{}, zap.NewNop()); err == nil {
		t.Fatal("expected fail-closed preflight error for open-import dynamic neighbor")
	}

	// Verify boot preflight catches member/group auth conflicts for both config
	// peers and saved runtime peers whose config peer group auth was edited.
	md5KeyPath := filepath.Join(dir, "boot-md5.key")
	aoKeyPath := filepath.Join(dir, "boot-ao.key")
	if err := os.WriteFile(md5KeyPath, []byte("boot-md5-secret\n"), 0o600); err != nil {
		t.Fatalf("write md5 key: %v", err)
	}
	if err := os.WriteFile(aoKeyPath, []byte("boot-ao-secret-0123456789abcdef\n"), 0o600); err != nil {
		t.Fatalf("write ao key: %v", err)
	}
	conflictStatePath := filepath.Join(dir, "conflict-state.json")
	conflictRes, err := netresource.NewResourceManager(conflictStatePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager conflict: %v", err)
	}
	if err := conflictRes.SaveRuntimeBgpPeers([]netresource.ManagedBgpPeer{{
		Neighbor:  "198.51.100.77",
		PeerGroup: "pg-edited-ao",
		Auth: &netresource.ManagedBgpPeerAuth{
			Mode:           "md5",
			MD5PasswordRef: "file:" + md5KeyPath,
		},
	}}); err != nil {
		t.Fatalf("SaveRuntimeBgpPeers conflict: %v", err)
	}
	editedCfg := &config.Config{BGP: config.BGPConfig{
		TcpAoKeychains: []config.BGPTcpAoKeychainConfig{{
			Name: "kc-boot",
			Keys: []config.BGPTcpAoKeyConfig{{
				SendID:       1,
				ReceiveID:    1,
				Algorithm:    "hmac-sha-1-96",
				MasterKeyRef: "file:" + aoKeyPath,
			}},
		}},
		PeerGroups: []config.BGPPeerGroupConfig{{
			Name:     "pg-edited-ao",
			Families: []string{"ipv4_unicast"},
			Auth: &config.BGPPeerAuthConfig{
				Mode:          "tcp_ao",
				TcpAoKeychain: "kc-boot",
				TcpAoSendID:   1,
			},
		}},
	}}
	if _, err := prepareBootBGPPeers(editedCfg, false, conflictRes, fakeBootProber{}, zap.NewNop()); err == nil || !strings.Contains(err.Error(), "conflicts with peer group") {
		t.Fatalf("prepareBootBGPPeers saved runtime peer vs edited config group = %v, want auth conflict error", err)
	}
}

func TestPeerMemberPresenceAtBoot(t *testing.T) {
	cfg, err := config.Load(`
bgp:
  peer_groups:
    - {name: leaves, peer_asn: 65002, passive: true, add_paths_receive: true, ebgp_multihop: 7}
  peers:
    - {neighbor: 192.0.2.1, peer_group: leaves, families: [vpnv4]}
    - {neighbor: 192.0.2.2, peer_group: leaves, passive: false, add_paths_receive: false, ebgp_multihop: 0}
`)
	if err != nil {
		t.Fatal(err)
	}
	peers, err := bgpPeerConfigs(cfg, false, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range peers {
		data, err := json.Marshal(server.PeerConfigToManaged(p))
		if err != nil {
			t.Fatal(err)
		}
		var saved netresource.ManagedBgpPeer
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
		got, err := managedToPeerConfig(saved, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := i == 1
		if got.PassiveSet != want || got.EbgpMultihopSet != want || got.AddPathsSet != want || got.Passive || got.EbgpMultihop != 0 || got.AddPathsReceive {
			t.Fatalf("restored %s as %+v", data, got)
		}
	}
	legacy := netresource.ManagedBgpPeer{Neighbor: "192.0.2.3", PeerGroup: "leaves", Families: []string{"vpnv4"}}
	got, err := managedToPeerConfig(legacy, nil)
	if err != nil || got.PassiveSet || got.EbgpMultihopSet || !got.AddPathsSet || got.AddPathsReceive {
		t.Fatalf("legacy member with its own families = %+v, %v", got, err)
	}
}

func TestBootWarnsBeforeNarrowingIgnoredSendIDs(t *testing.T) {
	cfg, err := config.Load(`
bgp:
  peer_groups:
    - {name: leaves, peer_asn: 65002, auth: {tcp_ao_send_id: 256}}
  peers:
    - {neighbor: 192.0.2.1, peer_group: leaves, auth: {tcp_ao_send_id: 257}}
`)
	if err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	plan, err := prepareBootBGPPeers(cfg, false, nil, fakeBootProber{}, zap.New(core))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{256, 257} {
		if logs.FilterField(zap.Uint32("tcp_ao_send_id", id)).Len() != 1 {
			t.Errorf("missing warning for tcp_ao_send_id %d: %v", id, logs.All())
		}
	}
	if plan.configPeers[0].Auth.TcpAoSendID != 0 || plan.configPeerGroups[0].Auth.TcpAoSendID != 0 {
		t.Fatal("ignored send ID reached the session")
	}
}

func TestBootWarnsWhenYAMLDisablesGroupTransport(t *testing.T) {
	cfg, err := config.Load(`
bgp:
  peer_groups:
    - {name: leaves, peer_asn: 65002, passive: true, ebgp_multihop: 7}
    - {name: local, peer_asn: 65003}
  peers:
    - {neighbor: 192.0.2.1, peer_group: leaves, passive: false, ebgp_multihop: 0}
    - {neighbor: 192.0.2.2, peer_group: leaves, passive: false}
    - {neighbor: 192.0.2.3, peer_group: leaves, ebgp_multihop: 0}
    - {neighbor: 192.0.2.4, peer_group: leaves}
    - {neighbor: 192.0.2.5, peer_group: local, passive: false, ebgp_multihop: 0}
    - {neighbor: 192.0.2.6, peer_group: leaves, passive: true, ebgp_multihop: 3}
`)
	if err != nil {
		t.Fatal(err)
	}
	store, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRuntimeBgpPeers([]netresource.ManagedBgpPeer{{
		Neighbor: "192.0.2.7", PeerGroup: "leaves", PassiveSet: true, EbgpMultihopSet: true,
	}}); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	if _, err := prepareBootBGPPeers(cfg, false, store, fakeBootProber{}, zap.New(core)); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 3 {
		t.Fatalf("want one warning per affected YAML peer, got %v", logs.All())
	}
	for _, tc := range []struct {
		peer              string
		passive, multihop bool
	}{
		{"192.0.2.1", true, true},
		{"192.0.2.2", true, false},
		{"192.0.2.3", false, true},
	} {
		entries := logs.FilterField(zap.String("neighbor", tc.peer)).All()
		if len(entries) != 1 {
			t.Fatalf("warnings for %s: %v", tc.peer, entries)
		}
		fields := entries[0].ContextMap()
		if fields["peer_group"] != "leaves" || (fields["group_passive"] == true) != tc.passive ||
			(fields["group_ebgp_multihop"] == uint8(7)) != tc.multihop ||
			!strings.Contains(entries[0].Message, "delete") || !strings.Contains(entries[0].Message, "inherit") {
			t.Errorf("unexpected warning: %v", entries[0])
		}
	}
}

func TestRuntimePeerPresenceKeys(t *testing.T) {
	own := []bgp.Family{bgp.FamilyIPv4Unicast}
	for _, tc := range []struct {
		name string
		peer bgp.PeerConfig
		want string
	}{
		{"standalone", bgp.PeerConfig{}, ""},
		{"standalone off", bgp.PeerConfig{Families: own, AddPathsSet: true}, ""},
		{"inherit", bgp.PeerConfig{PeerGroup: "g"}, ""},
		{"off", bgp.PeerConfig{PeerGroup: "g", AddPathsSet: true}, `"add_paths_receive_set":true`},
		{"own inherit", bgp.PeerConfig{PeerGroup: "g", Families: own}, `"add_paths_receive_set":false`},
		{"own off", bgp.PeerConfig{PeerGroup: "g", Families: own, AddPathsSet: true}, ""},
		{"enabled", bgp.PeerConfig{PeerGroup: "g", AddPathsReceive: true, AddPathsSet: true,
			Passive: true, PassiveSet: true, EbgpMultihop: 7, EbgpMultihopSet: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.peer
			p.Neighbor = "192.0.2.1"
			data, err := json.Marshal(server.PeerConfigToManaged(p))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), `_set"`) != (tc.want != "") || !strings.Contains(string(data), tc.want) {
				t.Errorf("unexpected presence keys in %s, want %q", data, tc.want)
			}
			var rec netresource.ManagedBgpPeer
			if err := json.Unmarshal(data, &rec); err != nil {
				t.Fatal(err)
			}
			got, err := managedToPeerConfig(rec, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got.AddPathsReceive != p.AddPathsReceive || got.Passive != p.Passive || got.EbgpMultihop != p.EbgpMultihop ||
				(p.PeerGroup != "" && !p.AddPathsReceive && got.AddPathsSet != p.AddPathsSet) {
				t.Errorf("restored %s as %+v", data, got)
			}
		})
	}
}
