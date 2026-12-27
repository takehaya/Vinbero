package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
			plan, err := prepareBootBGPPeers(tc.cfg, false, nil, nil, tc.prober, zap.NewNop())
			if err == nil {
				_ = applyBootBGPPeersThenListen(context.Background(), sess, plan, nil, nil, zap.NewNop())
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
	plan, err := prepareBootBGPPeers(cfg, false, resMgr, nil, fakeBootProber{}, zap.NewNop())
	if err != nil {
		t.Fatalf("prepareBootBGPPeers: %v", err)
	}
	if len(plan.configPeers) != 1 || len(plan.runtimePeers) != 1 || len(plan.allKeychains) != 1 {
		t.Fatalf("unexpected plan counts: cfg=%d rt=%d kc=%d", len(plan.configPeers), len(plan.runtimePeers), len(plan.allKeychains))
	}

	sess := &recordingBootSession{}
	peerSrv := server.NewBgpPeerServer(nil, resMgr, zap.NewNop())
	if err := applyBootBGPPeersThenListen(context.Background(), sess, plan, peerSrv, nil, zap.NewNop()); err != nil {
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
	if _, err := prepareBootBGPPeers(cfgPromoteKC, false, reloaded, nil, fakeBootProber{}, zap.NewNop()); err != nil {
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
	if _, err := prepareBootBGPPeers(&config.Config{}, false, reloaded2, nil, fakeBootProber{}, zap.NewNop()); err != nil {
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
	planMapped, err := prepareBootBGPPeers(cfgMapped, false, reloaded2, nil, fakeBootProber{}, zap.NewNop())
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

	plan, err := prepareBootBGPPeers(cfg, false, resMgr, nil, fakeBootProber{}, zap.NewNop())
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
	if err := applyBootBGPPeersThenListen(context.Background(), sess, plan, peerSrv, nil, zap.NewNop()); err != nil {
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
	if _, err := prepareBootBGPPeers(badCfg, false, nil, nil, fakeBootProber{}, zap.NewNop()); err == nil {
		t.Fatal("expected fail-closed preflight error for open-import dynamic neighbor")
	}

	// A saved runtime peer whose config peer group auth was edited is left
	// pending with the conflict as its reason; the start goes on.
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
	conflictPlan, err := prepareBootBGPPeers(editedCfg, false, conflictRes, nil, fakeBootProber{}, zap.NewNop())
	if err != nil {
		t.Fatalf("prepareBootBGPPeers saved runtime peer vs edited config group = %v, want the peer pending", err)
	}
	if r := conflictPlan.pendingPeers["198.51.100.77"]; !strings.Contains(r, "conflicts with peer group") {
		t.Fatalf("pending reason = %q, want the auth conflict", r)
	}
	if len(conflictPlan.allPeers) != 0 || len(conflictPlan.runtimePeers) != 1 {
		t.Fatalf("allPeers = %v, runtimePeers = %v; want the peer kept as a record only", conflictPlan.allPeers, conflictPlan.runtimePeers)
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
	plan, err := prepareBootBGPPeers(cfg, false, nil, nil, fakeBootProber{}, zap.New(core))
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
	if _, err := prepareBootBGPPeers(cfg, false, store, nil, fakeBootProber{}, zap.New(core)); err != nil {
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

// Peers, peer groups and dynamic neighbors saved from the API that name a
// peer group, a keychain, a family or a policy the config no longer has do
// not stop the start: each is left out pending with its reason, stays in the
// state file, and is added at the first start that has what it names.
func TestPrepareBootBGPPeers_SavedRecordsNamingWhatIsGoneWaitPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := `{"vrfs":[],"bridges":[],
"runtime_bgp_peer_groups":[
 {"name":"rt-group","peer_asn":65003,"families":["vpnv4"],"import_policies":["gone-policy"]},
 {"name":"rt-kept","peer_asn":65004,"families":["vpnv4"],"import_policies":["kept-policy"]}],
"runtime_bgp_peers":[
 {"neighbor":"2001:db8::2","peer_group":"rr-clients","families":["vpnv4"]},
 {"neighbor":"2001:db8::3","peer_asn":65000,"families":["zz_gone_opaque"]},
 {"neighbor":"2001:db8::4","peer_asn":65000,"families":["vpnv4"],"auth":{"mode":"tcp_ao","tcp_ao_keychain":"kc-gone","tcp_ao_send_id":1}},
 {"neighbor":"2001:db8::5","peer_group":"rt-group"}],
"runtime_bgp_dynamic_neighbors":[
 {"prefix":"2001:db8:1::/64","peer_group":"rr-clients","allow_open_import":true},
 {"prefix":"2001:db8:2::/64","peer_group":"rt-group"}]}`
	if err := os.WriteFile(path, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func() *netresource.ResourceManager {
		t.Helper()
		res, err := netresource.NewResourceManager(path, zap.NewNop())
		if err != nil {
			t.Fatalf("state file refused: %v", err)
		}
		return res
	}
	const head = "internal:\n  devices: [lo]\nbgp:\n  global: {local_asn: 65000, router_id: 10.0.0.1}\n"
	cfg, err := config.Load(head)
	if err != nil {
		t.Fatal(err)
	}
	policies := &bootBGPPolicyPlan{allPolicies: []bgp.RoutePolicy{{Name: "kept-policy"}}}
	core, logs := observer.New(zap.WarnLevel)
	plan, err := prepareBootBGPPeers(cfg, false, load(), policies, fakeBootProber{}, zap.New(core))
	if err != nil {
		t.Fatalf("the start stops: %v", err)
	}
	for key, want := range map[string]string{
		"2001:db8::2": `peer group "rr-clients"`,
		"2001:db8::3": "zz_gone_opaque",
		"2001:db8::4": `"kc-gone"`,
		"2001:db8::5": `peer group "rt-group" is pending`,
	} {
		if got := plan.pendingPeers[key]; !strings.Contains(got, want) {
			t.Errorf("pending reason of peer %s = %q, want it to name %s", key, got, want)
		}
	}
	if got := plan.pendingPeerGroups["rt-group"]; !strings.Contains(got, `"gone-policy"`) {
		t.Errorf("pending reason of rt-group = %q, want the missing policy", got)
	}
	for prefix, want := range map[string]string{"2001:db8:1::/64": `"rr-clients"`, "2001:db8:2::/64": `"rt-group" is pending`} {
		if got := plan.pendingDynamicNeighbors[prefix]; !strings.Contains(got, want) {
			t.Errorf("pending reason of range %s = %q, want it to name %s", prefix, got, want)
		}
	}
	if len(plan.allPeers)+len(plan.allDynamicNeighbors) != 0 || len(plan.allPeerGroups) != 1 || plan.allPeerGroups[0].Name != "rt-kept" {
		t.Errorf("the speaker gets %v %v %v, want only rt-kept, whose policy is installed", plan.allPeers, plan.allPeerGroups, plan.allDynamicNeighbors)
	}
	if len(plan.runtimePeers) != 4 || len(plan.runtimePeerGroups) != 2 || len(plan.runtimeDynamicNeighbors) != 2 {
		t.Errorf("runtime records %d/%d/%d, want all 4/2/2 kept for the state file", len(plan.runtimePeers), len(plan.runtimePeerGroups), len(plan.runtimeDynamicNeighbors))
	}
	if n := logs.FilterMessageSnippet("pending").Len(); n != 7 {
		t.Errorf("%d pending warnings, want one per record (7)", n)
	}
	if res := load(); len(res.RuntimeBgpPeers()) != 4 || len(res.RuntimeBgpPeerGroups()) != 2 || len(res.RuntimeBgpDynamicNeighbors()) != 2 {
		t.Errorf("the state file lost records: %+v %+v %+v", res.RuntimeBgpPeers(), res.RuntimeBgpPeerGroups(), res.RuntimeBgpDynamicNeighbors())
	}

	// The next start that has the peer group finds its member and range.
	cfg, err = config.Load(head + "  peer_groups:\n    - {name: rr-clients, peer_asn: 65000, families: [vpnv4]}\n")
	if err != nil {
		t.Fatal(err)
	}
	plan, err = prepareBootBGPPeers(cfg, false, load(), nil, fakeBootProber{}, zap.NewNop())
	if err != nil {
		t.Fatalf("start with the group back: %v", err)
	}
	if _, pending := plan.pendingPeers["2001:db8::2"]; pending {
		t.Error("the peer of rr-clients is still pending with its group back")
	}
	if _, pending := plan.pendingDynamicNeighbors["2001:db8:1::/64"]; pending {
		t.Error("the range of rr-clients is still pending with its group back")
	}
}

// Merging has already removed configuration-owned keys from the saved
// list. Filtering must inspect each saved key once and no config keys.
func TestWithoutPendingChecksOnlyRuntimeKeys(t *testing.T) {
	for _, n := range []int{64, 128} {
		cfg, saved := make([]int, n), make([]int, n)
		pending := make(map[int]string, n)
		for i := range n {
			cfg[i], saved[i] = i, n+i
			pending[n+i] = "gone"
		}
		calls := 0
		got := withoutPending(cfg, saved, pending, func(k int) int {
			calls++
			return k
		})
		if calls != n || !slices.Equal(got, cfg) {
			t.Fatalf("%d pending and %d config records: %d key checks, result %v", n, n, calls, got)
		}
	}
}

// A start without pending records makes its lists as it did before saved
// records could wait: no key of a saved record is computed for nothing, and
// no hold or range check allocates.
func TestBootWithoutPendingRecordsLooksNothingUp(t *testing.T) {
	var runtime []bgp.PeerConfig
	for i := 1; i <= 64; i++ {
		runtime = append(runtime, bgp.PeerConfig{Neighbor: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}).String()})
	}
	plan := &bootBGPPeerPlan{runtimePeers: runtime}
	sess := &recordingPolicyBootSession{}
	ctx, lg := context.Background(), zap.NewNop()
	allocs := testing.AllocsPerRun(10, func() {
		plan.holdPendingPeers()
		_ = addBootHolds(ctx, sess, plan.holds, lg)
		_ = server.RangeCoverReason("192.0.2.0/24", plan.pendingDynamicNeighbors, plan.unheldPeers)
	})
	if allocs != 0 || len(sess.events) != 0 || len(plan.holds) != 0 {
		t.Errorf("holds without pending peers: %v allocations, events %v, holds %v; want none", allocs, sess.events, plan.holds)
	}
	all := withoutPending(nil, runtime, map[string]string(nil), func(bgp.PeerConfig) string {
		t.Fatal("key computed without pending records")
		return ""
	})
	if len(all) != len(runtime) {
		t.Errorf("all peers = %d, want %d", len(all), len(runtime))
	}
}

// When the neighbor that holds a pending record's address cannot be added,
// each dynamic neighbor range that covers the address waits, as does each
// range that covers a pending range, with the reason; the other ranges are
// added.
func TestRangesCoveringWhatAPendingRecordClosesWait(t *testing.T) {
	plan := &bootBGPPeerPlan{
		holds: []bgp.PeerConfig{heldAddressHold("192.0.2.21", 65000)},
		allDynamicNeighbors: []bgp.DynamicNeighborConfig{
			{Prefix: "192.0.2.0/24", PeerGroup: "g"},
			{Prefix: "192.0.2.128/25", PeerGroup: "g"},
			{Prefix: "198.51.100.0/24", PeerGroup: "g"},
		},
		pendingDynamicNeighbors: map[string]string{"198.51.100.16/28": `peer group "gone" is neither in the config nor saved from the API`},
	}
	sess := &recordingPolicyBootSession{failHolds: true}
	core, logs := observer.New(zap.WarnLevel)
	if err := applyBootBGPPeersThenListen(context.Background(), sess, plan, nil, nil, zap.New(core)); err != nil {
		t.Fatal(err)
	}
	if want := []string{"peer-down-failed:192.0.2.21", "dynamic:192.0.2.128/25@g", "listen"}; !slices.Equal(sess.events, want) {
		t.Errorf("boot %v, want %v", sess.events, want)
	}
	for prefix, want := range map[string]string{"192.0.2.0/24": "it covers 192.0.2.21", "198.51.100.0/24": "range 198.51.100.16/28"} {
		if got := plan.pendingDynamicNeighbors[prefix]; !strings.Contains(got, want) {
			t.Errorf("reason of the range %s = %q, want it to name %s", prefix, got, want)
		}
	}
	if _, ok := plan.unheldPeers["192.0.2.21"]; !ok {
		t.Errorf("unheld peers %v, want 192.0.2.21", plan.unheldPeers)
	}
	if n := logs.FilterMessageSnippet("range waits").Len(); n != 2 {
		t.Errorf("%d warnings of a waiting range, want 2", n)
	}
}
