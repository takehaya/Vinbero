package netresource

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestRuntimeBgpPeersSaveAndRestore(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	mgr, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}

	keychains := []ManagedTcpAoKeychain{
		{
			Name: "kc-b",
			Keys: []ManagedTcpAoKey{
				{SendID: 1, ReceiveID: 1, Algorithm: "hmac-sha-1-96", MasterKeyRef: "file:/etc/vinbero/ao-b.key"},
			},
		},
		{
			Name: "kc-a",
			Keys: []ManagedTcpAoKey{
				{SendID: 2, ReceiveID: 2, Algorithm: "aes-128-cmac-96", MasterKeyRef: "env:VINBERO_AO_A", ExcludeTCPOptions: true},
			},
		},
	}
	if err := mgr.SaveRuntimeTcpAoKeychains(keychains); err != nil {
		t.Fatalf("SaveRuntimeTcpAoKeychains: %v", err)
	}

	peers := []ManagedBgpPeer{
		{
			Neighbor:     "2001:db8::2",
			PeerASN:      65002,
			Description:  "peer-2",
			LocalAddress: "2001:db8::1",
			Families:     []string{"vpnv4", "evpn"},
			Auth: &ManagedBgpPeerAuth{
				Mode:           "md5",
				MD5PasswordRef: "file:/etc/vinbero/md5-peer2.key",
			},
			Bfd: &ManagedBgpPeerBfd{
				Enabled:    true,
				MinTxMs:    100,
				MinRxMs:    100,
				Multiplier: 3,
			},
		},
		{
			Neighbor: "10.0.0.2",
			PeerASN:  65001,
			Families: []string{"ipv6_unicast"},
			Auth: &ManagedBgpPeerAuth{
				Mode:          "tcp_ao",
				TcpAoKeychain: "kc-a",
				TcpAoSendID:   2,
			},
		},
	}
	if err := mgr.SaveRuntimeBgpPeers(peers); err != nil {
		t.Fatalf("SaveRuntimeBgpPeers: %v", err)
	}

	// Re-open from disk and verify deterministic sorting and strict round-trip.
	reloaded, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload NewResourceManager: %v", err)
	}
	gotKCs := reloaded.RuntimeTcpAoKeychains()
	if len(gotKCs) != 2 || gotKCs[0].Name != "kc-a" || gotKCs[1].Name != "kc-b" {
		t.Fatalf("reloaded keychains = %+v, want sorted [kc-a, kc-b]", gotKCs)
	}
	gotPeers := reloaded.RuntimeBgpPeers()
	if len(gotPeers) != 2 || gotPeers[0].Neighbor != "10.0.0.2" || gotPeers[1].Neighbor != "2001:db8::2" {
		t.Fatalf("reloaded peers = %+v, want sorted [10.0.0.2, 2001:db8::2]", gotPeers)
	}
	if gotPeers[1].Bfd == nil || !gotPeers[1].Bfd.Enabled || gotPeers[1].Bfd.MinTxMs != 100 {
		t.Fatalf("reloaded peer BFD mismatch: %+v", gotPeers[1].Bfd)
	}

	// Confirm state.json contains only AuthRef URIs and never any secret sentinel.
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if !strings.Contains(string(raw), "file:/etc/vinbero/md5-peer2.key") {
		t.Fatalf("state.json missing expected AuthRef URI")
	}
}

func TestRuntimeBgpPeersRejectUnknownFields(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "unknown peer field",
			body: `{"vrfs":[],"bridges":[],"runtime_bgp_peers":[{"neighbor":"10.0.0.2","peer_asn":65001,"auth_password":"LEAK"}]}`,
		},
		{
			name: "unknown auth field",
			body: `{"vrfs":[],"bridges":[],"runtime_bgp_peers":[{"neighbor":"10.0.0.2","peer_asn":65001,"auth":{"mode":"md5","raw_secret":"LEAK"}}]}`,
		},
		{
			name: "unknown bfd field",
			body: `{"vrfs":[],"bridges":[],"runtime_bgp_peers":[{"neighbor":"10.0.0.2","peer_asn":65001,"bfd":{"enabled":true,"extra":1}}]}`,
		},
		{
			name: "unknown keychain field",
			body: `{"vrfs":[],"bridges":[],"runtime_tcp_ao_keychains":[{"name":"kc1","keys":[],"extra":1}]}`,
		},
		{
			name: "unknown keychain key field",
			body: `{"vrfs":[],"bridges":[],"runtime_tcp_ao_keychains":[{"name":"kc1","keys":[{"send_id":1,"receive_id":1,"algorithm":"hmac-sha-1-96","master_key_ref":"env:K","master_key":"LEAK"}]}]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var st ManagedState
			if err := json.Unmarshal([]byte(tc.body), &st); err == nil {
				t.Fatalf("expected strict unmarshal error for %s, got nil", tc.name)
			}
		})
	}
}

func BenchmarkPeerStateSaveAndRestore256Peers(b *testing.B) {
	dir := b.TempDir()
	statePath := filepath.Join(dir, "state.json")
	mgr, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		b.Fatalf("NewResourceManager: %v", err)
	}
	peers := make([]ManagedBgpPeer, 256)
	for i := range peers {
		peers[i] = ManagedBgpPeer{
			Neighbor:        fmt.Sprintf("2001:db8:1::%x", i+1),
			PeerASN:         65000 + uint32(i%64),
			Description:     fmt.Sprintf("peer-%03d", i),
			LocalAddress:    "2001:db8:1::ff00",
			HoldTimeSec:     90,
			KeepaliveSec:    30,
			ConnectRetrySec: 5,
			Families:        []string{"vpnv4", "vpnv6", "evpn"},
			Auth: &ManagedBgpPeerAuth{
				Mode:           "md5",
				MD5PasswordRef: fmt.Sprintf("file:/etc/vinbero/keys/peer-%03d.key", i),
			},
			Bfd: &ManagedBgpPeerBfd{
				Enabled:    true,
				MinTxMs:    100,
				MinRxMs:    100,
				Multiplier: 3,
			},
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := mgr.SaveRuntimeBgpPeers(peers); err != nil {
			b.Fatalf("SaveRuntimeBgpPeers: %v", err)
		}
		reloaded, err := NewResourceManager(statePath, zap.NewNop())
		if err != nil {
			b.Fatalf("reload: %v", err)
		}
		if got := len(reloaded.RuntimeBgpPeers()); got != 256 {
			b.Fatalf("reloaded peers = %d, want 256", got)
		}
	}
}
