package config

import (
	"strings"
	"testing"
)

func TestBGPUnnumberedPeerGroupAndDynamicConfig(t *testing.T) {
	validYAML := `
bgp:
  global:
    local_asn: 65001
    router_id: 192.0.2.1
    listen_port: 179
  peer_groups:
    - name: leaf-dyn
      peer_asn: 65100
      hold_time_sec: 9
      connect_retry_sec: 2
      families: [ipv4_unicast, ipv6_unicast]
      default_import_action: reject
      auth:
        mode: md5
        md5_password_ref: file:/etc/vinbero/leaf.key
  peers:
    - neighbor_interface: veth0
      peer_group: leaf-dyn
  dynamic_neighbors:
    - prefix: 192.0.2.0/24
      peer_group: leaf-dyn
      max_dynamic_peers: 32
`
	cfg, err := Load(validYAML)
	if err != nil {
		t.Fatalf("Load valid config: %v", err)
	}
	if len(cfg.BGP.PeerGroups) != 1 || cfg.BGP.PeerGroups[0].HoldTimeSec != 9 || cfg.BGP.PeerGroups[0].KeepaliveSec != 3 || cfg.BGP.PeerGroups[0].ConnectRetrySec != 2 {
		t.Fatalf("unexpected peer_groups timers: %+v", cfg.BGP.PeerGroups)
	}
	if len(cfg.BGP.Peers) != 1 || cfg.BGP.Peers[0].NeighborInterface != "veth0" || cfg.BGP.Peers[0].PeerGroup != "leaf-dyn" {
		t.Fatalf("unexpected peers: %+v", cfg.BGP.Peers)
	}
	// Peer with peer_group and omitted timers leaves timers 0 so GoBGP inherits the peer group's timers.
	if cfg.BGP.Peers[0].HoldTimeSec != 0 || cfg.BGP.Peers[0].KeepaliveSec != 0 || cfg.BGP.Peers[0].ConnectRetrySec != 0 {
		t.Fatalf("peer with peer_group should leave omitted timers 0 for inheritance, got hold=%d keepalive=%d connect_retry=%d",
			cfg.BGP.Peers[0].HoldTimeSec, cfg.BGP.Peers[0].KeepaliveSec, cfg.BGP.Peers[0].ConnectRetrySec)
	}
	if len(cfg.BGP.DynamicNeighbors) != 1 || cfg.BGP.DynamicNeighbors[0].MaxDynamicPeers != 32 {
		t.Fatalf("unexpected dynamic_neighbors: %+v", cfg.BGP.DynamicNeighbors)
	}

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "neighbor and neighbor_interface mutually exclusive",
			yaml:    "bgp:\n  peers:\n    - neighbor: 192.0.2.2\n      neighbor_interface: veth0\n",
			wantErr: "mutually exclusive",
		},
		{
			name:    "invalid interface name",
			yaml:    "bgp:\n  peers:\n    - neighbor_interface: too-long-interface-name-123456\n",
			wantErr: "exceeds 15 characters",
		},
		{
			name:    "dynamic neighbor without import protection or allow_open_import",
			yaml:    "bgp:\n  peer_groups:\n    - name: open-pg\n  dynamic_neighbors:\n    - prefix: 192.0.2.0/24\n      peer_group: open-pg\n",
			wantErr: "allow_open_import",
		},
		{
			name:    "dynamic neighbor exceeds max_dynamic_peers",
			yaml:    "bgp:\n  peer_groups:\n    - name: pg1\n      default_import_action: reject\n  dynamic_neighbors:\n    - prefix: 192.0.2.0/24\n      peer_group: pg1\n      max_dynamic_peers: 5000\n",
			wantErr: "exceeds maximum 4096",
		},
		{
			name:    "dynamic neighbor with tcp_ao peer group",
			yaml:    "bgp:\n  peer_groups:\n    - name: ao-pg\n      default_import_action: reject\n      auth:\n        mode: tcp_ao\n        tcp_ao_keychain: kc1\n  dynamic_neighbors:\n    - prefix: 192.0.2.0/24\n      peer_group: ao-pg\n",
			wantErr: "tcp_ao",
		},
		{
			name:    "duplicate dynamic neighbor prefix",
			yaml:    "bgp:\n  peer_groups:\n    - name: pg1\n      default_import_action: reject\n  dynamic_neighbors:\n    - prefix: 192.0.2.1/24\n      peer_group: pg1\n    - prefix: 192.0.2.0/24\n      peer_group: pg1\n",
			wantErr: "duplicate dynamic neighbor prefix",
		},
		{
			name:    "peer md5 conflicts with tcp_ao peer group",
			yaml:    "bgp:\n  peer_groups:\n    - name: ao-pg\n      auth:\n        mode: tcp_ao\n        tcp_ao_keychain: kc1\n        tcp_ao_send_id: 1\n  peers:\n    - neighbor: 192.0.2.2\n      peer_group: ao-pg\n      auth:\n        mode: md5\n        md5_password_ref: file:/etc/vinbero/p.key\n",
			wantErr: "conflicts with peer group auth mode tcp_ao",
		},
		{
			name:    "peer tcp_ao conflicts with md5 peer group",
			yaml:    "bgp:\n  peer_groups:\n    - name: md5-pg\n      auth:\n        mode: md5\n        md5_password_ref: file:/etc/vinbero/g.key\n  peers:\n    - neighbor: 192.0.2.2\n      peer_group: md5-pg\n      auth:\n        mode: tcp_ao\n        tcp_ao_keychain: kc1\n        tcp_ao_send_id: 1\n",
			wantErr: "conflicts with peer group auth mode md5",
		},
		{
			name:    "peer tcp_ao send_id=0 conflicts with non-zero peer group send_id",
			yaml:    "bgp:\n  peer_groups:\n    - name: ao-pg\n      auth:\n        mode: tcp_ao\n        tcp_ao_keychain: kc1\n        tcp_ao_send_id: 2\n  peers:\n    - neighbor: 192.0.2.2\n      peer_group: ao-pg\n      auth:\n        mode: tcp_ao\n        tcp_ao_keychain: kc1\n        tcp_ao_send_id: 0\n",
			wantErr: "send_id=0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(tc.yaml); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Load = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}
