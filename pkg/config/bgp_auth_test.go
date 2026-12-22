package config

import (
	"strings"
	"testing"
)

func TestLoadBGPPeerAuthAndBFD(t *testing.T) {
	yamlCfg := `
bgp:
  global:
    local_asn: 65001
    router_id: 192.0.2.1
    listen_port: 179
  tcp_ao_keychains:
    - name: kc-core
      keys:
        - send_id: 1
          receive_id: 1
          algorithm: hmac-sha-1-96
          master_key_ref: file:/etc/vinbero/ao1.key
        - send_id: 2
          receive_id: 2
          algorithm: aes-128-cmac-96
          master_key_ref: env:VINBERO_AO_KEY_2
          exclude_tcp_options: true
  peers:
    - neighbor: 2001:db8::2
      peer_asn: 65002
      description: spine-1
      local_address: 2001:db8::1
      remote_port: 179
      families: [vpnv4, vpnv6, evpn]
      ebgp_multihop: 2
      admin_down: false
      auth:
        mode: md5
        md5_password_ref: file:/etc/vinbero/md5.key
      bfd:
        enabled: true
        min_tx_ms: 100
        min_rx_ms: 100
        multiplier: 3
        multihop: false
    - neighbor: 2001:db8::3
      peer_asn: 65003
      families: [ipv6_unicast]
      auth:
        mode: tcp_ao
        tcp_ao_keychain: kc-core
        tcp_ao_send_id: 1
`
	cfg, err := Load(yamlCfg)
	if err != nil {
		t.Fatalf("Load valid config: %v", err)
	}
	if len(cfg.BGP.TcpAoKeychains) != 1 || len(cfg.BGP.TcpAoKeychains[0].Keys) != 2 {
		t.Fatalf("unexpected keychains: %+v", cfg.BGP.TcpAoKeychains)
	}
	if len(cfg.BGP.Peers) != 2 {
		t.Fatalf("unexpected peers len: %d", len(cfg.BGP.Peers))
	}
	p0 := cfg.BGP.Peers[0]
	if p0.Description != "spine-1" || p0.LocalAddress != "2001:db8::1" || p0.EbgpMultihop != 2 {
		t.Fatalf("unexpected peer0: %+v", p0)
	}
	if p0.Auth == nil || p0.Auth.Mode != "md5" || p0.Auth.MD5PasswordRef != "file:/etc/vinbero/md5.key" {
		t.Fatalf("unexpected peer0 auth: %+v", p0.Auth)
	}
	if p0.Bfd == nil || !p0.Bfd.Enabled || p0.Bfd.MinTxMs != 100 || p0.Bfd.Multiplier != 3 {
		t.Fatalf("unexpected peer0 bfd: %+v", p0.Bfd)
	}
}

func TestLoadBGPPeerAuthRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name    string
		yamlCfg string
		wantErr string
	}{
		{
			name: "raw md5 secret rejected",
			yamlCfg: `
bgp:
  peers:
    - neighbor: 192.0.2.2
      peer_asn: 65002
      auth:
        mode: md5
        md5_password_ref: SUPER_SECRET_INLINE
`,
			wantErr: "raw secrets are not permitted",
		},
		{
			name: "relative file path rejected",
			yamlCfg: `
bgp:
  peers:
    - neighbor: 192.0.2.2
      peer_asn: 65002
      auth:
        mode: md5
        md5_password_ref: file:relative.key
`,
			wantErr: "absolute",
		},
		{
			name: "tcp_ao without keychain rejected",
			yamlCfg: `
bgp:
  peers:
    - neighbor: 192.0.2.2
      peer_asn: 65002
      auth:
        mode: tcp_ao
`,
			wantErr: "tcp_ao_keychain is required",
		},
		{
			name: "duplicate keychain send_id rejected",
			yamlCfg: `
bgp:
  tcp_ao_keychains:
    - name: kc1
      keys:
        - send_id: 1
          receive_id: 1
          algorithm: hmac-sha-1-96
          master_key_ref: env:K1
        - send_id: 1
          receive_id: 2
          algorithm: hmac-sha-1-96
          master_key_ref: env:K2
`,
			wantErr: "duplicate send_id",
		},
		{
			name: "invalid remote port",
			yamlCfg: `
bgp:
  peers:
    - neighbor: 192.0.2.2
      peer_asn: 65002
      remote_port: 70000
`,
			wantErr: "remote_port",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.yamlCfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
