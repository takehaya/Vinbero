package main

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/config"
)

// The start warns once for each passive neighbor that negotiates graceful
// restart for one of its families, and not for an active neighbor, for a
// passive one whose families are all outside graceful restart (its helper
// keeps nothing and does not wait), or without graceful restart.
func TestWarnPassiveGracefulRestart(t *testing.T) {
	for _, tc := range []struct {
		name       string
		gr         bool
		grFamilies []string
		want       []string
	}{
		{"graceful restart full family", true, nil, []string{"2001:db8::2", "2001:db8::3", "2001:db8::4"}},
		{"graceful restart restricted families", true, []string{"vpnv4", "vpnv6"}, []string{"2001:db8::2", "2001:db8::4"}},
		{"no graceful restart", false, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := grConfig(tc.gr)
			cfg.Setting.GracefulRestart.Families = tc.grFamilies
			cfg.BGP.Peers = []config.BGPPeerConfig{
				{Neighbor: "2001:db8::1", PeerASN: 65000, Families: []string{"vpnv4"}},
				{Neighbor: "2001:db8::2", PeerASN: 65000, Families: []string{"vpnv4"}, Passive: true},
				{Neighbor: "2001:db8::3", PeerASN: 65000, Families: []string{"evpn"}, Passive: true},
				{Neighbor: "2001:db8::4", PeerASN: 65000, Families: []string{"evpn", "vpnv6"}, Passive: true},
			}
			peers, err := bgpPeerConfigs(cfg, true)
			if err != nil {
				t.Fatal(err)
			}
			core, logs := observer.New(zapcore.DebugLevel)
			warnPassiveGracefulRestart(peers, zap.New(core))

			var got []string
			for _, e := range logs.All() {
				if e.Level != zapcore.WarnLevel {
					t.Errorf("unexpected %s log: %s", e.Level, e.Message)
					continue
				}
				got = append(got, e.ContextMap()["neighbor"].(string))
			}
			if len(got) != len(tc.want) {
				t.Fatalf("warned for %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("warned for %v, want %v", got, tc.want)
				}
			}
		})
	}
}
