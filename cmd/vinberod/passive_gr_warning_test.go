package main

import (
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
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
			peers, err := bgpPeerConfigs(cfg, true, zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			core, logs := observer.New(zapcore.DebugLevel)
			warnPassiveGracefulRestart(peers, nil, nil, zap.New(core))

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

// passive and the families count as the neighbor gets them: a neighbor with
// no families key negotiates its default family, a group member the group's
// families. A member can turn off passive mode. A dynamic neighbor stays
// passive and uses its transport family if the group lists no families.
// Only the IPv6 range of pg-none has a family covered by graceful restart.
func TestWarnPassiveGracefulRestartEffectiveSettings(t *testing.T) {
	gr := &bgp.GracefulRestart{RestartTimeSec: 90, Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyIPv6Unicast}}
	pgs := []bgp.PeerGroupConfig{
		{Name: "pg", Families: []bgp.Family{bgp.FamilyVPNv4}, GracefulRestart: gr},
		{Name: "pg-passive", Families: []bgp.Family{bgp.FamilyVPNv4}, Passive: true, GracefulRestart: gr},
		{Name: "pg-evpn", Families: []bgp.Family{bgp.FamilyEVPN}, Passive: true, GracefulRestart: gr},
		{Name: "pg-none", GracefulRestart: gr},
	}
	peers := []bgp.PeerConfig{
		{Neighbor: "2001:db8::1", Passive: true, GracefulRestart: gr},
		{Neighbor: "2001:db8::2", PeerGroup: "pg", Passive: true, GracefulRestart: gr},
		{Neighbor: "2001:db8::3", PeerGroup: "pg-passive", GracefulRestart: gr},
		{Neighbor: "2001:db8::4", PeerGroup: "pg-evpn", GracefulRestart: gr},
		{Neighbor: "2001:db8::5", PeerGroup: "pg", GracefulRestart: gr},
		{Neighbor: "2001:db8::6", PeerGroup: "pg-passive", PassiveSet: true, GracefulRestart: gr},
	}
	ranges := []bgp.DynamicNeighborConfig{
		{Prefix: "2001:db8:1::/64", PeerGroup: "pg"},
		{Prefix: "2001:db8:2::/64", PeerGroup: "pg-evpn"},
		{Prefix: "2001:db8:3::/64", PeerGroup: "pg-none"},
		{Prefix: "192.0.2.0/24", PeerGroup: "pg-none"},
	}
	core, logs := observer.New(zapcore.WarnLevel)
	warnPassiveGracefulRestart(peers, pgs, ranges, zap.New(core))
	var got []string
	for _, e := range logs.All() {
		m := e.ContextMap()
		if n, ok := m["neighbor"].(string); ok {
			got = append(got, n)
		} else {
			got = append(got, m["dynamic_neighbor_prefix"].(string))
		}
	}
	want := []string{"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8:1::/64", "2001:db8:3::/64"}
	if !slices.Equal(got, want) {
		t.Fatalf("warned for %v, want %v", got, want)
	}
}
