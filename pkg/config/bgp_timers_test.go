package config

import (
	"strings"
	"testing"
)

// TestLoadBGPPeerTimers checks the Hold Time range and that a KEEPALIVE
// interval left out is a third of the Hold Time, not a fixed 30 seconds a
// short Hold Time would expire before.
func TestLoadBGPPeerTimers(t *testing.T) {
	peer := func(lines string) string {
		return "bgp:\n  peers:\n    - neighbor: 192.0.2.1\n      peer_asn: 65001\n" + lines
	}
	cases := []struct {
		name          string
		doc           string
		hold, keepals uint32
		wantErr       string
	}{
		{name: "both left out", doc: peer(""), hold: 90, keepals: 30},
		{name: "short hold time", doc: peer("      hold_time_sec: 9\n"), hold: 9, keepals: 3},
		{name: "long hold time", doc: peer("      hold_time_sec: 240\n"), hold: 240, keepals: 80},
		{name: "smallest hold time", doc: peer("      hold_time_sec: 3\n"), hold: 3, keepals: 1},
		{name: "largest hold time", doc: peer("      hold_time_sec: 65535\n"), hold: 65535, keepals: 21845},
		{name: "zero keepalive", doc: peer("      hold_time_sec: 30\n      keepalive_sec: 0\n"), hold: 30, keepals: 10},
		{name: "both given", doc: peer("      hold_time_sec: 180\n      keepalive_sec: 45\n"), hold: 180, keepals: 45},
		{name: "hold time not a multiple of three", doc: peer("      hold_time_sec: 5\n"), hold: 5, keepals: 1},
		{name: "keepalive above a third", doc: peer("      hold_time_sec: 9\n      keepalive_sec: 8\n"), hold: 9, keepals: 8},
		{name: "second peer out of range", doc: peer("    - {neighbor: 192.0.2.2, hold_time_sec: 2}\n"), wantErr: "bgp.peers[1]: neighbor 192.0.2.2: hold_time_sec 2 out of range"},
		{name: "keepalive only", doc: peer("      keepalive_sec: 20\n"), hold: 90, keepals: 20},
		{name: "hold time 1", doc: peer("      hold_time_sec: 1\n"), wantErr: "hold_time_sec 1 out of range (3..65535)"},
		{name: "hold time 2", doc: peer("      hold_time_sec: 2\n"), wantErr: "hold_time_sec 2 out of range"},
		{name: "hold time above 16 bits", doc: peer("      hold_time_sec: 65536\n"), wantErr: "bgp.peers[0]: neighbor 192.0.2.1: hold_time_sec 65536 out of range"},
		{name: "keepalive equal to hold time", doc: peer("      hold_time_sec: 30\n      keepalive_sec: 30\n"), wantErr: "keepalive_sec 30 must be less than hold_time_sec 30"},
		{name: "keepalive over a short hold time", doc: peer("      hold_time_sec: 9\n      keepalive_sec: 30\n"), wantErr: "keepalive_sec 30 must be less than hold_time_sec 9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(tc.doc)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			p := cfg.BGP.Peers[0]
			if p.HoldTimeSec != tc.hold || p.KeepaliveSec != tc.keepals {
				t.Fatalf("hold_time_sec %d keepalive_sec %d, want %d and %d", p.HoldTimeSec, p.KeepaliveSec, tc.hold, tc.keepals)
			}
		})
	}
}

// TestLoadBGPPeerTimersPerPeer checks that each peer's KEEPALIVE interval
// comes from its own Hold Time.
func TestLoadBGPPeerTimersPerPeer(t *testing.T) {
	cfg, err := Load("bgp:\n  peers:\n    - {neighbor: 192.0.2.1, hold_time_sec: 9}\n    - {neighbor: 192.0.2.2, hold_time_sec: 180}\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for i, want := range []uint32{3, 60} {
		if got := cfg.BGP.Peers[i].KeepaliveSec; got != want {
			t.Errorf("bgp.peers[%d].keepalive_sec = %d, want %d", i, got, want)
		}
	}
}
