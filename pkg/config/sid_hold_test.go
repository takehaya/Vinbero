package config

import (
	"strings"
	"testing"
)

// The SID hold time is off unless set, and bounded.
func TestLoad_SidHoldTime(t *testing.T) {
	for _, tc := range []struct {
		yaml    string
		want    uint32
		wantErr string
	}{
		{yaml: "internal:\n  devices: [eth0]\n", want: 0},
		{yaml: "internal:\n  devices: [eth0]\nsettings:\n  sid_hold_time_sec: 300\n", want: 300},
		{yaml: "internal:\n  devices: [eth0]\nsettings:\n  sid_hold_time_sec: 86401\n", wantErr: "sid_hold_time_sec 86401 out of range"},
	} {
		cfg, err := Load(tc.yaml)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Load(%q) error = %v, want %q", tc.yaml, err, tc.wantErr)
			}
			continue
		}
		if err != nil || cfg.Setting.SidHoldTimeSec != tc.want {
			t.Errorf("Load(%q): %v, sid_hold_time_sec %v, want %d", tc.yaml, err, cfg, tc.want)
		}
	}
}
