package config

import (
	"strings"
	"testing"
)

func TestLoad_GracefulRestartDefaults(t *testing.T) {
	cfg, err := Load("internal:\n  devices: [eth0]\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	gr := cfg.Setting.GracefulRestart
	if gr.Enabled {
		t.Errorf("graceful_restart.enabled defaults to true")
	}
	if gr.RestartTimeSec != 120 {
		t.Errorf("restart_time_sec default = %d, want 120", gr.RestartTimeSec)
	}
}

func TestLoad_GracefulRestart(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
		wantSec uint32
	}{
		{
			name:    "enabled with pinned maps",
			yaml:    "settings:\n  pin_maps:\n    enabled: true\n  graceful_restart:\n    enabled: true\n    restart_time_sec: 30\n",
			wantSec: 30,
		},
		{
			name:    "needs pinned maps",
			yaml:    "settings:\n  graceful_restart:\n    enabled: true\n",
			wantErr: "requires settings.pin_maps.enabled",
		},
		{
			name:    "restart time above the capability field",
			yaml:    "settings:\n  pin_maps:\n    enabled: true\n  graceful_restart:\n    enabled: true\n    restart_time_sec: 4096\n",
			wantErr: "out of range",
		},
		{
			name:    "disabled is not checked",
			yaml:    "settings:\n  graceful_restart:\n    restart_time_sec: 9999\n",
			wantSec: 9999,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(tc.yaml)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load error = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := cfg.Setting.GracefulRestart.RestartTimeSec; got != tc.wantSec {
				t.Errorf("restart_time_sec = %d, want %d", got, tc.wantSec)
			}
		})
	}
}

func TestGracefulRestartValidate_ZeroRestartTime(t *testing.T) {
	g := GracefulRestartConfig{Enabled: true}
	if err := g.Validate(PinMapsConfig{Enabled: true}); err == nil {
		t.Fatal("restart_time_sec 0 accepted")
	}
}
