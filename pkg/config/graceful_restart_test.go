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

func TestLoad_GracefulRestartLLGRAndFamilies(t *testing.T) {
	cfg, err := Load("internal:\n  devices: [eth0]\n")
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if got := cfg.Setting.GracefulRestart.LongLived.RestartTimeSec; got != 3600 {
		t.Fatalf("long_lived.restart_time_sec default = %d, want 3600", got)
	}

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "valid full LLGR config with subset families",
			yaml: `settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    restart_time_sec: 120
    families: [vpnv4, evpn, sr_policy_ipv6]
    long_lived:
      enabled: true
      restart_time_sec: 16777215
      families: [evpn]
`,
		},
		{
			name: "valid opaque family in GR and LLGR",
			yaml: `settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    families: [vpnv4, custom_opaque]
    long_lived:
      enabled: true
      restart_time_sec: 1
      families: [custom_opaque]
bgp:
  global:
    opaque_families:
      - name: custom_opaque
        afi: 1
        safi: 133
        fixed_len: 8
`,
		},
		{
			name: "llgr enabled requires graceful_restart enabled",
			yaml: `settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: false
    long_lived:
      enabled: true
`,
			wantErr: "requires settings.graceful_restart.enabled",
		},
		{
			name: "llgr restart_time_sec above 24-bit max",
			yaml: `settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    long_lived:
      enabled: true
      restart_time_sec: 16777216
`,
			wantErr: "out of range",
		},
		{
			name: "unknown family in graceful_restart.families",
			yaml: `settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    families: [not_a_family]
`,
			wantErr: "unknown BGP family",
		},
		{
			name: "llgr family not a subset of graceful_restart.families",
			yaml: `settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    families: [vpnv4]
    long_lived:
      enabled: true
      families: [evpn]
`,
			wantErr: "is not in settings.graceful_restart.families",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.yaml)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load error = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load unexpected error: %v", err)
			}
		})
	}

	// Programmatic Validate with zero LLGR restart time must fail.
	g := GracefulRestartConfig{
		Enabled:        true,
		RestartTimeSec: 120,
		LongLived:      LongLivedGRConfig{Enabled: true, RestartTimeSec: 0},
	}
	if err := g.Validate(PinMapsConfig{Enabled: true}); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("zero long_lived.restart_time_sec err = %v, want out of range", err)
	}
}

func TestLSLongLivedRequiresExplicitGR(t *testing.T) {
	g := GracefulRestartConfig{
		Enabled: true, RestartTimeSec: 120,
		LongLived: LongLivedGRConfig{Enabled: true, RestartTimeSec: 3600, Families: []string{"ls"}},
	}
	pin := PinMapsConfig{Enabled: true}
	if err := g.Validate(pin); err == nil {
		t.Fatal("accepted LLGR on LS outside the default GR families")
	}
	g.Families = []string{"ls"}
	if err := g.Validate(pin); err != nil {
		t.Fatal(err)
	}
}
