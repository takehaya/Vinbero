package main

import (
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/config"
)

func TestBGPPeerConfigs_OpaqueFamilyGracefulRestart(t *testing.T) {
	const famName = "test_gr_opaque_221"
	spec := bgp.OpaqueFamilySpec{
		Name:     bgp.Family(famName),
		AFI:      1,
		SAFI:     221,
		FixedLen: 12,
		KeyBytes: 5,
	}
	if err := bgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("RegisterOpaqueFamily: %v", err)
	}
	t.Cleanup(func() {
		bgp.UnregisterOpaqueFamily(bgp.Family(famName))
	})

	cfg := &config.Config{
		Setting: config.SettingConfig{
			GracefulRestart: config.GracefulRestartConfig{
				Enabled:        true,
				RestartTimeSec: 120,
			},
		},
		BGP: config.BGPConfig{
			Global: config.BGPGlobalConfig{
				OpaqueFamilies: []config.BGPOpaqueFamilyConfig{
					{
						Name:     famName,
						AFI:      1,
						SAFI:     221,
						FixedLen: 12,
						KeyBytes: 5,
					},
				},
			},
			Peers: []config.BGPPeerConfig{
				{
					Neighbor: "2001:db8:ff::2",
					PeerASN:  65001,
					Families: []string{"vpnv4", famName},
				},
			},
		},
	}

	peers, err := bgpPeerConfigs(cfg, true, zap.NewNop())
	if err != nil {
		t.Fatalf("bgpPeerConfigs: %v", err)
	}
	if len(peers) != 1 {
		t.Fatalf("len(peers) = %d, want 1", len(peers))
	}
	gr := peers[0].GracefulRestart
	if gr == nil {
		t.Fatal("GracefulRestart is nil")
	}
	if !slices.Contains(gr.Families, bgp.Family(famName)) {
		t.Fatalf("GracefulRestart.Families = %v, missing %q", gr.Families, famName)
	}
	if !gr.Restarting {
		t.Fatal("GracefulRestart.Restarting = false, want true")
	}

	waits, hold := restartWaits(peers, nil, nil, zap.NewNop())
	if hold {
		t.Fatal("holdUntilTimeout = true, want false")
	}
	if len(waits) != 1 {
		t.Fatalf("len(waits) = %d, want 1", len(waits))
	}
	if !slices.Contains(waits[0].Families, bgp.Family(famName)) {
		t.Fatalf("restartWaits[0].Families = %v, missing %q", waits[0].Families, famName)
	}
	if !slices.Contains(waits[0].Families, bgp.FamilyVPNv4) {
		t.Fatalf("restartWaits[0].Families = %v, missing vpnv4", waits[0].Families)
	}
}
