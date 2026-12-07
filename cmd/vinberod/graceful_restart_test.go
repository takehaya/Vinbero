package main

import (
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/config"
)

type recordingExporter struct{ calls []string }

func (r *recordingExporter) Stop()   { r.calls = append(r.calls, "stop") }
func (r *recordingExporter) Detach() { r.calls = append(r.calls, "detach") }

// Without graceful restart the exporter's teardown step is Stop, which
// withdraws its routes and removes their SIDs before the session drops, as it
// always has; with it, Detach leaves both in place.
func TestExporterShutdown(t *testing.T) {
	for _, tc := range []struct {
		gr   bool
		want string
	}{{false, "stop"}, {true, "detach"}} {
		e := &recordingExporter{}
		exporterShutdown(e, tc.gr)()
		if !slices.Equal(e.calls, []string{tc.want}) {
			t.Errorf("graceful restart %v: calls %v, want %s", tc.gr, e.calls, tc.want)
		}
	}
}

func grConfig(enabled bool) *config.Config {
	cfg := &config.Config{}
	cfg.Setting.PinMaps.Enabled = true
	cfg.Setting.GracefulRestart = config.GracefulRestartConfig{Enabled: enabled, RestartTimeSec: 90}
	cfg.BGP.Peers = []config.BGPPeerConfig{
		{Neighbor: "2001:db8::1", PeerASN: 65000, Families: []string{"vpnv4", "evpn"}},
		{Neighbor: "2001:db8::2", PeerASN: 65000, Families: []string{"evpn"}},
	}
	return cfg
}

// Without graceful restart a neighbor carries no graceful restart settings,
// so its OPEN has no capability and its session ends with a NOTIFICATION,
// as before. With it, each neighbor negotiates the restart for the families
// whose state is kept, with the Restart State bit only after a restart that
// kept the forwarding state.
func TestBGPPeerConfigsGracefulRestart(t *testing.T) {
	peers, err := bgpPeerConfigs(grConfig(false), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		if p.GracefulRestart != nil {
			t.Errorf("peer %s has graceful restart without the setting", p.Neighbor)
		}
	}
	for _, restarted := range []bool{false, true} {
		peers, err := bgpPeerConfigs(grConfig(true), restarted)
		if err != nil {
			t.Fatal(err)
		}
		if len(peers) != 2 {
			t.Fatalf("peers = %d, want 2", len(peers))
		}
		gr := peers[0].GracefulRestart
		if gr == nil || gr.RestartTimeSec != 90 || gr.Restarting != restarted ||
			!slices.Equal(gr.Families, apply.GracefulRestartFamilies) {
			t.Errorf("restarted=%v: graceful restart = %+v", restarted, gr)
		}
		if !slices.Equal(peers[0].Families, []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}) {
			t.Errorf("families = %v", peers[0].Families)
		}
	}
}

func TestBGPPeerConfigsRejectsUnknownFamily(t *testing.T) {
	cfg := grConfig(true)
	cfg.BGP.Peers[0].Families = []string{"vpnv5"}
	if _, err := bgpPeerConfigs(cfg, false); err == nil {
		t.Fatal("unknown family accepted")
	}
}

// The restart waits only for the families whose state it keeps: a peer with
// none of them is not waited for, so it cannot hold the sweep back.
func TestRestartWaits(t *testing.T) {
	if newRestartSync(grConfig(false), nil, nil, nil) != nil {
		t.Fatal("restart sync built without graceful restart")
	}
	peers, err := bgpPeerConfigs(grConfig(true), false)
	if err != nil {
		t.Fatal(err)
	}
	waits := restartWaits(peers, zap.NewNop())
	if len(waits) != 1 || waits[0].Peer != netip.MustParseAddr("2001:db8::1") ||
		!slices.Equal(waits[0].Families, []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("waits = %+v, want 2001:db8::1 for vpnv4 only", waits)
	}
}
