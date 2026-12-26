package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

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
	peers, err := bgpPeerConfigs(grConfig(false), true, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		if p.GracefulRestart != nil {
			t.Errorf("peer %s has graceful restart without the setting", p.Neighbor)
		}
	}
	for _, restarted := range []bool{false, true} {
		peers, err := bgpPeerConfigs(grConfig(true), restarted, zap.NewNop())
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
	if _, err := bgpPeerConfigs(cfg, false, zap.NewNop()); err == nil {
		t.Fatal("unknown family accepted")
	}
}

// The restart waits for all configured graceful restart families (by default
// all built-in families including EVPN), and skips any peer with no overlap
// when GracefulRestart.Families restricts the set.
func TestRestartWaits(t *testing.T) {
	if newRestartSync(grConfig(false), nil, nil, nil) != nil {
		t.Fatal("restart sync built without graceful restart")
	}
	// Default full-family GR waits for both vpnv4 and evpn.
	peers, err := bgpPeerConfigs(grConfig(true), false, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	waits, hold := restartWaits(peers, nil, nil, zap.NewNop())
	if hold {
		t.Fatal("holdUntilTimeout = true for resolved numbered peers, want false")
	}
	if len(waits) != 2 ||
		waits[0].Peer != netip.MustParseAddr("2001:db8::1") ||
		!slices.Equal(waits[0].Families, []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}) ||
		waits[1].Peer != netip.MustParseAddr("2001:db8::2") ||
		!slices.Equal(waits[1].Families, []bgp.Family{bgp.FamilyEVPN}) {
		t.Fatalf("full-family waits = %+v, want both peers including evpn", waits)
	}

	// Restricting GracefulRestart.Families excludes evpn-only peers.
	restricted := grConfig(true)
	restricted.Setting.GracefulRestart.Families = []string{"vpnv4"}
	peers, err = bgpPeerConfigs(restricted, false, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	waits, hold = restartWaits(peers, nil, nil, zap.NewNop())
	if hold {
		t.Fatal("holdUntilTimeout = true for resolved numbered peers, want false")
	}
	if len(waits) != 1 || waits[0].Peer != netip.MustParseAddr("2001:db8::1") ||
		!slices.Equal(waits[0].Families, []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("restricted waits = %+v, want 2001:db8::1 for vpnv4 only", waits)
	}
}

func TestBuildBootGR_LLGRAndFamilies(t *testing.T) {
	cfg := grConfig(true)
	cfg.Setting.GracefulRestart.Families = []string{"vpnv4", "evpn"}
	cfg.Setting.GracefulRestart.LongLived = config.LongLivedGRConfig{
		Enabled:        true,
		RestartTimeSec: 7200,
		Families:       []string{"evpn"},
	}
	gr := buildBootGR(cfg, true)
	if gr == nil {
		t.Fatal("buildBootGR returned nil")
	}
	if !gr.Restarting || gr.RestartTimeSec != 90 || !slices.Equal(gr.Families, []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}) {
		t.Fatalf("unexpected GR fields: %+v", gr)
	}
	if !gr.LongLivedEnabled || gr.LongLivedRestartTimeSec != 7200 || !slices.Equal(gr.LongLivedFamilies, []bgp.Family{bgp.FamilyEVPN}) {
		t.Fatalf("unexpected LLGR fields: %+v", gr)
	}
	pgs, err := configPeerGroupSpecs([]config.BGPPeerGroupConfig{
		{Name: "pg1", PeerASN: 65001, Families: []string{"evpn"}},
	}, gr, zap.NewNop())
	if err != nil {
		t.Fatalf("configPeerGroupSpecs: %v", err)
	}
	if pgs[0].GracefulRestart == nil || !pgs[0].GracefulRestart.LongLivedEnabled || pgs[0].GracefulRestart.LongLivedRestartTimeSec != 7200 {
		t.Fatalf("peer group did not inherit LLGR config: %+v", pgs[0].GracefulRestart)
	}
}

func TestRestartWaits_UnnumberedAndPeerGroupInheritance(t *testing.T) {
	gr := &bgp.GracefulRestart{RestartTimeSec: 90, Families: apply.GracefulRestartFamilies, Restarting: true}
	pgs := []bgp.PeerGroupConfig{
		{Name: "pg-vpn", Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}},
		{Name: "pg-evpn-only", Families: []bgp.Family{bgp.FamilyEVPN}},
	}

	t.Run("resolved unnumbered peer uses zoned link-local address and default families", func(t *testing.T) {
		waits, hold := restartWaits(
			[]bgp.PeerConfig{{NeighborInterface: "veth0", GracefulRestart: gr}},
			pgs,
			func(iface string) string {
				if iface == "veth0" {
					return "fe80::2%veth0"
				}
				return ""
			},
			zap.NewNop(),
		)
		if hold {
			t.Fatal("holdUntilTimeout = true, want false")
		}
		wantPeer := netip.MustParseAddr("fe80::2%veth0")
		wantFams := []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast}
		if len(waits) != 1 || waits[0].Peer != wantPeer || !slices.Equal(waits[0].Families, wantFams) {
			t.Fatalf("waits = %+v, want %v %v", waits, wantPeer, wantFams)
		}
	})

	t.Run("unresolved unnumbered peer holds until restart timeout even alongside numbered peer", func(t *testing.T) {
		waits, hold := restartWaits(
			[]bgp.PeerConfig{
				{Neighbor: "2001:db8::1", Families: []bgp.Family{bgp.FamilyVPNv4}, GracefulRestart: gr},
				{NeighborInterface: "veth-down", GracefulRestart: gr},
			},
			pgs,
			func(string) string { return "" },
			zap.NewNop(),
		)
		if !hold {
			t.Fatal("holdUntilTimeout = false, want true so retained state is not swept early")
		}
		if len(waits) != 1 || waits[0].Peer != netip.MustParseAddr("2001:db8::1") {
			t.Fatalf("waits = %+v, want numbered peer wait alongside holdUntilTimeout", waits)
		}
	})

	t.Run("peer group members inherit families for graceful restart waits", func(t *testing.T) {
		waits, hold := restartWaits(
			[]bgp.PeerConfig{
				{Neighbor: "2001:db8::10", PeerGroup: "pg-vpn", GracefulRestart: gr},
				{Neighbor: "2001:db8::11", PeerGroup: "pg-evpn-only", GracefulRestart: gr},
				{NeighborInterface: "veth1", PeerGroup: "pg-vpn", GracefulRestart: gr},
			},
			pgs,
			func(iface string) string {
				if iface == "veth1" {
					return "fe80::9%veth1"
				}
				return ""
			},
			zap.NewNop(),
		)
		if hold {
			t.Fatal("holdUntilTimeout = true, want false")
		}
		if len(waits) != 3 {
			t.Fatalf("waits = %+v, want 3 peers (full-family GR includes evpn)", waits)
		}
		if waits[0].Peer != netip.MustParseAddr("2001:db8::10") || !slices.Equal(waits[0].Families, []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}) {
			t.Fatalf("waits[0] = %+v, want 2001:db8::10 [vpnv4 evpn]", waits[0])
		}
		if waits[1].Peer != netip.MustParseAddr("2001:db8::11") || !slices.Equal(waits[1].Families, []bgp.Family{bgp.FamilyEVPN}) {
			t.Fatalf("waits[1] = %+v, want 2001:db8::11 [evpn]", waits[1])
		}
		if waits[2].Peer != netip.MustParseAddr("fe80::9%veth1") || !slices.Equal(waits[2].Families, []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}) {
			t.Fatalf("waits[2] = %+v, want fe80::9%%veth1 [vpnv4 evpn]", waits[2])
		}

		// When GR families are restricted to vpnv4 only, evpn-only group member is skipped.
		restrictedGR := &bgp.GracefulRestart{RestartTimeSec: 90, Families: []bgp.Family{bgp.FamilyVPNv4}, Restarting: true}
		waits, hold = restartWaits(
			[]bgp.PeerConfig{
				{Neighbor: "2001:db8::10", PeerGroup: "pg-vpn", GracefulRestart: restrictedGR},
				{Neighbor: "2001:db8::11", PeerGroup: "pg-evpn-only", GracefulRestart: restrictedGR},
			},
			pgs,
			nil,
			zap.NewNop(),
		)
		if hold || len(waits) != 1 || waits[0].Peer != netip.MustParseAddr("2001:db8::10") ||
			!slices.Equal(waits[0].Families, []bgp.Family{bgp.FamilyVPNv4}) {
			t.Fatalf("restricted waits = %+v (hold=%v), want 2001:db8::10 [vpnv4]", waits, hold)
		}
	})
}

// A neighbor with admin_down opens no session and sends no End-of-RIB, so the
// sweep does not wait for it, numbered or unnumbered: otherwise one parked
// neighbor would hold the earlier run's state for restart_time_sec at every
// restart. An unnumbered one that is down is not a reason to hold until the
// timer either.
func TestRestartWaits_SkipsAdminDown(t *testing.T) {
	gr := &bgp.GracefulRestart{RestartTimeSec: 90, Families: []bgp.Family{bgp.FamilyVPNv4}, Restarting: true}
	waits, hold := restartWaits(
		[]bgp.PeerConfig{
			{Neighbor: "2001:db8::1", Families: []bgp.Family{bgp.FamilyVPNv4}, GracefulRestart: gr},
			{Neighbor: "2001:db8::9", Families: []bgp.Family{bgp.FamilyVPNv4}, GracefulRestart: gr, AdminDown: true},
			{NeighborInterface: "veth9", Families: []bgp.Family{bgp.FamilyVPNv4}, GracefulRestart: gr, AdminDown: true},
		},
		nil,
		func(string) string { return "" },
		zap.NewNop(),
	)
	if hold || len(waits) != 1 || waits[0].Peer != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("waits = %+v (hold=%v), want only 2001:db8::1 and no hold", waits, hold)
	}
}

// recordingRestorer is a plugin restorer that writes into the exporter's
// log, so the order of the whole start is one list.
type recordingRestorer struct {
	e          *replayingExporter
	restoreErr error
	declared   chan struct{} // closed when the restored plugins have declared
}

func (r *recordingRestorer) Restore(context.Context) error {
	r.e.record("restored the plugins")
	return r.restoreErr
}

func (r *recordingRestorer) WaitRestored(ctx context.Context, bound time.Duration) bool {
	select {
	case <-r.declared:
		r.e.record("the plugins declared")
		return true
	case <-time.After(bound):
		r.e.record("waited for the plugins")
		return false
	case <-ctx.Done():
		return false
	}
}

// The stored plugins are restored, and have declared, before auto-advertise
// starts and before the neighbors are added: a VRF bound to a plugin's
// endpoint behavior is advertised only once the plugin serves its SID, and
// a neighbor that got this node's End-of-RIB first would drop the route.
func TestPluginsRestoredBeforeAutoAdvertiseAndNeighbors(t *testing.T) {
	e := newReplayingExporter()
	close(e.release)
	r := &recordingRestorer{e: e, declared: make(chan struct{})}
	close(r.declared)
	if _, err := startPluginsAutoAdvertiseThenPeers(context.Background(), r, e, true, time.Minute, func() error {
		e.record("added the neighbors")
		return nil
	}, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	want := []string{"restored the plugins", "the plugins declared", "start", "advertised the VRF-local routes", "added the neighbors"}
	if got := e.calls(); !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

// A restore that fails, or a plugin that does not declare within the bound,
// does not keep auto-advertise or the neighbors out.
func TestPluginRestoreFailureOrSlownessDoesNotBlockNeighbors(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    func(e *replayingExporter) *recordingRestorer
		want []string
	}{
		{"restore fails", func(e *replayingExporter) *recordingRestorer {
			r := &recordingRestorer{e: e, restoreErr: errors.New("manifest unreadable"), declared: make(chan struct{})}
			close(r.declared)
			return r
		}, []string{"restored the plugins", "the plugins declared", "start", "advertised the VRF-local routes", "added the neighbors"}},
		{"never declares", func(e *replayingExporter) *recordingRestorer {
			return &recordingRestorer{e: e, declared: make(chan struct{})}
		}, []string{"restored the plugins", "waited for the plugins", "start", "advertised the VRF-local routes", "added the neighbors"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newReplayingExporter()
			close(e.release)
			added := false
			start := time.Now()
			if _, err := startPluginsAutoAdvertiseThenPeers(context.Background(), tc.r(e), e, false, 20*time.Millisecond, func() error {
				added = true
				e.record("added the neighbors")
				return nil
			}, zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			if !added {
				t.Fatal("the neighbors were not added")
			}
			if got := e.calls(); !slices.Equal(got, tc.want) {
				t.Fatalf("order %v, want %v", got, tc.want)
			}
			if time.Since(start) > 10*time.Second {
				t.Fatal("the wait was not bounded")
			}
		})
	}
}

// A peer may hold the earlier run's routes for up to its Hold Time plus
// that run's Restart Time, neither known here: the horizon is the largest
// both can be, whatever graceful_restart says now and whether or not the
// earlier run's maps survived. With long-lived graceful restart the
// configured Long-Lived Stale Time comes on top.
func TestPeerRoutesHeldUntil(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name string
		gr   config.GracefulRestartConfig
		want time.Duration
	}{
		{"no graceful restart", config.GracefulRestartConfig{}, (65535 + 4095) * time.Second},
		{"graceful restart", config.GracefulRestartConfig{Enabled: true, RestartTimeSec: 90}, (65535 + 4095) * time.Second},
		{"long-lived graceful restart", config.GracefulRestartConfig{
			Enabled: true, RestartTimeSec: 90,
			LongLived: config.LongLivedGRConfig{Enabled: true, RestartTimeSec: 16777215},
		}, (65535 + 4095 + 16777215) * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := peerRoutesHeldUntil(start, tc.gr); !got.Equal(start.Add(tc.want)) {
				t.Fatalf("%v, want start + %v", got, tc.want)
			}
		})
	}
}
