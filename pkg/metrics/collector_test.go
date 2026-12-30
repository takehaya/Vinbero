package metrics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/client_golang/prometheus/testutil/promlint"
	dto "github.com/prometheus/client_model/go"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/prober"
)

type fakeDataplane struct {
	stats    []bpf.AggregatedStats
	statsErr error
	slots    map[string][]bpf.SlotStatsEntry
	slotErr  error
	usage    []bpf.MapUsage
	usageErr error
}

func (f *fakeDataplane) ReadStats() ([]bpf.AggregatedStats, error) {
	return f.stats, f.statsErr
}

func (f *fakeDataplane) ReadSlotStats(mapType string) ([]bpf.SlotStatsEntry, error) {
	if f.slotErr != nil {
		return nil, f.slotErr
	}
	return f.slots[mapType], nil
}

func (f *fakeDataplane) ReadMapUsage() ([]bpf.MapUsage, error) {
	return f.usage, f.usageErr
}

type fakePluginNames map[string]map[uint32]string

func (f fakePluginNames) SnapshotNames(mapType string) map[uint32]string {
	return f[mapType]
}

type fakeImports struct{}

func (fakeImports) ImportStats() apply.ImportStats {
	return apply.ImportStats{RT5: 7, WaitingRT5: 8, IRBHosts: 9, SVINeighbors: 10, StaleVPNv4: 1, StaleVPNv6: 2, StaleEVPN: 3}
}

type fakeBGPPeers struct {
	peers []bgp.PeerState
	err   error
}

func (f fakeBGPPeers) Peers(context.Context) ([]bgp.PeerState, error) {
	return f.peers, f.err
}

type fakeL3Export struct {
	vrfs []export.VRFExportSnapshot
	ul   export.UnderlayExportSnapshot
}

func (f fakeL3Export) ExportStats() ([]export.VRFExportSnapshot, export.UnderlayExportSnapshot) {
	return f.vrfs, f.ul
}

type fakeEVPNExport struct {
	bds []export.BDExportSnapshot
	es  int
}

func (f fakeEVPNExport) ExportStats() ([]export.BDExportSnapshot, int) {
	return f.bds, f.es
}

func (fakeEVPNExport) PendingRT4Withdrawals() int { return 3 }

type fakeProber []prober.PathStatus

func (f fakeProber) Status() []prober.PathStatus { return f }

type fakeCplane []cplane.PluginStats

func (f fakeCplane) Stats() []cplane.PluginStats { return f }

func fullTestSources() Sources {
	return Sources{
		StatsEnabled: true,
		Dataplane: &fakeDataplane{
			stats: []bpf.AggregatedStats{
				{Name: "RX_PACKETS", Packets: 42, Bytes: 4200},
				{Name: "DROP", Packets: 3, Bytes: 300},
			},
			slots: map[string][]bpf.SlotStatsEntry{
				bpf.MapTypeEndpoint: {
					{MapType: bpf.MapTypeEndpoint, Slot: 1, Packets: 10, Bytes: 1000},
					{MapType: bpf.MapTypeEndpoint, Slot: 32, Packets: 5, Bytes: 500},
				},
			},
			usage: []bpf.MapUsage{
				{Name: "sid_function_map", Entries: 4, MaxEntries: 1024},
				{Name: "fdb_map", Entries: 12, MaxEntries: 8192},
			},
		},
		Plugins: fakePluginNames{
			bpf.MapTypeEndpoint: {32: "my_counter"},
		},
		Imports: fakeImports{},
		BGPPeers: fakeBGPPeers{
			peers: []bgp.PeerState{
				{Neighbor: "2001:db8::2", PeerASN: 65000, SessionState: "established",
					Bfd:      &bgp.BfdPeerState{SessionState: "up"},
					Families: []bgp.PeerFamilyState{{Family: bgp.FamilyEVPN, Received: 5, RestartPhase: "idle"}}},
				{Neighbor: "2001:db8::3", PeerASN: 65001, SessionState: "active"},
			},
		},
		L3Export: fakeL3Export{
			vrfs: []export.VRFExportSnapshot{{VRFName: "vrf100", Prefixes: 7, AtLimit: false}},
			ul:   export.UnderlayExportSnapshot{Enabled: true, Prefixes: 2, AtLimit: false},
		},
		EVPNExport: fakeEVPNExport{
			bds: []export.BDExportSnapshot{{BdID: 100, VRFName: "evi100", RT3Advertised: true, MACs: 5, AtLimit: true}},
			es:  2,
		},
		Prober: fakeProber{
			{GroupID: 1, PathIndex: 0, Dst: netip.MustParseAddr("fd00:2::1"), Probeable: true, Up: true, RTT: 2 * time.Millisecond, LastReply: time.Unix(1700000000, 0), MissStreak: 0, Transitions: 3},
			{GroupID: 1, PathIndex: 1, Probeable: false, Up: true},
		},
		Cplane: fakeCplane{
			{Name: "obs", Backend: "wasm", Dead: false, HeadendEntries: 4, AdvertisedRoutes: 2, LocalSIDs: 1, DroppedEvents: 1, Quarantined: 0, Restarts: 0, MemoryPages: 4},
		},
	}
}

func TestCollector_PromlintAndValues(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := NewCollector(fullTestSources())
	reg.MustRegister(c)

	linter := promlint.NewWithMetricFamilies(mustGather(t, reg))
	problems, err := linter.Lint()
	if err != nil {
		t.Fatalf("promlint: %v", err)
	}
	if len(problems) != 0 {
		t.Fatalf("promlint reported problems: %+v", problems)
	}

	const want = `
# HELP vinbero_bgp_bfd_session_up Whether the BFD session is up (1 or 0).
# TYPE vinbero_bgp_bfd_session_up gauge
vinbero_bgp_bfd_session_up{neighbor="2001:db8::2"} 1
# HELP vinbero_bgp_bfd_session_state_info Current local BFD session state.
# TYPE vinbero_bgp_bfd_session_state_info gauge
vinbero_bgp_bfd_session_state_info{neighbor="2001:db8::2",state="up"} 1
# HELP vinbero_bgp_peer_received_paths Adj-RIB-In paths before import policy, including stale paths retained during graceful restart.
# TYPE vinbero_bgp_peer_received_paths gauge
vinbero_bgp_peer_received_paths{family="evpn",neighbor="2001:db8::2",peer_asn="65000"} 5
# HELP vinbero_bgp_gr_active Whether the helper is retaining stale paths for a peer family (1 or 0).
# TYPE vinbero_bgp_gr_active gauge
vinbero_bgp_gr_active{family="evpn",neighbor="2001:db8::2",peer_asn="65000"} 0
# HELP vinbero_bgp_gr_phase_info Current graceful restart helper phase.
# TYPE vinbero_bgp_gr_phase_info gauge
vinbero_bgp_gr_phase_info{family="evpn",neighbor="2001:db8::2",peer_asn="65000",phase="idle"} 1
# HELP vinbero_bgp_llgr_stale_vpn_paths LLGR-stale paths held in VPN destinations, counted per importing VRF.
# TYPE vinbero_bgp_llgr_stale_vpn_paths gauge
vinbero_bgp_llgr_stale_vpn_paths{family="vpnv4"} 1
vinbero_bgp_llgr_stale_vpn_paths{family="vpnv6"} 2
vinbero_bgp_llgr_stale_vpn_paths{family="evpn"} 3
# HELP vinbero_bgp_evpn_rt5_paths EVPN Type 5 paths held in VPN destinations, counted per importing VRF.
# TYPE vinbero_bgp_evpn_rt5_paths gauge
vinbero_bgp_evpn_rt5_paths 7
# HELP vinbero_bgp_evpn_rt5_pending_gateway_paths EVPN Type 5 paths waiting for gateway resolution in every importing VRF.
# TYPE vinbero_bgp_evpn_rt5_pending_gateway_paths gauge
vinbero_bgp_evpn_rt5_pending_gateway_paths 8
# HELP vinbero_bgp_evpn_irb_host_paths EVPN Type 2 IRB host paths held in VPN destinations, counted per importing VRF.
# TYPE vinbero_bgp_evpn_irb_host_paths gauge
vinbero_bgp_evpn_irb_host_paths 9
# HELP vinbero_bgp_evpn_irb_svi_neighbors SVI neighbours recorded as installed by the EVPN applier.
# TYPE vinbero_bgp_evpn_irb_svi_neighbors gauge
vinbero_bgp_evpn_irb_svi_neighbors 10
# HELP vinbero_bgp_evpn_export_rt4_pending_withdrawals Number of EVPN RT4 withdrawals waiting for a retry.
# TYPE vinbero_bgp_evpn_export_rt4_pending_withdrawals gauge
vinbero_bgp_evpn_export_rt4_pending_withdrawals 3
# HELP vinbero_bgp_enabled Whether the in-process BGP speaker is enabled (1 or 0).
# TYPE vinbero_bgp_enabled gauge
vinbero_bgp_enabled 1
# HELP vinbero_bgp_peer_established Whether a BGP peer session is in the established state (1 or 0).
# TYPE vinbero_bgp_peer_established gauge
vinbero_bgp_peer_established{neighbor="2001:db8::2",peer_asn="65000"} 1
vinbero_bgp_peer_established{neighbor="2001:db8::3",peer_asn="65001"} 0
# HELP vinbero_bpf_map_entries Current number of live entries in a Vinbero control BPF map.
# TYPE vinbero_bpf_map_entries gauge
vinbero_bpf_map_entries{map="fdb_map"} 12
vinbero_bpf_map_entries{map="sid_function_map"} 4
# HELP vinbero_xdp_packets_total Total XDP/TC data-plane packets by counter name.
# TYPE vinbero_xdp_packets_total counter
vinbero_xdp_packets_total{counter="drop"} 3
vinbero_xdp_packets_total{counter="rx_packets"} 42
# HELP vinbero_xdp_slot_packets_total Total packets invoked per tail-call PROG_ARRAY slot.
# TYPE vinbero_xdp_slot_packets_total counter
vinbero_xdp_slot_packets_total{map_type="endpoint",name="End",slot="1"} 10
vinbero_xdp_slot_packets_total{map_type="endpoint",name="plugin:my_counter",slot="32"} 5
# HELP vinbero_prober_path_rtt_seconds Most recent probe round-trip time for an ECMP path in seconds.
# TYPE vinbero_prober_path_rtt_seconds gauge
vinbero_prober_path_rtt_seconds{dst="fd00:2::1",group_id="1",path_index="0"} 0.002
# HELP vinbero_prober_path_up Liveness of a probed ECMP path (1 = up, 0 = down).
# TYPE vinbero_prober_path_up gauge
vinbero_prober_path_up{dst="",group_id="1",path_index="1"} 1
vinbero_prober_path_up{dst="fd00:2::1",group_id="1",path_index="0"} 1
# HELP vinbero_cplane_plugin_memory_bytes Current linear memory size in bytes for a WASM control-plane plugin.
# TYPE vinbero_cplane_plugin_memory_bytes gauge
vinbero_cplane_plugin_memory_bytes{backend="wasm",name="obs"} 262144
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want),
		"vinbero_bgp_bfd_session_up",
		"vinbero_bgp_bfd_session_state_info",
		"vinbero_bgp_peer_received_paths",
		"vinbero_bgp_gr_active",
		"vinbero_bgp_gr_phase_info",
		"vinbero_bgp_llgr_stale_vpn_paths",
		"vinbero_bgp_evpn_rt5_paths",
		"vinbero_bgp_evpn_rt5_pending_gateway_paths",
		"vinbero_bgp_evpn_irb_host_paths",
		"vinbero_bgp_evpn_irb_svi_neighbors",
		"vinbero_bgp_evpn_export_rt4_pending_withdrawals",
		"vinbero_bgp_enabled",
		"vinbero_bgp_peer_established",
		"vinbero_bpf_map_entries",
		"vinbero_xdp_packets_total",
		"vinbero_xdp_slot_packets_total",
		"vinbero_prober_path_rtt_seconds",
		"vinbero_prober_path_up",
		"vinbero_cplane_plugin_memory_bytes",
	); err != nil {
		t.Fatalf("CollectAndCompare mismatch:\n%v", err)
	}
}

func TestCollector_PartialErrorsAndDisabledSubsystems(t *testing.T) {
	src := Sources{
		StatsEnabled: false,
		Dataplane: &fakeDataplane{
			statsErr: errors.New("stats boom"),
			usage:    []bpf.MapUsage{{Name: "fdb_map", Entries: 1, MaxEntries: 1024}},
			usageErr: errors.New("partial map iteration error"),
		},
		BGPPeers: fakeBGPPeers{err: errors.New("bgp boom")},
	}
	c := NewCollector(src)
	const want = `
# HELP vinbero_bpf_map_entries Current number of live entries in a Vinbero control BPF map.
# TYPE vinbero_bpf_map_entries gauge
vinbero_bpf_map_entries{map="fdb_map"} 1
# HELP vinbero_prober_enabled Whether the active SRv6 ECMP path prober is enabled (1 or 0).
# TYPE vinbero_prober_enabled gauge
vinbero_prober_enabled 0
# HELP vinbero_scrape_success Whether scraping a Vinbero metrics subsystem succeeded (1 or 0).
# TYPE vinbero_scrape_success gauge
vinbero_scrape_success{subsystem="bgp_peers"} 0
vinbero_scrape_success{subsystem="bpf_maps"} 0
vinbero_scrape_success{subsystem="xdp_slot_stats"} 1
vinbero_scrape_success{subsystem="xdp_stats"} 0
# HELP vinbero_xdp_stats_enabled Whether XDP data-plane statistics collection (settings.enable_stats) is enabled (1 or 0).
# TYPE vinbero_xdp_stats_enabled gauge
vinbero_xdp_stats_enabled 0
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want),
		"vinbero_bpf_map_entries",
		"vinbero_prober_enabled",
		"vinbero_scrape_success",
		"vinbero_xdp_stats_enabled",
	); err != nil {
		t.Fatalf("CollectAndCompare mismatch:\n%v", err)
	}
}

func TestNewHandler_ServesPrometheusAndProcessMetrics(t *testing.T) {
	h, _ := NewHandler(fullTestSources())
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, needle := range []string{
		"vinbero_xdp_packets_total",
		"vinbero_bpf_map_max_entries",
		"vinbero_bgp_export_prefixes",
		"vinbero_bgp_evpn_export_macs",
		"go_goroutines",
		"process_open_fds",
	} {
		if !strings.Contains(body, needle) {
			t.Errorf("GET /metrics missing %q", needle)
		}
	}
}

// BenchmarkMetricsScrape measures Prometheus collector and HTTP exposition
// overhead (kernel BPF map traversal over 8192 entries is benchmarked in
// pkg/bpf.BenchmarkReadMapUsage8192).
func BenchmarkMetricsScrape(b *testing.B) {
	src := fullTestSources()
	dp := src.Dataplane.(*fakeDataplane)
	dp.stats = make([]bpf.AggregatedStats, 43)
	for i := range dp.stats {
		dp.stats[i] = bpf.AggregatedStats{Name: "CTR_" + string(rune('A'+i%26)) + "_" + string(rune('0'+i/26)), Packets: uint64(i * 10), Bytes: uint64(i * 100)}
	}
	dp.usage = make([]bpf.MapUsage, 16)
	for i := range dp.usage {
		dp.usage[i] = bpf.MapUsage{Name: "map_" + string(rune('a'+i)), Entries: 512, MaxEntries: 16384}
	}
	peers := make([]bgp.PeerState, 20)
	for i := range peers {
		peers[i] = bgp.PeerState{Neighbor: "2001:db8::" + string(rune('a'+i)), PeerASN: uint32(65000 + i), SessionState: "established"}
	}
	src.BGPPeers = fakeBGPPeers{peers: peers}

	h, _ := NewHandler(src)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	b.ResetTimer()
	for range b.N {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}

func mustGather(t *testing.T, g prometheus.Gatherer) []*dto.MetricFamily {
	t.Helper()
	mfs, err := g.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	return mfs
}

func TestRepeatedPeerFamilyScrape(t *testing.T) {
	s := gobgp.NewSession(zap.NewNop())
	if err := s.Start(t.Context(), bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.0.0.1", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Stop(t.Context()) }()
	if err := s.AddPeer(t.Context(), bgp.PeerConfig{
		Neighbor: "192.0.2.1", PeerASN: 65001, Passive: true,
		Families: []bgp.Family{bgp.FamilyEVPN, bgp.FamilyEVPN},
	}); err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewCollector(Sources{BGPPeers: s}))
	for _, f := range mustGather(t, reg) {
		if f.GetName() == "vinbero_bgp_peer_received_paths" && len(f.Metric) == 1 {
			return
		}
	}
	t.Fatal("expected a single received path count")
}
