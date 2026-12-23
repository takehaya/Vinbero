package metrics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/client_golang/prometheus/testutil/promlint"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
)

type fakeBFDPeers struct {
	peers []bgp.BfdPeerState
	err   error
}

func (f fakeBFDPeers) ListBfdPeers(context.Context) ([]bgp.BfdPeerState, error) {
	return f.peers, f.err
}

type fakePeerStatuses struct {
	statuses []bgp.PeerStatus
	err      error
}

func (f fakePeerStatuses) PeerPrefixStatuses(context.Context) ([]bgp.PeerStatus, error) {
	return f.statuses, f.err
}

type fakeApplierStats apply.ApplierStats

func (f fakeApplierStats) StatsSnapshot() apply.ApplierStats {
	return apply.ApplierStats(f)
}

type fakeRestartStats apply.RestartStats

func (f fakeRestartStats) RestartMetricsSnapshot() apply.RestartStats {
	return apply.RestartStats(f)
}

func fullTestSourcesWithBGPHA() Sources {
	src := fullTestSources()
	src.BFDPeers = fakeBFDPeers{
		peers: []bgp.BfdPeerState{
			{
				Neighbor:           "2001:db8:2::2",
				LocalAddress:       "2001:db8:2::1",
				Multihop:           false,
				SessionState:       "up",
				FailureTransitions: 2,
			},
			{
				Neighbor:           "2001:db8:ff::9",
				LocalAddress:       "2001:db8:ff::1",
				Multihop:           true,
				SessionState:       "down",
				FailureTransitions: 5,
			},
		},
	}
	src.BGPPeerStatuses = fakePeerStatuses{
		statuses: []bgp.PeerStatus{
			{
				Neighbor:       "2001:db8::2",
				PeerASN:        65000,
				AuthMode:       auth.AuthModeMD5,
				AuthConfigured: true,
				FamilyCounts: []bgp.PeerFamilyCount{
					{Family: bgp.FamilyVPNv4, Received: 10, Accepted: 8},
					{Family: bgp.FamilyEVPN, Received: 4, Accepted: 6}, // clamped to 0 rejected
				},
			},
			{
				NeighborInterface: "eth1",
				PeerASN:           65001,
				FamilyCounts: []bgp.PeerFamilyCount{
					{Family: bgp.FamilyIPv6Unicast, Received: 3, Accepted: 3},
				},
			},
		},
	}
	src.BGPApplier = fakeApplierStats{
		LLGRStaleVPNv4:         2,
		LLGRStaleVPNv6:         1,
		LLGRStaleEVPN:          3,
		LLGRStaleSRPolicyIPv6:  1,
		LLGRStaleMUP:           4,
		LLGRStaleIPv4Unicast:   0,
		LLGRStaleIPv6Unicast:   2,
		EVPNRT5RoutesV4:        5,
		EVPNRT5RoutesV6:        2,
		EVPNRT5PendingGWRoutes: 1,
		EVPNIRBHostRoutesV4:    7,
		EVPNIRBHostRoutesV6:    3,
		EVPNIRBSVINeighbors:    6,
	}
	src.BGPRestart = fakeRestartStats{
		Active: true,
		Phases: []apply.RestartPhaseCount{
			{Family: bgp.FamilyEVPN, Phase: apply.SyncConverged, Count: 1},
			{Family: bgp.FamilyEVPN, Phase: apply.SyncPending, Count: 2},
			{Family: bgp.FamilyVPNv4, Phase: apply.SyncLLGRStale, Count: 1},
			{Family: bgp.FamilyVPNv6, Phase: apply.SyncExpired, Count: 1},
		},
	}
	return src
}

func TestBGPHAMetrics_ValuesAndFullExpositionPromlint(t *testing.T) {
	src := fullTestSourcesWithBGPHA()
	reg := prometheus.NewRegistry()
	c := NewCollector(src)
	reg.MustRegister(c)

	// Promlint across the ENTIRE /metrics exposition (all legacy + new metrics).
	linter := promlint.NewWithMetricFamilies(mustGather(t, reg))
	problems, err := linter.Lint()
	if err != nil {
		t.Fatalf("promlint: %v", err)
	}
	if len(problems) != 0 {
		t.Fatalf("promlint reported problems: %+v", problems)
	}

	const want = `
# HELP vinbero_bgp_bfd_failure_transitions_total Total BFD session failure transitions observed for a BGP peer.
# TYPE vinbero_bgp_bfd_failure_transitions_total counter
vinbero_bgp_bfd_failure_transitions_total{neighbor="2001:db8:2::2"} 2
vinbero_bgp_bfd_failure_transitions_total{neighbor="2001:db8:ff::9"} 5
# HELP vinbero_bgp_bfd_session_state_info Current BFD session state of a BGP peer.
# TYPE vinbero_bgp_bfd_session_state_info gauge
vinbero_bgp_bfd_session_state_info{neighbor="2001:db8:2::2",state="up"} 1
vinbero_bgp_bfd_session_state_info{neighbor="2001:db8:ff::9",state="down"} 1
# HELP vinbero_bgp_bfd_session_up Whether a BGP peer BFD session is in the up state (1 or 0).
# TYPE vinbero_bgp_bfd_session_up gauge
vinbero_bgp_bfd_session_up{local_address="2001:db8:2::1",multihop="false",neighbor="2001:db8:2::2"} 1
vinbero_bgp_bfd_session_up{local_address="2001:db8:ff::1",multihop="true",neighbor="2001:db8:ff::9"} 0
# HELP vinbero_bgp_evpn_irb_host_routes Number of active received EVPN Symmetric IRB host routes by IP address family.
# TYPE vinbero_bgp_evpn_irb_host_routes gauge
vinbero_bgp_evpn_irb_host_routes{family="ipv4"} 7
vinbero_bgp_evpn_irb_host_routes{family="ipv6"} 3
# HELP vinbero_bgp_evpn_irb_svi_neighbors Number of active permanent externally-learned SVI neighbour entries installed by the EVPN IRB applier.
# TYPE vinbero_bgp_evpn_irb_svi_neighbors gauge
vinbero_bgp_evpn_irb_svi_neighbors 6
# HELP vinbero_bgp_evpn_rt5_pending_gw_routes Number of unresolved EVPN Type 5 GW-IP overlay routes waiting for a matching Type 2 route.
# TYPE vinbero_bgp_evpn_rt5_pending_gw_routes gauge
vinbero_bgp_evpn_rt5_pending_gw_routes 1
# HELP vinbero_bgp_evpn_rt5_routes Number of active received EVPN Type 5 IP Prefix routes by IP address family.
# TYPE vinbero_bgp_evpn_rt5_routes gauge
vinbero_bgp_evpn_rt5_routes{family="ipv4"} 5
vinbero_bgp_evpn_rt5_routes{family="ipv6"} 2
# HELP vinbero_bgp_graceful_restart_active Whether Graceful Restart End-of-RIB synchronization is currently active (1 or 0).
# TYPE vinbero_bgp_graceful_restart_active gauge
vinbero_bgp_graceful_restart_active 1
# HELP vinbero_bgp_graceful_restart_phase_peers Number of tracked BGP peers in each Graceful Restart / LLGR synchronization phase per family.
# TYPE vinbero_bgp_graceful_restart_phase_peers gauge
vinbero_bgp_graceful_restart_phase_peers{family="evpn",phase="converged"} 1
vinbero_bgp_graceful_restart_phase_peers{family="evpn",phase="pending"} 2
vinbero_bgp_graceful_restart_phase_peers{family="vpnv4",phase="llgr_stale"} 1
vinbero_bgp_graceful_restart_phase_peers{family="vpnv6",phase="expired"} 1
# HELP vinbero_bgp_llgr_stale_paths Number of currently held RFC 9494 LLGR_STALE paths per BGP address family.
# TYPE vinbero_bgp_llgr_stale_paths gauge
vinbero_bgp_llgr_stale_paths{family="evpn"} 3
vinbero_bgp_llgr_stale_paths{family="ipv4_unicast"} 0
vinbero_bgp_llgr_stale_paths{family="ipv6_unicast"} 2
vinbero_bgp_llgr_stale_paths{family="mup"} 4
vinbero_bgp_llgr_stale_paths{family="sr_policy_ipv6"} 1
vinbero_bgp_llgr_stale_paths{family="vpnv4"} 2
vinbero_bgp_llgr_stale_paths{family="vpnv6"} 1
# HELP vinbero_bgp_peer_prefixes_accepted Number of prefixes currently accepted from a BGP peer per address family.
# TYPE vinbero_bgp_peer_prefixes_accepted gauge
vinbero_bgp_peer_prefixes_accepted{family="evpn",neighbor="2001:db8::2",peer_asn="65000"} 6
vinbero_bgp_peer_prefixes_accepted{family="ipv6_unicast",neighbor="eth1",peer_asn="65001"} 3
vinbero_bgp_peer_prefixes_accepted{family="vpnv4",neighbor="2001:db8::2",peer_asn="65000"} 8
# HELP vinbero_bgp_peer_prefixes_policy_rejected Number of received prefixes currently rejected by import policy per BGP peer and address family.
# TYPE vinbero_bgp_peer_prefixes_policy_rejected gauge
vinbero_bgp_peer_prefixes_policy_rejected{family="evpn",neighbor="2001:db8::2",peer_asn="65000"} 0
vinbero_bgp_peer_prefixes_policy_rejected{family="ipv6_unicast",neighbor="eth1",peer_asn="65001"} 0
vinbero_bgp_peer_prefixes_policy_rejected{family="vpnv4",neighbor="2001:db8::2",peer_asn="65000"} 2
# HELP vinbero_bgp_peer_prefixes_received Number of prefixes currently received from a BGP peer per address family.
# TYPE vinbero_bgp_peer_prefixes_received gauge
vinbero_bgp_peer_prefixes_received{family="evpn",neighbor="2001:db8::2",peer_asn="65000"} 4
vinbero_bgp_peer_prefixes_received{family="ipv6_unicast",neighbor="eth1",peer_asn="65001"} 3
vinbero_bgp_peer_prefixes_received{family="vpnv4",neighbor="2001:db8::2",peer_asn="65000"} 10
# HELP vinbero_scrape_success Whether scraping a Vinbero metrics subsystem succeeded (1 or 0).
# TYPE vinbero_scrape_success gauge
vinbero_scrape_success{subsystem="bgp_bfd"} 1
vinbero_scrape_success{subsystem="bgp_peer_prefixes"} 1
vinbero_scrape_success{subsystem="bgp_peers"} 1
vinbero_scrape_success{subsystem="bpf_maps"} 1
vinbero_scrape_success{subsystem="xdp_slot_stats"} 1
vinbero_scrape_success{subsystem="xdp_stats"} 1
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want),
		"vinbero_bgp_bfd_failure_transitions_total",
		"vinbero_bgp_bfd_session_state_info",
		"vinbero_bgp_bfd_session_up",
		"vinbero_bgp_evpn_irb_host_routes",
		"vinbero_bgp_evpn_irb_svi_neighbors",
		"vinbero_bgp_evpn_rt5_pending_gw_routes",
		"vinbero_bgp_evpn_rt5_routes",
		"vinbero_bgp_graceful_restart_active",
		"vinbero_bgp_graceful_restart_phase_peers",
		"vinbero_bgp_llgr_stale_paths",
		"vinbero_bgp_peer_prefixes_accepted",
		"vinbero_bgp_peer_prefixes_policy_rejected",
		"vinbero_bgp_peer_prefixes_received",
		"vinbero_scrape_success",
	); err != nil {
		t.Fatalf("CollectAndCompare mismatch:\n%v", err)
	}
}

func TestBGPHAMetrics_PartialErrorIsolation(t *testing.T) {
	c := NewCollector(Sources{
		BFDPeers:        fakeBFDPeers{err: errors.New("bfd backend down")},
		BGPPeerStatuses: fakePeerStatuses{err: errors.New("peer status timeout")},
		BGPApplier:      fakeApplierStats{EVPNRT5RoutesV4: 3, EVPNIRBSVINeighbors: 1},
		BGPRestart:      fakeRestartStats{Active: false},
	})

	const want = `
# HELP vinbero_bgp_evpn_irb_svi_neighbors Number of active permanent externally-learned SVI neighbour entries installed by the EVPN IRB applier.
# TYPE vinbero_bgp_evpn_irb_svi_neighbors gauge
vinbero_bgp_evpn_irb_svi_neighbors 1
# HELP vinbero_bgp_evpn_rt5_routes Number of active received EVPN Type 5 IP Prefix routes by IP address family.
# TYPE vinbero_bgp_evpn_rt5_routes gauge
vinbero_bgp_evpn_rt5_routes{family="ipv4"} 3
vinbero_bgp_evpn_rt5_routes{family="ipv6"} 0
# HELP vinbero_bgp_graceful_restart_active Whether Graceful Restart End-of-RIB synchronization is currently active (1 or 0).
# TYPE vinbero_bgp_graceful_restart_active gauge
vinbero_bgp_graceful_restart_active 0
# HELP vinbero_scrape_success Whether scraping a Vinbero metrics subsystem succeeded (1 or 0).
# TYPE vinbero_scrape_success gauge
vinbero_scrape_success{subsystem="bgp_bfd"} 0
vinbero_scrape_success{subsystem="bgp_peer_prefixes"} 0
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want),
		"vinbero_bgp_evpn_irb_svi_neighbors",
		"vinbero_bgp_evpn_rt5_routes",
		"vinbero_bgp_graceful_restart_active",
		"vinbero_scrape_success",
	); err != nil {
		t.Fatalf("CollectAndCompare mismatch:\n%v", err)
	}
}

func TestBGPHAMetrics_NeverLeaksAuthSecrets(t *testing.T) {
	const secretMarker = "SUPER-SECRET-MD5-PASSWORD-NEVER-EXPOSE"
	src := fullTestSourcesWithBGPHA()
	src.BGPPeerStatuses = fakePeerStatuses{
		statuses: []bgp.PeerStatus{
			{
				Neighbor:       "2001:db8:1::2",
				PeerASN:        65100,
				Description:    "rr-core",
				AuthMode:       auth.AuthModeMD5,
				AuthConfigured: true,
				TcpAoKeychain:  "kc-prod",
				FamilyCounts: []bgp.PeerFamilyCount{
					{Family: bgp.FamilyVPNv4, Received: 5, Accepted: 4},
				},
			},
		},
	}
	h, _ := NewHandler(src)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{secretMarker, "md5_password", "master_key", "kc-prod"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("GET /metrics must not expose %q", forbidden)
		}
	}
}
