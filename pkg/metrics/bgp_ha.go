package metrics

import (
	"context"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
)

// BFDPeerSource returns live BFD session snapshots for BGP peers.
type BFDPeerSource interface {
	ListBfdPeers(ctx context.Context) ([]bgp.BfdPeerState, error)
}

// BGPPeerStatusSource returns per-peer operational status snapshots including
// per-family prefix counters (without walking Adj-RIB-Out for advertised
// counts or blocking on synchronous Adj-RIB-In policy evaluation).
// Implementations must never include raw auth secrets in returned PeerStatus
// values.
type BGPPeerStatusSource interface {
	PeerPrefixStatuses(ctx context.Context) ([]bgp.PeerStatus, error)
}

// BGPApplierMetricsSource returns a lock-safe read-only snapshot of BGP route
// applier LLGR, EVPN RT5, and EVPN IRB counters.
type BGPApplierMetricsSource interface {
	StatsSnapshot() apply.ApplierStats
}

// BGPRestartMetricsSource returns a lock-safe read-only snapshot of Graceful
// Restart / LLGR synchronization state.
type BGPRestartMetricsSource interface {
	RestartMetricsSnapshot() apply.RestartStats
}

type bgpHADescs struct {
	bfdSessionUp         *prometheus.Desc
	bfdSessionStateInfo  *prometheus.Desc
	bfdFailureTransTotal *prometheus.Desc

	peerPrefixesReceived *prometheus.Desc
	peerPrefixesAccepted *prometheus.Desc
	peerPrefixesRejected *prometheus.Desc

	llgrStalePaths    *prometheus.Desc
	evpnRT5Routes     *prometheus.Desc
	evpnRT5PendingGW  *prometheus.Desc
	evpnIRBHostRoutes *prometheus.Desc
	evpnIRBSVINeighs  *prometheus.Desc

	grActive     *prometheus.Desc
	grPhasePeers *prometheus.Desc
}

func newBGPHADescs() bgpHADescs {
	return bgpHADescs{
		bfdSessionUp: prometheus.NewDesc(
			"vinbero_bgp_bfd_session_up",
			"Whether a BGP peer BFD session is in the up state (1 or 0).",
			[]string{"neighbor", "local_address", "multihop"}, nil,
		),
		bfdSessionStateInfo: prometheus.NewDesc(
			"vinbero_bgp_bfd_session_state_info",
			"Current BFD session state of a BGP peer.",
			[]string{"neighbor", "state"}, nil,
		),
		bfdFailureTransTotal: prometheus.NewDesc(
			"vinbero_bgp_bfd_failure_transitions_total",
			"Total BFD session failure transitions observed for a BGP peer.",
			[]string{"neighbor"}, nil,
		),
		peerPrefixesReceived: prometheus.NewDesc(
			"vinbero_bgp_peer_prefixes_received",
			"Number of prefixes currently received from a BGP peer per address family.",
			[]string{"neighbor", "peer_asn", "family"}, nil,
		),
		peerPrefixesAccepted: prometheus.NewDesc(
			"vinbero_bgp_peer_prefixes_accepted",
			"Number of prefixes currently accepted from a BGP peer per address family.",
			[]string{"neighbor", "peer_asn", "family"}, nil,
		),
		peerPrefixesRejected: prometheus.NewDesc(
			"vinbero_bgp_peer_prefixes_policy_rejected",
			"Number of received prefixes currently rejected by import policy per BGP peer and address family.",
			[]string{"neighbor", "peer_asn", "family"}, nil,
		),
		llgrStalePaths: prometheus.NewDesc(
			"vinbero_bgp_llgr_stale_paths",
			"Number of currently held RFC 9494 LLGR_STALE paths per BGP address family.",
			[]string{"family"}, nil,
		),
		evpnRT5Routes: prometheus.NewDesc(
			"vinbero_bgp_evpn_rt5_routes",
			"Number of active received EVPN Type 5 IP Prefix routes by IP address family.",
			[]string{"family"}, nil,
		),
		evpnRT5PendingGW: prometheus.NewDesc(
			"vinbero_bgp_evpn_rt5_pending_gw_routes",
			"Number of unresolved EVPN Type 5 GW-IP overlay routes waiting for a matching Type 2 route.",
			nil, nil,
		),
		evpnIRBHostRoutes: prometheus.NewDesc(
			"vinbero_bgp_evpn_irb_host_routes",
			"Number of active received EVPN Symmetric IRB host routes by IP address family.",
			[]string{"family"}, nil,
		),
		evpnIRBSVINeighs: prometheus.NewDesc(
			"vinbero_bgp_evpn_irb_svi_neighbors",
			"Number of active permanent externally-learned SVI neighbour entries installed by the EVPN IRB applier.",
			nil, nil,
		),
		grActive: prometheus.NewDesc(
			"vinbero_bgp_graceful_restart_active",
			"Whether Graceful Restart End-of-RIB synchronization is currently active (1 or 0).",
			nil, nil,
		),
		grPhasePeers: prometheus.NewDesc(
			"vinbero_bgp_graceful_restart_phase_peers",
			"Number of tracked BGP peers in each Graceful Restart / LLGR synchronization phase per family.",
			[]string{"family", "phase"}, nil,
		),
	}
}

func (d *bgpHADescs) describe(ch chan<- *prometheus.Desc) {
	descs := []*prometheus.Desc{
		d.bfdSessionUp, d.bfdSessionStateInfo, d.bfdFailureTransTotal,
		d.peerPrefixesReceived, d.peerPrefixesAccepted, d.peerPrefixesRejected,
		d.llgrStalePaths, d.evpnRT5Routes, d.evpnRT5PendingGW,
		d.evpnIRBHostRoutes, d.evpnIRBSVINeighs,
		d.grActive, d.grPhasePeers,
	}
	for _, desc := range descs {
		ch <- desc
	}
}

func (c *Collector) collectBGPHA(ch chan<- prometheus.Metric) {
	c.collectBGPBFD(ch)
	c.collectBGPPeerPrefixes(ch)
	c.collectBGPApplierStats(ch)
	c.collectBGPRestartStats(ch)
}

func (c *Collector) collectBGPBFD(ch chan<- prometheus.Metric) {
	if c.src.BFDPeers == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), scrapeTimeout)
	peers, err := c.src.BFDPeers.ListBfdPeers(ctx)
	cancel()
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 0, "bgp_bfd")
		return
	}
	ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 1, "bgp_bfd")
	seen := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		if _, dup := seen[p.Neighbor]; dup {
			continue
		}
		seen[p.Neighbor] = struct{}{}
		state := strings.ToLower(p.SessionState)
		multihop := strconv.FormatBool(p.Multihop)
		ch <- prometheus.MustNewConstMetric(c.bgpHA.bfdSessionUp, prometheus.GaugeValue, boolFloat(state == "up"), p.Neighbor, p.LocalAddress, multihop)
		ch <- prometheus.MustNewConstMetric(c.bgpHA.bfdSessionStateInfo, prometheus.GaugeValue, 1, p.Neighbor, state)
		ch <- prometheus.MustNewConstMetric(c.bgpHA.bfdFailureTransTotal, prometheus.CounterValue, float64(p.FailureTransitions), p.Neighbor)
	}
}

func (c *Collector) collectBGPPeerPrefixes(ch chan<- prometheus.Metric) {
	if c.src.BGPPeerStatuses == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), scrapeTimeout)
	statuses, err := c.src.BGPPeerStatuses.PeerPrefixStatuses(ctx)
	cancel()
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 0, "bgp_peer_prefixes")
		return
	}
	ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 1, "bgp_peer_prefixes")
	type key struct {
		neighbor string
		asn      string
		family   string
	}
	seen := make(map[key]struct{}, len(statuses)*2)
	for _, p := range statuses {
		neighbor := p.Neighbor
		if neighbor == "" {
			neighbor = p.NeighborInterface
		}
		asn := strconv.FormatUint(uint64(p.PeerASN), 10)
		for _, fc := range p.FamilyCounts {
			fam := string(fc.Family)
			k := key{neighbor: neighbor, asn: asn, family: fam}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			var rejected uint64
			if fc.Received > fc.Accepted {
				rejected = fc.Received - fc.Accepted
			}
			ch <- prometheus.MustNewConstMetric(c.bgpHA.peerPrefixesReceived, prometheus.GaugeValue, float64(fc.Received), neighbor, asn, fam)
			ch <- prometheus.MustNewConstMetric(c.bgpHA.peerPrefixesAccepted, prometheus.GaugeValue, float64(fc.Accepted), neighbor, asn, fam)
			ch <- prometheus.MustNewConstMetric(c.bgpHA.peerPrefixesRejected, prometheus.GaugeValue, float64(rejected), neighbor, asn, fam)
		}
	}
}

func (c *Collector) collectBGPApplierStats(ch chan<- prometheus.Metric) {
	if c.src.BGPApplier == nil {
		return
	}
	st := c.src.BGPApplier.StatsSnapshot()
	staleByFamily := [7]struct {
		family string
		count  int
	}{
		{"vpnv4", st.LLGRStaleVPNv4},
		{"vpnv6", st.LLGRStaleVPNv6},
		{"evpn", st.LLGRStaleEVPN},
		{"sr_policy_ipv6", st.LLGRStaleSRPolicyIPv6},
		{"mup", st.LLGRStaleMUP},
		{"ipv4_unicast", st.LLGRStaleIPv4Unicast},
		{"ipv6_unicast", st.LLGRStaleIPv6Unicast},
	}
	for _, entry := range staleByFamily {
		ch <- prometheus.MustNewConstMetric(c.bgpHA.llgrStalePaths, prometheus.GaugeValue, float64(entry.count), entry.family)
	}
	ch <- prometheus.MustNewConstMetric(c.bgpHA.evpnRT5Routes, prometheus.GaugeValue, float64(st.EVPNRT5RoutesV4), "ipv4")
	ch <- prometheus.MustNewConstMetric(c.bgpHA.evpnRT5Routes, prometheus.GaugeValue, float64(st.EVPNRT5RoutesV6), "ipv6")
	ch <- prometheus.MustNewConstMetric(c.bgpHA.evpnRT5PendingGW, prometheus.GaugeValue, float64(st.EVPNRT5PendingGWRoutes))
	ch <- prometheus.MustNewConstMetric(c.bgpHA.evpnIRBHostRoutes, prometheus.GaugeValue, float64(st.EVPNIRBHostRoutesV4), "ipv4")
	ch <- prometheus.MustNewConstMetric(c.bgpHA.evpnIRBHostRoutes, prometheus.GaugeValue, float64(st.EVPNIRBHostRoutesV6), "ipv6")
	ch <- prometheus.MustNewConstMetric(c.bgpHA.evpnIRBSVINeighs, prometheus.GaugeValue, float64(st.EVPNIRBSVINeighbors))
}

func (c *Collector) collectBGPRestartStats(ch chan<- prometheus.Metric) {
	if c.src.BGPRestart == nil {
		return
	}
	st := c.src.BGPRestart.RestartMetricsSnapshot()
	ch <- prometheus.MustNewConstMetric(c.bgpHA.grActive, prometheus.GaugeValue, boolFloat(st.Active))
	for _, p := range st.Phases {
		ch <- prometheus.MustNewConstMetric(c.bgpHA.grPhasePeers, prometheus.GaugeValue, float64(p.Count), string(p.Family), p.Phase.String())
	}
}
