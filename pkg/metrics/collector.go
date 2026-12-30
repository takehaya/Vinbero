package metrics

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/prober"
)

const scrapeTimeout = 2 * time.Second

// DataplaneSource reads XDP counters, slot counters, and BPF map occupancy.
type DataplaneSource interface {
	ReadStats() ([]bpf.AggregatedStats, error)
	ReadSlotStats(mapType string) ([]bpf.SlotStatsEntry, error)
	ReadMapUsage() ([]bpf.MapUsage, error)
}

// PluginNameSource resolves registered XDP plugin names per PROG_ARRAY slot.
type PluginNameSource interface {
	SnapshotNames(mapType string) map[uint32]string
}

// BGPPeerSource returns the current BGP neighbor session states.
type BGPPeerSource interface {
	Peers(ctx context.Context) ([]bgp.PeerState, error)
}

// L3ExportSource returns VRF and underlay auto-advertise route counts.
type L3ExportSource interface {
	ExportStats() ([]export.VRFExportSnapshot, export.UnderlayExportSnapshot)
}

// EVPNExportSource returns bridge-domain MAC/RT3 and ES RT4 export counts.
type EVPNExportSource interface {
	ExportStats() ([]export.BDExportSnapshot, int)
}

// ProberSource returns live ECMP path probe statuses.
type ProberSource interface {
	Status() []prober.PathStatus
}

// CplaneStatsSource returns control-plane plugin statistics snapshots.
type CplaneStatsSource interface {
	Stats() []cplane.PluginStats
}

// Sources bundles the optional read-only providers collected on each scrape.
type Sources struct {
	StatsEnabled bool
	Dataplane    DataplaneSource
	Plugins      PluginNameSource
	Imports      ImportSource
	BGPPeers     BGPPeerSource
	L3Export     L3ExportSource
	EVPNExport   EVPNExportSource
	Prober       ProberSource
	Cplane       CplaneStatsSource
}

// NewHandler builds an isolated Prometheus Registry containing Go runtime,
// process, and Vinbero collectors, and returns its HTTP handler for /metrics.
func NewHandler(src Sources) (http.Handler, *prometheus.Registry) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		NewCollector(src),
	)
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{MaxRequestsInFlight: 4}), reg
}

// Collector implements prometheus.Collector by snapshotting Vinbero's kernel
// maps and control-plane state on each scrape.
type Collector struct {
	bgp bgpDescriptors
	src Sources

	statsEnabled *prometheus.Desc
	xdpPackets   *prometheus.Desc
	xdpBytes     *prometheus.Desc
	slotPackets  *prometheus.Desc
	slotBytes    *prometheus.Desc
	mapEntries   *prometheus.Desc
	mapCapacity  *prometheus.Desc

	bgpEnabled          *prometheus.Desc
	bgpPeerEstablished  *prometheus.Desc
	bgpPeerState        *prometheus.Desc
	bgpExportPrefixes   *prometheus.Desc
	bgpExportAtLimit    *prometheus.Desc
	bgpUnderlayPrefixes *prometheus.Desc
	bgpUnderlayAtLimit  *prometheus.Desc
	evpnExportMACs      *prometheus.Desc
	evpnExportRT3       *prometheus.Desc
	evpnExportAtLimit   *prometheus.Desc
	evpnExportES        *prometheus.Desc
	evpnPendingRT4      *prometheus.Desc

	proberEnabled   *prometheus.Desc
	proberPathUp    *prometheus.Desc
	proberPathRTT   *prometheus.Desc
	proberPathMiss  *prometheus.Desc
	proberPathTrans *prometheus.Desc

	cplaneAlive       *prometheus.Desc
	cplaneHeadends    *prometheus.Desc
	cplaneRoutes      *prometheus.Desc
	cplaneLocalSIDs   *prometheus.Desc
	cplaneDropped     *prometheus.Desc
	cplaneQuarantined *prometheus.Desc
	cplaneRestarts    *prometheus.Desc
	cplaneMemBytes    *prometheus.Desc

	scrapeSuccess *prometheus.Desc
}

// NewCollector returns a Prometheus collector wired to src.
func NewCollector(src Sources) *Collector {
	return &Collector{
		bgp: newBGPDescriptors(),
		src: src,
		statsEnabled: prometheus.NewDesc(
			"vinbero_xdp_stats_enabled",
			"Whether XDP data-plane statistics collection (settings.enable_stats) is enabled (1 or 0).",
			nil, nil,
		),
		xdpPackets: prometheus.NewDesc(
			"vinbero_xdp_packets_total",
			"Total XDP/TC data-plane packets by counter name.",
			[]string{"counter"}, nil,
		),
		xdpBytes: prometheus.NewDesc(
			"vinbero_xdp_bytes_total",
			"Total XDP/TC data-plane bytes by counter name.",
			[]string{"counter"}, nil,
		),
		slotPackets: prometheus.NewDesc(
			"vinbero_xdp_slot_packets_total",
			"Total packets invoked per tail-call PROG_ARRAY slot.",
			[]string{"map_type", "slot", "name"}, nil,
		),
		slotBytes: prometheus.NewDesc(
			"vinbero_xdp_slot_bytes_total",
			"Total bytes invoked per tail-call PROG_ARRAY slot.",
			[]string{"map_type", "slot", "name"}, nil,
		),
		mapEntries: prometheus.NewDesc(
			"vinbero_bpf_map_entries",
			"Current number of live entries in a Vinbero control BPF map.",
			[]string{"map"}, nil,
		),
		mapCapacity: prometheus.NewDesc(
			"vinbero_bpf_map_max_entries",
			"Configured maximum capacity (max_entries) of a Vinbero control BPF map.",
			[]string{"map"}, nil,
		),
		bgpEnabled: prometheus.NewDesc(
			"vinbero_bgp_enabled",
			"Whether the in-process BGP speaker is enabled (1 or 0).",
			nil, nil,
		),
		bgpPeerEstablished: prometheus.NewDesc(
			"vinbero_bgp_peer_established",
			"Whether a BGP peer session is in the established state (1 or 0).",
			[]string{"neighbor", "peer_asn"}, nil,
		),
		bgpPeerState: prometheus.NewDesc(
			"vinbero_bgp_peer_state_info",
			"Current FSM state of a BGP peer session.",
			[]string{"neighbor", "peer_asn", "state"}, nil,
		),
		bgpExportPrefixes: prometheus.NewDesc(
			"vinbero_bgp_export_prefixes",
			"Number of VRF prefixes currently auto-advertised as VPNv4/VPNv6.",
			[]string{"vrf"}, nil,
		),
		bgpExportAtLimit: prometheus.NewDesc(
			"vinbero_bgp_export_limit_reached",
			"Whether a VRF auto-advertise exporter has hit its max_prefixes limit (1 or 0).",
			[]string{"vrf"}, nil,
		),
		bgpUnderlayPrefixes: prometheus.NewDesc(
			"vinbero_bgp_underlay_export_prefixes",
			"Number of main-table IPv6 underlay prefixes currently auto-advertised.",
			nil, nil,
		),
		bgpUnderlayAtLimit: prometheus.NewDesc(
			"vinbero_bgp_underlay_export_limit_reached",
			"Whether the IPv6 underlay auto-advertise exporter has hit its max_prefixes limit (1 or 0).",
			nil, nil,
		),
		evpnExportMACs: prometheus.NewDesc(
			"vinbero_bgp_evpn_export_macs",
			"Number of local MAC addresses currently auto-advertised as EVPN RT2 for a bridge domain.",
			[]string{"bd_id", "vrf"}, nil,
		),
		evpnExportRT3: prometheus.NewDesc(
			"vinbero_bgp_evpn_export_rt3_advertised",
			"Whether EVPN RT3 (Inclusive Multicast) is currently advertised for a bridge domain (1 or 0).",
			[]string{"bd_id", "vrf"}, nil,
		),
		evpnExportAtLimit: prometheus.NewDesc(
			"vinbero_bgp_evpn_export_limit_reached",
			"Whether an EVPN bridge-domain exporter has hit its max_prefixes limit (1 or 0).",
			[]string{"bd_id", "vrf"}, nil,
		),
		evpnExportES: prometheus.NewDesc(
			"vinbero_bgp_evpn_export_ethernet_segments",
			"Number of local Ethernet Segments currently auto-advertised as EVPN RT4.",
			nil, nil,
		),
		evpnPendingRT4: prometheus.NewDesc(
			"vinbero_bgp_evpn_export_rt4_pending_withdrawals",
			"Number of EVPN RT4 withdrawals waiting for a retry.",
			nil, nil,
		),
		proberEnabled: prometheus.NewDesc(
			"vinbero_prober_enabled",
			"Whether the active SRv6 ECMP path prober is enabled (1 or 0).",
			nil, nil,
		),
		proberPathUp: prometheus.NewDesc(
			"vinbero_prober_path_up",
			"Liveness of a probed ECMP path (1 = up, 0 = down).",
			[]string{"group_id", "path_index", "dst"}, nil,
		),
		proberPathRTT: prometheus.NewDesc(
			"vinbero_prober_path_rtt_seconds",
			"Most recent probe round-trip time for an ECMP path in seconds.",
			[]string{"group_id", "path_index", "dst"}, nil,
		),
		proberPathMiss: prometheus.NewDesc(
			"vinbero_prober_path_miss_streak",
			"Consecutive missed probe replies for an ECMP path.",
			[]string{"group_id", "path_index", "dst"}, nil,
		),
		proberPathTrans: prometheus.NewDesc(
			"vinbero_prober_path_transitions_total",
			"Total up/down liveness state transitions observed for an ECMP path.",
			[]string{"group_id", "path_index", "dst"}, nil,
		),
		cplaneAlive: prometheus.NewDesc(
			"vinbero_cplane_plugin_alive",
			"Whether a registered control-plane plugin is alive (1) or dead (0).",
			[]string{"name", "backend"}, nil,
		),
		cplaneHeadends: prometheus.NewDesc(
			"vinbero_cplane_plugin_headend_entries",
			"Number of headend forwarding entries currently held by a control-plane plugin.",
			[]string{"name", "backend"}, nil,
		),
		cplaneRoutes: prometheus.NewDesc(
			"vinbero_cplane_plugin_advertised_routes",
			"Number of BGP routes currently originated by a control-plane plugin.",
			[]string{"name", "backend"}, nil,
		),
		cplaneLocalSIDs: prometheus.NewDesc(
			"vinbero_cplane_plugin_local_sids",
			"Number of local SIDs currently held by a control-plane plugin.",
			[]string{"name", "backend"}, nil,
		),
		cplaneDropped: prometheus.NewDesc(
			"vinbero_cplane_plugin_dropped_events_total",
			"Total event batches dropped because a control-plane plugin could not keep up.",
			[]string{"name", "backend"}, nil,
		),
		cplaneQuarantined: prometheus.NewDesc(
			"vinbero_cplane_plugin_quarantined_events_total",
			"Total events quarantined by a control-plane plugin.",
			[]string{"name", "backend"}, nil,
		),
		cplaneRestarts: prometheus.NewDesc(
			"vinbero_cplane_plugin_restarts",
			"Consecutive instance restarts of a control-plane plugin since last healthy delivery.",
			[]string{"name", "backend"}, nil,
		),
		cplaneMemBytes: prometheus.NewDesc(
			"vinbero_cplane_plugin_memory_bytes",
			"Current linear memory size in bytes for a WASM control-plane plugin.",
			[]string{"name", "backend"}, nil,
		),
		scrapeSuccess: prometheus.NewDesc(
			"vinbero_scrape_success",
			"Whether scraping a Vinbero metrics subsystem succeeded (1 or 0).",
			[]string{"subsystem"}, nil,
		),
	}
}

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	descs := []*prometheus.Desc{
		c.statsEnabled, c.xdpPackets, c.xdpBytes, c.slotPackets, c.slotBytes,
		c.mapEntries, c.mapCapacity,
		c.bgp.bfdUp, c.bgp.bfdState, c.bgp.received, c.bgp.grActive, c.bgp.grPhase,
		c.bgp.stale, c.bgp.rt5, c.bgp.waiting, c.bgp.hosts, c.bgp.neighbors,
		c.bgpEnabled, c.bgpPeerEstablished, c.bgpPeerState,
		c.bgpExportPrefixes, c.bgpExportAtLimit, c.bgpUnderlayPrefixes, c.bgpUnderlayAtLimit,
		c.evpnExportMACs, c.evpnExportRT3, c.evpnExportAtLimit, c.evpnExportES, c.evpnPendingRT4,
		c.proberEnabled, c.proberPathUp, c.proberPathRTT, c.proberPathMiss, c.proberPathTrans,
		c.cplaneAlive, c.cplaneHeadends, c.cplaneRoutes, c.cplaneLocalSIDs,
		c.cplaneDropped, c.cplaneQuarantined, c.cplaneRestarts, c.cplaneMemBytes,
		c.scrapeSuccess,
	}
	for _, d := range descs {
		ch <- d
	}
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(c.statsEnabled, prometheus.GaugeValue, boolFloat(c.src.StatsEnabled))
	c.collectDataplane(ch)
	c.collectBGP(ch)
	c.collectProber(ch)
	c.collectCplane(ch)
}

func (c *Collector) collectDataplane(ch chan<- prometheus.Metric) {
	if c.src.Dataplane == nil {
		return
	}
	c.collectXDPStats(ch)
	c.collectSlotStats(ch)
	c.collectMapUsage(ch)
}

func (c *Collector) collectXDPStats(ch chan<- prometheus.Metric) {
	stats, err := c.src.Dataplane.ReadStats()
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 0, "xdp_stats")
		return
	}
	ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 1, "xdp_stats")
	for _, st := range stats {
		name := strings.ToLower(st.Name)
		ch <- prometheus.MustNewConstMetric(c.xdpPackets, prometheus.CounterValue, float64(st.Packets), name)
		ch <- prometheus.MustNewConstMetric(c.xdpBytes, prometheus.CounterValue, float64(st.Bytes), name)
	}
}

func (c *Collector) collectSlotStats(ch chan<- prometheus.Metric) {
	ok := 1.0
	for _, mapType := range bpf.SlotStatsMapTypes {
		entries, err := c.src.Dataplane.ReadSlotStats(mapType)
		if err != nil {
			ok = 0
			continue
		}
		var names map[uint32]string
		if c.src.Plugins != nil {
			names = c.src.Plugins.SnapshotNames(mapType)
		}
		for _, st := range entries {
			label := resolveSlotLabel(mapType, st.Slot, names)
			if st.Packets == 0 && label == "" {
				continue
			}
			slotStr := strconv.FormatUint(uint64(st.Slot), 10)
			ch <- prometheus.MustNewConstMetric(c.slotPackets, prometheus.CounterValue, float64(st.Packets), mapType, slotStr, label)
			ch <- prometheus.MustNewConstMetric(c.slotBytes, prometheus.CounterValue, float64(st.Bytes), mapType, slotStr, label)
		}
	}
	ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, ok, "xdp_slot_stats")
}

func (c *Collector) collectMapUsage(ch chan<- prometheus.Metric) {
	usages, err := c.src.Dataplane.ReadMapUsage()
	ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, boolFloat(err == nil), "bpf_maps")
	for _, u := range usages {
		ch <- prometheus.MustNewConstMetric(c.mapEntries, prometheus.GaugeValue, float64(u.Entries), u.Name)
		ch <- prometheus.MustNewConstMetric(c.mapCapacity, prometheus.GaugeValue, float64(u.MaxEntries), u.Name)
	}
}

func (c *Collector) collectBGP(ch chan<- prometheus.Metric) {
	enabled := c.src.BGPPeers != nil
	ch <- prometheus.MustNewConstMetric(c.bgpEnabled, prometheus.GaugeValue, boolFloat(enabled))
	if enabled {
		ctx, cancel := context.WithTimeout(context.Background(), scrapeTimeout)
		peers, err := c.src.BGPPeers.Peers(ctx)
		cancel()
		if err != nil {
			ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 0, "bgp_peers")
		} else {
			ch <- prometheus.MustNewConstMetric(c.scrapeSuccess, prometheus.GaugeValue, 1, "bgp_peers")
			for _, p := range peers {
				asn := strconv.FormatUint(uint64(p.PeerASN), 10)
				c.bgp.collectPeer(ch, p, asn)
				state := strings.ToLower(p.SessionState)
				ch <- prometheus.MustNewConstMetric(c.bgpPeerEstablished, prometheus.GaugeValue, boolFloat(state == "established"), p.Neighbor, asn)
				ch <- prometheus.MustNewConstMetric(c.bgpPeerState, prometheus.GaugeValue, 1, p.Neighbor, asn, state)
			}
		}
	}
	if c.src.Imports != nil {
		c.bgp.collectImports(ch, c.src.Imports.ImportStats())
	}
	c.collectBGPExports(ch)
}

func (c *Collector) collectBGPExports(ch chan<- prometheus.Metric) {
	if c.src.L3Export != nil {
		vrfs, ul := c.src.L3Export.ExportStats()
		for _, v := range vrfs {
			ch <- prometheus.MustNewConstMetric(c.bgpExportPrefixes, prometheus.GaugeValue, float64(v.Prefixes), v.VRFName)
			ch <- prometheus.MustNewConstMetric(c.bgpExportAtLimit, prometheus.GaugeValue, boolFloat(v.AtLimit), v.VRFName)
		}
		if ul.Enabled {
			ch <- prometheus.MustNewConstMetric(c.bgpUnderlayPrefixes, prometheus.GaugeValue, float64(ul.Prefixes))
			ch <- prometheus.MustNewConstMetric(c.bgpUnderlayAtLimit, prometheus.GaugeValue, boolFloat(ul.AtLimit))
		}
	}
	if c.src.EVPNExport != nil {
		bds, esCount := c.src.EVPNExport.ExportStats()
		for _, bd := range bds {
			bdStr := strconv.FormatUint(uint64(bd.BdID), 10)
			ch <- prometheus.MustNewConstMetric(c.evpnExportMACs, prometheus.GaugeValue, float64(bd.MACs), bdStr, bd.VRFName)
			ch <- prometheus.MustNewConstMetric(c.evpnExportRT3, prometheus.GaugeValue, boolFloat(bd.RT3Advertised), bdStr, bd.VRFName)
			ch <- prometheus.MustNewConstMetric(c.evpnExportAtLimit, prometheus.GaugeValue, boolFloat(bd.AtLimit), bdStr, bd.VRFName)
		}
		ch <- prometheus.MustNewConstMetric(c.evpnExportES, prometheus.GaugeValue, float64(esCount))
		if src, ok := c.src.EVPNExport.(interface{ PendingRT4Withdrawals() int }); ok {
			ch <- prometheus.MustNewConstMetric(c.evpnPendingRT4, prometheus.GaugeValue, float64(src.PendingRT4Withdrawals()))
		}
	}
}

func (c *Collector) collectProber(ch chan<- prometheus.Metric) {
	enabled := c.src.Prober != nil
	ch <- prometheus.MustNewConstMetric(c.proberEnabled, prometheus.GaugeValue, boolFloat(enabled))
	if !enabled {
		return
	}
	for _, p := range c.src.Prober.Status() {
		gid := strconv.FormatUint(uint64(p.GroupID), 10)
		pidx := strconv.FormatUint(uint64(p.PathIndex), 10)
		dst := ""
		if p.Dst.IsValid() {
			dst = p.Dst.String()
		}
		ch <- prometheus.MustNewConstMetric(c.proberPathUp, prometheus.GaugeValue, boolFloat(p.Up), gid, pidx, dst)
		if p.Probeable && !p.LastReply.IsZero() {
			ch <- prometheus.MustNewConstMetric(c.proberPathRTT, prometheus.GaugeValue, p.RTT.Seconds(), gid, pidx, dst)
		}
		ch <- prometheus.MustNewConstMetric(c.proberPathMiss, prometheus.GaugeValue, float64(p.MissStreak), gid, pidx, dst)
		ch <- prometheus.MustNewConstMetric(c.proberPathTrans, prometheus.CounterValue, float64(p.Transitions), gid, pidx, dst)
	}
}

func (c *Collector) collectCplane(ch chan<- prometheus.Metric) {
	if c.src.Cplane == nil {
		return
	}
	const wasmPageBytes = 65536
	for _, st := range c.src.Cplane.Stats() {
		ch <- prometheus.MustNewConstMetric(c.cplaneAlive, prometheus.GaugeValue, boolFloat(!st.Dead), st.Name, st.Backend)
		ch <- prometheus.MustNewConstMetric(c.cplaneHeadends, prometheus.GaugeValue, float64(st.HeadendEntries), st.Name, st.Backend)
		ch <- prometheus.MustNewConstMetric(c.cplaneRoutes, prometheus.GaugeValue, float64(st.AdvertisedRoutes), st.Name, st.Backend)
		ch <- prometheus.MustNewConstMetric(c.cplaneLocalSIDs, prometheus.GaugeValue, float64(st.LocalSIDs), st.Name, st.Backend)
		ch <- prometheus.MustNewConstMetric(c.cplaneDropped, prometheus.CounterValue, float64(st.DroppedEvents), st.Name, st.Backend)
		ch <- prometheus.MustNewConstMetric(c.cplaneQuarantined, prometheus.CounterValue, float64(st.Quarantined), st.Name, st.Backend)
		ch <- prometheus.MustNewConstMetric(c.cplaneRestarts, prometheus.GaugeValue, float64(st.Restarts), st.Name, st.Backend)
		ch <- prometheus.MustNewConstMetric(c.cplaneMemBytes, prometheus.GaugeValue, float64(uint64(st.MemoryPages)*wasmPageBytes), st.Name, st.Backend)
	}
}

func resolveSlotLabel(mapType string, slot uint32, plugins map[uint32]string) string {
	if name, ok := plugins[slot]; ok {
		return "plugin:" + name
	}
	switch mapType {
	case bpf.MapTypeEndpoint:
		return bpf.FormatEndpointBuiltinName(slot)
	case bpf.MapTypeHeadendV4, bpf.MapTypeHeadendV6, bpf.MapTypeHeadendL2:
		return bpf.FormatHeadendBuiltinName(slot)
	case bpf.MapTypeServiceReturn:
		return bpf.FormatServiceReturnName(slot)
	}
	return ""
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
