package metrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
)

type ImportSource interface {
	ImportStats() apply.ImportStats
}

type bgpDescriptors struct {
	bfdUp, bfdState, bfdFailures          *prometheus.Desc
	received, grActive, grPhase           *prometheus.Desc
	stale, rt5, waiting, hosts, neighbors *prometheus.Desc
}

func newBGPDescriptors() bgpDescriptors {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("vinbero_bgp_"+name, help, labels, nil)
	}
	return bgpDescriptors{
		bfdUp:       desc("bfd_session_up", "Whether the BFD session is up (1 or 0).", "neighbor"),
		bfdState:    desc("bfd_session_state_info", "Current local BFD session state.", "neighbor", "state"),
		bfdFailures: desc("bfd_failure_transitions_total", "Total failure transitions of the BFD session.", "neighbor"),
		received:    desc("peer_received_paths", "Adj-RIB-In paths received from an established peer, before import policy.", "neighbor", "peer_asn", "family"),
		grActive:    desc("gr_active", "Whether the helper is retaining stale paths for a peer family (1 or 0).", "neighbor", "peer_asn", "family"),
		grPhase:     desc("gr_phase_info", "Current graceful restart helper phase.", "neighbor", "peer_asn", "family", "phase"),
		stale:       desc("llgr_stale_vpn_paths", "LLGR-stale paths held in VPN destinations, counted per importing VRF.", "family"),
		rt5:         desc("evpn_rt5_paths", "EVPN Type 5 paths held in VPN destinations, counted per importing VRF."),
		waiting:     desc("evpn_rt5_pending_gateway_paths", "EVPN Type 5 paths waiting for gateway resolution in every importing VRF."),
		hosts:       desc("evpn_irb_host_paths", "EVPN Type 2 IRB host paths held in VPN destinations, counted per importing VRF."),
		neighbors:   desc("evpn_irb_svi_neighbors", "SVI neighbours recorded as installed by the EVPN applier."),
	}
}

func (d bgpDescriptors) collectPeer(ch chan<- prometheus.Metric, p bgp.PeerState, asn string) {
	if b := p.Bfd; b != nil {
		ch <- prometheus.MustNewConstMetric(d.bfdUp, prometheus.GaugeValue, boolFloat(b.SessionState == "up"), p.Neighbor)
		ch <- prometheus.MustNewConstMetric(d.bfdState, prometheus.GaugeValue, 1, p.Neighbor, b.SessionState)
		ch <- prometheus.MustNewConstMetric(d.bfdFailures, prometheus.CounterValue, float64(b.FailureTransitions), p.Neighbor)
	}
	for _, f := range p.Families {
		family := string(f.Family)
		ch <- prometheus.MustNewConstMetric(d.received, prometheus.GaugeValue, float64(f.Received), p.Neighbor, asn, family)
		ch <- prometheus.MustNewConstMetric(d.grActive, prometheus.GaugeValue, boolFloat(f.RestartPhase != "idle"), p.Neighbor, asn, family)
		ch <- prometheus.MustNewConstMetric(d.grPhase, prometheus.GaugeValue, 1, p.Neighbor, asn, family, f.RestartPhase)
	}
}

func (d bgpDescriptors) collectImports(ch chan<- prometheus.Metric, s apply.ImportStats) {
	gauge := func(desc *prometheus.Desc, n int, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, float64(n), labels...)
	}
	gauge(d.stale, s.StaleVPNv4, string(bgp.FamilyVPNv4))
	gauge(d.stale, s.StaleVPNv6, string(bgp.FamilyVPNv6))
	gauge(d.stale, s.StaleEVPN, string(bgp.FamilyEVPN))
	gauge(d.rt5, s.RT5)
	gauge(d.waiting, s.WaitingRT5)
	gauge(d.hosts, s.IRBHosts)
	gauge(d.neighbors, s.SVINeighbors)
}
