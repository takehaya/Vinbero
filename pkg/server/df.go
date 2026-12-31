package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/evpn"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

type dfController interface {
	ReplacedDF([bpf.ESILen]byte) [16]byte
	DFOrigins([bpf.ESILen]byte, *bpf.EsiEntry) ([]netip.Addr, bool, string)
}

var errManualDF = errors.New("--df-pe, df-set and df-clear are unavailable in rfc7432 mode")

// configureDF resolves an omitted field before checking overrides, under opMu.
func (s *EthernetSegmentServer) configureDF(esi [bpf.ESILen]byte, req *v1.EthernetSegment, entry *bpf.EsiEntry) error {
	prev, err := s.getEsi(esi)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	if req.AutoEsiRoutes == nil && prev != nil && prev.AutoESIRoutes() {
		on := true
		req.AutoEsiRoutes = &on
	}
	if req.DfLinkTracking == nil {
		policy := "auto"
		if s.segments != nil {
			_, policy = s.segments.ExportSettings(esi)
		}
		req.DfLinkTracking = &policy
	}
	if err := evpn.ValidateDFLinkTracking(req.GetDfLinkTracking(), req.GetAutoEsiRoutes()); err != nil {
		return err
	}
	if req.GetAutoEsiRoutes() {
		if s.evpn == nil {
			return errors.New("auto_esi_routes requires EVPN auto-advertise")
		}
		if err := vinbero.ValidateAutoESI(esi, req.LocalAttached, req.RedundancyMode, req.Rd); err != nil {
			return err
		}
		if err := s.evpn.CheckAutoESI(esi, req.Rd); err != nil {
			return err
		}
		entry.SetAutoESIRoutes(true)
	}
	wasRFC := prev != nil && prev.DfMode == bpf.DFRFC7432
	switch req.DfElection {
	case v1.DfElection_DF_ELECTION_UNSPECIFIED:
		if !wasRFC {
			return nil
		}
	case v1.DfElection_DF_ELECTION_LEGACY:
		return nil
	case v1.DfElection_DF_ELECTION_RFC7432:
	default:
		return fmt.Errorf("unknown --df-election %d", req.DfElection)
	}
	if req.DfPeSrcAddr != "" {
		return errManualDF
	}
	if entry.IsLocalAttached() && (req.Rd == "" || s.evpn == nil || s.df == nil) {
		return errors.New("--df-election rfc7432 requires BGP, EVPN auto-advertise and --rd on an attached segment")
	}
	if s.mapOps != nil {
		if err := s.mapOps.CheckSegmentDF(esi); err != nil {
			return err
		}
	}
	if !wasRFC {
		s.logger.Warn("switching to rfc7432, mixed DF rules can duplicate or suppress BUM until all PEs agree", zap.String("esi", req.Esi))
	}
	entry.DfMode = bpf.DFRFC7432
	return nil
}

func (s *EthernetSegmentServer) describeDF(esi [bpf.ESILen]byte, e *bpf.EsiEntry, out *v1.EthernetSegment, status export.DFLinkStatus) {
	out.DfElection = v1.DfElection_DF_ELECTION_RFC7432
	if !e.IsLocalAttached() {
		return
	}
	out.DfCount, out.DfRank, out.DfReady = uint32(e.DfCount), uint32(e.DfRank), e.DfReady == 1
	if s.df != nil {
		origins, held, reason := s.df.DFOrigins(esi, e)
		// A failed withdrawal leaves a path at the speaker. It does not
		// make a replacement address on the segment a candidate.
		if status.Advertised && !status.Origin.IsValid() && !out.DfReady {
			reason = "RT4 withdrawal pending"
		}
		out.DfHeld, out.DfNotReadyReason = held, reason
		for _, addr := range origins {
			if addr != status.Origin && addr == netip.AddrFrom16(e.LocalPeSrcAddr) {
				continue
			}
			out.Origins = append(out.Origins, addr.String())
		}
	}
}

func (s *EthernetSegmentServer) describeLegacyDF(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, out *v1.EthernetSegment) {
	if s.df == nil || !entry.IsLocalAttached() || entry.DfPeSrcAddr == ([16]byte{}) {
		return
	}
	if op := s.df.ReplacedDF(esi); op != ([16]byte{}) {
		out.ReplacedDfPeSrcAddr = bpf.FormatIPv6(op)
	}
}

func describeDomains(out *v1.EthernetSegment, domains []bpf.DomainDF) {
	for _, d := range domains {
		out.DomainDfs = append(out.DomainDfs, &v1.DomainDf{BdId: uint32(d.BD), DfId: d.ID, ExplicitId: d.Explicit, LocalDf: d.LocalDF, FallbackEsi: bpf.FormatESI(d.Fallback)})
	}
}

// Without an exporter there is no circuit sink. Share a lazy snapshot
// across all entries in a list or create request, including a failed read.
type offlineLinks struct {
	counts map[[bpf.ESILen]byte]export.DFLinkStatus
	err    error
}

// Use the same IFF_RUNNING flag as the watcher.
func (s *EthernetSegmentServer) offlineLinkCounts() (map[[bpf.ESILen]byte]export.DFLinkStatus, error) {
	circuits, err := s.mapOps.ListHeadendL2()
	if err != nil {
		return nil, err
	}
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	up := make(map[uint32]bool, len(links))
	for _, link := range links {
		up[uint32(link.Index)] = link.Flags&net.FlagRunning != 0
	}
	counts := make(map[[bpf.ESILen]byte]export.DFLinkStatus)
	for key, entry := range circuits {
		if entry.BdId == 0 {
			continue
		}
		id, err := s.mapOps.GetHeadendL2Esi(key.Ifindex, key.VlanId)
		if err != nil {
			return nil, err
		}
		if id == ([bpf.ESILen]byte{}) {
			continue
		}
		count := counts[id]
		count.Total++
		if up[key.Ifindex] {
			count.Running++
		}
		counts[id] = count
	}
	return counts, nil
}

func (s *EthernetSegmentServer) describeLinks(esi [bpf.ESILen]byte, out *v1.EthernetSegment, offline *offlineLinks) export.DFLinkStatus {
	var status export.DFLinkStatus
	if s.evpn != nil {
		status = s.evpn.DFLinkStatus(esi)
	}
	switch {
	case !out.LocalAttached:
		status.Reason = "not locally attached"
	case out.Rd == "":
		status.Reason = "RD missing, operator controls RT4"
	case s.evpn == nil:
		status.Reason = "EVPN auto-advertise disabled"
	}
	if s.evpn == nil && out.LocalAttached && s.mapOps != nil {
		if offline.counts == nil && offline.err == nil {
			offline.counts, offline.err = s.offlineLinkCounts()
		}
		if offline.err != nil {
			status.Reason += ", circuits unreadable"
		} else {
			status.Running, status.Total = offline.counts[esi].Running, offline.counts[esi].Total
		}
	}
	out.DfLinkTracked = status.Tracked
	out.DfLinkReason = status.Reason
	out.BridgeCircuits, out.RunningBridgeCircuits = status.Total, status.Running
	out.Rt4Advertised, out.Rt4Pending = status.Advertised, status.Pending
	return status
}
