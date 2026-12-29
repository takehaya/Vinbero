package server

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

type dfController interface {
	RT4Sent([bpf.ESILen]byte)
	RT4Failed([bpf.ESILen]byte) error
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

func (s *EthernetSegmentServer) describeDF(esi [bpf.ESILen]byte, e *bpf.EsiEntry, out *v1.EthernetSegment, domains []bpf.DomainDF) {
	out.DfElection = v1.DfElection_DF_ELECTION_RFC7432
	if !e.IsLocalAttached() {
		return
	}
	out.DfCount, out.DfRank, out.DfReady = uint32(e.DfCount), uint32(e.DfRank), e.DfReady == 1
	if s.df != nil {
		origins, held, reason := s.df.DFOrigins(esi, e)
		out.DfHeld, out.DfNotReadyReason = held, reason
		for _, addr := range origins {
			out.Origins = append(out.Origins, addr.String())
		}
	}
	for _, d := range domains {
		out.DomainDfs = append(out.DomainDfs, &v1.DomainDf{BdId: uint32(d.BD), DfId: d.ID, ExplicitId: d.Explicit, LocalDf: d.LocalDF, FallbackEsi: bpf.FormatESI(d.Fallback)})
	}
}
