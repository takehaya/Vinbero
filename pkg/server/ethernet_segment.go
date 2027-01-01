package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// EvpnEsHook advertises or withdraws an EVPN RT4 (Ethernet Segment route) as a
// local Ethernet Segment is created or deleted. *pkg/bgp/export.EVPNExporter
// satisfies it; it is nil unless EVPN auto-advertise is on.
type EvpnEsHook interface {
	CheckAutoESI([bpf.ESILen]byte, string) error
	AutoESIError([bpf.ESILen]byte) string
	ConfigureESLinks(esi [bpf.ESILen]byte, rd string, localPE [bpf.IPv6AddrLen]byte, rfc, auto bool, policy string) error
	DFLinkStatus([bpf.ESILen]byte) export.DFLinkStatus
	DisableES(esi [bpf.ESILen]byte)
	// RDForESI returns the configured RD even while an automatic segment
	// waits for a running circuit. The BPF esi_map does not store the RD.
	RDForESI(esi [bpf.ESILen]byte) (string, bool)
}

// esCircuitLister finds the L2 headend circuits on a segment.
// *bpf.MapOperations satisfies it.
type esCircuitLister interface {
	HeadendL2OnEsi(esi [bpf.ESILen]byte) ([]bpf.EsiCircuit, error)
}

type EthernetSegmentServer struct {
	df     dfController
	mapOps *bpf.MapOperations
	// circuits finds the circuits a segment change leaves without their
	// segment (warnCircuitsLeft); nil checks nothing.
	circuits esCircuitLister
	// reElect re-runs BGP DF election for an ESI after each write of it that
	// succeeded, deletes included, when there is no operatorWrite (which
	// does it itself; see writeSegment). It is nil when the in-process BGP
	// speaker is disabled. Without it, an RT4 that arrived before `es create` would
	// never elect a DF (the applier skipped it at receive time because the
	// ESI was not yet locally attached), and the applier would not learn
	// which segments are attached.
	reElect func(esi [bpf.ESILen]byte)
	// operatorWrite runs an es create or es delete write through the
	// applier (Applier.WriteOperatorES): DF election goes on while the
	// state file is written, and after a write that failed and was put back
	// the applier reads the segment's attachment again (an RT4 may have read
	// the map in between) and changes the DF only if an RT4 elected
	// meanwhile. nil when BGP is off.
	operatorWrite func(esi [bpf.ESILen]byte, write func() error) error
	// operatorDF runs an es df-set or df-clear write through the applier,
	// which tells election the operator gave the DF again (see
	// Applier.WriteOperatorDF). nil when BGP is off.
	operatorDF func(esi [bpf.ESILen]byte, write func() error) error
	evpn       EvpnEsHook // RT4 auto-advertise hook; nil when off
	// segments writes esi_map and the state file together; nil writes the
	// map only.
	segments *vinbero.EthernetSegments
	// opMu makes the write of a segment and the hooks that follow it (DF
	// election, RT4 advertise or withdraw) one step. Otherwise two calls for
	// one ESI could write the map in one order and reach the hooks in the
	// other, and the RT4 would name another local_pe_src_addr than the one
	// esi_map holds and DF election uses.
	opMu   sync.Mutex
	logger *zap.Logger
}

func NewEthernetSegmentServer(mapOps *bpf.MapOperations, reElect func(esi [bpf.ESILen]byte), evpn EvpnEsHook, logger *zap.Logger) *EthernetSegmentServer {
	s := &EthernetSegmentServer{mapOps: mapOps, reElect: reElect, evpn: evpn, logger: logger}
	if mapOps != nil {
		s.circuits = mapOps
	}
	return s
}

// warnCircuitsLeft warns when L2 headend circuits carry esi while esi_map no
// longer says this PE attaches it (es delete, or es create with
// local_attached=false). End.DT2M then leaves them out of nothing: a non-DF
// PE forwards BUM from remote PEs to the multi-homed CE, and BUM the CE
// sent through another PE of the segment comes back to it here (the
// sending side's split-horizon reads the circuit's ESI and still holds).
// Nothing is refused: deleting a segment before its circuits is a teardown
// order that works once the circuits are gone too.
func (s *EthernetSegmentServer) warnCircuitsLeft(esi [bpf.ESILen]byte, change string) {
	if s.circuits == nil {
		return
	}
	cs, err := s.circuits.HeadendL2OnEsi(esi)
	if err != nil {
		s.logger.Warn("could not check the L2 circuits of the Ethernet Segment", zap.String("esi", bpf.FormatESI(esi)), zap.Error(err))
		return
	}
	if len(cs) == 0 {
		return
	}
	names := make([]string, 0, len(cs))
	for _, c := range cs {
		names = append(names, circuitName(c))
	}
	s.logger.Warn("Ethernet Segment "+change+" while L2 circuits still carry its ESI: BUM from remote PEs reaches them whether or not this PE is the DF, and without the receive split-horizon; delete the circuits or create the segment again as attached",
		zap.String("esi", bpf.FormatESI(esi)), zap.Strings("circuits", names))
}

// circuitName names a circuit by its interface, VLAN and bridge domain.
func circuitName(c bpf.EsiCircuit) string {
	dev := fmt.Sprintf("ifindex %d", c.Ifindex)
	if ifc, err := net.InterfaceByIndex(int(c.Ifindex)); err == nil {
		dev = ifc.Name
	}
	return fmt.Sprintf("%s vlan %d bd %d", dev, c.VlanID, c.BdID)
}

// SetOperatorWrite installs operatorWrite. Call before serving.
func (s *EthernetSegmentServer) SetOperatorWrite(f func(esi [bpf.ESILen]byte, write func() error) error) {
	s.operatorWrite = f
}

// SetOperatorDFWrite installs operatorDF. Call before serving.
func (s *EthernetSegmentServer) SetOperatorDFWrite(f func(esi [bpf.ESILen]byte, write func() error) error) {
	s.operatorDF = f
}

func (s *EthernetSegmentServer) withReplacements(read func(func([bpf.ESILen]byte) [16]byte)) {
	if s.df != nil {
		s.df.WithDFReplacements(read)
	} else {
		read(func([bpf.ESILen]byte) [16]byte { return [16]byte{} })
	}
}

// writeSegment runs write, a create or delete of esi, through
// operatorWrite, which runs DF election again once it succeeds, before the
// operator's next write of a segment. Without one it runs reElect itself.
//
// Election runs again after a create so that an RT4 received before it
// (recorded in the applier's membership but skipped then, as the segment
// was not attached) elects a DF without waiting for the next BGP event. It
// runs for a segment that is not attached and after a delete too: the
// applier writes the RT4 members of attached segments only to
// esi_peer_map, and takes out those of one no longer attached.
// write reports whether it changed anything (a delete of no segment
// does not).
func (s *EthernetSegmentServer) writeSegment(esi [bpf.ESILen]byte, write func() (bool, error)) (bool, error) {
	var changed bool
	if s.operatorWrite != nil {
		err := s.operatorWrite(esi, func() error {
			var err error
			changed, err = write()
			return err
		})
		return changed, err
	}
	if s.segments != nil {
		defer s.segments.BeginOperatorWrite(esi, [16]byte{})()
	}
	changed, err := write()
	if err == nil && changed && s.reElect != nil {
		s.reElect(esi)
	}
	return changed, err
}

// SetSegments hands the server the Ethernet Segment book that saves them.
// Call before serving.
func (s *EthernetSegmentServer) SetSegments(segments *vinbero.EthernetSegments) {
	s.segments = segments
}

func (s *EthernetSegmentServer) createEsi(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, rd, policy string) error {
	if s.segments != nil {
		return s.segments.CreateWithTracking(esi, entry, rd, policy)
	}
	return s.mapOps.CreateEsi(esi, entry)
}

// getEsi reads esi's entry in esi_map.
func (s *EthernetSegmentServer) getEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	if s.segments != nil {
		return s.segments.Get(esi)
	}
	if s.mapOps == nil {
		return nil, errors.New("no esi_map")
	}
	return s.mapOps.GetEsi(esi)
}

// deleteEsi reports whether there was such a segment.
func (s *EthernetSegmentServer) deleteEsi(esi [bpf.ESILen]byte) (bool, error) {
	if s.segments != nil {
		return s.segments.Delete(esi)
	}
	if err := s.mapOps.DeleteEsi(esi); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// setDF writes the DF the operator gives esi (all-zero clears it). It
// returns the entry esi_map holds once the applier is done: an RT4 that
// came during the write can have elected another DF.
func (s *EthernetSegmentServer) setDF(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*v1.EthernetSegment, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	entry, err := s.setDFLocked(esi, df)
	if err != nil {
		return nil, err
	}
	return s.entryToProto(esi, entry, &offlineLinks{}), nil
}

func (s *EthernetSegmentServer) setDFLocked(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	if e, err := s.getEsi(esi); err != nil {
		return nil, err
	} else if e.DfMode == bpf.DFRFC7432 {
		return nil, errManualDF
	}
	if s.operatorDF == nil {
		if s.segments != nil {
			defer s.segments.BeginOperatorWrite(esi, [16]byte{})()
		}
		return s.writeDF(esi, df)
	}
	var entry *bpf.EsiEntry
	err := s.operatorDF(esi, func() error {
		var err error
		entry, err = s.writeDF(esi, df)
		return err
	})
	if err != nil {
		return nil, err
	}
	return entry, nil
}

func (s *EthernetSegmentServer) writeDF(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	if s.segments != nil {
		return s.segments.SetDF(esi, df)
	}
	return s.mapOps.SetEsiDfPe(esi, df)
}

// setDFError maps a failed SetDF: a missing segment is not_found, a failed
// write internal.
func setDFError(esiStr string, err error) error {
	if errors.Is(err, errManualDF) {
		return connect.NewError(connect.CodeFailedPrecondition, err)
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("ESI %s not found", esiStr))
	}
	return connect.NewError(connect.CodeInternal, err)
}

// protoToEsiCfg parses e. With elects (the BGP speaker is on) the addresses
// DF election uses must be ones it can use (see electingAddr); without BGP
// the static DF check compares bytes only, and any IPv6 address will do.
func protoToEsiCfg(e *v1.EthernetSegment, elects bool) (bpf.EsiConfig, error) {
	localElects := elects && e.LocalAttached
	localPE, err := peAddr("local_pe_src_addr", e.LocalPeSrcAddr, localElects)
	if err != nil && localElects {
		return bpf.EsiConfig{}, fmt.Errorf("%w (needed for DF judgement when local_attached=true)", err)
	}
	if err != nil {
		return bpf.EsiConfig{}, err
	}
	if e.LocalAttached && localPE == ([bpf.IPv6AddrLen]byte{}) {
		return bpf.EsiConfig{}, errors.New("local_pe_src_addr required when local_attached=true (needed for DF judgement)")
	}
	dfPE, err := peAddr("df_pe_src_addr", e.DfPeSrcAddr, elects && e.DfPeSrcAddr != "")
	if err != nil {
		return bpf.EsiConfig{}, err
	}
	return bpf.EsiConfig{
		LocalAttached:  e.LocalAttached,
		RedundancyMode: uint8(e.RedundancyMode),
		LocalPeSrcAddr: localPE,
		DfPeSrcAddr:    dfPE,
	}, nil
}

// elects reports whether the in-process BGP speaker is on, so that DF
// election and RT4 use the segments' addresses.
func (s *EthernetSegmentServer) elects() bool {
	return s.reElect != nil || s.operatorWrite != nil || s.operatorDF != nil
}

// peAddr parses the PE address of field: with elects as electingAddr, else
// as any IPv6 address.
func peAddr(field, addr string, elects bool) ([bpf.IPv6AddrLen]byte, error) {
	if elects {
		return electingAddr(field, addr)
	}
	a, err := bpf.ParseIPv6(addr)
	if err != nil {
		return a, fmt.Errorf("%s: %w", field, err)
	}
	return a, nil
}

// electingAddr parses a PE address that DF election orders or compares
// while the BGP speaker is on: local_pe_src_addr of an attached segment, or
// a DF the operator gives. It must be an address a remote PE can name in its
// RT4, as bgp.ValidateIPv6NextHop requires. For any other local address EVPN
// auto-advertise sends no RT4, so the other PEs of the segment leave this PE
// out and more than one PE can be the DF (election itself skips an
// IPv4-mapped one and writes no DF at all). A DF that is no PE's address
// makes every PE of the segment a non-DF. "" and :: are refused too: a zero
// DF in esi_map means none, and every PE then forwards BUM to the segment
// (es df-clear is the way to clear it). Without BGP the static DF check
// compares bytes only, so none of this applies. Only the RPCs check this; a
// segment restored from the state file is loaded as it was saved.
func electingAddr(field, addr string) ([bpf.IPv6AddrLen]byte, error) {
	if _, err := bgp.ValidateIPv6NextHop(addr); err != nil {
		return [bpf.IPv6AddrLen]byte{}, fmt.Errorf("%s %w", field, err)
	}
	a, err := bpf.ParseIPv6(addr) // refuses a zone, which the wire does not carry
	if err != nil {
		return a, fmt.Errorf("%s: %w", field, err)
	}
	return a, nil
}

// currentDF keeps the DF and replacement in a command response together.
// A peer election can run even while the command holds opMu.
func (s *EthernetSegmentServer) currentDF(esi [bpf.ESILen]byte) (*bpf.EsiEntry, [16]byte) {
	var entry *bpf.EsiEntry
	var mark [16]byte
	s.withReplacements(func(replaced func([bpf.ESILen]byte) [16]byte) {
		get := s.getEsi
		if s.segments != nil {
			get = s.segments.ReplyEntry
		}
		if cur, err := get(esi); err == nil {
			entry, mark = cur, replaced(esi)
		}
	})
	return entry, mark
}

func (s *EthernetSegmentServer) entryToProto(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, offline *offlineLinks) *v1.EthernetSegment {
	cfg := vinbero.SegmentSettings{Policy: "auto"}
	if s.segments != nil {
		cfg.RD, cfg.Policy = s.segments.ExportSettings(esi)
	} else if s.evpn != nil {
		cfg.RD, _ = s.evpn.RDForESI(esi)
	}
	if s.operatorDF != nil || s.df != nil {
		if cur, mark := s.currentDF(esi); cur != nil {
			entry, cfg.ReplacedDF = cur, mark
		}
	}
	return s.describeEntry(esi, entry, cfg, offline)
}

func (s *EthernetSegmentServer) describeEntry(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, cfg vinbero.SegmentSettings, offline *offlineLinks) *v1.EthernetSegment {
	out := &v1.EthernetSegment{
		DfElection:     v1.DfElection_DF_ELECTION_LEGACY,
		Esi:            bpf.FormatESI(esi),
		LocalAttached:  entry.IsLocalAttached(),
		RedundancyMode: v1.EsiRedundancyMode(entry.RedundancyMode),
	}
	if entry.AutoESIRoutes() {
		out.AutoEsiRoutes = proto.Bool(true)
		if s.evpn != nil {
			out.AutoEsiRoutesError = s.evpn.AutoESIError(esi)
		}
	}
	var zero [bpf.IPv6AddrLen]byte
	if entry.LocalPeSrcAddr != zero {
		out.LocalPeSrcAddr = bpf.FormatIPv6(entry.LocalPeSrcAddr)
	}
	if entry.DfPeSrcAddr != zero {
		out.DfPeSrcAddr = bpf.FormatIPv6(entry.DfPeSrcAddr)
	}
	out.Rd, out.DfLinkTracking = cfg.RD, &cfg.Policy
	status := s.describeLinks(esi, out, offline)
	if entry.DfMode == bpf.DFRFC7432 {
		s.describeDF(esi, entry, out, status)
	} else {
		describeLegacyDF(entry, out, cfg.ReplacedDF)
	}
	return out
}

func (s *EthernetSegmentServer) EsCreate(
	ctx context.Context,
	req *connect.Request[v1.EsCreateRequest],
) (*connect.Response[v1.EsCreateResponse], error) {
	resp := &v1.EsCreateResponse{
		Created: make([]*v1.EthernetSegment, 0),
		Errors:  make([]*v1.OperationError, 0),
	}

	var offline offlineLinks
	for _, e := range req.Msg.Entries {
		created, err := s.createWithLinks(e, &offline)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: e.Esi, Reason: err.Error()})
			continue
		}
		resp.Created = append(resp.Created, created)
	}

	return connect.NewResponse(resp), nil
}

func (s *EthernetSegmentServer) createOne(e *v1.EthernetSegment) (*v1.EthernetSegment, error) {
	return s.createWithLinks(e, &offlineLinks{})
}

// createWithLinks writes one segment and runs the hooks that follow, under opMu.
// It returns the segment as created, with the DF esi_map holds once DF
// election has run.
func (s *EthernetSegmentServer) createWithLinks(e *v1.EthernetSegment, offline *offlineLinks) (*v1.EthernetSegment, error) {
	esi, err := bpf.ParseValidESI(e.Esi)
	if err != nil {
		return nil, err
	}
	cfg, err := protoToEsiCfg(e, s.elects())
	if err != nil {
		return nil, err
	}
	if err := vrfbgp.ValidateRD(e.GetRd()); err != nil {
		return nil, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	entry := bpf.NewEsiEntry(cfg)
	e = proto.CloneOf(e)
	if err := s.configureDF(esi, e, entry); err != nil {
		return nil, err
	}
	if _, err := s.writeSegment(esi, func() (bool, error) {
		return true, s.createEsi(esi, entry, e.GetRd(), e.GetDfLinkTracking())
	}); err != nil {
		return nil, err
	}
	if err := s.afterCreate(esi, cfg, e, entry.DfMode == bpf.DFRFC7432); err != nil {
		return nil, err
	}
	return s.asCreated(esi, e, offline), nil
}

// asCreated is e with the DF esi_map holds for esi: DF election may have
// written another one than e asked for (a segment with RT4s of other PEs).
func (s *EthernetSegmentServer) asCreated(esi [bpf.ESILen]byte, e *v1.EthernetSegment, offline *offlineLinks) *v1.EthernetSegment {
	out := e
	status := s.describeLinks(esi, out, offline)
	out.DfElection = v1.DfElection_DF_ELECTION_LEGACY
	out.Origins, out.DomainDfs = nil, nil
	out.DfReady, out.DfHeld, out.DfCount, out.DfRank = false, false, 0, 0
	out.DfNotReadyReason = ""
	out.ReplacedDfPeSrcAddr = ""
	out.AutoEsiRoutesError = ""
	if e.GetAutoEsiRoutes() && s.evpn != nil {
		out.AutoEsiRoutesError = s.evpn.AutoESIError(esi)
	}
	cur, mark := s.currentDF(esi)
	if cur == nil {
		return out
	}
	if cur.DfMode == bpf.DFRFC7432 {
		s.describeDF(esi, cur, out, status)
	} else {
		describeLegacyDF(cur, out, mark)
	}
	out.DfPeSrcAddr = ""
	if cur.DfPeSrcAddr != ([bpf.IPv6AddrLen]byte{}) {
		out.DfPeSrcAddr = bpf.FormatIPv6(cur.DfPeSrcAddr)
	}
	return out
}

// afterCreate runs the hooks that follow a create that succeeded. Caller
// holds opMu.
func (s *EthernetSegmentServer) afterCreate(esi [bpf.ESILen]byte, cfg bpf.EsiConfig, e *v1.EthernetSegment, rfc bool) error {
	if !cfg.LocalAttached {
		s.warnCircuitsLeft(esi, "created as not attached")
	}
	if e.RedundancyMode == v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_ACTIVE {
		s.logger.Warn(vinbero.SingleActiveWarning, zap.String("esi", e.Esi))
	}
	// If EVPN auto-advertise is on and this ES is locally attached with an RD,
	// originate its RT4 (Ethernet Segment route) for DF election, from the
	// local_pe_src_addr this PE elects with. The ES data-plane
	// entry is created regardless. EsCreate is an upsert, so re-creating with
	// rd cleared or local_attached=false must withdraw any RT4 previously
	// advertised for this ESI (DisableES is a no-op otherwise).
	if s.evpn == nil {
		return nil
	}
	if !cfg.LocalAttached || e.GetRd() == "" {
		s.evpn.DisableES(esi)
		return nil
	}
	if err := s.evpn.ConfigureESLinks(esi, e.GetRd(), cfg.LocalPeSrcAddr, rfc, e.GetAutoEsiRoutes(), e.GetDfLinkTracking()); err != nil {
		if rfc {
			return fmt.Errorf("segment saved. RT4 or DF update failed (%w). vinberod will retry automatically", err)
		}
		s.logger.Warn("enable EVPN RT4 auto-advertise for ethernet segment", zap.String("esi", e.Esi), zap.Error(err))
	}
	return nil
}

func (s *EthernetSegmentServer) EsDelete(
	ctx context.Context,
	req *connect.Request[v1.EsDeleteRequest],
) (*connect.Response[v1.EsDeleteResponse], error) {
	resp := &v1.EsDeleteResponse{
		Deleted: make([]string, 0),
		Errors:  make([]*v1.OperationError, 0),
	}

	for _, esiStr := range req.Msg.Esis {
		esi, err := bpf.ParseESI(esiStr)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: esiStr, Reason: err.Error()})
			continue
		}
		existed, err := s.deleteOne(esi)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: esiStr, Reason: err.Error()})
			continue
		}
		if existed {
			resp.Deleted = append(resp.Deleted, esiStr)
		}
	}

	return connect.NewResponse(resp), nil
}

// deleteOne deletes one segment and withdraws any RT4 auto-advertised for it
// (a no-op if it was not), under opMu.
func (s *EthernetSegmentServer) deleteOne(esi [bpf.ESILen]byte) (bool, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	existed, err := s.writeSegment(esi, func() (bool, error) { return s.deleteEsi(esi) })
	if err != nil {
		return false, err
	}
	if !existed {
		return false, nil
	}
	if s.evpn != nil {
		s.evpn.DisableES(esi)
	}
	s.warnCircuitsLeft(esi, "deleted")
	return true, nil
}

func (s *EthernetSegmentServer) EsList(
	ctx context.Context,
	req *connect.Request[v1.EsListRequest],
) (*connect.Response[v1.EsListResponse], error) {
	var entries map[[bpf.ESILen]byte]*bpf.EsiEntry
	var settings map[[bpf.ESILen]byte]vinbero.SegmentSettings
	var err error
	if s.segments != nil {
		s.withReplacements(func(replaced func([bpf.ESILen]byte) [16]byte) {
			entries, settings, err = s.segments.ListSnapshot(replaced)
		})
	} else {
		entries, err = s.mapOps.ListEsi()
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	var domains map[[bpf.ESILen]byte][]bpf.DomainDF
	var domainErr error
	var offline offlineLinks
	resp := &v1.EsListResponse{SupportsDfElection: true, SupportsAutoEsiRoutes: true, SupportsDfLinkTracking: true, Entries: make([]*v1.EthernetSegment, 0, len(entries))}
	for esi, entry := range entries {
		var out *v1.EthernetSegment
		if settings != nil {
			out = s.describeEntry(esi, entry, settings[esi], &offline)
		} else {
			out = s.entryToProto(esi, entry, &offline)
		}
		if entry.DfMode == bpf.DFRFC7432 {
			if domains == nil && domainErr == nil && entry.IsLocalAttached() {
				domains, domainErr = s.mapOps.DFDomains(entries)
			}
			// A failed circuit read must leave RT4 status and capabilities
			// available even when the same read prevents domain reporting.
			if domainErr != nil && entry.IsLocalAttached() {
				if out.DfLinkReason != "" {
					out.DfLinkReason += ", "
				}
				out.DfLinkReason += "DF domains unavailable"
			}
			describeDomains(out, domains[esi])
		}
		resp.Entries = append(resp.Entries, out)
	}
	return connect.NewResponse(resp), nil
}

func (s *EthernetSegmentServer) EsSetDf(
	ctx context.Context,
	req *connect.Request[v1.EsSetDfRequest],
) (*connect.Response[v1.EsSetDfResponse], error) {
	esi, err := bpf.ParseESI(req.Msg.Esi)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	df, err := peAddr("df_pe_src_addr", req.Msg.DfPeSrcAddr, s.elects())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	entry, err := s.setDF(esi, df)
	if err != nil {
		return nil, setDFError(req.Msg.Esi, err)
	}
	return connect.NewResponse(&v1.EsSetDfResponse{Updated: entry}), nil
}

func (s *EthernetSegmentServer) EsClearDf(
	ctx context.Context,
	req *connect.Request[v1.EsClearDfRequest],
) (*connect.Response[v1.EsClearDfResponse], error) {
	esi, err := bpf.ParseESI(req.Msg.Esi)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var zero [16]byte
	entry, err := s.setDF(esi, zero)
	if err != nil {
		return nil, setDFError(req.Msg.Esi, err)
	}
	return connect.NewResponse(&v1.EsClearDfResponse{Updated: entry}), nil
}
