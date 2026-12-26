package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

type FdbServer struct {
	mapOps *bpf.MapOperations
	// linkExists checks the oif of a static entry; tests replace it.
	linkExists func(ifindex uint32) error
	logger     *zap.Logger
}

func NewFdbServer(mapOps *bpf.MapOperations) *FdbServer {
	return &FdbServer{mapOps: mapOps, linkExists: interfaceExists, logger: zap.NewNop()}
}

// interfaceExists reports an ifindex no interface of this host has, as
// errLinkNotFound, or a lookup that failed.
func interfaceExists(ifindex uint32) error {
	_, err := netlink.LinkByIndex(int(ifindex))
	var nf netlink.LinkNotFoundError
	if errors.As(err, &nf) {
		return fmt.Errorf("oif %d: %w", ifindex, errLinkNotFound)
	}
	if err != nil {
		return fmt.Errorf("look up oif %d: %w", ifindex, err)
	}
	return nil
}

// checkStaticOif refuses the oif of a static entry that names no
// interface. Learning never replaces a static entry, so until it is
// deleted the frames to its MAC that End.DT2 decapsulates, and the unicast
// frames from a local port of a BD that xdp mode serves with a devmap,
// would be redirected to that ifindex and dropped.
func (s *FdbServer) checkStaticOif(oif uint32) error {
	if oif == 0 {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("oif is required: the ifindex of the port the MAC is behind"))
	}
	if oif > math.MaxInt32 { // the kernel's ifindex is a signed int
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("oif %d: %w", oif, errLinkNotFound))
	}
	err := s.linkExists(oif)
	if errors.Is(err, errLinkNotFound) {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	return nil
}

func (s *FdbServer) FdbList(
	ctx context.Context,
	req *connect.Request[v1.FdbListRequest],
) (*connect.Response[v1.FdbListResponse], error) {
	entries, err := s.mapOps.ListFdb()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	resp := &v1.FdbListResponse{
		Entries: make([]*v1.FdbEntry, 0, len(entries)),
	}

	// Read after the scan, so that no listed entry was seen later than now.
	now := bpf.CurrentKtimeNs()
	for key, entry := range entries {
		resp.Entries = append(resp.Entries, fdbEntryToProto(key, entry, now))
	}

	return connect.NewResponse(resp), nil
}

// fdbEntryToProto renders one fdb_map entry. nowNs is the bpf_ktime_get_ns()
// clock of this host, the only clock LastSeen can be compared with.
func fdbEntryToProto(key bpf.FdbKey, entry *bpf.FdbEntry, nowNs uint64) *v1.FdbEntry {
	out := &v1.FdbEntry{
		BdId:     uint32(key.BdId),
		Mac:      net.HardwareAddr(key.Mac[:]).String(),
		Oif:      entry.Oif,
		IsRemote: entry.IsRemote != 0,
		IsStatic: entry.IsStatic != 0,
		LastSeen: entry.LastSeen,
	}
	if entry.IsRemote != 0 {
		out.Esi = bpf.FormatESI(entry.Esi)
	}
	// The entries AgeFdbEntries never ages out have no age.
	if entry.IsStatic == 0 && entry.LastSeen != 0 {
		var age uint64
		if entry.LastSeen < nowNs {
			age = nowNs - entry.LastSeen
		}
		out.AgeNs = &age
	}
	return out
}

// checkBdIDRange rejects a wire bd_id past uint16 before the narrowing cast:
// a wrapped value (e.g. 65536 -> 0) would scope the FDB / peer operation to a
// different bridge domain than the caller asked for. Shared by the fdb and
// bd_peer handlers.
func checkBdIDRange(bdID uint32) error {
	if bdID > math.MaxUint16 {
		return connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("bd_id %d out of range (max %d)", bdID, math.MaxUint16))
	}
	return nil
}

func (s *FdbServer) FdbCreate(
	ctx context.Context,
	req *connect.Request[v1.FdbCreateRequest],
) (*connect.Response[v1.FdbCreateResponse], error) {
	if err := checkBdIDRange(req.Msg.BdId); err != nil {
		return nil, err
	}
	mac, err := net.ParseMAC(req.Msg.Mac)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid MAC: %w", err))
	}
	if err := s.checkStaticOif(req.Msg.Oif); err != nil {
		return nil, err
	}
	if mac[0]&1 != 0 {
		// The data plane floods a group destination and never looks it up in
		// the FDB, so the entry steers nothing. It is accepted, as before, and
		// only warned about.
		s.logger.Warn("static FDB entry for a group MAC; frames to a group address are flooded and never steered by the entry",
			zap.Stringer("mac", mac), zap.Uint32("bd_id", req.Msg.BdId), zap.Uint32("oif", req.Msg.Oif))
	}
	entry := &bpf.FdbEntry{
		Oif:      req.Msg.Oif,
		IsStatic: 1,
	}
	if err := s.mapOps.CreateFdb(uint16(req.Msg.BdId), mac, entry); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.FdbCreateResponse{}), nil
}

func (s *FdbServer) FdbDelete(
	ctx context.Context,
	req *connect.Request[v1.FdbDeleteRequest],
) (*connect.Response[v1.FdbDeleteResponse], error) {
	if err := checkBdIDRange(req.Msg.BdId); err != nil {
		return nil, err
	}
	mac, err := net.ParseMAC(req.Msg.Mac)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid MAC: %w", err))
	}
	if err := s.mapOps.DeleteFdb(uint16(req.Msg.BdId), mac); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.FdbDeleteResponse{}), nil
}

// FdbFlush removes FDB entries, optionally scoped to a BD and optionally
// keeping user-configured static entries.
func (s *FdbServer) FdbFlush(
	ctx context.Context,
	req *connect.Request[v1.FdbFlushRequest],
) (*connect.Response[v1.FdbFlushResponse], error) {
	if err := checkBdIDRange(req.Msg.BdId); err != nil {
		return nil, err
	}
	count, err := s.mapOps.FlushFdb(uint16(req.Msg.BdId), req.Msg.KeepStatic)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.FdbFlushResponse{DeletedCount: count}), nil
}
