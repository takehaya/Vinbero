package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
)

type BdPeerServer struct {
	mapOps *bpf.MapOperations
	logger *zap.Logger
}

func NewBdPeerServer(mapOps *bpf.MapOperations) *BdPeerServer {
	return &BdPeerServer{mapOps: mapOps, logger: zap.NewNop()}
}

func (s *BdPeerServer) BdPeerCreate(
	ctx context.Context,
	req *connect.Request[v1.BdPeerCreateRequest],
) (*connect.Response[v1.BdPeerCreateResponse], error) {
	resp := &v1.BdPeerCreateResponse{
		Created: make([]*v1.BdPeer, 0),
		Errors:  make([]*v1.OperationError, 0),
	}

	for _, peer := range req.Msg.Peers {
		if err := s.createPeer(peer); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("bd_%d", peer.BdId),
				Reason:        err.Error(),
			})
			continue
		}
		resp.Created = append(resp.Created, peer)
	}

	return connect.NewResponse(resp), nil
}

func (s *BdPeerServer) BdPeerDelete(
	ctx context.Context,
	req *connect.Request[v1.BdPeerDeleteRequest],
) (*connect.Response[v1.BdPeerDeleteResponse], error) {
	resp := &v1.BdPeerDeleteResponse{
		DeletedBdIds: make([]uint32, 0),
		Errors:       make([]*v1.OperationError, 0),
	}

	// The remote MACs the data plane learned behind the removed peers go
	// after them, with one listing of the FDB for the whole request: left
	// there, they would send known unicast to whichever peer takes a slot
	// next. Every slot the request deleted is walked, empty ones too: a
	// slot freed by an earlier run of the daemon, or by a delete whose walk
	// failed before a restart, still has its MACs, and the record of what
	// is owed does not survive a restart. A MAC learned behind a slot
	// without a peer points nowhere.
	freed := map[bpf.BdPeerKey]struct{}{}
	for _, bdID := range req.Msg.BdIds {
		if bdID > math.MaxUint16 {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("bd_%d", bdID),
				Reason:        fmt.Sprintf("bd_id %d out of range (max %d)", bdID, math.MaxUint16),
			})
			continue
		}
		deleted := false
		// Only the flood slots, where the operator's peers are. The ES
		// range belongs to the BGP applier's EVPN aliasing state: deleting
		// those entries here would leave the applier's ledger, the FDB
		// pointers and the ECMP group referencing a peer that no longer
		// exists, with nothing to trigger a repair (leftovers in that range
		// are swept by the applier itself at startup). The unicast range
		// holds the RT2 and plugin peers, which the owner check would refuse
		// anyway. A flood slot another owner holds (an IMET peer of BGP, a
		// plugin's peer) is not the operator's to delete: it is skipped, as
		// BdPeerFlush does, not reported as a failure.
		for i := bpf.FloodPeerRange.Base; i < bpf.FloodPeerRange.End(); i++ {
			existed, err := s.mapOps.DeleteBdPeer(uint16(bdID), i)
			if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
				continue
			}
			if err != nil {
				resp.Errors = append(resp.Errors, &v1.OperationError{
					TriggerPrefix: fmt.Sprintf("bd_%d_idx_%d", bdID, i),
					Reason:        err.Error(),
				})
			} else {
				freed[bpf.BdPeerKey{BdId: uint16(bdID), Index: i}] = struct{}{}
				deleted = deleted || existed
			}
		}
		if deleted {
			resp.DeletedBdIds = append(resp.DeletedBdIds, bdID)
		}
	}
	if _, err := s.mapOps.DeleteLearnedRemoteFdbBehind(freed); err != nil {
		resp.Errors = append(resp.Errors, &v1.OperationError{
			TriggerPrefix: "learned_fdb",
			Reason:        fmt.Sprintf("remove the MACs learned behind the deleted peers: %v", err),
		})
	}

	return connect.NewResponse(resp), nil
}

// BdPeerFlush removes BD peer entries, optionally scoped to a BD.
func (s *BdPeerServer) BdPeerFlush(
	ctx context.Context,
	req *connect.Request[v1.BdPeerFlushRequest],
) (*connect.Response[v1.BdPeerFlushResponse], error) {
	if err := checkBdIDRange(req.Msg.BdId); err != nil {
		return nil, err
	}
	count, err := s.mapOps.FlushBdPeers(uint16(req.Msg.BdId))
	if err != nil && !errors.Is(err, bpf.ErrLearnedFdbOwed) {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	// The peers are gone; MACs learned behind them that could not be
	// removed yet stay owed, and go before any create hands their slots
	// out, so the flush itself succeeded.
	return connect.NewResponse(&v1.BdPeerFlushResponse{DeletedCount: count}), nil
}

func (s *BdPeerServer) BdPeerList(
	ctx context.Context,
	req *connect.Request[v1.BdPeerListRequest],
) (*connect.Response[v1.BdPeerListResponse], error) {
	entries, err := s.mapOps.ListBdPeers()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	resp := &v1.BdPeerListResponse{
		Peers: make([]*v1.BdPeer, 0, len(entries)),
	}

	remotes, err := s.mapOps.ListBdPeerRemotes()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	// The ESI is kept per slot: the reverse entry of a source holds the
	// ESI of the peer written last with it, and a BGP peer's is keyed on
	// the remote PE, not on the peer's own source.
	exts, err := s.mapOps.ListBdPeerL2Ext()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	var noESI [bpf.ESILen]byte
	for key, entry := range entries {
		if req.Msg.BdId != 0 && uint32(key.BdId) != req.Msg.BdId {
			continue
		}
		peer := &v1.BdPeer{
			BdId:     uint32(key.BdId),
			SrcAddr:  bpf.FormatIPv6(entry.SrcAddr),
			Segments: bpf.FormatSegments(entry.Segments, entry.NumSegments),
			Mode:     v1.Srv6HeadendBehavior(entry.Mode),
		}
		if srcs := remotes[key]; len(srcs) > 0 {
			peer.RemoteSrcAddr = bpf.FormatIPv6(slices.MinFunc(srcs, func(a, b [bpf.IPv6AddrLen]byte) int { return bytes.Compare(a[:], b[:]) }))
		}
		if ext, ok := exts[key]; ok && ext.Esi != noESI {
			peer.Esi = bpf.FormatESI(ext.Esi)
		}
		resp.Peers = append(resp.Peers, peer)
	}

	return connect.NewResponse(resp), nil
}

// createPeer installs one operator peer. The reverse entry, which End.DT2
// looks the outer source of a received frame up in to learn its inner
// source MAC and to apply the peer's ESI, is keyed on the peer's
// remote_src_addr: the source the peer encapsulates with. Without one it is
// keyed on src_addr, as before the field existed.
func (s *BdPeerServer) createPeer(peer *v1.BdPeer) error {
	entry, err := bdPeerEntry(peer)
	if err != nil {
		return err
	}
	esi, err := bpf.ParseValidESI(peer.Esi)
	if err != nil {
		return err
	}
	remoteSrc, err := parseSRv6Addr("remote_src_addr", peer.RemoteSrcAddr)
	if err != nil {
		return err
	}
	if remoteSrc == ([bpf.IPv6AddrLen]byte{}) {
		remoteSrc = entry.SrcAddr
	}
	// Probe-and-create runs under one critical section so a concurrent
	// writer cannot land on the same index and be silently overwritten. A
	// peer the operator already created with the same entry and ESI keeps
	// its slot: a repeated create succeeds without taking another one,
	// which would send each BUM frame to the peer once more.
	index, _, err := s.mapOps.CreateOperatorBdPeer(entry.BdId, entry, esi, remoteSrc)
	if err != nil {
		return err
	}
	s.warnPeerHeadroom(entry, index)
	return nil
}

func (s *BdPeerServer) warnPeerHeadroom(entry *bpf.HeadendEntry, index uint16) {
	mode := uint32(entry.Mode)
	msg := "BD peer exceeds H.Encaps.L2 headroom in XDP: unicast and XDP flood copies can be dropped"
	if isHeadendPluginSlot(entry.Mode) {
		// A plugin handles unicast only. bum_egress.c uses the full SRH.
		mode = uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
		msg = "BD peer uses a plugin slot: XDP flood copies can be dropped because the H.Encaps.L2 headers exceed XDP headroom"
	}
	if limit := bpf.MaxHeadendSegments(mode); int(entry.NumSegments) > limit {
		s.logger.Warn(msg, zap.Uint16("bd_id", entry.BdId), zap.Uint16("index", index),
			zap.Int("segments", int(entry.NumSegments)), zap.Int("limit", limit))
	}
}

// bdPeerFreedReplay is the hook the map operations call when a bridge
// domain's peer range that was full frees an index: it asks for a replay of
// the EVPN routes, so a route that did not fit is installed. It does not
// block; the replay runs on the replayer's goroutine.
func bdPeerFreedReplay(request func([]bgp.Family)) func() {
	return func() { request([]bgp.Family{bgp.FamilyEVPN}) }
}

// bdPeerEntry builds the entry of a BD peer. Bridge domain 0 is the
// circuits without one, which never look a peer up, so a peer there is
// refused. The data plane sends unicast to the peer with its mode
// (H_ENCAPS_L2, H_ENCAPS_L2_RED or a headend_l2 plugin slot) and each BUM
// copy with its segments, so a peer needs at least one.
func bdPeerEntry(peer *v1.BdPeer) (*bpf.HeadendEntry, error) {
	if peer.BdId == 0 {
		return nil, fmt.Errorf("bd_id 0 is the circuits without a bridge domain, which use no peer: use 1..%d", maxBdID)
	}
	m, err := l2HeadendMode(peer.Mode, true)
	if err != nil {
		return nil, err
	}
	return buildL2HeadendEntry(peer.SrcAddr, peer.Segments, m, peer.BdId, true)
}
