package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// BgpPeerStore persists runtime BGP peers, peer groups, dynamic neighbor
// ranges, and TCP-AO keychains (AuthRef URIs only, never raw secrets).
// *netresource.ResourceManager satisfies it.
type BgpPeerStore interface {
	RuntimeBgpPeers() []netresource.ManagedBgpPeer
	SaveRuntimeBgpPeers(peers []netresource.ManagedBgpPeer) error
	RuntimeBgpPeerGroups() []netresource.ManagedBgpPeerGroup
	SaveRuntimeBgpPeerGroups(groups []netresource.ManagedBgpPeerGroup) error
	RuntimeBgpDynamicNeighbors() []netresource.ManagedBgpDynamicNeighbor
	SaveRuntimeBgpDynamicNeighbors(neighbors []netresource.ManagedBgpDynamicNeighbor) error
	RuntimeTcpAoKeychains() []netresource.ManagedTcpAoKeychain
	SaveRuntimeTcpAoKeychains(keychains []netresource.ManagedTcpAoKeychain) error
}

type BgpPeerServer struct {
	peerMu                  sync.Mutex
	mgr                     bgp.PeerManager
	store                   BgpPeerStore
	gr                      *bgp.GracefulRestart
	configPeers             map[string]bgp.PeerConfig
	runtimePeers            map[string]bgp.PeerConfig
	configPeerGroups        map[string]bgp.PeerGroupConfig
	runtimePeerGroups       map[string]bgp.PeerGroupConfig
	configDynamicNeighbors  map[string]bgp.DynamicNeighborConfig
	runtimeDynamicNeighbors map[string]bgp.DynamicNeighborConfig
	configKeychains         map[string]auth.TcpAoKeychainSpec
	runtimeKeychains        map[string]auth.TcpAoKeychainSpec
	// pendingPeers, pendingPeerGroups and pendingDynamicNeighbors give the
	// reason for each saved record the start left out (SeedPendingBootState).
	// The record stays in its runtime map, so every save keeps it.
	pendingPeers            map[string]string
	pendingPeerGroups       map[string]string
	pendingDynamicNeighbors map[string]string
	// heldPeers gives, by address, the reason a saved policy assignment of
	// the address is pending; the start keeps the address closed.
	heldPeers map[string]string
	// unheldPeers gives, by address, why the start could not hold the
	// address of a pending record closed (SeedPendingBootState).
	unheldPeers map[string]string
	logger      *zap.Logger
}

var _ vinberov1connect.BgpPeerServiceHandler = (*BgpPeerServer)(nil)

// NewBgpPeerServer constructs a BgpPeerServer. mgr may be nil when BGP is
// disabled, in which case all RPCs return FailedPrecondition.
func NewBgpPeerServer(mgr bgp.PeerManager, store BgpPeerStore, logger *zap.Logger) *BgpPeerServer {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &BgpPeerServer{
		mgr:                     mgr,
		store:                   store,
		configPeers:             make(map[string]bgp.PeerConfig),
		runtimePeers:            make(map[string]bgp.PeerConfig),
		configPeerGroups:        make(map[string]bgp.PeerGroupConfig),
		runtimePeerGroups:       make(map[string]bgp.PeerGroupConfig),
		configDynamicNeighbors:  make(map[string]bgp.DynamicNeighborConfig),
		runtimeDynamicNeighbors: make(map[string]bgp.DynamicNeighborConfig),
		configKeychains:         make(map[string]auth.TcpAoKeychainSpec),
		runtimeKeychains:        make(map[string]auth.TcpAoKeychainSpec),
		pendingPeers:            make(map[string]string),
		pendingPeerGroups:       make(map[string]string),
		pendingDynamicNeighbors: make(map[string]string),
		logger:                  logger.Named("bgp_peer"),
	}
}

// SetGracefulRestart sets the daemon-wide GracefulRestart config inherited by
// peers created or updated over RPC.
func (s *BgpPeerServer) SetGracefulRestart(gr *bgp.GracefulRestart) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if gr == nil {
		s.gr = nil
		return
	}
	cp := gr.Clone()
	cp.Restarting = false
	s.gr = cp
}

// SeedBootState records config-owned and restored runtime peers/keychains so
// RPC handlers enforce config ownership and report AuthRef metadata.
func (s *BgpPeerServer) SeedBootState(
	configPeers, runtimePeers []bgp.PeerConfig,
	configKeychains, runtimeKeychains []auth.TcpAoKeychainSpec,
) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	clear(s.configPeers)
	clear(s.runtimePeers)
	clear(s.configKeychains)
	clear(s.runtimeKeychains)
	for _, p := range configPeers {
		cp := normalizeSeededPeer(p)
		s.configPeers[cp.Key()] = cp
	}
	for _, p := range runtimePeers {
		cp := normalizeSeededPeer(p)
		s.runtimePeers[cp.Key()] = cp
	}
	for _, kc := range configKeychains {
		s.configKeychains[kc.Name] = cloneKeychainSpec(kc)
	}
	for _, kc := range runtimeKeychains {
		s.runtimeKeychains[kc.Name] = cloneKeychainSpec(kc)
	}
}

// SeedPendingBootState records, by key, why the start left out each saved
// peer, peer group and dynamic neighbor range that names something it did not
// have. Each must also be in the runtime records SeedBootState and
// SeedPeerGroupBootState get, so the state file keeps it. A pending record is
// listed with its reason and can be deleted. A pending peer is in GoBGP only
// as an administratively down neighbor that holds its address, which its
// deletion deletes; it is listed once, as the pending record. It cannot be
// updated, enabled, disabled or reset, and a new peer or range cannot join a
// pending group; PeerGroupPut replaces a pending group and installs it, and
// its pending members and ranges wait for the next start. dynamicNeighbors
// also has the ranges, of the config or saved, that wait because they cover
// a pending range or an address of unheld, where the start could not add
// the neighbor that holds a pending record's address; a new range that
// covers one is refused. held gives, by address, why the start keeps an
// address closed for a pending policy assignment: the peer there, or a
// neighbor of its own, administratively down, cannot be changed, added or
// deleted until UpdateHeldPeer opens it, and its status gives the reason.
func (s *BgpPeerServer) SeedPendingBootState(peers, groups, dynamicNeighbors, held, unheld map[string]string) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	s.pendingPeers = clonePendingReasons(peers)
	s.pendingPeerGroups = clonePendingReasons(groups)
	s.pendingDynamicNeighbors = clonePendingReasons(dynamicNeighbors)
	s.heldPeers = clonePendingReasons(held)
	s.unheldPeers = clonePendingReasons(unheld)
}

// UpdateHeldPeer sets reason as the reason the start keeps addr closed for
// the pending policy assignments of it, and opens the address once reason
// is empty: a peer there takes the admin state of its record, and the
// neighbor that held an address without one is deleted. The address of a
// pending peer stays closed by the pending peer.
func (s *BgpPeerServer) UpdateHeldPeer(ctx context.Context, addr, reason string) error {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if _, ok := s.heldPeers[addr]; !ok {
		return nil
	}
	if reason != "" {
		s.heldPeers[addr] = reason
		return nil
	}
	delete(s.heldPeers, addr)
	if _, pending := s.pendingPeers[addr]; pending {
		return nil
	}
	delete(s.unheldPeers, addr)
	p, ok := s.runtimePeers[addr]
	if !ok {
		p, ok = s.configPeers[addr]
	}
	if ok {
		if p.AdminDown {
			return nil
		}
		if err := s.mgr.EnablePeer(ctx, addr); err != nil {
			return fmt.Errorf("its peer could not be enabled (%w); it stays administratively down until it is enabled or the next start", err)
		}
		return nil
	}
	if err := s.mgr.DeletePeer(ctx, addr); err != nil && !errors.Is(err, bgp.ErrPeerNotFound) {
		// The neighbor still holds the address: keep refusing changes there,
		// so that nothing enables it. A start without the assignment has
		// no neighbor there.
		err = fmt.Errorf("the neighbor that held the address for a pending policy assignment could not be deleted (%w); it stays administratively down until the next start", err)
		s.heldPeers[addr] = err.Error()
		return err
	}
	return nil
}

// refuseHeldPeerLocked refuses a change of the peer at an address the start
// keeps closed for a pending policy assignment.
func (s *BgpPeerServer) refuseHeldPeerLocked(key string) error {
	reason, ok := s.heldPeers[key]
	if !ok {
		return nil
	}
	return connect.NewError(connect.CodeFailedPrecondition,
		fmt.Errorf("peer %s is held administratively down (%s); put the policy the assignment names again, in the config or with the API, and restart, or set or delete the assignment", key, reason))
}

// clonePendingReasons copies reasons into a map of its own, never nil.
func clonePendingReasons(reasons map[string]string) map[string]string {
	out := make(map[string]string, len(reasons))
	for k, v := range reasons {
		out[k] = v
	}
	return out
}

// refusePendingPeerLocked refuses a change of a pending peer: GoBGP has only
// an administratively down neighbor that holds its address, and the record
// must not change behind the reason it waits for.
func (s *BgpPeerServer) refusePendingPeerLocked(key string) error {
	reason, ok := s.pendingPeers[key]
	if !ok {
		return s.refuseHeldPeerLocked(key)
	}
	return connect.NewError(connect.CodeFailedPrecondition,
		fmt.Errorf("peer %s is pending (%s); give it back what it names, in the config or with the API, and restart; or stop the remote, or a dynamic neighbor range that covers the address, which would take the retrying remote in between, then delete the peer and add it again", key, reason))
}

// refusePendingGroupLocked refuses a new member or range of a pending group.
func (s *BgpPeerServer) refusePendingGroupLocked(name string) error {
	reason, ok := s.pendingPeerGroups[name]
	if !ok {
		return nil
	}
	return connect.NewError(connect.CodeFailedPrecondition,
		fmt.Errorf("peer group %q is pending (%s); put it again to install it", name, reason))
}

// pendingPeerStatusLocked is the status of a pending peer: its saved
// record, never established and administratively down as the neighbor that
// holds its address is, with the reason it waits for and what else holds
// the address, or why no neighbor holds it.
func (s *BgpPeerServer) pendingPeerStatusLocked(key string) (*v1.BgpPeerStatus, bool) {
	reason, ok := s.pendingPeers[key]
	if !ok {
		return nil, false
	}
	if held, ok := s.heldPeers[key]; ok && held != "" {
		reason += "; " + held
	}
	if unheld, ok := s.unheldPeers[key]; ok {
		reason += "; no neighbor holds the address: " + unheld
	}
	p := s.runtimePeers[key]
	st := bgp.PeerStatus{
		Neighbor:          p.Neighbor,
		NeighborInterface: p.NeighborInterface,
		PeerGroup:         p.PeerGroup,
		PeerASN:           p.PeerASN,
		Description:       p.Description,
		LocalAddress:      p.LocalAddress,
		RemotePort:        p.RemotePort,
		HoldTimeSec:       p.HoldTimeSec,
		KeepaliveSec:      p.KeepaliveSec,
		ConnectRetrySec:   p.ConnectRetrySec,
		Families:          slices.Clone(p.Families),
		Passive:           p.Passive,
		AddPathsReceive:   p.AddPathsReceive,
		EbgpMultihop:      p.EbgpMultihop,
		AdminDown:         true,
		AdminState:        "down",
		SessionState:      "idle",
		AuthMode:          p.Auth.Mode.Normalized(),
		AuthConfigured:    p.Auth.IsConfigured(),
		TcpAoKeychain:     p.Auth.TcpAoKeychain,
		TcpAoSendID:       p.Auth.TcpAoSendID,
		PendingReason:     reason,
	}
	if p.Bfd != nil && p.Bfd.Enabled {
		st.BfdEnabled = true
		cp := *p.Bfd
		st.Bfd = &cp
	}
	return peerStatusToProto(st, false, p.Auth.MD5PasswordRef.String()), true
}

func normalizeSeededPeer(p bgp.PeerConfig) bgp.PeerConfig {
	cp := clonePeerConfig(p)
	cp.NeighborInterface = strings.TrimSpace(cp.NeighborInterface)
	cp.PeerGroup = strings.TrimSpace(cp.PeerGroup)
	if cp.NeighborInterface == "" {
		cp.Neighbor = canonicalPeerKey(cp.Neighbor)
	} else {
		cp.Neighbor = ""
	}
	return cp
}

func (s *BgpPeerServer) requireMgr() error {
	if s.mgr == nil {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("BGP speaker is not enabled (start vinberod with --bgp-enabled)"))
	}
	return nil
}

func (s *BgpPeerServer) PeerAdd(ctx context.Context, req *connect.Request[v1.PeerAddRequest]) (*connect.Response[v1.PeerAddResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	pc, err := peerConfigFromProto(req.Msg.GetPeer())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := s.checkNewPeerLocked(pc); err != nil {
		return nil, err
	}
	if err := s.refuseHeldPeerLocked(pc.Key()); err != nil {
		return nil, err
	}
	pc.GracefulRestart = s.cloneGRLocked()
	key := pc.Key()
	// A cancelled request must not stop AddPeer between GoBGP's add and the
	// record below, as for the other peer RPCs.
	if err := s.mgr.AddPeer(context.WithoutCancel(ctx), pc); err != nil {
		return nil, classifyPeerError(err)
	}
	s.runtimePeers[key] = clonePeerConfig(pc)
	if err := s.persistPeersLocked(); err != nil {
		if rerr := s.mgr.DeletePeer(context.WithoutCancel(ctx), key); rerr != nil {
			s.logger.Error("rollback failed after peer add persist error",
				zap.String("neighbor", key), zap.Error(rerr))
		} else {
			delete(s.runtimePeers, key)
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist runtime peer %s: %w", key, err))
	}
	status, err := s.peerStatusProtoLocked(ctx, key)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.PeerAddResponse{Peer: status}), nil
}

func (s *BgpPeerServer) PeerUpdate(ctx context.Context, req *connect.Request[v1.PeerUpdateRequest]) (*connect.Response[v1.PeerUpdateResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	in := req.Msg.GetPeer()
	if key, err := peerUpdateKey(in); err == nil {
		if err := s.refusePendingPeerLocked(key); err != nil {
			return nil, err
		}
	}
	if paths := req.Msg.GetUpdateMask().GetPaths(); len(paths) > 0 {
		merged, err := s.maskedPeerUpdateLocked(in, paths)
		if err != nil {
			return nil, err
		}
		in = merged
	}
	pc, err := peerConfigFromProto(in)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	prev, err := s.checkUpdatablePeerLocked(pc)
	if err != nil {
		return nil, err
	}
	if err := preflightPeerAuth(pc); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	pc.GracefulRestart = s.cloneGRLocked()
	key := pc.Key()
	s.runtimePeers[key] = clonePeerConfig(pc)
	if err := s.persistPeersLocked(); err != nil {
		s.runtimePeers[key] = prev
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist updated peer %s: %w", key, err))
	}
	res, err := s.mgr.UpdatePeer(context.WithoutCancel(ctx), pc, req.Msg.GetDoSoftResetIn())
	if errors.Is(err, bgp.ErrPeerSoftResetFailed) {
		// The update is in effect and saved; only the soft reset in failed.
		return nil, connect.NewError(connect.CodeInternal,
			fmt.Errorf("peer %s updated and saved; run a soft reset in of the peer again: %w", key, err))
	}
	if err != nil {
		s.recoverFailedPeerUpdateLocked(context.WithoutCancel(ctx), prev, pc.AdminDown != prev.AdminDown)
		return nil, classifyPeerError(err)
	}
	status, err := s.peerStatusProtoLocked(ctx, key)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.PeerUpdateResponse{
		Peer:             status,
		NeedsSoftResetIn: res.NeedsSoftResetIn,
	}), nil
}

// recoverFailedPeerUpdateLocked puts the record and GoBGP back to prev after
// a failed UpdatePeer. The update may have reached GoBGP before the step that
// failed (the admin-state wait, the policy overrides), so prev is pushed to a
// peer that is still there as well: otherwise GoBGP would run the new config
// while PeerGet's record and the next start use prev. When the update changed
// the admin state, GoBGP may still hold that change queued (a timed-out wait
// for it), and pushing prev reads the admin state before the queued change
// lands, so prev's admin state is asked for again after it.
func (s *BgpPeerServer) recoverFailedPeerUpdateLocked(ctx context.Context, prev bgp.PeerConfig, adminChanged bool) {
	key := prev.Key()
	_, getErr := s.mgr.GetPeer(ctx, key)
	switch {
	case errors.Is(getErr, bgp.ErrPeerNotFound):
		if addErr := s.mgr.AddPeer(ctx, prev); addErr != nil {
			s.logger.Error("peer disappeared after failed update and restore failed",
				zap.String("neighbor", key), zap.Error(addErr))
			delete(s.runtimePeers, key)
			_ = s.persistPeersLocked()
			return
		}
	case getErr == nil:
		if _, uerr := s.mgr.UpdatePeer(ctx, prev, false); uerr != nil {
			s.logger.Error("failed to put the previous peer config back after update failure",
				zap.String("neighbor", key), zap.Error(uerr))
		}
		if adminChanged {
			s.restoreAdminStateLocked(ctx, key, prev.AdminDown)
		}
	}
	s.runtimePeers[key] = prev
	if perr := s.persistPeersLocked(); perr != nil {
		s.logger.Error("failed to revert persisted peer after update failure",
			zap.String("neighbor", key), zap.Error(perr))
	}
}

func (s *BgpPeerServer) PeerDelete(ctx context.Context, req *connect.Request[v1.PeerDeleteRequest]) (*connect.Response[v1.PeerDeleteResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	neighbor, err := parseNeighborOrInterface(req.Msg.GetNeighbor())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	neighbor = s.resolvePeerStoreKeyLocked(ctx, neighbor)
	if _, isCfg := s.configPeers[neighbor]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("peer %s is declared in config; remove it from vinbero.yml instead", neighbor))
	}
	if err := s.refuseHeldPeerLocked(neighbor); err != nil {
		return nil, err
	}
	prev, ok := s.runtimePeers[neighbor]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("peer %s not found", neighbor))
	}
	delete(s.runtimePeers, neighbor)
	if err := s.persistPeersLocked(); err != nil {
		s.runtimePeers[neighbor] = prev
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist peer delete %s: %w", neighbor, err))
	}
	// A pending peer is held in GoBGP as an administratively down neighbor
	// (the start's holdPendingPeers); deleting the record deletes it.
	pendingReason, wasPending := s.pendingPeers[neighbor]
	delete(s.pendingPeers, neighbor)
	delCtx := context.WithoutCancel(ctx)
	if err := s.mgr.DeletePeer(delCtx, neighbor); err != nil {
		if _, getErr := s.mgr.GetPeer(delCtx, neighbor); errors.Is(getErr, bgp.ErrPeerNotFound) {
			delete(s.unheldPeers, neighbor)
			return connect.NewResponse(&v1.PeerDeleteResponse{}), nil
		}
		s.runtimePeers[neighbor] = prev
		if wasPending {
			s.pendingPeers[neighbor] = pendingReason
		}
		if perr := s.persistPeersLocked(); perr != nil {
			s.logger.Error("failed to revert persisted peer after delete failure",
				zap.String("neighbor", neighbor), zap.Error(perr))
		}
		return nil, classifyPeerError(err)
	}
	delete(s.unheldPeers, neighbor)
	return connect.NewResponse(&v1.PeerDeleteResponse{}), nil
}

func (s *BgpPeerServer) PeerGet(ctx context.Context, req *connect.Request[v1.PeerGetRequest]) (*connect.Response[v1.PeerGetResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	neighbor, err := parseNeighborOrInterface(req.Msg.GetNeighbor())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if status, ok := s.pendingPeerStatusLocked(neighbor); ok {
		return connect.NewResponse(&v1.PeerGetResponse{Peer: status}), nil
	}
	status, err := s.peerStatusProtoLocked(ctx, neighbor)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.PeerGetResponse{Peer: status}), nil
}

func (s *BgpPeerServer) PeerList(ctx context.Context, _ *connect.Request[v1.PeerListRequest]) (*connect.Response[v1.PeerListResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	statuses, err := s.mgr.PeerStatuses(ctx)
	if err != nil {
		return nil, classifyPeerError(err)
	}
	out := make([]*v1.BgpPeerStatus, 0, len(statuses)+len(s.pendingPeers))
	for _, st := range statuses {
		if _, pending := s.pendingPeers[peerStatusStoreKey(st)]; pending {
			// The neighbor that holds a pending peer down: the peer's row
			// below stands for it.
			continue
		}
		out = append(out, s.enrichPeerStatusLocked(st))
	}
	for key := range s.pendingPeers {
		status, _ := s.pendingPeerStatusLocked(key)
		out = append(out, status)
	}
	slices.SortFunc(out, func(a, b *v1.BgpPeerStatus) int {
		if d := cmp.Compare(a.GetNeighbor(), b.GetNeighbor()); d != 0 {
			return d
		}
		return cmp.Compare(a.GetNeighborInterface(), b.GetNeighborInterface())
	})
	return connect.NewResponse(&v1.PeerListResponse{Peers: out}), nil
}

func (s *BgpPeerServer) PeerReset(ctx context.Context, req *connect.Request[v1.PeerResetRequest]) (*connect.Response[v1.PeerResetResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	neighbor, err := parseNeighborOrInterface(req.Msg.GetNeighbor())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	dir, err := resetDirectionFromProto(req.Msg.GetDirection())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := s.refusePendingPeerLocked(neighbor); err != nil {
		return nil, err
	}
	if err := s.mgr.ResetPeer(ctx, neighbor, dir, req.Msg.GetCommunication()); err != nil {
		return nil, classifyPeerError(err)
	}
	return connect.NewResponse(&v1.PeerResetResponse{}), nil
}

func (s *BgpPeerServer) PeerEnable(ctx context.Context, req *connect.Request[v1.PeerEnableRequest]) (*connect.Response[v1.PeerEnableResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	neighbor, err := parseNeighborOrInterface(req.Msg.GetNeighbor())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	neighbor = s.resolvePeerStoreKeyLocked(ctx, neighbor)
	if err := s.refusePendingPeerLocked(neighbor); err != nil {
		return nil, err
	}
	p, isRuntime := s.runtimePeers[neighbor]
	changedAdmin := isRuntime && p.AdminDown
	if changedAdmin {
		p.AdminDown = false
		s.runtimePeers[neighbor] = p
		if err := s.persistPeersLocked(); err != nil {
			p.AdminDown = true
			s.runtimePeers[neighbor] = p
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist peer enable %s: %w", neighbor, err))
		}
	}
	if err := s.mgr.EnablePeer(context.WithoutCancel(ctx), neighbor); err != nil {
		if changedAdmin {
			p.AdminDown = true
			s.runtimePeers[neighbor] = p
			_ = s.persistPeersLocked()
			s.restoreAdminStateLocked(context.WithoutCancel(ctx), neighbor, true)
		}
		return nil, classifyPeerError(err)
	}
	return connect.NewResponse(&v1.PeerEnableResponse{}), nil
}

func (s *BgpPeerServer) PeerDisable(ctx context.Context, req *connect.Request[v1.PeerDisableRequest]) (*connect.Response[v1.PeerDisableResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	neighbor, err := parseNeighborOrInterface(req.Msg.GetNeighbor())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	neighbor = s.resolvePeerStoreKeyLocked(ctx, neighbor)
	if err := s.refusePendingPeerLocked(neighbor); err != nil {
		return nil, err
	}
	p, isRuntime := s.runtimePeers[neighbor]
	changedAdmin := isRuntime && !p.AdminDown
	if changedAdmin {
		p.AdminDown = true
		s.runtimePeers[neighbor] = p
		if err := s.persistPeersLocked(); err != nil {
			p.AdminDown = false
			s.runtimePeers[neighbor] = p
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist peer disable %s: %w", neighbor, err))
		}
	}
	if err := s.mgr.DisablePeer(context.WithoutCancel(ctx), neighbor, req.Msg.GetCommunication()); err != nil {
		if changedAdmin {
			p.AdminDown = false
			s.runtimePeers[neighbor] = p
			_ = s.persistPeersLocked()
			s.restoreAdminStateLocked(context.WithoutCancel(ctx), neighbor, false)
		}
		return nil, classifyPeerError(err)
	}
	return connect.NewResponse(&v1.PeerDisableResponse{}), nil
}

// restoreAdminStateLocked puts a runtime peer's admin state in GoBGP back to
// its record after a failed PeerEnable or PeerDisable. GoBGP may have taken
// the change before the step that failed (the admin-state wait), and the
// record was reverted, so without this the peer would keep the new state
// until the next start brings back the old one. GoBGP's FSM ignores a
// request for the admin state a peer already has.
func (s *BgpPeerServer) restoreAdminStateLocked(ctx context.Context, neighbor string, down bool) {
	if _, err := s.mgr.GetPeer(ctx, neighbor); err != nil {
		if !errors.Is(err, bgp.ErrPeerNotFound) {
			s.logger.Error("failed to look up the peer to put its admin state back after a failed change",
				zap.String("neighbor", neighbor), zap.Bool("admin_down", down), zap.Error(err))
		}
		return
	}
	var err error
	if down {
		err = s.mgr.DisablePeer(ctx, neighbor, "")
	} else {
		err = s.mgr.EnablePeer(ctx, neighbor)
	}
	if err != nil {
		s.logger.Error("failed to put the peer's admin state back after a failed change",
			zap.String("neighbor", neighbor), zap.Bool("admin_down", down), zap.Error(err))
	}
}

func (s *BgpPeerServer) TcpAoKeychainPut(ctx context.Context, req *connect.Request[v1.TcpAoKeychainPutRequest]) (*connect.Response[v1.TcpAoKeychainPutResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	spec, err := keychainSpecFromProto(req.Msg.GetKeychain())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, isCfg := s.configKeychains[spec.Name]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("tcp-ao keychain %q is declared in config; update vinbero.yml instead", spec.Name))
	}
	if err := preflightKeychainSecrets(spec); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := s.checkKeychainKeepsSendIDsLocked(spec); err != nil {
		return nil, err
	}
	prev, hadPrev := s.runtimeKeychains[spec.Name]
	s.runtimeKeychains[spec.Name] = cloneKeychainSpec(spec)
	if err := s.persistKeychainsLocked(); err != nil {
		s.restoreRuntimeKeychainLocked(spec.Name, prev, hadPrev)
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist tcp-ao keychain %q: %w", spec.Name, err))
	}
	if err := s.mgr.PutTcpAoKeychain(ctx, spec); err != nil {
		s.restoreRuntimeKeychainLocked(spec.Name, prev, hadPrev)
		if perr := s.persistKeychainsLocked(); perr != nil {
			s.logger.Error("failed to revert persisted tcp-ao keychain after put failure",
				zap.String("keychain", spec.Name), zap.Error(perr))
		}
		return nil, classifyPeerError(err)
	}
	return connect.NewResponse(&v1.TcpAoKeychainPutResponse{
		Keychain: keychainSpecToProto(spec, false),
	}), nil
}

func (s *BgpPeerServer) restoreRuntimeKeychainLocked(name string, prev auth.TcpAoKeychainSpec, hadPrev bool) {
	if hadPrev {
		s.runtimeKeychains[name] = prev
		return
	}
	delete(s.runtimeKeychains, name)
}

func (s *BgpPeerServer) TcpAoKeychainDelete(ctx context.Context, req *connect.Request[v1.TcpAoKeychainDeleteRequest]) (*connect.Response[v1.TcpAoKeychainDeleteResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Msg.GetName())
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("keychain name is required"))
	}
	if _, isCfg := s.configKeychains[name]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("tcp-ao keychain %q is declared in config; remove it from vinbero.yml instead", name))
	}
	prev, ok := s.runtimeKeychains[name]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("tcp-ao keychain %q not found", name))
	}
	if owner := s.keychainReferencedByLocked(name); owner != "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("tcp-ao keychain %q is referenced by peer %s", name, owner))
	}
	delete(s.runtimeKeychains, name)
	if err := s.persistKeychainsLocked(); err != nil {
		s.runtimeKeychains[name] = prev
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist tcp-ao keychain delete %q: %w", name, err))
	}
	if err := s.mgr.DeleteTcpAoKeychain(context.WithoutCancel(ctx), name); err != nil {
		s.runtimeKeychains[name] = prev
		if perr := s.persistKeychainsLocked(); perr != nil {
			s.logger.Error("failed to revert persisted tcp-ao keychain after delete failure",
				zap.String("keychain", name), zap.Error(perr))
		}
		return nil, classifyPeerError(err)
	}
	return connect.NewResponse(&v1.TcpAoKeychainDeleteResponse{}), nil
}

func (s *BgpPeerServer) TcpAoKeychainList(_ context.Context, _ *connect.Request[v1.TcpAoKeychainListRequest]) (*connect.Response[v1.TcpAoKeychainListResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	out := make([]*v1.BgpTcpAoKeychain, 0, len(s.configKeychains)+len(s.runtimeKeychains))
	for _, kc := range s.configKeychains {
		out = append(out, keychainSpecToProto(kc, true))
	}
	for _, kc := range s.runtimeKeychains {
		out = append(out, keychainSpecToProto(kc, false))
	}
	slices.SortFunc(out, func(a, b *v1.BgpTcpAoKeychain) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})
	return connect.NewResponse(&v1.TcpAoKeychainListResponse{Keychains: out}), nil
}

func (s *BgpPeerServer) BfdStatus(ctx context.Context, _ *connect.Request[v1.BfdStatusRequest]) (*connect.Response[v1.BfdStatusResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	peers, err := s.mgr.ListBfdPeers(ctx)
	if err != nil {
		return nil, classifyPeerError(err)
	}
	out := make([]*v1.BgpBfdPeerState, 0, len(peers))
	for _, p := range peers {
		out = append(out, bfdPeerStateToProto(&p))
	}
	return connect.NewResponse(&v1.BfdStatusResponse{Peers: out}), nil
}

func (s *BgpPeerServer) checkNewPeerLocked(pc bgp.PeerConfig) error {
	key := pc.Key()
	if _, exists := s.configPeers[key]; exists {
		return connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("peer %s already exists (config-owned)", key))
	}
	if _, exists := s.runtimePeers[key]; exists {
		return connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("peer %s already exists", key))
	}
	return s.checkPeerRefsLocked(pc)
}

func (s *BgpPeerServer) checkUpdatablePeerLocked(pc bgp.PeerConfig) (bgp.PeerConfig, error) {
	key := pc.Key()
	if _, isCfg := s.configPeers[key]; isCfg {
		return bgp.PeerConfig{}, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("peer %s is declared in config; update vinbero.yml instead", key))
	}
	prev, ok := s.runtimePeers[key]
	if !ok {
		return bgp.PeerConfig{}, connect.NewError(connect.CodeNotFound, fmt.Errorf("peer %s not found", key))
	}
	if err := s.checkPeerRefsLocked(pc); err != nil {
		return bgp.PeerConfig{}, err
	}
	return prev, nil
}

func (s *BgpPeerServer) checkPeerRefsLocked(pc bgp.PeerConfig) error {
	if pc.PeerGroup != "" {
		pg, ok := s.lookupPeerGroupLocked(pc.PeerGroup)
		if !ok {
			return connect.NewError(connect.CodeFailedPrecondition,
				fmt.Errorf("peer group %q does not exist", pc.PeerGroup))
		}
		if err := s.refusePendingGroupLocked(pc.PeerGroup); err != nil {
			return err
		}
		if err := auth.ValidateMemberGroupAuth(pc.Key(), pc.Auth, pg.Auth); err != nil {
			return connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	return s.checkAuthRefsLocked(pc.Auth)
}

func (s *BgpPeerServer) checkAuthRefsLocked(a auth.PeerAuth) error {
	if a.Mode.Normalized() != auth.AuthModeTCPAO {
		return nil
	}
	kc, ok := s.lookupKeychainLocked(a.TcpAoKeychain)
	if !ok {
		return connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("tcp-ao keychain %q does not exist", a.TcpAoKeychain))
	}
	if !kc.HasSendID(a.TcpAoSendID) {
		return connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("tcp-ao keychain %q does not contain send_id %d", kc.Name, a.TcpAoSendID))
	}
	return nil
}

func (s *BgpPeerServer) lookupKeychainLocked(name string) (auth.TcpAoKeychainSpec, bool) {
	if kc, ok := s.configKeychains[name]; ok {
		return kc, true
	}
	kc, ok := s.runtimeKeychains[name]
	return kc, ok
}

func (s *BgpPeerServer) keychainReferencedByLocked(name string) string {
	for neighbor, p := range s.configPeers {
		if p.Auth.Mode.Normalized() == auth.AuthModeTCPAO && p.Auth.TcpAoKeychain == name {
			return neighbor
		}
	}
	for neighbor, p := range s.runtimePeers {
		if p.Auth.Mode.Normalized() == auth.AuthModeTCPAO && p.Auth.TcpAoKeychain == name {
			return neighbor
		}
	}
	for pgName, pg := range s.configPeerGroups {
		if pg.Auth.Mode.Normalized() == auth.AuthModeTCPAO && pg.Auth.TcpAoKeychain == name {
			return "peer_group:" + pgName
		}
	}
	for pgName, pg := range s.runtimePeerGroups {
		if pg.Auth.Mode.Normalized() == auth.AuthModeTCPAO && pg.Auth.TcpAoKeychain == name {
			return "peer_group:" + pgName
		}
	}
	return ""
}

// checkKeychainKeepsSendIDsLocked refuses a keychain whose keys drop a
// send_id that a peer or peer group of either owner still uses. GoBGP checks
// only the peers it runs, not a pending unnumbered peer, and the next start
// leaves a saved peer whose send_id its keychain lacks pending, so the API
// must not save such a keychain. The walk is over the configured peers and groups,
// not over BGP sessions or routes, as TcpAoKeychainDelete's.
func (s *BgpPeerServer) checkKeychainKeepsSendIDsLocked(kc auth.TcpAoKeychainSpec) error {
	check := func(owner string, a auth.PeerAuth) error {
		if a.Mode.Normalized() != auth.AuthModeTCPAO || a.TcpAoKeychain != kc.Name || kc.HasSendID(a.TcpAoSendID) {
			return nil
		}
		return connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("tcp-ao keychain %q must keep send_id %d, which %s uses", kc.Name, a.TcpAoSendID, owner))
	}
	for _, peers := range []map[string]bgp.PeerConfig{s.configPeers, s.runtimePeers} {
		for neighbor, p := range peers {
			if err := check("peer "+neighbor, p.Auth); err != nil {
				return err
			}
		}
	}
	for _, groups := range []map[string]bgp.PeerGroupConfig{s.configPeerGroups, s.runtimePeerGroups} {
		for name, pg := range groups {
			if err := check("peer group "+name, pg.Auth); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *BgpPeerServer) cloneGRLocked() *bgp.GracefulRestart {
	return s.gr.Clone()
}

func (s *BgpPeerServer) peerStatusProtoLocked(ctx context.Context, neighbor string) (*v1.BgpPeerStatus, error) {
	st, err := s.mgr.GetPeer(ctx, neighbor)
	if err != nil {
		return nil, classifyPeerError(err)
	}
	return s.enrichPeerStatusLocked(st), nil
}

// peerStatusStoreKey is the key the peer of st is saved under: its
// interface for an unnumbered peer, else its address.
func peerStatusStoreKey(st bgp.PeerStatus) string {
	if st.NeighborInterface != "" {
		return st.NeighborInterface
	}
	return canonicalPeerKey(st.Neighbor)
}

func (s *BgpPeerServer) enrichPeerStatusLocked(st bgp.PeerStatus) *v1.BgpPeerStatus {
	key := canonicalPeerKey(st.Neighbor)
	st.Neighbor = key
	if reason, held := s.heldPeers[key]; held && st.PendingReason == "" {
		st.PendingReason = reason
	}
	lookupKey := key
	if st.NeighborInterface != "" {
		lookupKey = st.NeighborInterface
	}
	var (
		configOwned bool
		authRef     string
	)
	if p, ok := s.configPeers[lookupKey]; ok {
		configOwned = true
		authRef = p.Auth.MD5PasswordRef.String()
	} else if p, ok := s.runtimePeers[lookupKey]; ok {
		authRef = p.Auth.MD5PasswordRef.String()
	} else if st.PeerGroup != "" {
		if pg, ok := s.lookupPeerGroupLocked(st.PeerGroup); ok {
			authRef = pg.Auth.MD5PasswordRef.String()
		}
	}
	return peerStatusToProto(st, configOwned, authRef)
}

func (s *BgpPeerServer) persistPeersLocked() error {
	if s.store == nil {
		return nil
	}
	records := make([]netresource.ManagedBgpPeer, 0, len(s.runtimePeers))
	for _, p := range s.runtimePeers {
		records = append(records, PeerConfigToManaged(p))
	}
	return s.store.SaveRuntimeBgpPeers(records)
}

func (s *BgpPeerServer) persistKeychainsLocked() error {
	if s.store == nil {
		return nil
	}
	records := make([]netresource.ManagedTcpAoKeychain, 0, len(s.runtimeKeychains))
	for _, kc := range s.runtimeKeychains {
		records = append(records, KeychainSpecToManaged(kc))
	}
	return s.store.SaveRuntimeTcpAoKeychains(records)
}

// PeerConfigToManaged converts a bgp.PeerConfig into a secret-free persisted
// ManagedBgpPeer record (storing only AuthRef URIs, never raw secrets).
func PeerConfigToManaged(p bgp.PeerConfig) netresource.ManagedBgpPeer {
	fams := make([]string, len(p.Families))
	for i, f := range p.Families {
		fams[i] = string(f)
	}
	neighbor := ""
	if p.NeighborInterface == "" {
		neighbor = canonicalPeerKey(p.Neighbor)
	}
	rec := netresource.ManagedBgpPeer{
		Neighbor:          neighbor,
		NeighborInterface: strings.TrimSpace(p.NeighborInterface),
		PeerGroup:         strings.TrimSpace(p.PeerGroup),
		PeerASN:           p.PeerASN,
		Description:       p.Description,
		LocalAddress:      p.LocalAddress,
		RemotePort:        p.RemotePort,
		HoldTimeSec:       p.HoldTimeSec,
		KeepaliveSec:      p.KeepaliveSec,
		ConnectRetrySec:   p.ConnectRetrySec,
		Families:          fams,
		Passive:           p.Passive,
		PassiveSet:        p.PassiveSet && !p.Passive,
		EbgpMultihopSet:   p.EbgpMultihopSet && p.EbgpMultihop == 0,
		AddPathsReceive:   p.AddPathsReceive,
		EbgpMultihop:      p.EbgpMultihop,
		AdminDown:         p.AdminDown,
	}
	// Older readers reject unknown keys. A true value already overrides
	// the group. For false, the legacy default is explicit off with the
	// member's own families and inheritance otherwise.
	if rec.PeerGroup != "" && !p.AddPathsReceive && p.AddPathsSet != (len(fams) != 0) {
		rec.AddPathsSet = &p.AddPathsSet
	}
	if p.Auth.IsConfigured() {
		rec.Auth = &netresource.ManagedBgpPeerAuth{
			Mode:           string(p.Auth.Mode.Normalized()),
			MD5PasswordRef: p.Auth.MD5PasswordRef.String(),
			TcpAoKeychain:  p.Auth.TcpAoKeychain,
			TcpAoSendID:    p.Auth.TcpAoSendID,
		}
	}
	if p.Bfd != nil && p.Bfd.Enabled {
		rec.Bfd = &netresource.ManagedBgpPeerBfd{
			Enabled:    true,
			MinTxMs:    p.Bfd.MinTxMs,
			MinRxMs:    p.Bfd.MinRxMs,
			Multiplier: p.Bfd.Multiplier,
			Multihop:   p.Bfd.Multihop,
		}
	}
	return rec
}

// KeychainSpecToManaged converts an auth.TcpAoKeychainSpec into a secret-free
// ManagedTcpAoKeychain record.
func KeychainSpecToManaged(kc auth.TcpAoKeychainSpec) netresource.ManagedTcpAoKeychain {
	keys := make([]netresource.ManagedTcpAoKey, len(kc.Keys))
	for i, k := range kc.Keys {
		keys[i] = netresource.ManagedTcpAoKey{
			SendID:            k.SendID,
			ReceiveID:         k.ReceiveID,
			Algorithm:         string(k.Algorithm),
			MasterKeyRef:      k.MasterKeyRef.String(),
			ExcludeTCPOptions: k.ExcludeTCPOptions,
		}
	}
	return netresource.ManagedTcpAoKeychain{
		Name: kc.Name,
		Keys: keys,
	}
}

func classifyPeerError(err error) error {
	switch {
	case errors.Is(err, bgp.ErrSessionNotStarted),
		errors.Is(err, bgp.ErrTCPMD5Unsupported),
		errors.Is(err, bgp.ErrTCPAOUnsupported),
		errors.Is(err, bgp.ErrPeerGroupInUse),
		errors.Is(err, bgp.ErrPolicyNotFound):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, bgp.ErrPeerNotFound),
		errors.Is(err, bgp.ErrPeerGroupNotFound),
		errors.Is(err, bgp.ErrDynamicNeighborNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, bgp.ErrDynamicNeighborOpenImport):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

func preflightPeerAuth(pc bgp.PeerConfig) error {
	if pc.Auth.Mode.Normalized() != auth.AuthModeMD5 {
		return nil
	}
	sec, err := auth.ResolveMD5(pc.Auth.MD5PasswordRef)
	if err != nil {
		return err
	}
	sec.Zero()
	return nil
}

func preflightKeychainSecrets(spec auth.TcpAoKeychainSpec) error {
	for _, k := range spec.Keys {
		sec, err := auth.ResolveTcpAoKey(k.MasterKeyRef)
		if err != nil {
			return fmt.Errorf("tcp-ao keychain %q send_id=%d: %w", spec.Name, k.SendID, err)
		}
		sec.Zero()
	}
	return nil
}

func (s *BgpPeerServer) resolvePeerStoreKeyLocked(ctx context.Context, key string) string {
	if _, ok := s.configPeers[key]; ok {
		return key
	}
	if _, ok := s.runtimePeers[key]; ok {
		return key
	}
	if st, err := s.mgr.GetPeer(ctx, key); err == nil && st.NeighborInterface != "" {
		return st.NeighborInterface
	}
	return key
}

func canonicalPeerKey(raw string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		return addr.Unmap().String()
	}
	return strings.TrimSpace(raw)
}

func parseNeighborIP(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid neighbor address %q: %w", raw, err)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("invalid neighbor address %q: must be a unicast IP", raw)
	}
	return addr.String(), nil
}

func parseNeighborOrInterface(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("neighbor address or interface name is required")
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return "", fmt.Errorf("invalid neighbor address %q: must be a unicast IP", raw)
		}
		return addr.String(), nil
	}
	if err := bgp.ValidateInterfaceName(s); err != nil {
		return "", fmt.Errorf("invalid neighbor address or interface %q: %w", raw, err)
	}
	return s, nil
}

func peerConfigFromProto(in *v1.BgpPeerConfig) (bgp.PeerConfig, error) {
	if in == nil {
		return bgp.PeerConfig{}, errors.New("peer configuration is required")
	}
	rawNeighbor := strings.TrimSpace(in.GetNeighbor())
	iface := strings.TrimSpace(in.GetNeighborInterface())
	pgName := strings.TrimSpace(in.GetPeerGroup())
	if (rawNeighbor == "") == (iface == "") {
		return bgp.PeerConfig{}, errors.New("exactly one of neighbor or neighbor_interface must be set")
	}
	var (
		neighbor string
		err      error
	)
	if rawNeighbor != "" {
		neighbor, err = parseNeighborIP(rawNeighbor)
		if err != nil {
			return bgp.PeerConfig{}, err
		}
	} else if err := bgp.ValidateInterfaceName(iface); err != nil {
		return bgp.PeerConfig{}, err
	}
	if pgName != "" {
		if err := bgp.ValidatePolicyIdentifier("peer group", pgName); err != nil {
			return bgp.PeerConfig{}, err
		}
	}
	if in.GetPeerAsn() == 0 && pgName == "" && iface == "" {
		return bgp.PeerConfig{}, errors.New("peer_asn must be non-zero")
	}
	if in.GetRemotePort() > math.MaxUint16 {
		return bgp.PeerConfig{}, fmt.Errorf("remote_port %d out of range (0..65535)", in.GetRemotePort())
	}
	if in.GetEbgpMultihop() > math.MaxUint8 {
		return bgp.PeerConfig{}, fmt.Errorf("ebgp_multihop %d out of range (0..255)", in.GetEbgpMultihop())
	}
	localAddr, err := parseOptionalAddr(in.GetLocalAddress())
	if err != nil {
		return bgp.PeerConfig{}, fmt.Errorf("local_address: %w", err)
	}
	families, err := parseProtoFamilies(in.GetFamilies())
	if err != nil {
		return bgp.PeerConfig{}, err
	}
	if len(families) == 0 && pgName == "" {
		families = defaultPeerFamilies(neighbor, iface)
	}
	peerAuth, err := peerAuthFromProto(in.GetAuth())
	if err != nil {
		return bgp.PeerConfig{}, fmt.Errorf("auth: %w", err)
	}
	bfdCfg, err := bfdConfigFromProto(in.GetBfd())
	if err != nil {
		return bgp.PeerConfig{}, fmt.Errorf("bfd: %w", err)
	}
	hold, keepalive, connectRetry, err := validatePeerTimers(in.GetHoldTimeSec(), in.GetKeepaliveSec(), in.GetConnectRetrySec(), pgName != "")
	if err != nil {
		return bgp.PeerConfig{}, err
	}
	return bgp.PeerConfig{
		Neighbor:          neighbor,
		NeighborInterface: iface,
		PeerGroup:         pgName,
		PeerASN:           in.GetPeerAsn(),
		Description:       in.GetDescription(),
		LocalAddress:      localAddr,
		RemotePort:        uint16(in.GetRemotePort()),
		HoldTimeSec:       hold,
		KeepaliveSec:      keepalive,
		ConnectRetrySec:   connectRetry,
		Families:          families,
		Passive:           in.GetPassive(),
		PassiveSet:        in.Passive != nil,
		EbgpMultihopSet:   in.EbgpMultihop != nil,
		AddPathsSet:       in.AddPathsReceive != nil,
		AddPathsReceive:   in.GetAddPathsReceive(),
		EbgpMultihop:      uint8(in.GetEbgpMultihop()),
		AdminDown:         in.GetAdminDown(),
		Auth:              peerAuth,
		Bfd:               bfdCfg,
	}, nil
}

func validatePeerTimers(hold, keepalive, connectRetry uint32, hasPeerGroup bool) (uint32, uint32, uint32, error) {
	if !hasPeerGroup {
		hold, keepalive, connectRetry = normalizePeerTimers(hold, keepalive, connectRetry)
	} else if hold > 0 && keepalive == 0 {
		keepalive = hold / 3
	}
	if hold != 0 && (hold < 3 || hold > math.MaxUint16) {
		return 0, 0, 0, fmt.Errorf("hold_time_sec %d out of range (must be 0 or 3..65535)", hold)
	}
	if hold == 0 && keepalive > 0 {
		return 0, 0, 0, errors.New("keepalive_sec requires hold_time_sec to be set")
	}
	if hold > 0 && keepalive >= hold {
		return 0, 0, 0, fmt.Errorf("keepalive_sec %d must be less than hold_time_sec %d", keepalive, hold)
	}
	return hold, keepalive, connectRetry, nil
}

func normalizePeerTimers(hold, keepalive, connectRetry uint32) (uint32, uint32, uint32) {
	if hold == 0 && keepalive == 0 {
		hold = 90
		keepalive = 30
	} else if hold > 0 && keepalive == 0 {
		keepalive = hold / 3
	}
	if connectRetry == 0 {
		connectRetry = 5
	}
	return hold, keepalive, connectRetry
}

func parseOptionalAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// defaultPeerFamilies are the families of a peer outside a peer group that
// names none: IPv4 and IPv6 unicast for an unnumbered peer, the unicast
// family of its address otherwise.
func defaultPeerFamilies(neighbor, iface string) []bgp.Family {
	if iface != "" {
		return []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast}
	}
	return defaultFamiliesForNeighbor(neighbor)
}

func defaultFamiliesForNeighbor(neighbor string) []bgp.Family {
	if addr, err := netip.ParseAddr(neighbor); err == nil && addr.Unmap().Is4() {
		return []bgp.Family{bgp.FamilyIPv4Unicast}
	}
	return []bgp.Family{bgp.FamilyIPv6Unicast}
}

func parseProtoFamilies(names []string) ([]bgp.Family, error) {
	out := make([]bgp.Family, 0, len(names))
	for _, n := range names {
		f, err := bgp.ParseFamily(n)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func peerAuthFromProto(in *v1.BgpPeerAuth) (auth.PeerAuth, error) {
	if in == nil {
		return auth.PeerAuth{Mode: auth.AuthModeNone}, nil
	}
	mode, err := authModeFromProto(in.GetMode())
	if err != nil {
		return auth.PeerAuth{}, err
	}
	if in.GetTcpAoSendId() > math.MaxUint8 {
		return auth.PeerAuth{}, fmt.Errorf("tcp_ao_send_id %d out of range (0..255)", in.GetTcpAoSendId())
	}
	pa := auth.PeerAuth{
		Mode:           mode,
		MD5PasswordRef: auth.AuthRef(in.GetMd5PasswordRef()),
		TcpAoKeychain:  strings.TrimSpace(in.GetTcpAoKeychain()),
		TcpAoSendID:    uint8(in.GetTcpAoSendId()),
	}
	if err := pa.Validate(); err != nil {
		return auth.PeerAuth{}, err
	}
	return pa, nil
}

func bfdConfigFromProto(in *v1.BgpPeerBfdConfig) (*bgp.BfdPeerConfig, error) {
	if in == nil || !in.GetEnabled() {
		return nil, nil
	}
	if in.GetMultiplier() > math.MaxUint8 {
		return nil, fmt.Errorf("multiplier %d out of range (0..255)", in.GetMultiplier())
	}
	const maxMs = math.MaxUint32 / 1000
	if in.GetMinTxMs() > maxMs || in.GetMinRxMs() > maxMs {
		return nil, fmt.Errorf("bfd interval exceeds maximum %d ms", maxMs)
	}
	return &bgp.BfdPeerConfig{
		Enabled:    true,
		MinTxMs:    in.GetMinTxMs(),
		MinRxMs:    in.GetMinRxMs(),
		Multiplier: uint8(in.GetMultiplier()),
		Multihop:   in.GetMultihop(),
	}, nil
}

func keychainSpecFromProto(in *v1.BgpTcpAoKeychain) (auth.TcpAoKeychainSpec, error) {
	if in == nil {
		return auth.TcpAoKeychainSpec{}, errors.New("tcp-ao keychain is required")
	}
	keys := make([]auth.TcpAoKeySpec, 0, len(in.GetKeys()))
	for i, k := range in.GetKeys() {
		if k.GetSendId() > math.MaxUint8 || k.GetReceiveId() > math.MaxUint8 {
			return auth.TcpAoKeychainSpec{}, fmt.Errorf("key[%d]: send_id/receive_id out of range (0..255)", i)
		}
		algo, err := tcpAoAlgorithmFromProto(k.GetAlgorithm())
		if err != nil {
			return auth.TcpAoKeychainSpec{}, fmt.Errorf("key[%d]: %w", i, err)
		}
		ref, err := auth.ParseAuthRef(k.GetMasterKeyRef())
		if err != nil {
			return auth.TcpAoKeychainSpec{}, fmt.Errorf("key[%d]: %w", i, err)
		}
		keys = append(keys, auth.TcpAoKeySpec{
			SendID:            uint8(k.GetSendId()),
			ReceiveID:         uint8(k.GetReceiveId()),
			Algorithm:         algo,
			MasterKeyRef:      ref,
			ExcludeTCPOptions: k.GetExcludeTcpOptions(),
		})
	}
	spec := auth.TcpAoKeychainSpec{
		Name: strings.TrimSpace(in.GetName()),
		Keys: keys,
	}
	if err := spec.Validate(); err != nil {
		return auth.TcpAoKeychainSpec{}, err
	}
	return spec, nil
}

func keychainSpecToProto(kc auth.TcpAoKeychainSpec, configOwned bool) *v1.BgpTcpAoKeychain {
	keys := make([]*v1.BgpTcpAoKey, len(kc.Keys))
	for i, k := range kc.Keys {
		keys[i] = &v1.BgpTcpAoKey{
			SendId:            uint32(k.SendID),
			ReceiveId:         uint32(k.ReceiveID),
			Algorithm:         tcpAoAlgorithmToProto(k.Algorithm),
			MasterKeyRef:      k.MasterKeyRef.String(),
			ExcludeTcpOptions: k.ExcludeTCPOptions,
		}
	}
	return &v1.BgpTcpAoKeychain{
		Name:        kc.Name,
		Keys:        keys,
		ConfigOwned: configOwned,
	}
}

func peerStatusToProto(st bgp.PeerStatus, configOwned bool, authRef string) *v1.BgpPeerStatus {
	fams := make([]string, len(st.Families))
	for i, f := range st.Families {
		fams[i] = string(f)
	}
	counts := make([]*v1.BgpPeerFamilyCount, len(st.FamilyCounts))
	for i, fc := range st.FamilyCounts {
		counts[i] = &v1.BgpPeerFamilyCount{
			Family:     string(fc.Family),
			Received:   fc.Received,
			Accepted:   fc.Accepted,
			Advertised: fc.Advertised,
		}
	}
	out := &v1.BgpPeerStatus{
		Neighbor:          st.Neighbor,
		NeighborInterface: st.NeighborInterface,
		PeerGroup:         st.PeerGroup,
		Dynamic:           st.Dynamic,
		PeerAsn:           st.PeerASN,
		LocalAsn:          st.LocalASN,
		Description:       st.Description,
		LocalAddress:      st.LocalAddress,
		RemotePort:        uint32(st.RemotePort),
		Passive:           st.Passive,
		AdminDown:         st.AdminDown,
		EbgpMultihop:      uint32(st.EbgpMultihop),
		HoldTimeSec:       st.HoldTimeSec,
		KeepaliveSec:      st.KeepaliveSec,
		ConnectRetrySec:   st.ConnectRetrySec,
		AddPathsReceive:   st.AddPathsReceive,
		Families:          fams,
		SessionState:      st.SessionState,
		AdminState:        st.AdminState,
		RouterId:          st.RouterID,
		UptimeUnixSec:     st.UptimeUnixSec,
		DowntimeUnixSec:   st.DowntimeUnixSec,
		Flops:             st.Flops,
		FamilyCounts:      counts,
		Auth: &v1.BgpPeerAuthStatus{
			Mode:          authModeToProto(st.AuthMode),
			Configured:    st.AuthConfigured,
			AuthRef:       authRef,
			TcpAoKeychain: st.TcpAoKeychain,
			TcpAoSendId:   uint32(st.TcpAoSendID),
		},
		ConfigOwned:   configOwned,
		PendingReason: st.PendingReason,
	}
	if st.Bfd != nil && st.Bfd.Enabled {
		out.Bfd = &v1.BgpPeerBfdConfig{
			Enabled:    true,
			MinTxMs:    st.Bfd.MinTxMs,
			MinRxMs:    st.Bfd.MinRxMs,
			Multiplier: uint32(st.Bfd.Multiplier),
			Multihop:   st.Bfd.Multihop,
		}
	}
	if st.BfdState != nil {
		out.BfdState = bfdPeerStateToProto(st.BfdState)
	}
	return out
}

func bfdPeerStateToProto(st *bgp.BfdPeerState) *v1.BgpBfdPeerState {
	if st == nil {
		return nil
	}
	return &v1.BgpBfdPeerState{
		Neighbor:            st.Neighbor,
		SessionState:        st.SessionState,
		RemoteSessionState:  st.RemoteSessionState,
		LocalDiagnostic:     st.LocalDiagnostic,
		RemoteDiagnostic:    st.RemoteDiagnostic,
		LocalDiscriminator:  st.LocalDiscriminator,
		RemoteDiscriminator: st.RemoteDiscriminator,
		FailureTransitions:  st.FailureTransitions,
		LastFailureTime:     st.LastFailureTime,
		RemoteMinRxUsec:     st.RemoteMinRxUsec,
	}
}

func authModeFromProto(m v1.BgpPeerAuthMode) (auth.AuthMode, error) {
	switch m {
	case v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_UNSPECIFIED, v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE:
		return auth.AuthModeNone, nil
	case v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5:
		return auth.AuthModeMD5, nil
	case v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_TCP_AO:
		return auth.AuthModeTCPAO, nil
	default:
		return "", fmt.Errorf("unknown auth mode %v", m)
	}
}

func authModeToProto(m auth.AuthMode) v1.BgpPeerAuthMode {
	switch m.Normalized() {
	case auth.AuthModeMD5:
		return v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5
	case auth.AuthModeTCPAO:
		return v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_TCP_AO
	default:
		return v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE
	}
}

func resetDirectionFromProto(d v1.BgpPeerResetDirection) (bgp.ResetDirection, error) {
	switch d {
	case v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_UNSPECIFIED, v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_HARD:
		return bgp.ResetHard, nil
	case v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_IN:
		return bgp.ResetSoftIn, nil
	case v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_OUT:
		return bgp.ResetSoftOut, nil
	case v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_BOTH:
		return bgp.ResetSoftBoth, nil
	default:
		return 0, fmt.Errorf("unknown reset direction %v", d)
	}
}

func tcpAoAlgorithmFromProto(a v1.BgpTcpAoAlgorithm) (auth.TcpAoAlgorithm, error) {
	switch a {
	case v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96:
		return auth.TcpAoAlgorithmHMACSHA1, nil
	case v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_AES_128_CMAC_96:
		return auth.TcpAoAlgorithmAES128CMAC, nil
	case v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA256_96:
		return auth.TcpAoAlgorithmHMACSHA256_96, nil
	case v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA256_128:
		return auth.TcpAoAlgorithmHMACSHA256128, nil
	default:
		return "", fmt.Errorf("unsupported tcp-ao algorithm %v", a)
	}
}

func tcpAoAlgorithmToProto(a auth.TcpAoAlgorithm) v1.BgpTcpAoAlgorithm {
	parsed, _ := auth.ParseTcpAoAlgorithm(string(a))
	switch parsed {
	case auth.TcpAoAlgorithmHMACSHA1:
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96
	case auth.TcpAoAlgorithmAES128CMAC:
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_AES_128_CMAC_96
	case auth.TcpAoAlgorithmHMACSHA256_96:
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA256_96
	case auth.TcpAoAlgorithmHMACSHA256128:
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA256_128
	default:
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_UNSPECIFIED
	}
}

func clonePeerConfig(p bgp.PeerConfig) bgp.PeerConfig {
	p.Families = slices.Clone(p.Families)
	p.GracefulRestart = p.GracefulRestart.Clone()
	if p.Bfd != nil {
		b := *p.Bfd
		p.Bfd = &b
	}
	return p
}

func cloneKeychainSpec(kc auth.TcpAoKeychainSpec) auth.TcpAoKeychainSpec {
	kc.Keys = slices.Clone(kc.Keys)
	return kc
}
