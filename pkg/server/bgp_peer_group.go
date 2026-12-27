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

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// SeedPeerGroupBootState records config-owned and restored runtime peer groups
// and dynamic neighbor ranges so RPC handlers enforce config ownership.
func (s *BgpPeerServer) SeedPeerGroupBootState(
	configPGs, runtimePGs []bgp.PeerGroupConfig,
	configDNs, runtimeDNs []bgp.DynamicNeighborConfig,
) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	clear(s.configPeerGroups)
	clear(s.runtimePeerGroups)
	clear(s.configDynamicNeighbors)
	clear(s.runtimeDynamicNeighbors)
	for _, pg := range configPGs {
		s.configPeerGroups[pg.Name] = pg.Clone()
	}
	for _, pg := range runtimePGs {
		s.runtimePeerGroups[pg.Name] = pg.Clone()
	}
	for _, dn := range configDNs {
		s.configDynamicNeighbors[dn.Prefix] = dn
	}
	for _, dn := range runtimeDNs {
		s.runtimeDynamicNeighbors[dn.Prefix] = dn
	}
}

func (s *BgpPeerServer) PeerGroupPut(ctx context.Context, req *connect.Request[v1.PeerGroupPutRequest]) (*connect.Response[v1.PeerGroupPutResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	pg, err := peerGroupConfigFromProto(req.Msg.GetPeerGroup())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, isCfg := s.configPeerGroups[pg.Name]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("peer group %q is declared in config; update vinbero.yml instead", pg.Name))
	}
	if err := s.refuseGroupOfWaitingRangeLocked(pg.Name); err != nil {
		return nil, err
	}
	if err := s.checkAuthRefsLocked(pg.Auth); err != nil {
		return nil, err
	}
	if err := preflightAuth(pg.Auth); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := s.checkPeerGroupMemberAuthLocked(pg); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	pg.GracefulRestart = s.cloneGRLocked()
	prev, hadPrev := s.runtimePeerGroups[pg.Name]
	s.runtimePeerGroups[pg.Name] = pg.Clone()
	if err := s.persistPeerGroupsLocked(); err != nil {
		s.restoreRuntimePeerGroupLocked(pg.Name, prev, hadPrev)
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist peer group %q: %w", pg.Name, err))
	}
	if err := s.mgr.PutPeerGroup(context.WithoutCancel(ctx), pg); err != nil {
		s.restoreRuntimePeerGroupLocked(pg.Name, prev, hadPrev)
		if perr := s.persistPeerGroupsLocked(); perr != nil {
			s.logger.Error("failed to revert persisted peer group after put failure",
				zap.String("peer_group", pg.Name), zap.Error(perr))
		}
		return nil, classifyPeerError(err)
	}
	// A pending group is installed now; its pending members and ranges
	// wait for the next start.
	delete(s.pendingPeerGroups, pg.Name)
	return connect.NewResponse(&v1.PeerGroupPutResponse{
		PeerGroup: peerGroupConfigToProto(pg, false),
	}), nil
}

func (s *BgpPeerServer) PeerGroupDelete(ctx context.Context, req *connect.Request[v1.PeerGroupDeleteRequest]) (*connect.Response[v1.PeerGroupDeleteResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Msg.GetName())
	if err := bgp.ValidatePolicyIdentifier("peer group", name); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, isCfg := s.configPeerGroups[name]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("peer group %q is declared in config; remove it from vinbero.yml instead", name))
	}
	prev, ok := s.runtimePeerGroups[name]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("peer group %q not found", name))
	}
	if err := s.refuseGroupOfWaitingRangeLocked(name); err != nil {
		return nil, err
	}
	if ref := s.peerGroupReferencedByLocked(name); ref != "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("peer group %q is referenced by %s", name, ref))
	}
	delete(s.runtimePeerGroups, name)
	if err := s.persistPeerGroupsLocked(); err != nil {
		s.runtimePeerGroups[name] = prev
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist peer group delete %q: %w", name, err))
	}
	if _, pending := s.pendingPeerGroups[name]; pending {
		// GoBGP never had it.
		delete(s.pendingPeerGroups, name)
		return connect.NewResponse(&v1.PeerGroupDeleteResponse{}), nil
	}
	if err := s.mgr.DeletePeerGroup(context.WithoutCancel(ctx), name); err != nil {
		s.runtimePeerGroups[name] = prev
		if perr := s.persistPeerGroupsLocked(); perr != nil {
			s.logger.Error("failed to revert persisted peer group after delete failure",
				zap.String("peer_group", name), zap.Error(perr))
		}
		return nil, classifyPeerError(err)
	}
	return connect.NewResponse(&v1.PeerGroupDeleteResponse{}), nil
}

func (s *BgpPeerServer) PeerGroupList(_ context.Context, _ *connect.Request[v1.PeerGroupListRequest]) (*connect.Response[v1.PeerGroupListResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	out := make([]*v1.BgpPeerGroupConfig, 0, len(s.configPeerGroups)+len(s.runtimePeerGroups))
	for _, pg := range s.configPeerGroups {
		out = append(out, peerGroupConfigToProto(pg, true))
	}
	for _, pg := range s.runtimePeerGroups {
		m := peerGroupConfigToProto(pg, false)
		if reason, ok := s.pendingPeerGroups[pg.Name]; ok {
			m.PendingReason = &reason
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b *v1.BgpPeerGroupConfig) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})
	return connect.NewResponse(&v1.PeerGroupListResponse{PeerGroups: out}), nil
}

func (s *BgpPeerServer) DynamicNeighborAdd(ctx context.Context, req *connect.Request[v1.DynamicNeighborAddRequest]) (*connect.Response[v1.DynamicNeighborAddResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	dn, err := dynamicNeighborConfigFromProto(req.Msg.GetDynamicNeighbor())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, isCfg := s.configDynamicNeighbors[dn.Prefix]; isCfg {
		return nil, connect.NewError(connect.CodeAlreadyExists,
			fmt.Errorf("dynamic neighbor %s already exists (config-owned)", dn.Prefix))
	}
	if _, exists := s.runtimeDynamicNeighbors[dn.Prefix]; exists {
		return nil, connect.NewError(connect.CodeAlreadyExists,
			fmt.Errorf("dynamic neighbor %s already exists", dn.Prefix))
	}
	pg, ok := s.lookupPeerGroupLocked(dn.PeerGroup)
	if !ok {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("peer group %q does not exist", dn.PeerGroup))
	}
	if err := s.refusePendingGroupLocked(dn.PeerGroup); err != nil {
		return nil, err
	}
	if reason := RangeCoverReason(dn.Prefix, s.pendingDynamicNeighbors, s.unheldPeers); reason != "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("dynamic neighbor %s: %s, which GoBGP does not have until a start that takes it in or after it is deleted", dn.Prefix, reason))
	}
	if !dn.AllowOpenImport && !pg.HasImportProtection() {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("%w: peer group %q", bgp.ErrDynamicNeighborOpenImport, dn.PeerGroup))
	}
	if err := s.mgr.AddDynamicNeighbor(ctx, dn); err != nil {
		return nil, classifyPeerError(err)
	}
	s.runtimeDynamicNeighbors[dn.Prefix] = dn
	if err := s.persistDynamicNeighborsLocked(); err != nil {
		if rerr := s.mgr.DeleteDynamicNeighbor(context.WithoutCancel(ctx), dn.Prefix, dn.PeerGroup); rerr != nil {
			s.logger.Error("rollback failed after dynamic neighbor add persist error",
				zap.String("prefix", dn.Prefix), zap.Error(rerr))
		} else {
			delete(s.runtimeDynamicNeighbors, dn.Prefix)
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist dynamic neighbor %s: %w", dn.Prefix, err))
	}
	return connect.NewResponse(&v1.DynamicNeighborAddResponse{
		DynamicNeighbor: dynamicNeighborConfigToProto(dn, false),
	}), nil
}

func (s *BgpPeerServer) DynamicNeighborDelete(ctx context.Context, req *connect.Request[v1.DynamicNeighborDeleteRequest]) (*connect.Response[v1.DynamicNeighborDeleteResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(req.Msg.GetPrefix()))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid prefix %q: %w", req.Msg.GetPrefix(), err))
	}
	prefix := p.Masked().String()
	pg := strings.TrimSpace(req.Msg.GetPeerGroup())
	if _, isCfg := s.configDynamicNeighbors[prefix]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("dynamic neighbor %s is declared in config; remove it from vinbero.yml instead", prefix))
	}
	prev, ok := s.runtimeDynamicNeighbors[prefix]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("dynamic neighbor %s not found", prefix))
	}
	if pg != "" && pg != prev.PeerGroup {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("dynamic neighbor %s belongs to peer group %q, not %q", prefix, prev.PeerGroup, pg))
	}
	delete(s.runtimeDynamicNeighbors, prefix)
	if err := s.persistDynamicNeighborsLocked(); err != nil {
		s.runtimeDynamicNeighbors[prefix] = prev
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist dynamic neighbor delete %s: %w", prefix, err))
	}
	// GoBGP does not have a pending range, or a range that waits for one.
	_, pending := s.pendingDynamicNeighbors[prefix]
	err = s.mgr.DeleteDynamicNeighbor(context.WithoutCancel(ctx), prev.Prefix, prev.PeerGroup)
	if err != nil && !(pending && errors.Is(err, bgp.ErrDynamicNeighborNotFound)) {
		s.runtimeDynamicNeighbors[prefix] = prev
		if perr := s.persistDynamicNeighborsLocked(); perr != nil {
			s.logger.Error("failed to revert persisted dynamic neighbor after delete failure",
				zap.String("prefix", prefix), zap.Error(perr))
		}
		return nil, classifyPeerError(err)
	}
	delete(s.pendingDynamicNeighbors, prefix)
	return connect.NewResponse(&v1.DynamicNeighborDeleteResponse{}), nil
}

func (s *BgpPeerServer) DynamicNeighborList(_ context.Context, _ *connect.Request[v1.DynamicNeighborListRequest]) (*connect.Response[v1.DynamicNeighborListResponse], error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if err := s.requireMgr(); err != nil {
		return nil, err
	}
	out := make([]*v1.BgpDynamicNeighborConfig, 0, len(s.configDynamicNeighbors)+len(s.runtimeDynamicNeighbors))
	for _, owned := range []struct {
		dns    map[string]bgp.DynamicNeighborConfig
		config bool
	}{{s.configDynamicNeighbors, true}, {s.runtimeDynamicNeighbors, false}} {
		for _, dn := range owned.dns {
			m := dynamicNeighborConfigToProto(dn, owned.config)
			if reason, ok := s.pendingDynamicNeighbors[dn.Prefix]; ok {
				m.PendingReason = &reason
			}
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b *v1.BgpDynamicNeighborConfig) int {
		if d := cmp.Compare(a.GetPrefix(), b.GetPrefix()); d != 0 {
			return d
		}
		return cmp.Compare(a.GetPeerGroup(), b.GetPeerGroup())
	})
	return connect.NewResponse(&v1.DynamicNeighborListResponse{DynamicNeighbors: out}), nil
}

// refuseGroupOfWaitingRangeLocked refuses a change of a peer group that a
// waiting range of the config names. GoBGP does not have the range, so it
// cannot check the group against it, and a group the range does not fit
// would stop the next start, which preflights every range of the config.
// The walk is over the pending and waiting ranges only.
func (s *BgpPeerServer) refuseGroupOfWaitingRangeLocked(name string) error {
	for prefix, reason := range s.pendingDynamicNeighbors {
		if dn, ok := s.configDynamicNeighbors[prefix]; ok && dn.PeerGroup == name {
			return connect.NewError(connect.CodeFailedPrecondition,
				fmt.Errorf("cannot change peer group %q while dynamic neighbor range %s of the config waits because %s. Restore the missing dependencies in the config or through the API, or delete the pending record, then restart vinberod", name, prefix, reason))
		}
	}
	return nil
}

func (s *BgpPeerServer) lookupPeerGroupLocked(name string) (bgp.PeerGroupConfig, bool) {
	if pg, ok := s.configPeerGroups[name]; ok {
		return pg, true
	}
	pg, ok := s.runtimePeerGroups[name]
	return pg, ok
}

func (s *BgpPeerServer) restoreRuntimePeerGroupLocked(name string, prev bgp.PeerGroupConfig, hadPrev bool) {
	if hadPrev {
		s.runtimePeerGroups[name] = prev
		return
	}
	delete(s.runtimePeerGroups, name)
}

func (s *BgpPeerServer) checkPeerGroupMemberAuthLocked(pg bgp.PeerGroupConfig) error {
	for _, p := range s.configPeers {
		if p.PeerGroup != pg.Name {
			continue
		}
		if err := auth.ValidateMemberGroupAuth(p.Key(), p.Auth, pg.Auth); err != nil {
			return err
		}
	}
	for _, p := range s.runtimePeers {
		if p.PeerGroup != pg.Name {
			continue
		}
		if err := auth.ValidateMemberGroupAuth(p.Key(), p.Auth, pg.Auth); err != nil {
			return err
		}
	}
	return nil
}

func (s *BgpPeerServer) peerGroupReferencedByLocked(name string) string {
	for key, p := range s.configPeers {
		if p.PeerGroup == name {
			return "peer:" + key
		}
	}
	for key, p := range s.runtimePeers {
		if p.PeerGroup == name {
			return "peer:" + key
		}
	}
	for pfx, dn := range s.configDynamicNeighbors {
		if dn.PeerGroup == name {
			return "dynamic_neighbor:" + pfx
		}
	}
	for pfx, dn := range s.runtimeDynamicNeighbors {
		if dn.PeerGroup == name {
			return "dynamic_neighbor:" + pfx
		}
	}
	return ""
}

func (s *BgpPeerServer) persistPeerGroupsLocked() error {
	if s.store == nil {
		return nil
	}
	records := make([]netresource.ManagedBgpPeerGroup, 0, len(s.runtimePeerGroups))
	for _, pg := range s.runtimePeerGroups {
		records = append(records, PeerGroupConfigToManaged(pg))
	}
	return s.store.SaveRuntimeBgpPeerGroups(records)
}

func (s *BgpPeerServer) persistDynamicNeighborsLocked() error {
	if s.store == nil {
		return nil
	}
	records := make([]netresource.ManagedBgpDynamicNeighbor, 0, len(s.runtimeDynamicNeighbors))
	for _, dn := range s.runtimeDynamicNeighbors {
		records = append(records, DynamicNeighborConfigToManaged(dn))
	}
	return s.store.SaveRuntimeBgpDynamicNeighbors(records)
}

func preflightAuth(a auth.PeerAuth) error {
	if a.Mode.Normalized() != auth.AuthModeMD5 {
		return nil
	}
	sec, err := auth.ResolveMD5(a.MD5PasswordRef)
	if err != nil {
		return err
	}
	sec.Zero()
	return nil
}

// PeerGroupConfigToManaged converts a bgp.PeerGroupConfig into a secret-free
// persisted ManagedBgpPeerGroup (AuthRef URIs only).
func PeerGroupConfigToManaged(pg bgp.PeerGroupConfig) netresource.ManagedBgpPeerGroup {
	fams := make([]string, len(pg.Families))
	for i, f := range pg.Families {
		fams[i] = string(f)
	}
	rec := netresource.ManagedBgpPeerGroup{
		Name:                pg.Name,
		PeerASN:             pg.PeerASN,
		Description:         pg.Description,
		LocalAddress:        pg.LocalAddress,
		HoldTimeSec:         pg.HoldTimeSec,
		KeepaliveSec:        pg.KeepaliveSec,
		ConnectRetrySec:     pg.ConnectRetrySec,
		Families:            fams,
		EbgpMultihop:        pg.EbgpMultihop,
		AddPathsReceive:     pg.AddPathsReceive,
		Passive:             pg.Passive,
		ImportPolicies:      slices.Clone(pg.ImportPolicies),
		ExportPolicies:      slices.Clone(pg.ExportPolicies),
		DefaultImportAction: string(pg.DefaultImportAction),
		DefaultExportAction: string(pg.DefaultExportAction),
	}
	if pg.Auth.IsConfigured() {
		rec.Auth = &netresource.ManagedBgpPeerAuth{
			Mode:           string(pg.Auth.Mode.Normalized()),
			MD5PasswordRef: pg.Auth.MD5PasswordRef.String(),
			TcpAoKeychain:  pg.Auth.TcpAoKeychain,
			TcpAoSendID:    pg.Auth.TcpAoSendID,
		}
	}
	if pg.Bfd != nil && pg.Bfd.Enabled {
		rec.Bfd = &netresource.ManagedBgpPeerBfd{
			Enabled:    true,
			MinTxMs:    pg.Bfd.MinTxMs,
			MinRxMs:    pg.Bfd.MinRxMs,
			Multiplier: pg.Bfd.Multiplier,
			Multihop:   pg.Bfd.Multihop,
		}
	}
	return rec
}

// DynamicNeighborConfigToManaged converts a bgp.DynamicNeighborConfig to a
// persisted ManagedBgpDynamicNeighbor.
func DynamicNeighborConfigToManaged(dn bgp.DynamicNeighborConfig) netresource.ManagedBgpDynamicNeighbor {
	return netresource.ManagedBgpDynamicNeighbor{
		Prefix:          dn.Prefix,
		PeerGroup:       dn.PeerGroup,
		MaxDynamicPeers: dn.MaxDynamicPeers,
		AllowOpenImport: dn.AllowOpenImport,
	}
}

func peerGroupConfigFromProto(in *v1.BgpPeerGroupConfig) (bgp.PeerGroupConfig, error) {
	if in == nil {
		return bgp.PeerGroupConfig{}, errors.New("peer group configuration is required")
	}
	if in.GetEbgpMultihop() > math.MaxUint8 {
		return bgp.PeerGroupConfig{}, fmt.Errorf("ebgp_multihop %d out of range (0..255)", in.GetEbgpMultihop())
	}
	localAddr, err := parseOptionalAddr(in.GetLocalAddress())
	if err != nil {
		return bgp.PeerGroupConfig{}, fmt.Errorf("local_address: %w", err)
	}
	families, err := parseProtoFamilies(in.GetFamilies())
	if err != nil {
		return bgp.PeerGroupConfig{}, err
	}
	peerAuth, err := peerAuthFromProto(in.GetAuth())
	if err != nil {
		return bgp.PeerGroupConfig{}, fmt.Errorf("auth: %w", err)
	}
	bfdCfg, err := bfdConfigFromProto(in.GetBfd())
	if err != nil {
		return bgp.PeerGroupConfig{}, fmt.Errorf("bfd: %w", err)
	}
	hold, keepalive, connectRetry := normalizePeerTimers(in.GetHoldTimeSec(), in.GetKeepaliveSec(), in.GetConnectRetrySec())
	pg := bgp.PeerGroupConfig{
		Name:                in.GetName(),
		PeerASN:             in.GetPeerAsn(),
		Description:         in.GetDescription(),
		LocalAddress:        localAddr,
		HoldTimeSec:         hold,
		KeepaliveSec:        keepalive,
		ConnectRetrySec:     connectRetry,
		Families:            families,
		EbgpMultihop:        uint8(in.GetEbgpMultihop()),
		AddPathsReceive:     in.GetAddPathsReceive(),
		Passive:             in.GetPassive(),
		Auth:                peerAuth,
		Bfd:                 bfdCfg,
		ImportPolicies:      slices.Clone(in.GetImportPolicies()),
		ExportPolicies:      slices.Clone(in.GetExportPolicies()),
		DefaultImportAction: bgp.RouteDisposition(in.GetDefaultImportAction()),
		DefaultExportAction: bgp.RouteDisposition(in.GetDefaultExportAction()),
	}
	return pg.Normalize()
}

func peerGroupConfigToProto(pg bgp.PeerGroupConfig, configOwned bool) *v1.BgpPeerGroupConfig {
	fams := make([]string, len(pg.Families))
	for i, f := range pg.Families {
		fams[i] = string(f)
	}
	out := &v1.BgpPeerGroupConfig{
		Name:                pg.Name,
		PeerAsn:             pg.PeerASN,
		Description:         pg.Description,
		LocalAddress:        pg.LocalAddress,
		HoldTimeSec:         pg.HoldTimeSec,
		KeepaliveSec:        pg.KeepaliveSec,
		ConnectRetrySec:     pg.ConnectRetrySec,
		Families:            fams,
		EbgpMultihop:        uint32(pg.EbgpMultihop),
		AddPathsReceive:     pg.AddPathsReceive,
		Passive:             pg.Passive,
		ImportPolicies:      slices.Clone(pg.ImportPolicies),
		ExportPolicies:      slices.Clone(pg.ExportPolicies),
		DefaultImportAction: string(pg.DefaultImportAction),
		DefaultExportAction: string(pg.DefaultExportAction),
		ConfigOwned:         configOwned,
	}
	if pg.Auth.IsConfigured() {
		out.Auth = &v1.BgpPeerAuth{
			Mode:           authModeToProto(pg.Auth.Mode),
			Md5PasswordRef: pg.Auth.MD5PasswordRef.String(),
			TcpAoKeychain:  pg.Auth.TcpAoKeychain,
			TcpAoSendId:    uint32(pg.Auth.TcpAoSendID),
		}
	}
	if pg.Bfd != nil && pg.Bfd.Enabled {
		out.Bfd = &v1.BgpPeerBfdConfig{
			Enabled:    true,
			MinTxMs:    pg.Bfd.MinTxMs,
			MinRxMs:    pg.Bfd.MinRxMs,
			Multiplier: uint32(pg.Bfd.Multiplier),
			Multihop:   pg.Bfd.Multihop,
		}
	}
	return out
}

func dynamicNeighborConfigFromProto(in *v1.BgpDynamicNeighborConfig) (bgp.DynamicNeighborConfig, error) {
	if in == nil {
		return bgp.DynamicNeighborConfig{}, errors.New("dynamic neighbor configuration is required")
	}
	return (bgp.DynamicNeighborConfig{
		Prefix:          in.GetPrefix(),
		PeerGroup:       in.GetPeerGroup(),
		MaxDynamicPeers: in.GetMaxDynamicPeers(),
		AllowOpenImport: in.GetAllowOpenImport(),
	}).Normalize()
}

func dynamicNeighborConfigToProto(dn bgp.DynamicNeighborConfig, configOwned bool) *v1.BgpDynamicNeighborConfig {
	return &v1.BgpDynamicNeighborConfig{
		Prefix:          dn.Prefix,
		PeerGroup:       dn.PeerGroup,
		MaxDynamicPeers: dn.MaxDynamicPeers,
		AllowOpenImport: dn.AllowOpenImport,
		ConfigOwned:     configOwned,
	}
}

// RangeCoverReason says why a dynamic neighbor range of prefix would admit
// what a pending record keeps closed, or returns "": it covers a pending
// range, or one that waits for it (of the config too), which GoBGP does not
// have, or an address of unheld, where no
// administratively down neighbor holds a pending record's address. GoBGP
// would admit those addresses through the broader range. The walk is over
// the pending records only.
func RangeCoverReason(prefix string, pendingRanges, unheld map[string]string) string {
	if len(pendingRanges)+len(unheld) == 0 {
		return ""
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return ""
	}
	// The smallest key that matches, so that the reason is the same at
	// every start.
	var rng, addr string
	for key := range pendingRanges {
		if q, err := netip.ParsePrefix(key); err == nil && p.Bits() <= q.Bits() && p.Contains(q.Addr()) && (rng == "" || key < rng) {
			rng = key
		}
	}
	if rng != "" {
		return fmt.Sprintf("it covers the pending or waiting dynamic neighbor range %s", rng)
	}
	for key := range unheld {
		if a, err := netip.ParseAddr(key); err == nil && p.Contains(a) && (addr == "" || key < addr) {
			addr = key
		}
	}
	if addr != "" {
		return fmt.Sprintf("it covers %s, the address of a pending record that no administratively down neighbor holds (%s)", addr, unheld[addr])
	}
	return ""
}
