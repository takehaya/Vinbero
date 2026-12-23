package gobgp

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
)

type dynamicRangeKey struct {
	prefix    string
	peerGroup string
}

type dynamicRangeEntry struct {
	cfg    bgp.DynamicNeighborConfig
	parsed netip.Prefix
}

const dynamicEvictQueueSize = int(bgp.MaxDynamicPeersLimit)

// PutPeerGroup creates or updates a reusable GoBGP PeerGroup with inline
// ApplyPolicy (GoBGP's SetPolicyAssignment rejects peer-group names via
// netip.ParseAddr).
func (s *Session) PutPeerGroup(ctx context.Context, pg bgp.PeerGroupConfig) error {
	norm, err := pg.Normalize()
	if err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.dynMu.Lock()

	srv := s.bgpServer()
	if srv == nil {
		s.dynMu.Unlock()
		return bgp.ErrSessionNotStarted
	}
	if err := s.validatePeerGroupPoliciesLocked(norm); err != nil {
		s.dynMu.Unlock()
		return err
	}
	existing, exists := s.peerGroups[norm.Name]
	if exists {
		if err := s.validatePeerGroupUpdateAgainstDynamicLocked(existing, norm); err != nil {
			s.dynMu.Unlock()
			return err
		}
	}
	if err := withAPIPeerGroup(norm, func(apiPG *gobgpapi.PeerGroup) error {
		if exists {
			_, uerr := srv.UpdatePeerGroup(ctx, &gobgpapi.UpdatePeerGroupRequest{PeerGroup: apiPG})
			return uerr
		}
		return srv.AddPeerGroup(ctx, &gobgpapi.AddPeerGroupRequest{PeerGroup: apiPG})
	}); err != nil {
		s.dynMu.Unlock()
		return fmt.Errorf("put peer group %q: %w", norm.Name, err)
	}
	s.peerGroups[norm.Name] = norm.Clone()
	s.dynMu.Unlock()

	if exists {
		if err := s.reconcilePeerGroupMemberPoliciesLocked(ctx, srv, norm); err != nil {
			return fmt.Errorf("put peer group %q reconcile member policies: %w", norm.Name, err)
		}
	}
	s.logger.Info("BGP peer group saved",
		zap.String("peer_group", norm.Name),
		zap.Uint32("peer_asn", norm.PeerASN),
		zap.Bool("updated", exists),
	)
	return nil
}

// reconcilePeerGroupMemberPoliciesLocked restores the effective per-direction
// policy for every live member of pg after UpdatePeerGroup. GoBGP's
// UpdatePeerGroup re-merges from configuredConf and can overwrite a live
// per-peer SetPolicyAssignment (or miss a member whose earlier per-peer
// override was deleted). Callers hold adminMu and policyMu (not dynMu).
func (s *Session) reconcilePeerGroupMemberPoliciesLocked(ctx context.Context, srv *gobgpsrv.BgpServer, pg bgp.PeerGroupConfig) error {
	var members []string
	if err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		group := p.GetConf().GetPeerGroup()
		if group == "" {
			group = p.GetState().GetPeerGroup()
		}
		if group != pg.Name {
			return
		}
		if addr := canonicalPeerAddr(resolvedAPIPeerAddr(p)); addr != "" {
			members = append(members, addr)
		}
	}); err != nil {
		return fmt.Errorf("list members: %w", err)
	}
	for _, addr := range members {
		for _, dir := range [...]bgp.PolicyDirection{bgp.PolicyDirectionImport, bgp.PolicyDirectionExport} {
			if err := s.applyEffectiveMemberPolicyLocked(ctx, srv, pg, addr, dir); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Session) applyEffectiveMemberPolicyLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	pg bgp.PeerGroupConfig,
	addr string,
	dir bgp.PolicyDirection,
) error {
	if a, ok := s.assignments[bgp.PolicyAssignmentKey{Target: addr, Direction: dir}]; ok {
		return srv.SetPolicyAssignment(ctx, &gobgpapi.SetPolicyAssignmentRequest{
			Assignment: assignmentToAPI(a),
		})
	}
	names, def := pg.ImportPolicies, pg.DefaultImportAction
	if dir == bgp.PolicyDirectionExport {
		names, def = pg.ExportPolicies, pg.DefaultExportAction
	}
	if len(names) > 0 || def != "" {
		pa := peerGroupPolicyAssignment(dir, names, def)
		pa.Name = addr
		return srv.SetPolicyAssignment(ctx, &gobgpapi.SetPolicyAssignmentRequest{Assignment: pa})
	}
	return srv.DeletePolicyAssignment(ctx, &gobgpapi.DeletePolicyAssignmentRequest{
		Assignment: &gobgpapi.PolicyAssignment{
			Name:      addr,
			Direction: policyDirectionToAPI(dir),
		},
		All: true,
	})
}

// DeletePeerGroup removes a PeerGroup if no dynamic neighbor range or active
// peer references it.
func (s *Session) DeletePeerGroup(ctx context.Context, name string) error {
	trimmed := strings.TrimSpace(name)
	if err := bgp.ValidatePolicyIdentifier("peer group", trimmed); err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.dynMu.Lock()
	defer s.dynMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if _, ok := s.peerGroups[trimmed]; !ok {
		return fmt.Errorf("%w: %s", bgp.ErrPeerGroupNotFound, trimmed)
	}
	for rk := range s.dynamicRanges {
		if rk.peerGroup == trimmed {
			return fmt.Errorf("%w: peer group %q is referenced by dynamic neighbor %s",
				bgp.ErrPeerGroupInUse, trimmed, rk.prefix)
		}
	}
	for iface, pending := range s.pendingUnnumbered {
		if pending.PeerGroup == trimmed {
			return fmt.Errorf("%w: peer group %q is referenced by pending unnumbered peer %s",
				bgp.ErrPeerGroupInUse, trimmed, iface)
		}
	}
	if err := srv.DeletePeerGroup(ctx, &gobgpapi.DeletePeerGroupRequest{Name: trimmed}); err != nil {
		if strings.Contains(err.Error(), "is in use") {
			return fmt.Errorf("%w: %v", bgp.ErrPeerGroupInUse, err)
		}
		return fmt.Errorf("delete peer group %q: %w", trimmed, err)
	}
	delete(s.peerGroups, trimmed)
	s.logger.Info("BGP peer group deleted", zap.String("peer_group", trimmed))
	return nil
}

// ListPeerGroups returns all configured PeerGroups sorted by name.
func (s *Session) ListPeerGroups(_ context.Context) ([]bgp.PeerGroupConfig, error) {
	if s.bgpServer() == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	out := make([]bgp.PeerGroupConfig, 0, len(s.peerGroups))
	for _, pg := range s.peerGroups {
		out = append(out, pg.Clone())
	}
	slices.SortFunc(out, func(a, b bgp.PeerGroupConfig) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

// AddDynamicNeighbor registers a CIDR dynamic neighbor range bound to an
// existing PeerGroup. Enforces the open-import DoS guard and tracks the
// MaxDynamicPeers cap for WatchPeer eviction.
func (s *Session) AddDynamicNeighbor(ctx context.Context, dn bgp.DynamicNeighborConfig) error {
	norm, err := dn.Normalize()
	if err != nil {
		return err
	}
	parsedPrefix := netip.MustParsePrefix(norm.Prefix)

	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.dynMu.Lock()
	defer s.dynMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	pg, ok := s.peerGroups[norm.PeerGroup]
	if !ok {
		return fmt.Errorf("%w: %s", bgp.ErrPeerGroupNotFound, norm.PeerGroup)
	}
	if !norm.AllowOpenImport && !pg.HasImportProtection() {
		return fmt.Errorf("%w: peer group %q", bgp.ErrDynamicNeighborOpenImport, norm.PeerGroup)
	}
	if pg.Auth.Mode.Normalized() == auth.AuthModeTCPAO {
		return fmt.Errorf("add dynamic neighbor %s: TCP-AO is not supported on dynamic neighbor peer group %q", norm.Prefix, norm.PeerGroup)
	}
	for rk := range s.dynamicRanges {
		if rk.prefix == norm.Prefix && rk.peerGroup != norm.PeerGroup {
			return fmt.Errorf("add dynamic neighbor %s: prefix already bound to peer group %q", norm.Prefix, rk.peerGroup)
		}
	}
	if err := srv.AddDynamicNeighbor(ctx, &gobgpapi.AddDynamicNeighborRequest{
		DynamicNeighbor: &gobgpapi.DynamicNeighbor{
			Prefix:    norm.Prefix,
			PeerGroup: norm.PeerGroup,
		},
	}); err != nil {
		return fmt.Errorf("add dynamic neighbor %s (peer_group=%s): %w", norm.Prefix, norm.PeerGroup, err)
	}
	rk := dynamicRangeKey{prefix: norm.Prefix, peerGroup: norm.PeerGroup}
	s.dynamicRanges[rk] = dynamicRangeEntry{cfg: norm, parsed: parsedPrefix}
	s.logger.Info("BGP dynamic neighbor range added",
		zap.String("prefix", norm.Prefix),
		zap.String("peer_group", norm.PeerGroup),
		zap.Uint32("max_dynamic_peers", norm.MaxDynamicPeers),
	)
	return nil
}

// DeleteDynamicNeighbor removes a configured dynamic neighbor range.
func (s *Session) DeleteDynamicNeighbor(ctx context.Context, prefix, peerGroup string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(prefix))
	if err != nil {
		return fmt.Errorf("delete dynamic neighbor invalid prefix %q: %w", prefix, err)
	}
	canonPrefix := p.Masked().String()
	pg := strings.TrimSpace(peerGroup)

	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.dynMu.Lock()
	defer s.dynMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	rk, found := s.findDynamicRangeLocked(canonPrefix, pg)
	if !found {
		return fmt.Errorf("%w: %s (peer_group=%s)", bgp.ErrDynamicNeighborNotFound, canonPrefix, pg)
	}
	if err := srv.DeleteDynamicNeighbor(ctx, &gobgpapi.DeleteDynamicNeighborRequest{
		Prefix:    rk.prefix,
		PeerGroup: rk.peerGroup,
	}); err != nil {
		return fmt.Errorf("delete dynamic neighbor %s (peer_group=%s): %w", rk.prefix, rk.peerGroup, err)
	}
	if entry, ok := s.dynamicRanges[rk]; ok {
		for peerAddr := range s.establishedDynamic {
			if a, perr := netip.ParseAddr(peerAddr); perr == nil && entry.parsed.Contains(a.WithZone("").Unmap()) {
				delete(s.establishedDynamic, peerAddr)
			}
		}
	}
	delete(s.dynamicRanges, rk)
	delete(s.admittedDynamic, rk)
	s.logger.Info("BGP dynamic neighbor range deleted",
		zap.String("prefix", rk.prefix),
		zap.String("peer_group", rk.peerGroup),
	)
	return nil
}

// ListDynamicNeighbors returns all configured dynamic neighbor ranges sorted
// by Prefix, then PeerGroup.
func (s *Session) ListDynamicNeighbors(_ context.Context) ([]bgp.DynamicNeighborConfig, error) {
	if s.bgpServer() == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	out := make([]bgp.DynamicNeighborConfig, 0, len(s.dynamicRanges))
	for _, entry := range s.dynamicRanges {
		out = append(out, entry.cfg)
	}
	slices.SortFunc(out, func(a, b bgp.DynamicNeighborConfig) int {
		if c := cmp.Compare(a.Prefix, b.Prefix); c != 0 {
			return c
		}
		return cmp.Compare(a.PeerGroup, b.PeerGroup)
	})
	return out, nil
}

func (s *Session) findDynamicRangeLocked(canonPrefix, pg string) (dynamicRangeKey, bool) {
	if pg != "" {
		rk := dynamicRangeKey{prefix: canonPrefix, peerGroup: pg}
		_, ok := s.dynamicRanges[rk]
		return rk, ok
	}
	for rk := range s.dynamicRanges {
		if rk.prefix == canonPrefix {
			return rk, true
		}
	}
	return dynamicRangeKey{}, false
}

func (s *Session) validatePeerGroupPoliciesLocked(pg bgp.PeerGroupConfig) error {
	for _, name := range pg.ImportPolicies {
		if _, ok := s.policies[name]; !ok {
			return fmt.Errorf("%w: import policy %q on peer group %q", bgp.ErrPolicyNotFound, name, pg.Name)
		}
	}
	for _, name := range pg.ExportPolicies {
		if _, ok := s.policies[name]; !ok {
			return fmt.Errorf("%w: export policy %q on peer group %q", bgp.ErrPolicyNotFound, name, pg.Name)
		}
	}
	return nil
}

func (s *Session) validatePeerGroupUpdateAgainstDynamicLocked(prev, next bgp.PeerGroupConfig) error {
	for rk, entry := range s.dynamicRanges {
		if rk.peerGroup != next.Name {
			continue
		}
		if next.Auth.Mode.Normalized() == auth.AuthModeTCPAO {
			return fmt.Errorf("peer group %q: TCP-AO cannot be enabled while dynamic neighbor %s is attached", next.Name, rk.prefix)
		}
		if !peerAuthEqual(prev.Auth, next.Auth) {
			return fmt.Errorf("%w: peer group %q auth cannot be changed while dynamic neighbor %s is attached; remove dynamic neighbor range(s) first",
				bgp.ErrPeerGroupInUse, next.Name, rk.prefix)
		}
		if !entry.cfg.AllowOpenImport && !next.HasImportProtection() {
			return fmt.Errorf("%w: peer group %q has dynamic neighbor %s without allow_open_import",
				bgp.ErrDynamicNeighborOpenImport, next.Name, rk.prefix)
		}
	}
	return nil
}

func peerAuthEqual(a, b auth.PeerAuth) bool {
	return a.Mode.Normalized() == b.Mode.Normalized() &&
		a.MD5PasswordRef == b.MD5PasswordRef &&
		a.TcpAoKeychain == b.TcpAoKeychain &&
		a.TcpAoSendID == b.TcpAoSendID
}

// policyReferencedByPeerGroup reports the first PeerGroup referencing
// policyName, or "" if none does. Callers may hold adminMu -> policyMu.
func (s *Session) policyReferencedByPeerGroup(policyName string) string {
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	for name, pg := range s.peerGroups {
		if slices.Contains(pg.ImportPolicies, policyName) || slices.Contains(pg.ExportPolicies, policyName) {
			return name
		}
	}
	return ""
}

func withAPIPeerGroup(pg bgp.PeerGroupConfig, fn func(*gobgpapi.PeerGroup) error) error {
	afiSafis, err := familiesToAfiSafis(pg.Families, pg.AddPathsReceive)
	if err != nil {
		return err
	}
	bfdCfg, err := bfdConfigToAPI(pg.Bfd)
	if err != nil {
		return err
	}
	apiPG := &gobgpapi.PeerGroup{
		Conf: &gobgpapi.PeerGroupConf{
			PeerGroupName: pg.Name,
			PeerAsn:       pg.PeerASN,
			// Intentionally omit Description: GoBGP copies PeerGroup.Conf.Description
			// into static member NeighborConfig.Description, and NeighborConfig.Equal
			// includes Description, so passing it would cause description-only
			// PeerGroupPut updates to Cease/reset every member session.
		},
		Timers: &gobgpapi.Timers{
			Config: &gobgpapi.TimersConfig{
				HoldTime:          uint64(pg.HoldTimeSec),
				KeepaliveInterval: uint64(pg.KeepaliveSec),
				ConnectRetry:      uint64(pg.ConnectRetrySec),
			},
		},
		Transport: &gobgpapi.Transport{
			LocalAddress: pg.LocalAddress,
			PassiveMode:  pg.Passive,
		},
		AfiSafis:    afiSafis,
		Bfd:         bfdCfg,
		ApplyPolicy: buildPeerGroupApplyPolicy(pg),
	}
	if pg.EbgpMultihop > 0 {
		apiPG.EbgpMultihop = &gobgpapi.EbgpMultihop{
			Enabled:     true,
			MultihopTtl: uint32(pg.EbgpMultihop),
		}
	}
	sec, err := applyPeerGroupAuth(apiPG, pg.Auth)
	if err != nil {
		return err
	}
	defer sec.Zero()
	return fn(apiPG)
}

func applyPeerGroupAuth(apiPG *gobgpapi.PeerGroup, a auth.PeerAuth) (*auth.Secret, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	switch a.Mode.Normalized() {
	case auth.AuthModeNone:
		return nil, nil
	case auth.AuthModeMD5:
		if err := ProbeTCPMD5(); err != nil {
			return nil, err
		}
		sec, err := auth.ResolveMD5(a.MD5PasswordRef)
		if err != nil {
			return nil, err
		}
		apiPG.Conf.AuthPassword = sec.StringValue()
		return sec, nil
	case auth.AuthModeTCPAO:
		if err := ProbeTCPAO(); err != nil {
			return nil, err
		}
		apiPG.TcpAo = &gobgpapi.TcpAoPeerConfig{
			Keychain: a.TcpAoKeychain,
			SendId:   uint32(a.TcpAoSendID),
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown auth mode %q", a.Mode)
	}
}

func buildPeerGroupApplyPolicy(pg bgp.PeerGroupConfig) *gobgpapi.ApplyPolicy {
	hasImp := len(pg.ImportPolicies) > 0 || pg.DefaultImportAction != ""
	hasExp := len(pg.ExportPolicies) > 0 || pg.DefaultExportAction != ""
	if !hasImp && !hasExp {
		return nil
	}
	ap := &gobgpapi.ApplyPolicy{}
	if hasImp {
		ap.ImportPolicy = peerGroupPolicyAssignment(bgp.PolicyDirectionImport, pg.ImportPolicies, pg.DefaultImportAction)
	}
	if hasExp {
		ap.ExportPolicy = peerGroupPolicyAssignment(bgp.PolicyDirectionExport, pg.ExportPolicies, pg.DefaultExportAction)
	}
	return ap
}

func peerGroupPolicyAssignment(dir bgp.PolicyDirection, names []string, def bgp.RouteDisposition) *gobgpapi.PolicyAssignment {
	pols := make([]*gobgpapi.Policy, 0, len(names))
	for _, n := range names {
		pols = append(pols, &gobgpapi.Policy{Name: n})
	}
	return &gobgpapi.PolicyAssignment{
		Direction:     policyDirectionToAPI(dir),
		Policies:      pols,
		DefaultAction: routeDispositionToAPI(def),
	}
}

// startDynamicPeerWatcher subscribes to GoBGP WatchPeer() events and runs a
// dedicated async eviction worker goroutine so over-cap dynamic peers are
// disconnected via DeletePeer without ever blocking OnPeerUpdate (which would
// deadlock GoBGP's mgmtOperation loop).
func (s *Session) startDynamicPeerWatcher(srv *gobgpsrv.BgpServer) error {
	watchCtx, cancel := context.WithCancel(context.Background())
	evictCh := make(chan string, dynamicEvictQueueSize)
	pendingWake := make(chan struct{}, 1)
	done := make(chan struct{})

	cbs := gobgpsrv.WatchEventMessageCallbacks{
		OnPeerUpdate: func(ev *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
			evictAddr := s.evaluateDynamicPeerEvent(ev)
			if evictAddr == "" {
				return
			}
			select {
			case evictCh <- evictAddr:
			default:
				s.logger.Warn("dynamic peer eviction queue full; dropping eviction",
					zap.String("peer", evictAddr))
			}
		},
	}
	if err := srv.WatchEvent(watchCtx, cbs, gobgpsrv.WatchPeer()); err != nil {
		cancel()
		return fmt.Errorf("watch peer events: %w", err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.runDynamicEvictionWorker(watchCtx, srv, evictCh)
	}()
	go func() {
		defer wg.Done()
		s.runPendingUnnumberedWorker(watchCtx, srv, pendingWake)
	}()
	go func() {
		wg.Wait()
		close(done)
	}()

	s.watchMu.Lock()
	s.watchCancel = cancel
	s.watchDone = done
	s.evictCh = evictCh
	s.pendingWake = pendingWake
	s.watchMu.Unlock()
	return nil
}

func (s *Session) stopDynamicPeerWatcher() <-chan struct{} {
	s.watchMu.Lock()
	cancel := s.watchCancel
	done := s.watchDone
	s.watchCancel = nil
	s.watchDone = nil
	s.evictCh = nil
	s.pendingWake = nil
	s.watchMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return done
}

func (s *Session) runDynamicEvictionWorker(ctx context.Context, srv *gobgpsrv.BgpServer, evictCh <-chan string) {
	for {
		select {
		case <-ctx.Done():
			return
		case peerAddr := <-evictCh:
			if ctx.Err() != nil {
				return
			}
			evictCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := srv.DeletePeer(evictCtx, &gobgpapi.DeletePeerRequest{Address: peerAddr})
			cancel()
			if err != nil {
				s.logger.Debug("evict over-cap dynamic peer returned error",
					zap.String("peer", peerAddr), zap.Error(err))
				continue
			}
			s.logger.Warn("evicted over-cap dynamic BGP peer", zap.String("peer", peerAddr))
		}
	}
}

// evaluateDynamicPeerEvent updates dynamic peer admission state for one
// WatchPeer event and returns the peer address to evict when the peer exceeds
// its range's MaxDynamicPeers cap or lingers in ACTIVE after failing before
// ESTABLISHED (otherwise "" when admitted/ignored/cleaned up).
func (s *Session) evaluateDynamicPeerEvent(ev *apiutil.WatchEventMessage_PeerEvent) string {
	if ev == nil || ev.Type == apiutil.PEER_EVENT_END_OF_INIT {
		return ""
	}
	if ev.Peer.Conf.NeighborInterface != "" {
		return ""
	}
	addr := ev.Peer.State.NeighborAddress
	if !addr.IsValid() {
		return ""
	}
	canon := canonicalPeerAddr(addr.String())
	pg := ev.Peer.State.PeerGroup
	if pg == "" {
		pg = ev.Peer.Conf.PeerGroup
	}

	s.dynMu.Lock()
	defer s.dynMu.Unlock()

	if _, isStatic := s.staticPeers[canon]; isStatic {
		return ""
	}
	state := ev.Peer.State.SessionState
	if state < gobgppkt.BGP_FSM_OPENSENT {
		return s.handleDynamicPreOpenLocked(addr, canon, pg)
	}
	if state == gobgppkt.BGP_FSM_OPENSENT {
		delete(s.establishedDynamic, canon)
	}
	if pg == "" {
		return ""
	}
	rk, entry, ok := s.matchDynamicRangeLocked(addr, pg)
	if !ok {
		return ""
	}
	admitted := s.admittedDynamic[rk]
	if _, already := admitted[canon]; already {
		if state == gobgppkt.BGP_FSM_ESTABLISHED {
			s.establishedDynamic[canon] = struct{}{}
		}
		return ""
	}
	if uint32(len(admitted)) >= entry.cfg.MaxDynamicPeers {
		return canon
	}
	if admitted == nil {
		admitted = make(map[string]struct{})
		s.admittedDynamic[rk] = admitted
	}
	admitted[canon] = struct{}{}
	if state == gobgppkt.BGP_FSM_ESTABLISHED {
		s.establishedDynamic[canon] = struct{}{}
	}
	return ""
}

// handleDynamicPreOpenLocked handles IDLE / CONNECT / ACTIVE transitions for a
// non-static peer. It releases any cap slot and evicts dynamic peers that never
// reached ESTABLISHED so failed handshakes cannot linger in GoBGP's neighborMap
// or lock out MaxDynamicPeers (while preserving previously-established peers
// waiting in graceful-restart helper mode).
func (s *Session) handleDynamicPreOpenLocked(addr netip.Addr, canon, pg string) string {
	s.forgetDynamicPeerLocked(canon)
	if _, wasEst := s.establishedDynamic[canon]; wasEst {
		return ""
	}
	if pg == "" {
		return ""
	}
	if _, _, ok := s.matchDynamicRangeLocked(addr, pg); ok {
		return canon
	}
	return ""
}

func (s *Session) forgetDynamicPeerLocked(canon string) {
	for rk, peers := range s.admittedDynamic {
		delete(peers, canon)
		if len(peers) == 0 {
			delete(s.admittedDynamic, rk)
		}
	}
}

func (s *Session) matchDynamicRangeLocked(addr netip.Addr, pg string) (dynamicRangeKey, dynamicRangeEntry, bool) {
	bare := addr.WithZone("").Unmap()
	var (
		bestKey   dynamicRangeKey
		bestEntry dynamicRangeEntry
		bestBits  = -1
	)
	for rk, entry := range s.dynamicRanges {
		if rk.peerGroup != pg {
			continue
		}
		if entry.parsed.Contains(bare) && entry.parsed.Bits() > bestBits {
			bestBits = entry.parsed.Bits()
			bestKey = rk
			bestEntry = entry
		}
	}
	return bestKey, bestEntry, bestBits >= 0
}
