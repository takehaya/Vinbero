package gobgp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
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

type dynamicEvictReq struct {
	addr       string
	checkGhost bool
}

const dynamicEvictQueueSize = int(bgp.MaxDynamicPeersLimit)

// logMsgEvictedOverCapDynamicPeer is logged, with the peer address, each time
// the eviction worker deletes a dynamic peer over its range's cap.
const logMsgEvictedOverCapDynamicPeer = "evicted over-cap dynamic BGP peer"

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

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if err := s.validatePeerGroupPoliciesLocked(norm); err != nil {
		return err
	}
	s.ignoreUnusedSendID(&norm.Auth, zap.String("peer_group", norm.Name))
	if err := s.validatePeerGroupTcpAoKeychain(ctx, srv, norm.Auth); err != nil {
		return fmt.Errorf("put peer group %q: %w", norm.Name, err)
	}
	s.dynMu.Lock()
	existing, exists := s.peerGroups[norm.Name]
	if exists {
		if err := s.validatePeerGroupUpdateAgainstDynamicLocked(existing, norm); err != nil {
			s.dynMu.Unlock()
			return err
		}
	}
	s.dynMu.Unlock()

	var plan *peerGroupUpdatePlan
	if exists {
		var serr error
		plan, serr = s.preparePeerGroupUpdateLocked(ctx, srv, existing, norm)
		if serr != nil {
			return fmt.Errorf("put peer group %q: %w", norm.Name, serr)
		}
		// Preflight group encoding/auth before demoting any down unnumbered
		// member so an unreadable MD5 secret or bad group config leaves state untouched.
		if perr := withAPIPeerGroup(norm, func(*gobgpapi.PeerGroup) error { return nil }); perr != nil {
			return fmt.Errorf("put peer group %q: %w", norm.Name, perr)
		}
		if _, derr := s.demoteUnresolvablePlanMembersLocked(ctx, srv, plan, true); derr != nil {
			return fmt.Errorf("put peer group %q: %w", norm.Name, derr)
		}
	}
	updateCalled := false
	err = withStaticPeerGroup(norm, func(apiPG *gobgpapi.PeerGroup) error {
		if !exists {
			return srv.AddPeerGroup(ctx, &gobgpapi.AddPeerGroupRequest{PeerGroup: apiPG})
		}
		updateCalled = true
		_, uerr := srv.UpdatePeerGroup(ctx, &gobgpapi.UpdatePeerGroupRequest{PeerGroup: apiPG})
		if uerr != nil && isUnnumberedPendingErr(uerr) {
			demoted, derr := s.demoteUnresolvablePlanMembersLocked(ctx, srv, plan, true)
			if errors.Is(derr, errUnnumberedMemberHeld) {
				// GoBGP resolves every member before it changes anything,
				// so the failed update changed nothing (unless an entry
				// went away within GoBGP's own operation); a rollback
				// would demote the held member and reset its session.
				updateCalled = false
				return derr
			}
			if derr == nil && demoted > 0 {
				_, uerr = srv.UpdatePeerGroup(ctx, &gobgpapi.UpdatePeerGroupRequest{PeerGroup: apiPG})
			}
		}
		return uerr
	})
	if err == nil && exists {
		err = s.updateDynamicGroupsLocked(ctx, srv, norm)
	}
	if err != nil {
		if exists && updateCalled {
			s.rollbackPeerGroupUpdateLocked(ctx, srv, existing, plan)
		}
		return fmt.Errorf("put peer group %q: %w", norm.Name, err)
	}

	s.dynMu.Lock()
	s.peerGroups[norm.Name] = norm.Clone()
	retryPending := s.retryPendingGroupMembersNowLocked(norm.Name)
	s.dynMu.Unlock()
	if retryPending {
		s.wakePendingUnnumbered()
	}

	if exists {
		if err := s.finishPeerGroupUpdateLocked(ctx, srv, existing, norm, plan); err != nil {
			return fmt.Errorf("put peer group %q: %w", norm.Name, err)
		}
	}
	s.logger.Info("BGP peer group saved",
		zap.String("peer_group", norm.Name),
		zap.Uint32("peer_asn", norm.PeerASN),
		zap.Bool("updated", exists),
	)
	return nil
}

type peerGroupUpdatePlan struct {
	liveByKey     map[string]*gobgpapi.Peer
	liveAdminDown map[string]bool
	liveMembers   []bgp.PeerConfig
	refresh       []bgp.PeerConfig
}

// preparePeerGroupUpdateLocked snapshots every live member's admin state,
// validates member/group auth compatibility across all static and pending
// members, and preflights members whose transport or AFI/SAFI settings
// must be refreshed against next before UpdatePeerGroup
// mutates GoBGP. Callers hold adminMu and policyMu.
func (s *Session) preparePeerGroupUpdateLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	prev, next bgp.PeerGroupConfig,
) (*peerGroupUpdatePlan, error) {
	liveByKey := make(map[string]*gobgpapi.Peer)
	liveAdminDown := make(map[string]bool)
	if err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		if peerGroupNameOfAPI(p) != next.Name {
			return
		}
		addr := canonicalPeerAddr(resolvedAPIPeerAddr(p))
		if addr != "" {
			liveAdminDown[addr] = isPeerAdminDown(p)
			liveByKey[addr] = p
		}
		if iface := p.GetConf().GetNeighborInterface(); iface != "" {
			liveByKey[iface] = p
		}
	}); err != nil {
		return nil, fmt.Errorf("snapshot members: %w", err)
	}

	s.dynMu.Lock()
	allMembers, pendingMembers := s.collectPeerGroupMembersLocked(next.Name)
	s.dynMu.Unlock()

	for _, member := range pendingMembers {
		if err := auth.ValidateMemberGroupAuth(member.Key(), member.Auth, next.Auth); err != nil {
			return nil, fmt.Errorf("%w: %v", bgp.ErrPeerGroupInUse, err)
		}
	}
	var (
		liveMembers []bgp.PeerConfig
		refresh     []bgp.PeerConfig
	)
	for _, member := range allMembers {
		if err := auth.ValidateMemberGroupAuth(member.Key(), member.Auth, next.Auth); err != nil {
			return nil, fmt.Errorf("%w: %v", bgp.ErrPeerGroupInUse, err)
		}
		live := liveByKey[member.Key()]
		if live == nil {
			continue
		}
		liveMembers = append(liveMembers, member)
		if !memberNeedsGroupRefresh(live, member, &prev, &next) {
			continue
		}
		if err := withAPIPeer(member, &next, func(*gobgpapi.Peer) error { return nil }); err != nil {
			return nil, fmt.Errorf("preflight member %s: %w", member.Key(), err)
		}
		refresh = append(refresh, member)
	}
	return &peerGroupUpdatePlan{
		liveByKey:     liveByKey,
		liveAdminDown: liveAdminDown,
		liveMembers:   liveMembers,
		refresh:       refresh,
	}, nil
}

// demoteUnresolvablePlanMembersLocked moves any live unnumbered member in plan
// whose interface is down or whose IPv6 link-local neighbor is unresolved back
// into pendingUnnumbered before GoBGP's UpdatePeerGroup re-merges members. A
// member whose session is Established on a link that is up
// (unnumberedSessionHoldsLink) would fail GoBGP's update: with refuseHeld,
// the first such member's lookup error is returned before any member is
// demoted, so that the update changes nothing. Without it (the rollback,
// whose update must succeed to bring GoBGP back to the previous group) such
// a member is demoted too.
func (s *Session) demoteUnresolvablePlanMembersLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	plan *peerGroupUpdatePlan,
	refuseHeld bool,
) (int, error) {
	if plan == nil || len(plan.liveMembers) == 0 {
		return 0, nil
	}
	type demotion struct {
		member bgp.PeerConfig
		cause  error
	}
	var demote []demotion
	keptLive := make([]bgp.PeerConfig, 0, len(plan.liveMembers))
	for _, member := range plan.liveMembers {
		iface := member.NeighborInterface
		if iface == "" {
			keptLive = append(keptLive, member)
			continue
		}
		lerr := unnumberedLinkLookupErr(iface)
		if lerr == nil {
			keptLive = append(keptLive, member)
			continue
		}
		if refuseHeld && unnumberedSessionHoldsLink(plan.liveByKey[iface], iface) {
			return 0, fmt.Errorf("member %s: %w: %w", iface, errUnnumberedMemberHeld, lerr)
		}
		demote = append(demote, demotion{member: member, cause: lerr})
	}
	demotedKeys := make(map[string]struct{}, len(demote))
	for _, d := range demote {
		iface := d.member.NeighborInterface
		live := plan.liveByKey[iface]
		resolved := resolvedAPIPeerAddr(live)
		demoted := clonePeerConfig(d.member)
		demoted.AdminDown = isPeerAdminDown(live)
		if err := s.demoteLiveUnnumberedLocked(ctx, srv, iface, resolved, demoted, d.cause); err != nil {
			return len(demotedKeys), err
		}
		demotedKeys[iface] = struct{}{}
	}
	plan.liveMembers = keptLive
	if len(demotedKeys) == 0 {
		return 0, nil
	}
	keptRefresh := plan.refresh[:0]
	for _, member := range plan.refresh {
		if _, wasDemoted := demotedKeys[member.Key()]; !wasDemoted {
			keptRefresh = append(keptRefresh, member)
		}
	}
	plan.refresh = keptRefresh
	return len(demotedKeys), nil
}

func (s *Session) validatePeerGroupTcpAoKeychain(ctx context.Context, srv *gobgpsrv.BgpServer, a auth.PeerAuth) error {
	if a.Mode.Normalized() != auth.AuthModeTCPAO {
		return nil
	}
	kc, found, err := s.lookupTcpAoKeychain(ctx, srv, a.TcpAoKeychain)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("TCP-AO keychain %q does not exist", a.TcpAoKeychain)
	}
	for _, k := range kc.GetKeys() {
		if uint8(k.GetSendId()) == a.TcpAoSendID {
			return nil
		}
	}
	return fmt.Errorf("TCP-AO keychain %q has no key with send_id %d", a.TcpAoKeychain, a.TcpAoSendID)
}

func memberNeedsGroupRefresh(live *gobgpapi.Peer, member bgp.PeerConfig, prev, next *bgp.PeerGroupConfig) bool {
	if live == nil {
		return false
	}
	before, after := inheritMemberSettings(member, prev), inheritMemberSettings(member, next)
	if before.Passive != after.Passive || before.EbgpMultihop != after.EbgpMultihop {
		return true
	}
	prevExplicit := defaultPeerFamilies(member, prev) != nil
	nextExplicit := defaultPeerFamilies(member, next) != nil
	if !prevExplicit && !nextExplicit {
		return false
	}
	if prevExplicit != nextExplicit {
		return true
	}
	// An explicit AFI/SAFI list also carries inherited per-family GR.
	if member.GracefulRestart == nil && !reflect.DeepEqual(prev.GracefulRestart, next.GracefulRestart) {
		return true
	}
	wantFams := effectivePeerFamilies(member, next)
	st := peerStatusFromAPI(live)
	if st.AddPathsReceive != after.AddPathsReceive || len(st.Families) != len(wantFams) {
		return true
	}
	for _, f := range wantFams {
		if !slices.Contains(st.Families, f) {
			return true
		}
	}
	return false
}

// finishPeerGroupUpdateLocked refreshes members whose settings changed
// and ALWAYS runs member admin-state + policy reconciliation (collecting errors
// instead of returning early). On any failure it rolls GoBGP and s.peerGroups
// back to prev and re-reconciles so daemon state, GoBGP, and server persistence
// stay aligned.
func (s *Session) finishPeerGroupUpdateLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	prev, next bgp.PeerGroupConfig,
	plan *peerGroupUpdatePlan,
) error {
	var errs []error
	for _, member := range plan.refresh {
		if err := s.refreshGroupMemberLocked(ctx, srv, member, &next); err != nil {
			// A transport or family change resets the member's session anyway, so a
			// member whose neighbor cannot be looked up is demoted even
			// when its session is Established.
			if member.NeighborInterface != "" && isUnnumberedPendingErr(err) {
				resolved := resolvedAPIPeerAddr(plan.liveByKey[member.NeighborInterface])
				demoted := clonePeerConfig(member)
				demoted.AdminDown = isPeerAdminDown(plan.liveByKey[member.NeighborInterface])
				if derr := s.demoteLiveUnnumberedLocked(ctx, srv, member.NeighborInterface, resolved, demoted, err); derr != nil {
					errs = append(errs, fmt.Errorf("refresh member %s: %w", member.Key(), derr))
				}
				continue
			}
			errs = append(errs, fmt.Errorf("refresh member %s: %w", member.Key(), err))
		}
	}
	if err := s.reconcilePeerGroupMembersLocked(ctx, srv, next, plan.liveAdminDown); err != nil {
		errs = append(errs, fmt.Errorf("reconcile members: %w", err))
	}
	if len(errs) == 0 {
		return nil
	}
	s.rollbackPeerGroupUpdateLocked(ctx, srv, prev, plan)
	return errors.Join(errs...)
}

func (s *Session) rollbackPeerGroupUpdateLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	prev bgp.PeerGroupConfig,
	plan *peerGroupUpdatePlan,
) {
	rbCtx := context.WithoutCancel(ctx)
	if _, derr := s.demoteUnresolvablePlanMembersLocked(rbCtx, srv, plan, false); derr != nil {
		s.logger.Error("failed to demote unresolvable unnumbered members during peer group rollback",
			zap.String("peer_group", prev.Name), zap.Error(derr))
	}
	if err := s.updateDynamicGroupsLocked(rbCtx, srv, prev); err != nil {
		s.logger.Error("failed to roll back dynamic peer groups", zap.String("peer_group", prev.Name), zap.Error(err))
	}
	if err := withStaticPeerGroup(prev, func(apiPG *gobgpapi.PeerGroup) error {
		_, uerr := srv.UpdatePeerGroup(rbCtx, &gobgpapi.UpdatePeerGroupRequest{PeerGroup: apiPG})
		return uerr
	}); err != nil {
		s.logger.Error("failed to roll back GoBGP peer group after member update error",
			zap.String("peer_group", prev.Name), zap.Error(err))
		return
	}
	s.dynMu.Lock()
	s.peerGroups[prev.Name] = prev.Clone()
	s.dynMu.Unlock()
	s.restoreMissingPeerGroupMembersLocked(rbCtx, srv, prev, plan.liveMembers, plan.liveAdminDown)
	for _, member := range plan.refresh {
		if err := s.refreshGroupMemberLocked(rbCtx, srv, member, &prev); err != nil {
			s.logger.Error("failed to roll back group member after peer group error",
				zap.String("peer", member.Key()), zap.Error(err))
		}
	}
	if err := s.reconcilePeerGroupMembersLocked(rbCtx, srv, prev, plan.liveAdminDown); err != nil {
		s.logger.Error("failed to reconcile members after peer group rollback",
			zap.String("peer_group", prev.Name), zap.Error(err))
	}
}

func (s *Session) restoreMissingPeerGroupMembersLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	prev bgp.PeerGroupConfig,
	liveMembers []bgp.PeerConfig,
	liveAdminDown map[string]bool,
) {
	if len(liveMembers) == 0 {
		return
	}
	present := make(map[string]struct{})
	if err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		if addr := canonicalPeerAddr(resolvedAPIPeerAddr(p)); addr != "" {
			present[addr] = struct{}{}
		}
		if iface := p.GetConf().GetNeighborInterface(); iface != "" {
			present[iface] = struct{}{}
		}
	}); err != nil {
		s.logger.Error("failed to list members during peer group rollback",
			zap.String("peer_group", prev.Name), zap.Error(err))
		return
	}
	for _, member := range liveMembers {
		if _, ok := present[member.Key()]; ok {
			continue
		}
		s.reAddVanishedMemberLocked(ctx, srv, prev, member, liveAdminDown)
	}
}

func (s *Session) reAddVanishedMemberLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	prev bgp.PeerGroupConfig,
	member bgp.PeerConfig,
	liveAdminDown map[string]bool,
) {
	reAdd := clonePeerConfig(member)
	key := reAdd.Key()
	numbered := reAdd.NeighborInterface == ""
	if wantDown, ok := liveAdminDown[key]; ok {
		reAdd.AdminDown = wantDown
	} else if !numbered {
		s.dynMu.Lock()
		prevResolved := s.unnumberedAddrs[key]
		s.dynMu.Unlock()
		if wantDown, ok := liveAdminDown[prevResolved]; ok {
			reAdd.AdminDown = wantDown
		}
	}
	err := withAPIPeer(reAdd, &prev, func(peer *gobgpapi.Peer) error {
		if numbered {
			peer.ApplyPolicy = s.buildPeerApplyPolicyLocked(key)
			return srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer})
		}
		return addUnnumberedPeerWithPrime(ctx, srv, peer, reAdd.NeighborInterface)
	})
	if err != nil {
		if !numbered && isUnnumberedPendingErr(err) {
			s.queuePendingUnnumbered(key, reAdd, err)
			return
		}
		s.logger.Error("failed to restore vanished member after peer group rollback",
			zap.String("peer", key), zap.String("peer_group", prev.Name), zap.Error(err))
		return
	}
	resolved := s.recordAddedPeer(ctx, srv, key, numbered)
	if reAdd.AdminDown {
		_ = s.waitPeerAdminState(ctx, srv, resolved, true)
	}
}

func peerGroupNameOfAPI(p *gobgpapi.Peer) string {
	if g := p.GetConf().GetPeerGroup(); g != "" {
		return publicGroupName(g)
	}
	return publicGroupName(p.GetState().GetPeerGroup())
}

func (s *Session) collectPeerGroupMembersLocked(groupName string) (live, pending []bgp.PeerConfig) {
	for key, p := range s.peerGroupMembers {
		if p.PeerGroup != groupName {
			continue
		}
		if _, isPending := s.pendingUnnumbered[key]; isPending {
			continue
		}
		live = append(live, clonePeerConfig(p))
	}
	for _, p := range s.pendingUnnumbered {
		if p.PeerGroup == groupName {
			pending = append(pending, clonePeerConfig(p))
		}
	}
	return live, pending
}

func (s *Session) refreshGroupMemberLocked(ctx context.Context, srv *gobgpsrv.BgpServer, p bgp.PeerConfig, pg *bgp.PeerGroupConfig) error {
	key := p.Key()
	existing, resolved, err := s.resolveLivePeer(ctx, srv, key, false)
	if err != nil || existing == nil {
		return err
	}
	if resolved == "" {
		resolved = key
	}
	return withAPIPeer(p, pg, func(peer *gobgpapi.Peer) error {
		if existing.GetConf() != nil {
			peer.Conf.AdminDown = existing.GetConf().GetAdminDown()
		}
		peer.ApplyPolicy = s.buildPeerApplyPolicyLocked(resolved)
		_, uerr := srv.UpdatePeer(ctx, &gobgpapi.UpdatePeerRequest{Peer: peer})
		return uerr
	})
}

// reconcilePeerGroupMembersLocked restores live admin state and effective
// per-direction policies for every live member of pg after UpdatePeerGroup,
// collecting all per-member errors rather than stopping at the first failure.
// Callers hold adminMu and policyMu.
func (s *Session) reconcilePeerGroupMembersLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	pg bgp.PeerGroupConfig,
	liveAdminDown map[string]bool,
) error {
	var members []*gobgpapi.Peer
	if err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		if peerGroupNameOfAPI(p) == pg.Name {
			members = append(members, p)
		}
	}); err != nil {
		return fmt.Errorf("list members: %w", err)
	}
	return s.reconcileListedPeerGroupMembersLocked(ctx, srv, pg, members, liveAdminDown)
}

// reconcileListedPeerGroupMembersLocked reconciles the members of pg that one
// ListPeer returned. A dynamic neighbor can leave GoBGP after that ListPeer:
// GoBGP deletes it when its session ends, and the eviction worker deletes it
// without adminMu. The calls made for it then fail ("not found peer",
// "doesn't exist"); a member that is no longer in GoBGP has nothing left to
// reconcile, so its errors are dropped instead of failing the update. A static
// member cannot leave meanwhile: every path that deletes one holds adminMu.
// Callers hold adminMu and policyMu.
func (s *Session) reconcileListedPeerGroupMembersLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	pg bgp.PeerGroupConfig,
	members []*gobgpapi.Peer,
	liveAdminDown map[string]bool,
) error {
	var errs []error
	for _, p := range members {
		liveAddr := resolvedAPIPeerAddr(p)
		addr := canonicalPeerAddr(liveAddr)
		if addr == "" {
			continue
		}
		merr := s.reconcilePeerGroupMemberLocked(ctx, srv, pg, addr, p, liveAdminDown)
		if merr == nil {
			continue
		}
		if s.peerLeftGoBGP(ctx, srv, liveAddr) {
			s.logger.Debug("peer group member left GoBGP during the update",
				zap.String("peer_group", pg.Name), zap.String("peer", addr), zap.Error(merr))
			continue
		}
		errs = append(errs, merr)
	}
	return errors.Join(errs...)
}

// reconcilePeerGroupMemberLocked restores the admin state the update wants for
// the member at addr (when liveAdminDown has it) and applies its effective
// import and export policy, joining the errors of both. Callers hold adminMu
// and policyMu.
func (s *Session) reconcilePeerGroupMemberLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	pg bgp.PeerGroupConfig,
	addr string,
	p *gobgpapi.Peer,
	liveAdminDown map[string]bool,
) error {
	var errs []error
	if wantDown, ok := liveAdminDown[addr]; ok {
		if err := s.reconcilePeerAdminState(ctx, srv, addr, p, wantDown); err != nil {
			errs = append(errs, fmt.Errorf("reconcile admin state %s: %w", addr, err))
		}
	}
	for _, dir := range [...]bgp.PolicyDirection{bgp.PolicyDirectionImport, bgp.PolicyDirectionExport} {
		if err := s.applyEffectiveMemberPolicyLocked(ctx, srv, pg, addr, dir); err != nil {
			errs = append(errs, fmt.Errorf("reconcile %s policy %s: %w", dir, addr, err))
		}
	}
	return errors.Join(errs...)
}

// peerLeftGoBGP reports whether no peer at liveAddr, the address as GoBGP
// reported it, is in GoBGP now. It asks for that address alone: unlike
// resolveLivePeer it never lists every peer, so many members leaving at once
// cost no more than one lookup each. A failed lookup counts as present, so
// its caller keeps the error it had.
func (s *Session) peerLeftGoBGP(ctx context.Context, srv *gobgpsrv.BgpServer, liveAddr string) bool {
	found := false
	err := srv.ListPeer(context.WithoutCancel(ctx), &gobgpapi.ListPeerRequest{Address: liveAddr}, func(*gobgpapi.Peer) {
		found = true
	})
	return err == nil && !found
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

// reconcilePeerPolicyOverrides re-applies effective per-direction policies for
// a PeerGroup member after AddPeer/UpdatePeer whenever a per-peer assignment
// exists. GoBGP's overwriteConfig treats an empty per-peer policy list as unset
// and fills in the group's list, which would otherwise re-enable group policies
// on a quarantined member (e.g. policies: [], default: reject).
// Callers hold adminMu and must NOT hold policyMu or dynMu.
func (s *Session) reconcilePeerPolicyOverrides(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	pg *bgp.PeerGroupConfig,
	resolved string,
) error {
	if pg == nil || resolved == "" {
		return nil
	}
	canon := canonicalPeerAddr(resolved)
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	_, hasImp := s.assignments[bgp.PolicyAssignmentKey{Target: canon, Direction: bgp.PolicyDirectionImport}]
	_, hasExp := s.assignments[bgp.PolicyAssignmentKey{Target: canon, Direction: bgp.PolicyDirectionExport}]
	if !hasImp && !hasExp {
		return nil
	}
	var errs []error
	for _, dir := range [...]bgp.PolicyDirection{bgp.PolicyDirectionImport, bgp.PolicyDirectionExport} {
		if err := s.applyEffectiveMemberPolicyLocked(ctx, srv, *pg, canon, dir); err != nil {
			errs = append(errs, fmt.Errorf("reconcile %s policy %s: %w", dir, canon, err))
		}
	}
	return errors.Join(errs...)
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
	for _, suffix := range []string{"/v4", "/v6", ""} {
		name := trimmed + suffix
		if suffix != "" && !s.dynamicGroups[name] {
			continue
		}
		if err := srv.DeletePeerGroup(ctx, &gobgpapi.DeletePeerGroupRequest{Name: name}); err != nil {
			if strings.Contains(err.Error(), "is in use") {
				return fmt.Errorf("%w: %v", bgp.ErrPeerGroupInUse, err)
			}
			return fmt.Errorf("delete peer group %q: %w", trimmed, err)
		}
		delete(s.dynamicGroups, name)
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
	name := dynamicGroupName(pg.Name, parsedPrefix)
	if !s.dynamicGroups[name] {
		pg.Name = name
		if err := s.withDynamicPeerGroup(pg, func(group *gobgpapi.PeerGroup) error {
			return srv.AddPeerGroup(ctx, &gobgpapi.AddPeerGroupRequest{PeerGroup: group})
		}); err != nil {
			return fmt.Errorf("add dynamic peer group %q: %w", norm.PeerGroup, err)
		}
		s.dynamicGroups[name] = true
	}
	if err := srv.AddDynamicNeighbor(ctx, &gobgpapi.AddDynamicNeighborRequest{
		DynamicNeighbor: &gobgpapi.DynamicNeighbor{
			Prefix:    norm.Prefix,
			PeerGroup: name,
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

// DeleteDynamicNeighbor removes a configured dynamic neighbor range and
// disconnects any live dynamic sessions admitted through it so deleted ranges
// cut off peers immediately and do not strand sessions blocking PeerGroupDelete.
func (s *Session) DeleteDynamicNeighbor(ctx context.Context, prefix, peerGroup string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(prefix))
	if err != nil {
		return fmt.Errorf("delete dynamic neighbor invalid prefix %q: %w", prefix, err)
	}
	canonPrefix := p.Masked().String()
	pg := strings.TrimSpace(peerGroup)

	s.adminMu.Lock()
	defer s.adminMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	s.dynMu.Lock()
	rk, found := s.findDynamicRangeLocked(canonPrefix, pg)
	s.dynMu.Unlock()
	if !found {
		return fmt.Errorf("%w: %s (peer_group=%s)", bgp.ErrDynamicNeighborNotFound, canonPrefix, pg)
	}
	if err := srv.DeleteDynamicNeighbor(ctx, &gobgpapi.DeleteDynamicNeighborRequest{
		Prefix:    rk.prefix,
		PeerGroup: dynamicGroupName(rk.peerGroup, p),
	}); err != nil {
		return fmt.Errorf("delete dynamic neighbor %s (peer_group=%s): %w", rk.prefix, rk.peerGroup, err)
	}

	disconnectCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	toDisconnect := s.detachDynamicRangePeers(disconnectCtx, srv, rk)
	s.disconnectDynamicPeers(disconnectCtx, srv, rk, toDisconnect)

	s.logger.Info("BGP dynamic neighbor range deleted",
		zap.String("prefix", rk.prefix),
		zap.String("peer_group", rk.peerGroup),
		zap.Int("disconnected_peers", len(toDisconnect)),
	)
	return nil
}

type dynamicPeerCandidate struct {
	raw   string
	canon string
	addr  netip.Addr
}

func isDynamicAPIPeer(p *gobgpapi.Peer) bool {
	if p == nil {
		return false
	}
	return p.GetConf().GetNeighborAddress() == "" && p.GetConf().GetNeighborInterface() == ""
}

func (s *Session) detachDynamicRangePeers(ctx context.Context, srv *gobgpsrv.BgpServer, rk dynamicRangeKey) []string {
	var candidates []dynamicPeerCandidate
	listErr := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		if !isDynamicAPIPeer(p) || peerGroupNameOfAPI(p) != rk.peerGroup {
			return
		}
		raw := resolvedAPIPeerAddr(p)
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		candidates = append(candidates, dynamicPeerCandidate{
			raw:   raw,
			canon: canonicalPeerAddr(raw),
			addr:  addr,
		})
	})
	if listErr != nil {
		s.logger.Warn("list dynamic peers for deleted range failed; falling back to admitted set",
			zap.String("prefix", rk.prefix), zap.String("peer_group", rk.peerGroup), zap.Error(listErr))
	}

	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	toDisconnect := s.selectDynamicPeersForDeletedRangeLocked(rk, candidates, listErr != nil)
	delete(s.dynamicRanges, rk)
	delete(s.admittedDynamic, rk)
	return toDisconnect
}

func (s *Session) selectDynamicPeersForDeletedRangeLocked(rk dynamicRangeKey, candidates []dynamicPeerCandidate, fallbackAdmitted bool) []string {
	var out []string
	seen := make(map[string]struct{})
	admitted := s.admittedDynamic[rk]
	for _, c := range candidates {
		if _, isStatic := s.staticPeers[c.canon]; isStatic {
			continue
		}
		_, admittedHere := admitted[c.canon]
		bestKey, _, ok := s.matchDynamicRangeLocked(c.addr, rk.peerGroup)
		if !admittedHere && (!ok || bestKey != rk) {
			continue
		}
		if _, dup := seen[c.canon]; dup {
			continue
		}
		seen[c.canon] = struct{}{}
		out = append(out, c.raw)
	}
	if !fallbackAdmitted {
		return out
	}
	for canon := range admitted {
		if _, isStatic := s.staticPeers[canon]; isStatic {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out
}

func (s *Session) disconnectDynamicPeers(ctx context.Context, srv *gobgpsrv.BgpServer, rk dynamicRangeKey, addrs []string) {
	for _, addr := range addrs {
		if err := srv.DeletePeer(ctx, &gobgpapi.DeletePeerRequest{Address: addr}); err != nil {
			if strings.Contains(err.Error(), "can't delete a peer configuration") {
				s.logger.Debug("dynamic peer already disconnected during range deletion",
					zap.String("peer", addr), zap.String("prefix", rk.prefix))
				continue
			}
			s.logger.Warn("failed to disconnect dynamic peer during range deletion",
				zap.String("peer", addr), zap.String("prefix", rk.prefix), zap.Error(err))
		}
	}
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

func withStaticPeerGroup(pg bgp.PeerGroupConfig, fn func(*gobgpapi.PeerGroup) error) error {
	pg.Passive = false
	pg.EbgpMultihop = 0
	return withAPIPeerGroup(pg, fn)
}

// GoBGP creates dynamic neighbors itself, so they need a template with all
// group defaults. Keep one per transport in use until the group is deleted.
// A user group name cannot contain a slash.
func dynamicGroupName(name string, prefix netip.Prefix) string {
	if prefix.Addr().Is4() {
		return name + "/v4"
	}
	return name + "/v6"
}

// GuardDynamicPolicyAtBoot makes new dynamic peers start with reject in
// dir until the watcher applies their effective assignment. GoBGP creates
// them directly from a shared template, so applying a pending peer's reject
// only in the watcher would allow the first updates through. Set this before
// adding ranges. The templates last until Stop, including after a pending
// assignment is deleted, so the watcher keeps resolving each new peer.
func (s *Session) GuardDynamicPolicyAtBoot(dir bgp.PolicyDirection) {
	if dir == bgp.PolicyDirectionImport {
		s.guardDynamicImport.Store(true)
	} else {
		s.guardDynamicExport.Store(true)
	}
}

func (s *Session) guardsDynamicPolicy() bool {
	return s.guardDynamicImport.Load() || s.guardDynamicExport.Load()
}

// GoBGP defaults an empty family list after copying the group. Supply
// the same unicast family here so it carries the GR and ADD-PATH settings.
func (s *Session) withDynamicPeerGroup(pg bgp.PeerGroupConfig, fn func(*gobgpapi.PeerGroup) error) error {
	if s.guardDynamicImport.Load() {
		pg.ImportPolicies, pg.DefaultImportAction = nil, bgp.RouteDispositionReject
	}
	if s.guardDynamicExport.Load() {
		pg.ExportPolicies, pg.DefaultExportAction = nil, bgp.RouteDispositionReject
	}
	if len(pg.Families) == 0 && (pg.GracefulRestart != nil || pg.AddPathsReceive) {
		family := bgp.FamilyIPv6Unicast
		if strings.HasSuffix(pg.Name, "/v4") {
			family = bgp.FamilyIPv4Unicast
		}
		pg.Families = []bgp.Family{family}
	}
	return withAPIPeerGroup(pg, fn)
}

func publicGroupName(name string) string {
	group, _, _ := strings.Cut(name, "/")
	return group
}

func (s *Session) updateDynamicGroupsLocked(ctx context.Context, srv *gobgpsrv.BgpServer, pg bgp.PeerGroupConfig) error {
	for _, suffix := range []string{"/v4", "/v6"} {
		dynamic := pg
		dynamic.Name += suffix
		s.dynMu.Lock()
		exists := s.dynamicGroups[dynamic.Name]
		s.dynMu.Unlock()
		if !exists {
			continue
		}
		if err := s.withDynamicPeerGroup(dynamic, func(group *gobgpapi.PeerGroup) error {
			_, err := srv.UpdatePeerGroup(ctx, &gobgpapi.UpdatePeerGroupRequest{PeerGroup: group})
			return err
		}); err != nil {
			return err
		}
	}
	return nil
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
	if gr := pg.GracefulRestart; gr != nil {
		apiPG.GracefulRestart = gracefulRestartToAPI(gr)
		applyGracefulRestartAfiSafis(afiSafis, pg.Families, gr)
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

// startDynamicPeerWatcher subscribes to GoBGP WatchPeer() events and runs
// three workers apart from OnPeerUpdate (which must never block, or it would
// deadlock GoBGP's mgmtOperation loop): the eviction worker disconnects
// over-cap and failed dynamic peers via DeletePeer, the policy worker
// reapplies per-neighbor policy assignments, and the pending unnumbered
// worker retries unnumbered peers that wait for their link.
func (s *Session) startDynamicPeerWatcher(srv *gobgpsrv.BgpServer) error {
	watchCtx, cancel := context.WithCancel(context.Background())
	evictCh := make(chan dynamicEvictReq, dynamicEvictQueueSize)
	policyWake := make(chan struct{}, 1)
	pendingWake := make(chan struct{}, 1)
	done := make(chan struct{})

	cbs := gobgpsrv.WatchEventMessageCallbacks{
		OnPeerUpdate: func(ev *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
			s.warnMissingExtendedNexthop(ev)
			req := s.evaluateDynamicPeerEvent(ev)
			if req.addr == "" {
				return
			}
			select {
			case evictCh <- req:
			default:
				s.logger.Warn("dynamic peer eviction queue full; dropping eviction",
					zap.String("peer", req.addr))
			}
		},
	}
	if err := srv.WatchEvent(watchCtx, cbs, gobgpsrv.WatchPeer()); err != nil {
		cancel()
		return fmt.Errorf("watch peer events: %w", err)
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		s.runDynamicEvictionWorker(watchCtx, srv, evictCh)
	}()
	go func() {
		defer wg.Done()
		s.runDynamicPolicyWorker(watchCtx, srv, policyWake)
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
	s.policyWake = policyWake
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
	s.policyWake = nil
	s.pendingWake = nil
	s.watchMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return done
}

func (s *Session) wakeDynamicPolicy() {
	s.watchMu.Lock()
	ch := s.policyWake
	s.watchMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// runDynamicEvictionWorker deletes over-cap and failed dynamic neighbors. It
// takes no Session lock, so an eviction never waits behind a peer, peer
// group or policy operation.
func (s *Session) runDynamicEvictionWorker(ctx context.Context, srv *gobgpsrv.BgpServer, evictCh <-chan dynamicEvictReq) {
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-evictCh:
			if ctx.Err() != nil {
				return
			}
			s.processDynamicEvict(ctx, srv, req)
		}
	}
}

// runDynamicPolicyWorker reapplies per-neighbor policy assignments to newly
// admitted dynamic neighbors. It waits for adminMu, so it runs apart from
// the eviction worker.
func (s *Session) runDynamicPolicyWorker(ctx context.Context, srv *gobgpsrv.BgpServer, policyWake <-chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-policyWake:
			if ctx.Err() != nil {
				return
			}
			s.drainDynamicPolicyReapply(ctx, srv)
		}
	}
}

func (s *Session) drainDynamicPolicyReapply(ctx context.Context, srv *gobgpsrv.BgpServer) {
	s.dynMu.Lock()
	if len(s.pendingDynamicPolicy) == 0 {
		s.dynMu.Unlock()
		return
	}
	peers := make([]string, 0, len(s.pendingDynamicPolicy))
	for addr := range s.pendingDynamicPolicy {
		peers = append(peers, addr)
	}
	clear(s.pendingDynamicPolicy)
	s.dynMu.Unlock()

	for _, canon := range peers {
		if ctx.Err() != nil {
			return
		}
		s.reapplyDynamicPeerPolicy(ctx, srv, canon)
	}
}

// reapplyDynamicPeerPolicy restores any per-neighbor policy assignment stored
// in s.assignments onto a newly admitted dynamic peer (whose GoBGP policy was
// rebuilt from its PeerGroup on connect/reconnect) and triggers a soft reset
// so both directions immediately enforce the override.
//
// Its GoBGP calls get no deadline of their own. They wait in GoBGP's
// management loop whatever their context says, and ListPeer checks the
// context only once it has the peers, so a deadline would bound nothing and
// only turn a late answer into a dropped reapply: one that started before
// the wait for adminMu dropped the reapply that waited behind a peer or peer
// group operation of 2 s or more. ctx ends when the watcher stops.
func (s *Session) reapplyDynamicPeerPolicy(ctx context.Context, srv *gobgpsrv.BgpServer, canon string) {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	if s.bgpServer() != srv || ctx.Err() != nil {
		return
	}
	_, hasImp := s.assignments[bgp.PolicyAssignmentKey{Target: canon, Direction: bgp.PolicyDirectionImport}]
	_, hasExp := s.assignments[bgp.PolicyAssignmentKey{Target: canon, Direction: bgp.PolicyDirectionExport}]
	if !hasImp && !hasExp && !s.guardsDynamicPolicy() {
		return
	}
	live, resolved, err := s.resolveLivePeer(ctx, srv, canon, false)
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Warn("failed to look up dynamic neighbor for per-peer policy reapply",
				zap.String("peer", canon), zap.Error(err))
		}
		return
	}
	if live == nil || !isDynamicAPIPeer(live) {
		return
	}
	if resolved == "" {
		resolved = canon
	}
	resolvedCanon := canonicalPeerAddr(resolved)
	pgName := peerGroupNameOfAPI(live)
	s.dynMu.Lock()
	pg, ok := s.peerGroups[pgName]
	if ok {
		pg = pg.Clone()
	}
	s.dynMu.Unlock()
	if !ok {
		return
	}
	applied := false
	for _, dir := range [...]bgp.PolicyDirection{bgp.PolicyDirectionImport, bgp.PolicyDirectionExport} {
		if err := s.applyEffectiveMemberPolicyLocked(ctx, srv, pg, resolvedCanon, dir); err != nil {
			if s.peerLeftGoBGP(ctx, srv, resolved) {
				// Queued again when it connects again.
				return
			}
			s.logger.Warn("failed to reapply per-peer policy on dynamic neighbor",
				zap.String("peer", resolvedCanon), zap.String("direction", string(dir)), zap.Error(err))
			continue
		}
		applied = true
	}
	if !applied {
		return
	}
	if err := srv.ResetPeer(ctx, &gobgpapi.ResetPeerRequest{
		Address:   resolved,
		Soft:      true,
		Direction: gobgpapi.ResetPeerRequest_DIRECTION_BOTH,
	}); err != nil && !s.peerLeftGoBGP(ctx, srv, resolved) {
		s.logger.Warn("failed to soft-reset dynamic neighbor after policy reapply",
			zap.String("peer", resolvedCanon), zap.Error(err))
	}
}

func (s *Session) processDynamicEvict(ctx context.Context, srv *gobgpsrv.BgpServer, req dynamicEvictReq) {
	evictCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if req.checkGhost {
		live, _, err := s.resolveLivePeer(evictCtx, srv, req.addr, false)
		if err != nil || !shouldEvictGhostDynamicPeer(live) {
			return
		}
	}
	if err := srv.DeletePeer(evictCtx, &gobgpapi.DeletePeerRequest{Address: req.addr}); err != nil {
		s.logger.Debug("evict dynamic peer returned error",
			zap.String("peer", req.addr), zap.Bool("ghost_check", req.checkGhost), zap.Error(err))
		return
	}
	if req.checkGhost {
		s.logger.Debug("evicted failed dynamic BGP handshake", zap.String("peer", req.addr))
		return
	}
	s.logger.Warn(logMsgEvictedOverCapDynamicPeer, zap.String("peer", req.addr))
}

// shouldEvictGhostDynamicPeer reports whether live is a dynamic neighbor that
// dropped below OPENSENT without active RFC 4724 graceful-restart helper state
// (PeerRestarting). Checking GoBGP's live PeerRestarting preserves stale routes
// across failed GR reconnects while immediately purging non-GR failed handshakes.
func shouldEvictGhostDynamicPeer(live *gobgpapi.Peer) bool {
	if live == nil {
		return false
	}
	if c := live.GetConf(); c != nil && (c.GetNeighborAddress() != "" || c.GetNeighborInterface() != "") {
		return false
	}
	if live.GetGracefulRestart().GetPeerRestarting() {
		return false
	}
	for _, as := range live.GetAfiSafis() {
		if as.GetLongLivedGracefulRestart().GetState().GetRunning() {
			return false
		}
	}
	st := live.GetState().GetSessionState()
	return st == gobgpapi.PeerState_SESSION_STATE_IDLE ||
		st == gobgpapi.PeerState_SESSION_STATE_CONNECT ||
		st == gobgpapi.PeerState_SESSION_STATE_ACTIVE
}

// evaluateDynamicPeerEvent updates dynamic peer admission state for one
// WatchPeer event and returns a dynamicEvictReq when the peer exceeds its
// range's MaxDynamicPeers cap (checkGhost=false) or drops below OPENSENT so
// the eviction worker can purge non-GR failed handshakes (checkGhost=true).
// When per-peer policy assignments exist, newly admitted dynamic peers are
// also queued for async policy re-application.
func (s *Session) evaluateDynamicPeerEvent(ev *apiutil.WatchEventMessage_PeerEvent) dynamicEvictReq {
	req, needPolicyWake := s.evaluateDynamicPeerEventState(ev)
	if needPolicyWake {
		s.wakeDynamicPolicy()
	}
	return req
}

func (s *Session) evaluateDynamicPeerEventState(ev *apiutil.WatchEventMessage_PeerEvent) (dynamicEvictReq, bool) {
	if ev == nil || ev.Type == apiutil.PEER_EVENT_END_OF_INIT {
		return dynamicEvictReq{}, false
	}
	if ev.Peer.Conf.NeighborInterface != "" {
		return dynamicEvictReq{}, false
	}
	addr := ev.Peer.State.NeighborAddress
	if !addr.IsValid() {
		return dynamicEvictReq{}, false
	}
	canon := canonicalPeerAddr(addr.String())
	pg := ev.Peer.State.PeerGroup
	if pg == "" {
		pg = ev.Peer.Conf.PeerGroup
	}
	pg = publicGroupName(pg)

	s.dynMu.Lock()
	defer s.dynMu.Unlock()

	if _, isStatic := s.staticPeers[canon]; isStatic {
		return dynamicEvictReq{}, false
	}
	if ev.Peer.State.SessionState < gobgppkt.BGP_FSM_OPENSENT {
		s.forgetDynamicPeerLocked(canon)
		if pg != "" {
			if _, _, ok := s.matchDynamicRangeLocked(addr, pg); ok {
				return dynamicEvictReq{addr: canon, checkGhost: true}, false
			}
		}
		return dynamicEvictReq{}, false
	}
	if pg == "" {
		return dynamicEvictReq{}, false
	}
	rk, entry, ok := s.matchDynamicRangeLocked(addr, pg)
	if !ok {
		return dynamicEvictReq{}, false
	}
	admitted := s.admittedDynamic[rk]
	if _, already := admitted[canon]; already {
		return dynamicEvictReq{}, false
	}
	if uint32(len(admitted)) >= entry.cfg.MaxDynamicPeers {
		return dynamicEvictReq{addr: canon}, false
	}
	if admitted == nil {
		admitted = make(map[string]struct{})
		s.admittedDynamic[rk] = admitted
	}
	admitted[canon] = struct{}{}
	if s.peerAssignmentCount.Load() > 0 || s.guardsDynamicPolicy() {
		s.pendingDynamicPolicy[canon] = struct{}{}
		return dynamicEvictReq{}, true
	}
	return dynamicEvictReq{}, false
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
