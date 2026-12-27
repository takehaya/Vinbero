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
	"github.com/takehaya/vinbero/pkg/netresource"
)

// BgpPolicyStore persists runtime BGP route policy objects.
// *netresource.ResourceManager satisfies it.
type BgpPolicyStore interface {
	RuntimeBgpDefinedSets() []netresource.ManagedBgpDefinedSet
	SaveRuntimeBgpDefinedSets(sets []netresource.ManagedBgpDefinedSet) error
	RuntimeBgpPolicies() []netresource.ManagedBgpRoutePolicy
	SaveRuntimeBgpPolicies(policies []netresource.ManagedBgpRoutePolicy) error
	RuntimeBgpPolicyAssignments() []netresource.ManagedBgpPolicyAssignment
	SaveRuntimeBgpPolicyAssignments(assignments []netresource.ManagedBgpPolicyAssignment) error
}

type BgpPolicyServer struct {
	policyMu           sync.Mutex
	ctrl               bgp.PolicyController
	store              BgpPolicyStore
	configDefinedSets  map[bgp.DefinedSetKey]bgp.DefinedSet
	runtimeDefinedSets map[bgp.DefinedSetKey]bgp.DefinedSet
	configPolicies     map[string]bgp.RoutePolicy
	runtimePolicies    map[string]bgp.RoutePolicy
	configAssignments  map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment
	runtimeAssignments map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment
	// pendingPolicies and pendingAssignments give the reason for each saved
	// record the start did not install (SeedPendingBootState). The record
	// stays in its runtime map, so every save keeps it.
	pendingPolicies    map[string]string
	pendingAssignments map[bgp.PolicyAssignmentKey]string
	// updateHeldPeer gives the address of a pending assignment of one peer
	// the reasons still pending for it, and opens it when none is left
	// (BgpPeerServer.UpdateHeldPeer).
	updateHeldPeer func(ctx context.Context, addr, reason string) error
	logger         *zap.Logger
}

var _ vinberov1connect.BgpPolicyServiceHandler = (*BgpPolicyServer)(nil)

// NewBgpPolicyServer constructs a BgpPolicyServer. ctrl may be nil when BGP is
// disabled, in which case all RPCs return FailedPrecondition.
func NewBgpPolicyServer(ctrl bgp.PolicyController, store BgpPolicyStore, logger *zap.Logger) *BgpPolicyServer {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &BgpPolicyServer{
		ctrl:               ctrl,
		store:              store,
		configDefinedSets:  make(map[bgp.DefinedSetKey]bgp.DefinedSet),
		runtimeDefinedSets: make(map[bgp.DefinedSetKey]bgp.DefinedSet),
		configPolicies:     make(map[string]bgp.RoutePolicy),
		runtimePolicies:    make(map[string]bgp.RoutePolicy),
		configAssignments:  make(map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment),
		runtimeAssignments: make(map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment),
		pendingPolicies:    make(map[string]string),
		pendingAssignments: make(map[bgp.PolicyAssignmentKey]string),
		logger:             logger.Named("bgp_policy"),
	}
}

func (s *BgpPolicyServer) SeedBootState(
	cfgSets, rtSets []bgp.DefinedSet,
	cfgPolicies, rtPolicies []bgp.RoutePolicy,
	cfgAssignments, rtAssignments []bgp.PolicyAssignment,
) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	clear(s.configDefinedSets)
	clear(s.runtimeDefinedSets)
	clear(s.configPolicies)
	clear(s.runtimePolicies)
	clear(s.configAssignments)
	clear(s.runtimeAssignments)
	for _, ds := range cfgSets {
		s.configDefinedSets[bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}] = ds.Clone()
	}
	for _, ds := range rtSets {
		s.runtimeDefinedSets[bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}] = ds.Clone()
	}
	for _, p := range cfgPolicies {
		s.configPolicies[p.Name] = p.Clone()
	}
	for _, p := range rtPolicies {
		s.runtimePolicies[p.Name] = p.Clone()
	}
	for _, a := range cfgAssignments {
		s.configAssignments[a.Key()] = a.Clone()
	}
	for _, a := range rtAssignments {
		s.runtimeAssignments[a.Key()] = a.Clone()
	}
}

// SeedPendingBootState records, by key, why the start did not install each
// saved policy and assignment that names something it did not have. Each
// must also be in the runtime records SeedBootState gets, so the state file
// keeps it. A pending record is listed with its reason and can be deleted;
// BgpPolicyPut and BgpPolicyAssignmentSet replace it and install it, and an
// assignment that would name a pending policy is refused. In place of a
// pending assignment GoBGP has PendingAssignmentReject of its key, or the
// start keeps its peer address closed; updateHeld gives the address the
// reasons left after each replacement or deletion and opens it once none is
// (PendingAssignmentRejects, HeldPeerReason).
// A pending assignment of a policy put again waits for the next start.
func (s *BgpPolicyServer) SeedPendingBootState(policies map[string]string, assignments map[bgp.PolicyAssignmentKey]string, updateHeld func(ctx context.Context, addr, reason string) error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.updateHeldPeer = updateHeld
	s.pendingPolicies = make(map[string]string, len(policies))
	for k, v := range policies {
		s.pendingPolicies[k] = v
	}
	s.pendingAssignments = make(map[bgp.PolicyAssignmentKey]string, len(assignments))
	for k, v := range assignments {
		s.pendingAssignments[k] = v
	}
}

// PendingAssignmentReject is the assignment GoBGP has in place of a saved
// assignment of key that is pending (PendingAssignmentRejects): no policy
// and a default action of reject, so every route in its direction is
// rejected for the peers that would have used the saved one. What the missing policy let through is not
// known, so the pending assignment lets nothing through.
func PendingAssignmentReject(key bgp.PolicyAssignmentKey) bgp.PolicyAssignment {
	return bgp.PolicyAssignment{Target: key.Target, Direction: key.Direction, DefaultAction: bgp.RouteDispositionReject}
}

// PendingAssignmentRejects reports whether GoBGP has PendingAssignmentReject
// in place of a pending assignment of key: for a global one, and for an
// IPv6 link-local address, which an unnumbered peer has and a start cannot
// hold, since it learns the address later. Any other address is held
// closed instead (BgpPeerServer.UpdateHeldPeer).
func PendingAssignmentRejects(key bgp.PolicyAssignmentKey) bool {
	addr, err := netip.ParseAddr(key.Target)
	return key.Target == bgp.PolicyTargetGlobal || err == nil && addr.Is6() && addr.IsLinkLocalUnicast()
}

// HeldPeerReason is the reason the address target stays closed: the
// reasons of its pending assignments, import first, or "" when none is
// pending.
func HeldPeerReason(pending map[bgp.PolicyAssignmentKey]string, target string) string {
	var reasons []string
	for _, dir := range []bgp.PolicyDirection{bgp.PolicyDirectionImport, bgp.PolicyDirectionExport} {
		if reason, ok := pending[bgp.PolicyAssignmentKey{Target: target, Direction: dir}]; ok {
			reasons = append(reasons, reason)
		}
	}
	return strings.Join(reasons, "; ")
}

func (s *BgpPolicyServer) requireCtrl() error {
	if s.ctrl == nil {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("BGP speaker is not enabled (start vinberod with --bgp-enabled)"))
	}
	return nil
}

func (s *BgpPolicyServer) BgpDefinedSetPut(ctx context.Context, req *connect.Request[v1.BgpDefinedSetPutRequest]) (*connect.Response[v1.BgpDefinedSetPutResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	ds, err := definedSetFromProto(req.Msg.GetDefinedSet())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	key := bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}
	if _, isCfg := s.configDefinedSets[key]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("defined set %s/%q is declared in config; update vinbero.yml instead", ds.Type, ds.Name))
	}
	prev, hadPrev := s.runtimeDefinedSets[key]
	if err := s.ctrl.PutDefinedSet(ctx, ds); err != nil {
		return nil, classifyPolicyError(err)
	}
	s.runtimeDefinedSets[key] = ds.Clone()
	if err := s.persistDefinedSetsLocked(); err != nil {
		s.rollbackDefinedSetPutLocked(context.WithoutCancel(ctx), key, prev, hadPrev)
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist defined set %s/%q: %w", ds.Type, ds.Name, err))
	}
	return connect.NewResponse(&v1.BgpDefinedSetPutResponse{
		DefinedSet: definedSetToProto(ds, false),
	}), nil
}

func (s *BgpPolicyServer) rollbackDefinedSetPutLocked(ctx context.Context, key bgp.DefinedSetKey, prev bgp.DefinedSet, hadPrev bool) {
	if hadPrev {
		s.runtimeDefinedSets[key] = prev
		if rerr := s.ctrl.PutDefinedSet(ctx, prev); rerr != nil {
			s.logger.Error("rollback failed after defined set put persist error",
				zap.String("type", string(key.Type)), zap.String("name", key.Name), zap.Error(rerr))
		}
		return
	}
	delete(s.runtimeDefinedSets, key)
	if rerr := s.ctrl.DeleteDefinedSet(ctx, key.Type, key.Name); rerr != nil {
		s.logger.Error("rollback failed after defined set put persist error",
			zap.String("type", string(key.Type)), zap.String("name", key.Name), zap.Error(rerr))
	}
}

func (s *BgpPolicyServer) BgpDefinedSetDelete(ctx context.Context, req *connect.Request[v1.BgpDefinedSetDeleteRequest]) (*connect.Response[v1.BgpDefinedSetDeleteResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	typ, err := definedSetTypeFromProto(req.Msg.GetType())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	name := req.Msg.GetName()
	if err := bgp.ValidatePolicyIdentifier("defined set", name); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	key := bgp.DefinedSetKey{Type: typ, Name: name}
	if _, isCfg := s.configDefinedSets[key]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("defined set %s/%q is declared in config; remove it from vinbero.yml instead", typ, name))
	}
	prev, ok := s.runtimeDefinedSets[key]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("defined set %s/%q not found", typ, name))
	}
	if refPol := s.definedSetReferencedByLocked(key); refPol != "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("defined set %s/%q is referenced by policy %q", typ, name, refPol))
	}
	if err := s.ctrl.DeleteDefinedSet(ctx, typ, name); err != nil {
		return nil, classifyPolicyError(err)
	}
	delete(s.runtimeDefinedSets, key)
	if err := s.persistDefinedSetsLocked(); err != nil {
		s.runtimeDefinedSets[key] = prev
		if rerr := s.ctrl.PutDefinedSet(context.WithoutCancel(ctx), prev); rerr != nil {
			s.logger.Error("rollback failed after defined set delete persist error",
				zap.String("type", string(typ)), zap.String("name", name), zap.Error(rerr))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist defined set delete %s/%q: %w", typ, name, err))
	}
	return connect.NewResponse(&v1.BgpDefinedSetDeleteResponse{}), nil
}

func (s *BgpPolicyServer) BgpDefinedSetList(_ context.Context, req *connect.Request[v1.BgpDefinedSetListRequest]) (*connect.Response[v1.BgpDefinedSetListResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	var filterType bgp.DefinedSetType
	if req.Msg.GetType() != v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_UNSPECIFIED {
		var err error
		filterType, err = definedSetTypeFromProto(req.Msg.GetType())
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	out := make([]*v1.BgpDefinedSet, 0, len(s.configDefinedSets)+len(s.runtimeDefinedSets))
	for _, ds := range s.configDefinedSets {
		if filterType != "" && ds.Type != filterType {
			continue
		}
		out = append(out, definedSetToProto(ds, true))
	}
	for _, ds := range s.runtimeDefinedSets {
		if filterType != "" && ds.Type != filterType {
			continue
		}
		out = append(out, definedSetToProto(ds, false))
	}
	slices.SortFunc(out, func(a, b *v1.BgpDefinedSet) int {
		if c := cmp.Compare(a.GetType(), b.GetType()); c != 0 {
			return c
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})
	return connect.NewResponse(&v1.BgpDefinedSetListResponse{DefinedSets: out}), nil
}

func (s *BgpPolicyServer) BgpPolicyPut(ctx context.Context, req *connect.Request[v1.BgpPolicyPutRequest]) (*connect.Response[v1.BgpPolicyPutResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	pol, err := routePolicyFromProto(req.Msg.GetPolicy())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, isCfg := s.configPolicies[pol.Name]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("policy %q is declared in config; update vinbero.yml instead", pol.Name))
	}
	for _, ref := range pol.ReferencedDefinedSets() {
		if !s.hasDefinedSetLocked(ref) {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				fmt.Errorf("policy %q references unknown %s defined set %q", pol.Name, ref.Type, ref.Name))
		}
	}
	prev, hadPrev := s.runtimePolicies[pol.Name]
	prevPending, wasPending := s.pendingPolicies[pol.Name]
	if err := s.ctrl.PutPolicy(ctx, pol); err != nil {
		return nil, classifyPolicyError(err)
	}
	s.runtimePolicies[pol.Name] = pol.Clone()
	delete(s.pendingPolicies, pol.Name)
	if err := s.persistPoliciesLocked(); err != nil {
		if wasPending {
			// GoBGP did not have prev: take pol out again and keep prev
			// pending.
			s.rollbackPolicyPutLocked(context.WithoutCancel(ctx), pol.Name, prev, false)
			s.runtimePolicies[pol.Name] = prev
			s.pendingPolicies[pol.Name] = prevPending
		} else {
			s.rollbackPolicyPutLocked(context.WithoutCancel(ctx), pol.Name, prev, hadPrev)
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist policy %q: %w", pol.Name, err))
	}
	return connect.NewResponse(&v1.BgpPolicyPutResponse{
		Policy: routePolicyToProto(pol, false),
	}), nil
}

func (s *BgpPolicyServer) rollbackPolicyPutLocked(ctx context.Context, name string, prev bgp.RoutePolicy, hadPrev bool) {
	if hadPrev {
		s.runtimePolicies[name] = prev
		if rerr := s.ctrl.PutPolicy(ctx, prev); rerr != nil {
			s.logger.Error("rollback failed after policy put persist error", zap.String("policy", name), zap.Error(rerr))
		}
		return
	}
	delete(s.runtimePolicies, name)
	if rerr := s.ctrl.DeletePolicy(ctx, name); rerr != nil {
		s.logger.Error("rollback failed after policy put persist error", zap.String("policy", name), zap.Error(rerr))
	}
}

func (s *BgpPolicyServer) BgpPolicyDelete(ctx context.Context, req *connect.Request[v1.BgpPolicyDeleteRequest]) (*connect.Response[v1.BgpPolicyDeleteResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	name := req.Msg.GetName()
	if err := bgp.ValidatePolicyIdentifier("policy", name); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, isCfg := s.configPolicies[name]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("policy %q is declared in config; remove it from vinbero.yml instead", name))
	}
	prev, ok := s.runtimePolicies[name]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("policy %q not found", name))
	}
	if target, dir, used := s.policyReferencedByLocked(name); used {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("policy %q is referenced by assignment %s/%s", name, target, dir))
	}
	if _, pending := s.pendingPolicies[name]; pending {
		// GoBGP never had it.
		delete(s.runtimePolicies, name)
		if err := s.persistPoliciesLocked(); err != nil {
			s.runtimePolicies[name] = prev
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist policy delete %q: %w", name, err))
		}
		delete(s.pendingPolicies, name)
		return connect.NewResponse(&v1.BgpPolicyDeleteResponse{}), nil
	}
	if err := s.ctrl.DeletePolicy(ctx, name); err != nil {
		return nil, classifyPolicyError(err)
	}
	delete(s.runtimePolicies, name)
	if err := s.persistPoliciesLocked(); err != nil {
		s.runtimePolicies[name] = prev
		if rerr := s.ctrl.PutPolicy(context.WithoutCancel(ctx), prev); rerr != nil {
			s.logger.Error("rollback failed after policy delete persist error", zap.String("policy", name), zap.Error(rerr))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist policy delete %q: %w", name, err))
	}
	return connect.NewResponse(&v1.BgpPolicyDeleteResponse{}), nil
}

func (s *BgpPolicyServer) BgpPolicyList(_ context.Context, _ *connect.Request[v1.BgpPolicyListRequest]) (*connect.Response[v1.BgpPolicyListResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	out := make([]*v1.BgpRoutePolicy, 0, len(s.configPolicies)+len(s.runtimePolicies))
	for _, p := range s.configPolicies {
		out = append(out, routePolicyToProto(p, true))
	}
	for _, p := range s.runtimePolicies {
		m := routePolicyToProto(p, false)
		if reason, ok := s.pendingPolicies[p.Name]; ok {
			m.PendingReason = &reason
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b *v1.BgpRoutePolicy) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})
	return connect.NewResponse(&v1.BgpPolicyListResponse{Policies: out}), nil
}

func (s *BgpPolicyServer) BgpPolicyAssignmentSet(ctx context.Context, req *connect.Request[v1.BgpPolicyAssignmentSetRequest]) (*connect.Response[v1.BgpPolicyAssignmentSetResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	a, err := policyAssignmentFromProto(req.Msg.GetAssignment())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	key := a.Key()
	if _, isCfg := s.configAssignments[key]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("policy assignment %s/%s is declared in config; update vinbero.yml instead", a.Target, a.Direction))
	}
	for _, pname := range a.Policies {
		if !s.hasPolicyLocked(pname) {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				fmt.Errorf("policy assignment %s/%s references unknown policy %q", a.Target, a.Direction, pname))
		}
		if reason, pending := s.pendingPolicies[pname]; pending {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				fmt.Errorf("policy assignment %s/%s references policy %q, which is pending (%s); put the policy again first", a.Target, a.Direction, pname, reason))
		}
	}
	prev, hadPrev := s.runtimeAssignments[key]
	softReset := req.Msg.GetSoftReset()
	if _, pending := s.pendingAssignments[key]; pending {
		if err := s.changePendingAssignmentLocked(ctx, prev, &a, softReset); err != nil {
			return nil, err
		}
		return connect.NewResponse(&v1.BgpPolicyAssignmentSetResponse{Assignment: policyAssignmentToProto(a, false)}), nil
	}
	resetErr := s.ctrl.SetPolicyAssignment(ctx, a, softReset)
	if resetErr != nil && !errors.Is(resetErr, bgp.ErrPolicySoftResetFailed) {
		return nil, classifyPolicyError(resetErr)
	}
	s.runtimeAssignments[key] = a.Clone()
	if err := s.persistAssignmentsLocked(); err != nil {
		s.rollbackAssignmentSetLocked(context.WithoutCancel(ctx), key, prev, hadPrev, softReset)
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist policy assignment %s/%s: %w", a.Target, a.Direction, err))
	}
	if resetErr != nil {
		return nil, softResetAfterAssignmentError("set", a.Target, a.Direction, resetErr)
	}
	return connect.NewResponse(&v1.BgpPolicyAssignmentSetResponse{
		Assignment: policyAssignmentToProto(a, false),
	}), nil
}

func (s *BgpPolicyServer) rollbackAssignmentSetLocked(
	ctx context.Context,
	key bgp.PolicyAssignmentKey,
	prev bgp.PolicyAssignment,
	hadPrev bool,
	softReset bool,
) {
	if hadPrev {
		s.runtimeAssignments[key] = prev
		s.logAssignmentRollback("set", key.Target, key.Direction, s.ctrl.SetPolicyAssignment(ctx, prev, softReset))
		return
	}
	delete(s.runtimeAssignments, key)
	s.logAssignmentRollback("set", key.Target, key.Direction, s.ctrl.DeletePolicyAssignment(ctx, key.Target, key.Direction, softReset))
}

// logAssignmentRollback logs the result of undoing an assignment change whose
// record could not be saved. A rollback whose own soft reset failed did undo
// the change, so it is logged as such.
func (s *BgpPolicyServer) logAssignmentRollback(op, target string, dir bgp.PolicyDirection, err error) {
	if err == nil {
		return
	}
	fields := []zap.Field{zap.String("target", target), zap.String("direction", string(dir)), zap.Error(err)}
	if errors.Is(err, bgp.ErrPolicySoftResetFailed) {
		s.logger.Warn("rolled back assignment "+op+" after persist error, but its soft reset failed", fields...)
		return
	}
	s.logger.Error("rollback failed after assignment "+op+" persist error", fields...)
}

func (s *BgpPolicyServer) BgpPolicyAssignmentDelete(ctx context.Context, req *connect.Request[v1.BgpPolicyAssignmentDeleteRequest]) (*connect.Response[v1.BgpPolicyAssignmentDeleteResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	target, err := bgp.NormalizePolicyTarget(req.Msg.GetTarget())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	dir, err := policyDirectionFromProto(req.Msg.GetDirection())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	key := bgp.PolicyAssignmentKey{Target: target, Direction: dir}
	if _, isCfg := s.configAssignments[key]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("policy assignment %s/%s is declared in config; remove it from vinbero.yml instead", target, dir))
	}
	prev, ok := s.runtimeAssignments[key]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("policy assignment %s/%s not found", target, dir))
	}
	softReset := req.Msg.GetSoftReset()
	if _, pending := s.pendingAssignments[key]; pending {
		if err := s.changePendingAssignmentLocked(ctx, prev, nil, softReset); err != nil {
			return nil, err
		}
		return connect.NewResponse(&v1.BgpPolicyAssignmentDeleteResponse{}), nil
	}
	resetErr := s.ctrl.DeletePolicyAssignment(ctx, target, dir, softReset)
	if resetErr != nil && !errors.Is(resetErr, bgp.ErrPolicySoftResetFailed) {
		return nil, classifyPolicyError(resetErr)
	}
	delete(s.runtimeAssignments, key)
	if err := s.persistAssignmentsLocked(); err != nil {
		s.runtimeAssignments[key] = prev
		s.logAssignmentRollback("delete", target, dir, s.ctrl.SetPolicyAssignment(context.WithoutCancel(ctx), prev, softReset))
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist policy assignment delete %s/%s: %w", target, dir, err))
	}
	if resetErr != nil {
		return nil, softResetAfterAssignmentError("deleted", target, dir, resetErr)
	}
	return connect.NewResponse(&v1.BgpPolicyAssignmentDeleteResponse{}), nil
}

// changePendingAssignmentLocked saves the replacement (nil for deletion)
// before lifting the live reject or hold. Rolling back after a failed save
// cannot recall routes already exchanged during the change.
func (s *BgpPolicyServer) changePendingAssignmentLocked(ctx context.Context, prev bgp.PolicyAssignment, next *bgp.PolicyAssignment, softReset bool) error {
	key := prev.Key()
	if next == nil {
		delete(s.runtimeAssignments, key)
	} else {
		s.runtimeAssignments[key] = next.Clone()
	}
	if err := s.persistAssignmentsLocked(); err != nil {
		s.runtimeAssignments[key] = prev
		return connect.NewError(connect.CodeInternal, fmt.Errorf("persist policy assignment %s/%s: %w", key.Target, key.Direction, err))
	}

	ctx = context.WithoutCancel(ctx)
	var err error
	op := "deleted"
	if next == nil && PendingAssignmentRejects(key) {
		err = s.ctrl.DeletePolicyAssignment(ctx, key.Target, key.Direction, softReset)
	} else if next != nil {
		op = "set"
		err = s.ctrl.SetPolicyAssignment(ctx, *next, softReset)
	}
	if err != nil && !errors.Is(err, bgp.ErrPolicySoftResetFailed) {
		s.runtimeAssignments[key] = prev
		if rerr := s.persistAssignmentsLocked(); rerr != nil {
			s.logger.Error("failed to restore saved pending assignment", zap.String("target", key.Target), zap.String("direction", string(key.Direction)), zap.Error(rerr))
		}
		return classifyPolicyError(err)
	}
	delete(s.pendingAssignments, key)
	if !PendingAssignmentRejects(key) && s.updateHeldPeer != nil {
		if herr := s.updateHeldPeer(ctx, key.Target, HeldPeerReason(s.pendingAssignments, key.Target)); herr != nil {
			// No session can come up at the address, so a soft reset
			// that failed too has nothing to redo.
			return connect.NewError(connect.CodeInternal,
				fmt.Errorf("policy assignment %s/%s %s and saved, but the address is still closed: %w", key.Target, key.Direction, op, herr))
		}
	}
	if err != nil {
		return softResetAfterAssignmentError(op, key.Target, key.Direction, err)
	}
	return nil
}

// softResetAfterAssignmentError reports a soft reset that failed after the
// assignment change took effect and was saved. The change is not undone for
// it: the reset only re-evaluates routes already exchanged, and the caller
// can run it again with a peer soft reset.
func softResetAfterAssignmentError(done, target string, dir bgp.PolicyDirection, err error) error {
	return connect.NewError(connect.CodeInternal,
		fmt.Errorf("policy assignment %s/%s %s and saved; run a soft reset of the peer again: %w", target, dir, done, err))
}

func (s *BgpPolicyServer) BgpPolicyAssignmentList(_ context.Context, _ *connect.Request[v1.BgpPolicyAssignmentListRequest]) (*connect.Response[v1.BgpPolicyAssignmentListResponse], error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if err := s.requireCtrl(); err != nil {
		return nil, err
	}
	out := make([]*v1.BgpPolicyAssignment, 0, len(s.configAssignments)+len(s.runtimeAssignments))
	for _, a := range s.configAssignments {
		out = append(out, policyAssignmentToProto(a, true))
	}
	for _, a := range s.runtimeAssignments {
		m := policyAssignmentToProto(a, false)
		if reason, ok := s.pendingAssignments[a.Key()]; ok {
			m.PendingReason = &reason
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b *v1.BgpPolicyAssignment) int {
		if c := cmp.Compare(a.GetTarget(), b.GetTarget()); c != 0 {
			return c
		}
		return cmp.Compare(a.GetDirection(), b.GetDirection())
	})
	return connect.NewResponse(&v1.BgpPolicyAssignmentListResponse{Assignments: out}), nil
}

func (s *BgpPolicyServer) hasDefinedSetLocked(key bgp.DefinedSetKey) bool {
	if _, ok := s.configDefinedSets[key]; ok {
		return true
	}
	_, ok := s.runtimeDefinedSets[key]
	return ok
}

func (s *BgpPolicyServer) hasPolicyLocked(name string) bool {
	if _, ok := s.configPolicies[name]; ok {
		return true
	}
	_, ok := s.runtimePolicies[name]
	return ok
}

func (s *BgpPolicyServer) definedSetReferencedByLocked(key bgp.DefinedSetKey) string {
	for name, p := range s.configPolicies {
		if slices.Contains(p.ReferencedDefinedSets(), key) {
			return name
		}
	}
	for name, p := range s.runtimePolicies {
		if slices.Contains(p.ReferencedDefinedSets(), key) {
			return name
		}
	}
	return ""
}

func (s *BgpPolicyServer) policyReferencedByLocked(name string) (string, bgp.PolicyDirection, bool) {
	for _, a := range s.configAssignments {
		if slices.Contains(a.Policies, name) {
			return a.Target, a.Direction, true
		}
	}
	for _, a := range s.runtimeAssignments {
		if slices.Contains(a.Policies, name) {
			return a.Target, a.Direction, true
		}
	}
	return "", "", false
}

func (s *BgpPolicyServer) persistDefinedSetsLocked() error {
	if s.store == nil {
		return nil
	}
	recs := make([]netresource.ManagedBgpDefinedSet, 0, len(s.runtimeDefinedSets))
	for _, ds := range s.runtimeDefinedSets {
		recs = append(recs, DefinedSetToManaged(ds))
	}
	return s.store.SaveRuntimeBgpDefinedSets(recs)
}

func (s *BgpPolicyServer) persistPoliciesLocked() error {
	if s.store == nil {
		return nil
	}
	recs := make([]netresource.ManagedBgpRoutePolicy, 0, len(s.runtimePolicies))
	for _, p := range s.runtimePolicies {
		recs = append(recs, RoutePolicyToManaged(p))
	}
	return s.store.SaveRuntimeBgpPolicies(recs)
}

func (s *BgpPolicyServer) persistAssignmentsLocked() error {
	if s.store == nil {
		return nil
	}
	recs := make([]netresource.ManagedBgpPolicyAssignment, 0, len(s.runtimeAssignments))
	for _, a := range s.runtimeAssignments {
		recs = append(recs, PolicyAssignmentToManaged(a))
	}
	return s.store.SaveRuntimeBgpPolicyAssignments(recs)
}

func classifyPolicyError(err error) error {
	switch {
	case errors.Is(err, bgp.ErrSessionNotStarted),
		errors.Is(err, bgp.ErrDefinedSetInUse),
		errors.Is(err, bgp.ErrPolicyInUse):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, bgp.ErrDefinedSetNotFound),
		errors.Is(err, bgp.ErrPolicyNotFound),
		errors.Is(err, bgp.ErrPolicyAssignmentNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

func DefinedSetToManaged(d bgp.DefinedSet) netresource.ManagedBgpDefinedSet {
	rec := netresource.ManagedBgpDefinedSet{
		Type: string(d.Type),
		Name: d.Name,
		List: slices.Clone(d.List),
	}
	if len(d.Prefixes) > 0 {
		rec.Prefixes = make([]netresource.ManagedBgpPrefixMatch, len(d.Prefixes))
		for i, p := range d.Prefixes {
			rec.Prefixes[i] = netresource.ManagedBgpPrefixMatch{
				CIDR:          p.CIDR,
				MaskLengthMin: p.MaskLengthMin,
				MaskLengthMax: p.MaskLengthMax,
			}
		}
	}
	return rec
}

func RoutePolicyToManaged(p bgp.RoutePolicy) netresource.ManagedBgpRoutePolicy {
	stmts := make([]netresource.ManagedBgpPolicyStatement, len(p.Statements))
	for i, st := range p.Statements {
		stmts[i] = netresource.ManagedBgpPolicyStatement{
			Name:       st.Name,
			Conditions: conditionsToManaged(st.Conditions),
			Actions:    actionsToManaged(st.Actions),
		}
	}
	return netresource.ManagedBgpRoutePolicy{Name: p.Name, Statements: stmts}
}

func conditionsToManaged(c bgp.PolicyConditions) netresource.ManagedBgpPolicyConditions {
	out := netresource.ManagedBgpPolicyConditions{
		PrefixSet:         matchSetRefToManaged(c.PrefixSet),
		NeighborSet:       matchSetRefToManaged(c.NeighborSet),
		AsPathSet:         matchSetRefToManaged(c.AsPathSet),
		CommunitySet:      matchSetRefToManaged(c.CommunitySet),
		ExtCommunitySet:   matchSetRefToManaged(c.ExtCommunitySet),
		LargeCommunitySet: matchSetRefToManaged(c.LargeCommunitySet),
	}
	if c.AsPathLength != nil {
		out.AsPathLength = netresource.ManagedBgpAsPathLengthMatch{
			Op:    string(c.AsPathLength.Op),
			Value: c.AsPathLength.Value,
		}
	}
	if len(c.Families) > 0 {
		out.Families = make([]string, len(c.Families))
		for i, f := range c.Families {
			out.Families[i] = string(f)
		}
	}
	return out
}

func matchSetRefToManaged(r *bgp.MatchSetRef) netresource.ManagedBgpMatchSetRef {
	if r == nil {
		return netresource.ManagedBgpMatchSetRef{}
	}
	return netresource.ManagedBgpMatchSetRef{
		Name:   r.Name,
		Option: string(r.Option.Normalized()),
	}
}

func actionsToManaged(a bgp.PolicyActions) netresource.ManagedBgpPolicyActions {
	out := netresource.ManagedBgpPolicyActions{
		Disposition:    string(a.Disposition),
		Community:      communityModToManaged(a.Community),
		ExtCommunity:   communityModToManaged(a.ExtCommunity),
		LargeCommunity: communityModToManaged(a.LargeCommunity),
		NextHop:        a.NextHop,
	}
	if a.LocalPref != nil {
		out.LocalPref = *a.LocalPref
	}
	if a.Med != nil {
		out.Med = netresource.ManagedBgpMedModAction{Op: string(a.Med.Op), Value: a.Med.Value}
	}
	if a.AsPrepend != nil {
		out.AsPrepend = netresource.ManagedBgpAsPrependAction{ASN: a.AsPrepend.ASN, Repeat: a.AsPrepend.Repeat}
	}
	return out
}

func communityModToManaged(a *bgp.CommunityModAction) netresource.ManagedBgpCommunityModAction {
	if a == nil {
		return netresource.ManagedBgpCommunityModAction{}
	}
	return netresource.ManagedBgpCommunityModAction{Op: string(a.Op), Values: slices.Clone(a.Values)}
}

func PolicyAssignmentToManaged(a bgp.PolicyAssignment) netresource.ManagedBgpPolicyAssignment {
	return netresource.ManagedBgpPolicyAssignment{
		Target:        a.Target,
		Direction:     string(a.Direction),
		Policies:      slices.Clone(a.Policies),
		DefaultAction: string(a.DefaultAction),
	}
}

func definedSetTypeFromProto(t v1.BgpDefinedSetType) (bgp.DefinedSetType, error) {
	switch t {
	case v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX:
		return bgp.DefinedSetPrefix, nil
	case v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_NEIGHBOR:
		return bgp.DefinedSetNeighbor, nil
	case v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_AS_PATH:
		return bgp.DefinedSetAsPath, nil
	case v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY:
		return bgp.DefinedSetCommunity, nil
	case v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_EXT_COMMUNITY:
		return bgp.DefinedSetExtCommunity, nil
	case v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_LARGE_COMMUNITY:
		return bgp.DefinedSetLargeCommunity, nil
	default:
		return "", fmt.Errorf("defined set type is required (got %s)", t)
	}
}

func definedSetTypeToProto(t bgp.DefinedSetType) v1.BgpDefinedSetType {
	switch t {
	case bgp.DefinedSetPrefix:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX
	case bgp.DefinedSetNeighbor:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_NEIGHBOR
	case bgp.DefinedSetAsPath:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_AS_PATH
	case bgp.DefinedSetCommunity:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY
	case bgp.DefinedSetExtCommunity:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_EXT_COMMUNITY
	case bgp.DefinedSetLargeCommunity:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_LARGE_COMMUNITY
	default:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_UNSPECIFIED
	}
}

func definedSetFromProto(m *v1.BgpDefinedSet) (bgp.DefinedSet, error) {
	if m == nil {
		return bgp.DefinedSet{}, errors.New("defined_set is required")
	}
	typ, err := definedSetTypeFromProto(m.GetType())
	if err != nil {
		return bgp.DefinedSet{}, err
	}
	prefixes := make([]bgp.PrefixMatch, 0, len(m.GetPrefixes()))
	for i, p := range m.GetPrefixes() {
		if p.GetMaskLengthMin() > math.MaxUint8 || p.GetMaskLengthMax() > math.MaxUint8 {
			return bgp.DefinedSet{}, fmt.Errorf("prefixes[%d]: mask length out of range (0..255)", i)
		}
		prefixes = append(prefixes, bgp.PrefixMatch{
			CIDR:          p.GetCidr(),
			MaskLengthMin: uint8(p.GetMaskLengthMin()),
			MaskLengthMax: uint8(p.GetMaskLengthMax()),
		})
	}
	ds, err := (bgp.DefinedSet{
		Type:     typ,
		Name:     m.GetName(),
		List:     slices.Clone(m.GetList()),
		Prefixes: prefixes,
	}).Normalize()
	if err == nil {
		err = ds.CheckMatchable()
	}
	if err != nil {
		return bgp.DefinedSet{}, err
	}
	return ds, nil
}

func definedSetToProto(d bgp.DefinedSet, configOwned bool) *v1.BgpDefinedSet {
	out := &v1.BgpDefinedSet{
		Type:        definedSetTypeToProto(d.Type),
		Name:        d.Name,
		List:        slices.Clone(d.List),
		ConfigOwned: configOwned,
	}
	if len(d.Prefixes) > 0 {
		out.Prefixes = make([]*v1.BgpPrefixMatch, len(d.Prefixes))
		for i, p := range d.Prefixes {
			out.Prefixes[i] = &v1.BgpPrefixMatch{
				Cidr:          p.CIDR,
				MaskLengthMin: uint32(p.MaskLengthMin),
				MaskLengthMax: uint32(p.MaskLengthMax),
			}
		}
	}
	return out
}

func routePolicyFromProto(m *v1.BgpRoutePolicy) (bgp.RoutePolicy, error) {
	if m == nil {
		return bgp.RoutePolicy{}, errors.New("policy is required")
	}
	stmts := make([]bgp.PolicyStatement, 0, len(m.GetStatements()))
	for i, st := range m.GetStatements() {
		dom, err := statementFromProto(st)
		if err != nil {
			return bgp.RoutePolicy{}, fmt.Errorf("statements[%d]: %w", i, err)
		}
		stmts = append(stmts, dom)
	}
	p, err := (bgp.RoutePolicy{
		Name:       m.GetName(),
		Statements: stmts,
	}).Normalize()
	if err == nil {
		err = p.CheckMatchable()
	}
	if err != nil {
		return bgp.RoutePolicy{}, err
	}
	return p, nil
}

func statementFromProto(m *v1.BgpPolicyStatement) (bgp.PolicyStatement, error) {
	if m == nil {
		return bgp.PolicyStatement{}, errors.New("statement must not be nil")
	}
	cond, err := conditionsFromProto(m.GetConditions())
	if err != nil {
		return bgp.PolicyStatement{}, err
	}
	act, err := actionsFromProto(m.GetActions())
	if err != nil {
		return bgp.PolicyStatement{}, err
	}
	return bgp.PolicyStatement{
		Name:       m.GetName(),
		Conditions: cond,
		Actions:    act,
	}, nil
}

func conditionsFromProto(m *v1.BgpPolicyConditions) (bgp.PolicyConditions, error) {
	if m == nil {
		return bgp.PolicyConditions{}, nil
	}
	var out bgp.PolicyConditions
	var err error
	if out.PrefixSet, err = matchSetRefFromProto(m.GetPrefixSet()); err != nil {
		return bgp.PolicyConditions{}, err
	}
	if out.NeighborSet, err = matchSetRefFromProto(m.GetNeighborSet()); err != nil {
		return bgp.PolicyConditions{}, err
	}
	if out.AsPathSet, err = matchSetRefFromProto(m.GetAsPathSet()); err != nil {
		return bgp.PolicyConditions{}, err
	}
	if out.CommunitySet, err = matchSetRefFromProto(m.GetCommunitySet()); err != nil {
		return bgp.PolicyConditions{}, err
	}
	if out.ExtCommunitySet, err = matchSetRefFromProto(m.GetExtCommunitySet()); err != nil {
		return bgp.PolicyConditions{}, err
	}
	if out.LargeCommunitySet, err = matchSetRefFromProto(m.GetLargeCommunitySet()); err != nil {
		return bgp.PolicyConditions{}, err
	}
	if apl := m.GetAsPathLength(); apl != nil {
		op, err := asPathLengthOpFromProto(apl.GetOp())
		if err != nil {
			return bgp.PolicyConditions{}, err
		}
		out.AsPathLength = &bgp.AsPathLengthMatch{Op: op, Value: apl.GetValue()}
	}
	if fams := m.GetFamilies(); len(fams) > 0 {
		out.Families = make([]bgp.Family, len(fams))
		for i, f := range fams {
			out.Families[i] = bgp.Family(f)
		}
	}
	return out, nil
}

func matchSetRefFromProto(m *v1.BgpMatchSetRef) (*bgp.MatchSetRef, error) {
	if m == nil {
		return nil, nil
	}
	var opt bgp.MatchSetOption
	switch m.GetOption() {
	case v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_UNSPECIFIED,
		v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_ANY:
		opt = bgp.MatchSetAny
	case v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_ALL:
		opt = bgp.MatchSetAll
	case v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_INVERT:
		opt = bgp.MatchSetInvert
	default:
		return nil, fmt.Errorf("unknown match set option %s", m.GetOption())
	}
	return &bgp.MatchSetRef{Name: m.GetName(), Option: opt}, nil
}

func asPathLengthOpFromProto(op v1.BgpAsPathLengthOp) (bgp.AsPathLengthOp, error) {
	switch op {
	case v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_EQ:
		return bgp.AsPathLengthEq, nil
	case v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_GE:
		return bgp.AsPathLengthGe, nil
	case v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_LE:
		return bgp.AsPathLengthLe, nil
	default:
		return "", fmt.Errorf("as_path_length op is required (got %s)", op)
	}
}

func actionsFromProto(m *v1.BgpPolicyActions) (bgp.PolicyActions, error) {
	if m == nil {
		return bgp.PolicyActions{}, nil
	}
	disp, err := routeDispositionFromProto(m.GetDisposition(), true)
	if err != nil {
		return bgp.PolicyActions{}, err
	}
	out := bgp.PolicyActions{
		Disposition: disp,
		NextHop:     m.GetNextHop(),
	}
	if m.LocalPref != nil {
		v := m.GetLocalPref()
		out.LocalPref = &v
	}
	if med := m.GetMed(); med != nil {
		op, err := medModOpFromProto(med.GetOp())
		if err != nil {
			return bgp.PolicyActions{}, err
		}
		out.Med = &bgp.MedModAction{Op: op, Value: med.GetValue()}
	}
	if ap := m.GetAsPrepend(); ap != nil {
		if ap.GetRepeat() > math.MaxUint8 {
			return bgp.PolicyActions{}, fmt.Errorf("as_prepend repeat %d out of range", ap.GetRepeat())
		}
		out.AsPrepend = &bgp.AsPrependAction{ASN: ap.GetAsn(), Repeat: uint8(ap.GetRepeat())}
	}
	if out.Community, err = communityModFromProto(m.GetCommunity()); err != nil {
		return bgp.PolicyActions{}, err
	}
	if out.ExtCommunity, err = communityModFromProto(m.GetExtCommunity()); err != nil {
		return bgp.PolicyActions{}, err
	}
	if out.LargeCommunity, err = communityModFromProto(m.GetLargeCommunity()); err != nil {
		return bgp.PolicyActions{}, err
	}
	return out, nil
}

func routeDispositionFromProto(d v1.BgpRouteDisposition, allowUnspecified bool) (bgp.RouteDisposition, error) {
	switch d {
	case v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_UNSPECIFIED:
		if allowUnspecified {
			return bgp.RouteDispositionUnspecified, nil
		}
		return "", errors.New("route disposition is required (accept or reject)")
	case v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT:
		return bgp.RouteDispositionAccept, nil
	case v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT:
		return bgp.RouteDispositionReject, nil
	default:
		return "", fmt.Errorf("unknown route disposition %s", d)
	}
}

func medModOpFromProto(op v1.BgpMedModOp) (bgp.MedModOp, error) {
	switch op {
	case v1.BgpMedModOp_BGP_MED_MOD_OP_SET:
		return bgp.MedModSet, nil
	case v1.BgpMedModOp_BGP_MED_MOD_OP_ADD:
		return bgp.MedModAdd, nil
	default:
		return "", fmt.Errorf("med op is required (got %s)", op)
	}
}

func communityModFromProto(m *v1.BgpCommunityModAction) (*bgp.CommunityModAction, error) {
	if m == nil {
		return nil, nil
	}
	var op bgp.CommunityModOp
	switch m.GetOp() {
	case v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_ADD:
		op = bgp.CommunityModAdd
	case v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_REMOVE:
		op = bgp.CommunityModRemove
	case v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_REPLACE:
		op = bgp.CommunityModReplace
	default:
		return nil, fmt.Errorf("community action op is required (got %s)", m.GetOp())
	}
	return &bgp.CommunityModAction{Op: op, Values: slices.Clone(m.GetValues())}, nil
}

func routePolicyToProto(p bgp.RoutePolicy, configOwned bool) *v1.BgpRoutePolicy {
	stmts := make([]*v1.BgpPolicyStatement, len(p.Statements))
	for i, st := range p.Statements {
		stmts[i] = &v1.BgpPolicyStatement{
			Name:       st.Name,
			Conditions: conditionsToProto(st.Conditions),
			Actions:    actionsToProto(st.Actions),
		}
	}
	return &v1.BgpRoutePolicy{
		Name:        p.Name,
		Statements:  stmts,
		ConfigOwned: configOwned,
	}
}

func conditionsToProto(c bgp.PolicyConditions) *v1.BgpPolicyConditions {
	out := &v1.BgpPolicyConditions{
		PrefixSet:         matchSetRefToProto(c.PrefixSet),
		NeighborSet:       matchSetRefToProto(c.NeighborSet),
		AsPathSet:         matchSetRefToProto(c.AsPathSet),
		CommunitySet:      matchSetRefToProto(c.CommunitySet),
		ExtCommunitySet:   matchSetRefToProto(c.ExtCommunitySet),
		LargeCommunitySet: matchSetRefToProto(c.LargeCommunitySet),
	}
	if c.AsPathLength != nil {
		out.AsPathLength = &v1.BgpAsPathLengthMatch{
			Op:    asPathLengthOpToProto(c.AsPathLength.Op),
			Value: c.AsPathLength.Value,
		}
	}
	if len(c.Families) > 0 {
		out.Families = make([]string, len(c.Families))
		for i, f := range c.Families {
			out.Families[i] = string(f)
		}
	}
	return out
}

func matchSetRefToProto(r *bgp.MatchSetRef) *v1.BgpMatchSetRef {
	if r == nil {
		return nil
	}
	opt := v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_ANY
	switch r.Option.Normalized() {
	case bgp.MatchSetAll:
		opt = v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_ALL
	case bgp.MatchSetInvert:
		opt = v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_INVERT
	}
	return &v1.BgpMatchSetRef{Name: r.Name, Option: opt}
}

func asPathLengthOpToProto(op bgp.AsPathLengthOp) v1.BgpAsPathLengthOp {
	switch op {
	case bgp.AsPathLengthGe:
		return v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_GE
	case bgp.AsPathLengthLe:
		return v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_LE
	default:
		return v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_EQ
	}
}

func actionsToProto(a bgp.PolicyActions) *v1.BgpPolicyActions {
	out := &v1.BgpPolicyActions{
		Disposition:    routeDispositionToProto(a.Disposition),
		Community:      communityModToProto(a.Community),
		ExtCommunity:   communityModToProto(a.ExtCommunity),
		LargeCommunity: communityModToProto(a.LargeCommunity),
		NextHop:        a.NextHop,
	}
	if a.LocalPref != nil {
		v := *a.LocalPref
		out.LocalPref = &v
	}
	if a.Med != nil {
		op := v1.BgpMedModOp_BGP_MED_MOD_OP_SET
		if a.Med.Op == bgp.MedModAdd {
			op = v1.BgpMedModOp_BGP_MED_MOD_OP_ADD
		}
		out.Med = &v1.BgpMedModAction{Op: op, Value: a.Med.Value}
	}
	if a.AsPrepend != nil {
		out.AsPrepend = &v1.BgpAsPrependAction{Asn: a.AsPrepend.ASN, Repeat: uint32(a.AsPrepend.Repeat)}
	}
	return out
}

func routeDispositionToProto(d bgp.RouteDisposition) v1.BgpRouteDisposition {
	switch d {
	case bgp.RouteDispositionAccept:
		return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT
	case bgp.RouteDispositionReject:
		return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT
	default:
		return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_UNSPECIFIED
	}
}

func communityModToProto(a *bgp.CommunityModAction) *v1.BgpCommunityModAction {
	if a == nil {
		return nil
	}
	var op v1.BgpCommunityModOp
	switch a.Op {
	case bgp.CommunityModAdd:
		op = v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_ADD
	case bgp.CommunityModRemove:
		op = v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_REMOVE
	case bgp.CommunityModReplace:
		op = v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_REPLACE
	}
	return &v1.BgpCommunityModAction{Op: op, Values: slices.Clone(a.Values)}
}

func policyDirectionFromProto(d v1.BgpPolicyDirection) (bgp.PolicyDirection, error) {
	switch d {
	case v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT:
		return bgp.PolicyDirectionImport, nil
	case v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT:
		return bgp.PolicyDirectionExport, nil
	default:
		return "", fmt.Errorf("policy direction is required (got %s)", d)
	}
}

func policyDirectionToProto(d bgp.PolicyDirection) v1.BgpPolicyDirection {
	switch d {
	case bgp.PolicyDirectionImport:
		return v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT
	case bgp.PolicyDirectionExport:
		return v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT
	default:
		return v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_UNSPECIFIED
	}
}

func policyAssignmentFromProto(m *v1.BgpPolicyAssignment) (bgp.PolicyAssignment, error) {
	if m == nil {
		return bgp.PolicyAssignment{}, errors.New("assignment is required")
	}
	dir, err := policyDirectionFromProto(m.GetDirection())
	if err != nil {
		return bgp.PolicyAssignment{}, err
	}
	defAct, err := routeDispositionFromProto(m.GetDefaultAction(), false)
	if err != nil {
		return bgp.PolicyAssignment{}, err
	}
	return (bgp.PolicyAssignment{
		Target:        m.GetTarget(),
		Direction:     dir,
		Policies:      slices.Clone(m.GetPolicies()),
		DefaultAction: defAct,
	}).Normalize()
}

func policyAssignmentToProto(a bgp.PolicyAssignment, configOwned bool) *v1.BgpPolicyAssignment {
	return &v1.BgpPolicyAssignment{
		Target:        a.Target,
		Direction:     policyDirectionToProto(a.Direction),
		Policies:      slices.Clone(a.Policies),
		DefaultAction: routeDispositionToProto(a.DefaultAction),
		ConfigOwned:   configOwned,
	}
}
