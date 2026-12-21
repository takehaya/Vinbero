package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// SrPolicyStore persists operator-defined local SR Policies across restarts.
type SrPolicyStore interface {
	SaveRuntimeSrPolicies([]netresource.ManagedSrPolicy) error
}

type srPolicyLocalKey struct {
	color    uint32
	endpoint netip.Addr
}

// srPolicyController is the subset of the BGP applier the SR Policy
// service drives: install/withdraw operator-defined policies and read the
// combined (local + BGP) table. It is nil when the in-process BGP speaker
// is disabled, in which case every RPC fails with FailedPrecondition.
type srPolicyController interface {
	ApplyLocalSRPolicy(p bgp.SRPolicy, withdraw bool)
	// ApplyLocalSRPolicyCapped installs a local policy, rejecting a NEW one beyond
	// max (0 = unlimited); the count check and install are atomic.
	ApplyLocalSRPolicyCapped(p bgp.SRPolicy, max uint32) error
	ListSRPolicies() []apply.SRPolicySnapshot
	HasLocalSRPolicy(color uint32, endpoint netip.Addr) bool
}

// SrPolicyServer is the Connect RPC handler for SrPolicyService. CRUD acts
// on operator-defined (local) SR Policies; BGP-learned policies are
// read-only (visible in List, rejected by Update/Delete). A local policy whose
// advertise flag is set is also originated into BGP (SAFI 73) via advertiser.
type SrPolicyServer struct {
	mu            sync.Mutex
	ctrl          srPolicyController
	advertiser    bgp.SRPolicyController
	nextHop       string
	maxPolicies   uint32
	store         SrPolicyStore
	saved         map[srPolicyLocalKey]netresource.ManagedSrPolicy
	unrestored    []netresource.ManagedSrPolicy
	conflictCheck func(bgp.SRPolicyKey) bool
}

func NewSrPolicyServer(ctrl srPolicyController, advertiser bgp.SRPolicyController, nextHop string, maxPolicies uint32) *SrPolicyServer {
	return &SrPolicyServer{
		ctrl:        ctrl,
		advertiser:  advertiser,
		nextHop:     nextHop,
		maxPolicies: maxPolicies,
		saved:       make(map[srPolicyLocalKey]netresource.ManagedSrPolicy),
	}
}

func (s *SrPolicyServer) SetStore(store SrPolicyStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store = store
}

func (s *SrPolicyServer) SetConflictCheck(fn func(bgp.SRPolicyKey) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conflictCheck = fn
}

func (s *SrPolicyServer) HasAdvertisedPolicy(color uint32, endpoint netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := srPolicyLocalKey{color: color, endpoint: endpoint}
	if rec, ok := s.saved[key]; ok && rec.Advertise {
		return true
	}
	for _, rec := range s.unrestored {
		if ep, err := netip.ParseAddr(rec.Endpoint); err == nil && rec.Color == color && ep == endpoint && rec.Advertise {
			return true
		}
	}
	return false
}

// Restore re-installs saved local SR Policies (and re-originates advertised
// ones into BGP) at daemon startup without re-writing the state file.
func (s *SrPolicyServer) Restore(ctx context.Context, policies []netresource.ManagedSrPolicy) error {
	if s.ctrl == nil || len(policies) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, rec := range policies {
		p, err := localSRPolicyFromRecord(rec)
		if err != nil {
			s.unrestored = append(s.unrestored, rec)
			errs = append(errs, fmt.Errorf("restore sr-policy %s: %w", srPolicyTrigger(rec.Color, rec.Endpoint), err))
			continue
		}
		if err := s.ctrl.ApplyLocalSRPolicyCapped(p, s.maxPolicies); err != nil {
			s.unrestored = append(s.unrestored, rec)
			errs = append(errs, fmt.Errorf("restore sr-policy %s: %w", srPolicyTrigger(rec.Color, rec.Endpoint), err))
			continue
		}
		if err := s.syncAdvertise(ctx, rec.Advertise, p); err != nil {
			errs = append(errs, fmt.Errorf("restore sr-policy %s advertise: %w", srPolicyTrigger(rec.Color, rec.Endpoint), err))
		}
		key := srPolicyLocalKey{color: p.Color, endpoint: p.Endpoint}
		s.saved[key] = managedSrPolicyFromPolicy(p, rec.Preference, rec.Advertise)
	}
	return errors.Join(errs...)
}

func (s *SrPolicyServer) disabledErr() error {
	return connect.NewError(connect.CodeFailedPrecondition,
		errors.New("SR Policy service requires the in-process BGP speaker (--bgp-enabled)"))
}

// upsert handles both Create and Update: each is an idempotent set of the
// local candidate path for {color, endpoint}.
func (s *SrPolicyServer) upsert(ctx context.Context, defs []*v1.SrPolicyDef) []*v1.OperationError {
	errs := make([]*v1.OperationError, 0)
	for _, def := range defs {
		if err := s.upsertOne(ctx, def); err != nil {
			errs = append(errs, &v1.OperationError{
				TriggerPrefix: srPolicyTrigger(def.GetColor(), def.GetEndpoint()),
				Reason:        err.Error(),
			})
		}
	}
	return errs
}

func (s *SrPolicyServer) upsertOne(ctx context.Context, def *v1.SrPolicyDef) error {
	p, err := protoToLocalSRPolicy(def)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := srPolicyLocalKey{color: p.Color, endpoint: p.Endpoint}
	prev, hadPrev := s.saved[key]
	if def.GetAdvertise() && s.conflictCheck != nil && s.conflictCheck(srPolicyAdvertiseKey(p)) {
		return fmt.Errorf("SR Policy %s (dist=0) is already advertised by BgpRouteService", srPolicyTrigger(p.Color, p.Endpoint.String()))
	}

	if err := s.ctrl.ApplyLocalSRPolicyCapped(p, s.maxPolicies); err != nil {
		return fmt.Errorf("SR Policy limit reached (sr_policy_max_policies=%d)", s.maxPolicies)
	}
	rec := managedSrPolicyFromPolicy(p, def.GetPreference(), def.GetAdvertise())
	advErr := s.syncAdvertise(ctx, def.GetAdvertise(), p)
	if advErr != nil {
		rec.Advertise = hadPrev && prev.Advertise
	}
	prevUnrestored := s.unrestored
	s.unrestored = dropUnrestoredSrPolicy(s.unrestored, key)
	s.saved[key] = rec
	if err := s.persistLocked(); err != nil {
		s.unrestored = prevUnrestored
		if hadPrev {
			s.saved[key] = prev
		} else {
			delete(s.saved, key)
		}
		s.rollbackLocalSRPolicyLocked(ctx, p, prev, hadPrev)
		return err
	}
	return advErr
}

func (s *SrPolicyServer) rollbackLocalSRPolicyLocked(ctx context.Context, applied bgp.SRPolicy, prev netresource.ManagedSrPolicy, hadPrev bool) {
	if !hadPrev {
		s.ctrl.ApplyLocalSRPolicy(applied, true)
		if s.advertiser != nil {
			_ = s.advertiser.WithdrawPolicy(ctx, srPolicyAdvertiseKey(applied))
		}
		return
	}
	if prevPolicy, err := localSRPolicyFromRecord(prev); err == nil {
		s.ctrl.ApplyLocalSRPolicy(prevPolicy, false)
		_ = s.syncAdvertise(ctx, prev.Advertise, prevPolicy)
	}
}

func (s *SrPolicyServer) persistLocked() error {
	if s.store == nil {
		return nil
	}
	out := make([]netresource.ManagedSrPolicy, 0, len(s.saved)+len(s.unrestored))
	for _, rec := range s.saved {
		out = append(out, rec)
	}
	out = append(out, s.unrestored...)
	return s.store.SaveRuntimeSrPolicies(out)
}

func hasUnrestoredSrPolicy(in []netresource.ManagedSrPolicy, key srPolicyLocalKey) bool {
	for _, rec := range in {
		if ep, err := netip.ParseAddr(rec.Endpoint); err == nil && rec.Color == key.color && ep == key.endpoint {
			return true
		}
	}
	return false
}

func dropUnrestoredSrPolicy(in []netresource.ManagedSrPolicy, key srPolicyLocalKey) []netresource.ManagedSrPolicy {
	if len(in) == 0 {
		return in
	}
	out := make([]netresource.ManagedSrPolicy, 0, len(in))
	for _, rec := range in {
		if ep, err := netip.ParseAddr(rec.Endpoint); err == nil && rec.Color == key.color && ep == key.endpoint {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// srPolicyAdvertiseKey is the BGP SR Policy NLRI key for advertising or
// withdrawing a local policy. It reuses the local candidate's distinguisher so a
// withdraw matches what syncAdvertise pushed; a local policy from
// apply.LocalSRPolicy always carries exactly one candidate.
func srPolicyAdvertiseKey(p bgp.SRPolicy) bgp.SRPolicyKey {
	return bgp.SRPolicyKey{
		Color:         p.Color,
		Endpoint:      p.Endpoint,
		Distinguisher: p.Candidates[0].Distinguisher,
	}
}

// syncAdvertise reconciles a local policy's BGP advertisement with its advertise
// flag: push it into SAFI 73 (origin local) when set, or withdraw any prior
// advertisement when not, so toggling the flag off on an Update stops advertising.
func (s *SrPolicyServer) syncAdvertise(ctx context.Context, advertise bool, p bgp.SRPolicy) error {
	if s.advertiser == nil {
		if advertise {
			return errors.New("advertise requires the in-process BGP speaker (--bgp-enabled)")
		}
		return nil
	}
	if !advertise {
		return s.advertiser.WithdrawPolicy(ctx, srPolicyAdvertiseKey(p))
	}
	nh, err := bgp.ValidateIPv6NextHop(s.nextHop)
	if err != nil {
		return fmt.Errorf("bgp.global.next_hop %w", err)
	}
	adv := p
	adv.AdvertiseNextHop = nh
	return s.advertiser.PushPolicy(ctx, adv)
}

func (s *SrPolicyServer) SrPolicyCreate(
	ctx context.Context,
	req *connect.Request[v1.SrPolicyCreateRequest],
) (*connect.Response[v1.SrPolicyCreateResponse], error) {
	if s.ctrl == nil {
		return nil, s.disabledErr()
	}
	return connect.NewResponse(&v1.SrPolicyCreateResponse{
		Errors: s.upsert(ctx, req.Msg.GetPolicies()),
	}), nil
}

func (s *SrPolicyServer) SrPolicyUpdate(
	ctx context.Context,
	req *connect.Request[v1.SrPolicyUpdateRequest],
) (*connect.Response[v1.SrPolicyUpdateResponse], error) {
	if s.ctrl == nil {
		return nil, s.disabledErr()
	}
	return connect.NewResponse(&v1.SrPolicyUpdateResponse{
		Errors: s.upsert(ctx, req.Msg.GetPolicies()),
	}), nil
}

func (s *SrPolicyServer) SrPolicyDelete(
	ctx context.Context,
	req *connect.Request[v1.SrPolicyDeleteRequest],
) (*connect.Response[v1.SrPolicyDeleteResponse], error) {
	if s.ctrl == nil {
		return nil, s.disabledErr()
	}
	errs := make([]*v1.OperationError, 0)
	for _, key := range req.Msg.GetKeys() {
		if err := s.deleteOne(ctx, key); err != nil {
			errs = append(errs, &v1.OperationError{
				TriggerPrefix: srPolicyTrigger(key.GetColor(), key.GetEndpoint()),
				Reason:        err.Error(),
			})
		}
	}
	return connect.NewResponse(&v1.SrPolicyDeleteResponse{Errors: errs}), nil
}

func (s *SrPolicyServer) deleteOne(ctx context.Context, key *v1.SrPolicyKey) error {
	endpoint, err := netip.ParseAddr(key.GetEndpoint())
	if err != nil {
		return fmt.Errorf("invalid endpoint: %v", err)
	}
	if !endpoint.Is6() {
		return errors.New("endpoint must be IPv6")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := srPolicyLocalKey{color: key.GetColor(), endpoint: endpoint}
	inCtrl := s.ctrl.HasLocalSRPolicy(key.GetColor(), endpoint)
	inUnrestored := hasUnrestoredSrPolicy(s.unrestored, k)
	if !inCtrl && !inUnrestored {
		return errors.New("no local SR Policy for this color/endpoint (BGP-learned policies are read-only)")
	}
	prev, hadPrev := s.saved[k]
	prevUnrestored := s.unrestored
	s.unrestored = dropUnrestoredSrPolicy(s.unrestored, k)
	if hadPrev || inUnrestored {
		delete(s.saved, k)
		if err := s.persistLocked(); err != nil {
			s.unrestored = prevUnrestored
			if hadPrev {
				s.saved[k] = prev
			}
			return err
		}
	}
	if !inCtrl {
		return nil
	}
	lp := apply.LocalSRPolicy(key.GetColor(), endpoint, nil, 0)
	if s.advertiser != nil {
		if err := s.advertiser.WithdrawPolicy(ctx, srPolicyAdvertiseKey(lp)); err != nil {
			s.unrestored = prevUnrestored
			if hadPrev {
				s.saved[k] = prev
			}
			if rbErr := s.persistLocked(); rbErr != nil {
				return errors.Join(err, fmt.Errorf("re-persist SR Policy after withdraw failure: %w", rbErr))
			}
			return err
		}
	}
	s.ctrl.ApplyLocalSRPolicy(lp, true)
	return nil
}

func (s *SrPolicyServer) SrPolicyList(
	_ context.Context,
	_ *connect.Request[v1.SrPolicyListRequest],
) (*connect.Response[v1.SrPolicyListResponse], error) {
	if s.ctrl == nil {
		return nil, s.disabledErr()
	}
	snaps := s.ctrl.ListSRPolicies()
	entries := make([]*v1.SrPolicyEntry, 0, len(snaps))
	for i := range snaps {
		entries = append(entries, snapshotToProto(&snaps[i]))
	}
	return connect.NewResponse(&v1.SrPolicyListResponse{Entries: entries}), nil
}

func managedSrPolicyFromPolicy(p bgp.SRPolicy, preference uint32, advertise bool) netresource.ManagedSrPolicy {
	segs := make([]string, len(p.Candidates[0].SegmentList))
	for i, sid := range p.Candidates[0].SegmentList {
		segs[i] = sid.String()
	}
	return netresource.ManagedSrPolicy{
		Color:      p.Color,
		Endpoint:   p.Endpoint.String(),
		Preference: preference,
		Segments:   segs,
		Advertise:  advertise,
	}
}

func localSRPolicyFromRecord(rec netresource.ManagedSrPolicy) (bgp.SRPolicy, error) {
	endpoint, segments, err := parseSRPolicyEndpointSegments(rec.Endpoint, rec.Segments)
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	return apply.LocalSRPolicy(rec.Color, endpoint, segments, rec.Preference), nil
}

func protoToLocalSRPolicy(def *v1.SrPolicyDef) (bgp.SRPolicy, error) {
	endpoint, segments, err := parseSRPolicyEndpointSegments(def.GetEndpoint(), def.GetSegments())
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	return apply.LocalSRPolicy(def.GetColor(), endpoint, segments, def.GetPreference()), nil
}

func parseSRPolicyEndpointSegments(endpoint string, segs []string) (netip.Addr, []netip.Addr, error) {
	ep, err := netip.ParseAddr(endpoint)
	if err != nil {
		return netip.Addr{}, nil, fmt.Errorf("invalid endpoint: %w", err)
	}
	if !ep.Is6() {
		return netip.Addr{}, nil, fmt.Errorf("endpoint must be IPv6: %s", ep)
	}
	if len(segs) == 0 {
		return netip.Addr{}, nil, errors.New("at least one transport segment is required")
	}
	out := make([]netip.Addr, 0, len(segs))
	for _, s := range segs {
		sid, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Addr{}, nil, fmt.Errorf("invalid segment %q: %w", s, err)
		}
		if !sid.Is6() {
			return netip.Addr{}, nil, fmt.Errorf("transport segment must be IPv6: %s", sid)
		}
		out = append(out, sid)
	}
	return ep, out, nil
}

func srPolicyTrigger(color uint32, endpoint string) string {
	return fmt.Sprintf("color=%d endpoint=%s", color, endpoint)
}

func srPolicyKeyTrigger(color uint32, endpoint string, distinguisher uint32) string {
	return fmt.Sprintf("color=%d endpoint=%s dist=%d", color, endpoint, distinguisher)
}

func snapshotToProto(snap *apply.SRPolicySnapshot) *v1.SrPolicyEntry {
	cands := make([]*v1.SrPolicyCandidate, 0, len(snap.Candidates))
	for i := range snap.Candidates {
		c := &snap.Candidates[i]
		segs := make([]string, len(c.SegmentList))
		for j, sid := range c.SegmentList {
			segs[j] = sid.String()
		}
		cands = append(cands, &v1.SrPolicyCandidate{
			Origin:        originToProto(c.Origin),
			Distinguisher: c.Distinguisher,
			Preference:    c.Preference,
			Segments:      segs,
			Active:        c.Active,
		})
	}
	return &v1.SrPolicyEntry{
		Color:      snap.Color,
		Endpoint:   snap.Endpoint.String(),
		PolicyId:   snap.PolicyID,
		Candidates: cands,
	}
}

func originToProto(o bgp.Origin) v1.SrPolicyOrigin {
	switch o {
	case bgp.OriginLocal:
		return v1.SrPolicyOrigin_SR_POLICY_ORIGIN_LOCAL
	case bgp.OriginBGP:
		return v1.SrPolicyOrigin_SR_POLICY_ORIGIN_BGP
	default:
		return v1.SrPolicyOrigin_SR_POLICY_ORIGIN_UNSPECIFIED
	}
}
