package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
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
	logger        *zap.Logger
	opMu          *sync.Mutex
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
		opMu:        &sync.Mutex{},
		ctrl:        ctrl,
		advertiser:  advertiser,
		nextHop:     nextHop,
		maxPolicies: maxPolicies,
		saved:       make(map[srPolicyLocalKey]netresource.ManagedSrPolicy),
	}
}

func (s *SrPolicyServer) SetOpMutex(mu *sync.Mutex) {
	if mu != nil {
		s.opMu = mu
	}
}

func (s *SrPolicyServer) SetStore(store SrPolicyStore) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.store = store
}

func (s *SrPolicyServer) SetConflictCheck(fn func(bgp.SRPolicyKey) bool) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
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
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var errs []error
	for _, rec := range policies {
		p, err := localSRPolicyFromRecord(rec)
		if err != nil {
			s.appendUnrestored(rec)
			errs = append(errs, fmt.Errorf("restore sr-policy %s: %w", srPolicyTrigger(rec.Color, rec.Endpoint), err))
			continue
		}
		if err := s.ctrl.ApplyLocalSRPolicyCapped(localCandidate(p), s.maxPolicies); err != nil {
			s.appendUnrestored(rec)
			errs = append(errs, fmt.Errorf("restore sr-policy %s: %w", srPolicyTrigger(rec.Color, rec.Endpoint), err))
			continue
		}
		if !rec.Advertise {
			s.warnLocalSegments(p)
		}
		if err := s.syncAdvertise(ctx, rec.Advertise, p); err != nil {
			errs = append(errs, fmt.Errorf("restore sr-policy %s advertise: %w", srPolicyTrigger(rec.Color, rec.Endpoint), err))
		}
		key := srPolicyLocalKey{color: p.Color, endpoint: p.Endpoint}
		s.mu.Lock()
		s.saved[key] = managedSrPolicyFromPolicy(p, rec.Preference, rec.Advertise)
		s.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (s *SrPolicyServer) appendUnrestored(rec netresource.ManagedSrPolicy) {
	s.mu.Lock()
	s.unrestored = append(s.unrestored, rec)
	s.mu.Unlock()
}

func (s *SrPolicyServer) disabledErr() error {
	return connect.NewError(connect.CodeFailedPrecondition,
		errors.New("SR Policy service requires the in-process BGP speaker (--bgp-enabled)"))
}

// upsert handles both Create and Update: each is an idempotent set of the
// local candidate path for {color, endpoint}.
func (s *SrPolicyServer) upsert(ctx context.Context, defs []*v1.SrPolicyDef) []*v1.OperationError {
	errs := runRouteBatch(ctx, s.opMu, defs, s.upsertOneLocked, s.saveLocked)
	_, opErrs := batchResults(defs, errs, func(def *v1.SrPolicyDef) string { return srPolicyTrigger(def.GetColor(), def.GetEndpoint()) })
	return opErrs
}

// upsertOneLocked installs and advertises one policy and sets its record for
// the batch b. The caller holds s.opMu.
func (s *SrPolicyServer) upsertOneLocked(ctx context.Context, b *routeBatch, def *v1.SrPolicyDef) error {
	p, err := protoToLocalSRPolicy(def)
	if err != nil {
		return err
	}

	key := srPolicyLocalKey{color: p.Color, endpoint: p.Endpoint}
	if def.GetAdvertise() && s.conflictCheck != nil && s.conflictCheck(srPolicyAdvertiseKey(p)) {
		return fmt.Errorf("SR Policy %s (dist=0) is already advertised by BgpRouteService", srPolicyTrigger(p.Color, p.Endpoint.String()))
	}

	if err := s.ctrl.ApplyLocalSRPolicyCapped(localCandidate(p), s.maxPolicies); err != nil {
		return fmt.Errorf("SR Policy limit reached (sr_policy_max_policies=%d)", s.maxPolicies)
	}
	s.mu.Lock()
	prev, hadPrev := s.saved[key]
	s.mu.Unlock()

	rec := managedSrPolicyFromPolicy(p, def.GetPreference(), def.GetAdvertise())
	advErr := s.syncAdvertise(ctx, def.GetAdvertise(), p)
	if advErr != nil && len(rec.Lists) > 0 && hadPrev && prev.Advertise {
		// A failed withdrawal cannot turn the new weighted record into an advertisement.
		old, err := localSRPolicyFromRecord(prev)
		if err == nil {
			s.ctrl.ApplyLocalSRPolicy(localCandidate(old), false)
		}
		return errors.Join(advErr, err)
	}
	if !def.GetAdvertise() {
		s.warnLocalSegments(p)
	}
	if advErr != nil {
		// The advertisement in BGP is still the earlier one, if any: record
		// its route targets, so a restart advertises what was advertised.
		rec.Advertise = hadPrev && prev.Advertise
		rec.RouteTargets = nil
		if rec.Advertise {
			rec.RouteTargets = slices.Clone(prev.RouteTargets)
		}
	}
	s.mu.Lock()
	dropUnrestored(b, &s.mu, &s.unrestored, matchSrPolicyKey(key))
	s.saved[key] = rec
	s.mu.Unlock()

	advertised := def.GetAdvertise() && advErr == nil
	b.change(func() {
		s.mu.Lock()
		if hadPrev {
			s.saved[key] = prev
		} else {
			delete(s.saved, key)
		}
		s.mu.Unlock()
	}, func(ctx context.Context) error {
		return s.rollbackLocalSRPolicyLocked(ctx, p, advertised, prev, hadPrev)
	})
	return advErr
}

func (s *SrPolicyServer) rollbackLocalSRPolicyLocked(ctx context.Context, applied bgp.SRPolicy, advertised bool, prev netresource.ManagedSrPolicy, hadPrev bool) error {
	if !hadPrev {
		s.ctrl.ApplyLocalSRPolicy(localCandidate(applied), true)
		if advertised && s.advertiser != nil {
			if err := s.advertiser.WithdrawPolicy(ctx, srPolicyAdvertiseKey(applied)); err != nil {
				return fmt.Errorf("rollback SR Policy withdraw: %w", err)
			}
		}
		return nil
	}
	prevPolicy, err := localSRPolicyFromRecord(prev)
	if err != nil {
		return fmt.Errorf("rollback SR Policy restore previous: %w", err)
	}
	s.ctrl.ApplyLocalSRPolicy(localCandidate(prevPolicy), false)
	if err := s.syncAdvertise(ctx, prev.Advertise, prevPolicy); err != nil {
		return fmt.Errorf("rollback SR Policy advertise: %w", err)
	}
	return nil
}

func (s *SrPolicyServer) snapshotLocked() []netresource.ManagedSrPolicy {
	out := make([]netresource.ManagedSrPolicy, 0, len(s.saved)+len(s.unrestored))
	for _, rec := range s.saved {
		out = append(out, rec)
	}
	out = append(out, s.unrestored...)
	return out
}

// saveLocked saves the records of the policies as memory holds them. The
// caller holds s.opMu.
func (s *SrPolicyServer) saveLocked() error {
	if s.store == nil {
		return nil
	}
	s.mu.Lock()
	snap := s.snapshotLocked()
	s.mu.Unlock()
	return s.store.SaveRuntimeSrPolicies(snap)
}

// matchSrPolicyKey selects the records of the SR Policy key.
func matchSrPolicyKey(key srPolicyLocalKey) func(netresource.ManagedSrPolicy) bool {
	return func(rec netresource.ManagedSrPolicy) bool {
		ep, err := netip.ParseAddr(rec.Endpoint)
		return err == nil && rec.Color == key.color && ep == key.endpoint
	}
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
		if s.conflictCheck != nil && s.conflictCheck(srPolicyAdvertiseKey(p)) {
			return nil
		}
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
	keys := req.Msg.GetKeys()
	errs := runRouteBatch(ctx, s.opMu, keys, s.deleteOneLocked, s.saveLocked)
	_, opErrs := batchResults(keys, errs, func(key *v1.SrPolicyKey) string { return srPolicyTrigger(key.GetColor(), key.GetEndpoint()) })
	return connect.NewResponse(&v1.SrPolicyDeleteResponse{Errors: opErrs}), nil
}

var errNoLocalSrPolicy = errors.New("no local SR Policy for this color/endpoint (BGP-learned policies are read-only)")

// deleteOneLocked removes the policy's record for the batch b, and withdraws
// and uninstalls the policy once the removal is saved. The caller holds
// s.opMu.
func (s *SrPolicyServer) deleteOneLocked(ctx context.Context, b *routeBatch, key *v1.SrPolicyKey) error {
	endpoint, err := netip.ParseAddr(key.GetEndpoint())
	if err != nil {
		return fmt.Errorf("invalid endpoint: %v", err)
	}
	if !endpoint.Is6() {
		return errors.New("endpoint must be IPv6")
	}
	k := srPolicyLocalKey{color: key.GetColor(), endpoint: endpoint}
	if first, ok := b.claim(k); !ok {
		// The earlier entry of k deleted it, or failed to.
		b.sameAs(first, func(err error) error {
			if err == nil {
				return errNoLocalSrPolicy
			}
			return err
		})
		return nil
	}
	inCtrl := s.ctrl.HasLocalSRPolicy(key.GetColor(), endpoint)
	s.mu.Lock()
	removed := dropUnrestored(b, &s.mu, &s.unrestored, matchSrPolicyKey(k))
	if !inCtrl && len(removed) == 0 {
		s.mu.Unlock()
		return errNoLocalSrPolicy
	}
	prev, hadPrev := s.saved[k]
	delete(s.saved, k)
	s.mu.Unlock()
	if hadPrev {
		b.change(func() {
			s.mu.Lock()
			s.saved[k] = prev
			s.mu.Unlock()
		}, nil)
	}
	if !inCtrl {
		return nil
	}
	b.after(func(ctx context.Context) error {
		lp := apply.LocalSRPolicy(key.GetColor(), endpoint, nil, 0)
		advKey := srPolicyAdvertiseKey(lp)
		if s.advertiser != nil && (s.conflictCheck == nil || !s.conflictCheck(advKey)) {
			if err := s.advertiser.WithdrawPolicy(ctx, advKey); err != nil {
				if hadPrev || len(removed) > 0 {
					s.mu.Lock()
					if hadPrev {
						s.saved[k] = prev
					}
					s.unrestored = append(s.unrestored, removed...)
					s.mu.Unlock()
					b.reinserted()
				}
				return err
			}
		}
		s.ctrl.ApplyLocalSRPolicy(lp, true)
		return nil
	})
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
	c := p.Candidates[0]
	var lists []netresource.ManagedPolicyList
	for _, l := range c.SegmentLists {
		lists = append(lists, netresource.ManagedPolicyList{Weight: l.Weight, Segments: addrStrings(l.Segments), SegmentMeta: segmentMetaToManaged(l.SegmentMeta)})
	}
	return netresource.ManagedSrPolicy{
		Lists:        lists,
		Color:        p.Color,
		Endpoint:     p.Endpoint.String(),
		Preference:   preference,
		Segments:     addrStrings(c.SegmentList),
		SegmentMeta:  segmentMetaToManaged(p.Candidates[0].SegmentMeta),
		Advertise:    advertise,
		RouteTargets: addrStrings(p.Candidates[0].RouteTargets),
	}
}

// addrStrings returns the text form of addrs, or nil when there are none.
func addrStrings(addrs []netip.Addr) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func localSRPolicyFromRecord(rec netresource.ManagedSrPolicy) (bgp.SRPolicy, error) {
	if len(rec.Lists) > 0 {
		def := &v1.SrPolicyDef{Color: rec.Color, Endpoint: rec.Endpoint, Preference: rec.Preference, Advertise: rec.Advertise, RouteTargets: rec.RouteTargets}
		for _, l := range rec.Lists {
			meta, err := managedToSegmentMeta(l.SegmentMeta, len(l.Segments))
			if err != nil {
				return bgp.SRPolicy{}, err
			}
			def.Lists = append(def.Lists, &v1.SrPolicyTransport{Segments: l.Segments, Weight: l.Weight, SegmentMeta: segmentMetaToProto(meta)})
		}
		return protoToLocalSRPolicy(def)
	}
	endpoint, segments, err := parseSRPolicyEndpointSegments(rec.Endpoint, rec.Segments)
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	meta, err := managedToSegmentMeta(rec.SegmentMeta, len(segments))
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	p := apply.LocalSRPolicyWithMeta(rec.Color, endpoint, segments, meta, rec.Preference)
	if err := apply.ValidateSRPolicyCandidate(p.Candidates[0]); err != nil {
		return bgp.SRPolicy{}, err
	}
	return withSRPolicyRouteTargets(p, rec.RouteTargets, rec.Advertise)
}

// The BGP speaker warns for advertised policies. For local steering,
// check only the outer destination. Later segments may be packed C-SIDs.
func (s *SrPolicyServer) warnLocalSegments(p bgp.SRPolicy) {
	if s.logger == nil {
		return
	}
	for i, list := range p.Candidates[0].Lists() {
		if len(list.Segments) == 0 || bpf.IsSRv6NodeAddr(list.Segments[0]) {
			continue
		}
		s.logger.Warn("the first segment of a local SR Policy does not name an SRv6 node",
			zap.Uint32("color", p.Color), zap.Stringer("endpoint", p.Endpoint),
			zap.Int("list", i+1), zap.Stringer("segment", list.Segments[0]))
	}
}

// localCandidate is local policy p as the SR Policy table holds it. Route
// targets describe only the advertisement, so the local candidate carries
// none.
func localCandidate(p bgp.SRPolicy) bgp.SRPolicy {
	if len(p.Candidates) == 0 || p.Candidates[0].RouteTargets == nil {
		return p
	}
	p.Candidates = slices.Clone(p.Candidates)
	p.Candidates[0].RouteTargets = nil
	return p
}

// withSRPolicyRouteTargets sets the route targets of local policy p's
// advertisement. They say which headends the advertisement is for, so a
// policy that is not advertised cannot have them.
func withSRPolicyRouteTargets(p bgp.SRPolicy, routeTargets []string, advertise bool) (bgp.SRPolicy, error) {
	if len(routeTargets) > 0 && !advertise {
		return bgp.SRPolicy{}, errors.New("route_targets apply to the BGP advertisement and need advertise")
	}
	rts, err := bgp.ParseSRPolicyRouteTargets(routeTargets)
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	p.Candidates[0].RouteTargets = rts
	return p, nil
}

func protoToLocalSRPolicy(def *v1.SrPolicyDef) (bgp.SRPolicy, error) {
	if len(def.GetLists()) > 0 {
		return localPolicyLists(def)
	}
	endpoint, segments, err := parseSRPolicyEndpointSegments(def.GetEndpoint(), def.GetSegments())
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	meta, err := protoToSegmentMeta(def.GetSegmentMeta(), len(segments))
	if err != nil {
		return bgp.SRPolicy{}, err
	}
	p := apply.LocalSRPolicyWithMeta(def.GetColor(), endpoint, segments, meta, def.GetPreference())
	if err := apply.ValidateSRPolicyCandidate(p.Candidates[0]); err != nil {
		return bgp.SRPolicy{}, err
	}
	return withSRPolicyRouteTargets(p, def.GetRouteTargets(), def.GetAdvertise())
}

func localPolicyLists(def *v1.SrPolicyDef) (bgp.SRPolicy, error) {
	if def.Advertise || len(def.RouteTargets)+len(def.Segments)+len(def.SegmentMeta) > 0 {
		return bgp.SRPolicy{}, errors.New("lists require local steering without top-level segments or metadata")
	}
	var p bgp.SRPolicy
	for i, l := range def.Lists {
		ep, segs, err := parseSRPolicyEndpointSegments(def.Endpoint, l.GetSegments())
		if err != nil {
			return bgp.SRPolicy{}, fmt.Errorf("list %d: %w", i+1, err)
		}
		meta, err := protoToSegmentMeta(l.GetSegmentMeta(), len(segs))
		if err != nil {
			return bgp.SRPolicy{}, fmt.Errorf("list %d: %w", i+1, err)
		}
		if i == 0 {
			p = apply.LocalSRPolicyWithMeta(def.Color, ep, segs, meta, def.Preference)
		}
		c := &p.Candidates[0]
		c.SegmentLists = append(c.SegmentLists, bgp.WeightedSegmentList{Segments: segs, Weight: max(1, l.Weight), SegmentMeta: meta})
	}
	return p, apply.ValidateSRPolicyCandidate(p.Candidates[0])
}

func protoToSegmentMeta(in []*v1.SrPolicySegmentMeta, segCount int) ([]bgp.SRPolicySegmentMeta, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) != segCount {
		return nil, fmt.Errorf("segment_meta length %d does not match segments length %d", len(in), segCount)
	}
	out := make([]bgp.SRPolicySegmentMeta, len(in))
	hasNonZero := false
	for i, m := range in {
		if m == nil {
			continue
		}
		if m.GetEndpointBehavior() > 0xFFFF {
			return nil, fmt.Errorf("segment_meta[%d]: endpoint_behavior %d exceeds uint16 range", i, m.GetEndpointBehavior())
		}
		if err := validateSegmentMetaLengths(i, m.GetBlockLen(), m.GetNodeLen(), m.GetFuncLen(), m.GetArgLen()); err != nil {
			return nil, err
		}
		out[i] = bgp.SRPolicySegmentMeta{
			EndpointBehavior: uint16(m.GetEndpointBehavior()),
			Structure: bgp.SIDStructure{
				LocatorBlockLen: uint8(m.GetBlockLen()),
				LocatorNodeLen:  uint8(m.GetNodeLen()),
				FunctionLen:     uint8(m.GetFuncLen()),
				ArgumentLen:     uint8(m.GetArgLen()),
			},
		}
		if !out[i].IsZero() {
			hasNonZero = true
		}
	}
	if !hasNonZero {
		return nil, nil
	}
	return out, nil
}

func validateSegmentMetaLengths(idx int, blockLen, nodeLen, funcLen, argLen uint32) error {
	if blockLen > 255 || nodeLen > 255 || funcLen > 255 || argLen > 255 {
		return fmt.Errorf("segment_meta[%d]: SID structure field exceeds uint8 range", idx)
	}
	if blockLen+nodeLen+funcLen+argLen > 128 {
		return fmt.Errorf("segment_meta[%d]: SID structure %d/%d/%d/%d exceeds 128 bits",
			idx, blockLen, nodeLen, funcLen, argLen)
	}
	return nil
}

func managedToSegmentMeta(in []netresource.ManagedSrPolicySegmentMeta, segCount int) ([]bgp.SRPolicySegmentMeta, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) != segCount {
		return nil, fmt.Errorf("segment_meta length %d does not match segments length %d", len(in), segCount)
	}
	out := make([]bgp.SRPolicySegmentMeta, len(in))
	hasNonZero := false
	for i, m := range in {
		if int(m.BlockLen)+int(m.NodeLen)+int(m.FuncLen)+int(m.ArgLen) > 128 {
			return nil, fmt.Errorf("segment_meta[%d]: SID structure %d/%d/%d/%d exceeds 128 bits",
				i, m.BlockLen, m.NodeLen, m.FuncLen, m.ArgLen)
		}
		out[i] = bgp.SRPolicySegmentMeta{
			EndpointBehavior: m.EndpointBehavior,
			Structure: bgp.SIDStructure{
				LocatorBlockLen: m.BlockLen,
				LocatorNodeLen:  m.NodeLen,
				FunctionLen:     m.FuncLen,
				ArgumentLen:     m.ArgLen,
			},
		}
		if !out[i].IsZero() {
			hasNonZero = true
		}
	}
	if !hasNonZero {
		return nil, nil
	}
	return out, nil
}

func segmentMetaToManaged(in []bgp.SRPolicySegmentMeta) []netresource.ManagedSrPolicySegmentMeta {
	if len(in) == 0 {
		return nil
	}
	out := make([]netresource.ManagedSrPolicySegmentMeta, len(in))
	for i, m := range in {
		out[i] = netresource.ManagedSrPolicySegmentMeta{
			EndpointBehavior: m.EndpointBehavior,
			BlockLen:         m.Structure.LocatorBlockLen,
			NodeLen:          m.Structure.LocatorNodeLen,
			FuncLen:          m.Structure.FunctionLen,
			ArgLen:           m.Structure.ArgumentLen,
		}
	}
	return out
}

func segmentMetaToProto(in []bgp.SRPolicySegmentMeta) []*v1.SrPolicySegmentMeta {
	if len(in) == 0 {
		return nil
	}
	out := make([]*v1.SrPolicySegmentMeta, len(in))
	for i, m := range in {
		out[i] = &v1.SrPolicySegmentMeta{
			EndpointBehavior: uint32(m.EndpointBehavior),
			BlockLen:         uint32(m.Structure.LocatorBlockLen),
			NodeLen:          uint32(m.Structure.LocatorNodeLen),
			FuncLen:          uint32(m.Structure.FunctionLen),
			ArgLen:           uint32(m.Structure.ArgumentLen),
		}
	}
	return out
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
		var lists []*v1.SrPolicyTransport
		for _, l := range c.Lists {
			lists = append(lists, &v1.SrPolicyTransport{Weight: l.Weight, Segments: addrStrings(l.Segments), SegmentMeta: segmentMetaToProto(l.SegmentMeta), Installed: l.Installed, Reason: l.Reason})
		}
		cands = append(cands, &v1.SrPolicyCandidate{
			Lists:               lists,
			Origin:              originToProto(c.Origin),
			Distinguisher:       c.Distinguisher,
			Preference:          c.Preference,
			Segments:            segs,
			SegmentMeta:         segmentMetaToProto(c.SegmentMeta),
			Active:              c.Active,
			RouteTargets:        addrStrings(c.RouteTargets),
			NotForThisHeadend:   c.NotForThisHeadend,
			InvalidSegmentLists: invalidSegmentListStrings(c.InvalidSegmentLists),
		})
	}
	var retained []*v1.SrPolicyTransport
	for _, l := range snap.Retained {
		retained = append(retained, &v1.SrPolicyTransport{Segments: addrStrings(l.Segments), Weight: l.Weight, Installed: true})
	}
	return &v1.SrPolicyEntry{
		RetainedLists: retained,
		Color:         snap.Color,
		Endpoint:      snap.Endpoint.String(),
		PolicyId:      snap.PolicyID,
		Candidates:    cands,
	}
}

func invalidSegmentListStrings(lists []bgp.InvalidSegmentList) []string {
	if len(lists) == 0 {
		return nil
	}
	out := make([]string, len(lists))
	for i, l := range lists {
		out[i] = l.String()
	}
	return out
}

func originToProto(o bgp.Origin) v1.SrPolicyOrigin {
	switch o {
	case bgp.OriginPlugin:
		return v1.SrPolicyOrigin_SR_POLICY_ORIGIN_PLUGIN
	case bgp.OriginLocal:
		return v1.SrPolicyOrigin_SR_POLICY_ORIGIN_LOCAL
	case bgp.OriginBGP:
		return v1.SrPolicyOrigin_SR_POLICY_ORIGIN_BGP
	default:
		return v1.SrPolicyOrigin_SR_POLICY_ORIGIN_UNSPECIFIED
	}
}
