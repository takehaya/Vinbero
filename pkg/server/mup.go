package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

// MupRouteStore persists locally-originated MUP routes across restarts.
type MupRouteStore interface {
	SaveRuntimeMupRoutes([]netresource.ManagedMupRoute) error
}

// mupLocalKey is the identity of a local MUP route: the fields of its NLRI
// key (draft-ietf-bess-mup-safi-01 §3.1). A T1ST is keyed on its RD and
// prefix only, so a new TEID for a prefix replaces the route, as it does on
// the wire.
type mupLocalKey struct {
	typ      bgp.MUPRouteType
	rd       string
	prefix   string // ISD / T1ST
	address  string // DSD
	endpoint string // T2ST
	teid     uint32 // T2ST
	teidLen  uint8  // T2ST
}

func mupKeyFor(mr bgp.MUPRoute) mupLocalKey {
	k := mupLocalKey{typ: mr.Type, rd: mr.RD}
	switch mr.Type {
	case bgp.MUPRouteTypeISD:
		k.prefix = canonicalPrefix(mr.Prefix)
	case bgp.MUPRouteTypeDSD:
		k.address = canonicalAddr(mr.Address)
	case bgp.MUPRouteTypeT1ST:
		k.prefix = canonicalPrefix(mr.Prefix)
	case bgp.MUPRouteTypeT2ST:
		k.endpoint = canonicalAddr(mr.Endpoint)
		k.teid = mr.TEID
		k.teidLen = mr.TEIDLen
	}
	return k
}

// MupServer is the Connect RPC handler for MupService. It originates a
// node's local BGP MUP routes (SAFI 85) and tracks them in memory and in the
// optional state store so MupList and restarts preserve them.
type MupServer struct {
	opMu          *sync.Mutex
	mu            sync.Mutex
	maxRoutes     uint32
	advertiser    bgp.MUPController
	nextHop       string
	vrfBindings   *vrfbgp.Manager
	locators      *locator.Manager
	layout        mupSIDLayout
	store         MupRouteStore
	routes        map[mupLocalKey]bgp.MUPRoute
	following     mupFollowIndex[struct{}] // routes whose RTs follow their binding
	sidRoutes     mupSIDIndex[struct{}]    // ISDs and DSDs by SID (FollowSidFunctions)
	unrestored    []netresource.ManagedMupRoute
	conflictCheck func(mupLocalKey, *t2stLengths) bool
}

func NewMupServer(advertiser bgp.MUPController, nextHop string, maxRoutes uint32, vrfBindings *vrfbgp.Manager, locators *locator.Manager) *MupServer {
	return &MupServer{
		opMu:        &sync.Mutex{},
		advertiser:  advertiser,
		nextHop:     nextHop,
		maxRoutes:   maxRoutes,
		vrfBindings: vrfBindings,
		locators:    locators,
		routes:      make(map[mupLocalKey]bgp.MUPRoute),
		following:   make(mupFollowIndex[struct{}]),
		sidRoutes:   newMupSIDIndex[struct{}](),
	}
}

func (s *MupServer) SetOpMutex(mu *sync.Mutex) {
	if mu != nil {
		s.opMu = mu
	}
}

func (s *MupServer) SetStore(store MupRouteStore) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.store = store
}

func (s *MupServer) SetConflictCheck(fn func(mupLocalKey, *t2stLengths) bool) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.conflictCheck = fn
}

func (s *MupServer) HasRoute(key mupLocalKey, lengths *t2stLengths) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return hasMupRoute(s.advertiser, s.routes, s.unrestored, key, lengths)
}

func hasMupRoute[V any](adv any, routes map[mupLocalKey]V, unrestored []netresource.ManagedMupRoute, key mupLocalKey, lengths *t2stLengths) bool {
	if _, ok := routes[key]; ok {
		return true
	}
	if lengths == nil {
		return slices.ContainsFunc(unrestored, matchMupKey(adv, key))
	}
	collectT2STLengths(routes, key, lengths)
	return lengths.other.lookup(adv, unrestored, key, lengths)
}

// Restore re-originates saved local MUP routes at daemon startup. It writes
// the state file only when it dropped saved records for a later one of the
// same key or restored a record of an earlier version with route targets
// (adoptLegacyMupRouteTargets).
func (s *MupServer) Restore(ctx context.Context, saved []netresource.ManagedMupRoute) error {
	if s.advertiser == nil || len(saved) == 0 {
		return nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	var errs []error
	rewrite := false
	for _, group := range groupSavedMUP(saved, s.advertiser) {
		i, groupErrs := restoreLastOf(group, func(rec netresource.ManagedMupRoute) error {
			return s.restoreOneLocked(ctx, rec)
		})
		errs = append(errs, groupErrs...)
		if i < 0 {
			continue
		}
		logDroppedMUP(s.layout.logger, group[:i], group[i])
		rewrite = rewrite || i > 0 || isLegacyMupRecordWithRTs(group[i])
	}
	if rewrite && s.store != nil {
		s.mu.Lock()
		snap := s.snapshotManagedLocked()
		s.mu.Unlock()
		if err := s.store.SaveRuntimeMupRoutes(snap); err != nil {
			errs = append(errs, fmt.Errorf("save restored mup routes: %w", err))
		}
	}
	return errors.Join(errs...)
}

// restoreOneLocked re-originates one saved route; one that fails is kept
// unrestored. Caller holds s.opMu.
func (s *MupServer) restoreOneLocked(ctx context.Context, rec netresource.ManagedMupRoute) error {
	mr, err := s.prepareManagedMUPRoute(rec)
	key := mupKeyFor(mr)
	if err == nil {
		err = s.checkCapLocked(key)
	}
	if err == nil {
		err = pushMUPRoute(ctx, s.advertiser, mr)
	}
	if err != nil {
		s.appendUnrestored(rec)
		return fmt.Errorf("restore mup %s: %w", managedMupID(rec), err)
	}
	s.mu.Lock()
	s.setRouteLocked(key, mr)
	s.mu.Unlock()
	return nil
}

// groupSavedMUP groups the saved records by route key, in file order. An
// earlier version keyed a T1ST on its TEID too, so a TEID change saved a
// second record for the prefix, and only one of them can be on the wire. A
// record that does not parse is a group of its own, for the restore to report.
func groupSavedMUP(saved []netresource.ManagedMupRoute, adv any) [][]netresource.ManagedMupRoute {
	var groups [][]netresource.ManagedMupRoute
	at := make(map[mupLocalKey]int, len(saved))
	for _, rec := range saved {
		key, ok := managedMupKey(rec, adv)
		if !ok {
			groups = append(groups, []netresource.ManagedMupRoute{rec})
			continue
		}
		if i, seen := at[key]; seen {
			groups[i] = append(groups[i], rec)
			continue
		}
		at[key] = len(groups)
		groups = append(groups, []netresource.ManagedMupRoute{rec})
	}
	return groups
}

// restoreLastOf restores the last record of a group that restores and returns
// its index, -1 when none does. The records before it are the ones to drop.
// That earlier version wrote the records sorted (by RD, prefix, endpoint,
// then TEID) and a restart of it pushed them all, so the last one that
// restored stayed on the wire; this keeps the one it would have.
func restoreLastOf(group []netresource.ManagedMupRoute, restore func(netresource.ManagedMupRoute) error) (int, []error) {
	var errs []error
	for i := len(group) - 1; i >= 0; i-- {
		if err := restore(group[i]); err != nil {
			errs = append(errs, err)
			continue
		}
		return i, errs
	}
	return -1, errs
}

func logDroppedMUP(logger *zap.Logger, dropped []netresource.ManagedMupRoute, kept netresource.ManagedMupRoute) {
	if logger == nil {
		return
	}
	for _, rec := range dropped {
		logger.Warn("saved MUP route dropped: a later record has the same route key",
			zap.String("type", rec.RouteType), zap.String("rd", rec.RD),
			zap.String("route", managedMupID(rec)), zap.Uint32("teid", rec.TEID),
			zap.Uint32("kept_teid", kept.TEID))
	}
}

func (s *MupServer) appendUnrestored(rec netresource.ManagedMupRoute) {
	s.mu.Lock()
	s.unrestored = append(s.unrestored, rec)
	s.mu.Unlock()
}

// fillMUPSIDStructure returns the SID Structure mr is advertised with: the
// locator layout of its SID, with the function and argument of the interwork
// function for an ISD (isdSIDStructure) and the installed End.DT
// service layout for a DSD.
func fillMUPSIDStructure(mr bgp.MUPRoute, locators *locator.Manager, layout mupSIDLayout) bgp.SIDStructure {
	if !mr.SIDStructure.IsZero() {
		return mr.SIDStructure
	}
	if mr.Type == bgp.MUPRouteTypeDSD {
		loc, ok := locatorOfSIDString(mr.SRv6SID, locators)
		if !ok {
			return bgp.SIDStructure{}
		}
		return serviceStructure(layout.sids, loc, mr.SRv6SID, mr.EndpointBehavior)
	}
	st := sidStructureFromLocators(mr.SRv6SID, locators)
	if mr.Type != bgp.MUPRouteTypeISD || st.IsZero() || layout.sids == nil {
		return st
	}
	isd, err := isdSIDStructure(mr, st, layout.sids)
	if err != nil {
		layout.logger.Warn("ISD SID Structure falls back to the locator layout",
			zap.String("sid", mr.SRv6SID), zap.String("prefix", mr.Prefix),
			zap.String("structure", formatSIDStructure(st)), zap.Error(err))
		return st
	}
	layout.logger.Info("ISD SID Structure taken from the interwork SID function",
		zap.String("sid", mr.SRv6SID), zap.String("prefix", mr.Prefix),
		zap.String("structure", formatSIDStructure(isd)))
	return isd
}

// sidStructureFromLocators derives the RFC 9252 SID Structure for an SRv6
// service SID from the registered locator it was allocated from, or else the
// longest one that contains it (zero when no locator matches). The binding
// comes first because a nested locator may also contain the SID. ArgumentLen
// is the behavior's actual argument width (RFC 9252 3.2.1.1); the lengths
// need not sum to 128, so a uSID locator correctly advertises 32/16/16/0
// with the container tail outside the structure.
func sidStructureFromLocators(sidStr string, locators *locator.Manager) bgp.SIDStructure {
	if locators == nil || sidStr == "" {
		return bgp.SIDStructure{}
	}
	sid, err := netip.ParseAddr(sidStr)
	if err != nil {
		return bgp.SIDStructure{}
	}
	loc, ok := locators.LocatorOfSID(sid)
	if !ok {
		return bgp.SIDStructure{}
	}
	return bgp.SIDStructure{
		LocatorBlockLen: loc.BlockLen,
		LocatorNodeLen:  loc.NodeLen,
		FunctionLen:     loc.FunctionLen,
		ArgumentLen:     loc.ArgumentLen,
	}
}

func (s *MupServer) disabledErr() error {
	return connect.NewError(connect.CodeFailedPrecondition,
		errors.New("MUP service requires the in-process BGP speaker (--bgp-enabled)"))
}

func (s *MupServer) finalizeMUPRoute(mr bgp.MUPRoute) (bgp.MUPRoute, error) {
	mr.RD = canonicalizeRD(s.advertiser, mr.RD)
	if mr.NextHop == "" || mr.NextHopFromDaemon {
		mr.NextHop = s.nextHop
		mr.NextHopFromDaemon = true
	}
	if _, err := bgp.ValidateIPv6NextHop(mr.NextHop); err != nil {
		return bgp.MUPRoute{}, fmt.Errorf("bgp.global.next_hop %v (or set --next-hop)", err)
	}
	return fillMUPSIDAttrs(mr, s.locators, s.layout), nil
}

func (s *MupServer) prepareMUPRoute(r *v1.BgpMupRoute) (bgp.MUPRoute, error) {
	mr, err := parseMUPRoute(r)
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	return s.finalizeMUPRoute(mr)
}

func (s *MupServer) prepareManagedMUPRoute(rec netresource.ManagedMupRoute) (bgp.MUPRoute, error) {
	mr, err := parseManagedMUPRoute(rec)
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	mr, err = s.finalizeMUPRoute(adoptLegacyMupRouteTargets(rec, mr, s.vrfBindings))
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	return resolveMUPRouteTargets(mr, s.vrfBindings), nil
}

func (s *MupServer) upsert(ctx context.Context, routes []*v1.BgpMupRoute) []*v1.OperationError {
	errs := runRouteBatch(ctx, s.opMu, routes, s.upsertOneLocked, s.saveLocked)
	_, opErrs := batchResults(routes, errs, mupRouteID)
	return opErrs
}

// upsertOneLocked derives the route under opMu, so a binding change
// (FollowBindingRouteTargets) or a SID function change (FollowSidFunctions)
// either comes before and is read here, or comes after and finds the route to
// follow it. The caller holds s.opMu.
func (s *MupServer) upsertOneLocked(ctx context.Context, b *routeBatch, r *v1.BgpMupRoute) error {
	mr, err := s.prepareMUPRoute(r)
	if err != nil {
		return err
	}
	mr = resolveMUPRouteTargets(mr, s.vrfBindings)

	key := mupKeyFor(mr)
	if s.conflictCheck != nil && s.conflictCheck(key, nil) {
		return fmt.Errorf("MUP route %s is already advertised by BgpRouteService", mupRouteID(r))
	}
	if err := s.checkCapLocked(key); err != nil {
		return err
	}
	if err := pushMUPRoute(ctx, s.advertiser, mr); err != nil {
		return err
	}
	s.setPersistedLocked(b, key, mr)
	return nil
}

func (s *MupServer) checkCapLocked(key mupLocalKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.routes[key]; exists {
		return nil
	}
	if s.maxRoutes > 0 && uint32(len(s.routes)) >= s.maxRoutes {
		return fmt.Errorf("MUP route limit reached (mup_max_routes=%d)", s.maxRoutes)
	}
	return nil
}

// setPersistedLocked sets the route of key in memory for the batch b. When
// the batch's save fails, the earlier route of key is put back, in memory
// and in BGP. The caller holds s.opMu.
func (s *MupServer) setPersistedLocked(b *routeBatch, key mupLocalKey, mr bgp.MUPRoute) {
	s.mu.Lock()
	prev, hadPrev := s.routes[key]
	dropUnrestored(b, &s.mu, &s.unrestored, matchMupKey(s.advertiser, key))
	s.setRouteLocked(key, mr)
	s.mu.Unlock()
	b.change(func() {
		s.mu.Lock()
		if hadPrev {
			s.setRouteLocked(key, prev)
		} else {
			s.deleteRouteLocked(key)
		}
		s.mu.Unlock()
	}, func(ctx context.Context) error {
		var err error
		if hadPrev {
			err = pushMUPRoute(ctx, s.advertiser, prev)
		} else {
			err = withdrawMUPRoute(ctx, s.advertiser, mr)
		}
		if err != nil {
			return fmt.Errorf("rollback MUP route: %w", err)
		}
		return nil
	})
}

// saveLocked saves the records of the routes as memory holds them. The
// caller holds s.opMu.
func (s *MupServer) saveLocked() error {
	if s.store == nil {
		return nil
	}
	s.mu.Lock()
	snap := s.snapshotManagedLocked()
	s.mu.Unlock()
	return s.store.SaveRuntimeMupRoutes(snap)
}

func (s *MupServer) snapshotManagedLocked() []netresource.ManagedMupRoute {
	out := make([]netresource.ManagedMupRoute, 0, len(s.routes)+len(s.unrestored))
	for _, mr := range s.routes {
		out = append(out, managedMupFromRoute(mr))
	}
	out = append(out, s.unrestored...)
	return out
}

// matchMupKey selects the records of the MUP route key.
func matchMupKey(adv any, key mupLocalKey) func(netresource.ManagedMupRoute) bool {
	return func(rec netresource.ManagedMupRoute) bool {
		k, ok := managedMupKey(rec, adv)
		return ok && k == key
	}
}

// Index each service's unrestored T2STs on first use in this batch. A miss
// needs both the exact masked key and the lengths for this item's raw TEID.
type unrestoredT2ST map[mupLocalKey]bool

func (keys *unrestoredT2ST) lookup(adv any, records []netresource.ManagedMupRoute, key mupLocalKey, lengths *t2stLengths) bool {
	if len(records) == 0 {
		return false
	}
	if *keys == nil {
		*keys = make(unrestoredT2ST)
		for _, rec := range records {
			if k, ok := managedMupKey(rec, adv); ok && k.typ == bgp.MUPRouteTypeT2ST {
				(*keys)[k] = true
			}
		}
	}
	if (*keys)[key] {
		return true
	}
	collectT2STLengths(*keys, key, lengths)
	return false
}

// dropUnrestored removes every record of a matching key. Rollback and
// reinsertion run after the last lookup, so only removals need mirroring.
func (b *routeBatch) matchMupDeleteLocked(adv any, records []netresource.ManagedMupRoute, key mupLocalKey, lengths *t2stLengths) func(netresource.ManagedMupRoute) bool {
	if lengths != nil {
		if !b.localT2ST.lookup(adv, records, key, lengths) {
			return nil
		}
		delete(b.localT2ST, key)
	}
	return matchMupKey(adv, key)
}

func (s *MupServer) MupCreate(
	ctx context.Context,
	req *connect.Request[v1.MupCreateRequest],
) (*connect.Response[v1.MupCreateResponse], error) {
	if s.advertiser == nil {
		return nil, s.disabledErr()
	}
	return connect.NewResponse(&v1.MupCreateResponse{Errors: s.upsert(ctx, req.Msg.GetRoutes())}), nil
}

func (s *MupServer) MupUpdate(
	ctx context.Context,
	req *connect.Request[v1.MupUpdateRequest],
) (*connect.Response[v1.MupUpdateResponse], error) {
	if s.advertiser == nil {
		return nil, s.disabledErr()
	}
	return connect.NewResponse(&v1.MupUpdateResponse{Errors: s.upsert(ctx, req.Msg.GetRoutes())}), nil
}

func (s *MupServer) MupDelete(
	ctx context.Context,
	req *connect.Request[v1.MupDeleteRequest],
) (*connect.Response[v1.MupDeleteResponse], error) {
	if s.advertiser == nil {
		return nil, s.disabledErr()
	}
	errs := runRouteBatch(ctx, s.opMu, req.Msg.GetRoutes(), s.deleteOneLocked, s.saveLocked)
	_, opErrs := batchResults(req.Msg.GetRoutes(), errs, mupRouteID)
	return connect.NewResponse(&v1.MupDeleteResponse{Errors: opErrs}), nil
}

// deleteOneLocked removes the route's record for the batch b and withdraws
// the route once the removal is saved. The caller holds s.opMu.
func (s *MupServer) deleteOneLocked(ctx context.Context, b *routeBatch, r *v1.BgpMupRoute) error {
	mr, err := parseMUPRouteKey(r)
	if err != nil {
		return err
	}
	mr.RD = canonicalizeRD(s.advertiser, mr.RD)
	key := mupKeyFor(mr)
	lengths := b.otherT2STLengths(key, r)
	if s.conflictCheck != nil && s.conflictCheck(key, lengths) {
		return fmt.Errorf("MUP route %s is advertised by BgpRouteService; use BgpWithdrawMup", mupRouteID(r))
	}
	if first, ok := b.claim(key); !ok {
		b.sameAs(first, nil)
		return nil
	}
	prev, existed, removed := s.removePersistedLocked(b, key, lengths)
	if !existed && len(removed) == 0 && lengths != nil {
		if proceed, err := claimMissingT2ST(b, key, r, lengths); !proceed {
			return err
		}
	}
	b.after(func(ctx context.Context) error {
		if err := withdrawMUPRoute(ctx, s.advertiser, mr); err != nil {
			if existed || len(removed) > 0 {
				s.reinsertPersistedLocked(key, prev, existed, removed)
				b.reinserted()
			}
			return err
		}
		return nil
	})
	return nil
}

// A different length matters only if the stored TEID prefix equals the
// supplied TEID as given. A shorter prefix that merely covers it is fine.
type t2stLengths struct {
	teid  uint32
	found [33]bool
	other *unrestoredT2ST
}

func (b *routeBatch) otherT2STLengths(key mupLocalKey, r *v1.BgpMupRoute) *t2stLengths {
	if key.typ != bgp.MUPRouteTypeT2ST {
		return nil
	}
	return &t2stLengths{teid: r.GetTeid(), other: &b.otherT2ST}
}

// The caller holds the lock of routes. Its keys already have the bits
// beyond teidLen cleared, so look up the supplied TEID without masking it.
func collectT2STLengths[V any](routes map[mupLocalKey]V, key mupLocalKey, lengths *t2stLengths) {
	if len(routes) == 0 {
		return
	}
	key.teid = lengths.teid
	for l := range lengths.found {
		if uint8(l) == key.teidLen || bgp.MaskT2STTEID(key.teid, uint8(l)) != key.teid {
			continue
		}
		other := key
		other.teidLen = uint8(l)
		if _, ok := routes[other]; ok {
			lengths.found[l] = true
			return // Report the shortest matching length across both services.
		}
	}
}

// claimMissingT2ST releases the claim on a key that had no record. Only
// an actual removal (including its rollback) applies to every spelling of
// the key. On a miss each item must pass the check with its own TEID.
// Those that pass still share one withdraw after the save.
func claimMissingT2ST(b *routeBatch, key mupLocalKey, r *v1.BgpMupRoute, lengths *t2stLengths) (bool, error) {
	delete(b.claimed, key)
	for l, found := range lengths.found {
		if found && uint8(l) != key.teidLen {
			return false, fmt.Errorf("no T2ST %s with teid_len %d, so nothing was removed; a T2ST with this RD, endpoint and TEID has teid_len %d", mupRouteID(r), key.teidLen, l)
		}
	}
	type missingT2ST mupLocalKey
	if first, ok := b.claim(missingT2ST(key)); !ok {
		b.sameAs(first, nil)
		return false, nil
	}
	return true, nil
}

// removePersistedLocked removes the route of key and its unrestored records
// from memory for the batch b, and returns what it removed.
func (s *MupServer) removePersistedLocked(b *routeBatch, key mupLocalKey, lengths *t2stLengths) (bgp.MUPRoute, bool, []netresource.ManagedMupRoute) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, existed := s.routes[key]
	match := b.matchMupDeleteLocked(s.advertiser, s.unrestored, key, lengths)
	removed := dropUnrestored(b, &s.mu, &s.unrestored, match)
	if !existed {
		if lengths != nil && len(removed) == 0 {
			collectT2STLengths(s.routes, key, lengths)
		}
		return bgp.MUPRoute{}, false, removed
	}
	s.deleteRouteLocked(key)
	b.change(func() {
		s.mu.Lock()
		s.setRouteLocked(key, prev)
		s.mu.Unlock()
	}, nil)
	return prev, existed, removed
}

// reinsertPersistedLocked puts back what removePersistedLocked removed,
// after the withdraw failed.
func (s *MupServer) reinsertPersistedLocked(key mupLocalKey, prev bgp.MUPRoute, existed bool, removed []netresource.ManagedMupRoute) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existed {
		s.setRouteLocked(key, prev)
	}
	s.unrestored = append(s.unrestored, removed...)
}

func (s *MupServer) MupList(
	_ context.Context,
	_ *connect.Request[v1.MupListRequest],
) (*connect.Response[v1.MupListResponse], error) {
	if s.advertiser == nil {
		return nil, s.disabledErr()
	}
	s.mu.Lock()
	out := make([]*v1.BgpMupRoute, 0, len(s.routes))
	for _, mr := range s.routes {
		out = append(out, mupRouteToProto(mr))
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].GetRouteType() != out[j].GetRouteType() {
			return out[i].GetRouteType() < out[j].GetRouteType()
		}
		return mupRouteID(out[i]) < mupRouteID(out[j])
	})
	return connect.NewResponse(&v1.MupListResponse{Routes: out}), nil
}

// managedMupFromRoute returns the record that saves mr. The defaults filled
// in at advertisement are saved as unset, so a restart fills them again from
// what the daemon has then: no route targets when they follow the binding,
// and no next hop when it is the daemon's.
func managedMupFromRoute(mr bgp.MUPRoute) netresource.ManagedMupRoute {
	rts, from := managedMupRouteTargets(mr)
	if mr.NextHopFromDaemon {
		mr.NextHop = ""
	}
	return netresource.ManagedMupRoute{
		RouteType:        mr.Type.String(),
		RD:               mr.RD,
		RouteTargets:     rts,
		RouteTargetsFrom: from,
		Prefix:           mr.Prefix,
		Address:          mr.Address,
		TEID:             mr.TEID,
		TEIDLen:          uint32(mr.TEIDLen),
		QFI:              uint32(mr.QFI),
		RQI:              uint32(mr.RQI),
		Endpoint:         mr.Endpoint,
		Source:           mr.Source,
		SegmentID2:       uint32(mr.SegmentID2),
		SegmentID4:       mr.SegmentID4,
		SRv6SID:          mr.SRv6SID,
		NextHop:          mr.NextHop,
	}
}

func parseManagedMUPRoute(rec netresource.ManagedMupRoute) (bgp.MUPRoute, error) {
	typ, err := mupRouteType(rec.RouteType)
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	if err := validateMUPRange(rec.TEIDLen, rec.QFI, rec.RQI, rec.SegmentID2); err != nil {
		return bgp.MUPRoute{}, err
	}
	rts, err := savedMupRouteTargets(rec)
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	for i := range rts {
		rts[i] = vpnid.Canonical(rts[i])
	}
	mr := bgp.MUPRoute{
		Type:       typ,
		RD:         vpnid.Canonical(rec.RD),
		RTs:        rts,
		Prefix:     rec.Prefix,
		Address:    rec.Address,
		TEID:       rec.TEID,
		TEIDLen:    uint8(rec.TEIDLen),
		QFI:        uint8(rec.QFI),
		RQI:        uint8(rec.RQI),
		Endpoint:   rec.Endpoint,
		Source:     rec.Source,
		SegmentID2: uint16(rec.SegmentID2),
		SegmentID4: rec.SegmentID4,
		SRv6SID:    rec.SRv6SID,
		NextHop:    rec.NextHop,
	}
	return canonicalizeMUPRoute(mr), nil
}

func managedMupID(rec netresource.ManagedMupRoute) string {
	switch rec.RouteType {
	case "dsd":
		return rec.Address
	case "t2st":
		return fmt.Sprintf("%s/teid:%d", rec.Endpoint, rec.TEID)
	default:
		return rec.Prefix
	}
}

func mupRouteToProto(mr bgp.MUPRoute) *v1.BgpMupRoute {
	return &v1.BgpMupRoute{
		RouteType:           mr.Type.String(),
		Rd:                  mr.RD,
		RouteTargets:        slices.Clone(mr.RTs),
		RouteTargetsDerived: mr.RTsFromBinding,
		Prefix:              mr.Prefix,
		Address:             mr.Address,
		Teid:                mr.TEID,
		TeidLen:             uint32(mr.TEIDLen),
		Qfi:                 uint32(mr.QFI),
		Rqi:                 uint32(mr.RQI),
		Endpoint:            mr.Endpoint,
		Source:              mr.Source,
		SegmentId2:          uint32(mr.SegmentID2),
		SegmentId4:          mr.SegmentID4,
		Srv6Sid:             mr.SRv6SID,
		NextHop:             mr.NextHop,
	}
}
