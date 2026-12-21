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
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

// MupRouteStore persists locally-originated MUP routes across restarts.
type MupRouteStore interface {
	SaveRuntimeMupRoutes([]netresource.ManagedMupRoute) error
}

// mupLocalKey identifies one locally-originated MUP route.
type mupLocalKey struct {
	typ      bgp.MUPRouteType
	rd       string
	prefix   string // ISD / T1ST
	address  string // DSD
	endpoint string // T2ST
	teid     uint32 // T1ST / T2ST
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
		k.teid = mr.TEID
	case bgp.MUPRouteTypeT2ST:
		k.endpoint = canonicalAddr(mr.Endpoint)
		k.teid = maskTEID(mr.TEID, mr.TEIDLen)
		k.teidLen = mr.TEIDLen
	}
	return k
}

// MupServer is the Connect RPC handler for MupService. It originates a
// node's local BGP MUP routes (SAFI 85) and tracks them in memory and in the
// optional state store so MupList and restarts preserve them.
type MupServer struct {
	mu          sync.Mutex
	persistMu   sync.Mutex
	pending     int // NEW routes whose Push is in flight, reserved against the cap
	maxRoutes   uint32
	advertiser  bgp.MUPController
	nextHop     string
	vrfBindings *vrfbgp.Manager
	locators    *locator.Manager
	layout      mupSIDLayout
	store       MupRouteStore
	routes      map[mupLocalKey]bgp.MUPRoute
}

func NewMupServer(advertiser bgp.MUPController, nextHop string, maxRoutes uint32, vrfBindings *vrfbgp.Manager, locators *locator.Manager) *MupServer {
	return &MupServer{
		advertiser:  advertiser,
		nextHop:     nextHop,
		maxRoutes:   maxRoutes,
		vrfBindings: vrfBindings,
		locators:    locators,
		routes:      make(map[mupLocalKey]bgp.MUPRoute),
	}
}

// SetStore wires durable persistence for local MUP routes.
func (s *MupServer) SetStore(store MupRouteStore) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.store = store
}

// Restore re-originates saved local MUP routes at daemon startup without
// re-writing the state file.
func (s *MupServer) Restore(ctx context.Context, saved []netresource.ManagedMupRoute) error {
	if s.advertiser == nil || len(saved) == 0 {
		return nil
	}
	var errs []error
	for _, rec := range saved {
		r := managedMupToProto(rec)
		mr, err := s.prepareMUPRoute(r)
		if err != nil {
			errs = append(errs, fmt.Errorf("restore mup %s: %w", mupRouteID(r), err))
			continue
		}
		key := mupKeyFor(mr)
		reserved, err := s.reserveCapSlot(key)
		if err != nil {
			errs = append(errs, fmt.Errorf("restore mup %s: %w", mupRouteID(r), err))
			continue
		}
		if err := pushMUPRoute(ctx, s.advertiser, mr); err != nil {
			s.releaseCapSlot(reserved)
			errs = append(errs, fmt.Errorf("restore mup %s: %w", mupRouteID(r), err))
			continue
		}
		s.mu.Lock()
		if reserved {
			s.pending--
		}
		s.routes[key] = mr
		s.mu.Unlock()
	}
	return errors.Join(errs...)
}

func fillMUPSIDStructure(mr bgp.MUPRoute, locators *locator.Manager, layout mupSIDLayout) bgp.SIDStructure {
	if !mr.SIDStructure.IsZero() {
		return mr.SIDStructure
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

func sidStructureFromLocators(sidStr string, locators *locator.Manager) bgp.SIDStructure {
	if locators == nil || sidStr == "" {
		return bgp.SIDStructure{}
	}
	sid, err := netip.ParseAddr(sidStr)
	if err != nil {
		return bgp.SIDStructure{}
	}
	loc, ok := locators.FindByContaining(sid)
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

func fillMUPExportRTs(mr bgp.MUPRoute, vrfBindings *vrfbgp.Manager) []string {
	if len(mr.RTs) > 0 || vrfBindings == nil || mr.RD == "" {
		return mr.RTs
	}
	fam, ok := mr.Family()
	if !ok {
		return mr.RTs
	}
	b, ok := vrfBindings.BindingByRD(mr.RD)
	if !ok {
		return mr.RTs
	}
	if rts := b.ExportRTsForFamily(fam); len(rts) > 0 {
		return rts
	}
	return mr.RTs
}

func (s *MupServer) prepareMUPRoute(r *v1.BgpMupRoute) (bgp.MUPRoute, error) {
	mr, err := parseMUPRoute(r)
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	if mr.NextHop == "" {
		mr.NextHop = s.nextHop
	}
	if _, err := bgp.ValidateIPv6NextHop(mr.NextHop); err != nil {
		return bgp.MUPRoute{}, fmt.Errorf("bgp.global.next_hop %v (or set --next-hop)", err)
	}
	mr.RTs = fillMUPExportRTs(mr, s.vrfBindings)
	mr.SIDStructure = fillMUPSIDStructure(mr, s.locators, s.layout)
	return mr, nil
}

func (s *MupServer) upsert(ctx context.Context, routes []*v1.BgpMupRoute) []*v1.OperationError {
	errs := make([]*v1.OperationError, 0)
	for _, r := range routes {
		if err := s.upsertOne(ctx, r); err != nil {
			errs = append(errs, &v1.OperationError{TriggerPrefix: mupRouteID(r), Reason: err.Error()})
		}
	}
	return errs
}

func (s *MupServer) upsertOne(ctx context.Context, r *v1.BgpMupRoute) error {
	mr, err := s.prepareMUPRoute(r)
	if err != nil {
		return err
	}
	key := mupKeyFor(mr)
	reserved, err := s.reserveCapSlot(key)
	if err != nil {
		return err
	}
	if err := pushMUPRoute(ctx, s.advertiser, mr); err != nil {
		s.releaseCapSlot(reserved)
		return err
	}
	return s.commitUpsert(ctx, key, mr, reserved)
}

func (s *MupServer) reserveCapSlot(key mupLocalKey) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.routes[key]; exists {
		return false, nil
	}
	if s.maxRoutes > 0 && uint32(len(s.routes)+s.pending) >= s.maxRoutes {
		return false, fmt.Errorf("MUP route limit reached (mup_max_routes=%d)", s.maxRoutes)
	}
	s.pending++
	return true, nil
}

func (s *MupServer) releaseCapSlot(reserved bool) {
	if !reserved {
		return
	}
	s.mu.Lock()
	s.pending--
	s.mu.Unlock()
}

func (s *MupServer) commitUpsert(ctx context.Context, key mupLocalKey, mr bgp.MUPRoute, reserved bool) error {
	s.persistMu.Lock()
	s.mu.Lock()
	if reserved {
		s.pending--
	}
	prev, hadPrev := s.routes[key]
	s.routes[key] = mr
	snap := s.snapshotManagedLocked()
	s.mu.Unlock()

	var saveErr error
	if s.store != nil {
		saveErr = s.store.SaveRuntimeMupRoutes(snap)
	}
	if saveErr != nil {
		s.mu.Lock()
		if hadPrev {
			s.routes[key] = prev
		} else {
			delete(s.routes, key)
		}
		s.mu.Unlock()
		s.persistMu.Unlock()
		if hadPrev {
			_ = pushMUPRoute(ctx, s.advertiser, prev)
		} else {
			_ = withdrawMUPRoute(ctx, s.advertiser, mr)
		}
		return saveErr
	}
	s.persistMu.Unlock()
	return nil
}

func (s *MupServer) snapshotManagedLocked() []netresource.ManagedMupRoute {
	out := make([]netresource.ManagedMupRoute, 0, len(s.routes))
	for _, mr := range s.routes {
		out = append(out, managedMupFromRoute(mr))
	}
	return out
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
	errs := make([]*v1.OperationError, 0)
	for _, r := range req.Msg.GetRoutes() {
		if err := s.deleteOne(ctx, r); err != nil {
			errs = append(errs, &v1.OperationError{TriggerPrefix: mupRouteID(r), Reason: err.Error()})
		}
	}
	return connect.NewResponse(&v1.MupDeleteResponse{Errors: errs}), nil
}

func (s *MupServer) deleteOne(ctx context.Context, r *v1.BgpMupRoute) error {
	mr, err := parseMUPRoute(r)
	if err != nil {
		return err
	}
	key := mupKeyFor(mr)
	prev, existed, err := s.removePersisted(key)
	if err != nil {
		return err
	}
	if err := withdrawMUPRoute(ctx, s.advertiser, mr); err != nil {
		if existed {
			s.reinsertPersisted(key, prev)
		}
		return err
	}
	return nil
}

func (s *MupServer) removePersisted(key mupLocalKey) (bgp.MUPRoute, bool, error) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	prev, existed := s.routes[key]
	if !existed {
		s.mu.Unlock()
		return bgp.MUPRoute{}, false, nil
	}
	delete(s.routes, key)
	snap := s.snapshotManagedLocked()
	s.mu.Unlock()
	if s.store != nil {
		if err := s.store.SaveRuntimeMupRoutes(snap); err != nil {
			s.mu.Lock()
			s.routes[key] = prev
			s.mu.Unlock()
			return bgp.MUPRoute{}, false, err
		}
	}
	return prev, true, nil
}

func (s *MupServer) reinsertPersisted(key mupLocalKey, prev bgp.MUPRoute) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	s.routes[key] = prev
	snap := s.snapshotManagedLocked()
	s.mu.Unlock()
	if s.store != nil {
		_ = s.store.SaveRuntimeMupRoutes(snap)
	}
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

func managedMupFromRoute(mr bgp.MUPRoute) netresource.ManagedMupRoute {
	return netresource.ManagedMupRoute{
		RouteType:    mr.Type.String(),
		RD:           mr.RD,
		RouteTargets: slices.Clone(mr.RTs),
		Prefix:       mr.Prefix,
		Address:      mr.Address,
		TEID:         mr.TEID,
		TEIDLen:      uint32(mr.TEIDLen),
		QFI:          uint32(mr.QFI),
		RQI:          uint32(mr.RQI),
		Endpoint:     mr.Endpoint,
		Source:       mr.Source,
		SegmentID2:   uint32(mr.SegmentID2),
		SegmentID4:   mr.SegmentID4,
		SRv6SID:      mr.SRv6SID,
		NextHop:      mr.NextHop,
	}
}

func managedMupToProto(rec netresource.ManagedMupRoute) *v1.BgpMupRoute {
	return &v1.BgpMupRoute{
		RouteType:    rec.RouteType,
		Rd:           rec.RD,
		RouteTargets: slices.Clone(rec.RouteTargets),
		Prefix:       rec.Prefix,
		Address:      rec.Address,
		Teid:         rec.TEID,
		TeidLen:      rec.TEIDLen,
		Qfi:          rec.QFI,
		Rqi:          rec.RQI,
		Endpoint:     rec.Endpoint,
		Source:       rec.Source,
		SegmentId2:   rec.SegmentID2,
		SegmentId4:   rec.SegmentID4,
		Srv6Sid:      rec.SRv6SID,
		NextHop:      rec.NextHop,
	}
}

func mupRouteToProto(mr bgp.MUPRoute) *v1.BgpMupRoute {
	return &v1.BgpMupRoute{
		RouteType:    mr.Type.String(),
		Rd:           mr.RD,
		RouteTargets: mr.RTs,
		Prefix:       mr.Prefix,
		Address:      mr.Address,
		Teid:         mr.TEID,
		TeidLen:      uint32(mr.TEIDLen),
		Qfi:          uint32(mr.QFI),
		Rqi:          uint32(mr.RQI),
		Endpoint:     mr.Endpoint,
		Source:       mr.Source,
		SegmentId2:   uint32(mr.SegmentID2),
		SegmentId4:   mr.SegmentID4,
		Srv6Sid:      mr.SRv6SID,
		NextHop:      mr.NextHop,
	}
}
