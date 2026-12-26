package server

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func validateMUPRange(teidLen, qfi, rqi, segmentID2 uint32) error {
	if teidLen > 32 {
		return fmt.Errorf("teid_len %d out of range (0-32)", teidLen)
	}
	if qfi > 63 {
		return fmt.Errorf("qfi %d out of range (0-63)", qfi)
	}
	if rqi > 1 {
		return fmt.Errorf("rqi %d out of range (0-1)", rqi)
	}
	if segmentID2 > 0xFFFF {
		return fmt.Errorf("segment_id2 %d out of range (0-65535)", segmentID2)
	}
	return nil
}

// validateMUPRouteFields rejects wire values that do not fit the narrower fields
// they map to. Without this an out-of-range proto uint32 would silently wrap to
// a different in-range value (e.g. teid_len=288 -> uint8 32), slipping past the
// downstream "TEIDLen > 32" guard and advertising an unintended route.
func validateMUPRouteFields(r *v1.BgpMupRoute) error {
	return validateMUPRange(r.GetTeidLen(), r.GetQfi(), r.GetRqi(), r.GetSegmentId2())
}

// protoToMUPRoute converts a wire BgpMupRoute into the bgpd-agnostic form.
// The caller must run validateMUPRouteFields first so the narrowing casts
// below cannot wrap an out-of-range value.
//
// The RD and the route targets take their canonical form here, so a route is
// tracked, matched to a binding by RD and listed the same whatever spelling the
// request uses. One that does not parse is left for the encoder to refuse.
// route_targets_derived drops the route targets, so a route MupList returned
// keeps following its binding when it is sent back.
func protoToMUPRoute(r *v1.BgpMupRoute) bgp.MUPRoute {
	var rts []string
	if !r.GetRouteTargetsDerived() {
		rts = slices.Clone(r.GetRouteTargets())
	}
	for i := range rts {
		rts[i] = vpnid.Canonical(rts[i])
	}
	return bgp.MUPRoute{
		RD:         vpnid.Canonical(r.GetRd()),
		RTs:        rts,
		Prefix:     r.GetPrefix(),
		Address:    r.GetAddress(),
		TEID:       r.GetTeid(),
		TEIDLen:    uint8(r.GetTeidLen()),
		QFI:        uint8(r.GetQfi()),
		RQI:        uint8(r.GetRqi()),
		Endpoint:   r.GetEndpoint(),
		Source:     r.GetSource(),
		SegmentID2: uint16(r.GetSegmentId2()),
		SegmentID4: r.GetSegmentId4(),
		SRv6SID:    r.GetSrv6Sid(),
		NextHop:    r.GetNextHop(),
	}
}

// mupRouteType maps the operator-facing route-type string to the typed enum.
func mupRouteType(s string) (bgp.MUPRouteType, error) {
	switch s {
	case "isd":
		return bgp.MUPRouteTypeISD, nil
	case "dsd":
		return bgp.MUPRouteTypeDSD, nil
	case "t1st":
		return bgp.MUPRouteTypeT1ST, nil
	case "t2st":
		return bgp.MUPRouteTypeT2ST, nil
	default:
		return 0, fmt.Errorf("unknown MUP route_type %q (want isd|dsd|t1st|t2st)", s)
	}
}

// mupRouteID returns a human identifier for a MUP route, for error reporting.
func mupRouteID(r *v1.BgpMupRoute) string {
	switch r.GetRouteType() {
	case "dsd":
		return r.GetAddress()
	case "t2st":
		return fmt.Sprintf("%s/teid:%d", r.GetEndpoint(), r.GetTeid())
	default: // isd / t1st
		return r.GetPrefix()
	}
}

// parseMUPRoute validates a wire MUP route and converts it to the domain form
// with its Type set. Shared by the advertise/withdraw RPCs and MupService so the
// "parse type + range-check + convert" preamble lives in one place.
func parseMUPRoute(r *v1.BgpMupRoute) (bgp.MUPRoute, error) {
	typ, err := mupRouteType(r.GetRouteType())
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	if err := validateMUPRouteFields(r); err != nil {
		return bgp.MUPRoute{}, err
	}
	mr := protoToMUPRoute(r)
	mr.Type = typ
	return canonicalizeMUPRoute(mr), nil
}

// parseMUPRouteKey is parseMUPRoute for a delete or a withdraw, which read
// only the route type and the fields of its key (mup.proto): it fills in and
// checks those alone. A route sent back with a QFI, RQI or segment id out of
// range is still removed. A T2ST's teid_len is part of its key, and is
// checked as on create.
func parseMUPRouteKey(r *v1.BgpMupRoute) (bgp.MUPRoute, error) {
	typ, err := mupRouteType(r.GetRouteType())
	if err != nil {
		return bgp.MUPRoute{}, err
	}
	mr := bgp.MUPRoute{Type: typ, RD: vpnid.Canonical(r.GetRd())}
	switch typ {
	case bgp.MUPRouteTypeISD, bgp.MUPRouteTypeT1ST:
		mr.Prefix = r.GetPrefix()
	case bgp.MUPRouteTypeDSD:
		mr.Address = r.GetAddress()
	case bgp.MUPRouteTypeT2ST:
		if err := validateMUPRange(r.GetTeidLen(), 0, 0, 0); err != nil {
			return bgp.MUPRoute{}, err
		}
		mr.Endpoint = r.GetEndpoint()
		mr.TEID = r.GetTeid()
		mr.TEIDLen = uint8(r.GetTeidLen())
	}
	return canonicalizeMUPRoute(mr), nil
}

// canonicalizeMUPRoute writes the key fields of mr in one form, so two
// spellings of one NLRI are one route: the prefix with its host bits clear,
// the address in its short form, and a T2ST's TEID with the bits past its
// TEID prefix length clear (the NLRI carries only the first teid_len bits).
// An IPv4-mapped address takes its IPv4 form, and so does a mapped prefix
// of /96 or longer: MUPRoute.Family files the route under mup_ipv4, so it
// is encoded and keyed as IPv4 too. A T1ST's endpoint and source, which
// pick its interwork behaviour, are unmapped alike.
func canonicalizeMUPRoute(mr bgp.MUPRoute) bgp.MUPRoute {
	switch mr.Type {
	case bgp.MUPRouteTypeISD:
		mr.Prefix = canonicalPrefix(unmapMUPPrefix(mr.Prefix))
	case bgp.MUPRouteTypeDSD:
		mr.Address = canonicalUnmappedAddr(mr.Address)
	case bgp.MUPRouteTypeT1ST:
		mr.Prefix = canonicalPrefix(unmapMUPPrefix(mr.Prefix))
		mr.Endpoint = canonicalUnmappedAddr(mr.Endpoint)
		mr.Source = canonicalUnmappedAddr(mr.Source)
	case bgp.MUPRouteTypeT2ST:
		mr.Endpoint = canonicalUnmappedAddr(mr.Endpoint)
		mr.TEID = bgp.MaskT2STTEID(mr.TEID, mr.TEIDLen)
	}
	return mr
}

// unmapMUPPrefix writes an IPv4-mapped prefix of /96 or longer in its IPv4
// form (::ffff:10.0.0.0/104 is 10.0.0.0/8). A shorter one names IPv6
// addresses outside ::ffff:0:0/96 too and is returned as it is, as is any
// other text.
func unmapMUPPrefix(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4In6() || p.Bits() < 96 {
		return s
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).String()
}

// pushMUPRoute advertises mr through the MUPController method for its type.
// The caller has set mr.Type (parseMUPRoute does).
func pushMUPRoute(ctx context.Context, ctrl bgp.MUPController, mr bgp.MUPRoute) error {
	switch mr.Type {
	case bgp.MUPRouteTypeISD:
		return ctrl.PushMUPISD(ctx, mr)
	case bgp.MUPRouteTypeDSD:
		return ctrl.PushMUPDSD(ctx, mr)
	case bgp.MUPRouteTypeT1ST:
		return ctrl.PushMUPT1ST(ctx, mr)
	case bgp.MUPRouteTypeT2ST:
		return ctrl.PushMUPT2ST(ctx, mr)
	default:
		return fmt.Errorf("unsupported MUP route type %v", mr.Type)
	}
}

// withdrawMUPRoute withdraws mr through the MUPController method for its type,
// deriving the per-type key from mr. WithdrawMUP* no-ops for a route that was
// never advertised.
func withdrawMUPRoute(ctx context.Context, ctrl bgp.MUPController, mr bgp.MUPRoute) error {
	switch mr.Type {
	case bgp.MUPRouteTypeISD:
		return ctrl.WithdrawMUPISD(ctx, bgp.MUPISDKey{RD: mr.RD, Prefix: mr.Prefix})
	case bgp.MUPRouteTypeDSD:
		return ctrl.WithdrawMUPDSD(ctx, bgp.MUPDSDKey{RD: mr.RD, Address: mr.Address})
	case bgp.MUPRouteTypeT1ST:
		return ctrl.WithdrawMUPT1ST(ctx, bgp.MUPT1STKey{RD: mr.RD, Prefix: mr.Prefix})
	case bgp.MUPRouteTypeT2ST:
		return ctrl.WithdrawMUPT2ST(ctx, bgp.MUPT2STKey{RD: mr.RD, Endpoint: mr.Endpoint, TEID: mr.TEID, TEIDLen: mr.TEIDLen})
	default:
		return fmt.Errorf("unsupported MUP route type %v", mr.Type)
	}
}

func (s *BgpRouteServer) BgpAdvertiseMup(
	ctx context.Context,
	req *connect.Request[v1.BgpAdvertiseMupRequest],
) (*connect.Response[v1.BgpAdvertiseMupResponse], error) {
	if s.mup == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Routes
	errs := runRouteBatch(ctx, s.opMu, items, s.advertiseOneMupLocked, s.saveRoutes)
	resp := &v1.BgpAdvertiseMupResponse{}
	resp.Advertised, resp.Errors = batchResults(items, errs, func(r *v1.BgpMupRoute) string { return mupRouteID(r) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) advertiseOneMupLocked(ctx context.Context, b *routeBatch, r *v1.BgpMupRoute) error {
	mr, err := parseMUPRoute(r)
	if err != nil {
		return err
	}
	mr.RD = canonicalizeRD(s.mup, mr.RD)
	key := mupKeyFor(mr)
	if s.mupConflictCheck != nil && s.mupConflictCheck(key, nil) {
		return fmt.Errorf("MUP route %s is already managed by MupService", mupRouteID(r))
	}
	mr = resolveMUPRouteTargets(mr, s.vrfBindings)
	mr = fillMUPSIDAttrs(mr, s.locators, s.layout)
	if err := pushMUPRoute(ctx, s.mup, mr); err != nil {
		return err
	}
	rec := managedMupFromRoute(mr)
	matchMup := matchMupKey(s.mup, key)
	persistBgpUpsert(b, s.persist, s.persist.mup, key, rec, &s.persist.unrestored.Mup, matchMup,
		func(ctx context.Context, key mupLocalKey, prev netresource.ManagedMupRoute, hadPrev bool) error {
			if !hadPrev {
				s.mupFollowing.remove(key)
				s.mupSIDs.remove(key)
			}
			return s.rollbackBgpMup(ctx, mr, prev, hadPrev)
		})
	s.recordAdvertisedMupLocked(key, mr)
	return nil
}

func (s *BgpRouteServer) BgpWithdrawMup(
	ctx context.Context,
	req *connect.Request[v1.BgpWithdrawMupRequest],
) (*connect.Response[v1.BgpWithdrawMupResponse], error) {
	if s.mup == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errBGPDisabled)
	}
	items := req.Msg.Routes
	errs := runRouteBatch(ctx, s.opMu, items, s.withdrawOneMupLocked, s.saveRoutes)
	resp := &v1.BgpWithdrawMupResponse{}
	resp.Withdrawn, resp.Errors = batchResults(items, errs, func(r *v1.BgpMupRoute) string { return mupRouteID(r) })
	return connect.NewResponse(resp), nil
}

func (s *BgpRouteServer) withdrawOneMupLocked(ctx context.Context, b *routeBatch, r *v1.BgpMupRoute) error {
	mr, err := parseMUPRouteKey(r)
	if err != nil {
		return err
	}
	mr.RD = canonicalizeRD(s.mup, mr.RD)
	key := mupKeyFor(mr)
	lengths := b.otherT2STLengths(key, r)
	if s.mupConflictCheck != nil && s.mupConflictCheck(key, lengths) {
		return fmt.Errorf("MUP route %s is managed by MupService; use MupDelete", mupRouteID(r))
	}
	s.persist.mu.RLock()
	matchMup := b.matchMupDeleteLocked(s.mup, s.persist.unrestored.Mup, key, lengths)
	s.persist.mu.RUnlock()
	d := persistBgpDelete(b, s.persist, s.persist.mup, key, &s.persist.unrestored.Mup, matchMup)
	if !d.repeat && !d.changed() && lengths != nil {
		s.persist.mu.RLock()
		collectT2STLengths(s.persist.mup, key, lengths)
		s.persist.mu.RUnlock()
		if proceed, err := claimMissingT2ST(b, key, r, lengths); !proceed {
			return err
		}
	}
	withdrawAfterSave(b, d, func(ctx context.Context) error {
		if err := withdrawMUPRoute(ctx, s.mup, mr); err != nil {
			return err
		}
		s.mupFollowing.remove(key)
		s.mupSIDs.remove(key)
		return nil
	})
	return nil
}
