package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"net/netip"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// fakeMUPController records the per-type advertise / withdraw calls so a test
// can assert what MupServer originated.
type fakeMUPController struct {
	pushedISD  []bgp.MUPRoute
	pushedDSD  []bgp.MUPRoute
	pushedT1ST []bgp.MUPRoute
	pushedT2ST []bgp.MUPRoute
	wdISD      []bgp.MUPISDKey
	wdDSD      []bgp.MUPDSDKey
	wdT1ST     []bgp.MUPT1STKey
	wdT2ST     []bgp.MUPT2STKey
	err        error // when set, every Push/Withdraw fails
}

var _ bgp.MUPController = (*fakeMUPController)(nil)

func (f *fakeMUPController) PushMUPISD(_ context.Context, r bgp.MUPRoute) error {
	if f.err != nil {
		return f.err
	}
	f.pushedISD = append(f.pushedISD, r)
	return nil
}
func (f *fakeMUPController) PushMUPDSD(_ context.Context, r bgp.MUPRoute) error {
	if f.err != nil {
		return f.err
	}
	f.pushedDSD = append(f.pushedDSD, r)
	return nil
}
func (f *fakeMUPController) PushMUPT1ST(_ context.Context, r bgp.MUPRoute) error {
	if f.err != nil {
		return f.err
	}
	f.pushedT1ST = append(f.pushedT1ST, r)
	return nil
}
func (f *fakeMUPController) PushMUPT2ST(_ context.Context, r bgp.MUPRoute) error {
	if f.err != nil {
		return f.err
	}
	f.pushedT2ST = append(f.pushedT2ST, r)
	return nil
}
func (f *fakeMUPController) WithdrawMUPISD(_ context.Context, k bgp.MUPISDKey) error {
	f.wdISD = append(f.wdISD, k)
	return f.err
}
func (f *fakeMUPController) WithdrawMUPDSD(_ context.Context, k bgp.MUPDSDKey) error {
	f.wdDSD = append(f.wdDSD, k)
	return f.err
}
func (f *fakeMUPController) WithdrawMUPT1ST(_ context.Context, k bgp.MUPT1STKey) error {
	f.wdT1ST = append(f.wdT1ST, k)
	return f.err
}
func (f *fakeMUPController) WithdrawMUPT2ST(_ context.Context, k bgp.MUPT2STKey) error {
	f.wdT2ST = append(f.wdT2ST, k)
	return f.err
}

const mupTestNH = "2001:db8:ff::1"

func mupCreate(t *testing.T, s *MupServer, routes ...*v1.BgpMupRoute) *v1.MupCreateResponse {
	t.Helper()
	resp, err := s.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{Routes: routes}))
	if err != nil {
		t.Fatalf("MupCreate: %v", err)
	}
	return resp.Msg
}

func mupListRoutes(t *testing.T, s *MupServer) []*v1.BgpMupRoute {
	t.Helper()
	resp, err := s.MupList(context.Background(), connect.NewRequest(&v1.MupListRequest{}))
	if err != nil {
		t.Fatalf("MupList: %v", err)
	}
	return resp.Msg.Routes
}

// A nil advertiser (BGP disabled) makes every RPC fail FailedPrecondition.
func TestMupServer_DisabledWhenNoBGP(t *testing.T) {
	s := NewMupServer(nil, "", 0, nil, nil)
	if _, err := s.MupList(context.Background(), connect.NewRequest(&v1.MupListRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("MupList err = %v, want FailedPrecondition", err)
	}
	if _, err := s.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("MupCreate err = %v, want FailedPrecondition", err)
	}
	if _, err := s.MupUpdate(context.Background(), connect.NewRequest(&v1.MupUpdateRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("MupUpdate err = %v, want FailedPrecondition", err)
	}
	if _, err := s.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("MupDelete err = %v, want FailedPrecondition", err)
	}
}

// Create originates each route through the matching per-type Push method and
// defaults an empty next hop to the server's configured value.
func TestMupServer_CreateAdvertisesPerType(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	msg := mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "172.16.0.0/24", Srv6Sid: "fd00:a:0:1::"},
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1"},
		&v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: "10.0.0.2/32", Teid: 100},
		&v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "2001:db8::9", Teid: 200, TeidLen: 32},
	)
	if len(msg.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", msg.Errors)
	}
	if len(adv.pushedISD) != 1 || len(adv.pushedDSD) != 1 || len(adv.pushedT1ST) != 1 || len(adv.pushedT2ST) != 1 {
		t.Fatalf("each route type should push once; isd=%d dsd=%d t1st=%d t2st=%d",
			len(adv.pushedISD), len(adv.pushedDSD), len(adv.pushedT1ST), len(adv.pushedT2ST))
	}
	if adv.pushedISD[0].NextHop != mupTestNH {
		t.Errorf("empty next hop must default to the configured %s, got %q", mupTestNH, adv.pushedISD[0].NextHop)
	}
	if adv.pushedISD[0].Type != bgp.MUPRouteTypeISD || adv.pushedT2ST[0].Type != bgp.MUPRouteTypeT2ST {
		t.Errorf("route Type must be set before push")
	}
	if got := mupListRoutes(t, s); len(got) != 4 {
		t.Errorf("List should show all 4 originated routes, got %d", len(got))
	}
}

// advertise with no usable next hop is a per-item error: not pushed, not stored.
func TestMupServer_RequiresIPv6NextHop(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, "", 0, nil, nil) // no configured next hop
	msg := mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "172.16.0.0/24"},                   // empty + no default
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1", NextHop: "192.0.2.1"}, // IPv4
		&v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: "10.0.0.2/32", NextHop: "::"},     // unspecified -> blackhole
	)
	if len(msg.Errors) != 3 {
		t.Fatalf("each bad next hop should error; errors=%v", msg.Errors)
	}
	if len(adv.pushedISD) != 0 || len(adv.pushedDSD) != 0 || len(adv.pushedT1ST) != 0 {
		t.Errorf("nothing should be pushed without a valid next hop")
	}
	if got := mupListRoutes(t, s); len(got) != 0 {
		t.Errorf("nothing should be stored; List=%d", len(got))
	}
}

// An out-of-range teid_len is rejected per-item and not stored.
func TestMupServer_FieldValidation(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	msg := mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "2001:db8::9", Teid: 1, TeidLen: 33},
	)
	if len(msg.Errors) != 1 {
		t.Fatalf("teid_len > 32 must be a per-item error; errors=%v", msg.Errors)
	}
	if len(adv.pushedT2ST) != 0 || len(mupListRoutes(t, s)) != 0 {
		t.Errorf("an invalid route must not be pushed or stored")
	}
}

// A Push failure surfaces as a per-item error and the route is NOT stored, so
// List never reports a route BGP rejected.
func TestMupServer_PushFailureNotStored(t *testing.T) {
	adv := &fakeMUPController{err: context.Canceled}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	msg := mupCreate(t, s, &v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "172.16.0.0/24"})
	if len(msg.Errors) != 1 {
		t.Fatalf("a push failure must be a per-item error; errors=%v", msg.Errors)
	}
	adv.err = nil
	if got := mupListRoutes(t, s); len(got) != 0 {
		t.Errorf("a route whose push failed must not be stored; List=%d", len(got))
	}
}

// Delete derives the right per-type withdraw key and drops the route from the
// local table.
func TestMupServer_DeleteWithdrawsAndDrops(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	t2st := &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "2001:db8::9", Teid: 0xc8000000, TeidLen: 24}
	mupCreate(t, s, t2st)
	resp, err := s.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{t2st}}))
	if err != nil {
		t.Fatalf("MupDelete: %v", err)
	}
	if len(resp.Msg.Errors) != 0 {
		t.Fatalf("unexpected delete errors: %v", resp.Msg.Errors)
	}
	if len(adv.wdT2ST) != 1 {
		t.Fatalf("delete must withdraw the t2st route; wdT2ST=%d", len(adv.wdT2ST))
	}
	if k := adv.wdT2ST[0]; k.RD != "65000:1" || k.Endpoint != "2001:db8::9" || k.TEID != 0xc8000000 || k.TEIDLen != 24 {
		t.Errorf("withdraw key = %+v, want {65000:1, 2001:db8::9, 0xc8000000, 24}", k)
	}
	if got := mupListRoutes(t, s); len(got) != 0 {
		t.Errorf("the deleted route must be dropped from the table; List=%d", len(got))
	}
}

// Update is an idempotent re-originate: the same key replaces in place, so List
// still shows exactly one route.
func TestMupServer_UpdateReplacesInPlace(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	r := &v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "172.16.0.0/24", Srv6Sid: "fd00:a:0:1::"}
	mupCreate(t, s, r)
	r.Srv6Sid = "fd00:a:0:2::" // change a non-key field
	if _, err := s.MupUpdate(context.Background(), connect.NewRequest(&v1.MupUpdateRequest{Routes: []*v1.BgpMupRoute{r}})); err != nil {
		t.Fatalf("MupUpdate: %v", err)
	}
	got := mupListRoutes(t, s)
	if len(got) != 1 {
		t.Fatalf("an unchanged-key update must replace in place; List=%d", len(got))
	}
	if got[0].GetSrv6Sid() != "fd00:a:0:2::" {
		t.Errorf("update must reflect the new SID; got %q", got[0].GetSrv6Sid())
	}
	if len(adv.pushedISD) != 2 {
		t.Errorf("update re-pushes; pushedISD=%d, want 2", len(adv.pushedISD))
	}
}

// The route type is part of the local key, so an ISD {rd,prefix} and a T1ST
// {rd,prefix} with the same rd+prefix are two distinct entries.
func TestMupServer_TypeDisambiguatesKey(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "10.0.0.0/24"},
		&v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: "10.0.0.0/24", Teid: 0},
	)
	if got := mupListRoutes(t, s); len(got) != 2 {
		t.Errorf("ISD and T1ST with the same rd+prefix must be distinct; List=%d, want 2", len(got))
	}
}

// The origination cap rejects a NEW route once the limit is reached, but an
// update of an existing route is always allowed.
func TestMupServer_OriginationCap(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 2, nil, nil)
	if msg := mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "10.0.0.0/24"},
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1"},
	); len(msg.Errors) != 0 {
		t.Fatalf("two routes within the cap must succeed; errors=%v", msg.Errors)
	}
	// A third NEW route is over the cap: per-item error, not stored.
	msg := mupCreate(t, s, &v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: "10.0.0.2/32", Teid: 5})
	if len(msg.Errors) != 1 {
		t.Fatalf("a new route beyond the cap must be a per-item error; errors=%v", msg.Errors)
	}
	if got := mupListRoutes(t, s); len(got) != 2 {
		t.Errorf("a capped route must not be stored; List=%d", len(got))
	}
	// Updating an existing route at the cap is allowed.
	if msg := mupCreate(t, s, &v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:a::"}); len(msg.Errors) != 0 {
		t.Errorf("updating an existing route at the cap must be allowed; errors=%v", msg.Errors)
	}
}

// List round-trips every field through mupRouteToProto, including the uint8 ->
// uint32 widening (qfi/rqi/teid_len/segment_id2) and the route_type string.
func TestMupServer_ListRoundTrips(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "172.16.0.0/24"},
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1"},
		&v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: "10.0.0.2/32", Teid: 100, Qfi: 5, Rqi: 1},
		&v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "2001:db8::9", Teid: 0xc8000000, TeidLen: 24, SegmentId2: 7},
	)
	byType := map[string]*v1.BgpMupRoute{}
	for _, r := range mupListRoutes(t, s) {
		byType[r.GetRouteType()] = r
		if r.GetNextHop() != mupTestNH {
			t.Errorf("route %s missing defaulted next hop", r.GetRouteType())
		}
	}
	for _, want := range []string{"isd", "dsd", "t1st", "t2st"} {
		if byType[want] == nil {
			t.Errorf("List missing route_type %q", want)
		}
	}
	// Pin the narrowing/widening round-trip so a wrong cast in mupRouteToProto fails.
	if r := byType["t1st"]; r != nil && (r.GetQfi() != 5 || r.GetRqi() != 1 || r.GetTeid() != 100) {
		t.Errorf("t1st fields did not round-trip: qfi=%d rqi=%d teid=%d", r.GetQfi(), r.GetRqi(), r.GetTeid())
	}
	if r := byType["t2st"]; r != nil && (r.GetTeidLen() != 24 || r.GetSegmentId2() != 7) {
		t.Errorf("t2st fields did not round-trip: teid_len=%d segment_id2=%d", r.GetTeidLen(), r.GetSegmentId2())
	}
}

// mupBindingMgrWithVRF returns a fresh Manager pre-bound with one VRF whose
// RD and export RTs are supplied. Tests use it to point a Create at a
// matching binding so the auto-fill path fires.
func mupBindingMgrWithVRF(t *testing.T, vrfName, rd string, families map[bgp.Family]vrfbgp.FamilyPolicy) *vrfbgp.Manager {
	t.Helper()
	m := vrfbgp.NewManager()
	if err := m.Bind(vrfbgp.Binding{
		VRFName:  vrfName,
		RD:       rd,
		Families: families,
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	return m
}

// When mr.RTs is empty and a binding with matching RD declares the route's
// mup_ipv* family with export RTs, MupCreate fills the RTs from the binding
// before Push. The operator can stop repeating --route-targets on every call.
func TestMupServer_AutoFillRTsFromBinding(t *testing.T) {
	adv := &fakeMUPController{}
	mgr := mupBindingMgrWithVRF(t, "vrf-mup", "65000:1", map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:6000", Direction: vrfbgp.DirectionBoth}}},
	})
	s := NewMupServer(adv, mupTestNH, 0, mgr, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1"},
	)
	if len(adv.pushedDSD) != 1 || len(adv.pushedDSD[0].RTs) != 1 || adv.pushedDSD[0].RTs[0] != "100:6000" {
		t.Errorf("DSD must be advertised with binding-derived RT [100:6000]; got %v", adv.pushedDSD)
	}
}

// Explicit RTs on the request win over the binding's export RTs so an operator
// can still override the binding-driven default on a single call.
func TestMupServer_ExplicitRTsBeatBinding(t *testing.T) {
	adv := &fakeMUPController{}
	mgr := mupBindingMgrWithVRF(t, "vrf-mup", "65000:1", map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:6000", Direction: vrfbgp.DirectionBoth}}},
	})
	s := NewMupServer(adv, mupTestNH, 0, mgr, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1", RouteTargets: []string{"100:9999"}},
	)
	if len(adv.pushedDSD) != 1 || len(adv.pushedDSD[0].RTs) != 1 || adv.pushedDSD[0].RTs[0] != "100:9999" {
		t.Errorf("explicit RT must beat binding-derived RT; got %v", adv.pushedDSD)
	}
}

// A binding whose RD does not match the route is not consulted, so the route's
// empty RTs go on the wire verbatim (matching the legacy behavior).
func TestMupServer_NoMatchingBindingKeepsEmptyRTs(t *testing.T) {
	adv := &fakeMUPController{}
	mgr := mupBindingMgrWithVRF(t, "vrf-mup", "65000:1", map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:6000", Direction: vrfbgp.DirectionBoth}}},
	})
	s := NewMupServer(adv, mupTestNH, 0, mgr, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:999", Address: "10.0.0.1"},
	)
	if len(adv.pushedDSD) != 1 || len(adv.pushedDSD[0].RTs) != 0 {
		t.Errorf("non-matching RD must leave RTs empty; got %v", adv.pushedDSD)
	}
}

// Two bindings sharing the same RD is ambiguous; BindingByRD returns ok=false
// so the auto-fill backs off and leaves the route's RTs untouched. Without
// this, the route would be advertised under one binding's RTs while the
// operator believed it was the other's.
func TestMupServer_AmbiguousRDLeavesRTsEmpty(t *testing.T) {
	adv := &fakeMUPController{}
	mgr := vrfbgp.NewManager()
	for _, name := range []string{"vrf-a", "vrf-b"} {
		if err := mgr.Bind(vrfbgp.Binding{
			VRFName: name, RD: "65000:1",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:6000", Direction: vrfbgp.DirectionBoth}}},
			},
		}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	}
	s := NewMupServer(adv, mupTestNH, 0, mgr, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1"},
	)
	if len(adv.pushedDSD) != 1 || len(adv.pushedDSD[0].RTs) != 0 {
		t.Errorf("ambiguous RD must not auto-fill; got %v", adv.pushedDSD)
	}
}

// A binding whose Families map does not declare mup_ipv* leaves the RTs empty
// even when its RD matches: the auto-fill is family-scoped, so an L3VPN-only
// binding cannot leak its vpnv4 RTs onto a MUP route.
func TestMupServer_BindingWithoutMUPFamilyKeepsEmptyRTs(t *testing.T) {
	adv := &fakeMUPController{}
	mgr := mupBindingMgrWithVRF(t, "vrf-l3", "65000:1", map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:6000", Direction: vrfbgp.DirectionBoth}}},
	})
	s := NewMupServer(adv, mupTestNH, 0, mgr, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "10.0.0.1"},
	)
	if len(adv.pushedDSD) != 1 || len(adv.pushedDSD[0].RTs) != 0 {
		t.Errorf("binding without mup_ipv4 family must not auto-fill from vpnv4 RTs; got %v", adv.pushedDSD)
	}
}

// When the SID belongs to a registered locator, MupCreate populates the
// SRv6 SID Structure on the advertised route so the receiver can derive the
// locator-block length. Without this a receiver defaults it to 0 and leaves
// the DSD NEXT_HOP_UNREACHABLE through BGP NHT. A DSD's End.DT* takes no
// argument, so its argument length is 0 whatever the locator's
// (RFC 9252 §3.2.1.1).
func TestMupServer_FillsSIDStructureFromLocator(t *testing.T) {
	adv := &fakeMUPController{}
	locMgr := locator.NewManager()
	if err := locMgr.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:d::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic,
	}); err != nil {
		t.Fatalf("Add locator: %v", err)
	}
	s := NewMupServer(adv, mupTestNH, 0, nil, locMgr)
	mupCreate(t, s,
		&v1.BgpMupRoute{
			RouteType: "dsd", Rd: "65001:1", Address: "10.0.0.2",
			Srv6Sid: "fd00:d:0:1::", RouteTargets: []string{"100:6000"},
		},
	)
	if len(adv.pushedDSD) != 1 {
		t.Fatalf("expected 1 DSD push, got %d", len(adv.pushedDSD))
	}
	got := adv.pushedDSD[0].SIDStructure
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 0}
	if got != want {
		t.Errorf("SIDStructure = %+v, want %+v", got, want)
	}
}

// A SID outside every registered locator leaves SIDStructure zero. The
// encoder then omits the sub-sub-TLV, matching pre-fix behavior so an
// operator-supplied manual SID never regresses.
func TestMupServer_NoMatchingLocatorLeavesSIDStructureZero(t *testing.T) {
	adv := &fakeMUPController{}
	locMgr := locator.NewManager()
	if err := locMgr.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:d::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic,
	}); err != nil {
		t.Fatalf("Add locator: %v", err)
	}
	s := NewMupServer(adv, mupTestNH, 0, nil, locMgr)
	mupCreate(t, s,
		&v1.BgpMupRoute{
			RouteType: "dsd", Rd: "65001:1", Address: "10.0.0.2",
			Srv6Sid: "2001:db8:cafe::1", RouteTargets: []string{"100:6000"},
		},
	)
	if len(adv.pushedDSD) != 1 {
		t.Fatalf("expected 1 DSD push, got %d", len(adv.pushedDSD))
	}
	if !adv.pushedDSD[0].SIDStructure.IsZero() {
		t.Errorf("SIDStructure must remain zero when no locator matches; got %+v", adv.pushedDSD[0].SIDStructure)
	}
}

// IPv6-family MUP routes (Address / Endpoint / Prefix are v6) auto-fill from
// the binding's mup_ipv6 family — not mup_ipv4. This guards against the
// regression where Family() detection is the wrong AF.
func TestMupServer_AutoFillUsesIPv6FamilyForV6Endpoint(t *testing.T) {
	adv := &fakeMUPController{}
	mgr := mupBindingMgrWithVRF(t, "vrf-mup6", "65000:1", map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:4444", Direction: vrfbgp.DirectionBoth}}},
		bgp.FamilyMUPIPv6: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:6666", Direction: vrfbgp.DirectionBoth}}},
	})
	s := NewMupServer(adv, mupTestNH, 0, mgr, nil)
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "2001:db8::9", Teid: 1, TeidLen: 24},
	)
	if len(adv.pushedT2ST) != 1 || len(adv.pushedT2ST[0].RTs) != 1 || adv.pushedT2ST[0].RTs[0] != "100:6666" {
		t.Errorf("v6 endpoint must auto-fill from mup_ipv6 (100:6666); got %v", adv.pushedT2ST)
	}
}

// mupGWLocator registers the gateway locator of the mup-2site scenario:
// fd00:a::/48 laid out 32/16/16/64. Its function length does not say where
// the End.M.GTP4.E argument starts.
func mupGWLocator(t *testing.T) *locator.Manager {
	t.Helper()
	m := locator.NewManager()
	if err := m.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:a::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic,
	}); err != nil {
		t.Fatalf("Add locator: %v", err)
	}
	return m
}

var mupGWLocatorLayout = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64}

// fakeSidFunctions is a SidFunctionReader over SID functions encoded by
// SidFunctionServer.protoToEntry, so the aux bytes are laid out as the maps
// hold them. GetSidFunction is a longest-prefix match, like the LPM map.
type fakeSidFunctions struct {
	entries map[netip.Prefix]bpf.SidFunctionEntry
	aux     map[uint32]*bpf.SidAuxEntry
}

func newFakeSidFunctions(t *testing.T, sfs ...*v1.SidFunction) *fakeSidFunctions {
	t.Helper()
	f := &fakeSidFunctions{entries: map[netip.Prefix]bpf.SidFunctionEntry{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	for _, sf := range sfs {
		entry, aux, err := newProtoToEntryServer().protoToEntry(sf)
		if err != nil {
			t.Fatalf("protoToEntry(%s): %v", sf.TriggerPrefix, err)
		}
		if aux != nil {
			entry.AuxIndex = uint16(len(f.aux) + 1)
			f.aux[uint32(entry.AuxIndex)] = aux
		}
		f.entries[netip.MustParsePrefix(sf.TriggerPrefix)] = *entry
	}
	return f
}

func (f *fakeSidFunctions) GetSidFunction(triggerPrefix string) (*bpf.SidFunctionEntry, error) {
	addr, err := netip.ParseAddr(triggerPrefix)
	if err != nil {
		return nil, err
	}
	var best netip.Prefix
	var hit *bpf.SidFunctionEntry
	for p, e := range f.entries {
		if p.Contains(addr) && (hit == nil || p.Bits() > best.Bits()) {
			best, hit = p, &e
		}
	}
	if hit == nil {
		return nil, errors.New("key does not exist")
	}
	return hit, nil
}

func (f *fakeSidFunctions) GetSidAux(index uint32) (*bpf.SidAuxEntry, error) {
	aux, ok := f.aux[index]
	if !ok {
		return nil, errors.New("key does not exist")
	}
	return aux, nil
}

// swappingSidFunctions answers every lookup after the first with a new aux
// index, as when a SID function upsert lands between the reads.
type swappingSidFunctions struct {
	*fakeSidFunctions
	lookups int
}

func (s *swappingSidFunctions) GetSidFunction(triggerPrefix string) (*bpf.SidFunctionEntry, error) {
	e, err := s.fakeSidFunctions.GetSidFunction(triggerPrefix)
	if s.lookups++; err != nil || s.lookups == 1 {
		return e, err
	}
	swapped := *e
	swapped.AuxIndex += uint16(s.lookups)
	return &swapped, nil
}

func gtp4eSidFunction(prefix string, off uint32) *v1.SidFunction {
	pos := uint32(64)
	return &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E,
		TriggerPrefix: prefix, ArgsOffset: off, GtpV4SrcPosition: &pos,
	}
}

func gtp6eSidFunction(prefix string, off uint32) *v1.SidFunction {
	return &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E,
		TriggerPrefix: prefix, ArgsOffset: off,
		SrcAddr: "2001:db8:ff::a", DstAddr: "2001:db8:5::1",
	}
}

// mupLayoutServer builds a MupServer over the gateway locator that reads
// sids, with an observer for the fallback warning.
func mupLayoutServer(t *testing.T, sids SidFunctionReader) (*MupServer, *fakeMUPController, *observer.ObservedLogs) {
	t.Helper()
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, mupGWLocator(t))
	core, logs := observer.New(zap.WarnLevel)
	s.SetSidFunctionReader(sids, zap.New(core))
	return s, adv, logs
}

func mupISD(prefix, sid string) *v1.BgpMupRoute {
	return &v1.BgpMupRoute{RouteType: "isd", Rd: "65100:11", Prefix: prefix, Srv6Sid: sid, RouteTargets: []string{"100:2000"}}
}

// An ISD's SID Structure follows the End.M.GTP4.E that executes its SID, not
// the locator: args_offset 7 over a 32/16 locator puts the argument at bit
// 56, so the ISD advertises 32/16/8/72 (IPv4 DA + Args.Mob.Session) where
// the locator says 32/16/16/64.
func TestMupServer_ISDStructureFromGTP4E(t *testing.T) {
	s, adv, logs := mupLayoutServer(t, newFakeSidFunctions(t, gtp4eSidFunction("fd00:a:0:100::/56", 7)))
	mupCreate(t, s, mupISD("172.16.0.0/24", "fd00:a:0:100::"))
	if len(adv.pushedISD) != 1 {
		t.Fatalf("expected 1 ISD push, got %d", len(adv.pushedISD))
	}
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}
	if got := adv.pushedISD[0].SIDStructure; got != want {
		t.Errorf("SIDStructure = %+v, want %+v", got, want)
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected warnings: %v", logs.All())
	}
}

// End.M.GTP6.E reads the 5-byte Args.Mob.Session alone, so an IPv6 ISD
// advertises a 40-bit argument.
func TestMupServer_ISDStructureFromGTP6E(t *testing.T) {
	s, adv, logs := mupLayoutServer(t, newFakeSidFunctions(t, gtp6eSidFunction("fd00:a:0:100::/56", 7)))
	mupCreate(t, s, mupISD("2001:db8:5::/64", "fd00:a:0:100::"))
	if len(adv.pushedISD) != 1 {
		t.Fatalf("expected 1 ISD push, got %d", len(adv.pushedISD))
	}
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 40}
	if got := adv.pushedISD[0].SIDStructure; got != want {
		t.Errorf("SIDStructure = %+v, want %+v", got, want)
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected warnings: %v", logs.All())
	}
}

// Without an interwork function whose layout fits, the ISD keeps the
// locator layout and a warning names the SID.
func TestMupServer_ISDStructureFallsBackToLocator(t *testing.T) {
	gtp4eAux := func(aux map[uint32]*bpf.SidAuxEntry) *fakeSidFunctions {
		// Built by hand: the API rejects these entries, a stale one may not.
		return &fakeSidFunctions{
			entries: map[netip.Prefix]bpf.SidFunctionEntry{
				netip.MustParsePrefix("fd00:a:0:100::/56"): {Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E), AuxIndex: 1},
			},
			aux: aux,
		}
	}
	cases := []struct {
		name   string
		sids   SidFunctionReader
		prefix string
		why    string // in the warning's error
	}{
		{name: "no SID function", sids: newFakeSidFunctions(t), prefix: "172.16.0.0/24", why: "no SID function covers"},
		{name: "End covers the SID", sids: newFakeSidFunctions(t, &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: "fd00:a:0:100::/56",
		}), prefix: "172.16.0.0/24", why: "is SRV6_LOCAL_ACTION_END,"},
		{name: "End.M.GTP6.E for an IPv4 ISD", sids: newFakeSidFunctions(t, gtp6eSidFunction("fd00:a:0:100::/56", 7)),
			prefix: "172.16.0.0/24", why: "is SRV6_LOCAL_ACTION_END_M_GTP6_E,"},
		{name: "End.M.GTP4.E for an IPv6 ISD", sids: newFakeSidFunctions(t, gtp4eSidFunction("fd00:a:0:100::/56", 7)),
			prefix: "2001:db8:5::/64", why: "is SRV6_LOCAL_ACTION_END_M_GTP4_E,"},
		{name: "argument starts inside the locator", sids: newFakeSidFunctions(t, gtp4eSidFunction("fd00:a::/40", 5)),
			prefix: "172.16.0.0/24", why: "args_offset 5 leaves no function bits"},
		// A zero function length: receivers that derive the offset from the
		// structure reject it.
		{name: "argument starts right after the locator", sids: newFakeSidFunctions(t, gtp4eSidFunction("fd00:a::/48", 6)),
			prefix: "172.16.0.0/24", why: "args_offset 6 leaves no function bits"},
		{name: "argument runs past the SID", sids: gtp4eAux(map[uint32]*bpf.SidAuxEntry{
			1: bpf.NewSidAuxGtp4e(8, [bpf.IPv4AddrLen]uint8{}, true, 64),
		}), prefix: "172.16.0.0/24", why: "args_offset 8 leaves no room"},
		{name: "aux missing", sids: gtp4eAux(nil), prefix: "172.16.0.0/24", why: "aux entry 1"},
		{name: "entry replaced between the reads", sids: &swappingSidFunctions{
			fakeSidFunctions: newFakeSidFunctions(t, gtp4eSidFunction("fd00:a:0:100::/56", 7)),
		}, prefix: "172.16.0.0/24", why: "changed while it was read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, adv, logs := mupLayoutServer(t, tc.sids)
			mupCreate(t, s, mupISD(tc.prefix, "fd00:a:0:100::"))
			if len(adv.pushedISD) != 1 {
				t.Fatalf("expected 1 ISD push, got %d", len(adv.pushedISD))
			}
			if got := adv.pushedISD[0].SIDStructure; got != mupGWLocatorLayout {
				t.Errorf("SIDStructure = %+v, want the locator layout %+v", got, mupGWLocatorLayout)
			}
			warns := logs.FilterField(zap.String("sid", "fd00:a:0:100::")).All()
			if len(warns) != 1 {
				t.Fatalf("want one warning naming the SID, got %v", logs.All())
			}
			if msg, _ := warns[0].ContextMap()["error"].(string); !strings.Contains(msg, tc.why) {
				t.Errorf("warning error = %q, want it to contain %q", msg, tc.why)
			}
		})
	}
}

// A server without SID function maps (no BPF maps) keeps the locator layout
// for an ISD.
func TestMupServer_ISDStructureWithoutReaderUsesLocator(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, mupGWLocator(t))
	mupCreate(t, s, mupISD("172.16.0.0/24", "fd00:a:0:100::"))
	if len(adv.pushedISD) != 1 || adv.pushedISD[0].SIDStructure != mupGWLocatorLayout {
		t.Fatalf("ISD pushes = %+v, want one with the locator layout", adv.pushedISD)
	}
}

// Only the ISD follows the interwork function. DSD and T1ST keep the locator
// layout even for a SID the End.M.GTP4.E covers; the DSD's without an
// argument, and with a warning that no End.DT* executes its SID.
func TestMupServer_NonISDStructureStaysLocatorDerived(t *testing.T) {
	s, adv, logs := mupLayoutServer(t, newFakeSidFunctions(t, gtp4eSidFunction("fd00:a:0:100::/56", 7)))
	mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65100:12", Address: "10.0.0.2", Srv6Sid: "fd00:a:0:100::"},
		&v1.BgpMupRoute{RouteType: "t1st", Rd: "65100:1", Prefix: "10.1.0.1/32", Teid: 256, Qfi: 9, Endpoint: "172.16.0.1", Srv6Sid: "fd00:a:0:100::"},
	)
	if len(adv.pushedDSD) != 1 || len(adv.pushedT1ST) != 1 {
		t.Fatalf("pushes: dsd=%d t1st=%d, want 1 each", len(adv.pushedDSD), len(adv.pushedT1ST))
	}
	dsdLayout := mupGWLocatorLayout
	dsdLayout.ArgumentLen = 0
	if got := adv.pushedDSD[0].SIDStructure; got != dsdLayout {
		t.Errorf("DSD SIDStructure = %+v, want %+v", got, dsdLayout)
	}
	if got := adv.pushedT1ST[0].SIDStructure; got != mupGWLocatorLayout {
		t.Errorf("T1ST SIDStructure = %+v, want %+v", got, mupGWLocatorLayout)
	}
	if warns := logs.All(); len(warns) != 1 || warns[0].ContextMap()["address"] != "10.0.0.2" {
		t.Errorf("warnings = %v, want the DSD's alone", warns)
	}
}

// A structure the caller already set is kept for an ISD too.
func TestFillMUPSIDStructure_ExplicitISDStructureWins(t *testing.T) {
	explicit := bgp.SIDStructure{LocatorBlockLen: 40, LocatorNodeLen: 8, FunctionLen: 8, ArgumentLen: 72}
	mr := bgp.MUPRoute{
		Type: bgp.MUPRouteTypeISD, Prefix: "172.16.0.0/24", SRv6SID: "fd00:a:0:100::",
		SIDStructure: explicit,
	}
	layout := mupSIDLayout{sids: newFakeSidFunctions(t, gtp4eSidFunction("fd00:a:0:100::/56", 7)), logger: zap.NewNop()}
	if got := fillMUPSIDStructure(mr, mupGWLocator(t), layout); got != explicit {
		t.Errorf("SIDStructure = %+v, want the explicit %+v", got, explicit)
	}
}

// BgpAdvertiseMup derives an ISD's layout the same way as MupCreate.
func TestBgpAdvertiseMup_ISDStructureFromGTP4E(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewBgpRouteServer(nil, nil, nil, adv, nil, mupGWLocator(t))
	s.SetSidFunctionReader(newFakeSidFunctions(t, gtp4eSidFunction("fd00:a:0:100::/56", 7)), zap.NewNop())
	r := mupISD("172.16.0.0/24", "fd00:a:0:100::")
	r.NextHop = mupTestNH
	resp, err := s.BgpAdvertiseMup(context.Background(), connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{r}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseMup: %v", err)
	}
	if len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseMup errors: %v", resp.Msg.Errors)
	}
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}
	if len(adv.pushedISD) != 1 || adv.pushedISD[0].SIDStructure != want {
		t.Fatalf("ISD pushes = %+v, want one with %+v", adv.pushedISD, want)
	}
}

// Against the real maps: SidFunctionCreate installs the End.M.GTP4.E, and the
// ISD finds it by the LPM lookup of the bare SID address. Needs privileges.
func TestMupServer_ISDStructureFromInstalledGTP4E(t *testing.T) {
	m := headendRPCMapOps(t)
	sf := NewSidFunctionServer(m, nil, nil, zap.NewNop())
	const prefix = "fd00:a:0:100::/56"
	if err := sf.createOneSidFunction(gtp4eSidFunction(prefix, 7)); err != nil {
		t.Fatalf("create End.M.GTP4.E: %v", err)
	}
	t.Cleanup(func() { _ = sf.deleteOneSidFunction(prefix) })

	s, adv, logs := mupLayoutServer(t, m)
	mupCreate(t, s, mupISD("172.16.0.0/24", "fd00:a:0:100::"))
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}
	if len(adv.pushedISD) != 1 || adv.pushedISD[0].SIDStructure != want {
		t.Fatalf("ISD pushes = %+v, want one with %+v", adv.pushedISD, want)
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected warnings: %v", logs.All())
	}
}
