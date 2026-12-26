package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// Two T2STs whose TEIDs differ only past teid_len are one NLRI on the wire,
// so they are one local route: the second create replaces the first, the
// list shows one row with the TEID prefix, and a delete under either TEID
// removes it. Kept as two routes, deleting one withdrew the NLRI at the peers
// while the list still showed the other as advertised.
func TestMupServer_T2STTEIDPastPrefixIsOneRoute(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	t2st := func(teid uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: teid, TeidLen: 24, SegmentId2: 65000, SegmentId4: 1}
	}
	mupCreate(t, s, t2st(0x12345600), t2st(0x123456FF))
	listed := mupListRoutes(t, s)
	if len(listed) != 1 || listed[0].GetTeid() != 0x12345600 {
		t.Fatalf("MupList = %v, want one T2ST with TEID 0x12345600", listed)
	}
	for _, r := range adv.pushedT2ST {
		if r.TEID != 0x12345600 {
			t.Errorf("pushed TEID %#x, want 0x12345600", r.TEID)
		}
	}
	resp, err := s.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{t2st(0x123456AB)}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupDelete: %v %v", err, resp.Msg.GetErrors())
	}
	if got := mupListRoutes(t, s); len(got) != 0 {
		t.Errorf("MupList after the delete = %v, want none", got)
	}
	want := bgp.MUPT2STKey{RD: "65000:1", Endpoint: "192.0.2.1", TEID: 0x12345600, TEIDLen: 24}
	if len(adv.wdT2ST) != 1 || adv.wdT2ST[0] != want {
		t.Errorf("withdrawn %v, want [%v]", adv.wdT2ST, want)
	}
}

// An earlier version saved two T2STs whose TEIDs differ only past teid_len
// as two records. They are one route now: the restore keeps the last of them
// and advertises it once.
func TestMupServer_RestoreCollapsesT2STTEIDsPastPrefix(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	rec := func(teid uint32) netresource.ManagedMupRoute {
		return netresource.ManagedMupRoute{RouteType: "t2st", RD: "65000:1", Endpoint: "192.0.2.1", TEID: teid, TEIDLen: 24, NextHop: mupTestNH}
	}
	if err := s.Restore(context.Background(), []netresource.ManagedMupRoute{rec(0x12345600), rec(0x123456FF)}); err != nil {
		t.Fatal(err)
	}
	if len(adv.pushedT2ST) != 1 || adv.pushedT2ST[0].TEID != 0x12345600 {
		t.Errorf("pushed %+v, want one T2ST with TEID 0x12345600", adv.pushedT2ST)
	}
	if listed := mupListRoutes(t, s); len(listed) != 1 {
		t.Errorf("MupList = %v, want one row", listed)
	}
}

// A delete or a withdraw of a T2ST under another teid_len than the route's
// matches no route and removes nothing, so it is an error that names the
// route's teid_len, not a success. A T2ST nobody created is still deleted
// without error. The TEID is the route's as MupList shows it.
func TestMupT2STDeleteUnderAnotherTEIDLenIsAnError(t *testing.T) {
	ctx := context.Background()
	t2st := func(teidLen uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: 0x12345600, TeidLen: teidLen, SegmentId2: 65000, SegmentId4: 1, NextHop: mupTestNH}
	}
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	mupCreate(t, s, t2st(24))
	resp, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{t2st(0), t2st(16)}}))
	if err != nil || len(resp.Msg.Errors) != 2 {
		t.Fatalf("MupDelete under teid_len 0 and 16: %v %v, want two errors naming teid_len 24", err, resp.Msg.GetErrors())
	}
	for _, e := range resp.Msg.Errors {
		if !strings.Contains(e.Reason, "teid_len 24") {
			t.Errorf("error %q, want it to name teid_len 24", e.Reason)
		}
	}
	if got := mupListRoutes(t, s); len(got) != 1 {
		t.Fatalf("MupList = %v, want the route still there", got)
	}
	other := t2st(24)
	other.Endpoint = "192.0.2.2"
	if resp, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{other, t2st(24)}})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupDelete of a route nobody created and of the route: %v %v", err, resp.Msg.GetErrors())
	}
	if got := mupListRoutes(t, s); len(got) != 0 {
		t.Errorf("MupList = %v, want none", got)
	}

	badv := &fakeMUPController{}
	bs := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, badv, nil, nil)
	if r, err := bs.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{t2st(24)}})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseMup: %v %v", err, r.Msg.GetErrors())
	}
	wd, err := bs.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: []*v1.BgpMupRoute{t2st(32)}}))
	if err != nil || len(wd.Msg.Errors) != 1 || len(wd.Msg.Withdrawn) != 0 || len(badv.wdT2ST) != 0 {
		t.Errorf("BgpWithdrawMup under teid_len 32: %v errors %v withdrawn %v, want one error and nothing withdrawn", err, wd.Msg.GetErrors(), badv.wdT2ST)
	}

	// The route of the other service is found too: MupDelete under the
	// wrong teid_len of a route BgpAdvertiseMup advertised removes nothing.
	s.SetConflictCheck(bs.HasMupRoute)
	if resp, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{t2st(32)}})); err != nil || len(resp.Msg.Errors) != 1 {
		t.Errorf("MupDelete under teid_len 32 of BgpRouteService's route: %v %v, want one error", err, resp.Msg.GetErrors())
	}
}

// A T2ST whose TEID prefix is shorter and covers another's TEID is another
// route, not the same route under a mistyped teid_len: deleting the longer
// one again once it is gone, or a TEID never created under a teid_len 0
// route, still succeeds.
func TestMupT2STDeleteAgainBesideACoveringRouteSucceeds(t *testing.T) {
	ctx := context.Background()
	t2st := func(teid, teidLen uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: teid, TeidLen: teidLen, SegmentId2: 65000, SegmentId4: 1, NextHop: mupTestNH}
	}
	s := NewMupServer(&fakeMUPController{}, mupTestNH, 0, nil, nil)
	mupCreate(t, s, t2st(0x12340000, 16), t2st(0x12345600, 24), t2st(0, 0))
	for range 2 {
		resp, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{t2st(0x12345600, 24), t2st(0x9abcdef0, 32)}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("MupDelete: %v %v, want no error", err, resp.Msg.GetErrors())
		}
	}
	if got := mupListRoutes(t, s); len(got) != 2 {
		t.Errorf("MupList = %v, want the /16 and the /0 routes", got)
	}
}

// The known limit of the check, as mup.proto states it: while a T2ST with
// the RD, endpoint and TEID of a delete remains under another teid_len, the
// delete repeated after it removed its own route is refused, naming that
// route's teid_len, and the remaining route stays.
func TestMupT2STDeleteRepeatedBesideAnotherLengthIsRefused(t *testing.T) {
	ctx := context.Background()
	t2st := func(teidLen uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: 0x12340000, TeidLen: teidLen, SegmentId2: 65000, SegmentId4: 1, NextHop: mupTestNH}
	}
	s := NewMupServer(&fakeMUPController{}, mupTestNH, 0, nil, nil)
	mupCreate(t, s, t2st(16), t2st(24))
	del := func() *v1.MupDeleteResponse {
		resp, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{t2st(24)}}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	if r := del(); len(r.Errors) != 0 {
		t.Fatalf("first MupDelete of the /24: %v, want no error", r.Errors)
	}
	if r := del(); len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Reason, "teid_len 16") {
		t.Errorf("repeated MupDelete of the /24: %v, want one error naming teid_len 16", r.Errors)
	}
	if got := mupListRoutes(t, s); len(got) != 1 || got[0].GetTeidLen() != 16 {
		t.Errorf("MupList = %v, want the /16 alone", got)
	}
}

// 1/0 and 2/0 name the same NLRI. Only the latter names the TEID of
// 2/32, so on a miss only that item should report the other length.
func TestMupT2STBatchChecksEachSuppliedTEID(t *testing.T) {
	ctx := t.Context()
	route := func(teid, length uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: teid, TeidLen: length, SegmentId2: 65000, SegmentId4: 1, NextHop: mupTestNH}
	}
	a, b := route(1, 0), route(2, 0)
	for _, items := range [][]*v1.BgpMupRoute{{a, b}, {b, a}} {
		adv, badv := &fakeMUPController{}, &fakeMUPController{}
		s := NewMupServer(adv, mupTestNH, 0, nil, nil)
		bs := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, badv, nil, nil)
		store := &countingRouteStore{}
		s.SetStore(store)
		bs.SetStore(store)
		routes := []*v1.BgpMupRoute{route(2, 32), route(0, 0)}
		if r := mupCreate(t, s, routes...); len(r.Errors) != 0 {
			t.Fatal(r.Errors)
		}
		r, err := bs.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: routes}))
		if err != nil || len(r.Msg.Errors) != 0 {
			t.Fatalf("BgpAdvertiseMup: %v %v", err, r)
		}
		run := func(wantErrors int) {
			t.Helper()
			m, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: items}))
			if err != nil {
				t.Fatal(err)
			}
			w, err := bs.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: items}))
			if err != nil {
				t.Fatal(err)
			}
			for rpc, errs := range map[string][]*v1.OperationError{"MupDelete": m.Msg.Errors, "BgpWithdrawMup": w.Msg.Errors} {
				if len(errs) != wantErrors || (wantErrors == 1 && (errs[0].TriggerPrefix != mupRouteID(b) || !strings.Contains(errs[0].Reason, "teid_len 32"))) {
					t.Errorf("%s starting with TEID %d: errors %v, want %d", rpc, items[0].Teid, errs, wantErrors)
				}
			}
			if got := w.Msg.Withdrawn; len(got) != 2-wantErrors || (wantErrors == 1 && got[0].Teid != a.Teid) {
				t.Errorf("BgpWithdrawMup starting with TEID %d: withdrawn %v", items[0].Teid, got)
			}
		}
		store.err = errors.New("save failed")
		run(2) // Both report the failed save, and the /0 is put back.
		store.err = nil
		run(0) // Both share its removal.
		if len(adv.wdT2ST) != 1 || len(badv.wdT2ST) != 1 {
			t.Fatalf("withdraws %v, %v, want one each", adv.wdT2ST, badv.wdT2ST)
		}
		run(1) // Only 2/32 remains.
	}
}

type countingMUPController struct {
	fakeMUPController
	rdCalls int
}

func (c *countingMUPController) CanonicalRD(rd string) (string, error) {
	c.rdCalls++
	return rd, nil
}

// TEID 0 can match every length. Count the RD conversions to catch a
// scan of either service's unrestored list for each candidate length.
func TestMupT2STMissScansUnrestoredOnce(t *testing.T) {
	ctx := t.Context()
	adv := &countingMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	bs := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, adv, nil, nil)
	s.SetConflictCheck(bs.HasMupRoute)
	bs.SetMupConflictCheck(s.HasRoute)
	routes := []*v1.BgpMupRoute{{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", TeidLen: 32}}
	check := func(want string) {
		t.Helper()
		limit := 1 + len(s.unrestored) + len(bs.persist.unrestored.Mup)
		verify := func(rpc string, errs []*v1.OperationError) {
			t.Helper()
			if adv.rdCalls > limit {
				t.Errorf("%s: %d RD conversions, want at most %d", rpc, adv.rdCalls, limit)
			}
			if (want == "" && len(errs) != 0) || (want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Reason, want))) {
				t.Errorf("%s: errors %v, want %q", rpc, errs, want)
			}
		}
		adv.rdCalls = 0
		m, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: routes}))
		if err != nil {
			t.Fatal(err)
		}
		verify("MupDelete", m.Msg.Errors)
		adv.rdCalls = 0
		w, err := bs.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: routes}))
		if err != nil {
			t.Fatal(err)
		}
		verify("BgpWithdrawMup", w.Msg.Errors)
	}
	check("")
	rec := netresource.ManagedMupRoute{RouteType: "t2st", RD: "65000:1", Endpoint: "192.0.2.1", TEID: 1, TEIDLen: 32}
	s.unrestored = []netresource.ManagedMupRoute{rec}
	rec.TEID = 2
	bs.persist.unrestored.Mup = []netresource.ManagedMupRoute{rec}
	check("")
	rec.TEID, rec.TEIDLen = 0, 24
	bs.persist.unrestored.Mup = append(bs.persist.unrestored.Mup, rec)
	check("teid_len 24")
	rec.TEIDLen = 16
	s.unrestored = append(s.unrestored, rec)
	check("teid_len 16")
}

// The /0 misses share a key, but only TEID 2 matches an unrestored /32.
// Once the batch removes that /32, even 2/0 must succeed.
func TestMupT2STBatchReusesUnrestoredKeys(t *testing.T) {
	route := func(teid, length uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: teid, TeidLen: length}
	}
	items := []*v1.BgpMupRoute{route(1, 0), route(2, 0), route(1, 0), route(3, 0)}
	for _, viaBGP := range []bool{false, true} {
		adv := &countingMUPController{}
		s := NewMupServer(adv, mupTestNH, 0, nil, nil)
		bs := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, adv, nil, nil)
		s.SetConflictCheck(bs.HasMupRoute)
		bs.SetMupConflictCheck(s.HasRoute)
		rec := netresource.ManagedMupRoute{RouteType: "t2st", RD: "65000:1", Endpoint: "192.0.2.1", TEID: 2, TEIDLen: 32}
		s.unrestored = []netresource.ManagedMupRoute{rec}
		rec.TEID = 5
		s.unrestored = append(s.unrestored, rec)
		rec.TEID = 4
		bs.persist.unrestored.Mup = []netresource.ManagedMupRoute{rec}
		if viaBGP {
			s.unrestored, bs.persist.unrestored.Mup = bs.persist.unrestored.Mup, s.unrestored
		}
		run := func(routes []*v1.BgpMupRoute) {
			t.Helper()
			var errs []*v1.OperationError
			if viaBGP {
				w, err := bs.BgpWithdrawMup(t.Context(), connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: routes}))
				if err != nil || len(w.Msg.Withdrawn) != len(routes)-1 {
					t.Fatalf("BgpWithdrawMup: %v %v", err, w)
				}
				errs = w.Msg.Errors
			} else {
				d, err := s.MupDelete(t.Context(), connect.NewRequest(&v1.MupDeleteRequest{Routes: routes}))
				if err != nil {
					t.Fatal(err)
				}
				errs = d.Msg.Errors
			}
			if len(errs) != 1 || errs[0].TriggerPrefix != mupRouteID(items[1]) || !strings.Contains(errs[0].Reason, "teid_len 32") {
				t.Fatalf("viaBGP=%t: errors %v, want only 2/0 to report 2/32", viaBGP, errs)
			}
		}
		run(items)
		if limit := len(items) + len(s.unrestored) + len(bs.persist.unrestored.Mup); adv.rdCalls > limit {
			t.Errorf("viaBGP=%t: %d RD conversions, want at most %d", viaBGP, adv.rdCalls, limit)
		}
		run([]*v1.BgpMupRoute{items[1], route(2, 32), items[1]})
		if len(adv.wdT2ST) != 3 {
			t.Errorf("viaBGP=%t: withdraws %v, want one /0 per batch and one /32", viaBGP, adv.wdT2ST)
		}
	}
}
