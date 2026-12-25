package server

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// recordingMupStore keeps every snapshot MupServer saves.
type recordingMupStore struct {
	saves [][]netresource.ManagedMupRoute
}

func (r *recordingMupStore) SaveRuntimeMupRoutes(routes []netresource.ManagedMupRoute) error {
	r.saves = append(r.saves, append([]netresource.ManagedMupRoute(nil), routes...))
	return nil
}

func mupT1ST(teid uint32) *v1.BgpMupRoute {
	return &v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", Teid: teid}
}

// A T1ST is keyed on {RD, prefix} on the wire, so a new TEID replaces the
// route: the table keeps one row, a delete that names any TEID removes it,
// and the replaced row holds no mup_max_routes slot.
func TestMupServer_T1STTEIDChangeReplacesRoute(t *testing.T) {
	ctx := context.Background()
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 2, nil, nil)
	mupCreate(t, s, mupT1ST(100))
	if resp, err := s.MupUpdate(ctx, connect.NewRequest(&v1.MupUpdateRequest{Routes: []*v1.BgpMupRoute{mupT1ST(200)}})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupUpdate: err=%v opErrs=%v", err, resp.Msg.GetErrors())
	}
	got := mupListRoutes(t, s)
	if len(got) != 1 || got[0].GetTeid() != 200 {
		t.Fatalf("after a TEID change MupList = %v, want one T1ST with TEID 200", got)
	}
	other := &v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: "10.60.0.2/32", Endpoint: "192.0.2.1", Teid: 300}
	if msg := mupCreate(t, s, other); len(msg.Errors) != 0 {
		t.Fatalf("a second prefix within mup_max_routes=2 was refused: %v", msg.Errors)
	}
	resp, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{mupT1ST(100)}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupDelete: err=%v opErrs=%v", err, resp.Msg.GetErrors())
	}
	if got := mupListRoutes(t, s); len(got) != 1 || got[0].GetPrefix() != "10.60.0.2/32" {
		t.Fatalf("after the delete MupList = %v, want only 10.60.0.2/32", got)
	}
	if len(adv.wdT1ST) != 1 || adv.wdT1ST[0].Prefix != "10.60.0.1/32" {
		t.Errorf("withdrawn T1ST keys = %v, want 10.60.0.1/32", adv.wdT1ST)
	}
}

// A state file of an earlier version can hold two records of one T1ST prefix.
// Restore keeps the later one, pushes only it and saves the collapsed table.
func TestMupServer_RestoreCollapsesT1STRecords(t *testing.T) {
	adv := &fakeMUPController{}
	store := &recordingMupStore{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	s.SetStore(store)
	saved := []netresource.ManagedMupRoute{
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 100},
		{RouteType: "dsd", RD: "65000:1", Address: "192.0.2.10", SRv6SID: "fd00:1:1:10::"},
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 200},
	}
	if err := s.Restore(context.Background(), saved); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(adv.pushedT1ST) != 1 || adv.pushedT1ST[0].TEID != 200 {
		t.Fatalf("pushed T1STs = %v, want one with TEID 200", adv.pushedT1ST)
	}
	if got := mupListRoutes(t, s); len(got) != 2 {
		t.Fatalf("MupList = %v, want the DSD and one T1ST", got)
	}
	if len(store.saves) != 1 || len(store.saves[0]) != 2 {
		t.Fatalf("saves = %v, want one save of two records", store.saves)
	}
	for _, rec := range store.saves[0] {
		if rec.RouteType == "t1st" && rec.TEID != 200 {
			t.Errorf("saved T1ST has TEID %d, want 200", rec.TEID)
		}
	}
}

// When the last record of a key cannot be restored, the one before it is, as
// a restart of the earlier version left it advertised; neither record is
// dropped from the state file.
func TestMupServer_RestoreFallsBackToEarlierT1STRecord(t *testing.T) {
	adv := &fakeMUPController{}
	store := &recordingMupStore{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	s.SetStore(store)
	err := s.Restore(context.Background(), []netresource.ManagedMupRoute{
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 100},
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 200, NextHop: "not-an-address"},
	})
	if err == nil {
		t.Fatal("Restore reported no error for the record it could not restore")
	}
	if len(adv.pushedT1ST) != 1 || adv.pushedT1ST[0].TEID != 100 {
		t.Fatalf("pushed T1STs = %v, want TEID 100", adv.pushedT1ST)
	}
	if len(s.unrestored) != 1 || s.unrestored[0].TEID != 200 {
		t.Fatalf("unrestored = %+v, want TEID 200", s.unrestored)
	}
	if len(store.saves) != 0 {
		t.Errorf("saves = %v, want none: no record was dropped", store.saves)
	}
}

// A restore without duplicates of records this version wrote leaves the
// state file alone.
func TestMupServer_RestoreWithoutDuplicatesDoesNotSave(t *testing.T) {
	store := &recordingMupStore{}
	s := NewMupServer(&fakeMUPController{}, mupTestNH, 0, nil, nil)
	s.SetStore(store)
	if err := s.Restore(context.Background(), []netresource.ManagedMupRoute{
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 100, RouteTargetsFrom: "binding"},
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.2/32", Endpoint: "192.0.2.1", TEID: 100, RouteTargetsFrom: "request", RouteTargets: []string{"65000:9"}},
		// A record of an earlier version without route targets follows the
		// binding whichever way it is read.
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.3/32", Endpoint: "192.0.2.1", TEID: 100},
	}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(store.saves) != 0 {
		t.Errorf("Restore saved %v, want no save", store.saves)
	}
}

// BgpAdvertiseMup keys its saved T1STs the same way: a new TEID replaces the
// record, a withdraw that names the old TEID removes it, and a state file
// with two records of one prefix is collapsed on restore.
func TestBgpAdvertiseMup_T1STTEIDChangeReplacesRecord(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, &fakeMUPController{}, nil, nil)
	s.SetStore(res)
	for _, teid := range []uint32{100, 200} {
		r := mupT1ST(teid)
		r.NextHop = mupTestNH
		resp, err := s.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{r}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("BgpAdvertiseMup TEID %d: err=%v opErrs=%v", teid, err, resp.Msg.GetErrors())
		}
	}
	if got := savedBgpMup(res); len(got) != 1 || got[0].TEID != 200 {
		t.Fatalf("saved MUP records = %+v, want one T1ST with TEID 200", got)
	}
	resp, err := s.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: []*v1.BgpMupRoute{mupT1ST(100)}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpWithdrawMup: err=%v opErrs=%v", err, resp.Msg.GetErrors())
	}
	if got := savedBgpMup(res); len(got) != 0 {
		t.Fatalf("saved MUP records after the withdraw = %+v, want none", got)
	}

	if err := res.SaveRuntimeBgpRoutes(&netresource.ManagedBgpRoutes{Mup: []netresource.ManagedMupRoute{
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 100, NextHop: mupTestNH},
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 200, NextHop: mupTestNH},
	}}); err != nil {
		t.Fatal(err)
	}
	adv2 := &fakeMUPController{}
	s2 := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, adv2, nil, nil)
	s2.SetStore(res)
	if err := s2.Restore(ctx, res.RuntimeBgpRoutes()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(adv2.pushedT1ST) != 1 || adv2.pushedT1ST[0].TEID != 200 {
		t.Fatalf("restored T1STs = %v, want one with TEID 200", adv2.pushedT1ST)
	}
	if got := savedBgpMup(res); len(got) != 1 || got[0].TEID != 200 {
		t.Fatalf("saved MUP records after the restore = %+v, want one T1ST with TEID 200", got)
	}
}

// An earlier version keyed the T1ST on its TEID in the check that keeps a
// route to one of MupService and BgpAdvertiseMup, so each could hold a T1ST of
// one prefix; kept by both, neither MupDelete nor BgpWithdrawMup would remove
// it. After both restores one owner is kept: the one whose route that version
// left advertised after a restart.
func TestSettleRestoredMupOwners(t *testing.T) {
	ctx := context.Background()
	mupRec := netresource.ManagedMupRoute{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 1}
	bgpRec := netresource.ManagedMupRoute{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 2, NextHop: mupTestNH}
	other := netresource.ManagedMupRoute{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.2/32", Endpoint: "192.0.2.1", TEID: 3, NextHop: mupTestNH}
	// Both services push through one controller, as in vinberod.
	setup := func(t *testing.T, adv *fakeMUPController, bgpFails bool) (*MupServer, *BgpRouteServer, *recordingMupStore, *netresource.ResourceManager) {
		t.Helper()
		ms := NewMupServer(adv, mupTestNH, 0, nil, nil)
		bs := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, adv, nil, nil)
		mu := &sync.Mutex{}
		ms.SetOpMutex(mu)
		bs.SetOpMutex(mu)
		ms.SetConflictCheck(bs.HasMupRoute)
		bs.SetMupConflictCheck(ms.HasRoute)
		store := &recordingMupStore{}
		ms.SetStore(store)
		res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		bs.SetStore(res)
		if err := ms.Restore(ctx, []netresource.ManagedMupRoute{mupRec}); err != nil {
			t.Fatalf("MupServer Restore: %v", err)
		}
		if bgpFails {
			adv.err = errors.New("push refused")
		}
		_ = bs.Restore(ctx, &netresource.ManagedBgpRoutes{Mup: []netresource.ManagedMupRoute{bgpRec, other}})
		adv.err = nil
		if err := settleRestoredMupOwners(ms, bs); err != nil {
			t.Fatalf("settleRestoredMupOwners: %v", err)
		}
		return ms, bs, store, res
	}

	t.Run("the restored BgpAdvertiseMup route is kept", func(t *testing.T) {
		adv := &fakeMUPController{}
		ms, bs, store, _ := setup(t, adv, false)
		if len(adv.wdT1ST) != 0 {
			t.Fatalf("withdrawn %v: the BgpAdvertiseMup route replaced the other and has to stay", adv.wdT1ST)
		}
		if got := mupListRoutes(t, ms); len(got) != 0 {
			t.Fatalf("MupList = %v, want the route given up", got)
		}
		if n := len(store.saves); n == 0 || len(store.saves[n-1]) != 0 {
			t.Fatalf("MupService saves = %v, want the record removed", store.saves)
		}
		if n := len(bs.persist.mup); n != 2 {
			t.Fatalf("BgpAdvertiseMup holds %d routes, want both", n)
		}
		resp, err := bs.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: []*v1.BgpMupRoute{mupT1ST(2)}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("BgpWithdrawMup: err=%v opErrs=%v", err, resp.Msg.GetErrors())
		}
	})

	t.Run("an unrestored BgpAdvertiseMup record gives way", func(t *testing.T) {
		ms, _, _, res := setup(t, &fakeMUPController{}, true)
		if got := mupListRoutes(t, ms); len(got) != 1 || got[0].GetTeid() != 1 {
			t.Fatalf("MupList = %v, want the MupService route", got)
		}
		if got := savedBgpMup(res); len(got) != 1 || got[0].Prefix != "10.60.0.2/32" {
			t.Fatalf("saved BgpAdvertiseMup records = %+v, want only 10.60.0.2/32", got)
		}
		resp, err := ms.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{mupT1ST(1)}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("MupDelete: err=%v opErrs=%v", err, resp.Msg.GetErrors())
		}
	})
}

// A BgpAdvertiseMup record whose key an earlier record of its own holds stays
// saved, unrestored, when MupService gives that key up.
func TestSettleRestoredMupOwners_KeepsOwnUnrestoredRecord(t *testing.T) {
	ctx := context.Background()
	adv := &teidRefusingMUP{fakeMUPController: &fakeMUPController{}, teid: 3}
	ms := NewMupServer(adv, mupTestNH, 0, nil, nil)
	bs := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, adv, nil, nil)
	mu := &sync.Mutex{}
	ms.SetOpMutex(mu)
	bs.SetOpMutex(mu)
	if err := ms.Restore(ctx, []netresource.ManagedMupRoute{
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 1},
	}); err != nil {
		t.Fatalf("MupServer Restore: %v", err)
	}
	_ = bs.Restore(ctx, &netresource.ManagedBgpRoutes{Mup: []netresource.ManagedMupRoute{
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 2, NextHop: mupTestNH},
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 3, NextHop: mupTestNH},
	}})
	if err := settleRestoredMupOwners(ms, bs); err != nil {
		t.Fatalf("settleRestoredMupOwners: %v", err)
	}
	if got := mupListRoutes(t, ms); len(got) != 0 {
		t.Fatalf("MupList = %v, want the route given up", got)
	}
	if len(bs.persist.mup) != 1 || len(bs.persist.unrestored.Mup) != 1 || bs.persist.unrestored.Mup[0].TEID != 3 {
		t.Fatalf("BgpAdvertiseMup holds %v and unrestored %+v, want the TEID 2 route and the TEID 3 record", bs.persist.mup, bs.persist.unrestored.Mup)
	}
}

// teidRefusingMUP refuses to push the T1ST of one TEID.
type teidRefusingMUP struct {
	*fakeMUPController
	teid uint32
}

func (f *teidRefusingMUP) PushMUPT1ST(ctx context.Context, r bgp.MUPRoute) error {
	if r.TEID == f.teid {
		return errors.New("push refused")
	}
	return f.fakeMUPController.PushMUPT1ST(ctx, r)
}

func savedBgpMup(res *netresource.ResourceManager) []netresource.ManagedMupRoute {
	if saved := res.RuntimeBgpRoutes(); saved != nil {
		return saved.Mup
	}
	return nil
}
