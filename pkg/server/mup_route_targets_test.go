package server

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// mupBindNode is a MupServer and a BgpRouteServer whose MUP routes follow the
// bindings VrfBgpServer edits.
type mupBindNode struct {
	mgr  *vrfbgp.Manager
	vrfs *VrfBgpServer
	mup  *MupServer
	adv  *fakeMUPController
	bgp  *BgpRouteServer
	badv *fakeMUPController
}

func newMupBindNode(t *testing.T) *mupBindNode {
	t.Helper()
	n := &mupBindNode{mgr: vrfbgp.NewManager(), adv: &fakeMUPController{}, badv: &fakeMUPController{}}
	n.mup = NewMupServer(n.adv, mupTestNH, 0, n.mgr, nil)
	n.bgp = NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, n.badv, n.mgr, nil)
	n.vrfs = NewVrfBgpServer(n.mgr, nil, nil, nil, nil, nil)
	n.vrfs.SetMupRouteTargetFollowers(n.mup, n.bgp)
	return n
}

func (n *mupBindNode) bind(t *testing.T, vrf, rd string, exportRTs ...string) {
	t.Helper()
	rts := make([]*v1.VrfBgpRouteTarget, 0, len(exportRTs))
	for _, rt := range exportRTs {
		rts = append(rts, &v1.VrfBgpRouteTarget{Rt: rt, Direction: "both"})
	}
	resp, err := n.vrfs.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{VrfName: vrf, Rd: rd, Families: map[string]*v1.VrfBgpFamily{
			"mup_ipv4": {RouteTargets: rts},
		}}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfBgpBind %s: err=%v opErrs=%v", vrf, err, resp.Msg.GetErrors())
	}
}

func (n *mupBindNode) unbind(t *testing.T, vrf string) {
	t.Helper()
	resp, err := n.vrfs.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{vrf}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfBgpUnbind %s: err=%v opErrs=%v", vrf, err, resp.Msg.GetErrors())
	}
}

func lastDSD(t *testing.T, adv *fakeMUPController) bgp.MUPRoute {
	t.Helper()
	if len(adv.pushedDSD) == 0 {
		t.Fatal("no DSD pushed")
	}
	return adv.pushedDSD[len(adv.pushedDSD)-1]
}

func mupDSD(rd, addr string, rts ...string) *v1.BgpMupRoute {
	return &v1.BgpMupRoute{RouteType: "dsd", Rd: rd, Address: addr, Srv6Sid: "fd00:1:1:10::", RouteTargets: rts, NextHop: mupTestNH}
}

// A route created with an RD only, before its VRF is bound, is advertised
// again whenever the binding gives it other export route targets: on the
// bind, on an RT change and on the unbind. A route that names its own route
// targets, and a route of another RD, are left alone.
func TestMupServer_DerivedRTsFollowBinding(t *testing.T) {
	n := newMupBindNode(t)
	mupCreate(t, n.mup, mupDSD("65000:1", "192.0.2.10"))
	mupCreate(t, n.mup, mupDSD("65000:1", "192.0.2.11", "65000:99"))
	mupCreate(t, n.mup, mupDSD("65000:2", "192.0.2.12"))
	if got := lastDSD(t, n.adv); len(n.adv.pushedDSD) != 3 || len(got.RTs) != 0 {
		t.Fatalf("pushed before the bind: %v", n.adv.pushedDSD)
	}

	n.bind(t, "vrf-a", "65000:1", "100:6000")
	if got := lastDSD(t, n.adv); len(n.adv.pushedDSD) != 4 || got.Address != "192.0.2.10" || !slices.Equal(got.RTs, []string{"100:6000"}) {
		t.Fatalf("after the bind: pushed %v, want 192.0.2.10 again with [100:6000]", n.adv.pushedDSD)
	}
	list := mupListRoutes(t, n.mup)
	derived := map[string]*v1.BgpMupRoute{}
	for _, r := range list {
		derived[r.GetAddress()] = r
	}
	if r := derived["192.0.2.10"]; !r.GetRouteTargetsDerived() || !slices.Equal(r.GetRouteTargets(), []string{"100:6000"}) {
		t.Errorf("MupList 192.0.2.10 = %v, want derived [100:6000]", r)
	}
	if r := derived["192.0.2.11"]; r.GetRouteTargetsDerived() || !slices.Equal(r.GetRouteTargets(), []string{"65000:99"}) {
		t.Errorf("MupList 192.0.2.11 = %v, want its own [65000:99]", r)
	}

	// A bind that leaves the MUP export RTs as they were advertises nothing.
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	if len(n.adv.pushedDSD) != 4 {
		t.Fatalf("an unchanged bind pushed %v", n.adv.pushedDSD[4:])
	}

	n.bind(t, "vrf-a", "65000:1", "100:7000")
	if got := lastDSD(t, n.adv); len(n.adv.pushedDSD) != 5 || !slices.Equal(got.RTs, []string{"100:7000"}) {
		t.Fatalf("after the RT change: pushed %v", n.adv.pushedDSD)
	}

	n.unbind(t, "vrf-a")
	if got := lastDSD(t, n.adv); len(n.adv.pushedDSD) != 6 || got.Address != "192.0.2.10" || len(got.RTs) != 0 {
		t.Fatalf("after the unbind: pushed %v", n.adv.pushedDSD)
	}
}

// A second binding with the same RD makes the RD ambiguous, and its routes
// lose the route targets they took from the first; they come back when it
// goes.
func TestMupServer_DerivedRTsFollowAmbiguousRD(t *testing.T) {
	n := newMupBindNode(t)
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	mupCreate(t, n.mup, mupDSD("65000:1", "192.0.2.10"))
	n.bind(t, "vrf-b", "65000:1", "100:7000")
	if got := lastDSD(t, n.adv); len(n.adv.pushedDSD) != 2 || len(got.RTs) != 0 {
		t.Fatalf("after the second binding of the RD: pushed %v", n.adv.pushedDSD)
	}
	n.unbind(t, "vrf-b")
	if got := lastDSD(t, n.adv); len(n.adv.pushedDSD) != 3 || !slices.Equal(got.RTs, []string{"100:6000"}) {
		t.Fatalf("after its unbind: pushed %v", n.adv.pushedDSD)
	}
}

// What MupList returns can be sent back with MupUpdate: the route keeps
// following the binding instead of keeping the route targets of the moment.
func TestMupServer_ListedDerivedRTsKeepFollowing(t *testing.T) {
	n := newMupBindNode(t)
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	mupCreate(t, n.mup, mupDSD("65000:1", "192.0.2.10"))
	listed := mupListRoutes(t, n.mup)
	if resp, err := n.mup.MupUpdate(context.Background(), connect.NewRequest(&v1.MupUpdateRequest{Routes: listed})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupUpdate: err=%v opErrs=%v", err, resp.Msg.GetErrors())
	}
	n.bind(t, "vrf-a", "65000:1", "100:7000")
	if got := lastDSD(t, n.adv); !slices.Equal(got.RTs, []string{"100:7000"}) {
		t.Fatalf("after the RT change: pushed %v", n.adv.pushedDSD)
	}
}

// A record says where its route targets came from, and holds them only when
// they came with the request; a restart derives the others from the binding
// as it is then.
func TestMupServer_SavesWhereRTsCameFrom(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	n := newMupBindNode(t)
	n.mup.SetStore(res)
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	mupCreate(t, n.mup, mupDSD("65000:1", "192.0.2.10"), mupDSD("65000:1", "192.0.2.11", "65000:99"))
	byAddr := map[string]netresource.ManagedMupRoute{}
	for _, rec := range res.RuntimeMupRoutes() {
		byAddr[rec.Address] = rec
	}
	if rec := byAddr["192.0.2.10"]; rec.RouteTargetsFrom != "binding" || len(rec.RouteTargets) != 0 {
		t.Errorf("saved 192.0.2.10 = %+v, want from binding without route targets", rec)
	}
	if rec := byAddr["192.0.2.11"]; rec.RouteTargetsFrom != "request" || !slices.Equal(rec.RouteTargets, []string{"65000:99"}) {
		t.Errorf("saved 192.0.2.11 = %+v, want from request with [65000:99]", rec)
	}

	mgr2 := mupBindingMgrWithVRF(t, "vrf-a", "65000:1", map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:8000", Direction: vrfbgp.DirectionBoth}}},
	})
	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	adv2 := &fakeMUPController{}
	s2 := NewMupServer(adv2, mupTestNH, 0, mgr2, nil)
	s2.SetStore(res2)
	if err := s2.Restore(context.Background(), res2.RuntimeMupRoutes()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(adv2.pushedDSD) != 2 {
		t.Fatalf("restored %v, want both routes", adv2.pushedDSD)
	}
	for _, r := range adv2.pushedDSD {
		want := []string{"100:8000"}
		if r.Address == "192.0.2.11" {
			want = []string{"65000:99"}
		}
		if !slices.Equal(r.RTs, want) {
			t.Errorf("restored %s with %v, want %v", r.Address, r.RTs, want)
		}
	}
}

// A record of an earlier version holds the binding's route targets in the
// same field as the request's. Those equal to the binding's export route
// targets at the restore are taken as the binding's; others stay the route's
// own. The restore saves the records again with that decision.
func TestMupServer_RestoreAdoptsLegacyBindingRTs(t *testing.T) {
	n := newMupBindNode(t)
	n.bind(t, "vrf-a", "65000:1", "100:6000", "100:6001")
	store := &recordingMupStore{}
	n.mup.SetStore(store)
	if err := n.mup.Restore(context.Background(), []netresource.ManagedMupRoute{
		{RouteType: "dsd", RD: "65000:1", Address: "192.0.2.10", SRv6SID: "fd00:1:1:10::", RouteTargets: []string{"100:6001", "100:6000"}},
		{RouteType: "dsd", RD: "65000:1", Address: "192.0.2.11", SRv6SID: "fd00:1:1:11::", RouteTargets: []string{"100:6000"}},
	}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(store.saves) != 1 {
		t.Fatalf("saves = %v, want one", store.saves)
	}
	from := map[string]string{}
	for _, rec := range store.saves[0] {
		from[rec.Address] = rec.RouteTargetsFrom
	}
	if from["192.0.2.10"] != "binding" || from["192.0.2.11"] != "request" {
		t.Fatalf("saved route_targets_from = %v, want 192.0.2.10 binding, 192.0.2.11 request", from)
	}
	n.bind(t, "vrf-a", "65000:1", "100:7000")
	if got := lastDSD(t, n.adv); got.Address != "192.0.2.10" || !slices.Equal(got.RTs, []string{"100:7000"}) {
		t.Fatalf("after the RT change: pushed %v", n.adv.pushedDSD)
	}
}

// An unknown route_targets_from comes from a newer version; the record is
// not restored.
func TestMupServer_RestoreRefusesUnknownRTSource(t *testing.T) {
	s := NewMupServer(&fakeMUPController{}, mupTestNH, 0, nil, nil)
	err := s.Restore(context.Background(), []netresource.ManagedMupRoute{
		{RouteType: "dsd", RD: "65000:1", Address: "192.0.2.10", RouteTargetsFrom: "plugin"},
	})
	if err == nil || len(s.routes) != 0 || len(s.unrestored) != 1 {
		t.Fatalf("Restore = %v, routes %d, unrestored %d; want an error and the record kept unrestored", err, len(s.routes), len(s.unrestored))
	}
}

// BgpAdvertiseMup routes follow the binding the same way, also after a
// restore.
func TestBgpAdvertiseMup_DerivedRTsFollowBinding(t *testing.T) {
	ctx := context.Background()
	n := newMupBindNode(t)
	resp, err := n.bgp.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{
		mupDSD("65000:1", "192.0.2.10"), mupDSD("65000:1", "192.0.2.11", "65000:99"),
	}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseMup: err=%v opErrs=%v", err, resp.Msg.GetErrors())
	}
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	if got := lastDSD(t, n.badv); len(n.badv.pushedDSD) != 3 || got.Address != "192.0.2.10" || !slices.Equal(got.RTs, []string{"100:6000"}) {
		t.Fatalf("after the bind: pushed %v", n.badv.pushedDSD)
	}
	wd, err := n.bgp.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: []*v1.BgpMupRoute{mupDSD("65000:1", "192.0.2.10")}}))
	if err != nil || len(wd.Msg.Errors) != 0 {
		t.Fatalf("BgpWithdrawMup: err=%v opErrs=%v", err, wd.Msg.GetErrors())
	}
	n.bind(t, "vrf-a", "65000:1", "100:7000")
	if len(n.badv.pushedDSD) != 3 {
		t.Fatalf("a withdrawn route was advertised again: %v", n.badv.pushedDSD[3:])
	}

	bgp2 := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, &fakeMUPController{}, n.mgr, nil)
	badv2 := bgp2.mup.(*fakeMUPController)
	if err := bgp2.Restore(ctx, &netresource.ManagedBgpRoutes{Mup: []netresource.ManagedMupRoute{
		{RouteType: "dsd", RD: "65000:1", Address: "192.0.2.10", SRv6SID: "fd00:1:1:10::", NextHop: mupTestNH, RouteTargetsFrom: "binding"},
	}}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	n.vrfs.SetMupRouteTargetFollowers(bgp2)
	n.bind(t, "vrf-a", "65000:1", "100:8000")
	if got := lastDSD(t, badv2); len(badv2.pushedDSD) != 2 || !slices.Equal(got.RTs, []string{"100:8000"}) {
		t.Fatalf("restored route after the RT change: pushed %v", badv2.pushedDSD)
	}
}

// MupCreate reads the binding's route targets under the route mutex, so a
// binding change that lands while the create waits for it is the one the
// route is advertised with. Read before the mutex, the route would keep the
// earlier route targets: the change found no route to follow it.
func TestMupServer_CreateReadsBindingUnderOpMutex(t *testing.T) {
	n := newMupBindNode(t)
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	n.mup.opMu.Lock()
	done := make(chan *v1.MupCreateResponse)
	go func() {
		resp, _ := n.mup.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{Routes: []*v1.BgpMupRoute{mupDSD("65000:1", "192.0.2.10")}}))
		done <- resp.Msg
	}()
	time.Sleep(50 * time.Millisecond) // let the create reach the mutex
	if err := n.mgr.Bind(vrfbgp.Binding{VRFName: "vrf-a", RD: "65000:1", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:7000", Direction: vrfbgp.DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	n.mup.opMu.Unlock()
	if msg := <-done; len(msg.GetErrors()) != 0 {
		t.Fatalf("MupCreate: %v", msg.GetErrors())
	}
	if got := lastDSD(t, n.adv); !slices.Equal(got.RTs, []string{"100:7000"}) {
		t.Fatalf("pushed %v, want [100:7000]", n.adv.pushedDSD)
	}
}

// toggledBgpRouteStore fails its saves while fail is set.
type toggledBgpRouteStore struct {
	fail bool
}

func (s *toggledBgpRouteStore) SaveRuntimeBgpRoutes(*netresource.ManagedBgpRoutes) error {
	if s.fail {
		return errors.New("disk full")
	}
	return nil
}

// A BgpAdvertiseMup update whose save fails pushes the previous route back,
// with the route targets its binding gives it now; the routes that follow
// the binding have to know them, or a later binding change back to the
// earlier route targets would be taken for no change.
func TestBgpAdvertiseMup_RollbackRecordsPushedRTs(t *testing.T) {
	ctx := context.Background()
	n := newMupBindNode(t)
	store := &toggledBgpRouteStore{}
	n.bgp.SetStore(store)
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	advertise := func() {
		_, _ = n.bgp.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{mupDSD("65000:1", "192.0.2.10")}}))
	}
	advertise()
	n.badv.err = errors.New("push refused")
	n.bind(t, "vrf-a", "65000:1", "100:7000") // the follow fails; the route keeps [100:6000]
	n.badv.err = nil
	store.fail = true
	advertise() // pushed with [100:7000], the save fails, the rollback pushes [100:7000] again
	store.fail = false
	if got := lastDSD(t, n.badv); !slices.Equal(got.RTs, []string{"100:7000"}) {
		t.Fatalf("after the rollback: pushed %v", n.badv.pushedDSD)
	}
	n.bind(t, "vrf-a", "65000:1", "100:6000")
	if got := lastDSD(t, n.badv); !slices.Equal(got.RTs, []string{"100:6000"}) {
		t.Fatalf("after the binding went back to [100:6000]: pushed %v", n.badv.pushedDSD)
	}
}

func TestMupExportRDsChanged(t *testing.T) {
	mup := func(rd string, rts ...string) vrfbgp.Binding {
		policy := vrfbgp.FamilyPolicy{}
		for _, rt := range rts {
			policy.RouteTargets = append(policy.RouteTargets, vrfbgp.RouteTarget{RT: rt, Direction: vrfbgp.DirectionExport})
		}
		return vrfbgp.Binding{VRFName: "a", RD: rd, Families: map[bgp.Family]vrfbgp.FamilyPolicy{bgp.FamilyMUPIPv6: policy}}
	}
	for _, tc := range []struct {
		name          string
		existed       bool
		prev, updated vrfbgp.Binding
		want          []string
	}{
		{"new binding", false, vrfbgp.Binding{}, mup("65000:1"), []string{"65000:1"}},
		{"RD moves", true, mup("65000:1", "1:1"), mup("65000:2", "1:1"), []string{"65000:1", "65000:2"}},
		{"export RT changes", true, mup("65000:1", "1:1"), mup("65000:1", "1:2"), []string{"65000:1"}},
		{"unchanged", true, mup("65000:1", "1:1"), mup("65000:1", "1:1"), nil},
	} {
		if got := mupExportRDsChanged(tc.existed, tc.prev, tc.updated); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
