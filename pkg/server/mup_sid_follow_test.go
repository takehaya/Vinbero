package server

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
)

var mupISDFromGTP4E = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}

// add installs sf as SidFunctionCreate would encode it.
func (f *fakeSidFunctions) add(t *testing.T, sf *v1.SidFunction) {
	t.Helper()
	g := newFakeSidFunctions(t, sf)
	for p, e := range g.entries {
		if e.AuxIndex != 0 {
			e.AuxIndex = uint16(len(f.aux) + 1)
			f.aux[uint32(e.AuxIndex)] = g.aux[1]
		}
		f.entries[p] = e
	}
}

func followPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s))
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// The default restart: the SID functions are not pinned, so the restored ISD
// goes out with the locator layout. Creating the End.M.GTP4.E again re-derives
// the ISD whose SID it covers and re-advertises it with the function's layout;
// the DSD on a SID it does not cover is not touched, and a change that covers
// no route's SID re-advertises nothing. Deleting the function brings the
// locator layout back.
func TestMupServer_SidFunctionChangeRederivesCoveredISDs(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	before, _, _ := mupLayoutServer(t, newFakeSidFunctions(t, gtp4eSidFunction("fd00:a:0:100::/56", 7)))
	before.SetStore(res)
	mupCreate(t, before,
		mupISD("172.16.0.0/24", "fd00:a:0:100::"),
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65100:12", Address: "10.0.0.2", Srv6Sid: "fd00:a:0:200::"},
	)

	sids := newFakeSidFunctions(t) // after the restart, no SID function
	s, adv, logs := mupLayoutServer(t, sids)
	s.SetStore(res)
	if err := s.Restore(ctx, res.RuntimeMupRoutes()); err != nil {
		t.Fatal(err)
	}
	if len(adv.pushedISD) != 1 || adv.pushedISD[0].SIDStructure != mupGWLocatorLayout {
		t.Fatalf("restored ISD pushes = %+v, want one with the locator layout", adv.pushedISD)
	}

	s.FollowSidFunctions(ctx, followPrefixes("fd00:b::/48"))
	if len(adv.pushedISD) != 1 || len(adv.pushedDSD) != 1 {
		t.Fatalf("a change covering no SID pushed isd=%d dsd=%d, want the restore's alone", len(adv.pushedISD), len(adv.pushedDSD))
	}

	sids.add(t, gtp4eSidFunction("fd00:a:0:100::/56", 7))
	s.FollowSidFunctions(ctx, followPrefixes("fd00:a:0:100::/56"))
	if len(adv.pushedISD) != 2 || adv.pushedISD[1].SIDStructure != mupISDFromGTP4E {
		t.Fatalf("ISD pushes = %+v, want a second one with %+v", adv.pushedISD, mupISDFromGTP4E)
	}
	if len(adv.pushedDSD) != 1 {
		t.Errorf("DSD pushes = %d, want the restore's alone", len(adv.pushedDSD))
	}
	if r := mupListRoutes(t, s); len(r) != 2 {
		t.Fatalf("MupList = %v", r)
	}

	s.FollowSidFunctions(ctx, followPrefixes("fd00:a:0:100::/56"))
	if len(adv.pushedISD) != 2 {
		t.Errorf("an unchanged function re-advertised the ISD: %d pushes", len(adv.pushedISD))
	}

	delete(sids.entries, netip.MustParsePrefix("fd00:a:0:100::/56"))
	warned := logs.FilterMessageSnippet("falls back").Len()
	s.FollowSidFunctions(ctx, followPrefixes("fd00:a:0:100::/56"))
	if len(adv.pushedISD) != 3 || adv.pushedISD[2].SIDStructure != mupGWLocatorLayout {
		t.Errorf("ISD pushes = %+v, want a third one with the locator layout", adv.pushedISD)
	}
	if got := logs.FilterMessageSnippet("falls back").Len() - warned; got != 1 {
		t.Errorf("fallback warnings for the re-advertised ISD = %d, want 1", got)
	}
}

// A DSD follows its SID function too: creating an End.DT46 over its SID
// re-advertises it with End.DT46.
func TestMupServer_SidFunctionChangeRederivesCoveredDSDs(t *testing.T) {
	sids := newFakeSidFunctions(t)
	s, adv, _ := mupLayoutServer(t, sids)
	mupCreate(t, s, &v1.BgpMupRoute{RouteType: "dsd", Rd: "65100:12", Address: "10.0.0.2", Srv6Sid: "fd00:a:0:200::"})
	sids.entries[netip.MustParsePrefix("fd00:a:0:200::/64")] = dtEntry(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46)
	s.FollowSidFunctions(context.Background(), followPrefixes("fd00:a:0:200::/64"))
	if len(adv.pushedDSD) != 2 || adv.pushedDSD[1].EndpointBehavior != bgp.BehaviorEndDT46 {
		t.Fatalf("DSD pushes = %+v, want a second one with End.DT46", adv.pushedDSD)
	}
}

// BgpAdvertiseMup routes follow the SID functions the same way, and a
// withdrawn route is not advertised again.
func TestBgpAdvertiseMup_SidFunctionChangeRederivesCoveredISDs(t *testing.T) {
	ctx := context.Background()
	adv := &fakeMUPController{}
	sids := newFakeSidFunctions(t)
	s := NewBgpRouteServer(nil, nil, nil, adv, nil, mupGWLocator(t))
	s.SetSidFunctionReader(sids, zap.NewNop())
	isd := mupISD("172.16.0.0/24", "fd00:a:0:100::")
	isd.NextHop = mupTestNH
	other := mupISD("172.16.1.0/24", "fd00:a:0:300::")
	other.NextHop = mupTestNH
	resp, err := s.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{isd, other}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseMup: %v %v", err, resp.Msg.GetErrors())
	}

	sids.add(t, gtp4eSidFunction("fd00:a:0:100::/56", 7))
	s.FollowSidFunctions(ctx, followPrefixes("fd00:a:0:100::/56"))
	if len(adv.pushedISD) != 3 || adv.pushedISD[2].Prefix != "172.16.0.0/24" || adv.pushedISD[2].SIDStructure != mupISDFromGTP4E {
		t.Fatalf("ISD pushes = %+v, want a third for 172.16.0.0/24 with %+v", adv.pushedISD, mupISDFromGTP4E)
	}

	wd, err := s.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: []*v1.BgpMupRoute{isd}}))
	if err != nil || len(wd.Msg.Errors) != 0 {
		t.Fatalf("BgpWithdrawMup: %v %v", err, wd.Msg.GetErrors())
	}
	if _, ok := s.mupSIDs.sidOf[mupKeyFor(adv.pushedISD[2])]; ok {
		t.Error("the withdrawn ISD is still in the SID index")
	}
	delete(sids.entries, netip.MustParsePrefix("fd00:a:0:100::/56"))
	s.FollowSidFunctions(ctx, followPrefixes("::/0"))
	if len(adv.pushedISD) != 3 {
		t.Errorf("ISD pushes = %+v, want none after the withdrawal", adv.pushedISD)
	}
}

// Against the real maps: SidFunctionCreate and SidFunctionDelete hand the
// prefixes they changed to the MUP servers, which re-advertise the ISD whose
// SID the End.M.GTP4.E covers. Needs privileges.
func TestSidFunctionServer_ChangeReadvertisesMupISD(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s, adv, _ := mupLayoutServer(t, m)
	sf := NewSidFunctionServer(m, nil, nil, zap.NewNop())
	sf.SetSidFunctionFollowers(s)
	mupCreate(t, s, mupISD("172.16.0.0/24", "fd00:a:0:100::"))
	if len(adv.pushedISD) != 1 || adv.pushedISD[0].SIDStructure != mupGWLocatorLayout {
		t.Fatalf("ISD pushes = %+v, want one with the locator layout", adv.pushedISD)
	}

	const prefix = "fd00:a:0:100::/56"
	t.Cleanup(func() { _ = sf.deleteOneSidFunction(prefix) })
	created, err := sf.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{
		SidFunctions: []*v1.SidFunction{gtp4eSidFunction(prefix, 7)},
	}))
	if err != nil || len(created.Msg.Errors) != 0 {
		t.Fatalf("SidFunctionCreate: %v %v", err, created.Msg.GetErrors())
	}
	if len(adv.pushedISD) != 2 || adv.pushedISD[1].SIDStructure != mupISDFromGTP4E {
		t.Fatalf("ISD pushes after the create = %+v, want a second one with %+v", adv.pushedISD, mupISDFromGTP4E)
	}

	deleted, err := sf.SidFunctionDelete(ctx, connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{prefix}}))
	if err != nil || len(deleted.Msg.Errors) != 0 {
		t.Fatalf("SidFunctionDelete: %v %v", err, deleted.Msg.GetErrors())
	}
	if len(adv.pushedISD) != 3 || adv.pushedISD[2].SIDStructure != mupGWLocatorLayout {
		t.Fatalf("ISD pushes after the delete = %+v, want a third one with the locator layout", adv.pushedISD)
	}

	if _, err := sf.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{
		SidFunctions: []*v1.SidFunction{gtp4eSidFunction(prefix, 7)},
	})); err != nil {
		t.Fatalf("SidFunctionCreate: %v", err)
	}
	if _, err := sf.SidFunctionFlush(ctx, connect.NewRequest(&v1.SidFunctionFlushRequest{})); err != nil {
		t.Fatalf("SidFunctionFlush: %v", err)
	}
	if len(adv.pushedISD) != 5 || adv.pushedISD[4].SIDStructure != mupGWLocatorLayout {
		t.Fatalf("ISD pushes after the flush = %+v, want a fifth one with the locator layout", adv.pushedISD)
	}
}

// A DSD's SID Structure comes from the locator of its SID: adding the locator
// after the route re-advertises the route with the locator's layout, and
// deleting it re-advertises it without one. Needs privileges.
func TestSidFunctionServer_LocatorChangeReadvertisesMupDSD(t *testing.T) {
	m := headendRPCMapOps(t)
	locs := locator.NewManager()
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, locs)
	s.SetSidFunctionReader(m, zap.NewNop())
	sf := NewSidFunctionServer(m, nil, locs, zap.NewNop())
	sf.SetSidFunctionFollowers(s)
	mupCreate(t, s, &v1.BgpMupRoute{RouteType: "dsd", Rd: "65100:12", Address: "10.0.0.2", Srv6Sid: "fd00:a:0:200::"})
	if len(adv.pushedDSD) != 1 || !adv.pushedDSD[0].SIDStructure.IsZero() {
		t.Fatalf("DSD pushes = %+v, want one without a structure", adv.pushedDSD)
	}
	if err := sf.AddLocatorAndClaim(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:a::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic,
	}); err != nil {
		t.Fatalf("AddLocatorAndClaim: %v", err)
	}
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	if len(adv.pushedDSD) != 2 || adv.pushedDSD[1].SIDStructure != want {
		t.Fatalf("DSD pushes after the locator = %+v, want a second one with %+v", adv.pushedDSD, want)
	}
	if err := sf.DeleteLocatorGuarded("LOC1", false); err != nil {
		t.Fatalf("DeleteLocatorGuarded: %v", err)
	}
	if len(adv.pushedDSD) != 3 || !adv.pushedDSD[2].SIDStructure.IsZero() {
		t.Fatalf("DSD pushes after the delete = %+v, want a third one without a structure", adv.pushedDSD)
	}
}
