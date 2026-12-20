package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// Adding and removing a route target finds the entry whatever spelling the
// request uses.
func TestRouteTargetEdits_DottedFourOctetAS(t *testing.T) {
	mgr := vrfbgp.NewManager()
	s := NewVrfBgpServer(mgr, nil, nil, nil, nil, nil)
	if err := mgr.Bind(vrfbgp.Binding{VRFName: "a", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "70000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatal(err)
	}
	rts := func() []vrfbgp.RouteTarget {
		b, _ := mgr.Get("a")
		return b.Families[bgp.FamilyVPNv4].RouteTargets
	}
	if _, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "a", Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "1.4464:100", Direction: "export"},
	})); err != nil {
		t.Fatal(err)
	}
	if got := rts(); len(got) != 1 || got[0] != (vrfbgp.RouteTarget{RT: "70000:100", Direction: vrfbgp.DirectionBoth}) {
		t.Fatalf("after the add: %+v", got)
	}
	// A typo is not a spelling of the entry.
	if _, err := s.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "a", Family: "vpnv4", Rt: "70000:0100",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("removing 70000:0100 = %v, want InvalidArgument", err)
	}
	if got := rts(); len(got) != 1 {
		t.Fatalf("removing 70000:0100 left %+v", got)
	}
	if _, err := s.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "a", Family: "vpnv4", Rt: "1.4464:100",
	})); err != nil {
		t.Fatal(err)
	}
	if got := rts(); len(got) != 0 {
		t.Fatalf("after the remove: %+v", got)
	}
	// Within one batch the entry an earlier op added is found too, before the
	// binding is stored.
	op := func(kind v1.RouteTargetOp_Kind, rt string) *v1.RouteTargetOp {
		return &v1.RouteTargetOp{Kind: kind, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: rt}}
	}
	if _, err := s.BatchModifyRouteTargets(context.Background(), connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
		VrfName: "a", Ops: []*v1.RouteTargetOp{
			op(v1.RouteTargetOp_KIND_ADD, "1.4464:200"), op(v1.RouteTargetOp_KIND_REMOVE, "70000:200"),
		},
	})); err != nil {
		t.Fatal(err)
	}
	if got := rts(); len(got) != 0 {
		t.Fatalf("after the batch: %+v", got)
	}
}

// A malformed route target an earlier version saved can still be removed.
func TestRemoveRouteTarget_SavedMalformed(t *testing.T) {
	mgr := vrfbgp.NewManager()
	s := NewVrfBgpServer(mgr, nil, nil, nil, nil, nil)
	if err := mgr.Restore([]vrfbgp.Binding{{VRFName: "a", ImportRTs: []string{"65000:01"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "a", Family: "vpnv4", Rt: "65000:01",
	})); err != nil {
		t.Fatal(err)
	}
	if b, _ := mgr.Get("a"); len(b.Families[bgp.FamilyVPNv4].RouteTargets) != 0 {
		t.Errorf("still there: %+v", b.Families)
	}
}

// A MUP route is one route whatever spelling of its RD a request uses.
func TestMupServer_RDSpellings(t *testing.T) {
	s := NewMupServer(&fakeMUPController{}, mupTestNH, 0, nil, nil)
	r := &v1.BgpMupRoute{RouteType: "t2st", Rd: "1.4464:1", RouteTargets: []string{"1.4464:100"}, Endpoint: "2001:db8::9", Teid: 200, TeidLen: 24}
	mupCreate(t, s, r)
	if got := mupListRoutes(t, s); len(got) != 1 || got[0].Rd != "70000:1" || len(got[0].RouteTargets) != 1 || got[0].RouteTargets[0] != "70000:100" {
		t.Fatalf("listed %v, want one route with RD 70000:1 and RT 70000:100", got)
	}
	del := &v1.BgpMupRoute{RouteType: "t2st", Rd: "70000:1", Endpoint: "2001:db8::9", Teid: 200, TeidLen: 24}
	if _, err := s.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{del}})); err != nil {
		t.Fatal(err)
	}
	if got := mupListRoutes(t, s); len(got) != 0 {
		t.Errorf("the deleted route is still listed: %v", got)
	}
}
