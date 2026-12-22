package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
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
	// The same typo under a family the binding does not declare.
	if _, err := s.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "a", Family: "vpnv6", Rt: "70000:65536",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("removing 70000:65536 = %v, want InvalidArgument", err)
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

// Every RPC that takes a whole binding checks its RD and its legacy
// route-target lists, as it checks the route targets of its families.
func TestBindAndUpdate_RefuseUnencodableRDAndRouteTargets(t *testing.T) {
	mgr := vrfbgp.NewManager()
	s := NewVrfBgpServer(mgr, nil, nil, nil, nil, nil)
	if err := mgr.Bind(vrfbgp.Binding{VRFName: "a", RD: "65000:1"}); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*v1.VrfBgpBinding{
		"rd":         {VrfName: "a", Rd: "70000:65536"},
		"import_rts": {VrfName: "a", ImportRts: []string{"65000:01"}},
		"export_rts": {VrfName: "a", ExportRts: []string{"2001:db8::1:100"}},
	} {
		resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{b}}))
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.Msg.GetErrors()) != 1 {
			t.Errorf("%s: bind errors = %v, want one", name, resp.Msg.GetErrors())
		}
		if _, err := s.UpdateBinding(context.Background(), connect.NewRequest(&v1.UpdateBindingRequest{Binding: b})); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: update = %v, want InvalidArgument", name, err)
		}
	}
	if got, _ := mgr.Get("a"); got.RD != "65000:1" || len(got.ImportRTs)+len(got.ExportRTs) != 0 {
		t.Errorf("a refused request changed the binding: %+v", got)
	}
}

// The RT4 of an Ethernet Segment goes out under its RD, so one that cannot be
// encoded is refused before the segment is created and saved.
func TestEsCreate_RefusesUnencodableRD(t *testing.T) {
	m := memEsiMap{}
	hook := &recordingES{}
	s := NewEthernetSegmentServer(nil, nil, hook, zap.NewNop())
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{
		Esi: "00:01:02:03:04:05:06:07:08:09", LocalAttached: true, LocalPeSrcAddr: "fc00:1::1",
		RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE, Rd: "70000:65536",
	}}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, "70000:65536") || len(m) != 0 || hook.enabled != 0 {
		t.Fatalf("errors=%v map=%d enabled=%d", resp.Msg.Errors, len(m), hook.enabled)
	}
}
