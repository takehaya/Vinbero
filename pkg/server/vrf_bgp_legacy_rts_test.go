package server

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// Families win over import_rts / export_rts, so a request whose lists say
// something else is refused instead of losing them. A binding as VrfBgpList
// returns it carries both forms and is accepted, also after its families
// were edited.
func TestBindingLegacyListsMustAgreeWithFamilies(t *testing.T) {
	fam := func(rt, dir string) *v1.VrfBgpFamily {
		return &v1.VrfBgpFamily{RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: rt, Direction: dir}}}
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		edit    func(*v1.VrfBgpBinding)
		refused bool
	}{
		{name: "as read", edit: func(*v1.VrfBgpBinding) {}},
		{name: "families edited", edit: func(b *v1.VrfBgpBinding) { b.Families["vpnv4"] = fam("65000:9", "import") }},
		{name: "families only", edit: func(b *v1.VrfBgpBinding) { b.ImportRts, b.ExportRts = nil, nil }},
		{name: "lists in another order", edit: func(b *v1.VrfBgpBinding) {
			b.ImportRts = []string{"65000:2", "65000:1"}
		}},
		{name: "import list edited", edit: func(b *v1.VrfBgpBinding) { b.ImportRts = []string{"65000:5"} }, refused: true},
		{name: "export list edited", edit: func(b *v1.VrfBgpBinding) { b.ExportRts = nil }, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
				"vpnv4": fam("65000:1", "both"), "evpn": fam("65000:2", "import"),
			})
			read := func() *v1.VrfBgpBinding {
				resp, err := s.VrfBgpList(ctx, connect.NewRequest(&v1.VrfBgpListRequest{}))
				if err != nil || len(resp.Msg.GetBindings()) != 1 {
					t.Fatalf("VrfBgpList: %v, %v", resp, err)
				}
				return resp.Msg.GetBindings()[0]
			}
			edited := read()
			tc.edit(edited)

			_, updateErr := s.UpdateBinding(ctx, connect.NewRequest(&v1.UpdateBindingRequest{Binding: edited}))
			if !tc.refused {
				if updateErr != nil {
					t.Fatalf("UpdateBinding: %v", updateErr)
				}
				if got := read().GetFamilies()["vpnv4"].String(); got != edited.GetFamilies()["vpnv4"].String() {
					t.Errorf("stored vpnv4 = %s, want %s", got, edited.GetFamilies()["vpnv4"])
				}
				return
			}
			if connect.CodeOf(updateErr) != connect.CodeInvalidArgument || !strings.Contains(updateErr.Error(), "disagree") {
				t.Errorf("UpdateBinding: %v, want InvalidArgument naming the disagreement", updateErr)
			}
			bound, err := s.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{edited}}))
			if err != nil || len(bound.Msg.GetErrors()) != 1 || !strings.Contains(bound.Msg.GetErrors()[0].GetReason(), "disagree") {
				t.Errorf("VrfBgpBind: %v, %v, want the binding refused", bound, err)
			}
			if got := read(); got.GetImportRts()[0] != "65000:1" || len(got.GetExportRts()) != 1 {
				t.Errorf("a refused request changed the binding: %v", got)
			}
		})
	}
}

// A new binding may carry both forms when they say the same.
func TestBindAcceptsAgreeingLegacyLists(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{{
		VrfName: "new", ImportRts: []string{"65000:2", "65000:1"}, ExportRts: []string{"65000:1"},
		Families: map[string]*v1.VrfBgpFamily{"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:1"}, {Rt: "65000:2", Direction: "import"}}}},
	}}}))
	if err != nil || len(resp.Msg.GetErrors()) != 0 || len(resp.Msg.GetBound()) != 1 {
		t.Fatalf("VrfBgpBind: %v, %v, want the binding accepted", resp, err)
	}
}

// A refused bind of a VRF that has no binding yet creates neither the binding
// nor the VRF object.
func TestBindRefusedForLegacyListsCreatesNothing(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{{
		VrfName: "new", ImportRts: []string{"65000:5"},
		Families: map[string]*v1.VrfBgpFamily{"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100"}}}},
	}}}))
	if err != nil || len(resp.Msg.GetErrors()) != 1 {
		t.Fatalf("VrfBgpBind: %v, %v, want one refusal", resp, err)
	}
	if _, ok := s.mgr.Get("new"); ok {
		t.Error("the refused binding is stored")
	}
	if _, ok := s.mgr.VRF().Get("new"); ok {
		t.Error("the refused bind created the VRF")
	}
}
