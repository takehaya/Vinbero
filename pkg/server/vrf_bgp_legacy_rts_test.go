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

// Equivalent 4-octet AS spellings (1.10:42 and 65546:42) agree between
// families and legacy lists, while distinct wire encodings (0.65000:100 vs
// 65000:100) disagree. Sending a dotted-AS RT under families (the payload
// `vrf-bgp update --import-rts 1.10:42` produces) canonicalizes and merges
// with the stored export direction.
func TestBindingLegacyListsAndUpdate_DottedFourOctetAS(t *testing.T) {
	ctx := context.Background()
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
		"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65546:42", Direction: "both"}}},
	})

	// Bind with dotted-AS legacy list matching decimal families.
	bindResp, err := s.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{{
		VrfName:   "dotted-agree",
		ImportRts: []string{"1.10:42"},
		ExportRts: []string{"65546:42"},
		Families: map[string]*v1.VrfBgpFamily{
			"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{
				{Rt: "65546:42", Direction: "import"},
				{Rt: "1.10:42", Direction: "export"},
			}},
		},
	}}}))
	if err != nil || len(bindResp.Msg.GetErrors()) != 0 || len(bindResp.Msg.GetBound()) != 1 {
		t.Fatalf("bind with equivalent spellings: resp=%v err=%v", bindResp, err)
	}

	// Bind where legacy list uses 4-octet AS 0.65000:100 while families uses
	// 2-octet AS 65000:100 (different wire values) must be refused.
	diffResp, err := s.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{{
		VrfName:   "wire-diff",
		ImportRts: []string{"0.65000:100"},
		Families: map[string]*v1.VrfBgpFamily{
			"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "import"}}},
		},
	}}}))
	if err != nil || len(diffResp.Msg.GetErrors()) != 1 || !strings.Contains(diffResp.Msg.GetErrors()[0].GetReason(), "disagree") {
		t.Fatalf("bind with distinct wire types: resp=%v err=%v, want disagreement refusal", diffResp, err)
	}

	// UpdateBinding with families carrying stored export + dotted import merges
	// into one canonical "65546:42" with direction "both".
	updResp, err := s.UpdateBinding(ctx, connect.NewRequest(&v1.UpdateBindingRequest{Binding: &v1.VrfBgpBinding{
		VrfName: "vrf1",
		Families: map[string]*v1.VrfBgpFamily{
			"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{
				{Rt: "65546:42", Direction: "export"},
				{Rt: "1.10:42", Direction: "import"},
			}},
			"vpnv6": {RouteTargets: []*v1.VrfBgpRouteTarget{
				{Rt: "1.10:42", Direction: "import"},
			}},
		},
	}}))
	if err != nil {
		t.Fatalf("UpdateBinding with dotted-AS RT: %v", err)
	}
	v4 := updResp.Msg.GetBinding().GetFamilies()["vpnv4"].GetRouteTargets()
	if len(v4) != 1 || v4[0].GetRt() != "65546:42" || v4[0].GetDirection() != "both" {
		t.Errorf("vpnv4 RTs = %v, want single 65546:42(both)", v4)
	}
	v6 := updResp.Msg.GetBinding().GetFamilies()["vpnv6"].GetRouteTargets()
	if len(v6) != 1 || v6[0].GetRt() != "65546:42" || v6[0].GetDirection() != "import" {
		t.Errorf("vpnv6 RTs = %v, want single 65546:42(import)", v6)
	}
}
