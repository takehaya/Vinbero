package server

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// evpnBindRequest binds vrfName with an EVPN export RT and loc as its
// default locator.
func evpnBindRequest(vrfName, rt, loc string) *connect.Request[v1.VrfBgpBindRequest] {
	return connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: vrfName, Rd: "65100:100", DefaultLocator: loc,
			Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: rt, Direction: "both"}}},
			},
		}},
	})
}

// A bridge domain whose EVPN auto-advertise could not be enabled (its
// locator was registered afterwards) is enabled by binding the same binding
// again: the exporter, not the binding diff, decides what changed.
func TestVrfBgpBindAgainEnablesEVPNAfterAFailedEnable(t *testing.T) {
	locatorMissing := true
	hook := &fakeEvpnBridge{refuse: func(b vrfbgp.Binding) error {
		if locatorMissing {
			return fmt.Errorf("unknown locator %q", b.DefaultLocator)
		}
		return nil
	}}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	s := NewVrfBgpServer(mgr, nil, newEvpnCoordForTest(hook, mgr), nil, nil, nil)
	_, _ = s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOC1"))
	if hook.enabled[100] {
		t.Fatal("the failing enable enabled the bridge domain")
	}
	locatorMissing = false
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOC1"))
	if err != nil || len(resp.Msg.GetErrors()) != 0 {
		t.Fatalf("VrfBgpBind: %v %v", err, resp.Msg.GetErrors())
	}
	if !hook.enabled[100] || hook.enableCnt != 1 {
		t.Errorf("binding again did not enable the bridge domain: enabled %v, %d enables", hook.enabled, hook.enableCnt)
	}
}

// refuseLocator makes the fake exporter refuse a binding naming loc, as the
// exporter refuses an unknown locator.
func refuseLocator(loc string) func(vrfbgp.Binding) error {
	return func(b vrfbgp.Binding) error {
		if b.DefaultLocator == loc {
			return fmt.Errorf("vrf %q: unknown locator %q", b.VRFName, loc)
		}
		return nil
	}
}

// A bind whose EVPN auto-advertise the exporter refuses (here a mistyped
// default_locator with a new export RT) is refused: the binding and what is
// advertised stay as they were, instead of the list showing the new RT while
// RT2 and RT3 keep going out with the old one.
func TestVrfBgpBindRefusesAnEVPNChangeTheExporterRefuses(t *testing.T) {
	hook := &fakeEvpnBridge{refuse: refuseLocator("LOCX")}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	s := NewVrfBgpServer(mgr, nil, newEvpnCoordForTest(hook, mgr), nil, nil, nil)
	if resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOC1")); err != nil || len(resp.Msg.GetErrors()) != 0 {
		t.Fatalf("VrfBgpBind: %v %v", err, resp.Msg.GetErrors())
	}
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:200", "LOCX"))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.GetErrors()) != 1 || len(resp.Msg.GetBound()) != 0 {
		t.Fatalf("bind with a locator the exporter refuses: bound %v errors %v, want one error",
			resp.Msg.GetBound(), resp.Msg.GetErrors())
	}
	b, ok := mgr.Get("evi")
	if !ok || !slices.Equal(b.ExportRTsForFamily(bgp.FamilyEVPN), []string{"65000:100"}) || b.DefaultLocator != "LOC1" {
		t.Errorf("binding after the refused bind = %+v, want the earlier one", b)
	}
	if got := hook.bindings[100]; got.DefaultLocator != "LOC1" ||
		!slices.Equal(got.ExportRTsForFamily(bgp.FamilyEVPN), []string{"65000:100"}) || !hook.enabled[100] {
		t.Errorf("exporter holds %+v (enabled %v), want the earlier binding", got, hook.enabled[100])
	}
}

// A first bind the exporter refuses binds nothing and leaves the bridge
// domain without auto-advertise.
func TestVrfBgpBindRefusesANewEVPNBindingTheExporterRefuses(t *testing.T) {
	hook := &fakeEvpnBridge{refuse: refuseLocator("LOCX")}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	s := NewVrfBgpServer(mgr, nil, newEvpnCoordForTest(hook, mgr), nil, nil, nil)
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOCX"))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.GetErrors()) != 1 {
		t.Fatalf("errors %v, want the exporter's refusal", resp.Msg.GetErrors())
	}
	if _, ok := mgr.Get("evi"); ok {
		t.Error("the refused binding was stored")
	}
	if hook.enabled[100] {
		t.Error("the refused binding enabled the bridge domain")
	}
}

// A binding of a VRF without a bridge facet enables nothing, so the
// exporter has nothing to refuse: the bind succeeds, and the facet's attach
// enables it later.
func TestVrfBgpBindWithoutAFacetDoesNotReachTheExporter(t *testing.T) {
	hook := &fakeEvpnBridge{refuse: refuseLocator("LOCX")}
	mgr := newEvpnTestMgr(t, nil)
	s := NewVrfBgpServer(mgr, nil, newEvpnCoordForTest(hook, mgr), nil, nil, nil)
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOCX"))
	if err != nil || len(resp.Msg.GetErrors()) != 0 {
		t.Fatalf("VrfBgpBind: %v %v", err, resp.Msg.GetErrors())
	}
	if hook.applyCnt != 0 {
		t.Errorf("ApplyBD called %d times for a VRF without a bridge facet", hook.applyCnt)
	}
}
