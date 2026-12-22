package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// evpnBindRequest binds vrfName with an EVPN export RT, loc as its default
// locator, and a redistribute set, so the L3VPN exporter takes it too.
func evpnBindRequest(vrfName, rt, loc string) *connect.Request[v1.VrfBgpBindRequest] {
	return connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: vrfName, Rd: "65100:100", DefaultLocator: loc, Redistribute: []string{"connected"},
			Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: rt, Direction: "both"}}},
			},
		}},
	})
}

// A binding restored at boot without EVPN auto-advertise (its locator was
// registered afterwards) is stored and unchanged when the same binding is
// bound again, which enables it: the exporter, not the binding diff, decides
// what changed.
func TestVrfBgpBindAgainEnablesEVPNAfterAFailedEnable(t *testing.T) {
	hook := &fakeEvpnBridge{refuse: refuseLocator("LOC1")}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	coord := newEvpnCoordForTest(hook, mgr)
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil, nil)
	req := evpnBindRequest("evi", "65000:100", "LOC1")
	restored, err := protoToBinding(req.Msg.GetBindings()[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Bind(restored); err != nil {
		t.Fatal(err)
	}
	coord.EnableOrWarn(restored)
	if hook.enabled[100] {
		t.Fatal("the failing enable enabled the bridge domain")
	}
	hook.refuse = nil
	resp, err := s.VrfBgpBind(context.Background(), req)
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

// newEvpnPersistServer is a server over an L3VPN exporter, an EVPN exporter
// and a state file, whose VRF "evi" has a bridge and is bound with the EVPN
// route target 65000:100.
func newEvpnPersistServer(t *testing.T) (*VrfBgpServer, *vrfbgp.Manager, *fakeBindingStore, *fakeVrfExporter, *fakeEvpnBridge) {
	t.Helper()
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	store := &fakeBindingStore{}
	mgr.SetStore(store)
	exp := &fakeVrfExporter{}
	s := NewVrfBgpServer(mgr, exp, newEvpnCoordForTest(hook, mgr), nil, nil, nil)
	if resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOC1")); err != nil || len(resp.Msg.GetErrors()) != 0 {
		t.Fatalf("VrfBgpBind: %v %v", err, resp.Msg.GetErrors())
	}
	return s, mgr, store, exp, hook
}

func evpnExportRTs(b vrfbgp.Binding) []string { return b.ExportRTsForFamily(bgp.FamilyEVPN) }

// What EVPN auto-advertise refuses is found before the L3VPN exporter gets
// the binding, so a refused bind does not withdraw and advertise again the
// VRF's VPN routes.
func TestVrfBgpBindChecksEVPNBeforeTheL3VPNExporter(t *testing.T) {
	s, _, _, exp, hook := newEvpnPersistServer(t)
	hook.refuse = refuseLocator("LOCX")
	added := len(exp.added)
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:200", "LOCX"))
	if err != nil || len(resp.Msg.GetErrors()) != 1 {
		t.Fatalf("VrfBgpBind: %v %v, want one error", err, resp.Msg.GetErrors())
	}
	if len(exp.added) != added || len(exp.removed) != 0 {
		t.Errorf("the refused bind reached the L3VPN exporter: added %v removed %v", exp.added[added:], exp.removed)
	}
}

// A bind whose state file cannot be written changes nothing in the EVPN
// exporter: it is checked (CheckBD) but neither applied nor disabled, so
// what it advertises, and which MACs max_prefixes admits, stay.
func TestVrfBgpBindNotSavedLeavesEVPNAlone(t *testing.T) {
	s, _, store, _, hook := newEvpnPersistServer(t)
	store.setErr(errors.New("no space left on device"))
	applied := hook.applyCnt
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:200", "LOC1"))
	if err != nil || len(resp.Msg.GetErrors()) != 1 {
		t.Fatalf("VrfBgpBind: %v %v, want one error", err, resp.Msg.GetErrors())
	}
	if hook.applyCnt != applied || hook.disableCnt != 0 {
		t.Errorf("the bind that was not saved reached the EVPN exporter: %d applies, %d disables", hook.applyCnt-applied, hook.disableCnt)
	}
}

// An enable that fails after the check (a SID that cannot be installed)
// refuses the bind, and the state file, the L3VPN exporter and the manager
// keep the earlier binding.
func TestVrfBgpBindRestoresEverythingWhenTheEVPNEnableFails(t *testing.T) {
	s, mgr, store, exp, hook := newEvpnPersistServer(t)
	hook.applyErr = errors.New("install End.DT2U SID")
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:200", "LOC1"))
	if err != nil || len(resp.Msg.GetErrors()) != 1 {
		t.Fatalf("VrfBgpBind: %v %v, want one error", err, resp.Msg.GetErrors())
	}
	want := []string{"65000:100"}
	if b, _ := mgr.Get("evi"); !slices.Equal(evpnExportRTs(b), want) {
		t.Errorf("manager holds %v, want %v", evpnExportRTs(b), want)
	}
	if got := evpnExportRTs(exp.enabled["evi"]); !slices.Equal(got, want) {
		t.Errorf("L3VPN exporter holds %v, want %v", got, want)
	}
	if got := evpnExportRTs(hook.bindings[100]); !slices.Equal(got, want) || !hook.enabled[100] {
		t.Errorf("EVPN exporter holds %v (enabled %v), want %v", got, hook.enabled[100], want)
	}
	requireSavedMatches(t, store, mgr, "refused bind")
}

// Restoring a binding that cannot be enabled any more disables the bridge
// domain, instead of leaving it advertising the binding that was refused.
func TestEvpnCoordinatorRestoreDoesNotKeepTheRefusedBinding(t *testing.T) {
	s, mgr, _, _, hook := newEvpnPersistServer(t)
	prev, _ := mgr.Get("evi")
	refused := prev
	refused.RD, refused.DefaultLocator = "65100:200", "LOC2"
	if err := s.evpn.Enable(refused); err != nil {
		t.Fatal(err)
	}
	hook.refuse = refuseLocator("LOC1")
	s.evpn.Restore(prev)
	if hook.enabled[100] {
		t.Errorf("the bridge domain still advertises %+v", hook.bindings[100])
	}
}

// A binding the config file declares is not in the state file, so a refused
// change of it does not claim that the file holds the rejected binding.
func TestVrfBgpBindRefusedConfigBindingDoesNotBlameTheStateFile(t *testing.T) {
	s, mgr, store, _, hook := newEvpnPersistServer(t)
	mgr.SetConfigDeclared([]string{"evi"})
	hook.applyErr = errors.New("install End.DT2U SID")
	store.setErr(errors.New("no space left on device"))
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:200", "LOC1"))
	if err != nil || len(resp.Msg.GetErrors()) != 1 {
		t.Fatalf("VrfBgpBind: %v %v, want one error", err, resp.Msg.GetErrors())
	}
	if reason := resp.Msg.GetErrors()[0].GetReason(); strings.Contains(reason, "state file") {
		t.Errorf("the error blames the state file: %s", reason)
	}
}
