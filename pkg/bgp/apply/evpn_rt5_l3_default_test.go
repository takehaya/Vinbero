package apply

import (
	"fmt"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// On a node whose only EVPN binding is that of an L2-only EVI, an RT5 goes
// to the global VRF, as it does with no binding at all, and not into the
// bridge-only VRF whose import RT it matches: no packet is looked up there.
func TestApplier_EVPNRT5_L2OnlyBindingKeepsGlobalDefaultAndSkipsBridgeOnlyVRF(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	eviID, _ := vm.VRF().IDForName("evi100")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(evpnRT5Event("10.20.0.0/24", "65000:2", "fd00:1:1:10::", "fd00::1", []string{"65000:999"}, false))
	if fh.v4created["10.20.0.0/24"] == nil {
		t.Errorf("RT5 with an RT no binding imports: not in the global VRF; created %v", fh.v4created)
	}

	// Now an L3 VRF imports EVPN L3 routes: the default is over.
	if _, err := vm.VRF().SetDevice("tenant", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "tenant", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:10", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatal(err)
	}
	a.Apply(evpnRT5Event("10.30.0.0/24", "65000:2", "fd00:1:1:10::", "fd00::1", []string{"65000:100"}, false))
	if fh.v4created[fmt.Sprintf("vrf %d 10.30.0.0/24", eviID)] != nil {
		t.Error("RT5 placed in the bridge-only VRF evi100")
	}
	if fh.v4created["10.30.0.0/24"] != nil {
		t.Error("RT5 placed in the global VRF after an L3 VRF was bound")
	}
}

// An EVPN L3 route installed in the global VRF by the default is logged once
// each time the default begins, not once per route.
func TestApplier_EVPNL3DefaultLoggedOncePerStart(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	vm := vrfbgp.NewManager()
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.New(core))
	rt5 := func(pfx string) bgp.RouteEvent {
		return evpnRT5Event(pfx, "65000:2", "fd00:1:1:10::", "fd00::1", []string{"65000:999"}, false)
	}
	warned := func() int { return logs.FilterMessageSnippet("installed in the global VRF").Len() }
	a.Apply(rt5("10.1.0.0/24"))
	a.Apply(rt5("10.2.0.0/24"))
	if n := warned(); n != 1 {
		t.Fatalf("two RT5s under the default: %d warnings, want 1", n)
	}
	if _, err := vm.VRF().SetDevice("tenant", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "tenant", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:10", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatal(err)
	}
	a.Apply(rt5("10.3.0.0/24"))
	if err := vm.Unbind("tenant"); err != nil {
		t.Fatal(err)
	}
	a.Apply(rt5("10.4.0.0/24"))
	if n := warned(); n != 2 {
		t.Errorf("after the default ended and began again: %d warnings, want 2", n)
	}
}

// RT5s that only bridge-only VRFs import are logged once per route target
// set, not once per route as import denials.
func TestApplier_EVPNRT5_OnlyBridgeOnlyImportersLoggedOncePerRTSet(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetDevice("tenant", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	for name, rt := range map[string]string{"evi100": "65000:100", "tenant": "65000:10"} {
		if err := vm.Bind(vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: rt, Direction: vrfbgp.DirectionImport}}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.New(core))
	for _, pfx := range []string{"10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"} {
		a.Apply(evpnRT5Event(pfx, "65000:2", "fd00:1:1:10::", "fd00::1", []string{"65000:100"}, false))
	}
	if n := logs.FilterMessageSnippet("imported only by VRFs with a bridge facet").Len(); n != 1 {
		t.Errorf("3 RT5s of one RT set: %d warnings, want 1", n)
	}
	if n := logs.FilterMessageSnippet("matches no VRF import RT").Len(); n != 0 {
		t.Errorf("%d import-denied warnings, want 0", n)
	}
}
