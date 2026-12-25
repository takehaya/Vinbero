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

// An RT5 goes to the global VRF while no binding declares EVPN route
// targets. The binding of an L2-only EVI ends that default: a PE that only
// bridges EVPN then installs no RT5 in its global VRF. An RT5 whose route
// target the EVI imports goes to the EVI's VRF, bridge-only as it is.
func TestApplier_EVPNRT5_L2OnlyBindingEndsGlobalDefault(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(evpnRT5Event("10.20.0.0/24", "65000:2", "fd00:1:1:10::", "fd00::1", []string{"65000:999"}, false))
	if fh.v4created["10.20.0.0/24"] == nil {
		t.Errorf("RT5 with no EVPN binding: not in the global VRF; created %v", fh.v4created)
	}

	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	eviID, _ := vm.VRF().IDForName("evi100")
	for pfx, rt := range map[string]string{"10.30.0.0/24": "65000:999", "10.40.0.0/24": "65000:100"} {
		a.Apply(evpnRT5Event(pfx, "65000:2", "fd00:1:1:10::", "fd00::1", []string{rt}, false))
		if fh.v4created[pfx] != nil {
			t.Errorf("RT5 %s (RT %s) placed in the global VRF after the L2-only EVI was bound", pfx, rt)
		}
	}
	if fh.v4created[fmt.Sprintf("vrf %d 10.40.0.0/24", eviID)] == nil {
		t.Errorf("RT5 with the EVI's import RT not in evi100; created %v", fh.v4created)
	}
}

// A VRF bound with an EVPN import RT while it has only a bridge facet takes
// the RT5s it imports. Once it gets an L3 AC or a device it routes them, with
// no replay of the EVPN loc-rib: the order of bind and AC does not matter.
func TestApplier_EVPNRT5_BridgeOnlyVRFHoldsRT5sForItsFirstAC(t *testing.T) {
	for name, routes := range map[string]func(*vrf.Manager) error{
		"L3 AC": func(m *vrf.Manager) error {
			_, err := m.AddAC("tenant", vrf.AC{Interface: "eth1", VLAN: 10})
			return err
		},
		"device": func(m *vrf.Manager) error {
			_, err := m.SetDevice("tenant", vrf.Device{TableID: 100})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			core, logs := observer.New(zapcore.WarnLevel)
			fh := newFakeHeadend()
			vm := vrfbgp.NewManager()
			if _, err := vm.VRF().SetBridge("tenant", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
				t.Fatal(err)
			}
			if err := vm.Bind(vrfbgp.Binding{VRFName: "tenant", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:10", Direction: vrfbgp.DirectionImport}}},
			}}); err != nil {
				t.Fatal(err)
			}
			a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.New(core))
			a.Apply(evpnRT5Event("10.50.0.0/24", "65000:2", "fd00:1:1:10::", "fd00::1", []string{"65000:10"}, false))
			if err := routes(vm.VRF()); err != nil {
				t.Fatal(err)
			}
			if vm.VRF().IsBridgeOnly("tenant") {
				t.Fatal("tenant is still bridge-only")
			}
			id, _ := vm.VRF().IDForName("tenant")
			if fh.v4created[fmt.Sprintf("vrf %d 10.50.0.0/24", id)] == nil {
				t.Errorf("RT5 received while tenant was bridge-only is not in tenant; created %v", fh.v4created)
			}
			if n := logs.Len(); n != 0 {
				t.Errorf("warnings %+v, want none", logs.All())
			}
		})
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
	// A re-evaluation while the default holds does not log it again.
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
		h(rt5("10.1.0.0/24"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := warned(); n != 1 {
		t.Fatalf("after a replay under the default: %d warnings, want 1", n)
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
