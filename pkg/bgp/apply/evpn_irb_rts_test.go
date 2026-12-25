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

// setupIRBApplierVPNRTs is setupIRBApplier with the L3 VRF tenant-a bound by
// vpnv4 / vpnv6 route targets 65000:10 only, as the exporter's peer is.
func setupIRBApplierVPNRTs(t *testing.T, logger *zap.Logger) (*Applier, *fakeHeadend, uint32) {
	t.Helper()
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "tenant-a", RD: "65000:10", ImportRTs: []string{"65000:10"}, ExportRTs: []string{"65000:10"}}); err != nil {
		t.Fatal(err)
	}
	l3ID, _ := vm.VRF().IDForName("tenant-a")
	return NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, logger), fh, l3ID
}

func irbHostRT2(ip string, rts ...string) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: rts,
		MAC: "02:aa:bb:cc:dd:01", IPAddr: ip,
		SRv6SID: "fd00:1:1:d2::", L3SRv6SID: "fd00:1:1:d4::", NextHop: "fd00::1",
	}}
}

// A Dual-TLV RT2 that carries the L3 VRF's vpnv4 RT, as the exporter sends
// it for an L3 VRF without EVPN RTs, installs its host route there.
func TestApplier_EVPNIRB_HostRouteByL3VRFVPNImportRT(t *testing.T) {
	a, fh, l3ID := setupIRBApplierVPNRTs(t, zap.NewNop())
	a.Apply(irbHostRT2("10.10.0.10", "65000:100", "65000:10"))
	if fh.v4created[fmt.Sprintf("vrf %d 10.10.0.10/32", l3ID)] == nil {
		t.Fatalf("no host route 10.10.0.10/32 in tenant-a (vrf %d); created %v", l3ID, fh.v4created)
	}
}

// An RT2 with an L3 SID that no L3 VRF imports is logged once per route
// target set, not once per route.
func TestApplier_EVPNIRB_UnimportedHostRouteLoggedOncePerRTSet(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	a, _, _ := setupIRBApplierVPNRTs(t, zap.New(core))
	for i := range 5 {
		a.Apply(irbHostRT2(fmt.Sprintf("10.10.0.%d", 20+i), "65000:100", "65000:99"))
	}
	a.Apply(irbHostRT2("10.10.0.30", "65000:99", "65000:100"))
	a.Apply(irbHostRT2("10.10.0.31", "65000:100", "65000:98"))
	if n := logs.FilterMessageSnippet("no L3 VRF imports").Len(); n != 2 {
		t.Errorf("%d warnings for 7 RT2s of 2 route target sets, want 2", n)
	}
	// A replay follows a change of the import filter: the set is reported again.
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
		h(irbHostRT2("10.10.0.40", "65000:100", "65000:99"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := logs.FilterMessageSnippet("no L3 VRF imports").Len(); n != 3 {
		t.Errorf("after a replay: %d warnings, want 3", n)
	}
}

// A PE that only bridges the segment gets the host routes a symmetric IRB
// elsewhere advertises in its RT2s, and is not told to bind an L3 VRF for
// them. An RT2 that no VRF of it imports at all is still reported.
func TestApplier_EVPNIRB_BridgingOnlyPEIsNotToldToBindAnL3VRF(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatal(err)
	}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.New(core))
	a.Apply(irbHostRT2("10.10.0.20", "65000:100", "65000:10"))
	if n := logs.FilterMessageSnippet("no L3 VRF imports").Len(); n != 0 {
		t.Errorf("%d warnings on a PE that only bridges the segment, want 0", n)
	}
	a.Apply(irbHostRT2("10.20.0.20", "65000:200", "65000:10"))
	if n := logs.FilterMessageSnippet("no L3 VRF imports").Len(); n != 1 {
		t.Errorf("%d warnings for an RT2 no VRF imports, want 1", n)
	}
}
