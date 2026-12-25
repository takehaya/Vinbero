package apply

import (
	"fmt"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// recognizedEVPNApplier is evpnApplier with the behaviors vinberod gives the
// applier.
func recognizedEVPNApplier(t *testing.T) (*Applier, *fakeHeadend) {
	t.Helper()
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithBuiltinEndpointBehaviors(gobgp.RecognizedEndpointBehaviors()))
	return a, fh
}

// A uSID PE advertises its service SIDs with the NEXT-CSID service
// behaviors (uDX6 0x003C .. uDT2M 0x0044). When such a SID has an argument
// (an End.DT2M one with ESI filtering, RFC 9252 Sec. 6.3), the applier
// installs it as it does the RFC 8986 counterpart, and still ignores one of
// a behavior nobody recognizes.
func TestApplier_ArgumentSIDOfNextCSIDServiceBehaviorInstalls(t *testing.T) {
	st := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}
	for _, tc := range []struct {
		name     string
		behavior uint16
		want     int
	}{
		{"End.DT2M", 0x0018, 1},
		{"uDT2M", 0x0044, 1},
		{"unknown", testUnknownBehav, 0},
	} {
		t.Run("RT3 "+tc.name, func(t *testing.T) {
			a, fh := recognizedEVPNApplier(t)
			r := rt3("fd00:2:2:24::")
			r.EndpointBehavior, r.SIDStructure = tc.behavior, st
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EndpointBehavior: tc.behavior, EVPN: r})
			if len(fh.bdPeers) != tc.want {
				t.Errorf("behavior %#04x: %d flood peers, want %d", tc.behavior, len(fh.bdPeers), tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name     string
		behavior uint16
		want     int
	}{
		{"End.DT2U", 0x0017, 1},
		{"uDT2U", 0x0043, 1},
		{"unknown", testUnknownBehav, 0},
	} {
		t.Run("RT2 "+tc.name, func(t *testing.T) {
			a, fh := recognizedEVPNApplier(t)
			r := rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")
			r.EndpointBehavior, r.SIDStructure = tc.behavior, st
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EndpointBehavior: tc.behavior, EVPN: r})
			if len(fh.fdb) != tc.want {
				t.Errorf("behavior %#04x: %d FDB entries, want %d", tc.behavior, len(fh.fdb), tc.want)
			}
		})
	}
	for _, behavior := range []uint16{0x003C, 0x003D, 0x003E, 0x003F, 0x0040, 0x0041, 0x0042} {
		t.Run(fmt.Sprintf("VPN %#04x", behavior), func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
				WithBuiltinEndpointBehaviors(gobgp.RecognizedEndpointBehaviors()))
			a.Apply(argVPNEvent(testVPNArgSID, behavior, testArgStructLen))
			if len(fh.v4created) != 1 {
				t.Errorf("installed %v, want one entry", fh.v4created)
			}
		})
	}
}

// A plugin may claim a NEXT-CSID service behavior. The route then goes to
// the plugin, except for the L3 Service SID of an IRB RT2, whose route goes
// by its L2 SID: such a SID with an argument and the claimed codepoint means
// what the plugin says, so the applier ignores it as unrecognized, and uses
// the same SID when the route arrives again after the claim is gone.
func TestApplier_ClaimedBehaviorOnIRBL3SIDIsNotRecognized(t *testing.T) {
	const uDT46 = 0x0040
	st := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithBuiltinEndpointBehaviors(gobgp.RecognizedEndpointBehaviors()))
	claimed := map[uint16]bool{uDT46: true}
	a.SetClaimedEndpointBehaviors(func(b uint16) bool { return claimed[b] })
	irb := func() bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyEVPN, EndpointBehavior: 0x0043, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, SRv6SID: "fd00:2:2:d2::", SIDStructure: st, EndpointBehavior: 0x0043,
			L3SRv6SID: "fd00:2:2:d4::", L3SIDStructure: st, L3EndpointBehavior: uDT46,
		}}
	}
	got := a.ignoreArgumentSIDOfUnknownBehavior(irb())
	if got.EVPN.L3SRv6SID != "" {
		t.Errorf("L3 SID with a claimed behavior kept: %+v", got.EVPN)
	}
	if got.EVPN.SRv6SID == "" {
		t.Errorf("L2 SID of the unclaimed uDT2U removed: %+v", got.EVPN)
	}
	delete(claimed, uDT46)
	if got := a.ignoreArgumentSIDOfUnknownBehavior(irb()); got.EVPN.L3SRv6SID == "" {
		t.Errorf("L3 SID of the unclaimed uDT46 removed: %+v", got.EVPN)
	}
}
