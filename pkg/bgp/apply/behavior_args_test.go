package apply

import (
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

const (
	testEndDT4        = 0x0013
	testUnknownBehav  = 0x8001
	testArgStructLen  = 32
	testVPNPrefix     = "10.0.0.0/24"
	testVPNArgSID     = "fd00:1:1:a::"
	testVPNArgSIDNext = "fd00:1:1:b::"
)

func argVPNEvent(sid string, behavior uint16, argLen uint8) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family:           bgp.FamilyVPNv4,
		EndpointBehavior: behavior,
		VPN: &bgp.VPNRoute{
			Family:       bgp.FamilyVPNv4,
			Prefix:       testVPNPrefix,
			RD:           "65000:100",
			SRv6SID:      sid,
			SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: argLen},
		},
	}
}

// RFC 9252 Sec. 3.2.1: a receiver MUST ignore a SID that has an argument and
// an unrecognized endpoint behavior. Such a route installs nothing, and a
// re-advertisement in that form removes what the route installed before.
// Without an argument an unrecognized behavior is not an error.
func TestApplier_IgnoresArgumentSIDOfUnknownBehavior(t *testing.T) {
	newApplier := func(fh *fakeHeadend) *Applier {
		return NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
			WithBuiltinEndpointBehaviors([]uint16{testEndDT4}))
	}

	t.Run("unknown behavior with an argument installs nothing", func(t *testing.T) {
		fh := newFakeHeadend()
		ev := argVPNEvent(testVPNArgSID, testUnknownBehav, testArgStructLen)
		newApplier(fh).Apply(ev)
		if len(fh.v4created) != 0 {
			t.Errorf("installed %v, want nothing", fh.v4created)
		}
		if ev.VPN.SRv6SID != testVPNArgSID {
			t.Errorf("the event's shared route was modified: SID %q", ev.VPN.SRv6SID)
		}
	})
	t.Run("a re-advertisement in that form removes the earlier path", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newApplier(fh)
		a.Apply(argVPNEvent(testVPNArgSID, testEndDT4, testArgStructLen))
		if len(fh.v4created) != 1 {
			t.Fatalf("known behavior: installed %v, want one entry", fh.v4created)
		}
		a.Apply(argVPNEvent(testVPNArgSIDNext, testUnknownBehav, testArgStructLen))
		if len(fh.v4deleted) != 1 {
			t.Errorf("deleted %v, want the earlier entry removed", fh.v4deleted)
		}
	})
	for name, ev := range map[string]bgp.RouteEvent{
		"unknown behavior without an argument": argVPNEvent(testVPNArgSID, testUnknownBehav, 0),
		"behavior not signalled":               argVPNEvent(testVPNArgSID, 0, testArgStructLen),
		"opaque behavior":                      argVPNEvent(testVPNArgSID, opaqueEndpointBehavior, testArgStructLen),
	} {
		t.Run(name+" installs", func(t *testing.T) {
			fh := newFakeHeadend()
			newApplier(fh).Apply(ev)
			if len(fh.v4created) != 1 {
				t.Errorf("installed %v, want one entry", fh.v4created)
			}
		})
	}
}

// An EVPN or MUP SID in the same form loses its SID too.
func TestIgnoreArgumentSIDOfUnknownBehavior_EVPNAndMUP(t *testing.T) {
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithBuiltinEndpointBehaviors([]uint16{testEndDT4}))
	st := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}
	evpn := a.ignoreArgumentSIDOfUnknownBehavior(bgp.RouteEvent{
		Family: bgp.FamilyEVPN, EndpointBehavior: testUnknownBehav,
		EVPN: &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, SRv6SID: testVPNArgSID, SIDStructure: st, RemoteSrc: "fd00:1:1::"},
	})
	if evpn.EVPN.SRv6SID != "" || evpn.EVPN.RemoteSrc != "" {
		t.Errorf("EVPN route = %+v, want no SID", evpn.EVPN)
	}
	mup := a.ignoreArgumentSIDOfUnknownBehavior(bgp.RouteEvent{
		Family: bgp.FamilyMUPIPv4, EndpointBehavior: testUnknownBehav,
		MUP: &bgp.MUPRoute{Type: bgp.MUPRouteTypeDSD, SRv6SID: testVPNArgSID, SIDStructure: st, EndpointBehavior: testUnknownBehav},
	})
	if mup.MUP.SRv6SID != "" {
		t.Errorf("MUP DSD = %+v, want no SID", mup.MUP)
	}
}

// The downlink layout already refuses an ISD whose behavior is not the
// End.M.GTP4.E / End.M.GTP6.E it needs, and a refused ISD still blocks a
// shorter one. The unknown-behavior rule must not turn that refusal into an
// absent ISD and let the shorter one install the session.
func TestApplier_UnknownBehaviorISDStillBlocksAShorterISD(t *testing.T) {
	const (
		rd  = "65100:1"
		ue  = "10.1.0.1/32"
		gnb = "172.16.0.1"
	)
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithBuiltinEndpointBehaviors([]uint16{testEndDT4}))
	st := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}
	a.Apply(mupISD(rd, "172.16.0.0/16", "fd00:b:0:100::", st))
	longer := mupISD(rd, "172.16.0.0/24", "fd00:a:0:100::", st)
	longer.EndpointBehavior = testUnknownBehav
	longer.MUP.EndpointBehavior = testUnknownBehav
	a.Apply(longer)
	a.Apply(mupT1ST(rd, ue, gnb, 0x100, 9, ""))
	if _, ok := fh.v4created[ue]; ok {
		t.Errorf("the shorter ISD installed the downlink: %v", fh.v4created)
	}
}

// ReplayEVPN delivers rib paths to the EVPN applier without going through
// Apply, so it applies the same rule: an RT2 whose SID has an argument and
// an unknown behavior installs nothing.
func TestReplayEVPN_IgnoresArgumentSIDOfUnknownBehavior(t *testing.T) {
	a, fh := evpnApplier(t)
	WithBuiltinEndpointBehaviors([]uint16{testEndDT4})(a)
	ev := peRT2(1)
	ev.EndpointBehavior = testUnknownBehav
	ev.EVPN.SIDStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error { h(ev); return nil }); err != nil {
		t.Fatal(err)
	}
	if fh.HasFdb(100, ev.EVPN.MAC) {
		t.Error("the replay installed the MAC")
	}
}
