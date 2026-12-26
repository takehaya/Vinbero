package server

import (
	"net/netip"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// A DSD signals the behavior of the SID function that executes its SID
// (End.DT46 included, which the address family cannot give), and no
// argument for any End.DT*. Without such a function it names no behavior,
// so the encoder signals End.DT4 / End.DT6 by the address family.
func TestMupServer_DSDBehaviorFromSidFunction(t *testing.T) {
	dt := func(a v1.Srv6LocalAction) *fakeSidFunctions {
		return &fakeSidFunctions{entries: map[netip.Prefix]bpf.SidFunctionEntry{
			netip.MustParsePrefix("fd00:a:0:200::/64"): dtEntry(a),
		}}
	}
	noArg := mupGWLocatorLayout
	noArg.ArgumentLen = 0
	for _, tc := range []struct {
		name    string
		sids    *fakeSidFunctions
		address string
		want    uint16
		warns   int
	}{
		{"End.DT46", dt(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46), "10.0.0.2", bgp.BehaviorEndDT46, 0},
		{"End.DT4 for an IPv6 address", dt(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4), "2001:db8::2", bgp.BehaviorEndDT4, 0},
		{"End.DT6", dt(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6), "10.0.0.2", bgp.BehaviorEndDT6, 0},
		{"no SID function", newFakeSidFunctions(t), "10.0.0.2", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, adv, logs := mupLayoutServer(t, tc.sids)
			mupCreate(t, s, &v1.BgpMupRoute{RouteType: "dsd", Rd: "65100:12", Address: tc.address, Srv6Sid: "fd00:a:0:200::"})
			if len(adv.pushedDSD) != 1 {
				t.Fatalf("expected 1 DSD push, got %d", len(adv.pushedDSD))
			}
			got := adv.pushedDSD[0]
			if got.EndpointBehavior != tc.want || got.SIDStructure != noArg {
				t.Errorf("behavior %#x structure %+v, want %#x and %+v", got.EndpointBehavior, got.SIDStructure, tc.want, noArg)
			}
			if logs.Len() != tc.warns {
				t.Errorf("warnings = %v, want %d", logs.All(), tc.warns)
			}
		})
	}
}

// dtEntry is an End.DT* entry built by hand: the API needs the VRF device of
// an End.DT* to exist.
func dtEntry(a v1.Srv6LocalAction) bpf.SidFunctionEntry {
	return bpf.SidFunctionEntry{Action: uint8(a), AuxIndex: 1}
}

// A DSD whose SID is in a REPLACE-C-SID locator signals the REPLACE-C-SID
// flavor of its End.DT*, as a VPN route of such a SID does; without an End.DT*
// SID function, that of its address family.
func TestMupServer_DSDBehaviorOnReplaceCSIDLocator(t *testing.T) {
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC-REP", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
		Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("locator Add: %v", err)
	}
	const sid = "fd00:aabb:ccdd:1111:20::"
	for _, tc := range []struct {
		name    string
		sids    *fakeSidFunctions
		address string
		want    uint16
		al      uint8
	}{
		{"End.DT46", &fakeSidFunctions{entries: map[netip.Prefix]bpf.SidFunctionEntry{
			netip.MustParsePrefix(sid + "/80"): dtEntry(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46),
		}}, "10.0.0.2", bgp.BehaviorEndDT46ReplaceCSID, 48},
		{"no SID function, IPv4 address", newFakeSidFunctions(t), "10.0.0.2", bgp.BehaviorEndDT4ReplaceCSID, 0},
		{"no SID function, IPv6 address", newFakeSidFunctions(t), "2001:db8::2", bgp.BehaviorEndDT6ReplaceCSID, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adv := &fakeMUPController{}
			s := NewMupServer(adv, mupTestNH, 0, nil, locs)
			s.SetSidFunctionReader(tc.sids, zap.NewNop())
			mupCreate(t, s, &v1.BgpMupRoute{RouteType: "dsd", Rd: "65100:12", Address: tc.address, Srv6Sid: sid})
			if len(adv.pushedDSD) != 1 || adv.pushedDSD[0].EndpointBehavior != tc.want || adv.pushedDSD[0].SIDStructure.ArgumentLen != tc.al {
				t.Fatalf("DSD pushes = %+v, want one with behavior %#x", adv.pushedDSD, tc.want)
			}
		})
	}
}
