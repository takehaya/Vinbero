package server

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrf"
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
	hook := &fakeEvpnBridge{err: errors.New(`unknown locator "LOC1"`)}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	s := NewVrfBgpServer(mgr, nil, newEvpnCoordForTest(hook, mgr), nil, nil, nil)
	_, _ = s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOC1"))
	if hook.enabled[100] {
		t.Fatal("the failing enable enabled the bridge domain")
	}
	hook.err = nil // the locator is registered now
	resp, err := s.VrfBgpBind(context.Background(), evpnBindRequest("evi", "65000:100", "LOC1"))
	if err != nil || len(resp.Msg.GetErrors()) != 0 {
		t.Fatalf("VrfBgpBind: %v %v", err, resp.Msg.GetErrors())
	}
	if !hook.enabled[100] || hook.enableCnt != 1 {
		t.Errorf("binding again did not enable the bridge domain: enabled %v, %d enables", hook.enabled, hook.enableCnt)
	}
}
