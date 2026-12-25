package server

import (
	"context"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// A replacement bind that Manager.Bind refuses for a fault of its own (here
// evpn_rt5 with a plugin's endpoint_behavior, and no redistribute, for which
// the exporter would withdraw the VRF's routes and delete its SIDs) is
// refused before the exporter sees it: the VRF keeps advertising under its
// binding, and no undo re-enables it with other SIDs.
func TestVrfBgpBind_RefusedByManagerLeavesTheExporterAlone(t *testing.T) {
	exp := &fakeVrfExporter{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), exp, nil, nil, nil)
	ok := &v1.VrfBgpBinding{VrfName: "vrf1", Rd: "65100:200", ExportRts: []string{"65000:200"},
		DefaultLocator: "LOC1", Redistribute: []string{"static"}}
	if resp, err := s.VrfBgpBind(context.Background(), bindReq(ok)); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("first bind: %v %+v", err, resp)
	}
	calls, removed := len(exp.added), len(exp.removed)
	bad := &v1.VrfBgpBinding{VrfName: "vrf1", Rd: "65100:200", ExportRts: []string{"65000:200"},
		EndpointBehavior: 0x8001, EvpnRt5: &v1.EvpnRt5Config{Enabled: true}}
	resp, err := s.VrfBgpBind(context.Background(), bindReq(bad))
	if err != nil || len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, "endpoint_behavior") {
		t.Fatalf("want the bind refused for evpn_rt5 with endpoint_behavior: %v %+v", err, resp)
	}
	if got := exp.added[calls:]; len(got) != 0 || len(exp.removed) != removed {
		t.Errorf("a refused bind reached the exporter: AddVRF %v, RemoveVRF %v", got, exp.removed[removed:])
	}
	if b, bound := s.mgr.Get("vrf1"); !bound || b.EndpointBehavior != 0 || len(b.Redistribute) != 1 {
		t.Errorf("binding after the refusal = %+v, %v; want the first one", b, bound)
	}
}
