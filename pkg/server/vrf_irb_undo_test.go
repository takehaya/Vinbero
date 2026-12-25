package server

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// A first IRB attach whose reconcile fails and whose rollback teardown
// fails too keeps the facet: the IRB stays on the bridge with its record,
// so the facet must show it and a detach must find it.
func TestVrfServer_IRBAttachRollbackKeepsTheFacetWhenTheTeardownFails(t *testing.T) {
	mgr := vrf.NewManager()
	prog := &fakeProgrammer{}
	irbs := &fakeIRBOps{}
	var events []string
	bridges := &fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 60}, events: &events}
	s := NewVrfServer(mgr, prog, &fakeVrfDeviceOps{}, &fakeSidTable{}, &fakeBindings{}, bridges, &fakeFdbRegistrar{events: &events}, nil, nil, nil, nil)
	s.SetIRBOps(irbs)
	ctx := context.Background()
	_, _ = s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}}}))
	_, _ = s.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100}}))

	prog.irbErr = errors.New("bpf map full")
	irbs.teardownErr = errors.New("persist state: disk full")
	if _, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); err == nil {
		t.Fatal("VrfIrbAttach succeeded with the reconcile failing")
	}
	if v, _ := mgr.Get("evi-100"); v.IRB == nil {
		t.Fatal("the facet went although the teardown that undoes the attach failed")
	}
	prog.irbErr, irbs.teardownErr = nil, nil
	if _, err := s.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfIrbDetach: %v", err)
	}
	if len(irbs.tornDown) != 1 {
		t.Fatalf("teardowns %v, want one by the detach", irbs.tornDown)
	}
}
