package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrf"
)

type fakeIRBOps struct {
	configureErr error
	teardownErr  error
	configured   []string
	tornDown     []string
}

func (f *fakeIRBOps) ConfigureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF string) error {
	if f.configureErr != nil {
		return f.configureErr
	}
	f.configured = append(f.configured, bridgeName+":"+l3VRFName+":"+anycastMAC+":"+anycastIPv4+":"+anycastIPv6)
	return nil
}

func (f *fakeIRBOps) TeardownIRB(bridgeName string) error {
	if f.teardownErr != nil {
		return f.teardownErr
	}
	f.tornDown = append(f.tornDown, bridgeName)
	return nil
}

func TestVrfServer_IRBAttachListDetachAndRefusals(t *testing.T) {
	mgr := vrf.NewManager()
	prog := &fakeProgrammer{}
	dev := &fakeVrfDeviceOps{}
	var events []string
	bridges := &fakeServerBridgeOps{
		ifindexes: map[string]uint32{"br100": 60, "br200": 61},
		events:    &events,
	}
	irbs := &fakeIRBOps{}
	s := NewVrfServer(mgr, prog, dev, &fakeSidTable{}, &fakeBindings{}, bridges, &fakeFdbRegistrar{events: &events}, nil, nil, nil, nil)
	s.SetIRBOps(irbs)
	ctx := context.Background()

	// Create tenant-a L3 VRF + two EVI bridges.
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) > 0 {
		t.Fatalf("VrfCreate: %v %+v", err, resp.Msg.GetErrors())
	}
	if _, err := s.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach(evi-100): %v", err)
	}
	if _, err := s.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-200", Bridge: &v1.Bridge{Name: "br200", BdId: 200},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach(evi-200): %v", err)
	}

	// VrfCreate refuses requests carrying an irb facet.
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "bad", TableId: 101, Irb: &v1.VrfIrb{AnycastMac: "02:00:00:00:01:00"}}},
	})); err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("VrfCreate with irb: err=%v resp=%+v", err, resp.Msg)
	}

	// Attach IRB on both EVIs.
	att, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	}))
	if err != nil {
		t.Fatalf("VrfIrbAttach(evi-100): %v", err)
	}
	if att.Msg.GetVrf().GetIrb().GetL3Vrf() != "tenant-a" || !prog.irbEnabled || len(prog.irbGateways) != 1 {
		t.Fatalf("unexpected attach state: vrf=%+v enabled=%v gws=%+v", att.Msg.GetVrf(), prog.irbEnabled, prog.irbGateways)
	}
	if _, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-200",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:02:00", AnycastIpv6: "2001:db8:20::1/64"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach(evi-200): %v", err)
	}

	// VrfIrbList returns sorted entries with l3_vrf_id and svi_ifindex.
	listResp, err := s.VrfIrbList(ctx, connect.NewRequest(&v1.VrfIrbListRequest{}))
	if err != nil {
		t.Fatalf("VrfIrbList: %v", err)
	}
	if len(listResp.Msg.Irbs) != 2 || listResp.Msg.Irbs[0].VrfName != "evi-100" || listResp.Msg.Irbs[1].VrfName != "evi-200" {
		t.Fatalf("VrfIrbList = %+v", listResp.Msg.Irbs)
	}
	if listResp.Msg.Irbs[0].L3VrfId == 0 || listResp.Msg.Irbs[0].SviIfindex == 0 {
		t.Errorf("expected non-zero L3VrfId and SviIfindex: %+v", listResp.Msg.Irbs[0])
	}

	// VrfBridgeDetach refuses while IRB is attached.
	if _, err := s.VrfBridgeDetach(ctx, connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("VrfBridgeDetach with IRB: code=%v err=%v, want FailedPrecondition", connect.CodeOf(err), err)
	}

	// VrfDelete refuses deleting tenant-a while evi-100 & evi-200 reference it.
	delResp, err := s.VrfDelete(ctx, connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"tenant-a"}}))
	if err != nil || len(delResp.Msg.Errors) != 1 || !strings.Contains(delResp.Msg.Errors[0].Reason, "evi-100") {
		t.Fatalf("VrfDelete(tenant-a): err=%v resp=%+v", err, delResp.Msg)
	}

	// VrfDelete refuses deleting evi-100 while IRB is attached.
	delResp, err = s.VrfDelete(ctx, connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"evi-100"}}))
	if err != nil || len(delResp.Msg.Errors) != 1 {
		t.Fatalf("VrfDelete(evi-100): err=%v resp=%+v", err, delResp.Msg)
	}

	// Detach both IRBs cleanly.
	if _, err := s.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfIrbDetach(evi-100): %v", err)
	}
	if _, err := s.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-200"})); err != nil {
		t.Fatalf("VrfIrbDetach(evi-200): %v", err)
	}
	if prog.irbEnabled || len(prog.irbGateways) != 0 {
		t.Errorf("after detach all: enabled=%v gws=%+v", prog.irbEnabled, prog.irbGateways)
	}
}

func TestVrfServer_IRBAttachRollbackOnReconcileError(t *testing.T) {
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

	// Fail SetIrbGateways on the first attempt -> must roll back both in-memory IRB and netlink SVI.
	prog.irbErr = errors.New("bpf map full")
	if _, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected CodeInternal, got %v (%v)", connect.CodeOf(err), err)
	}
	if v, _ := mgr.Get("evi-100"); v.IRB != nil {
		t.Errorf("in-memory IRB not rolled back: %+v", v.IRB)
	}
	if len(irbs.tornDown) != 1 || irbs.tornDown[0] != "br100" {
		t.Errorf("expected TeardownIRB(br100) rollback, got %v", irbs.tornDown)
	}

	// Succeed once map error clears, then fail TeardownIRB on detach -> must restore in-memory IRB & BPF map.
	prog.irbErr = nil
	if _, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach: %v", err)
	}
	irbs.teardownErr = errors.New("netlink busy")
	if _, err := s.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected CodeInternal on teardown failure, got %v (%v)", connect.CodeOf(err), err)
	}
	if v, _ := mgr.Get("evi-100"); v.IRB == nil || !prog.irbEnabled || len(prog.irbGateways) != 1 {
		t.Errorf("detach teardown rollback failed: v.IRB=%+v enabled=%v gws=%+v", v.IRB, prog.irbEnabled, prog.irbGateways)
	}
}
