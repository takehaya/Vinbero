package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type fakeIRBOps struct {
	configureErr error
	teardownErr  error
	configured   []string
	tornDown     []string
}

func (f *fakeIRBOps) ConfigureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode string, arpNdSuppression bool) error {
	if f.configureErr != nil {
		return f.configureErr
	}
	f.configured = append(f.configured, bridgeName+":"+l3VRFName+":"+anycastMAC+":"+anycastIPv4+":"+anycastIPv6+":"+mode)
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

type fakeNeighReg struct {
	registered   map[int]uint16
	unregistered []int
	dumped       []int
	lastIgnoreIP []netip.Addr
	lastIgnoreM  net.HardwareAddr
}

func (f *fakeNeighReg) RegisterSVI(sviIfindex int, bdID uint16, ignoreIPs []netip.Addr, ignoreMAC net.HardwareAddr) {
	if f.registered == nil {
		f.registered = make(map[int]uint16)
	}
	f.registered[sviIfindex] = bdID
	f.lastIgnoreIP = ignoreIPs
	f.lastIgnoreM = ignoreMAC
}

func (f *fakeNeighReg) UnregisterSVI(sviIfindex int) {
	delete(f.registered, sviIfindex)
	f.unregistered = append(f.unregistered, sviIfindex)
}

func (f *fakeNeighReg) DumpSVI(sviIfindex int) error {
	f.dumped = append(f.dumped, sviIfindex)
	return nil
}

type fakeL3Provider struct {
	infoByVRF map[string]export.L3IRBExportInfo
	ensured   []string
	fallbacks []string
	released  []string
}

func (f *fakeL3Provider) EnsureIRBL3SIDs(l3VRFName, fallbackLocator string) (export.L3IRBExportInfo, error) {
	f.ensured = append(f.ensured, l3VRFName)
	f.fallbacks = append(f.fallbacks, fallbackLocator)
	return f.infoByVRF[l3VRFName], nil
}

func (f *fakeL3Provider) ReleaseIRBL3SIDs(l3VRFName string) {
	f.released = append(f.released, l3VRFName)
}

type fakeEvpnIRBExporter struct {
	setCalls   map[uint16]*export.BDIRBExportConfig
	clearCalls []uint16
}

func (f *fakeEvpnIRBExporter) CheckBD(vrfbgp.Binding, uint16) error                 { return nil }
func (f *fakeEvpnIRBExporter) ApplyBD(vrfbgp.Binding, uint16, uint32) (bool, error) { return true, nil }
func (f *fakeEvpnIRBExporter) DisableBD(uint16)                                     {}
func (f *fakeEvpnIRBExporter) SIDsForBD(uint16) []string                            { return nil }
func (f *fakeEvpnIRBExporter) SetBDIRB(bdID uint16, cfg *export.BDIRBExportConfig) {
	if f.setCalls == nil {
		f.setCalls = make(map[uint16]*export.BDIRBExportConfig)
	}
	f.setCalls[bdID] = cfg
}
func (f *fakeEvpnIRBExporter) ClearBDIRB(bdID uint16) {
	f.clearCalls = append(f.clearCalls, bdID)
}

func TestVrfServer_IRBCoordinatorAndNeighWatcherSync(t *testing.T) {
	vrfBgpMgr := vrfbgp.NewManager()
	mgr := vrfBgpMgr.VRF()
	prog := &fakeProgrammer{}
	irbs := &fakeIRBOps{}
	var events []string
	bridges := &fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 60}, events: &events}
	neigh := &fakeNeighReg{}
	l3Prov := &fakeL3Provider{
		infoByVRF: map[string]export.L3IRBExportInfo{
			"tenant-a": {
				V4SID:       netip.MustParseAddr("fd00:1:1:100::"),
				V6SID:       netip.MustParseAddr("fd00:1:1:101::"),
				L3ExportRTs: []string{"65000:200"},
				Ready:       true,
			},
		},
	}
	evpnExp := &fakeEvpnIRBExporter{}
	coord := NewEvpnCoordinator(evpnExp, func(name string) (vrf.Bridge, bool) {
		v, ok := mgr.Get(name)
		if !ok || v.Bridge == nil {
			return vrf.Bridge{}, false
		}
		return *v.Bridge, true
	}, func(int) error { return nil }, zap.NewNop())
	coord.SetIRB(mgr, vrfBgpMgr, l3Prov, neigh)

	vrfSrv := NewVrfServer(mgr, prog, &fakeVrfDeviceOps{}, &fakeSidTable{}, vrfBgpMgr, bridges, &fakeFdbRegistrar{events: &events}, coord, nil, nil, nil)
	vrfSrv.SetIRBOps(irbs)
	vrfSrv.SetNeighWatcher(neigh)
	bgpSrv := NewVrfBgpServer(vrfBgpMgr, nil, coord, nil, nil, nil)
	ctx := context.Background()

	if _, err := vrfSrv.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	if _, err := vrfSrv.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb: &v1.VrfIrb{
			L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00",
			AnycastIpv4: "10.10.0.1/24", AnycastIpv6: "2001:db8:10::1/64",
		},
	})); err != nil {
		t.Fatalf("VrfIrbAttach: %v", err)
	}

	if neigh.registered[60] != 100 {
		t.Errorf("NeighWatcher SVI not registered: %+v", neigh.registered)
	}
	if len(neigh.lastIgnoreIP) != 2 || neigh.lastIgnoreM.String() != "02:00:00:00:01:00" {
		t.Errorf("unexpected ignore params: ips=%v mac=%v", neigh.lastIgnoreIP, neigh.lastIgnoreM)
	}
	if len(neigh.dumped) != 1 || neigh.dumped[0] != 60 {
		t.Errorf("expected DumpSVI(60) once Ready=true, got %v", neigh.dumped)
	}
	if cfg := evpnExp.setCalls[100]; cfg == nil || !cfg.L3Info.Ready || cfg.RouterMAC != "02:00:00:00:01:00" {
		t.Errorf("SetBDIRB(100) mismatch: %+v", cfg)
	}

	// Updating tenant-a's BGP binding triggers SyncIRBForL3VRF -> refreshes evi-100.
	prevEnsured := len(l3Prov.ensured)
	if _, err := bgpSrv.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "tenant-a", Rd: "65000:200",
			Families: map[string]*v1.VrfBgpFamily{
				string(bgp.FamilyEVPN): {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "both"}}},
			},
		}},
	})); err != nil {
		t.Fatalf("VrfBgpBind(tenant-a): %v", err)
	}
	if len(l3Prov.ensured) <= prevEnsured {
		t.Errorf("VrfBgpBind on L3 VRF did not refresh referencing IRB EVI")
	}

	// Detaching IRB unregisters SVI, clears BDIRB, and releases unused IRB-only L3 SIDs.
	if _, err := vrfSrv.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfIrbDetach: %v", err)
	}
	if _, still := neigh.registered[60]; still || len(neigh.unregistered) != 1 {
		t.Errorf("SVI not unregistered on detach: reg=%+v unreg=%v", neigh.registered, neigh.unregistered)
	}
	if len(evpnExp.clearCalls) != 1 || evpnExp.clearCalls[0] != 100 {
		t.Errorf("ClearBDIRB(100) not called: %v", evpnExp.clearCalls)
	}
	if len(l3Prov.released) != 1 || l3Prov.released[0] != "tenant-a" {
		t.Errorf("ReleaseIRBL3SIDs(tenant-a) not called: %v", l3Prov.released)
	}
}

func TestVrfBgpBind_FirstEVIBindPassesFallbackLocatorToIRB(t *testing.T) {
	vrfBgpMgr := vrfbgp.NewManager()
	mgr := vrfBgpMgr.VRF()
	prog := &fakeProgrammer{}
	irbs := &fakeIRBOps{}
	var events []string
	bridges := &fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 60}, events: &events}
	neigh := &fakeNeighReg{}
	l3Prov := &fakeL3Provider{
		infoByVRF: map[string]export.L3IRBExportInfo{
			"tenant-a": {
				V4SID:       netip.MustParseAddr("fd00:1:1:100::"),
				L3ExportRTs: []string{"65000:200"},
				Ready:       true,
			},
		},
	}
	evpnExp := &fakeEvpnIRBExporter{}
	coord := NewEvpnCoordinator(evpnExp, func(name string) (vrf.Bridge, bool) {
		v, ok := mgr.Get(name)
		if !ok || v.Bridge == nil {
			return vrf.Bridge{}, false
		}
		return *v.Bridge, true
	}, func(int) error { return nil }, zap.NewNop())
	coord.SetIRB(mgr, vrfBgpMgr, l3Prov, neigh)

	vrfSrv := NewVrfServer(mgr, prog, &fakeVrfDeviceOps{}, &fakeSidTable{}, vrfBgpMgr, bridges, &fakeFdbRegistrar{events: &events}, coord, nil, nil, nil)
	vrfSrv.SetIRBOps(irbs)
	vrfSrv.SetNeighWatcher(neigh)
	bgpSrv := NewVrfBgpServer(vrfBgpMgr, nil, coord, nil, nil, nil)
	ctx := context.Background()

	// Create tenant-a + evi-100 + attach IRB BEFORE evi-100 is bound to BGP.
	if _, err := vrfSrv.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	if _, err := vrfSrv.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach: %v", err)
	}

	// First-time BGP bind on evi-100 carries DefaultLocator="LOC1"; Enable(b)
	// runs before Bind(b) and MUST forward "LOC1" as the IRB fallback locator.
	l3Prov.ensured = nil
	l3Prov.fallbacks = nil
	if _, err := bgpSrv.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName:        "evi-100",
			Rd:             "65000:100",
			DefaultLocator: "LOC1",
			Families: map[string]*v1.VrfBgpFamily{
				string(bgp.FamilyEVPN): {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
			},
		}},
	})); err != nil {
		t.Fatalf("VrfBgpBind(evi-100): %v", err)
	}
	if len(l3Prov.fallbacks) == 0 || l3Prov.fallbacks[len(l3Prov.fallbacks)-1] != "LOC1" {
		t.Fatalf("first EVI bind did not pass DefaultLocator=LOC1 to EnsureIRBL3SIDs: fallbacks=%v", l3Prov.fallbacks)
	}

	// A refused re-bind of the referenced L3 VRF (e.g. exporter AddVRF fails)
	// must still run SyncIRBForL3VRF on the error path so IRB L3 SIDs stay in
	// sync with the restored binding.
	failingExp := &fakeVrfExporter{addErr: errors.New("exporter rejected re-bind")}
	bgpSrvFail := NewVrfBgpServer(vrfBgpMgr, failingExp, coord, nil, nil, nil)
	l3Prov.ensured = nil
	resp, err := bgpSrvFail.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName:        "tenant-a",
			Rd:             "65000:200",
			DefaultLocator: "LOC1",
			Redistribute:   []string{"connected"},
			Families: map[string]*v1.VrfBgpFamily{
				string(bgp.FamilyEVPN): {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "both"}}},
			},
		}},
	}))
	if err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("expected refused L3 re-bind per-item error, got err=%v errs=%+v", err, resp.Msg.GetErrors())
	}
	if len(l3Prov.ensured) == 0 || l3Prov.ensured[len(l3Prov.ensured)-1] != "tenant-a" {
		t.Fatalf("refused L3 re-bind did not resync referencing IRB EVIs: ensured=%v", l3Prov.ensured)
	}
}

type fakeIRBNeighSyncer struct {
	synced  []uint16
	cleared []struct {
		bdID       uint16
		sviIfindex int
	}
}

func (f *fakeIRBNeighSyncer) SyncIRBNeighborsForBD(bdID uint16) {
	f.synced = append(f.synced, bdID)
}

func (f *fakeIRBNeighSyncer) ClearIRBNeighborsForBD(bdID uint16, sviIfindex int) {
	f.cleared = append(f.cleared, struct {
		bdID       uint16
		sviIfindex int
	}{bdID, sviIfindex})
}

func TestVrfServer_IRBAsymmetricAndSuppressionLifecycle(t *testing.T) {
	vrfBgpMgr := vrfbgp.NewManager()
	mgr := vrfBgpMgr.VRF()
	prog := &fakeProgrammer{}
	irbs := &fakeIRBOps{}
	var events []string
	bridges := &fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 60}, events: &events}
	neigh := &fakeNeighReg{}
	l3Prov := &fakeL3Provider{
		infoByVRF: map[string]export.L3IRBExportInfo{
			"tenant-a": {V4SID: netip.MustParseAddr("fd00:1:1:100::"), L3ExportRTs: []string{"65000:200"}, Ready: true},
		},
	}
	evpnExp := &fakeEvpnIRBExporter{}
	coord := NewEvpnCoordinator(evpnExp, func(name string) (vrf.Bridge, bool) {
		v, ok := mgr.Get(name)
		if !ok || v.Bridge == nil {
			return vrf.Bridge{}, false
		}
		return *v.Bridge, true
	}, func(int) error { return nil }, zap.NewNop())
	coord.SetIRB(mgr, vrfBgpMgr, l3Prov, neigh)

	replays := 0
	neighSync := &fakeIRBNeighSyncer{}
	vrfSrv := NewVrfServer(mgr, prog, &fakeVrfDeviceOps{}, &fakeSidTable{}, vrfBgpMgr, bridges, &fakeFdbRegistrar{events: &events}, coord, func() { replays++ }, nil, nil)
	vrfSrv.SetIRBOps(irbs)
	vrfSrv.SetNeighWatcher(neigh)
	vrfSrv.SetIRBNeighborSyncer(neighSync)
	ctx := context.Background()

	_, _ = vrfSrv.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}}}))
	_, _ = vrfSrv.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100}}))
	_ = vrfBgpMgr.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	})

	// 1. Attach Symmetric IRB first (ensures L3 SIDs, no SVI neighbor sync).
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach(symmetric): %v", err)
	}
	if len(l3Prov.ensured) != 1 || len(neighSync.synced) != 0 || replays != 0 {
		t.Fatalf("symmetric attach side effects: ensured=%v synced=%v replays=%d", l3Prov.ensured, neighSync.synced, replays)
	}

	// 2. Switch to Asymmetric IRB: skips EnsureIRBL3SIDs, releases unused IRB-only L3 SIDs,
	// sets Asymmetric=true on EVPNExporter, dumps SVI, syncs SVI neighbors, and replays EVPN.
	att, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb: &v1.VrfIrb{
			L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00",
			AnycastIpv4: "10.10.0.1/24", Mode: "asymmetric",
		},
	}))
	if err != nil {
		t.Fatalf("VrfIrbAttach(asymmetric): %v", err)
	}
	if att.Msg.GetVrf().GetIrb().GetMode() != "asymmetric" {
		t.Errorf("attached mode = %q, want asymmetric", att.Msg.GetVrf().GetIrb().GetMode())
	}
	if len(l3Prov.ensured) != 1 || len(l3Prov.released) != 1 {
		t.Errorf("asymmetric switch L3 SIDs: ensured=%v released=%v", l3Prov.ensured, l3Prov.released)
	}
	if cfg := evpnExp.setCalls[100]; cfg == nil || !cfg.Asymmetric {
		t.Errorf("SetBDIRB(100) asymmetric = %+v, want Asymmetric=true", cfg)
	}
	if len(neighSync.synced) != 1 || neighSync.synced[0] != 100 || replays != 1 {
		t.Errorf("asymmetric attach neighbor sync: synced=%v replays=%d", neighSync.synced, replays)
	}

	// 3. Switch back to Symmetric without arp_nd_suppression: clears SVI neighbors!
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb: &v1.VrfIrb{
			L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00",
			AnycastIpv4: "10.10.0.1/24", Mode: "symmetric", ArpNdSuppression: false,
		},
	})); err != nil {
		t.Fatalf("VrfIrbAttach(symmetric off): %v", err)
	}
	if len(neighSync.cleared) != 1 || neighSync.cleared[0].bdID != 100 || neighSync.cleared[0].sviIfindex != 60 {
		t.Errorf("disabling suppression did not clear SVI neighbors: %+v", neighSync.cleared)
	}

	// 4. Enable arp_nd_suppression on Symmetric IRB, then Detach -> clears SVI neighbors.
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb: &v1.VrfIrb{
			L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00",
			AnycastIpv4: "10.10.0.1/24", Mode: "symmetric", ArpNdSuppression: true,
		},
	})); err != nil {
		t.Fatalf("VrfIrbAttach(symmetric + supp): %v", err)
	}
	if len(neighSync.synced) != 2 {
		t.Errorf("symmetric + arp_nd_suppression synced = %v, want 2 calls", neighSync.synced)
	}
	if _, err := vrfSrv.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfIrbDetach: %v", err)
	}
	if len(neighSync.cleared) != 2 || neighSync.cleared[1].bdID != 100 || neighSync.cleared[1].sviIfindex != 60 {
		t.Errorf("detach did not clear SVI neighbors: %+v", neighSync.cleared)
	}

	// 5. Re-attach Asymmetric IRB, then test rollback paths restore flushed SVI neighbors:
	// (a) ConfigureIRB error during re-attach, (b) reconcile error during re-attach undo,
	// (c) TeardownIRB error during detach rollback.
	_, _ = vrfSrv.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-b", TableId: 101}}}))
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24", Mode: "asymmetric"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach(asymmetric): %v", err)
	}
	syncBefore := len(neighSync.synced)
	irbs.configureErr = errors.New("partial netlink failure")
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-b", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24", Mode: "asymmetric"},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected CodeInternal on ConfigureIRB failure, got %v", err)
	}
	if len(neighSync.synced) != syncBefore+1 {
		t.Errorf("ConfigureIRB failure did not resync prev asymmetric SVI neighbors: synced=%v", neighSync.synced)
	}
	irbs.configureErr = nil

	syncBefore = len(neighSync.synced)
	prog.irbErr = errors.New("bpf map error")
	if _, err := vrfSrv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-b", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24", Mode: "asymmetric"},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected CodeInternal on reconcile failure, got %v", err)
	}
	if len(neighSync.synced) != syncBefore+1 {
		t.Errorf("reconcile rollback undo did not resync prev asymmetric SVI neighbors: synced=%v", neighSync.synced)
	}
	prog.irbErr = nil

	syncBefore = len(neighSync.synced)
	irbs.teardownErr = errors.New("teardown netlink failure")
	if _, err := vrfSrv.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected CodeInternal on TeardownIRB failure, got %v", err)
	}
	if len(neighSync.synced) != syncBefore+1 {
		t.Errorf("detach teardown rollback did not resync prev asymmetric SVI neighbors: synced=%v", neighSync.synced)
	}
}

// A change of VRF facets or ACs that changes which VRFs import EVPN L3
// routes reaches the import filter hook, which replays the EVPN loc-rib and
// warns, as a binding change does: an IRB attach and detach for an L3 VRF
// bound by vpnv4 RTs, and the first and last AC of the bridge-only VRF of
// the only EVPN binding, which ends and restores the global-VRF default.
func TestVrfServer_FacetChangesReachTheImportFilterHook(t *testing.T) {
	vm := vrfbgp.NewManager()
	var changes []vrfbgp.ImportFilterChange
	vm.SetImportFilterHook(func(cs []vrfbgp.ImportFilterChange) { changes = append(changes, cs...) })
	var events []string
	s := NewVrfServer(vm.VRF(), &fakeProgrammer{}, &fakeVrfDeviceOps{}, &fakeSidTable{}, vm,
		&fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 60}, events: &events},
		&fakeFdbRegistrar{events: &events}, nil, nil, nil, nil)
	s.resolve = fakeResolver
	s.SetIRBOps(&fakeIRBOps{})
	ctx := context.Background()
	if _, err := s.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100}})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	evpnChanges := func(step string, want int) {
		t.Helper()
		n := 0
		for _, c := range changes {
			if c.Family == bgp.FamilyEVPN {
				n++
			}
		}
		if n != want {
			t.Errorf("%s: %d EVPN import filter changes (%+v), want %d", step, n, changes, want)
		}
		changes = nil
	}
	evpnChanges("bind of the L2-only EVI", 1)

	ac := &v1.VrfAc{InterfaceName: "eth0", Vlan: 100}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "evi-100", Ac: ac})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	evpnChanges("first AC of evi-100", 1)
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "evi-100", Ac: ac})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	evpnChanges("last AC of evi-100", 1)

	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}}})); err != nil || len(resp.Msg.Errors) > 0 {
		t.Fatalf("VrfCreate: %v %+v", err, resp.Msg.GetErrors())
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "tenant-a", ImportRTs: []string{"65000:10"}}); err != nil {
		t.Fatal(err)
	}
	changes = nil
	if _, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{VrfName: "evi-100", Irb: &v1.VrfIrb{
		L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24",
	}})); err != nil {
		t.Fatalf("VrfIrbAttach: %v", err)
	}
	evpnChanges("IRB attach into tenant-a", 1)
	if _, err := s.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfIrbDetach: %v", err)
	}
	evpnChanges("IRB detach", 1)
}
