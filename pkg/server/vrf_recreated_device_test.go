package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// resolveAlso answers the names in extra and falls back to fakeResolver,
// as the kernel does once a device was re-created under its name.
func resolveAlso(extra map[string]uint32, fail map[string]error) func(string) (uint32, error) {
	return func(name string) (uint32, error) {
		if err, ok := fail[name]; ok {
			return 0, err
		}
		if ifindex, ok := extra[name]; ok {
			return ifindex, nil
		}
		return fakeResolver(name)
	}
}

// A VRF device re-created outside Vinbero keeps its old ifindex in the
// record until the next adopt, while a SID made since references the new
// one. The delete removes the device by name, so it must check the new
// ifindex too, and refuse when the name cannot be looked up.
func TestVrfServer_DeleteChecksTheDeviceTheNameHoldsNow(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	if _, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "blue", TableId: 100}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	created, _ := s.mgr.Get("blue")
	if created.Device == nil || created.Device.Ifindex != 100 {
		t.Fatalf("created = %+v, want the device at ifindex 100", created)
	}
	del := func() *v1.VrfDeleteResponse {
		t.Helper()
		resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"blue"}}))
		if err != nil {
			t.Fatalf("VrfDelete: %v", err)
		}
		return resp.Msg
	}

	// blue was re-created as 777 and a SID was made on it.
	s.resolve = resolveAlso(map[string]uint32{"blue": 777}, nil)
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:1::/64": 777}}
	if m := del(); len(m.Errors) != 1 || !strings.Contains(m.Errors[0].Reason, "fd00:1::/64") {
		t.Fatalf("delete with a SID on the device the name holds: got %+v, want a refusal naming the SID", m)
	}
	// A plugin grant on it refuses as well.
	s.sids = &fakeSidTable{grantRefs: map[uint32]uint32{7: 777}}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with a grant on the device the name holds: got %+v, want a refusal", m)
	}
	// The recorded ifindex is still checked.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:2::/64": 100}}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with a SID on the recorded ifindex: got %+v, want a refusal", m)
	}
	// A lookup that fails other than "no such interface" refuses.
	s.sids = &fakeSidTable{}
	s.resolve = resolveAlso(nil, map[string]error{"blue": fmt.Errorf("netlink: resource busy")})
	if m := del(); len(m.Errors) != 1 || !strings.Contains(m.Errors[0].Reason, "resource busy") {
		t.Fatalf("delete with a failed lookup: got %+v, want a refusal", m)
	}
	if len(dev.deleted) != 0 {
		t.Fatalf("a refused delete removed devices %v", dev.deleted)
	}
	// No device of the name: the recorded ifindex alone is checked.
	s.resolve = fakeResolver
	if m := del(); len(m.DeletedNames) != 1 {
		t.Fatalf("clear delete: got %+v", m)
	}
}

// The same for the bridge facet: the detach deletes the bridge by name, so
// an End.DT2 SID on the bridge the name holds now refuses it, and the FDB
// watcher lets go of both ifindexes.
func TestVrfServer_BridgeDetachChecksTheBridgeTheNameHoldsNow(t *testing.T) {
	s, _, _, _, events := newTestVrfServerBridge(nil)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	detach := func() error {
		_, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"}))
		return err
	}

	// br100 (42) was re-created as 77 and an End.DT2 SID was made on it.
	s.resolve = resolveAlso(map[string]uint32{"br100": 77}, nil)
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:2::/64": 77}, l2: true}
	if err := detach(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("detach with a SID on the bridge the name holds: %v, want FailedPrecondition", err)
	}
	s.sids = &fakeSidTable{}
	s.resolve = resolveAlso(nil, map[string]error{"br100": fmt.Errorf("netlink: resource busy")})
	if err := detach(); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("detach with a failed lookup: %v, want Internal", err)
	}
	if slices.Contains(*events, "delete:br100") {
		t.Fatal("a refused detach deleted the bridge")
	}

	s.resolve = resolveAlso(map[string]uint32{"br100": 77}, nil)
	if err := detach(); err != nil {
		t.Fatalf("detach: %v", err)
	}
	for _, want := range []string{"unregister:42", "unregister:77"} {
		if !slices.Contains(*events, want) {
			t.Errorf("events = %v, want %s", *events, want)
		}
	}
	if v, _ := s.mgr.Get("evi-100"); v.Bridge != nil {
		t.Error("facet still present after detach")
	}
}

// A create that adopts a bound VRF's device under a new ifindex (the device
// was re-created outside Vinbero) hands the binding to the exporter again,
// which re-makes the SIDs it advertises on the new ifindex. A failed
// hand-over is reported with the VRF, and a create repeated at the same
// ifindex retries it and only logs a refusal.
func TestVrfServer_CreateMovesAutoAdvertiseToARecreatedDevice(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	exp := &fakeVrfExporter{}
	s.SetExporter(exp)
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	create := func() *v1.VrfCreateResponse {
		t.Helper()
		resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
			Vrfs: []*v1.Vrf{{Name: "blue", TableId: 100}},
		}))
		if err != nil {
			t.Fatalf("VrfCreate: %v", err)
		}
		return resp.Msg
	}
	if m := create(); len(m.Errors) != 0 || len(exp.added) != 0 {
		t.Fatalf("first create: %+v, exporter calls %v; want no call for an unbound VRF", m, exp.added)
	}
	binding := vrfbgp.Binding{VRFName: "blue", RD: "65000:1", DefaultLocator: "LOC1", Redistribute: []string{"static"}}
	s.bindings.(*fakeBindings).bindings = map[string]vrfbgp.Binding{"blue": binding}
	// A manual SID made on the old device stays there; the create names it.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:9::/64": 100}}
	warned := func() int { return logs.FilterField(zap.String("sid", "fd00:9::/64")).Len() }

	// Same ifindex (adopting the device as it is): the exporter gets the
	// binding, which it compares with what it advertises; nothing to warn.
	dev.next = 0
	if m := create(); len(m.Errors) != 0 || !slices.Equal(exp.added, []string{"blue"}) || warned() != 0 {
		t.Fatalf("adopt at the same ifindex: %+v, exporter calls %v, %d warnings", m, exp.added, warned())
	}
	// The device was re-created: 101.
	m := create()
	if len(m.Errors) != 0 || len(m.Created) != 1 || m.Created[0].GetIfindex() != 101 {
		t.Fatalf("adopt of the re-created device: %+v", m)
	}
	if len(exp.added) != 2 || exp.enabled["blue"].RD != "65000:1" {
		t.Fatalf("exporter calls = %v, want the binding of blue again", exp.added)
	}
	if warned() != 1 {
		t.Errorf("warnings naming the SID left on the old ifindex = %d, want 1 (%v)", warned(), logs.All())
	}

	// Re-created again (102), and the exporter refuses: the VRF comes back
	// with the cause.
	exp.addErr = fmt.Errorf("locator gone")
	m = create()
	if len(m.Created) != 1 || len(m.Errors) != 1 || !strings.Contains(m.Errors[0].Reason, "locator gone") {
		t.Fatalf("failed hand-over: %+v, want the VRF and an error naming the cause", m)
	}
	// Repeating the create at the same ifindex retries the hand-over. A
	// refusal there is not the create's: it is logged, and the create
	// succeeds.
	dev.next = 2
	refused := func() int { return logs.FilterMessageSnippet("auto-advertise refuses the binding").Len() }
	if m := create(); len(m.Errors) != 0 || len(m.Created) != 1 || m.Created[0].GetIfindex() != 102 || refused() != 1 {
		t.Fatalf("repeated create, still refused: %+v, %d warnings; want the VRF, no error and one warning", m, refused())
	}
	exp.addErr = nil
	dev.next = 2
	if m := create(); len(m.Errors) != 0 || m.Created[0].GetIfindex() != 102 || exp.enabled["blue"].RD != "65000:1" {
		t.Fatalf("repeated create: %+v, exporter %v; want the binding handed over", m, exp.enabled)
	}
}

// The IRB facets whose L3 VRF is the re-created bound VRF are set up again
// on the new device: the SVI is enslaved to it, the IRB gateway carries its
// ifindex, and the IRB-only SIDs are made again.
func TestVrfServer_CreateResyncsIRBOnARecreatedL3VRF(t *testing.T) {
	vrfBgpMgr := vrfbgp.NewManager()
	mgr := vrfBgpMgr.VRF()
	var events []string
	bridges := &fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 60}, events: &events}
	l3Prov := &fakeL3Provider{}
	coord := NewEvpnCoordinator(&fakeEvpnIRBExporter{}, testFacetResolver(mgr), func(...int) error { return nil }, zap.NewNop())
	coord.SetIRB(mgr, vrfBgpMgr, l3Prov, &fakeNeighReg{})
	prog := &fakeProgrammer{}
	irbs := &fakeIRBOps{}
	s := NewVrfServer(mgr, prog, &fakeVrfDeviceOps{}, &fakeSidTable{}, vrfBgpMgr, bridges, &fakeFdbRegistrar{events: &events}, coord, nil, nil, nil)
	s.SetIRBOps(irbs)
	ctx := context.Background()
	createL3 := func() {
		t.Helper()
		resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("VrfCreate: %v %+v", err, resp)
		}
	}
	createL3()
	if err := vrfBgpMgr.Bind(vrfbgp.Binding{VRFName: "tenant-a", RD: "65000:1", ExportRTs: []string{"65000:200"}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if _, err := s.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	if _, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach: %v", err)
	}
	l3Prov.ensured = nil
	irbs.configured = nil
	createL3() // the device is re-created: ifindex 101
	if !slices.Equal(l3Prov.ensured, []string{"tenant-a"}) {
		t.Fatalf("IRB L3 SIDs ensured for %v, want [tenant-a]", l3Prov.ensured)
	}
	// The SVI is enslaved to the new device again, and the gateway carries
	// its ifindex.
	if len(irbs.configured) != 1 || !strings.HasPrefix(irbs.configured[0], "br100:tenant-a:") {
		t.Fatalf("IRB configured again = %v, want br100 into tenant-a", irbs.configured)
	}
	if len(prog.irbGateways) != 1 {
		t.Fatalf("IRB gateways = %v, want one", prog.irbGateways)
	}
	for _, gw := range prog.irbGateways {
		if gw.L3VrfIfindex != 101 || gw.SviIfindex != 60 {
			t.Fatalf("IRB gateway = %+v, want the L3 VRF at 101 and the SVI at 60", gw)
		}
	}
}

// A re-attach that adopts the bridge under a new ifindex (it was re-created
// outside Vinbero) moves the FDB watcher and the IRB's SVI neighbour watch
// to the new ifindex and lets go of the old one, which the kernel may give
// to another device, and sets the IRB up again on the new bridge.
func TestVrfServer_BridgeReattachMovesWatchersToARecreatedBridge(t *testing.T) {
	s, bridges, fdb, _, events := newTestVrfServerBridge(nil)
	neigh := &fakeNeighReg{}
	irbs := &fakeIRBOps{}
	prog := &fakeProgrammer{}
	s.prog = prog
	s.SetIRBOps(irbs)
	s.SetNeighWatcher(neigh)
	ctx := context.Background()
	attach := func() {
		t.Helper()
		if _, err := s.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
		})); err != nil {
			t.Fatalf("VrfBridgeAttach: %v", err)
		}
	}
	if _, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}}})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	attach()
	if _, err := s.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach: %v", err)
	}
	if neigh.registered[42] != 100 {
		t.Fatalf("SVI watch = %v, want 42", neigh.registered)
	}
	// The same ifindex: nothing is let go.
	attach()
	if slices.Contains(*events, "unregister:42") || slices.Contains(neigh.unregistered, 42) {
		t.Fatalf("a re-attach at the same ifindex let go of it: %v, %v", *events, neigh.unregistered)
	}
	irbs.configured = nil
	bridges.ifindexes["br100"] = 77
	attach()
	if len(irbs.configured) != 1 || !strings.HasPrefix(irbs.configured[0], "br100:tenant-a:") {
		t.Fatalf("IRB configured again = %v, want br100 into tenant-a", irbs.configured)
	}
	if len(prog.irbGateways) != 1 {
		t.Fatalf("IRB gateways = %v, want one", prog.irbGateways)
	}
	for _, gw := range prog.irbGateways {
		if gw.SviIfindex != 77 {
			t.Fatalf("IRB gateway = %+v, want the SVI at 77", gw)
		}
	}
	if fdb.byBd[100] != 77 || !slices.Contains(*events, "unregister:42") {
		t.Fatalf("FDB watch: %v, events %v; want 77 registered and 42 let go", fdb.byBd, *events)
	}
	if neigh.registered[77] != 100 || !slices.Contains(neigh.unregistered, 42) {
		t.Fatalf("SVI watch: registered %v, unregistered %v; want 77 and 42 let go", neigh.registered, neigh.unregistered)
	}
}

// When the kernel already gave the old ifindex to another managed bridge,
// the re-attach leaves that bridge's FDB watch alone; its own SVI watch on
// the old ifindex goes, since the other bridge has no IRB.
func TestVrfServer_BridgeReattachKeepsAnotherBridgesWatch(t *testing.T) {
	s, bridges, _, _, events := newTestVrfServerBridge(nil)
	neigh := &fakeNeighReg{}
	s.SetIRBOps(&fakeIRBOps{})
	s.SetNeighWatcher(neigh)
	if _, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}}})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	attach := func() {
		t.Helper()
		if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
		})); err != nil {
			t.Fatalf("VrfBridgeAttach: %v", err)
		}
	}
	attach()
	if _, err := s.VrfIrbAttach(context.Background(), connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb:     &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24"},
	})); err != nil {
		t.Fatalf("VrfIrbAttach: %v", err)
	}
	bridges.ifindexes["br100"] = 77
	if _, err := s.mgr.SetBridge("evi-200", vrf.Bridge{Name: "br200", BdID: 200, Ifindex: 42}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	attach()
	if slices.Contains(*events, "unregister:42") {
		t.Fatalf("events = %v: the re-attach let go of br200's ifindex", *events)
	}
	if !slices.Contains(neigh.unregistered, 42) || neigh.registered[77] != 100 {
		t.Fatalf("SVI watch: registered %v, unregistered %v; want 77 and 42 let go", neigh.registered, neigh.unregistered)
	}
}

// A create at the ifindex the record has still reports a refusal that
// leaves auto-advertise off the device: the exporter still advertising on
// the old ifindex after an earlier create moved the device, or a refusal
// that disabled a VRF it advertised. A refusal that leaves the VRF
// advertised on the device is only logged.
func TestVrfServer_RepeatedCreateReportsARefusalThatLeavesTheDevice(t *testing.T) {
	binding := vrfbgp.Binding{VRFName: "blue", RD: "65000:1", DefaultLocator: "LOC1", Redistribute: []string{"static"}}
	setup := func(t *testing.T) (*VrfServer, *fakeVrfExporter, *fakeVrfDeviceOps, func() *v1.VrfCreateResponse) {
		t.Helper()
		s, _, dev := newTestVrfServerFull()
		exp := &fakeVrfExporter{ifindex: map[string]uint32{}}
		s.SetExporter(exp)
		create := func() *v1.VrfCreateResponse {
			t.Helper()
			resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
				Vrfs: []*v1.Vrf{{Name: "blue", TableId: 100}},
			}))
			if err != nil {
				t.Fatalf("VrfCreate: %v", err)
			}
			return resp.Msg
		}
		if m := create(); len(m.Errors) != 0 { // ifindex 100
			t.Fatalf("first create: %+v", m)
		}
		s.bindings.(*fakeBindings).bindings = map[string]vrfbgp.Binding{"blue": binding}
		exp.enabled = map[string]vrfbgp.Binding{"blue": binding}
		exp.ifindex["blue"] = 100
		return s, exp, dev, create
	}

	t.Run("still on the old ifindex", func(t *testing.T) {
		_, exp, dev, create := setup(t)
		exp.addErr, exp.keepOnErr = fmt.Errorf("locator gone"), true
		if m := create(); len(m.Errors) != 1 || m.Created[0].GetIfindex() != 101 { // the device was re-created
			t.Fatalf("create at a new ifindex: %+v, want the error", m)
		}
		dev.next = 1
		if m := create(); len(m.Errors) != 1 || !strings.Contains(m.Errors[0].Reason, "locator gone") {
			t.Fatalf("repeated create: %+v, want the error while the exporter is on ifindex 100", m)
		}
	})
	t.Run("disabled by the refusal", func(t *testing.T) {
		_, exp, dev, create := setup(t)
		exp.addErr = fmt.Errorf("install End.DT4 SID: full")
		dev.next = 0
		if m := create(); len(m.Errors) != 1 || m.Created[0].GetIfindex() != 100 {
			t.Fatalf("create: %+v, want the error of a refusal that disabled the VRF", m)
		}
	})
	t.Run("kept on the device", func(t *testing.T) {
		_, exp, dev, create := setup(t)
		exp.addErr, exp.keepOnErr = fmt.Errorf("locator gone"), true
		dev.next = 0
		if m := create(); len(m.Errors) != 0 {
			t.Fatalf("create: %+v, want no error while the exporter advertises on ifindex 100", m)
		}
	})
}
