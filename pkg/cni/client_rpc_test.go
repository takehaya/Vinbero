package cni

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

// fakeVrfBgp answers VrfBgpList and VrfBgpBind and keeps the bind requests.
type fakeVrfBgp struct {
	vinberov1connect.VrfBgpServiceClient
	bindings []*v1.VrfBgpBinding
	listErr  error
	binds    []*v1.VrfBgpBindRequest
	bindErr  error
	bindErrs []*v1.OperationError
}

func (f *fakeVrfBgp) VrfBgpList(context.Context, *connect.Request[v1.VrfBgpListRequest]) (*connect.Response[v1.VrfBgpListResponse], error) {
	return connect.NewResponse(&v1.VrfBgpListResponse{Bindings: f.bindings}), f.listErr
}

func (f *fakeVrfBgp) VrfBgpBind(_ context.Context, req *connect.Request[v1.VrfBgpBindRequest]) (*connect.Response[v1.VrfBgpBindResponse], error) {
	f.binds = append(f.binds, req.Msg)
	return connect.NewResponse(&v1.VrfBgpBindResponse{Errors: f.bindErrs}), f.bindErr
}

// The plugin keeps a binding that already advertises the pod routes as
// configured, and refuses one that would not: it never rewrites a binding.
func TestEnsureBindingChecksAnExistingBinding(t *testing.T) {
	const (
		rd  = "65000:100"
		loc = "LOC1"
	)
	want := Binding{
		VRF: "tenant-a", RD: rd, Locator: loc, Redistribute: []string{"static"},
		RTs: []RouteTarget{
			{Family: "vpnv4", RT: "65000:10"},
			{Family: "evpn", RT: "65000:20", Direction: "import"},
		},
	}
	limited := want
	limited.MaxPrefixes = 10

	// matching is the binding the configuration describes, as vinberod
	// reports it (an empty direction on vpnv4 reads as both).
	matching := func() *v1.VrfBgpBinding {
		return &v1.VrfBgpBinding{
			VrfName: "tenant-a", Rd: rd, DefaultLocator: loc,
			Redistribute: []string{"static"},
			Families: map[string]*v1.VrfBgpFamily{
				"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:10"}}},
				"evpn":  {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:20", Direction: "import"}}},
			},
		}
	}

	for _, tc := range []struct {
		name      string
		want      Binding
		existing  func() []*v1.VrfBgpBinding
		listErr   error
		bindErr   error
		bindErrs  []*v1.OperationError
		wantErr   string
		wantBinds int
	}{
		{
			name: "matching binding is kept",
			want: want, existing: func() []*v1.VrfBgpBinding { return []*v1.VrfBgpBinding{matching()} },
		},
		{
			name: "extra redistribution is fine",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.Redistribute = []string{"connected", "static"}
				return []*v1.VrfBgpBinding{b}
			},
		},
		{
			name: "another rd",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.Rd = "65000:999"
				return []*v1.VrfBgpBinding{b}
			},
			wantErr: "rd",
		},
		{
			name: "another locator",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.DefaultLocator = "LOC2"
				return []*v1.VrfBgpBinding{b}
			},
			wantErr: "locator",
		},
		{
			name: "no static redistribution",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.Redistribute = []string{"connected"}
				return []*v1.VrfBgpBinding{b}
			},
			wantErr: "redistribute",
		},
		{
			name: "another maxPrefixes",
			want: limited,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.MaxPrefixes = 20
				return []*v1.VrfBgpBinding{b}
			},
			wantErr: "maxPrefixes",
		},
		{
			name: "any maxPrefixes when the configuration sets none",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.MaxPrefixes = 20
				return []*v1.VrfBgpBinding{b}
			},
		},
		{
			name: "another route target",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.Families["vpnv4"].RouteTargets[0].Rt = "65000:99"
				return []*v1.VrfBgpBinding{b}
			},
			wantErr: "route targets",
		},
		{
			name: "a family the configuration names is missing",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				delete(b.Families, "evpn")
				return []*v1.VrfBgpBinding{b}
			},
			wantErr: "route targets",
		},
		{
			name: "a family the configuration does not name is left alone",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.Families["vpnv6"] = &v1.VrfBgpFamily{
					RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:777", Direction: "both"}},
				}
				return []*v1.VrfBgpBinding{b}
			},
		},
		{
			name: "another direction",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.Families["evpn"].RouteTargets[0].Direction = "both"
				return []*v1.VrfBgpBinding{b}
			},
			wantErr: "route targets",
		},
		{
			name: "another vrf's binding is no binding of this one",
			want: want,
			existing: func() []*v1.VrfBgpBinding {
				b := matching()
				b.VrfName = "tenant-b"
				return []*v1.VrfBgpBinding{b}
			},
			wantBinds: 1,
		},
		{
			name: "list failure",
			want: want, listErr: errors.New("boom"), wantErr: "VrfBgpList",
		},
		{
			name: "bind failure",
			want: want, bindErr: errors.New("boom"), wantErr: "VrfBgpBind", wantBinds: 1,
		},
		{
			name: "per-target errors are all reported",
			want: want,
			bindErrs: []*v1.OperationError{
				{Reason: "bd 7 is not declared"},
				{Reason: "rt 65000:1 is used elsewhere"},
			},
			wantErr: "bd 7 is not declared; rt 65000:1 is used elsewhere", wantBinds: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeVrfBgp{listErr: tc.listErr, bindErr: tc.bindErr, bindErrs: tc.bindErrs}
			if tc.existing != nil {
				fake.bindings = tc.existing()
			}
			d := &rpcDaemon{vrfBgp: fake, timeout: time.Second}
			err := d.EnsureBinding(context.Background(), tc.want)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("EnsureBinding: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("EnsureBinding = %v, want error containing %q", err, tc.wantErr)
			}
			if len(fake.binds) != tc.wantBinds {
				t.Errorf("binds = %d, want %d", len(fake.binds), tc.wantBinds)
			}
			// A refusal of the binding the VRF has says that it is bound.
			if want := tc.existing != nil && tc.wantErr != ""; hasBinding(err) != want {
				t.Errorf("EnsureBinding = %v: says the VRF is bound %v, want %v", err, hasBinding(err), want)
			}
		})
	}
}

// A VRF without a binding gets exactly the one the configuration describes,
// with the route targets grouped by family and their directions kept.
func TestEnsureBindingSendsTheConfiguredBinding(t *testing.T) {
	b := Binding{
		VRF: "tenant-a", RD: "65000:100", Locator: "LOC1", MaxPrefixes: 10,
		Redistribute: []string{"static"},
		RTs: []RouteTarget{
			{Family: "vpnv4", RT: "65000:10"},
			{Family: "vpnv4", RT: "65000:11", Direction: "export"},
			{Family: "evpn", RT: "65000:20", Direction: "import"},
		},
	}
	fake := &fakeVrfBgp{}
	d := &rpcDaemon{vrfBgp: fake, timeout: time.Second}
	if err := d.EnsureBinding(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if len(fake.binds) != 1 || len(fake.binds[0].GetBindings()) != 1 {
		t.Fatalf("bind requests = %+v", fake.binds)
	}
	got := fake.binds[0].GetBindings()[0]
	if got.GetVrfName() != "tenant-a" || got.GetRd() != "65000:100" || got.GetDefaultLocator() != "LOC1" ||
		got.GetMaxPrefixes() != 10 || !slices.Equal(got.GetRedistribute(), []string{"static"}) {
		t.Errorf("binding = %+v", got)
	}
	families := got.GetFamilies()
	if len(families) != 2 {
		t.Fatalf("families = %v", families)
	}
	v4 := families["vpnv4"].GetRouteTargets()
	if len(v4) != 2 || v4[0].GetRt() != "65000:10" || v4[0].GetDirection() != "" ||
		v4[1].GetRt() != "65000:11" || v4[1].GetDirection() != "export" {
		t.Errorf("vpnv4 route targets = %+v", v4)
	}
	evpn := families["evpn"].GetRouteTargets()
	if len(evpn) != 1 || evpn[0].GetRt() != "65000:20" || evpn[0].GetDirection() != "import" {
		t.Errorf("evpn route targets = %+v", evpn)
	}
}

// A direction of "import" or "export" may match only that direction; an
// empty direction means both.
func TestCheckBindingRouteTargetDirection(t *testing.T) {
	for _, tc := range []struct {
		name, want, have string
		ok               bool
	}{
		{"empty means both", "", "both", true},
		{"import matches import", "import", "import", true},
		{"export matches export", "export", "export", true},
		{"export does not match import", "export", "import", false},
		{"both does not match import", "both", "import", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := Binding{
				VRF: "v", RD: "1:1", Locator: "L",
				RTs: []RouteTarget{{Family: "vpnv4", RT: "65000:1", Direction: tc.want}},
			}
			cur := &v1.VrfBgpBinding{
				VrfName: "v", Rd: "1:1", DefaultLocator: "L",
				Families: map[string]*v1.VrfBgpFamily{
					"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:1", Direction: tc.have}}},
				},
			}
			if err := checkBinding(cur, want); (err == nil) != tc.ok {
				t.Errorf("checkBinding = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// fakeVrfShow answers VrfShow and records the bridge-member calls.
type fakeVrfShow struct {
	vinberov1connect.VrfServiceClient
	vrfs    []*v1.Vrf
	showErr error

	memberAddReq    *v1.VrfBridgeMemberAddRequest
	memberAddErr    error
	memberRemoveReq *v1.VrfBridgeMemberRemoveRequest
	memberRemoveErr error
}

func (f *fakeVrfShow) VrfShow(context.Context, *connect.Request[v1.VrfShowRequest]) (*connect.Response[v1.VrfShowResponse], error) {
	return connect.NewResponse(&v1.VrfShowResponse{Vrfs: f.vrfs}), f.showErr
}

func (f *fakeVrfShow) VrfBridgeMemberAdd(_ context.Context, req *connect.Request[v1.VrfBridgeMemberAddRequest]) (*connect.Response[v1.VrfBridgeMemberAddResponse], error) {
	f.memberAddReq = req.Msg
	return connect.NewResponse(&v1.VrfBridgeMemberAddResponse{}), f.memberAddErr
}

func (f *fakeVrfShow) VrfBridgeMemberRemove(_ context.Context, req *connect.Request[v1.VrfBridgeMemberRemoveRequest]) (*connect.Response[v1.VrfBridgeMemberRemoveResponse], error) {
	f.memberRemoveReq = req.Msg
	return connect.NewResponse(&v1.VrfBridgeMemberRemoveResponse{}), f.memberRemoveErr
}

// The bridge domain is declared in vinberod's config: the plugin accepts the
// configured name and bd_id, without an IRB, and refuses everything else.
func TestEnsureBridgeDomain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		vrfs    []*v1.Vrf
		showErr error
		wantErr string
	}{
		{"matching", []*v1.Vrf{{Name: "tenant-l2", Bridge: &v1.Bridge{Name: "br-l2", BdId: 100, Ifindex: 9}}}, nil, ""},
		{"another vrf", []*v1.Vrf{{Name: "tenant-b", Bridge: &v1.Bridge{Name: "br-l2", BdId: 100}}}, nil, "does not exist"},
		{"no bridge", []*v1.Vrf{{Name: "tenant-l2"}}, nil, "no bridge domain"},
		{"another bridge", []*v1.Vrf{{Name: "tenant-l2", Bridge: &v1.Bridge{Name: "br-x", BdId: 100}}}, nil, "has bridge"},
		{"another bd id", []*v1.Vrf{{Name: "tenant-l2", Bridge: &v1.Bridge{Name: "br-l2", BdId: 200}}}, nil, "bd_id"},
		// The bridge of an IRB gateway: hardening it would take the
		// gateway's addresses and its ARP and ND off the node.
		{"irb", []*v1.Vrf{{Name: "tenant-l2", Bridge: &v1.Bridge{Name: "br-l2", BdId: 100, Ifindex: 9},
			Irb: &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "00:00:5e:00:01:01", AnycastIpv4: "10.10.0.1/24"}}}, nil,
			"carries an EVPN IRB gateway"},
		{"show failure", nil, errors.New("boom"), "VrfShow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &rpcDaemon{vrf: &fakeVrfShow{vrfs: tc.vrfs, showErr: tc.showErr}, timeout: time.Second}
			ifindex, err := d.EnsureBridgeDomain(context.Background(), "tenant-l2", "br-l2", 100)
			if tc.wantErr == "" {
				if err != nil || ifindex != 9 {
					t.Fatalf("EnsureBridgeDomain = %d, %v; want vinberod's ifindex 9", ifindex, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("EnsureBridgeDomain = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestBridgeMemberCalls(t *testing.T) {
	fake := &fakeVrfShow{}
	d := &rpcDaemon{vrf: fake, timeout: time.Second}
	ctx := context.Background()
	if err := d.AddBridgeMember(ctx, "tenant-l2", "vb1"); err != nil {
		t.Fatal(err)
	}
	if fake.memberAddReq.GetVrfName() != "tenant-l2" || fake.memberAddReq.GetInterfaceName() != "vb1" {
		t.Errorf("member add request = %+v", fake.memberAddReq)
	}
	if err := d.RemoveBridgeMember(ctx, "tenant-l2", "vb1"); err != nil {
		t.Fatal(err)
	}
	if fake.memberRemoveReq.GetVrfName() != "tenant-l2" || fake.memberRemoveReq.GetInterfaceName() != "vb1" {
		t.Errorf("member remove request = %+v", fake.memberRemoveReq)
	}

	// A port that is gone, or never a member, is already removed.
	fake.memberRemoveErr = connect.NewError(connect.CodeNotFound, errors.New("no such interface"))
	if err := d.RemoveBridgeMember(ctx, "tenant-l2", "vb1"); err != nil {
		t.Errorf("RemoveBridgeMember of a missing port: %v", err)
	}
	fake.memberRemoveErr = connect.NewError(connect.CodeInternal, errors.New("boom"))
	if err := d.RemoveBridgeMember(ctx, "tenant-l2", "vb1"); err == nil || !strings.Contains(err.Error(), "VrfBridgeMemberRemove") {
		t.Errorf("RemoveBridgeMember = %v", err)
	}
	fake.memberAddErr = connect.NewError(connect.CodeInternal, errors.New("boom"))
	if err := d.AddBridgeMember(ctx, "tenant-l2", "vb1"); err == nil || !strings.Contains(err.Error(), "VrfBridgeMemberAdd") {
		t.Errorf("AddBridgeMember = %v", err)
	}
}

// fakeDeviceRPC answers the device RPCs and keeps their requests.
type fakeDeviceRPC struct {
	vinberov1connect.DeviceServiceClient
	devices   []*v1.Device
	attachReq *v1.DeviceAttachRequest
	attachErr error
	detachReq *v1.DeviceDetachRequest
	detachErr error
	listErr   error
}

func (f *fakeDeviceRPC) DeviceAttach(_ context.Context, req *connect.Request[v1.DeviceAttachRequest]) (*connect.Response[v1.DeviceAttachResponse], error) {
	f.attachReq = req.Msg
	return connect.NewResponse(&v1.DeviceAttachResponse{}), f.attachErr
}

func (f *fakeDeviceRPC) DeviceDetach(_ context.Context, req *connect.Request[v1.DeviceDetachRequest]) (*connect.Response[v1.DeviceDetachResponse], error) {
	f.detachReq = req.Msg
	return connect.NewResponse(&v1.DeviceDetachResponse{}), f.detachErr
}

func (f *fakeDeviceRPC) DeviceList(context.Context, *connect.Request[v1.DeviceListRequest]) (*connect.Response[v1.DeviceListResponse], error) {
	return connect.NewResponse(&v1.DeviceListResponse{Devices: f.devices}), f.listErr
}

func TestDeviceCalls(t *testing.T) {
	fake := &fakeDeviceRPC{}
	d := &rpcDaemon{device: fake, timeout: time.Second}
	ctx := context.Background()
	if err := d.AttachDevice(ctx, "vb1", "driver"); err != nil {
		t.Fatal(err)
	}
	if fake.attachReq.GetName() != "vb1" || fake.attachReq.GetMode() != "driver" {
		t.Errorf("attach request = %+v", fake.attachReq)
	}
	fake.attachErr = connect.NewError(connect.CodeInternal, errors.New("boom"))
	if err := d.AttachDevice(ctx, "vb1", "driver"); err == nil || !strings.Contains(err.Error(), "DeviceAttach vb1") {
		t.Errorf("AttachDevice = %v", err)
	}

	if err := d.DetachDevice(ctx, "vb1"); err != nil {
		t.Fatal(err)
	}
	if fake.detachReq.GetName() != "vb1" {
		t.Errorf("detach request = %+v", fake.detachReq)
	}
	// Already detached: not found is the goal.
	fake.detachErr = connect.NewError(connect.CodeNotFound, errors.New("no such device"))
	if err := d.DetachDevice(ctx, "vb1"); err != nil {
		t.Errorf("DetachDevice of a missing device: %v", err)
	}
	fake.detachErr = connect.NewError(connect.CodeInternal, errors.New("boom"))
	if err := d.DetachDevice(ctx, "vb1"); err == nil || !strings.Contains(err.Error(), "DeviceDetach vb1") {
		t.Errorf("DetachDevice = %v", err)
	}

	for _, tc := range []struct {
		name    string
		devices []*v1.Device
		listErr error
		want    bool
		wantErr string
	}{
		{"listed", []*v1.Device{{Name: "vb0"}, {Name: "vb1"}}, nil, true, ""},
		{"not listed", []*v1.Device{{Name: "vb0"}}, nil, false, ""},
		{"no devices", nil, nil, false, ""},
		{"list failure", nil, errors.New("boom"), false, "DeviceList"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &rpcDaemon{device: &fakeDeviceRPC{devices: tc.devices, listErr: tc.listErr}, timeout: time.Second}
			got, err := d.DeviceAttached(ctx, "vb1")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("DeviceAttached = %v, %v", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("DeviceAttached = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// fakeHL2 answers the bridge-domain circuit RPCs and keeps their requests.
type fakeHL2 struct {
	vinberov1connect.HeadendL2ServiceClient
	entries    []*v1.HeadendL2
	createReq  *v1.HeadendL2CreateRequest
	createErr  error
	createErrs []*v1.OperationError
	deleteReq  *v1.HeadendL2DeleteRequest
	deleteErr  error
	deleteErrs []*v1.OperationError
	listErr    error
}

func (f *fakeHL2) HeadendL2Create(_ context.Context, req *connect.Request[v1.HeadendL2CreateRequest]) (*connect.Response[v1.HeadendL2CreateResponse], error) {
	f.createReq = req.Msg
	return connect.NewResponse(&v1.HeadendL2CreateResponse{Errors: f.createErrs}), f.createErr
}

func (f *fakeHL2) HeadendL2Delete(_ context.Context, req *connect.Request[v1.HeadendL2DeleteRequest]) (*connect.Response[v1.HeadendL2DeleteResponse], error) {
	f.deleteReq = req.Msg
	return connect.NewResponse(&v1.HeadendL2DeleteResponse{Errors: f.deleteErrs}), f.deleteErr
}

func (f *fakeHL2) HeadendL2List(context.Context, *connect.Request[v1.HeadendL2ListRequest]) (*connect.Response[v1.HeadendL2ListResponse], error) {
	return connect.NewResponse(&v1.HeadendL2ListResponse{HeadendL2S: f.entries}), f.listErr
}

func TestCreateL2Circuit(t *testing.T) {
	fake := &fakeHL2{}
	d := &rpcDaemon{hl2: fake, timeout: time.Second}
	if err := d.CreateL2Circuit(context.Background(), "vb1", 100); err != nil {
		t.Fatal(err)
	}
	created := fake.createReq.GetHeadendL2S()
	if len(created) != 1 || created[0].GetInterfaceName() != "vb1" || created[0].GetVlanId() != 0 || created[0].GetBdId() != 100 {
		t.Fatalf("create request = %+v", fake.createReq)
	}

	fake.createErr = connect.NewError(connect.CodeInternal, errors.New("boom"))
	if err := d.CreateL2Circuit(context.Background(), "vb1", 100); err == nil || !strings.Contains(err.Error(), "HeadendL2Create vb1 bd 100") {
		t.Errorf("CreateL2Circuit = %v", err)
	}
	fake.createErr = nil
	fake.createErrs = []*v1.OperationError{{Reason: "bd 100 is not declared"}}
	if err := d.CreateL2Circuit(context.Background(), "vb1", 100); err == nil || !strings.Contains(err.Error(), "bd 100 is not declared") {
		t.Errorf("CreateL2Circuit with a per-target error = %v", err)
	}
}

func TestDeleteL2Circuit(t *testing.T) {
	fake := &fakeHL2{}
	d := &rpcDaemon{hl2: fake, timeout: time.Second}
	if err := d.DeleteL2Circuit(context.Background(), "vb1"); err != nil {
		t.Fatal(err)
	}
	targets := fake.deleteReq.GetTargets()
	if len(targets) != 1 || targets[0].GetInterfaceName() != "vb1" || targets[0].GetVlanId() != 0 {
		t.Fatalf("delete request = %+v", fake.deleteReq)
	}

	// A circuit the link watcher swept, or one on a vanished interface, is
	// already gone.
	fake.deleteErrs = []*v1.OperationError{{Reason: v1.ReasonNotFound + ": no circuit on vb1"}}
	if err := d.DeleteL2Circuit(context.Background(), "vb1"); err != nil {
		t.Errorf("DeleteL2Circuit of a missing circuit: %v", err)
	}
	fake.deleteErrs = []*v1.OperationError{{Reason: "bd 100 is not declared"}}
	if err := d.DeleteL2Circuit(context.Background(), "vb1"); err == nil || !strings.Contains(err.Error(), "bd 100 is not declared") {
		t.Errorf("DeleteL2Circuit with another per-target error = %v", err)
	}
	fake.deleteErrs = nil
	fake.deleteErr = connect.NewError(connect.CodeInternal, errors.New("boom"))
	if err := d.DeleteL2Circuit(context.Background(), "vb1"); err == nil || !strings.Contains(err.Error(), "HeadendL2Delete vb1") {
		t.Errorf("DeleteL2Circuit = %v", err)
	}
}

func TestL2CircuitPresent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []*v1.HeadendL2
		listErr error
		want    bool
		wantErr string
	}{
		{"matching", []*v1.HeadendL2{
			{InterfaceName: "vb2", VlanId: 0, BdId: 100},
			{InterfaceName: "vb1", VlanId: 0, BdId: 100},
		}, nil, true, ""},
		{"another bd", []*v1.HeadendL2{{InterfaceName: "vb1", VlanId: 0, BdId: 200}}, nil, false, ""},
		{"another vlan", []*v1.HeadendL2{{InterfaceName: "vb1", VlanId: 5, BdId: 100}}, nil, false, ""},
		{"another interface", []*v1.HeadendL2{{InterfaceName: "vb2", VlanId: 0, BdId: 100}}, nil, false, ""},
		{"none", nil, nil, false, ""},
		{"list failure", nil, errors.New("boom"), false, "HeadendL2List"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &rpcDaemon{hl2: &fakeHL2{entries: tc.entries, listErr: tc.listErr}, timeout: time.Second}
			got, err := d.L2CircuitPresent(context.Background(), "vb1", 100)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("L2CircuitPresent = %v, %v", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("L2CircuitPresent = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// An RD or route target that cannot be advertised fails the ADD even when the
// VRF is bound with the same one.
func TestEnsureBindingRefusesUnencodableValues(t *testing.T) {
	for _, bad := range []string{"rd", "rt"} {
		want := Binding{VRF: "v", RD: "65000:1", Locator: "LOC1", RTs: []RouteTarget{{Family: "vpnv4", RT: "65000:100"}}}
		if bad == "rd" {
			want.RD = "70000:65536"
		} else {
			want.RTs[0].RT = "192.0.2.1:65536"
		}
		cur := bindingProto(want.RD, want.Locator, "static")
		cur.VrfName = want.VRF
		cur.Families = map[string]*v1.VrfBgpFamily{"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: want.RTs[0].RT, Direction: "both"}}}}
		d := &rpcDaemon{vrfBgp: &fakeVrfBgp{bindings: []*v1.VrfBgpBinding{cur}}, timeout: time.Second}
		if err := d.EnsureBinding(context.Background(), want); err == nil || !strings.Contains(err.Error(), ":65536") {
			t.Errorf("%s: EnsureBinding = %v, want an error that names the value", bad, err)
		}
	}
}
