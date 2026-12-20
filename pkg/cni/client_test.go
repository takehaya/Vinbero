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

type fakeVrfClient struct {
	vinberov1connect.VrfServiceClient
	removeErr error // the context error VrfAcRemove saw
	vrfs      []*v1.Vrf
	creates   int
	deletes   []string
	deleteErr []*v1.OperationError
}

func (f *fakeVrfClient) VrfShow(context.Context, *connect.Request[v1.VrfShowRequest]) (*connect.Response[v1.VrfShowResponse], error) {
	return connect.NewResponse(&v1.VrfShowResponse{Vrfs: f.vrfs}), nil
}

func (f *fakeVrfClient) VrfCreate(context.Context, *connect.Request[v1.VrfCreateRequest]) (*connect.Response[v1.VrfCreateResponse], error) {
	f.creates++
	return connect.NewResponse(&v1.VrfCreateResponse{Created: []*v1.Vrf{{Name: "tenant-a", TableId: 100, Ifindex: 7}}}), nil
}

func (f *fakeVrfClient) VrfDelete(_ context.Context, req *connect.Request[v1.VrfDeleteRequest]) (*connect.Response[v1.VrfDeleteResponse], error) {
	f.deletes = append(f.deletes, req.Msg.GetNames()...)
	return connect.NewResponse(&v1.VrfDeleteResponse{Errors: f.deleteErr}), nil
}

func (f *fakeVrfClient) VrfAcRemove(ctx context.Context, _ *connect.Request[v1.VrfAcRemoveRequest]) (*connect.Response[v1.VrfAcRemoveResponse], error) {
	f.removeErr = ctx.Err()
	return connect.NewResponse(&v1.VrfAcRemoveResponse{}), nil
}

type hungDeviceClient struct {
	vinberov1connect.DeviceServiceClient
}

func (hungDeviceClient) DeviceDetach(ctx context.Context, _ *connect.Request[v1.DeviceDetachRequest]) (*connect.Response[v1.DeviceDetachResponse], error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A hung RPC fails alone: the next one gets its own time budget.
func TestRPCTimeoutIsPerCall(t *testing.T) {
	vrf := &fakeVrfClient{}
	d := &rpcDaemon{vrf: vrf, device: hungDeviceClient{}, timeout: 20 * time.Millisecond}
	ctx := context.Background()
	if err := d.DetachDevice(ctx, "vb0"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DetachDevice = %v, want DeadlineExceeded", err)
	}
	if err := d.RemoveAC(ctx, "tenant-a", "vb0"); err != nil {
		t.Fatalf("RemoveAC: %v", err)
	}
	if vrf.removeErr != nil {
		t.Errorf("RemoveAC ran with a spent context: %v", vrf.removeErr)
	}
}

// An existing VRF is left alone (VrfCreate would replace its device facet);
// another table is refused, and so is the table of another VRF, whether the
// VRF itself is there or not; a missing or deviceless VRF is created, and
// only the missing one counts as created here.
func TestEnsureVRF(t *testing.T) {
	a := &v1.Vrf{Name: "tenant-a", TableId: 100, Ifindex: 7}
	for _, tc := range []struct {
		name    string
		vrfs    []*v1.Vrf
		creates int
		created bool
		wantErr string
	}{
		{"missing", nil, 1, true, ""},
		{"deviceless", []*v1.Vrf{{Name: "tenant-a"}}, 1, false, ""},
		{"same table", []*v1.Vrf{a}, 0, false, ""},
		{"other table", []*v1.Vrf{{Name: "tenant-a", TableId: 200, Ifindex: 7}}, 0, false, "exists with table 200"},
		{"other vrf", []*v1.Vrf{{Name: "tenant-b", TableId: 200, Ifindex: 7}}, 1, true, ""},
		{"other vrf on the table", []*v1.Vrf{{Name: "tenant-b", TableId: 100, Ifindex: 7}}, 0, false, "already the table of vrf tenant-b"},
		{"both on the table", []*v1.Vrf{a, {Name: "tenant-b", TableId: 100, Ifindex: 8}}, 0, false, "already the table of vrf tenant-b"},
		{"bridge domain without a device", []*v1.Vrf{{Name: "tenant-b", TableId: 100}}, 1, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vrf := &fakeVrfClient{vrfs: tc.vrfs}
			d := &rpcDaemon{vrf: vrf, timeout: time.Second}
			ensured, created, err := d.EnsureVRF(context.Background(), "tenant-a", 100)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
			if (ensured == 7) != (err == nil) {
				t.Errorf("ifindex = %d, %v", ensured, err)
			}
			if vrf.creates != tc.creates || created != tc.created {
				t.Errorf("creates = %d, created %v, want %d, %v", vrf.creates, created, tc.creates, tc.created)
			}
			// The check without the lock agrees.
			ifindex, rerr := d.VRFReady(context.Background(), "tenant-a", 100)
			if (rerr != nil) != (tc.wantErr != "") || (ifindex == 7) != (err == nil && tc.creates == 0) {
				t.Errorf("VRFReady = %v, %v", ifindex, rerr)
			}
		})
	}
}

func TestDeleteVRF(t *testing.T) {
	vrf := &fakeVrfClient{}
	d := &rpcDaemon{vrf: vrf, timeout: time.Second}
	if err := d.DeleteVRF(context.Background(), "tenant-a"); err != nil || !slices.Equal(vrf.deletes, []string{"tenant-a"}) {
		t.Errorf("DeleteVRF = %v, deleted %v", err, vrf.deletes)
	}
	vrf.deleteErr = []*v1.OperationError{{TriggerPrefix: "tenant-a", Reason: "in use"}}
	if err := d.DeleteVRF(context.Background(), "tenant-a"); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("refused DeleteVRF = %v", err)
	}
}

// dumpCountingVrfClient answers VrfShow like vinberod and counts the
// requests that make vinberod read every interface of the host (those that
// do not skip the member check).
type dumpCountingVrfClient struct {
	fakeVrfClient
	dumps int
}

func (f *dumpCountingVrfClient) VrfShow(ctx context.Context, req *connect.Request[v1.VrfShowRequest]) (*connect.Response[v1.VrfShowResponse], error) {
	if !req.Msg.GetSkipMemberCheck() {
		f.dumps++
	}
	return f.fakeVrfClient.VrfShow(ctx, req)
}

// The VRF checks of a pod ADD (L3 and L2) do not make vinberod dump the
// host's links, and still see the VRF and bridge as before.
func TestEnsureChecksDoNotDumpLinks(t *testing.T) {
	vrf := &dumpCountingVrfClient{fakeVrfClient: fakeVrfClient{vrfs: []*v1.Vrf{{
		Name: "tenant-a", TableId: 100, Ifindex: 7,
		Bridge: &v1.Bridge{Name: "br-a", BdId: 10},
	}}}}
	d := &rpcDaemon{vrf: vrf, timeout: time.Second}
	ctx := context.Background()
	if _, _, err := d.EnsureVRF(ctx, "tenant-a", 100); err != nil || vrf.creates != 0 {
		t.Fatalf("EnsureVRF = %v, creates %d", err, vrf.creates)
	}
	if _, err := d.EnsureBridgeDomain(ctx, "tenant-a", "br-a", 10); err != nil {
		t.Fatalf("EnsureBridgeDomain = %v", err)
	}
	if vrf.dumps != 0 {
		t.Errorf("%d VrfShow requests asked vinberod for the member check (a full link dump)", vrf.dumps)
	}
}
