package server

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// failingResetPolicyController applies assignment changes and then fails the
// soft reset asked for after them, as a session does when a dynamic neighbor
// left GoBGP between the change and the reset.
type failingResetPolicyController struct {
	*fakePolicyController
}

var errResetPeerGone = errors.New("neighbor that has 192.0.2.30 doesn't exist")

func (f *failingResetPolicyController) SetPolicyAssignment(ctx context.Context, a bgp.PolicyAssignment, softReset bool) error {
	if err := f.fakePolicyController.SetPolicyAssignment(ctx, a, softReset); err != nil {
		return err
	}
	if softReset {
		return fmt.Errorf("%w: %w", bgp.ErrPolicySoftResetFailed, errResetPeerGone)
	}
	return nil
}

func (f *failingResetPolicyController) DeletePolicyAssignment(ctx context.Context, target string, dir bgp.PolicyDirection, softReset bool) error {
	if err := f.fakePolicyController.DeletePolicyAssignment(ctx, target, dir, softReset); err != nil {
		return err
	}
	if softReset {
		return fmt.Errorf("%w: %w", bgp.ErrPolicySoftResetFailed, errResetPeerGone)
	}
	return nil
}

// An assignment change whose soft reset fails is in effect, so it must be
// recorded: otherwise a Set lives on without a record, and a Delete keeps the
// record while every retry answers NotFound.
func TestPolicyAssignmentChangeIsRecordedWhenOnlyItsSoftResetFails(t *testing.T) {
	ctx := context.Background()
	ctrl := &failingResetPolicyController{newFakePolicyController()}
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewBgpPolicyServer(ctrl, res, zap.NewNop())
	pol := bgp.RoutePolicy{
		Name: "pol",
		Statements: []bgp.PolicyStatement{{
			Name:    "10",
			Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}},
	}
	srv.SeedBootState(nil, nil, []bgp.RoutePolicy{pol}, nil, nil, nil)
	_ = ctrl.PutPolicy(ctx, pol)

	_, err = srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{
		Assignment: &v1.BgpPolicyAssignment{
			Target:        "192.0.2.30",
			Direction:     v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
			Policies:      []string{"pol"},
			DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT,
		},
		SoftReset: true,
	}))
	if !errors.Is(err, errResetPeerGone) {
		t.Fatalf("Set with a failing soft reset = %v, want the reset error", err)
	}
	if got := res.RuntimeBgpPolicyAssignments(); len(got) != 1 || got[0].Target != "192.0.2.30" {
		t.Fatalf("recorded assignments after Set = %+v, want the applied one", got)
	}

	_, err = srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target:    "192.0.2.30",
		Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
		SoftReset: true,
	}))
	if !errors.Is(err, errResetPeerGone) {
		t.Fatalf("Delete with a failing soft reset = %v, want the reset error", err)
	}
	if got := res.RuntimeBgpPolicyAssignments(); len(got) != 0 {
		t.Fatalf("recorded assignments after Delete = %+v, want none", got)
	}
	if len(ctrl.assignments) != 0 {
		t.Fatalf("controller assignments after Delete = %+v, want none", ctrl.assignments)
	}
}
