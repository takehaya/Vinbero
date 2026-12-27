package server

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// A saved policy and assignment the start left out pending are listed with
// their reason, kept by every save and deletable. An assignment
// may not newly name a pending policy, and putting the policy again
// installs it.
func TestBgpPolicyServer_PendingBootRecords(t *testing.T) {
	ctx := context.Background()
	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = sess.Stop(ctx) }()
	resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewBgpPolicyServer(sess, resMgr, zap.NewNop())
	pol := bgp.RoutePolicy{Name: "waiting", Statements: []bgp.PolicyStatement{{
		Name:       "10",
		Conditions: bgp.PolicyConditions{PrefixSet: &bgp.MatchSetRef{Name: "gone-set"}},
		Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
	}}}
	assign := bgp.PolicyAssignment{Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionExport, Policies: []string{"waiting"}, DefaultAction: bgp.RouteDispositionAccept}
	srv.SeedBootState(nil, nil, nil, []bgp.RoutePolicy{pol}, nil, []bgp.PolicyAssignment{assign})
	srv.SeedPendingBootState(map[string]string{"waiting": `prefix defined set "gone-set" is gone`},
		map[bgp.PolicyAssignmentKey]string{assign.Key(): `policy "waiting" is pending`}, nil)
	// The start installs the reject that stands in for the pending
	// assignment.
	if err := sess.SetPolicyAssignment(ctx, PendingAssignmentReject(assign.Key()), false); err != nil {
		t.Fatalf("SetPolicyAssignment of the stand-in: %v", err)
	}

	pols, err := srv.BgpPolicyList(ctx, connect.NewRequest(&v1.BgpPolicyListRequest{}))
	if err != nil || len(pols.Msg.GetPolicies()) != 1 || pols.Msg.GetPolicies()[0].GetPendingReason() == "" {
		t.Fatalf("BgpPolicyList = %v, %v; want the pending policy with its reason", pols, err)
	}
	assigns, err := srv.BgpPolicyAssignmentList(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentListRequest{}))
	if err != nil || len(assigns.Msg.GetAssignments()) != 1 || assigns.Msg.GetAssignments()[0].GetPendingReason() == "" {
		t.Fatalf("BgpPolicyAssignmentList = %v, %v; want the pending assignment with its reason", assigns, err)
	}
	if _, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{Assignment: &v1.BgpPolicyAssignment{
		Target: "global", Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT, Policies: []string{"waiting"},
		DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT,
	}})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("an assignment naming a pending policy = %v, want FailedPrecondition", err)
	}

	// An unrelated save keeps the pending records.
	if _, err := srv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{Policy: &v1.BgpRoutePolicy{
		Name: "other", Statements: []*v1.BgpPolicyStatement{{Name: "10", Actions: &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT}}},
	}})); err != nil {
		t.Fatalf("BgpPolicyPut: %v", err)
	}
	if got := resMgr.RuntimeBgpPolicies(); len(got) != 2 {
		t.Fatalf("state file policies = %+v, want the pending one kept", got)
	}

	if _, err := srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target: "global", Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT,
	})); err != nil {
		t.Fatalf("delete of the pending assignment: %v", err)
	}
	if got := resMgr.RuntimeBgpPolicyAssignments(); len(got) != 0 {
		t.Fatalf("state file assignments after the delete = %+v, want none", got)
	}
	if live, err := sess.ListPolicyAssignments(ctx); err != nil || len(live) != 0 {
		t.Fatalf("GoBGP assignments after the delete = %+v, %v; want the stand-in reject gone", live, err)
	}

	// Putting the policy again, without the missing set, installs it.
	if _, err := srv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{Policy: &v1.BgpRoutePolicy{
		Name: "waiting", Statements: []*v1.BgpPolicyStatement{{Name: "10", Actions: &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT}}},
	}})); err != nil {
		t.Fatalf("BgpPolicyPut of the pending policy: %v", err)
	}
	if _, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{Assignment: &v1.BgpPolicyAssignment{
		Target: "global", Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT, Policies: []string{"waiting"},
		DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT,
	}})); err != nil {
		t.Fatalf("an assignment of the installed policy: %v", err)
	}
	if _, err := srv.BgpPolicyDelete(ctx, connect.NewRequest(&v1.BgpPolicyDeleteRequest{Name: "other"})); err != nil {
		t.Fatalf("BgpPolicyDelete: %v", err)
	}
}

func TestPendingAssignmentFailedSaveKeepsRejectInPlace(t *testing.T) {
	ctx := context.Background()
	ctrl := newFakePolicyController()
	store := &failingPolicyStore{failAssigns: errors.New("cannot save")}
	srv := NewBgpPolicyServer(ctrl, store, zap.NewNop())
	prev := bgp.PolicyAssignment{Target: "global", Direction: bgp.PolicyDirectionExport, Policies: []string{"missing"}, DefaultAction: bgp.RouteDispositionAccept}
	srv.SeedBootState(nil, nil, nil, nil, nil, []bgp.PolicyAssignment{prev})
	srv.SeedPendingBootState(nil, map[bgp.PolicyAssignmentKey]string{prev.Key(): "missing"}, nil)
	ctrl.assignments[prev.Key()] = PendingAssignmentReject(prev.Key())
	dir := v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT
	_, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{
		Assignment: &v1.BgpPolicyAssignment{Target: "global", Direction: dir, DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT}, SoftReset: true,
	}))
	if !errors.Is(err, store.failAssigns) {
		t.Fatalf("replace: %v", err)
	}
	_, err = srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{Target: "global", Direction: dir, SoftReset: true}))
	if !errors.Is(err, store.failAssigns) {
		t.Fatalf("delete: %v", err)
	}
	if len(ctrl.softResets) != 0 || ctrl.assignments[prev.Key()].DefaultAction != bgp.RouteDispositionReject {
		t.Fatalf("failed save exposed a change to the speaker: resets %v, assignments %+v", ctrl.softResets, ctrl.assignments)
	}
	if srv.pendingAssignments[prev.Key()] == "" || !slices.Equal(srv.runtimeAssignments[prev.Key()].Policies, prev.Policies) {
		t.Fatal("pending assignment lost")
	}
	store.failAssigns = nil
	if _, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{
		Assignment: &v1.BgpPolicyAssignment{Target: "global", Direction: dir, DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT},
	})); err != nil || ctrl.assignments[prev.Key()].DefaultAction != bgp.RouteDispositionAccept || len(srv.pendingAssignments) != 0 || len(store.assigns) != 1 {
		t.Fatalf("replacement: %v, assignments %+v, pending %v, saved %+v", err, ctrl.assignments, srv.pendingAssignments, store.assigns)
	}
}

// An address held for a pending import and a pending export assignment
// keeps only the reason of the one left when the other is set, and opens
// when both are gone.
func TestPendingAssignmentsOfOneAddressRebuildTheHeldReason(t *testing.T) {
	ctx := context.Background()
	ctrl := newFakePolicyController()
	srv := NewBgpPolicyServer(ctrl, &failingPolicyStore{}, zap.NewNop())
	imp := bgp.PolicyAssignment{Target: "192.0.2.9", Direction: bgp.PolicyDirectionImport, Policies: []string{"gone-in"}}
	exp := bgp.PolicyAssignment{Target: "192.0.2.9", Direction: bgp.PolicyDirectionExport, Policies: []string{"gone-out"}}
	srv.SeedBootState(nil, nil, nil, nil, nil, []bgp.PolicyAssignment{imp, exp})
	type update struct{ addr, reason string }
	var updates []update
	srv.SeedPendingBootState(nil, map[bgp.PolicyAssignmentKey]string{imp.Key(): "import waits", exp.Key(): "export waits"},
		func(_ context.Context, addr, reason string) error {
			updates = append(updates, update{addr, reason})
			return nil
		})
	if got := HeldPeerReason(srv.pendingAssignments, "192.0.2.9"); got != "import waits; export waits" {
		t.Fatalf("held reason %q, want both, import first", got)
	}
	if _, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{Assignment: &v1.BgpPolicyAssignment{
		Target: "192.0.2.9", Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT, DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT,
	}})); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target: "192.0.2.9", Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT,
	})); err != nil {
		t.Fatal(err)
	}
	if want := []update{{"192.0.2.9", "export waits"}, {"192.0.2.9", ""}}; !slices.Equal(updates, want) {
		t.Fatalf("held peer updates %v, want %v", updates, want)
	}
}

// An assignment change that cannot end the hold of its address answers
// that the change is saved, that the address is still closed, and what
// ends that; the address stays held.
func TestAssignmentChangeThatCannotOpenItsAddressSaysSo(t *testing.T) {
	const addr = "192.0.2.17"
	ctx := context.Background()
	peers := NewBgpPeerServer(&releaseRecorder{deleteErr: errors.New("refused")}, nil, zap.NewNop())
	peers.SeedPendingBootState(nil, nil, nil, map[string]string{addr: "held"}, nil)
	srv := NewBgpPolicyServer(newFakePolicyController(), &failingPolicyStore{}, zap.NewNop())
	prev := bgp.PolicyAssignment{Target: addr, Direction: bgp.PolicyDirectionExport, Policies: []string{"gone"}, DefaultAction: bgp.RouteDispositionAccept}
	srv.SeedBootState(nil, nil, nil, nil, nil, []bgp.PolicyAssignment{prev})
	srv.SeedPendingBootState(nil, map[bgp.PolicyAssignmentKey]string{prev.Key(): "held"}, peers.UpdateHeldPeer)
	_, err := srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target: addr, Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT,
	}))
	if err == nil || !strings.Contains(err.Error(), "deleted and saved, but the address is still closed") || !strings.Contains(err.Error(), "until the next start") {
		t.Fatalf("delete whose hold cannot end = %v, want it to say the change is saved and the address held until the next start", err)
	}
	if _, ok := srv.runtimeAssignments[prev.Key()]; ok {
		t.Error("the assignment is still there")
	}
	if _, err := peers.PeerEnable(ctx, connect.NewRequest(&v1.PeerEnableRequest{Neighbor: addr})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("PeerEnable of the address still held = %v, want FailedPrecondition", err)
	} else if strings.Contains(err.Error(), "set or delete") {
		t.Errorf("PeerEnable suggests changing an assignment already deleted: %v", err)
	}
}

func TestAssignmentSetReportsUnconfirmedEnable(t *testing.T) {
	const addr = "192.0.2.18"
	peers := NewBgpPeerServer(&releaseRecorder{enableErr: errors.New("timed out")}, nil, zap.NewNop())
	peers.SeedBootState([]bgp.PeerConfig{{Neighbor: addr}}, nil, nil, nil)
	peers.SeedPendingBootState(nil, nil, nil, map[string]string{addr: "held"}, nil)
	store := &failingPolicyStore{}
	srv := NewBgpPolicyServer(newFakePolicyController(), store, zap.NewNop())
	prev := bgp.PolicyAssignment{Target: addr, Direction: bgp.PolicyDirectionImport, Policies: []string{"gone"}}
	srv.SeedBootState(nil, nil, nil, nil, nil, []bgp.PolicyAssignment{prev})
	srv.SeedPendingBootState(nil, map[bgp.PolicyAssignmentKey]string{prev.Key(): "held"}, peers.UpdateHeldPeer)
	_, err := srv.BgpPolicyAssignmentSet(context.Background(), connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{Assignment: &v1.BgpPolicyAssignment{
		Target: addr, Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT, DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT,
	}}))
	if len(store.assigns) != 1 || err == nil || !strings.Contains(err.Error(), "set and saved") || !strings.Contains(err.Error(), "if still down") {
		t.Fatalf("unconfirmed enable after saving the replacement: %v, saved %v", err, store.assigns)
	}
}
