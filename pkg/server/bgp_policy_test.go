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

type fakePolicyController struct {
	sets        map[bgp.DefinedSetKey]bgp.DefinedSet
	policies    map[string]bgp.RoutePolicy
	assignments map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment
	softResets  []string
}

func newFakePolicyController() *fakePolicyController {
	return &fakePolicyController{
		sets:        make(map[bgp.DefinedSetKey]bgp.DefinedSet),
		policies:    make(map[string]bgp.RoutePolicy),
		assignments: make(map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment),
	}
}

func (f *fakePolicyController) PutDefinedSet(_ context.Context, set bgp.DefinedSet) error {
	f.sets[bgp.DefinedSetKey{Type: set.Type, Name: set.Name}] = set.Clone()
	return nil
}

func (f *fakePolicyController) DeleteDefinedSet(_ context.Context, typ bgp.DefinedSetType, name string) error {
	k := bgp.DefinedSetKey{Type: typ, Name: name}
	if _, ok := f.sets[k]; !ok {
		return bgp.ErrDefinedSetNotFound
	}
	delete(f.sets, k)
	return nil
}

func (f *fakePolicyController) ListDefinedSets(_ context.Context, typ bgp.DefinedSetType) ([]bgp.DefinedSet, error) {
	var out []bgp.DefinedSet
	for _, ds := range f.sets {
		if typ == "" || ds.Type == typ {
			out = append(out, ds.Clone())
		}
	}
	return out, nil
}

func (f *fakePolicyController) PutPolicy(_ context.Context, p bgp.RoutePolicy) error {
	f.policies[p.Name] = p.Clone()
	return nil
}

func (f *fakePolicyController) DeletePolicy(_ context.Context, name string) error {
	if _, ok := f.policies[name]; !ok {
		return bgp.ErrPolicyNotFound
	}
	delete(f.policies, name)
	return nil
}

func (f *fakePolicyController) ListPolicies(_ context.Context) ([]bgp.RoutePolicy, error) {
	var out []bgp.RoutePolicy
	for _, p := range f.policies {
		out = append(out, p.Clone())
	}
	return out, nil
}

func (f *fakePolicyController) SetPolicyAssignment(_ context.Context, a bgp.PolicyAssignment, softReset bool) error {
	f.assignments[a.Key()] = a.Clone()
	if softReset {
		f.softResets = append(f.softResets, "set:"+a.Target+"/"+string(a.Direction))
	}
	return nil
}

func (f *fakePolicyController) DeletePolicyAssignment(_ context.Context, target string, dir bgp.PolicyDirection, softReset bool) error {
	k := bgp.PolicyAssignmentKey{Target: target, Direction: dir}
	if _, ok := f.assignments[k]; !ok {
		return bgp.ErrPolicyAssignmentNotFound
	}
	delete(f.assignments, k)
	if softReset {
		f.softResets = append(f.softResets, "del:"+target+"/"+string(dir))
	}
	return nil
}

func (f *fakePolicyController) ListPolicyAssignments(_ context.Context) ([]bgp.PolicyAssignment, error) {
	var out []bgp.PolicyAssignment
	for _, a := range f.assignments {
		out = append(out, a.Clone())
	}
	return out, nil
}

type failingPolicyStore struct {
	failSets    error
	failPols    error
	failAssigns error
	sets        []netresource.ManagedBgpDefinedSet
	pols        []netresource.ManagedBgpRoutePolicy
	assigns     []netresource.ManagedBgpPolicyAssignment
}

func (s *failingPolicyStore) RuntimeBgpDefinedSets() []netresource.ManagedBgpDefinedSet {
	return s.sets
}
func (s *failingPolicyStore) SaveRuntimeBgpDefinedSets(v []netresource.ManagedBgpDefinedSet) error {
	if s.failSets != nil {
		return s.failSets
	}
	s.sets = v
	return nil
}
func (s *failingPolicyStore) RuntimeBgpPolicies() []netresource.ManagedBgpRoutePolicy {
	return s.pols
}
func (s *failingPolicyStore) SaveRuntimeBgpPolicies(v []netresource.ManagedBgpRoutePolicy) error {
	if s.failPols != nil {
		return s.failPols
	}
	s.pols = v
	return nil
}
func (s *failingPolicyStore) RuntimeBgpPolicyAssignments() []netresource.ManagedBgpPolicyAssignment {
	return s.assigns
}
func (s *failingPolicyStore) SaveRuntimeBgpPolicyAssignments(v []netresource.ManagedBgpPolicyAssignment) error {
	if s.failAssigns != nil {
		return s.failAssigns
	}
	s.assigns = v
	return nil
}

func TestBgpPolicyServer_DisabledReturnsFailedPrecondition(t *testing.T) {
	ctx := context.Background()
	srv := NewBgpPolicyServer(nil, nil, zap.NewNop())

	checkCode := func(name string, err error) {
		t.Helper()
		if err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Errorf("%s: err = %v (code=%v), want FailedPrecondition", name, err, connect.CodeOf(err))
		}
	}
	_, err := srv.BgpDefinedSetPut(ctx, connect.NewRequest(&v1.BgpDefinedSetPutRequest{}))
	checkCode("BgpDefinedSetPut", err)
	_, err = srv.BgpDefinedSetDelete(ctx, connect.NewRequest(&v1.BgpDefinedSetDeleteRequest{}))
	checkCode("BgpDefinedSetDelete", err)
	_, err = srv.BgpDefinedSetList(ctx, connect.NewRequest(&v1.BgpDefinedSetListRequest{}))
	checkCode("BgpDefinedSetList", err)
	_, err = srv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{}))
	checkCode("BgpPolicyPut", err)
	_, err = srv.BgpPolicyDelete(ctx, connect.NewRequest(&v1.BgpPolicyDeleteRequest{}))
	checkCode("BgpPolicyDelete", err)
	_, err = srv.BgpPolicyList(ctx, connect.NewRequest(&v1.BgpPolicyListRequest{}))
	checkCode("BgpPolicyList", err)
	_, err = srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{}))
	checkCode("BgpPolicyAssignmentSet", err)
	_, err = srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{}))
	checkCode("BgpPolicyAssignmentDelete", err)
	_, err = srv.BgpPolicyAssignmentList(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentListRequest{}))
	checkCode("BgpPolicyAssignmentList", err)
}

func TestBgpPolicyServer_OwnershipDAGAndSoftReset(t *testing.T) {
	ctx := context.Background()
	ctrl := newFakePolicyController()
	resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	srv := NewBgpPolicyServer(ctrl, resMgr, zap.NewNop())

	cfgSet := bgp.DefinedSet{
		Type:     bgp.DefinedSetPrefix,
		Name:     "cfg-pfx",
		Prefixes: []bgp.PrefixMatch{{CIDR: "10.0.0.0/8", MaskLengthMin: 8, MaskLengthMax: 24}},
	}
	cfgPol := bgp.RoutePolicy{
		Name: "cfg-pol",
		Statements: []bgp.PolicyStatement{{
			Name:       "10",
			Conditions: bgp.PolicyConditions{PrefixSet: &bgp.MatchSetRef{Name: "cfg-pfx", Option: bgp.MatchSetAny}},
			Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}},
	}
	cfgAssign := bgp.PolicyAssignment{
		Target:        bgp.PolicyTargetGlobal,
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"cfg-pol"},
		DefaultAction: bgp.RouteDispositionReject,
	}
	srv.SeedBootState([]bgp.DefinedSet{cfgSet}, nil, []bgp.RoutePolicy{cfgPol}, nil, []bgp.PolicyAssignment{cfgAssign}, nil)

	// Mutating or deleting config-owned items is refused with FailedPrecondition.
	if _, err := srv.BgpDefinedSetPut(ctx, connect.NewRequest(&v1.BgpDefinedSetPutRequest{
		DefinedSet: &v1.BgpDefinedSet{
			Type:     v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX,
			Name:     "cfg-pfx",
			Prefixes: []*v1.BgpPrefixMatch{{Cidr: "10.1.0.0/16"}},
		},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("mutating config defined set: err = %v", err)
	}
	if _, err := srv.BgpPolicyDelete(ctx, connect.NewRequest(&v1.BgpPolicyDeleteRequest{Name: "cfg-pol"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("deleting config policy: err = %v", err)
	}
	if _, err := srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target:    "global",
		Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("deleting config assignment: err = %v", err)
	}

	// Runtime defined set -> runtime policy (referencing both config and runtime sets) -> runtime neighbor assignment.
	if _, err := srv.BgpDefinedSetPut(ctx, connect.NewRequest(&v1.BgpDefinedSetPutRequest{
		DefinedSet: &v1.BgpDefinedSet{
			Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY,
			Name: "rt-comm",
			List: []string{"65001:100"},
		},
	})); err != nil {
		t.Fatalf("BgpDefinedSetPut: %v", err)
	}
	if _, err := srv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{
		Policy: &v1.BgpRoutePolicy{
			Name: "rt-pol",
			Statements: []*v1.BgpPolicyStatement{{
				Name: "10",
				Conditions: &v1.BgpPolicyConditions{
					PrefixSet:    &v1.BgpMatchSetRef{Name: "cfg-pfx"},
					CommunitySet: &v1.BgpMatchSetRef{Name: "rt-comm"},
				},
				Actions: &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT},
			}},
		},
	})); err != nil {
		t.Fatalf("BgpPolicyPut: %v", err)
	}
	if _, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{
		Assignment: &v1.BgpPolicyAssignment{
			Target:        "::ffff:192.0.2.5",
			Direction:     v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT,
			Policies:      []string{"rt-pol", "cfg-pol"},
			DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT,
		},
		SoftReset: true,
	})); err != nil {
		t.Fatalf("BgpPolicyAssignmentSet: %v", err)
	}
	if !slices.Equal(ctrl.softResets, []string{"set:192.0.2.5/export"}) {
		t.Fatalf("softResets = %v, want [set:192.0.2.5/export]", ctrl.softResets)
	}

	// DAG guards refuse deleting in-use defined set and policy.
	if _, err := srv.BgpDefinedSetDelete(ctx, connect.NewRequest(&v1.BgpDefinedSetDeleteRequest{
		Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY,
		Name: "rt-comm",
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("deleting in-use defined set: err = %v", err)
	}
	if _, err := srv.BgpPolicyDelete(ctx, connect.NewRequest(&v1.BgpPolicyDeleteRequest{Name: "rt-pol"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("deleting in-use policy: err = %v", err)
	}

	// Lists include both config-owned and runtime items with accurate config_owned flags.
	listSets, err := srv.BgpDefinedSetList(ctx, connect.NewRequest(&v1.BgpDefinedSetListRequest{}))
	if err != nil || len(listSets.Msg.DefinedSets) != 2 {
		t.Fatalf("BgpDefinedSetList: resp=%+v err=%v", listSets, err)
	}
	listPols, err := srv.BgpPolicyList(ctx, connect.NewRequest(&v1.BgpPolicyListRequest{}))
	if err != nil || len(listPols.Msg.Policies) != 2 {
		t.Fatalf("BgpPolicyList: resp=%+v err=%v", listPols, err)
	}
	listAssigns, err := srv.BgpPolicyAssignmentList(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentListRequest{}))
	if err != nil || len(listAssigns.Msg.Assignments) != 2 {
		t.Fatalf("BgpPolicyAssignmentList: resp=%+v err=%v", listAssigns, err)
	}
	if listAssigns.Msg.Assignments[0].GetTarget() != "192.0.2.5" || listAssigns.Msg.Assignments[0].GetConfigOwned() {
		t.Fatalf("unexpected assignment[0]: %+v", listAssigns.Msg.Assignments[0])
	}
	if listAssigns.Msg.Assignments[1].GetTarget() != "global" || !listAssigns.Msg.Assignments[1].GetConfigOwned() {
		t.Fatalf("unexpected assignment[1]: %+v", listAssigns.Msg.Assignments[1])
	}

	// Clean reverse-DAG delete succeeds.
	if _, err := srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target:    "192.0.2.5",
		Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT,
		SoftReset: true,
	})); err != nil {
		t.Fatalf("BgpPolicyAssignmentDelete: %v", err)
	}
	if _, err := srv.BgpPolicyDelete(ctx, connect.NewRequest(&v1.BgpPolicyDeleteRequest{Name: "rt-pol"})); err != nil {
		t.Fatalf("BgpPolicyDelete: %v", err)
	}
	if _, err := srv.BgpDefinedSetDelete(ctx, connect.NewRequest(&v1.BgpDefinedSetDeleteRequest{
		Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY,
		Name: "rt-comm",
	})); err != nil {
		t.Fatalf("BgpDefinedSetDelete: %v", err)
	}
}

func TestBgpPolicyServer_RollsBackGoBGPOnPersistFailure(t *testing.T) {
	ctx := context.Background()
	ctrl := newFakePolicyController()
	store := &failingPolicyStore{}
	srv := NewBgpPolicyServer(ctrl, store, zap.NewNop())

	// Seed initial runtime set, policy, assignment cleanly.
	if _, err := srv.BgpDefinedSetPut(ctx, connect.NewRequest(&v1.BgpDefinedSetPutRequest{
		DefinedSet: &v1.BgpDefinedSet{
			Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY,
			Name: "c1",
			List: []string{"65001:1"},
		},
	})); err != nil {
		t.Fatalf("seed set: %v", err)
	}
	if _, err := srv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{
		Policy: &v1.BgpRoutePolicy{
			Name: "p1",
			Statements: []*v1.BgpPolicyStatement{{
				Name:       "10",
				Conditions: &v1.BgpPolicyConditions{CommunitySet: &v1.BgpMatchSetRef{Name: "c1"}},
				Actions:    &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT},
			}},
		},
	})); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	if _, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{
		Assignment: &v1.BgpPolicyAssignment{
			Target:        "global",
			Direction:     v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
			Policies:      []string{"p1"},
			DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT,
		},
	})); err != nil {
		t.Fatalf("seed assignment: %v", err)
	}

	diskErr := errors.New("disk full")

	// 1. PutDefinedSet rollback (both update and brand-new).
	store.failSets = diskErr
	if _, err := srv.BgpDefinedSetPut(ctx, connect.NewRequest(&v1.BgpDefinedSetPutRequest{
		DefinedSet: &v1.BgpDefinedSet{
			Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY,
			Name: "c1",
			List: []string{"65001:999"},
		},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal on set update persist error, got %v", err)
	}
	if got := ctrl.sets[bgp.DefinedSetKey{Type: bgp.DefinedSetCommunity, Name: "c1"}].List; !slices.Equal(got, []string{"65001:1"}) {
		t.Fatalf("ctrl set c1 not rolled back: %v", got)
	}
	if _, err := srv.BgpDefinedSetPut(ctx, connect.NewRequest(&v1.BgpDefinedSetPutRequest{
		DefinedSet: &v1.BgpDefinedSet{
			Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY,
			Name: "c2",
			List: []string{"65001:2"},
		},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal on new set persist error, got %v", err)
	}
	if _, exists := ctrl.sets[bgp.DefinedSetKey{Type: bgp.DefinedSetCommunity, Name: "c2"}]; exists {
		t.Fatal("ctrl new set c2 was not rolled back")
	}

	// 2. PutPolicy rollback.
	store.failPols = diskErr
	if _, err := srv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{
		Policy: &v1.BgpRoutePolicy{
			Name: "p1",
			Statements: []*v1.BgpPolicyStatement{{
				Name:    "10",
				Actions: &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT},
			}},
		},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal on policy update persist error, got %v", err)
	}
	if got := ctrl.policies["p1"].Statements[0].Actions.Disposition; got != bgp.RouteDispositionAccept {
		t.Fatalf("ctrl policy p1 not rolled back: disposition=%q", got)
	}

	// 3. AssignmentSet + AssignmentDelete rollback.
	store.failAssigns = diskErr
	if _, err := srv.BgpPolicyAssignmentSet(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{
		Assignment: &v1.BgpPolicyAssignment{
			Target:        "global",
			Direction:     v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
			Policies:      []string{"p1"},
			DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT,
		},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal on assignment set persist error, got %v", err)
	}
	key := bgp.PolicyAssignmentKey{Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionImport}
	if got := ctrl.assignments[key].DefaultAction; got != bgp.RouteDispositionReject {
		t.Fatalf("ctrl assignment not rolled back on set: %q", got)
	}
	if _, err := srv.BgpPolicyAssignmentDelete(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
		Target:    "global",
		Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("expected Internal on assignment delete persist error, got %v", err)
	}
	if _, ok := ctrl.assignments[key]; !ok {
		t.Fatal("ctrl assignment not rolled back on delete")
	}
}

func TestBgpPolicyServer_RefusesExtCommunityThatMatchesNoRoute(t *testing.T) {
	ctx := context.Background()
	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Stop(ctx) }()
	srv := NewBgpPolicyServer(sess, nil, zap.NewNop())
	putSet := func(list ...string) error {
		_, err := srv.BgpDefinedSetPut(ctx, connect.NewRequest(&v1.BgpDefinedSetPutRequest{
			DefinedSet: &v1.BgpDefinedSet{Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_EXT_COMMUNITY, Name: "ec", List: list},
		}))
		return err
	}
	putRemove := func(values ...string) error {
		_, err := srv.BgpPolicyPut(ctx, connect.NewRequest(&v1.BgpPolicyPutRequest{
			Policy: &v1.BgpRoutePolicy{Name: "p", Statements: []*v1.BgpPolicyStatement{{
				Name: "10",
				Actions: &v1.BgpPolicyActions{
					Disposition:  v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT,
					ExtCommunity: &v1.BgpCommunityModAction{Op: v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_REMOVE, Values: values},
				},
			}}},
		}))
		return err
	}
	// rt:1.4464:70000 is no valid value, but its dot is a wildcard of the
	// regular expression GoBGP makes of it, and it is not refused.
	for _, prefix := range []string{"rt:", "soo:"} {
		for _, body := range []string{"70000:100", "1.4464:200", `^1\.4464:.*$`, "1.4464:70000", "1.2.3:100", "65.00:100", "192.0.2.1:100", "192.0.2.1:70000", "2001:db8::1:100", "2001:db8::1:70000"} {
			pattern := prefix + body
			if err := putSet(pattern); err != nil {
				t.Errorf("put set %q: %v", pattern, err)
			}
			if err := putRemove(pattern); err != nil {
				t.Errorf("put removal %q: %v", pattern, err)
			}
		}
	}
	for _, e := range []string{"rt:70000:70000", "rt:4294967296:1", "rt:4294967296", "rt:065000:1"} {
		if err := putSet("rt:65000:1", e); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "matches no route") {
			t.Errorf("put set entry %q: err = %v, want InvalidArgument matches no route", e, err)
		}
		if err := putRemove(e); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "matches no route") {
			t.Errorf("put removal %q: err = %v, want InvalidArgument matches no route", e, err)
		}
	}
}
