package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
)

type recordingPolicyBootSession struct {
	events   []string
	excluded []netip.Prefix
}

func (r *recordingPolicyBootSession) PutDefinedSet(_ context.Context, set bgp.DefinedSet) error {
	r.events = append(r.events, "defined_set:"+string(set.Type)+"/"+set.Name)
	return nil
}

func (r *recordingPolicyBootSession) PutPolicy(_ context.Context, p bgp.RoutePolicy) error {
	r.events = append(r.events, "policy:"+p.Name)
	return nil
}

func (r *recordingPolicyBootSession) SetPolicyAssignment(_ context.Context, a bgp.PolicyAssignment, _ bool) error {
	r.events = append(r.events, "assign:"+a.Target+"/"+string(a.Direction))
	return nil
}

func (r *recordingPolicyBootSession) PutTcpAoKeychain(_ context.Context, kc auth.TcpAoKeychainSpec) error {
	r.events = append(r.events, "keychain:"+kc.Name)
	return nil
}

func (r *recordingPolicyBootSession) PutPeerGroup(_ context.Context, pg bgp.PeerGroupConfig) error {
	r.events = append(r.events, "peer_group:"+pg.Name)
	return nil
}

func (r *recordingPolicyBootSession) ExcludeDynamicAtBoot(p netip.Prefix, _ bool) {
	r.excluded = append(r.excluded, p)
}

func (r *recordingPolicyBootSession) AddBootPeer(_ context.Context, p bgp.PeerConfig) error {
	if p.AdminDown {
		r.events = append(r.events, "peer-down:"+p.Key())
	} else {
		r.events = append(r.events, "peer:"+p.Key())
	}
	return nil
}

func (r *recordingPolicyBootSession) AddDynamicNeighbor(_ context.Context, dn bgp.DynamicNeighborConfig) error {
	r.events = append(r.events, "dynamic:"+dn.Prefix+"@"+dn.PeerGroup)
	return nil
}

func (r *recordingPolicyBootSession) StartListening(_ context.Context) error {
	r.events = append(r.events, "listen")
	return nil
}

// Policies and assignments saved from the API that name a defined set, a
// family or a policy the config no longer has do not stop the start: each
// is left out pending with its reason, stays in the state file, and is
// installed at the first start that has what it names.
func TestPrepareBootBGPPolicies_SavedRecordsNamingWhatIsGoneWaitPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := `{"vrfs":[],"bridges":[],
"runtime_bgp_policies":[
 {"name":"rt-set-gone","statements":[{"name":"10","conditions":{"prefix_set":{"name":"gone-set"}},"actions":{"disposition":"accept"}}]},
 {"name":"rt-family-gone","statements":[{"name":"10","conditions":{"families":["zz_gone_opaque"]},"actions":{"disposition":"reject"}}]}],
"runtime_bgp_policy_assignments":[
 {"target":"global","direction":"import","policies":["gone-pol"],"default_action":"reject"},
 {"target":"global","direction":"export","policies":["rt-set-gone"],"default_action":"accept"},
 {"target":"192.0.2.9","direction":"import","policies":["gone-pol"],"default_action":"accept"},
 {"target":"fe80::9","direction":"export","policies":["gone-pol"],"default_action":"accept"}]}`
	if err := os.WriteFile(path, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func() *netresource.ResourceManager {
		t.Helper()
		res, err := netresource.NewResourceManager(path, zap.NewNop())
		if err != nil {
			t.Fatalf("state file refused: %v", err)
		}
		return res
	}
	core, logs := observer.New(zap.WarnLevel)
	plan, err := prepareBootBGPPolicies(&config.Config{}, load(), zap.New(core))
	if err != nil {
		t.Fatalf("the start stops: %v", err)
	}
	for name, want := range map[string]string{"rt-set-gone": `"gone-set"`, "rt-family-gone": "zz_gone_opaque"} {
		if got := plan.pendingPolicies[name]; !strings.Contains(got, want) {
			t.Errorf("pending reason of policy %s = %q, want it to name %s", name, got, want)
		}
	}
	for dir, want := range map[bgp.PolicyDirection]string{bgp.PolicyDirectionImport: `"gone-pol"`, bgp.PolicyDirectionExport: `"rt-set-gone" is pending`} {
		key := bgp.PolicyAssignmentKey{Target: bgp.PolicyTargetGlobal, Direction: dir}
		if got := plan.pendingAssignments[key]; !strings.Contains(got, want) {
			t.Errorf("pending reason of assignment global/%s = %q, want it to name %s", dir, got, want)
		}
	}
	if len(plan.allPolicies) != 0 {
		t.Errorf("the speaker gets policies %v, want none of the pending ones", plan.allPolicies)
	}
	// In place of each pending global assignment, and of one of a link-local
	// address (an unnumbered peer's), the speaker gets one that rejects every
	// route in its direction, a default of accept too. The assignment of
	// another peer address holds that peer instead.
	wantRejects := []bgp.PolicyAssignment{
		{Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionImport, DefaultAction: bgp.RouteDispositionReject},
		{Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionExport, DefaultAction: bgp.RouteDispositionReject},
		{Target: "fe80::9", Direction: bgp.PolicyDirectionExport, DefaultAction: bgp.RouteDispositionReject},
	}
	if !reflect.DeepEqual(plan.allAssignments, wantRejects) {
		t.Errorf("the speaker gets assignments %+v, want %+v", plan.allAssignments, wantRejects)
	}
	for _, key := range []bgp.PolicyAssignmentKey{wantRejects[0].Key(), wantRejects[1].Key(), wantRejects[2].Key()} {
		if got := plan.pendingAssignments[key]; !strings.Contains(got, "is rejected") {
			t.Errorf("pending reason of %v = %q, want it to say its routes are rejected", key, got)
		}
	}
	peerKey := bgp.PolicyAssignmentKey{Target: "192.0.2.9", Direction: bgp.PolicyDirectionImport}
	if got := plan.pendingAssignments[peerKey]; !strings.Contains(got, "peer 192.0.2.9 is administratively down and no dynamic neighbor range admits it") {
		t.Errorf("pending reason of %v = %q, want it to say the peer is held", peerKey, got)
	}
	// The assignment of one peer holds that peer instead: a peer of the
	// config there is added administratively down, and an address without a
	// peer is excluded from the dynamic ranges.
	if held := plan.heldPeers; len(held) != 1 || held["192.0.2.9"] != plan.pendingAssignments[peerKey] {
		t.Errorf("held peers %v, want 192.0.2.9 with the reason of its assignment", held)
	}
	for _, peer := range []string{"192.0.2.9", "192.0.2.10"} {
		peerPlan, err := prepareBootBGPPeers(&config.Config{BGP: config.BGPConfig{Peers: []config.BGPPeerConfig{{
			Neighbor: peer, PeerASN: 65009, Families: []string{"ipv4_unicast"},
		}}}}, false, load(), plan, fakeBootProber{}, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		sess := &recordingPolicyBootSession{}
		if err := applyBootBGPPeersThenListen(context.Background(), sess, peerPlan, nil, nil, zap.NewNop()); err != nil {
			t.Fatal(err)
		}
		want, wantExcluded := []string{"peer-down:192.0.2.9", "listen"}, []netip.Prefix(nil)
		if peer != "192.0.2.9" {
			want, wantExcluded = []string{"peer:" + peer, "listen"}, []netip.Prefix{netip.MustParsePrefix("192.0.2.9/32")}
		}
		if !slices.Equal(sess.events, want) || !slices.Equal(sess.excluded, wantExcluded) {
			t.Errorf("config peer %s: boot %v, excluded %v; want %v, %v", peer, sess.events, sess.excluded, want, wantExcluded)
		}
		// A graceful restart does not wait for End-of-RIB from the held peer.
		waits, _ := restartWaits(peerPlan.allPeers, nil, nil, zap.NewNop())
		if held := peer == "192.0.2.9"; held != (len(waits) == 0) {
			t.Errorf("config peer %s: restart waits for %+v", peer, waits)
		}
	}
	if len(plan.runtimePolicies) != 2 || len(plan.runtimeAssignments) != 4 {
		t.Errorf("runtime records %d/%d, want all 2/4 kept for the state file", len(plan.runtimePolicies), len(plan.runtimeAssignments))
	}
	if n := logs.FilterMessageSnippet("pending").Len(); n != 2 {
		t.Errorf("%d pending warnings, want one per policy (2)", n)
	}
	if n := logs.FilterMessageSnippet("lets nothing through").Len(); n != 4 {
		t.Errorf("%d warnings of a pending assignment, want one per assignment (4)", n)
	}
	if res := load(); len(res.RuntimeBgpPolicies()) != 2 || len(res.RuntimeBgpPolicyAssignments()) != 4 {
		t.Errorf("the state file lost records: %+v %+v", res.RuntimeBgpPolicies(), res.RuntimeBgpPolicyAssignments())
	}

	// A peer group of the config that names the pending policy cannot be
	// installed; the start says so before the speaker is up.
	groupCfg := &config.Config{BGP: config.BGPConfig{PeerGroups: []config.BGPPeerGroupConfig{{
		Name: "pg-cfg", PeerASN: 65010, Families: []string{"ipv4_unicast"}, ImportPolicies: []string{"rt-set-gone"},
	}}}}
	if _, err := prepareBootBGPPeers(groupCfg, false, load(), plan, fakeBootProber{}, zap.NewNop()); err == nil ||
		!strings.Contains(err.Error(), `peer_group "pg-cfg" in the config names import policy "rt-set-gone"`) {
		t.Errorf("config group naming a pending policy: err = %v, want the refusal that names both", err)
	}

	// The next start that has the defined set installs the policy and its
	// assignment.
	cfg := &config.Config{BGP: config.BGPConfig{DefinedSets: []config.BGPDefinedSetConfig{{
		Type: "prefix", Name: "gone-set", Prefixes: []config.BGPPrefixMatchConfig{{CIDR: "10.0.0.0/8"}},
	}}}}
	plan, err = prepareBootBGPPolicies(cfg, load(), zap.NewNop())
	if err != nil {
		t.Fatalf("start with the set back: %v", err)
	}
	if _, pending := plan.pendingPolicies["rt-set-gone"]; pending {
		t.Error("rt-set-gone is still pending with its set back")
	}
	if _, pending := plan.pendingAssignments[bgp.PolicyAssignmentKey{Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionExport}]; pending {
		t.Error("the export assignment is still pending with its policy back")
	}
}

func TestBootBGPPolicies_MergePruneAndStartupOrderBeforeListen(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}

	// Seed runtime state with both pure-runtime items and items promoted to config.
	if err := resMgr.SaveRuntimeBgpDefinedSets([]netresource.ManagedBgpDefinedSet{
		{Type: "prefix", Name: "cfg-pfx", Prefixes: []netresource.ManagedBgpPrefixMatch{{CIDR: "198.51.100.0/24"}}},
		{Type: "community", Name: "rt-comm", List: []string{"65001:200"}},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpDefinedSets: %v", err)
	}
	if err := resMgr.SaveRuntimeBgpPolicies([]netresource.ManagedBgpRoutePolicy{
		{Name: "cfg-pol", Statements: []netresource.ManagedBgpPolicyStatement{{Name: "10", Actions: netresource.ManagedBgpPolicyActions{Disposition: "reject"}}}},
		{Name: "rt-pol", Statements: []netresource.ManagedBgpPolicyStatement{{
			Name: "10",
			Conditions: netresource.ManagedBgpPolicyConditions{
				PrefixSet:    netresource.ManagedBgpMatchSetRef{Name: "cfg-pfx"},
				CommunitySet: netresource.ManagedBgpMatchSetRef{Name: "rt-comm"},
			},
			Actions: netresource.ManagedBgpPolicyActions{Disposition: "accept"},
		}}},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpPolicies: %v", err)
	}
	if err := resMgr.SaveRuntimeBgpPolicyAssignments([]netresource.ManagedBgpPolicyAssignment{
		{Target: "::ffff:192.0.2.2", Direction: "import", Policies: []string{"rt-pol"}, DefaultAction: "reject"},
		{Target: "global", Direction: "export", Policies: []string{"cfg-pol"}, DefaultAction: "accept"},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpPolicyAssignments: %v", err)
	}

	cfg := &config.Config{
		BGP: config.BGPConfig{
			DefinedSets: []config.BGPDefinedSetConfig{{
				Type: "prefix", Name: "cfg-pfx",
				Prefixes: []config.BGPPrefixMatchConfig{{CIDR: "10.0.0.0/8", MaskLengthMin: 16, MaskLengthMax: 24}},
			}},
			Policies: []config.BGPRoutePolicyConfig{{
				Name: "cfg-pol",
				Statements: []config.BGPPolicyStatementConfig{{
					Name:       "10",
					Conditions: config.BGPPolicyConditionsConfig{PrefixSet: &config.BGPMatchSetRefConfig{Name: "cfg-pfx"}},
					Actions:    config.BGPPolicyActionsConfig{Disposition: "accept"},
				}},
			}},
			PolicyAssignments: []config.BGPPolicyAssignmentConfig{{
				Target: "global", Direction: "export", Policies: []string{"cfg-pol"}, DefaultAction: "reject",
			}},
			Peers: []config.BGPPeerConfig{{
				Neighbor: "192.0.2.2", PeerASN: 65002, Families: []string{"ipv4_unicast"},
			}},
		},
	}

	policyPlan, err := prepareBootBGPPolicies(cfg, resMgr, zap.NewNop())
	if err != nil {
		t.Fatalf("prepareBootBGPPolicies: %v", err)
	}
	peerPlan, err := prepareBootBGPPeers(cfg, false, resMgr, policyPlan, fakeBootProber{}, zap.NewNop())
	if err != nil {
		t.Fatalf("prepareBootBGPPeers: %v", err)
	}

	// Verify exact boot order: DefinedSets -> Policies -> Assignments -> Peers -> StartListening -> SeedBootState.
	sess := &recordingPolicyBootSession{}
	ctx := context.Background()
	if err := applyBootBGPPolicies(ctx, sess, policyPlan); err != nil {
		t.Fatalf("applyBootBGPPolicies: %v", err)
	}
	peerSrv := server.NewBgpPeerServer(nil, resMgr, zap.NewNop())
	if err := applyBootBGPPeersThenListen(ctx, sess, peerPlan, peerSrv, nil, zap.NewNop()); err != nil {
		t.Fatalf("applyBootBGPPeersThenListen: %v", err)
	}
	policySrv := server.NewBgpPolicyServer(gobgp.NewSession(zap.NewNop()), resMgr, zap.NewNop())
	seedBootBGPPolicyServer(policySrv, policyPlan, peerSrv)

	wantOrder := []string{
		"defined_set:prefix/cfg-pfx",
		"defined_set:community/rt-comm",
		"policy:cfg-pol",
		"policy:rt-pol",
		"assign:global/export",
		"assign:192.0.2.2/import",
		"peer:192.0.2.2",
		"listen",
	}
	if !slices.Equal(sess.events, wantOrder) {
		t.Fatalf("boot order = %v\nwant         %v", sess.events, wantOrder)
	}

	// Verify promoted items were pruned from state.json so removing them from config later does NOT resurrect stale entries.
	reloaded, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload ResourceManager: %v", err)
	}
	if sets := reloaded.RuntimeBgpDefinedSets(); len(sets) != 1 || sets[0].Name != "rt-comm" {
		t.Fatalf("reloaded RuntimeBgpDefinedSets = %+v, want only rt-comm", sets)
	}
	if pols := reloaded.RuntimeBgpPolicies(); len(pols) != 1 || pols[0].Name != "rt-pol" {
		t.Fatalf("reloaded RuntimeBgpPolicies = %+v, want only rt-pol", pols)
	}
	if assigns := reloaded.RuntimeBgpPolicyAssignments(); len(assigns) != 1 || assigns[0].Target != "192.0.2.2" {
		t.Fatalf("reloaded RuntimeBgpPolicyAssignments = %+v, want only 192.0.2.2/import", assigns)
	}

	// Verify policySrv ownership seeding matches config vs runtime.
	listResp, err := policySrv.BgpPolicyAssignmentList(ctx, connect.NewRequest(&v1.BgpPolicyAssignmentListRequest{}))
	if err != nil {
		t.Fatalf("BgpPolicyAssignmentList: %v", err)
	}
	if len(listResp.Msg.Assignments) != 2 {
		t.Fatalf("seeded assignments len = %d, want 2", len(listResp.Msg.Assignments))
	}
	if listResp.Msg.Assignments[0].GetTarget() != "192.0.2.2" || listResp.Msg.Assignments[0].GetConfigOwned() {
		t.Fatalf("assignment[0] = %+v, want runtime 192.0.2.2", listResp.Msg.Assignments[0])
	}
	if listResp.Msg.Assignments[1].GetTarget() != "global" || !listResp.Msg.Assignments[1].GetConfigOwned() {
		t.Fatalf("assignment[1] = %+v, want config-owned global", listResp.Msg.Assignments[1])
	}
}

// An ext_community entry the API refuses because it matches no route still
// loads from the config file and from the state file, with one warning per
// set or policy, so that a start does not fail over a set or a policy written
// before the refusal.
func TestPrepareBootBGPPolicies_KeepsUnmatchableExtCommunity(t *testing.T) {
	resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	saved := []string{"rt:70000:100", "rt:70000:70000", "rt:065000:1"}
	if err := resMgr.SaveRuntimeBgpDefinedSets([]netresource.ManagedBgpDefinedSet{
		{Type: "ext_community", Name: "rt-ec", List: saved},
	}); err != nil {
		t.Fatalf("SaveRuntimeBgpDefinedSets: %v", err)
	}
	if err := resMgr.SaveRuntimeBgpPolicies([]netresource.ManagedBgpRoutePolicy{{
		Name: "rt-pol",
		Statements: []netresource.ManagedBgpPolicyStatement{{
			Name:       "10",
			Conditions: netresource.ManagedBgpPolicyConditions{ExtCommunitySet: netresource.ManagedBgpMatchSetRef{Name: "rt-ec"}},
			Actions: netresource.ManagedBgpPolicyActions{
				Disposition:  "accept",
				ExtCommunity: netresource.ManagedBgpCommunityModAction{Op: "remove", Values: []string{"rt:4294967296:1"}},
			},
		}},
	}}); err != nil {
		t.Fatalf("SaveRuntimeBgpPolicies: %v", err)
	}
	cfgList := []string{"rt:65000:1", "rt:4294967296", "rt:65000:01"}
	cfg := &config.Config{BGP: config.BGPConfig{
		DefinedSets: []config.BGPDefinedSetConfig{{Type: "ext_community", Name: "cfg-ec", List: cfgList}},
		Policies: []config.BGPRoutePolicyConfig{{
			Name: "cfg-pol",
			Statements: []config.BGPPolicyStatementConfig{{
				Name:       "10",
				Conditions: config.BGPPolicyConditionsConfig{ExtCommunitySet: &config.BGPMatchSetRefConfig{Name: "cfg-ec"}},
				Actions: config.BGPPolicyActionsConfig{
					Disposition:  "accept",
					ExtCommunity: &config.BGPCommunityModActionConfig{Op: "remove", Values: []string{"rt:70000:70000", "rt:065000:1"}},
				},
			}},
		}},
	}}
	if err := cfg.BGP.ValidatePolicies(nil); err != nil {
		t.Fatalf("ValidatePolicies: %v", err)
	}
	core, logs := observer.New(zap.WarnLevel)
	plan, err := prepareBootBGPPolicies(cfg, resMgr, zap.New(core))
	if err != nil {
		t.Fatalf("prepareBootBGPPolicies: %v", err)
	}
	if len(plan.configDefinedSets) != 1 || !slices.Equal(plan.configDefinedSets[0].List, cfgList) {
		t.Fatalf("config defined sets = %+v, want cfg-ec with %v", plan.configDefinedSets, cfgList)
	}
	if len(plan.runtimeDefinedSets) != 1 || !slices.Equal(plan.runtimeDefinedSets[0].List, saved) {
		t.Fatalf("runtime defined sets = %+v, want rt-ec with %v", plan.runtimeDefinedSets, saved)
	}
	if len(plan.configPolicies) != 1 || len(plan.runtimePolicies) != 1 {
		t.Fatalf("policies = %+v and %+v, want cfg-pol and rt-pol", plan.configPolicies, plan.runtimePolicies)
	}
	warned := logs.FilterMessageSnippet("matches no route").All()
	var names []string
	for _, e := range warned {
		for _, f := range e.Context {
			if f.Key == "name" || f.Key == "policy" {
				names = append(names, f.String)
			}
		}
	}
	slices.Sort(names)
	if want := []string{"cfg-ec", "cfg-pol", "rt-ec", "rt-pol"}; !slices.Equal(names, want) || len(warned) != len(want) {
		t.Fatalf("warnings about entries that match no route name %v (%d), want one each for %v", names, len(warned), want)
	}
}
