package main

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
)

type bootBGPPolicyPlan struct {
	configDefinedSets  []bgp.DefinedSet
	runtimeDefinedSets []bgp.DefinedSet
	allDefinedSets     []bgp.DefinedSet
	configPolicies     []bgp.RoutePolicy
	runtimePolicies    []bgp.RoutePolicy
	allPolicies        []bgp.RoutePolicy
	configAssignments  []bgp.PolicyAssignment
	runtimeAssignments []bgp.PolicyAssignment
	allAssignments     []bgp.PolicyAssignment
}

type bootPolicySession interface {
	PutDefinedSet(ctx context.Context, set bgp.DefinedSet) error
	PutPolicy(ctx context.Context, policy bgp.RoutePolicy) error
	SetPolicyAssignment(ctx context.Context, assignment bgp.PolicyAssignment, softReset bool) error
}

// prepareBootBGPPolicies merges config-owned and state.json runtime BGP route
// policies, validates the complete merged DAG before the BGP speaker starts
// listening, and prunes any runtime items promoted to config.
func prepareBootBGPPolicies(
	cfg *config.Config,
	resMgr *netresource.ResourceManager,
	lg *zap.Logger,
) (*bootBGPPolicyPlan, error) {
	if lg == nil {
		lg = zap.NewNop()
	}
	cfgSets, cfgPolicies, cfgAssignments, err := configPolicySpecs(cfg.BGP)
	if err != nil {
		return nil, err
	}

	var (
		savedSets    []netresource.ManagedBgpDefinedSet
		savedPols    []netresource.ManagedBgpRoutePolicy
		savedAssigns []netresource.ManagedBgpPolicyAssignment
	)
	if resMgr != nil {
		savedSets = resMgr.RuntimeBgpDefinedSets()
		savedPols = resMgr.RuntimeBgpPolicies()
		savedAssigns = resMgr.RuntimeBgpPolicyAssignments()
	}

	rtSets, keptSets, prunedSets, err := mergeRuntimeDefinedSets(savedSets, cfgSets, lg)
	if err != nil {
		return nil, err
	}
	rtPols, keptPols, prunedPols, err := mergeRuntimePolicies(savedPols, cfgPolicies, lg)
	if err != nil {
		return nil, err
	}
	rtAssigns, keptAssigns, prunedAssigns, err := mergeRuntimeAssignments(savedAssigns, cfgAssignments, lg)
	if err != nil {
		return nil, err
	}

	plan := &bootBGPPolicyPlan{
		configDefinedSets:  cfgSets,
		runtimeDefinedSets: rtSets,
		allDefinedSets:     append(append([]bgp.DefinedSet(nil), cfgSets...), rtSets...),
		configPolicies:     cfgPolicies,
		runtimePolicies:    rtPols,
		allPolicies:        append(append([]bgp.RoutePolicy(nil), cfgPolicies...), rtPols...),
		configAssignments:  cfgAssignments,
		runtimeAssignments: rtAssigns,
		allAssignments:     append(append([]bgp.PolicyAssignment(nil), cfgAssignments...), rtAssigns...),
	}
	if err := validateBootPolicyDAG(plan); err != nil {
		return nil, err
	}
	warnUnmatchableBootPolicies(plan, lg)
	if err := prunePromotedRuntimePolicies(resMgr, prunedSets, keptSets, prunedPols, keptPols, prunedAssigns, keptAssigns); err != nil {
		return nil, err
	}
	return plan, nil
}

// installedPolicyNames names the policies applyBootBGPPolicies installs, the
// ones a peer group may name. A nil plan installs none.
func (plan *bootBGPPolicyPlan) installedPolicyNames() map[string]struct{} {
	if plan == nil {
		return nil
	}
	out := make(map[string]struct{}, len(plan.allPolicies))
	for _, p := range plan.allPolicies {
		out[p.Name] = struct{}{}
	}
	return out
}

// warnUnmatchableBootPolicies logs one warning per defined set or policy, from
// the config file or the saved state, with an ext_community entry or removal
// value that matches no route. The API refuses such a value, but one written
// before it did still loads as written, so that an upgrade does not fail the
// start.
func warnUnmatchableBootPolicies(plan *bootBGPPolicyPlan, lg *zap.Logger) {
	for _, ds := range plan.allDefinedSets {
		if err := ds.CheckMatchable(); err != nil {
			lg.Warn("BGP defined set has an entry that matches no route; loading it as written",
				zap.String("type", string(ds.Type)), zap.String("name", ds.Name), zap.Error(err))
		}
	}
	for _, p := range plan.allPolicies {
		if err := p.CheckMatchable(); err != nil {
			lg.Warn("BGP route policy removes an ext_community that matches no route; loading it as written",
				zap.String("policy", p.Name), zap.Error(err))
		}
	}
}

// applyBootBGPPolicies installs defined sets, policies, and global/per-neighbor
// assignments in strict dependency order before AddPeer and StartListening.
func applyBootBGPPolicies(ctx context.Context, session bootPolicySession, plan *bootBGPPolicyPlan) error {
	if plan == nil {
		return nil
	}
	for _, ds := range plan.allDefinedSets {
		if err := session.PutDefinedSet(ctx, ds); err != nil {
			return fmt.Errorf("apply boot defined set %s/%q: %w", ds.Type, ds.Name, err)
		}
	}
	for _, p := range plan.allPolicies {
		if err := session.PutPolicy(ctx, p); err != nil {
			return fmt.Errorf("apply boot policy %q: %w", p.Name, err)
		}
	}
	for _, a := range plan.allAssignments {
		if err := session.SetPolicyAssignment(ctx, a, false); err != nil {
			return fmt.Errorf("apply boot policy assignment %s/%s: %w", a.Target, a.Direction, err)
		}
	}
	return nil
}

func seedBootBGPPolicyServer(policySrv *server.BgpPolicyServer, plan *bootBGPPolicyPlan) {
	if policySrv == nil || plan == nil {
		return
	}
	policySrv.SeedBootState(
		plan.configDefinedSets, plan.runtimeDefinedSets,
		plan.configPolicies, plan.runtimePolicies,
		plan.configAssignments, plan.runtimeAssignments,
	)
}

func configPolicySpecs(cfg config.BGPConfig) ([]bgp.DefinedSet, []bgp.RoutePolicy, []bgp.PolicyAssignment, error) {
	sets := make([]bgp.DefinedSet, 0, len(cfg.DefinedSets))
	seenSets := make(map[bgp.DefinedSetKey]struct{}, len(cfg.DefinedSets))
	for i, raw := range cfg.DefinedSets {
		ds, err := raw.ToDomain()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("bgp.defined_sets[%d]: %w", i, err)
		}
		k := bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}
		if _, dup := seenSets[k]; dup {
			return nil, nil, nil, fmt.Errorf("bgp.defined_sets[%d]: duplicate defined set %s/%q", i, ds.Type, ds.Name)
		}
		seenSets[k] = struct{}{}
		sets = append(sets, ds)
	}

	pols := make([]bgp.RoutePolicy, 0, len(cfg.Policies))
	seenPols := make(map[string]struct{}, len(cfg.Policies))
	for i, raw := range cfg.Policies {
		p, err := raw.ToDomain()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("bgp.policies[%d]: %w", i, err)
		}
		if _, dup := seenPols[p.Name]; dup {
			return nil, nil, nil, fmt.Errorf("bgp.policies[%d]: duplicate policy %q", i, p.Name)
		}
		seenPols[p.Name] = struct{}{}
		pols = append(pols, p)
	}

	assigns := make([]bgp.PolicyAssignment, 0, len(cfg.PolicyAssignments))
	seenAssigns := make(map[bgp.PolicyAssignmentKey]struct{}, len(cfg.PolicyAssignments))
	for i, raw := range cfg.PolicyAssignments {
		a, err := raw.ToDomain()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("bgp.policy_assignments[%d]: %w", i, err)
		}
		if _, dup := seenAssigns[a.Key()]; dup {
			return nil, nil, nil, fmt.Errorf("bgp.policy_assignments[%d]: duplicate assignment %s/%s", i, a.Target, a.Direction)
		}
		seenAssigns[a.Key()] = struct{}{}
		assigns = append(assigns, a)
	}
	return sets, pols, assigns, nil
}

func mergeRuntimeDefinedSets(
	saved []netresource.ManagedBgpDefinedSet,
	cfgSets []bgp.DefinedSet,
	lg *zap.Logger,
) ([]bgp.DefinedSet, []netresource.ManagedBgpDefinedSet, bool, error) {
	cfgKeys := make(map[bgp.DefinedSetKey]struct{}, len(cfgSets))
	for _, ds := range cfgSets {
		cfgKeys[bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}] = struct{}{}
	}
	out := make([]bgp.DefinedSet, 0, len(saved))
	kept := make([]netresource.ManagedBgpDefinedSet, 0, len(saved))
	seen := make(map[bgp.DefinedSetKey]struct{}, len(saved))
	pruned := false
	for i, rec := range saved {
		typ, err := bgp.ParseDefinedSetType(rec.Type)
		if err == nil {
			if _, owned := cfgKeys[bgp.DefinedSetKey{Type: typ, Name: rec.Name}]; owned {
				lg.Warn("BGP defined set is declared in config; pruning saved runtime entry",
					zap.String("type", string(typ)), zap.String("name", rec.Name))
				pruned = true
				continue
			}
		}
		ds, err := managedToDefinedSet(rec)
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_bgp_defined_sets[%d] (%s/%q): %w", i, rec.Type, rec.Name, err)
		}
		key := bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}
		if _, dup := seen[key]; dup {
			return nil, nil, false, fmt.Errorf("runtime_bgp_defined_sets[%d]: duplicate defined set %s/%q", i, ds.Type, ds.Name)
		}
		seen[key] = struct{}{}
		out = append(out, ds)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

func mergeRuntimePolicies(
	saved []netresource.ManagedBgpRoutePolicy,
	cfgPolicies []bgp.RoutePolicy,
	lg *zap.Logger,
) ([]bgp.RoutePolicy, []netresource.ManagedBgpRoutePolicy, bool, error) {
	cfgNames := make(map[string]struct{}, len(cfgPolicies))
	for _, p := range cfgPolicies {
		cfgNames[p.Name] = struct{}{}
	}
	out := make([]bgp.RoutePolicy, 0, len(saved))
	kept := make([]netresource.ManagedBgpRoutePolicy, 0, len(saved))
	seen := make(map[string]struct{}, len(saved))
	pruned := false
	for i, rec := range saved {
		if _, owned := cfgNames[rec.Name]; owned {
			lg.Warn("BGP route policy is declared in config; pruning saved runtime entry", zap.String("policy", rec.Name))
			pruned = true
			continue
		}
		p, err := managedToRoutePolicy(rec)
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_bgp_policies[%d] (%q): %w", i, rec.Name, err)
		}
		if _, dup := seen[p.Name]; dup {
			return nil, nil, false, fmt.Errorf("runtime_bgp_policies[%d]: duplicate policy %q", i, p.Name)
		}
		seen[p.Name] = struct{}{}
		out = append(out, p)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

func mergeRuntimeAssignments(
	saved []netresource.ManagedBgpPolicyAssignment,
	cfgAssignments []bgp.PolicyAssignment,
	lg *zap.Logger,
) ([]bgp.PolicyAssignment, []netresource.ManagedBgpPolicyAssignment, bool, error) {
	cfgKeys := make(map[bgp.PolicyAssignmentKey]struct{}, len(cfgAssignments))
	for _, a := range cfgAssignments {
		cfgKeys[a.Key()] = struct{}{}
	}
	out := make([]bgp.PolicyAssignment, 0, len(saved))
	kept := make([]netresource.ManagedBgpPolicyAssignment, 0, len(saved))
	seen := make(map[bgp.PolicyAssignmentKey]struct{}, len(saved))
	pruned := false
	for i, rec := range saved {
		normTarget, tErr := bgp.NormalizePolicyTarget(rec.Target)
		normDir, dErr := bgp.ParsePolicyDirection(rec.Direction)
		if tErr == nil && dErr == nil {
			if _, owned := cfgKeys[bgp.PolicyAssignmentKey{Target: normTarget, Direction: normDir}]; owned {
				lg.Warn("BGP policy assignment is declared in config; pruning saved runtime entry",
					zap.String("target", normTarget), zap.String("direction", string(normDir)))
				pruned = true
				continue
			}
		}
		a, err := managedToPolicyAssignment(rec)
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_bgp_policy_assignments[%d] (%s/%s): %w", i, rec.Target, rec.Direction, err)
		}
		if _, dup := seen[a.Key()]; dup {
			return nil, nil, false, fmt.Errorf("runtime_bgp_policy_assignments[%d]: duplicate assignment %s/%s", i, a.Target, a.Direction)
		}
		seen[a.Key()] = struct{}{}
		rec.Target = a.Target
		rec.Direction = string(a.Direction)
		out = append(out, a)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

func validateBootPolicyDAG(plan *bootBGPPolicyPlan) error {
	setIdx := make(map[bgp.DefinedSetKey]struct{}, len(plan.allDefinedSets))
	for _, ds := range plan.allDefinedSets {
		setIdx[bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}] = struct{}{}
	}
	polIdx := make(map[string]struct{}, len(plan.allPolicies))
	for _, p := range plan.allPolicies {
		for _, ref := range p.ReferencedDefinedSets() {
			if _, ok := setIdx[ref]; !ok {
				return fmt.Errorf("boot policy preflight: policy %q references missing %s defined set %q", p.Name, ref.Type, ref.Name)
			}
		}
		polIdx[p.Name] = struct{}{}
	}
	for _, a := range plan.allAssignments {
		for _, pname := range a.Policies {
			if _, ok := polIdx[pname]; !ok {
				return fmt.Errorf("boot policy preflight: assignment %s/%s references missing policy %q", a.Target, a.Direction, pname)
			}
		}
	}
	return nil
}

func prunePromotedRuntimePolicies(
	resMgr *netresource.ResourceManager,
	prunedSets bool, keptSets []netresource.ManagedBgpDefinedSet,
	prunedPols bool, keptPols []netresource.ManagedBgpRoutePolicy,
	prunedAssigns bool, keptAssigns []netresource.ManagedBgpPolicyAssignment,
) error {
	if resMgr == nil {
		return nil
	}
	if prunedSets {
		if err := resMgr.SaveRuntimeBgpDefinedSets(keptSets); err != nil {
			return fmt.Errorf("prune config-owned runtime BGP defined sets: %w", err)
		}
	}
	if prunedPols {
		if err := resMgr.SaveRuntimeBgpPolicies(keptPols); err != nil {
			return fmt.Errorf("prune config-owned runtime BGP policies: %w", err)
		}
	}
	if prunedAssigns {
		if err := resMgr.SaveRuntimeBgpPolicyAssignments(keptAssigns); err != nil {
			return fmt.Errorf("prune config-owned runtime BGP policy assignments: %w", err)
		}
	}
	return nil
}

func managedToDefinedSet(rec netresource.ManagedBgpDefinedSet) (bgp.DefinedSet, error) {
	prefixes := make([]bgp.PrefixMatch, len(rec.Prefixes))
	for i, p := range rec.Prefixes {
		prefixes[i] = bgp.PrefixMatch{
			CIDR:          p.CIDR,
			MaskLengthMin: p.MaskLengthMin,
			MaskLengthMax: p.MaskLengthMax,
		}
	}
	return (bgp.DefinedSet{
		Type:     bgp.DefinedSetType(rec.Type),
		Name:     rec.Name,
		List:     rec.List,
		Prefixes: prefixes,
	}).Normalize()
}

func managedToRoutePolicy(rec netresource.ManagedBgpRoutePolicy) (bgp.RoutePolicy, error) {
	stmts := make([]bgp.PolicyStatement, len(rec.Statements))
	for i, st := range rec.Statements {
		stmts[i] = bgp.PolicyStatement{
			Name:       st.Name,
			Conditions: managedToConditions(st.Conditions),
			Actions:    managedToActions(st.Actions),
		}
	}
	return (bgp.RoutePolicy{Name: rec.Name, Statements: stmts}).Normalize()
}

func managedToConditions(c netresource.ManagedBgpPolicyConditions) bgp.PolicyConditions {
	out := bgp.PolicyConditions{
		PrefixSet:         managedToMatchSetRef(c.PrefixSet),
		NeighborSet:       managedToMatchSetRef(c.NeighborSet),
		AsPathSet:         managedToMatchSetRef(c.AsPathSet),
		CommunitySet:      managedToMatchSetRef(c.CommunitySet),
		ExtCommunitySet:   managedToMatchSetRef(c.ExtCommunitySet),
		LargeCommunitySet: managedToMatchSetRef(c.LargeCommunitySet),
	}
	if c.AsPathLength.Op != "" {
		out.AsPathLength = &bgp.AsPathLengthMatch{
			Op:    bgp.AsPathLengthOp(c.AsPathLength.Op),
			Value: c.AsPathLength.Value,
		}
	}
	if len(c.Families) > 0 {
		out.Families = make([]bgp.Family, len(c.Families))
		for i, f := range c.Families {
			out.Families[i] = bgp.Family(f)
		}
	}
	return out
}

func managedToMatchSetRef(r netresource.ManagedBgpMatchSetRef) *bgp.MatchSetRef {
	if r.Name == "" && r.Option == "" {
		return nil
	}
	return &bgp.MatchSetRef{Name: r.Name, Option: bgp.MatchSetOption(r.Option)}
}

func managedToActions(a netresource.ManagedBgpPolicyActions) bgp.PolicyActions {
	out := bgp.PolicyActions{
		Disposition:    bgp.RouteDisposition(a.Disposition),
		Community:      managedToCommunityMod(a.Community),
		ExtCommunity:   managedToCommunityMod(a.ExtCommunity),
		LargeCommunity: managedToCommunityMod(a.LargeCommunity),
		NextHop:        a.NextHop,
	}
	if a.LocalPref != 0 {
		v := a.LocalPref
		out.LocalPref = &v
	}
	if a.Med.Op != "" {
		out.Med = &bgp.MedModAction{Op: bgp.MedModOp(a.Med.Op), Value: a.Med.Value}
	}
	if a.AsPrepend.Repeat != 0 || a.AsPrepend.ASN != 0 {
		out.AsPrepend = &bgp.AsPrependAction{ASN: a.AsPrepend.ASN, Repeat: a.AsPrepend.Repeat}
	}
	return out
}

func managedToCommunityMod(a netresource.ManagedBgpCommunityModAction) *bgp.CommunityModAction {
	if a.Op == "" && len(a.Values) == 0 {
		return nil
	}
	return &bgp.CommunityModAction{Op: bgp.CommunityModOp(a.Op), Values: a.Values}
}

func managedToPolicyAssignment(rec netresource.ManagedBgpPolicyAssignment) (bgp.PolicyAssignment, error) {
	return (bgp.PolicyAssignment{
		Target:        rec.Target,
		Direction:     bgp.PolicyDirection(rec.Direction),
		Policies:      rec.Policies,
		DefaultAction: bgp.RouteDisposition(rec.DefaultAction),
	}).Normalize()
}
