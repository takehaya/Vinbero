package config

import (
	"fmt"
	"math"

	"github.com/takehaya/vinbero/pkg/bgp"
)

type BGPPrefixMatchConfig struct {
	CIDR          string `yaml:"cidr,omitempty" json:"cidr,omitempty"`
	MaskLengthMin uint32 `yaml:"mask_length_min,omitempty" json:"mask_length_min,omitempty"`
	MaskLengthMax uint32 `yaml:"mask_length_max,omitempty" json:"mask_length_max,omitempty"`
}

type BGPDefinedSetConfig struct {
	Type     string                 `yaml:"type,omitempty" json:"type,omitempty"`
	Name     string                 `yaml:"name,omitempty" json:"name,omitempty"`
	List     []string               `yaml:"list,omitempty" json:"list,omitempty"`
	Prefixes []BGPPrefixMatchConfig `yaml:"prefixes,omitempty" json:"prefixes,omitempty"`
}

type BGPMatchSetRefConfig struct {
	Name   string `yaml:"name,omitempty" json:"name,omitempty"`
	Option string `yaml:"option,omitempty" json:"option,omitempty"`
}

type BGPAsPathLengthMatchConfig struct {
	Op    string `yaml:"op,omitempty" json:"op,omitempty"`
	Value uint32 `yaml:"value,omitempty" json:"value,omitempty"`
}

type BGPPolicyConditionsConfig struct {
	PrefixSet         *BGPMatchSetRefConfig       `yaml:"prefix_set,omitempty" json:"prefix_set,omitempty"`
	NeighborSet       *BGPMatchSetRefConfig       `yaml:"neighbor_set,omitempty" json:"neighbor_set,omitempty"`
	AsPathSet         *BGPMatchSetRefConfig       `yaml:"as_path_set,omitempty" json:"as_path_set,omitempty"`
	CommunitySet      *BGPMatchSetRefConfig       `yaml:"community_set,omitempty" json:"community_set,omitempty"`
	ExtCommunitySet   *BGPMatchSetRefConfig       `yaml:"ext_community_set,omitempty" json:"ext_community_set,omitempty"`
	LargeCommunitySet *BGPMatchSetRefConfig       `yaml:"large_community_set,omitempty" json:"large_community_set,omitempty"`
	AsPathLength      *BGPAsPathLengthMatchConfig `yaml:"as_path_length,omitempty" json:"as_path_length,omitempty"`
	Families          []string                    `yaml:"families,omitempty" json:"families,omitempty"`
}

type BGPCommunityModActionConfig struct {
	Op     string   `yaml:"op,omitempty" json:"op,omitempty"`
	Values []string `yaml:"values,omitempty" json:"values,omitempty"`
}

type BGPMedModActionConfig struct {
	Op    string `yaml:"op,omitempty" json:"op,omitempty"`
	Value int64  `yaml:"value,omitempty" json:"value,omitempty"`
}

type BGPAsPrependActionConfig struct {
	ASN    uint32 `yaml:"asn,omitempty" json:"asn,omitempty"`
	Repeat uint32 `yaml:"repeat,omitempty" json:"repeat,omitempty"`
}

type BGPPolicyActionsConfig struct {
	Disposition    string                       `yaml:"disposition,omitempty" json:"disposition,omitempty"`
	LocalPref      *uint32                      `yaml:"local_pref,omitempty" json:"local_pref,omitempty"`
	Med            *BGPMedModActionConfig       `yaml:"med,omitempty" json:"med,omitempty"`
	AsPrepend      *BGPAsPrependActionConfig    `yaml:"as_prepend,omitempty" json:"as_prepend,omitempty"`
	Community      *BGPCommunityModActionConfig `yaml:"community,omitempty" json:"community,omitempty"`
	ExtCommunity   *BGPCommunityModActionConfig `yaml:"ext_community,omitempty" json:"ext_community,omitempty"`
	LargeCommunity *BGPCommunityModActionConfig `yaml:"large_community,omitempty" json:"large_community,omitempty"`
	NextHop        string                       `yaml:"next_hop,omitempty" json:"next_hop,omitempty"`
}

type BGPPolicyStatementConfig struct {
	Name       string                    `yaml:"name,omitempty" json:"name,omitempty"`
	Conditions BGPPolicyConditionsConfig `yaml:"conditions,omitempty" json:"conditions,omitempty"`
	Actions    BGPPolicyActionsConfig    `yaml:"actions,omitempty" json:"actions,omitempty"`
}

type BGPRoutePolicyConfig struct {
	Name       string                     `yaml:"name,omitempty" json:"name,omitempty"`
	Statements []BGPPolicyStatementConfig `yaml:"statements,omitempty" json:"statements,omitempty"`
}

type BGPPolicyAssignmentConfig struct {
	Target        string   `yaml:"target,omitempty" json:"target,omitempty"`
	Direction     string   `yaml:"direction,omitempty" json:"direction,omitempty"`
	Policies      []string `yaml:"policies,omitempty" json:"policies,omitempty"`
	DefaultAction string   `yaml:"default_action,omitempty" json:"default_action,omitempty"`
}

// ValidatePolicies validates bgp.defined_sets, bgp.policies, and
// bgp.policy_assignments, including uniqueness and full DAG integrity within
// the static configuration.
func (c *BGPConfig) ValidatePolicies(opaqueNames []string) error {
	sets := make(map[bgp.DefinedSetKey]struct{}, len(c.DefinedSets))
	for i, raw := range c.DefinedSets {
		ds, err := raw.ToDomain()
		if err != nil {
			return fmt.Errorf("bgp.defined_sets[%d]: %w", i, err)
		}
		key := bgp.DefinedSetKey{Type: ds.Type, Name: ds.Name}
		if _, dup := sets[key]; dup {
			return fmt.Errorf("bgp.defined_sets[%d]: duplicate defined set %s/%q", i, ds.Type, ds.Name)
		}
		sets[key] = struct{}{}
	}

	policies := make(map[string]struct{}, len(c.Policies))
	for i, raw := range c.Policies {
		pol, err := raw.ToDomainWithOpaque(opaqueNames)
		if err != nil {
			return fmt.Errorf("bgp.policies[%d]: %w", i, err)
		}
		if _, dup := policies[pol.Name]; dup {
			return fmt.Errorf("bgp.policies[%d]: duplicate policy %q", i, pol.Name)
		}
		for _, ref := range pol.ReferencedDefinedSets() {
			if _, ok := sets[ref]; !ok {
				return fmt.Errorf("bgp.policies[%d] (%q): references unknown %s defined set %q", i, pol.Name, ref.Type, ref.Name)
			}
		}
		policies[pol.Name] = struct{}{}
	}

	assigns := make(map[bgp.PolicyAssignmentKey]struct{}, len(c.PolicyAssignments))
	for i, raw := range c.PolicyAssignments {
		a, err := raw.ToDomain()
		if err != nil {
			return fmt.Errorf("bgp.policy_assignments[%d]: %w", i, err)
		}
		key := a.Key()
		if _, dup := assigns[key]; dup {
			return fmt.Errorf("bgp.policy_assignments[%d]: duplicate assignment for %s/%s", i, a.Target, a.Direction)
		}
		for _, pname := range a.Policies {
			if _, ok := policies[pname]; !ok {
				return fmt.Errorf("bgp.policy_assignments[%d] (%s/%s): references unknown policy %q", i, a.Target, a.Direction, pname)
			}
		}
		assigns[key] = struct{}{}
	}
	return nil
}

func (c BGPDefinedSetConfig) ToDomain() (bgp.DefinedSet, error) {
	prefixes := make([]bgp.PrefixMatch, 0, len(c.Prefixes))
	for i, p := range c.Prefixes {
		if p.MaskLengthMin > math.MaxUint8 || p.MaskLengthMax > math.MaxUint8 {
			return bgp.DefinedSet{}, fmt.Errorf("prefixes[%d]: mask length out of range (0..255)", i)
		}
		prefixes = append(prefixes, bgp.PrefixMatch{
			CIDR:          p.CIDR,
			MaskLengthMin: uint8(p.MaskLengthMin),
			MaskLengthMax: uint8(p.MaskLengthMax),
		})
	}
	ds, err := (bgp.DefinedSet{
		Type:     bgp.DefinedSetType(c.Type),
		Name:     c.Name,
		List:     c.List,
		Prefixes: prefixes,
	}).Normalize()
	if err == nil {
		err = ds.CheckMatchable()
	}
	if err != nil {
		return bgp.DefinedSet{}, err
	}
	return ds, nil
}

func (c BGPRoutePolicyConfig) ToDomain() (bgp.RoutePolicy, error) {
	return c.ToDomainWithOpaque(nil)
}

func (c BGPRoutePolicyConfig) ToDomainWithOpaque(opaqueNames []string) (bgp.RoutePolicy, error) {
	stmts := make([]bgp.PolicyStatement, 0, len(c.Statements))
	for i, st := range c.Statements {
		dom, err := st.toDomain()
		if err != nil {
			return bgp.RoutePolicy{}, fmt.Errorf("statements[%d]: %w", i, err)
		}
		stmts = append(stmts, dom)
	}
	p, err := (bgp.RoutePolicy{
		Name:       c.Name,
		Statements: stmts,
	}).NormalizeWithOpaque(opaqueNames)
	if err == nil {
		err = p.CheckMatchable()
	}
	if err != nil {
		return bgp.RoutePolicy{}, err
	}
	return p, nil
}

func (c BGPPolicyStatementConfig) toDomain() (bgp.PolicyStatement, error) {
	cond := bgp.PolicyConditions{
		PrefixSet:         matchSetRefConfigToDomain(c.Conditions.PrefixSet),
		NeighborSet:       matchSetRefConfigToDomain(c.Conditions.NeighborSet),
		AsPathSet:         matchSetRefConfigToDomain(c.Conditions.AsPathSet),
		CommunitySet:      matchSetRefConfigToDomain(c.Conditions.CommunitySet),
		ExtCommunitySet:   matchSetRefConfigToDomain(c.Conditions.ExtCommunitySet),
		LargeCommunitySet: matchSetRefConfigToDomain(c.Conditions.LargeCommunitySet),
	}
	if c.Conditions.AsPathLength != nil {
		cond.AsPathLength = &bgp.AsPathLengthMatch{
			Op:    bgp.AsPathLengthOp(c.Conditions.AsPathLength.Op),
			Value: c.Conditions.AsPathLength.Value,
		}
	}
	if len(c.Conditions.Families) > 0 {
		cond.Families = make([]bgp.Family, len(c.Conditions.Families))
		for i, f := range c.Conditions.Families {
			cond.Families[i] = bgp.Family(f)
		}
	}
	act, err := c.Actions.toDomain()
	if err != nil {
		return bgp.PolicyStatement{}, err
	}
	return bgp.PolicyStatement{
		Name:       c.Name,
		Conditions: cond,
		Actions:    act,
	}, nil
}

func (c BGPPolicyActionsConfig) toDomain() (bgp.PolicyActions, error) {
	act := bgp.PolicyActions{
		Disposition:    bgp.RouteDisposition(c.Disposition),
		LocalPref:      c.LocalPref,
		Community:      communityModConfigToDomain(c.Community),
		ExtCommunity:   communityModConfigToDomain(c.ExtCommunity),
		LargeCommunity: communityModConfigToDomain(c.LargeCommunity),
		NextHop:        c.NextHop,
	}
	if c.Med != nil {
		act.Med = &bgp.MedModAction{Op: bgp.MedModOp(c.Med.Op), Value: c.Med.Value}
	}
	if c.AsPrepend != nil {
		if c.AsPrepend.Repeat > math.MaxUint8 {
			return bgp.PolicyActions{}, fmt.Errorf("as_prepend.repeat %d out of range", c.AsPrepend.Repeat)
		}
		act.AsPrepend = &bgp.AsPrependAction{
			ASN:    c.AsPrepend.ASN,
			Repeat: uint8(c.AsPrepend.Repeat),
		}
	}
	return act, nil
}

func (c BGPPolicyAssignmentConfig) ToDomain() (bgp.PolicyAssignment, error) {
	return (bgp.PolicyAssignment{
		Target:        c.Target,
		Direction:     bgp.PolicyDirection(c.Direction),
		Policies:      c.Policies,
		DefaultAction: bgp.RouteDisposition(c.DefaultAction),
	}).Normalize()
}

func matchSetRefConfigToDomain(r *BGPMatchSetRefConfig) *bgp.MatchSetRef {
	if r == nil {
		return nil
	}
	return &bgp.MatchSetRef{
		Name:   r.Name,
		Option: bgp.MatchSetOption(r.Option),
	}
}

func communityModConfigToDomain(a *BGPCommunityModActionConfig) *bgp.CommunityModAction {
	if a == nil {
		return nil
	}
	return &bgp.CommunityModAction{
		Op:     bgp.CommunityModOp(a.Op),
		Values: a.Values,
	}
}
