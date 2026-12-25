package bgp

import (
	"math"
	"strings"
	"testing"
)

func TestDefinedSetNormalize_PrefixRules(t *testing.T) {
	ds, err := (DefinedSet{
		Type: DefinedSetPrefix,
		Name: "p4",
		Prefixes: []PrefixMatch{
			{CIDR: "10.0.0.5/24"},
			{CIDR: "10.1.0.0/16", MaskLengthMax: 24},
			{CIDR: "10.2.0.0/16", MaskLengthMin: 20},
			{CIDR: "0.0.0.0/0"},
			{CIDR: "0.0.0.0/0", MaskLengthMax: 24},
		},
	}).Normalize()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []PrefixMatch{
		{CIDR: "10.0.0.0/24", MaskLengthMin: 24, MaskLengthMax: 24},
		{CIDR: "10.1.0.0/16", MaskLengthMin: 16, MaskLengthMax: 24},
		{CIDR: "10.2.0.0/16", MaskLengthMin: 20, MaskLengthMax: 32},
		{CIDR: "0.0.0.0/0", MaskLengthMin: 0, MaskLengthMax: 0},
		{CIDR: "0.0.0.0/0", MaskLengthMin: 0, MaskLengthMax: 24},
	}
	for i := range want {
		if ds.Prefixes[i] != want[i] {
			t.Errorf("prefix[%d] = %+v, want %+v", i, ds.Prefixes[i], want[i])
		}
	}

	// IPv6 prefix with default max -> 128.
	ds6, err := (DefinedSet{
		Type:     DefinedSetPrefix,
		Name:     "p6",
		Prefixes: []PrefixMatch{{CIDR: "2001:db8::/32", MaskLengthMin: 48}},
	}).Normalize()
	if err != nil {
		t.Fatalf("ipv6 prefix error: %v", err)
	}
	if ds6.Prefixes[0] != (PrefixMatch{CIDR: "2001:db8::/32", MaskLengthMin: 48, MaskLengthMax: 128}) {
		t.Fatalf("ipv6 prefix = %+v", ds6.Prefixes[0])
	}

	badCases := []struct {
		name string
		set  DefinedSet
	}{
		{"mixed v4 and v6", DefinedSet{
			Type: DefinedSetPrefix, Name: "mixed",
			Prefixes: []PrefixMatch{{CIDR: "10.0.0.0/8"}, {CIDR: "2001:db8::/32"}},
		}},
		{"min less than prefix len", DefinedSet{
			Type: DefinedSetPrefix, Name: "bad-min",
			Prefixes: []PrefixMatch{{CIDR: "10.0.0.0/16", MaskLengthMin: 8, MaskLengthMax: 24}},
		}},
		{"max less than min", DefinedSet{
			Type: DefinedSetPrefix, Name: "bad-order",
			Prefixes: []PrefixMatch{{CIDR: "10.0.0.0/16", MaskLengthMin: 24, MaskLengthMax: 20}},
		}},
		{"max exceeds 32", DefinedSet{
			Type: DefinedSetPrefix, Name: "bad-max",
			Prefixes: []PrefixMatch{{CIDR: "10.0.0.0/16", MaskLengthMin: 16, MaskLengthMax: 33}},
		}},
		{"max exceeds 128", DefinedSet{
			Type: DefinedSetPrefix, Name: "bad-max6",
			Prefixes: []PrefixMatch{{CIDR: "2001:db8::/32", MaskLengthMin: 32, MaskLengthMax: 129}},
		}},
		{"4in6 prefix", DefinedSet{
			Type: DefinedSetPrefix, Name: "v4in6",
			Prefixes: []PrefixMatch{{CIDR: "::ffff:10.0.0.0/120"}},
		}},
		{"prefix set with list", DefinedSet{
			Type: DefinedSetPrefix, Name: "list-in-pfx",
			List: []string{"10.0.0.0/8"},
		}},
		{"empty prefix set", DefinedSet{
			Type: DefinedSetPrefix, Name: "empty",
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.set.Normalize(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestDefinedSetNormalize_IdentifiersAndEntries(t *testing.T) {
	for _, badName := range []string{"", "a/b", "has space", "ctrl\x00name", "tab\tname", strings.Repeat("x", MaxPolicyNameLen+1)} {
		if err := ValidatePolicyIdentifier("policy", badName); err == nil {
			t.Errorf("ValidatePolicyIdentifier(%q) = nil, want error", badName)
		}
	}

	validSets := []DefinedSet{
		{Type: DefinedSetNeighbor, Name: "nb", List: []string{"192.0.2.1", "192.0.2.0/24", "fe80::1%eth0", "fe80::/64%eth0"}},
		{Type: DefinedSetAsPath, Name: "asp", List: []string{"^65001_", "_65002$", "_65003_", "^65004$", "^(65001|65002)_"}},
		{Type: DefinedSetCommunity, Name: "cm", List: []string{"65001:100", "no-export", "65001:.*", "65536"}},
		{Type: DefinedSetExtCommunity, Name: "ecm", List: []string{"rt:65001:100", "rt:1.0:100", "soo:192.0.2.1:10", "encap:gre", "lb:65001:1000"}},
		{Type: DefinedSetLargeCommunity, Name: "lcm", List: []string{"65001:1:100", "^65001:.*:100$"}},
	}
	for _, ds := range validSets {
		if _, err := ds.Normalize(); err != nil {
			t.Errorf("valid set %s/%s failed: %v", ds.Type, ds.Name, err)
		}
	}

	invalidSets := []struct {
		name string
		set  DefinedSet
	}{
		{"unknown type", DefinedSet{Type: "bogus", Name: "x", List: []string{"1"}}},
		{"neighbor invalid ip", DefinedSet{Type: DefinedSetNeighbor, Name: "n", List: []string{"not-an-ip"}}},
		{"neighbor zone on global", DefinedSet{Type: DefinedSetNeighbor, Name: "n", List: []string{"2001:db8::1%eth0"}}},
		{"as_path bad regex", DefinedSet{Type: DefinedSetAsPath, Name: "a", List: []string{"[unclosed"}}},
		{"as_path asn overflow", DefinedSet{Type: DefinedSetAsPath, Name: "a", List: []string{"^99999999999_"}}},
		{"community bad regex", DefinedSet{Type: DefinedSetCommunity, Name: "c", List: []string{"(bad"}}},
		{"ext_community missing subtype", DefinedSet{Type: DefinedSetExtCommunity, Name: "e", List: []string{"65001:100"}}},
		{"ext_community unknown subtype", DefinedSet{Type: DefinedSetExtCommunity, Name: "e", List: []string{"color:0:100"}}},
		{"large_community overflow", DefinedSet{Type: DefinedSetLargeCommunity, Name: "l", List: []string{"4294967296:1:1"}}},
		{"non-prefix with prefixes field", DefinedSet{Type: DefinedSetCommunity, Name: "c", Prefixes: []PrefixMatch{{CIDR: "10.0.0.0/8"}}}},
	}
	for _, tc := range invalidSets {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.set.Normalize(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRoutePolicyNormalize_ConditionsAndActions(t *testing.T) {
	lp := uint32(200)
	pol, err := (RoutePolicy{
		Name: "in-policy",
		Statements: []PolicyStatement{
			{
				Name: "10",
				Conditions: PolicyConditions{
					PrefixSet:         &MatchSetRef{Name: "p4", Option: MatchSetInvert},
					NeighborSet:       &MatchSetRef{Name: "nb"},
					AsPathSet:         &MatchSetRef{Name: "asp", Option: MatchSetAll},
					CommunitySet:      &MatchSetRef{Name: "cm", Option: MatchSetAny},
					ExtCommunitySet:   &MatchSetRef{Name: "ecm", Option: MatchSetInvert},
					LargeCommunitySet: &MatchSetRef{Name: "lcm", Option: MatchSetAll},
					AsPathLength:      &AsPathLengthMatch{Op: AsPathLengthLe, Value: 0},
					Families:          []Family{FamilyIPv4Unicast, FamilyVPNv4, FamilyEVPN},
				},
				Actions: PolicyActions{
					Disposition:    RouteDispositionAccept,
					LocalPref:      &lp,
					Med:            &MedModAction{Op: MedModAdd, Value: -50},
					AsPrepend:      &AsPrependAction{ASN: 0, Repeat: 3},
					Community:      &CommunityModAction{Op: CommunityModAdd, Values: []string{"65001:100", "no-export"}},
					ExtCommunity:   &CommunityModAction{Op: CommunityModReplace, Values: []string{"rt:65001:100", "rt:1.0:100", "rt:65536:100", "soo:4294967295:1", "rt:0.65000:1", "rt:065000:1", "rt:070000:01", "rt:192.0.2.1:10", "rt:2001:db8::1:10", "soo:65001:200", "encap:gre", "lb:65001:1000", "valid"}},
					LargeCommunity: &CommunityModAction{Op: CommunityModRemove, Values: []string{"^65001:.*:100$"}},
					NextHop:        "self",
				},
			},
			{
				Name: "20",
				Actions: PolicyActions{
					Med:     &MedModAction{Op: MedModSet, Value: 0},
					NextHop: "2001:0db8::0001",
				},
			},
		},
	}).Normalize()
	if err != nil {
		t.Fatalf("valid policy failed: %v", err)
	}
	if pol.Statements[0].Conditions.NeighborSet.Option != MatchSetAny {
		t.Errorf("default neighbor option = %q, want any", pol.Statements[0].Conditions.NeighborSet.Option)
	}
	if pol.Statements[1].Actions.NextHop != "2001:db8::1" {
		t.Errorf("next_hop canonicalization = %q, want 2001:db8::1", pol.Statements[1].Actions.NextHop)
	}
	if refs := pol.ReferencedDefinedSets(); len(refs) != 6 {
		t.Errorf("ReferencedDefinedSets len = %d, want 6 (%+v)", len(refs), refs)
	}

	// Opaque extra family acceptance.
	if _, err := (RoutePolicy{
		Name: "opaque-pol",
		Statements: []PolicyStatement{{
			Name:       "10",
			Conditions: PolicyConditions{Families: []Family{"custom_opaque"}},
			Actions:    PolicyActions{Disposition: RouteDispositionAccept},
		}},
	}).NormalizeWithOpaque([]string{"custom_opaque"}); err != nil {
		t.Fatalf("NormalizeWithOpaque failed: %v", err)
	}

	zeroLP := uint32(0)
	badPolicies := []struct {
		name string
		pol  RoutePolicy
	}{
		{"slash in policy name", RoutePolicy{Name: "a/b"}},
		{"slash in stmt name", RoutePolicy{Name: "p", Statements: []PolicyStatement{{Name: "a/b"}}}},
		{"duplicate stmt names", RoutePolicy{Name: "p", Statements: []PolicyStatement{{Name: "10"}, {Name: "10"}}}},
		{"prefix_set option all", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Conditions: PolicyConditions{PrefixSet: &MatchSetRef{Name: "p4", Option: MatchSetAll}},
		}}}},
		{"neighbor_set option all", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Conditions: PolicyConditions{NeighborSet: &MatchSetRef{Name: "nb", Option: MatchSetAll}},
		}}}},
		{"duplicate family", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Conditions: PolicyConditions{Families: []Family{FamilyVPNv4, FamilyVPNv4}},
		}}}},
		{"unknown family", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Conditions: PolicyConditions{Families: []Family{"unknown_af"}},
		}}}},
		{"local_pref 0", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{LocalPref: &zeroLP},
		}}}},
		{"med set negative", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{Med: &MedModAction{Op: MedModSet, Value: -1}},
		}}}},
		{"med set overflow", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{Med: &MedModAction{Op: MedModSet, Value: math.MaxUint32 + 1}},
		}}}},
		{"med add zero", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{Med: &MedModAction{Op: MedModAdd, Value: 0}},
		}}}},
		{"as_prepend repeat 0", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{AsPrepend: &AsPrependAction{ASN: 65001, Repeat: 0}},
		}}}},
		{"as_prepend repeat 33", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{AsPrepend: &AsPrependAction{ASN: 65001, Repeat: 33}},
		}}}},
		{"community add invalid value", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{Community: &CommunityModAction{Op: CommunityModAdd, Values: []string{"65536:1"}}},
		}}}},
		{"ext_community add 4-octet ASN with a 32-bit value", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"rt:65536:65536"}}},
		}}}},
		{"ext_community add dotted ASN with a 32-bit value", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"rt:1.0:65536"}}},
		}}}},
		{"ext_community add IPv4-mapped IPv6 administrator", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"rt:::ffff:192.0.2.1:1"}}},
		}}}},
		{"ext_community add ASN beyond 32 bits", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"rt:4294967296:1"}}},
		}}}},
		{"ext_community add uppercase validation", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"VALID"}}},
		}}}},
		{"ext_community add ipv6 ending with ::", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"rt:2001:db8:::100"}}},
		}}}},
		{"ext_community add expanded ipv6 canonicalizing to trailing ::", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"rt:2001:db8:0:0:0:0:0:0:100"}}},
		}}}},
		{"ext_community add expanded ipv6 canonicalizing to leading ::", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"rt:0:0:0:0:0:0:0:1:100"}}},
		}}}},
		{"large_community add non-numeric", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{LargeCommunity: &CommunityModAction{Op: CommunityModAdd, Values: []string{"65001:.*:1"}}},
		}}}},
		{"empty community values", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{Community: &CommunityModAction{Op: CommunityModAdd}},
		}}}},
		{"next_hop multicast", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{NextHop: "224.0.0.1"},
		}}}},
		{"next_hop unspecified", RoutePolicy{Name: "p", Statements: []PolicyStatement{{
			Name: "10", Actions: PolicyActions{NextHop: "::"},
		}}}},
	}
	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.pol.Normalize(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestPolicyAssignmentNormalize(t *testing.T) {
	a, err := (PolicyAssignment{
		Target:        "::ffff:192.0.2.10",
		Direction:     PolicyDirectionImport,
		Policies:      []string{"p1", "p2"},
		DefaultAction: RouteDispositionReject,
	}).Normalize()
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if a.Target != "192.0.2.10" {
		t.Errorf("target = %q, want 192.0.2.10", a.Target)
	}

	g, err := (PolicyAssignment{
		Target:        "GLOBAL",
		Direction:     PolicyDirectionExport,
		DefaultAction: RouteDispositionAccept,
	}).Normalize()
	if err != nil {
		t.Fatalf("global Normalize failed: %v", err)
	}
	if g.Target != PolicyTargetGlobal {
		t.Errorf("target = %q, want global", g.Target)
	}

	bad := []PolicyAssignment{
		{Target: "", Direction: PolicyDirectionImport, DefaultAction: RouteDispositionAccept},
		{Target: "0.0.0.0", Direction: PolicyDirectionImport, DefaultAction: RouteDispositionAccept},
		{Target: "global", Direction: "sideways", DefaultAction: RouteDispositionAccept},
		{Target: "global", Direction: PolicyDirectionImport, DefaultAction: RouteDispositionUnspecified},
		{Target: "global", Direction: PolicyDirectionImport, Policies: []string{"p1", "p1"}, DefaultAction: RouteDispositionAccept},
	}
	for i, b := range bad {
		if _, err := b.Normalize(); err == nil {
			t.Errorf("bad[%d] = %+v: expected error, got nil", i, b)
		}
	}
}

func TestExactExtCommunityValue(t *testing.T) {
	cases := []struct {
		in, sub, canon string
		ok             bool
	}{
		{"rt:65000:100", "rt", "65000:100", true},
		{"rt:70000:100", "rt", "70000:100", true},
		{"rt:1.4464:100", "rt", "70000:100", true},
		{"rt:0.65000:100", "rt", "0.65000:100", true},
		{"SOO:192.0.2.1:7", "SOO", "192.0.2.1:7", true},
		{"rt:70000", "", "", false},
		{"rt:70000:70000", "", "", false},
		{"rt:065000:1", "", "", false},
		{"rt:1.2.3:100", "", "", false},
		{"rt:65000:.*", "", "", false},
		{`rt:^1\.4464:100$`, "", "", false},
		{"rt:2001:db8::1:10", "", "", false},
		{"lb:65000:1000", "", "", false},
	}
	for _, tc := range cases {
		sub, id, ok := ExactExtCommunityValue(tc.in)
		if ok != tc.ok || sub != tc.sub || (ok && id.String() != tc.canon) {
			t.Errorf("ExactExtCommunityValue(%q) = %q, %v, %v; want %q, %q, %v", tc.in, sub, id, ok, tc.sub, tc.canon, tc.ok)
		}
	}
}

func TestCheckMatchable_ExtCommunity(t *testing.T) {
	good := []string{
		"rt:65000:100", "rt:70000:100", "rt:1.4464:100", "soo:192.0.2.1:7",
		"rt:70000", "rt:4294967295", "rt:04294967295", // GoBGP's 32-bit community form
		"rt:65000:.*", `rt:^1\.4464:.*$`, "rt:2001:db8::1:10", "lb:65000:1000", "encap:vxlan",
		// No valid value, but one with a dot goes to GoBGP as written, where
		// a dot is a wildcard (rt:1.2.3:100 matches 10203:100).
		"rt:1.2.3:100", "rt:65.00:100", "rt:1.2:70000", "soo:192.0.2.300:1",
		"rt:1.4464:70000", "rt:1.70000:1", "soo:192.0.2.300:70000", "rt:1.2.3.4.5.6.7.8.9.10.11:1",
	}
	bad := []string{
		"rt:4294967296", "rt:04294967296", "rt:4294967296:1", "rt:70000:70000", "rt:65000:4294967296",
		"rt:065000:1", "rt:65000:01", "soo:4294967296:1",
	}
	for _, e := range good {
		ds, err := DefinedSet{Type: DefinedSetExtCommunity, Name: "s", List: []string{e}}.Normalize()
		if err != nil {
			t.Fatalf("Normalize(%q): %v", e, err)
		}
		if err := ds.CheckMatchable(); err != nil {
			t.Errorf("CheckMatchable set entry %q: %v", e, err)
		}
		p := rmPolicy(e)
		if _, err := p.Normalize(); err != nil {
			t.Fatalf("Normalize remove %q: %v", e, err)
		}
		if err := p.CheckMatchable(); err != nil {
			t.Errorf("CheckMatchable remove %q: %v", e, err)
		}
	}
	for _, e := range bad {
		// Normalize keeps accepting them, so that a set written before still
		// loads.
		ds, err := DefinedSet{Type: DefinedSetExtCommunity, Name: "s", List: []string{"rt:65000:1", e}}.Normalize()
		if err != nil {
			t.Fatalf("Normalize(%q): %v", e, err)
		}
		if err := ds.CheckMatchable(); err == nil {
			t.Errorf("CheckMatchable set entry %q: no error", e)
		}
		if err := rmPolicy(e).CheckMatchable(); err == nil {
			t.Errorf("CheckMatchable remove %q: no error", e)
		}
	}
	// Other set types are not ext_community patterns.
	if err := (DefinedSet{Type: DefinedSetCommunity, Name: "c", List: []string{"rt:70000:70000"}}).CheckMatchable(); err != nil {
		t.Errorf("CheckMatchable community set: %v", err)
	}
}

func rmPolicy(v string) RoutePolicy {
	return RoutePolicy{Name: "p", Statements: []PolicyStatement{{
		Name:    "10",
		Actions: PolicyActions{ExtCommunity: &CommunityModAction{Op: CommunityModRemove, Values: []string{v}}},
	}}}
}
