package netresource

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func TestRuntimeBgpPoliciesSaveReloadAndStrictUnmarshal(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	mgr, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}

	sets := []ManagedBgpDefinedSet{
		{Type: "community", Name: "b-comm", List: []string{"65001:200"}},
		{Type: "prefix", Name: "a-pfx", Prefixes: []ManagedBgpPrefixMatch{{CIDR: "10.0.0.0/8", MaskLengthMin: 16, MaskLengthMax: 24}}},
	}
	pols := []ManagedBgpRoutePolicy{
		{
			Name: "z-pol",
			Statements: []ManagedBgpPolicyStatement{{
				Name: "10",
				Conditions: ManagedBgpPolicyConditions{
					PrefixSet:    ManagedBgpMatchSetRef{Name: "a-pfx", Option: "any"},
					AsPathLength: ManagedBgpAsPathLengthMatch{Op: "le", Value: 5},
					Families:     []string{"ipv4_unicast", "vpnv4"},
				},
				Actions: ManagedBgpPolicyActions{
					Disposition: "accept",
					LocalPref:   250,
					Med:         ManagedBgpMedModAction{Op: "set", Value: 100},
					AsPrepend:   ManagedBgpAsPrependAction{ASN: 65001, Repeat: 2},
					Community:   ManagedBgpCommunityModAction{Op: "add", Values: []string{"65001:100"}},
					NextHop:     "self",
				},
			}},
		},
		{Name: "a-pol"},
	}
	assigns := []ManagedBgpPolicyAssignment{
		{Target: "global", Direction: "export", Policies: []string{"z-pol"}, DefaultAction: "accept"},
		{Target: "192.0.2.2", Direction: "import", Policies: []string{"a-pol"}, DefaultAction: "reject"},
	}

	if err := mgr.SaveRuntimeBgpDefinedSets(sets); err != nil {
		t.Fatalf("SaveRuntimeBgpDefinedSets: %v", err)
	}
	if err := mgr.SaveRuntimeBgpPolicies(pols); err != nil {
		t.Fatalf("SaveRuntimeBgpPolicies: %v", err)
	}
	if err := mgr.SaveRuntimeBgpPolicyAssignments(assigns); err != nil {
		t.Fatalf("SaveRuntimeBgpPolicyAssignments: %v", err)
	}

	// Mutating caller slices must not mutate stored state.
	sets[0].List[0] = "mutated"
	pols[0].Statements[0].Actions.Community.Values[0] = "mutated"
	assigns[0].Policies[0] = "mutated"

	reloaded, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload NewResourceManager: %v", err)
	}
	gotSets := reloaded.RuntimeBgpDefinedSets()
	if len(gotSets) != 2 || gotSets[0].Type != "community" || gotSets[0].List[0] != "65001:200" || gotSets[1].Type != "prefix" {
		t.Fatalf("reloaded sets = %+v", gotSets)
	}
	gotPols := reloaded.RuntimeBgpPolicies()
	if len(gotPols) != 2 || gotPols[0].Name != "a-pol" || gotPols[1].Name != "z-pol" {
		t.Fatalf("reloaded policies = %+v", gotPols)
	}
	if gotPols[1].Statements[0].Actions.LocalPref != 250 {
		t.Fatalf("reloaded local_pref = %d, want 250", gotPols[1].Statements[0].Actions.LocalPref)
	}
	if gotPols[1].Statements[0].Actions.Community.Values[0] != "65001:100" {
		t.Fatalf("deep copy failed: %+v", gotPols[1].Statements[0].Actions.Community)
	}
	gotAssigns := reloaded.RuntimeBgpPolicyAssignments()
	if len(gotAssigns) != 2 || gotAssigns[0].Target != "192.0.2.2" || gotAssigns[1].Target != "global" {
		t.Fatalf("reloaded assignments = %+v", gotAssigns)
	}

	// Strict UnmarshalJSON refuses unknown fields at top-level and nested structs.
	var badPol ManagedBgpRoutePolicy
	if err := json.Unmarshal([]byte(`{"name":"p","future_field":true}`), &badPol); err == nil {
		t.Fatal("expected strict UnmarshalJSON to reject unknown field")
	}
	if err := json.Unmarshal([]byte(`{"name":"p","statements":[{"name":"10","conditions":{"prefix_set":{"name":"a","unknown_opt":1}}}]}`), &badPol); err == nil {
		t.Fatal("expected strict UnmarshalJSON to reject unknown nested condition field")
	}
	if err := json.Unmarshal([]byte(`{"name":"p","statements":[{"name":"10","actions":{"med":{"op":"set","value":10,"extra":true}}}]}`), &badPol); err == nil {
		t.Fatal("expected strict UnmarshalJSON to reject unknown nested action field")
	}
	var badSet ManagedBgpDefinedSet
	if err := json.Unmarshal([]byte(`{"type":"prefix","name":"p","future_field":1}`), &badSet); err == nil {
		t.Fatal("expected strict UnmarshalJSON to reject unknown field in defined set")
	}
	if err := json.Unmarshal([]byte(`{"type":"prefix","name":"p","prefixes":[{"cidr":"10.0.0.0/8","unknown_k":1}]}`), &badSet); err == nil {
		t.Fatal("expected strict UnmarshalJSON to reject unknown nested prefix field")
	}
	var badAssign ManagedBgpPolicyAssignment
	if err := json.Unmarshal([]byte(`{"target":"global","direction":"import","default_action":"accept","future":1}`), &badAssign); err == nil {
		t.Fatal("expected strict UnmarshalJSON to reject unknown field in assignment")
	}

	// Verify failed save reverts in-memory state.
	roDir := filepath.Join(dir, "ro")
	if err := os.MkdirAll(roDir, 0o500); err != nil {
		t.Fatalf("mkdir ro: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
	roMgr, err := NewResourceManager(filepath.Join(roDir, "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("ro NewResourceManager: %v", err)
	}
	if err := roMgr.SaveRuntimeBgpPolicies(pols); err == nil {
		// Root ignores 0500 permissions; skip revert assertion when running as root.
		if os.Geteuid() != 0 {
			t.Fatal("expected write failure in read-only directory")
		}
	} else if len(roMgr.RuntimeBgpPolicies()) != 0 {
		t.Fatalf("in-memory policies not reverted on write failure: %+v", roMgr.RuntimeBgpPolicies())
	}
}

func TestDecodeStrictRoutePolicy_EdgeCases(t *testing.T) {
	// Valid edge cases: null fields, escaped strings, empty arrays, negative MED.
	var p ManagedBgpRoutePolicy
	raw := `{
		"name": "p\u0031",
		"statements": [
			{
				"name": "10",
				"conditions": {
					"prefix_set": null,
					"families": []
				},
				"actions": {
					"disposition": "accept",
					"med": {"op": "add", "value": -42},
					"as_prepend": {"asn": 0, "repeat": 3},
					"community": {"op": "add", "values": ["65001:100"]}
				}
			}
		]
	}`
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("valid edge-case unmarshal failed: %v", err)
	}
	if p.Name != "p1" || len(p.Statements) != 1 || p.Statements[0].Actions.Med.Value != -42 || p.Statements[0].Actions.AsPrepend.Repeat != 3 {
		t.Fatalf("unexpected decoded policy: %+v", p)
	}

	// Reject unknown fields at every level, overflow, trailing content, and malformed tokens.
	badInputs := []string{
		`{"name":"p","unknown":1}`,
		`{"name":"p","statements":[{"name":"10","unknown":1}]}`,
		`{"name":"p","statements":[{"name":"10","conditions":{"unknown":1}}]}`,
		`{"name":"p","statements":[{"name":"10","conditions":{"as_path_length":{"op":"eq","value":1,"x":2}}}]}`,
		`{"name":"p","statements":[{"name":"10","actions":{"unknown":1}}]}`,
		`{"name":"p","statements":[{"name":"10","actions":{"as_prepend":{"asn":1,"repeat":256}}}]}`,
		`{"name":"p","statements":[{"name":"10","actions":{"local_pref":4294967296}}]}`,
		`{"name":"p","statements":[{"name":"10","actions":{"med":{"op":"add","value":9223372036854775808}}}]}`,
		`{"name":"p","statements":[{"name":"10","actions":{"community":{"op":"add","values":["1"],"extra":1}}}]}`,
		`{"name":"p","statements":[{"name":"10","actions":{"med":{"op":"add","value":"not-an-int"}}}]}`,
	}
	for _, in := range badInputs {
		var dst ManagedBgpRoutePolicy
		if err := json.Unmarshal([]byte(in), &dst); err == nil {
			t.Errorf("expected error for %s, got %+v", in, dst)
		}
	}
}

func BenchmarkPolicySaveAndRestore500Statements(b *testing.B) {
	dir := b.TempDir()
	statePath := filepath.Join(dir, "state.json")
	mgr, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		b.Fatalf("NewResourceManager: %v", err)
	}

	policies := make([]ManagedBgpRoutePolicy, 10)
	for p := range policies {
		stmts := make([]ManagedBgpPolicyStatement, 50)
		for s := range stmts {
			stmts[s] = ManagedBgpPolicyStatement{
				Name: fmt.Sprintf("stmt-%03d", s),
				Conditions: ManagedBgpPolicyConditions{
					PrefixSet:    ManagedBgpMatchSetRef{Name: "pfx-set", Option: "any"},
					CommunitySet: ManagedBgpMatchSetRef{Name: "comm-set", Option: "any"},
					Families:     []string{"ipv4_unicast", "ipv6_unicast", "vpnv4"},
				},
				Actions: ManagedBgpPolicyActions{
					Disposition: "accept",
					LocalPref:   200,
					Med:         ManagedBgpMedModAction{Op: "set", Value: int64(100 + s)},
					Community:   ManagedBgpCommunityModAction{Op: "add", Values: []string{"65001:100"}},
				},
			}
		}
		policies[p] = ManagedBgpRoutePolicy{
			Name:       fmt.Sprintf("policy-%02d", p),
			Statements: stmts,
		}
	}

	b.ResetTimer()
	var iter int64
	for b.Loop() {
		iter++
		// Vary one field per iteration so saveReverting's DeepEqual short-circuit
		// never skips the actual atomic write + fsync on disk.
		policies[0].Statements[0].Actions.Med.Value = iter
		if err := mgr.SaveRuntimeBgpPolicies(policies); err != nil {
			b.Fatalf("SaveRuntimeBgpPolicies: %v", err)
		}
		restored, err := NewResourceManager(statePath, zap.NewNop())
		if err != nil {
			b.Fatalf("NewResourceManager: %v", err)
		}
		got := restored.RuntimeBgpPolicies()
		if len(got) != 10 || len(got[0].Statements) != 50 || got[0].Statements[0].Actions.Med.Value != iter {
			b.Fatalf("unexpected restored shape: %d policies", len(got))
		}
	}
}
