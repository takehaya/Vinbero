package config

import (
	"strings"
	"testing"
)

func TestLoadBGPPoliciesValid(t *testing.T) {
	yml := `
bgp:
  global:
    local_asn: 65001
    router_id: 192.0.2.1
    opaque_families:
      - name: custom_af
        afi: 1
        safi: 140
        fixed_len: 8
        key_bytes: 8
  defined_sets:
    - type: prefix
      name: allow_v4
      prefixes:
        - cidr: 10.0.0.0/8
          mask_length_min: 16
          mask_length_max: 24
    - type: ext_community
      name: tenant_rts
      list:
        - "rt:65001:100"
        - "rt:70000:100"
        - "rt:^1\\.4464:.*$"
  policies:
    - name: peer_in
      statements:
        - name: "10"
          conditions:
            prefix_set:
              name: allow_v4
              option: any
            ext_community_set:
              name: tenant_rts
              option: all
            as_path_length:
              op: le
              value: 4
            families:
              - ipv4_unicast
              - vpnv4
              - custom_af
          actions:
            disposition: accept
            local_pref: 200
            med:
              op: set
              value: 50
            as_prepend:
              asn: 65001
              repeat: 2
            community:
              op: add
              values:
                - "65001:100"
            next_hop: self
  policy_assignments:
    - target: global
      direction: import
      policies:
        - peer_in
      default_action: reject
    - target: 192.0.2.2
      direction: export
      default_action: accept
`
	cfg, err := Load(yml)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(cfg.BGP.DefinedSets) != 2 || len(cfg.BGP.Policies) != 1 || len(cfg.BGP.PolicyAssignments) != 2 {
		t.Fatalf("unexpected counts: sets=%d policies=%d assignments=%d",
			len(cfg.BGP.DefinedSets), len(cfg.BGP.Policies), len(cfg.BGP.PolicyAssignments))
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
}

func TestLoadBGPPoliciesRejectsInvalidDAGAndUnknownKeys(t *testing.T) {
	cases := []struct {
		name    string
		yml     string
		wantErr string
	}{
		{
			name: "unknown key inside policy statement",
			yml: `
bgp:
  policies:
    - name: p1
      statements:
        - name: "10"
          actions:
            bogus_action: 123
`,
			wantErr: "bogus_action",
		},
		{
			name: "duplicate defined set",
			yml: `
bgp:
  defined_sets:
    - type: prefix
      name: s1
      prefixes: [{ cidr: 10.0.0.0/8 }]
    - type: prefix
      name: s1
      prefixes: [{ cidr: 10.1.0.0/16 }]
`,
			wantErr: "duplicate defined set",
		},
		{
			name: "policy references missing defined set",
			yml: `
bgp:
  policies:
    - name: p1
      statements:
        - name: "10"
          conditions:
            prefix_set: { name: missing_set }
          actions:
            disposition: reject
`,
			wantErr: "unknown prefix defined set",
		},
		{
			name: "assignment references missing policy",
			yml: `
bgp:
  policy_assignments:
    - target: global
      direction: import
      policies: [missing_pol]
      default_action: reject
`,
			wantErr: "unknown policy",
		},
		{
			name: "ext_community set entry that matches no route",
			yml: `
bgp:
  defined_sets:
    - type: ext_community
      name: s1
      list: ["rt:70000:100", "rt:70000:70000"]
`,
			wantErr: "matches no route",
		},
		{
			name: "ext_community removal that matches no route",
			yml: `
bgp:
  policies:
    - name: p1
      statements:
        - name: "10"
          actions:
            ext_community: { op: remove, values: ["rt:4294967296"] }
`,
			wantErr: "matches no route",
		},
		{
			name: "duplicate canonical neighbor assignment",
			yml: `
bgp:
  policy_assignments:
    - target: "::ffff:192.0.2.2"
      direction: import
      default_action: reject
    - target: "192.0.2.2"
      direction: import
      default_action: accept
`,
			wantErr: "duplicate assignment",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.yml)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Load err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
