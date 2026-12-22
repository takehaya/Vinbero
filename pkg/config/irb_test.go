package config

import (
	"strings"
	"testing"
)

func TestLoadVRFIRBConfig(t *testing.T) {
	validYAML := `
vrfs:
  entries:
    - name: evi-100
      bridge:
        name: br100
        bd_id: 100
      irb:
        l3_vrf: tenant-a
        anycast_mac: "02:00:00:00:01:00"
        anycast_ipv4: "10.10.0.1/24"
        anycast_ipv6: "2001:db8:10::1/64"
    - name: tenant-a
      table_id: 100
`
	cfg, err := Load(validYAML)
	if err != nil {
		t.Fatalf("Load valid IRB config: %v", err)
	}
	if cfg.VRFs.Entries[0].IRB == nil || cfg.VRFs.Entries[0].IRB.L3VRF != "tenant-a" {
		t.Fatalf("parsed IRB = %+v", cfg.VRFs.Entries[0].IRB)
	}

	invalidCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "missing bridge",
			yaml: `
vrfs:
  entries:
    - name: evi-100
      irb:
        l3_vrf: tenant-a
        anycast_mac: "02:00:00:00:01:00"
        anycast_ipv4: "10.10.0.1/24"
`,
			wantErr: "bridge facet",
		},
		{
			name: "global l3_vrf",
			yaml: `
vrfs:
  entries:
    - name: evi-100
      bridge: { name: br100, bd_id: 100 }
      irb:
        l3_vrf: global
        anycast_mac: "02:00:00:00:01:00"
        anycast_ipv4: "10.10.0.1/24"
`,
			wantErr: "global",
		},
		{
			name: "multicast mac",
			yaml: `
vrfs:
  entries:
    - name: evi-100
      bridge: { name: br100, bd_id: 100 }
      irb:
        anycast_mac: "01:00:5e:00:00:01"
        anycast_ipv4: "10.10.0.1/24"
`,
			wantErr: "unicast MAC",
		},
		{
			name: "neither v4 nor v6",
			yaml: `
vrfs:
  entries:
    - name: evi-100
      bridge: { name: br100, bd_id: 100 }
      irb:
        anycast_mac: "02:00:00:00:01:00"
`,
			wantErr: "at least one",
		},
		{
			name: "link-local ipv6",
			yaml: `
vrfs:
  entries:
    - name: evi-100
      bridge: { name: br100, bd_id: 100 }
      irb:
        anycast_mac: "02:00:00:00:01:00"
        anycast_ipv6: "fe80::1/64"
`,
			wantErr: "routable unicast",
		},
		{
			name: "duplicate bd_id and mac",
			yaml: `
vrfs:
  entries:
    - name: evi-100
      bridge: { name: br100, bd_id: 100 }
      irb: { anycast_mac: "02:00:00:00:01:00", anycast_ipv4: "10.10.0.1/24" }
    - name: evi-100-dup
      bridge: { name: br101, bd_id: 100 }
      irb: { anycast_mac: "02:00:00:00:01:00", anycast_ipv4: "10.10.1.1/24" }
`,
			wantErr: "duplicate IRB gateway",
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.yaml)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Load(%s) err = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}
}
