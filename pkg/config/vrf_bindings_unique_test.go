package config

import (
	"strings"
	"testing"
)

// TestLoadRefusesVrfBindingsWithoutOwnVRF checks that Load refuses a binding
// without a vrf_name and two bindings for one VRF: the runtime keeps one
// binding per VRF, so the second would replace the first and its route
// targets would be lost without a word.
func TestLoadRefusesVrfBindingsWithoutOwnVRF(t *testing.T) {
	cases := []struct {
		name    string
		doc     string
		wantErr string // substring; empty means it loads
	}{
		{
			name: "one binding per VRF",
			doc: `bgp:
  vrf_bindings:
    - vrf_name: a
      families:
        vpnv4: {route_targets: [{rt: "65000:1"}]}
        evpn: {route_targets: [{rt: "65000:2"}]}
    - vrf_name: b
      families:
        vpnv4: {route_targets: [{rt: "65000:3"}]}
`,
		},
		{
			name: "two bindings for one VRF",
			doc: `bgp:
  vrf_bindings:
    - vrf_name: a
      families:
        vpnv4: {route_targets: [{rt: "65000:1"}]}
    - vrf_name: b
      families:
        vpnv4: {route_targets: [{rt: "65000:3"}]}
    - vrf_name: a
      families:
        evpn: {route_targets: [{rt: "65000:2"}]}
`,
			wantErr: `bgp.vrf_bindings[2]: vrf "a" is already bound by bgp.vrf_bindings[0]`,
		},
		{
			name: "two legacy bindings for one VRF",
			doc: `bgp:
  vrf_bindings:
    - {vrf_name: a, import_rts: ["65000:1"]}
    - {vrf_name: a, export_rts: ["65000:1"]}
`,
			wantErr: `vrf "a" is already bound`,
		},
		{
			name: "binding without a name",
			doc: `bgp:
  vrf_bindings:
    - vrf_name: a
    - families:
        vpnv4: {route_targets: [{rt: "65000:1"}]}
`,
			wantErr: "bgp.vrf_bindings[1]: vrf_name is required",
		},
		{
			name: "binding with an empty name",
			doc: `bgp:
  vrf_bindings:
    - {vrf_name: "", import_rts: ["65000:1"]}
`,
			wantErr: "bgp.vrf_bindings[0]: vrf_name is required",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.doc)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Load = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}
