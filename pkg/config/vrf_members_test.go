package config

import (
	"reflect"
	"testing"
)

// An interface that members lists of two devices name is reported with both
// lists in the order the start applies them; the config still loads.
func TestSharedMembers(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       []SharedMember
	}{
		{"VRF device and bridge", `
vrfs:
  entries:
    - {name: vrf-cust, table_id: 100, members: [eth1, eth2]}
    - {name: evi-100, bridge: {name: br100, bd_id: 100, members: [eth2, eth3]}}
`, []SharedMember{{"eth2", []string{"vrfs.entries[0].members (vrf-cust)", "vrfs.entries[1].bridge.members (br100)"}}}},
		{"both devices of one entry", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth1], bridge: {name: br100, bd_id: 100, members: [eth1]}}
`, []SharedMember{{"eth1", []string{"vrfs.entries[0].members (a)", "vrfs.entries[0].bridge.members (br100)"}}}},
		{"two VRF devices", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth1]}
    - {name: b, table_id: 200, members: [eth1]}
`, []SharedMember{{"eth1", []string{"vrfs.entries[0].members (a)", "vrfs.entries[1].members (b)"}}}},
		{"twice for one device", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth1, eth1]}
    - {name: a, table_id: 100, members: [eth1]}
`, nil},
		{"a member that is also an AC", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth1], acs: [{interface: eth1}]}
    - {name: b, bridge: {name: br100, bd_id: 100, members: [eth2]}}
`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(tc.yaml)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.VRFs.SharedMembers(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("SharedMembers() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
