package config

import (
	"os"
	"reflect"
	"testing"
)

// An interface that members lists of two devices name is reported with both
// lists in the order the start applies them; the config still loads.
func TestSharedMembers(t *testing.T) {
	resolve := func(name string) (uint32, error) {
		switch name {
		case "eth1", "uplink":
			return 1, nil
		case "eth3":
			return 3, nil
		}
		return 0, os.ErrNotExist
	}
	for _, tc := range []struct {
		name, yaml string
		want       []SharedMember
	}{
		{"VRF device and bridge", `
vrfs:
  entries:
    - {name: vrf-cust, table_id: 100, members: [eth1, eth2]}
    - {name: evi-100, bridge: {name: br100, bd_id: 100, members: [eth2, eth3]}}
`, []SharedMember{{[]string{"eth2"}, []string{"vrfs.entries[0].members (vrf-cust)", "vrfs.entries[1].bridge.members (br100)"}}}},
		{"both devices of one entry", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth1], bridge: {name: br100, bd_id: 100, members: [eth1]}}
`, []SharedMember{{[]string{"eth1"}, []string{"vrfs.entries[0].members (a)", "vrfs.entries[0].bridge.members (br100)"}}}},
		{"two VRF devices", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth1]}
    - {name: b, table_id: 200, members: [eth1]}
`, []SharedMember{{[]string{"eth1"}, []string{"vrfs.entries[0].members (a)", "vrfs.entries[1].members (b)"}}}},
		{"primary name and altname", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth1, uplink]}
    - {name: b, table_id: 200, members: [uplink]}
`, []SharedMember{{[]string{"eth1", "uplink"}, []string{"vrfs.entries[0].members (a)", "vrfs.entries[1].members (b)"}}}},
		{"different unresolved names", `
vrfs:
  entries:
    - {name: a, table_id: 100, members: [eth2]}
    - {name: b, table_id: 200, members: [eth4]}
`, nil},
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
			if got := cfg.VRFs.SharedMembers(resolve); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("SharedMembers() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
