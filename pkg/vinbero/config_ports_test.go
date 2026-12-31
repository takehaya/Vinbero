package vinbero

import (
	"reflect"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// The start learns every member, AC and IRB of the config. A VRF without a
// table has no device, so its name is no device's.
func TestConfigPorts(t *testing.T) {
	cfg := &config.Config{}
	cfg.VRFs.Entries = []config.VRFConfig{
		{Name: "tenant-a", TableID: 101, Members: []string{"eth1", "br-a"}},
		{Name: "evi-a", ACs: []config.VRFACConfig{{Interface: "eth2"}, {Interface: "eth3", VLAN: 7}},
			Bridge: &config.VRFBridgeConfig{Name: "br-a", BdID: 100, Members: []string{"eth2"}},
			IRB:    &config.VRFIRBConfig{L3VRF: "tenant-a"}},
	}
	want := netresource.ConfigPorts{
		Members: map[string][]string{"tenant-a": {"eth1", "br-a"}, "br-a": {"eth2"}},
		ACs:     []netresource.ConfigAC{{VRF: "evi-a", Interface: "eth2"}, {VRF: "evi-a", Interface: "eth3", VLAN: 7}},
		IRBs:    []netresource.ConfigIRB{{Bridge: "br-a", Owner: "evi-a", L3VRF: "tenant-a"}},
	}
	if got := configPorts(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("configPorts = %+v, want %+v", got, want)
	}
}
