package netresource

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// The three records a port of tenant-a can have, each with what puts port
// into it. br-a is the bridge of tenant-a.
var memberRecords = []struct{ name, device, key, join string }{
	{name: "VRF member", device: "tenant-a", key: "members", join: "vinbero vrf create --name tenant-a --table-id 101 --members "},
	{name: "bridge member", device: "br-a", key: "bridge.members", join: "vinbero vrf bridge-attach --vrf tenant-a --name br-a --bd-id 100 --members "},
	{name: "runtime bridge member", device: "br-a", key: "bridge.members", join: "vinbero vrf bridge-member-add --vrf tenant-a --interface "},
}

// recordPort makes tenant-a's VRF device and bridge, with port recorded in
// the one the record names.
func recordPort(t *testing.T, m *ResourceManager, record, port string) {
	t.Helper()
	members := map[string][]string{record: {port}}
	if _, err := m.CreateVrf("tenant-a", 101, members["VRF member"], nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br-a", 100, members["bridge member"], "tenant-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if record == "runtime bridge member" {
		if err := m.AddBridgeMember("br-a", port); err != nil {
			t.Fatalf("AddBridgeMember: %v", err)
		}
	}
}

// startOver is the next start over m's state file, with what the config says
// about ports, and the warnings it logged.
func startOver(t *testing.T, m *ResourceManager, cfg ConfigPorts) (*ResourceManager, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.WarnLevel)
	next, err := NewResourceManager(m.statePath, zap.New(core))
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	next.SetConfigPorts(cfg)
	if err := next.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	next.StartComplete()
	return next, logs
}

func recordsOf(m *ResourceManager, port string) (devices []string) {
	vrfs, bridges := m.RecordedMembers()
	for _, rec := range []map[string][]string{vrfs, bridges} {
		for device, members := range rec {
			if slices.Contains(members, port) {
				devices = append(devices, device)
			}
		}
	}
	return devices
}

func saveACs(t *testing.T, m *ResourceManager, byVRF map[string][]ManagedAC) {
	t.Helper()
	objs := ManagedVrfObjects{NextVrfID: 10}
	for vrf, acs := range byVRF {
		objs.Entries = append(objs.Entries, ManagedVrfObject{Name: vrf, VrfID: uint32(len(objs.Entries) + 1), RuntimeACs: acs})
	}
	if err := m.SaveVrfObjects(objs); err != nil {
		t.Fatal(err)
	}
}

func setMaster(t *testing.T, port, master string) {
	t.Helper()
	p, err := netlink.LinkByName(port)
	if err != nil {
		t.Fatal(err)
	}
	if master == "" {
		err = netlink.LinkSetNoMaster(p)
	} else {
		var l netlink.Link
		if l, err = netlink.LinkByName(master); err == nil {
			err = netlink.LinkSetMaster(p, l)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

func addOtherBridge(t *testing.T, name string) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatal(err)
	}
}

// checkLeft checks that the start left the port with the master it had, took
// it out of the record and said so once, and that nothing joins it later.
func checkLeft(t *testing.T, m *ResourceManager, logs *observer.ObservedLogs, port, device, join string, master int) {
	t.Helper()
	if got := masterOf(t, port); got != master {
		t.Errorf("%s has master %d after the start, want %d", port, got, master)
	}
	if in := recordsOf(m, port); len(in) != 0 {
		t.Errorf("%s is still recorded in %v", port, in)
	}
	if master != 0 && strings.Contains(join, "bridge-member-add") {
		join = "ip link set dev " + port + " nomaster && " + join
	}
	got := logs.FilterField(zap.String("member", port)).FilterField(zap.String("recorded_in", device)).
		FilterField(zap.String("join", join+port))
	if got.Len() != 1 || logs.Len() != 1 {
		t.Errorf("want one warning that names %s, %s and %q, got %+v", port, device, join+port, logs.All())
	}
	setMaster(t, port, "")
	_, logs = startOver(t, m, ConfigPorts{})
	if got := masterOf(t, port); got != 0 || logs.Len() != 0 {
		t.Errorf("the second start: %s has master %d, warnings %+v", port, got, logs.All())
	}
}

func wantDropped(t *testing.T, m *ResourceManager, want ...DroppedMember) {
	t.Helper()
	if got := m.DroppedMembers(); !slices.Equal(got, want) {
		t.Errorf("dropped members = %+v, want %+v", got, want)
	}
}

// A port that another device has by the time of a start stays there.
func TestStartLeavesPortWithItsMaster(t *testing.T) {
	for _, r := range memberRecords {
		t.Run(r.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			recordPort(t, m, r.name, "sp0")
			delLink(t, "sp0")
			addDummy(t, "sp0")
			addOtherBridge(t, "br-op")
			setMaster(t, "sp0", "br-op")
			master := masterOf(t, "sp0")

			next, logs := startOver(t, m, ConfigPorts{})
			if logs.FilterField(zap.String("master", "br-op")).Len() != 1 {
				t.Errorf("no warning names br-op: %+v", logs.All())
			}
			wantDropped(t, next, DroppedMember{Device: r.device, Name: "sp0", Reason: "it has another master, br-op"})
			checkLeft(t, next, logs, "sp0", r.device, r.join, master)
		})
	}
}

// A port without a master is not joined when its AC is another VRF's.
func TestStartLeavesPortOfOtherVRF(t *testing.T) {
	port := func(t *testing.T) string { addDummy(t, "sp0"); return "sp0" }
	saved := func(acs map[string][]ManagedAC) func(*testing.T, *ResourceManager) ConfigPorts {
		return func(t *testing.T, m *ResourceManager) ConfigPorts { saveACs(t, m, acs); return ConfigPorts{} }
	}
	inB := func(ac ManagedAC) func(*testing.T, *ResourceManager) ConfigPorts {
		return saved(map[string][]ManagedAC{"tenant-b": {ac}})
	}
	altPort := func(t *testing.T) string {
		if err := netlink.LinkAddAltName(addDummy(t, "sp0"), "sp0-alternative"); err != nil {
			t.Skipf("altnames: %v", err)
		}
		return "sp0"
	}
	for _, r := range memberRecords {
		for _, tc := range []struct {
			name     string
			port     func(*testing.T) string
			acs      func(*testing.T, *ResourceManager) ConfigPorts
			noDevice bool // tenant-b has none, so the bridge cannot be its member
		}{
			{name: "runtime AC", port: port, acs: inB(ManagedAC{Interface: "sp0"})},
			{name: "config AC", port: port, noDevice: true, acs: func(*testing.T, *ResourceManager) ConfigPorts {
				return ConfigPorts{ACs: []ConfigAC{{VRF: "tenant-b", Interface: "sp0"}}}
			}},
			{name: "config AC over a runtime one", port: port, acs: func(t *testing.T, m *ResourceManager) ConfigPorts {
				saveACs(t, m, map[string][]ManagedAC{"tenant-a": {{Interface: "sp0"}}})
				return ConfigPorts{ACs: []ConfigAC{{VRF: "tenant-b", Interface: "sp0"}}}
			}},
			{name: "AC on an altname", acs: inB(ManagedAC{Interface: "sp0-alternative"}), port: altPort},
			{name: "AC of a VLAN device", acs: inB(ManagedAC{Interface: "sp0", VLAN: 7}), port: vlanPort},
			{name: "both ACs of a VLAN device", port: vlanPort,
				acs: saved(map[string][]ManagedAC{"tenant-b": {{Interface: "sp0", VLAN: 7}, {Interface: "sp0.7"}}})},
			// One AC in the recorded VRF does not outweigh one in another.
			{name: "own AC, and another VRF's on an altname", port: altPort,
				acs: saved(map[string][]ManagedAC{"tenant-a": {{Interface: "sp0"}}, "tenant-b": {{Interface: "sp0-alternative"}}})},
			{name: "own AC on an altname, and another VRF's", port: altPort,
				acs: saved(map[string][]ManagedAC{"tenant-a": {{Interface: "sp0-alternative"}}, "tenant-b": {{Interface: "sp0"}}})},
			{name: "VLAN of the recorded VRF, untagged AC of another", port: vlanPort,
				acs: saved(map[string][]ManagedAC{"tenant-a": {{Interface: "sp0", VLAN: 7}}, "tenant-b": {{Interface: "sp0.7"}}})},
			{name: "VLAN of another VRF, untagged AC of the recorded", port: vlanPort,
				acs: saved(map[string][]ManagedAC{"tenant-a": {{Interface: "sp0.7"}}, "tenant-b": {{Interface: "sp0", VLAN: 7}}})},
		} {
			t.Run(r.name+"/"+tc.name, func(t *testing.T) {
				withTestNetns(t)
				m := newTestManager(t)
				name := tc.port(t)
				recordPort(t, m, r.name, name)
				setMaster(t, name, "")
				if !tc.noDevice {
					if _, err := m.CreateVrf("tenant-b", 102, nil, nil, false); err != nil {
						t.Fatal(err)
					}
				}
				next, logs := startOver(t, m, tc.acs(t, m))
				inConfig := "add " + name + " to " + r.key + " of VRF tenant-a"
				if r.device == "br-a" && !tc.noDevice {
					inConfig += "; or add br-a to members of VRF tenant-b and run the join command"
				}
				if logs.FilterField(zap.Strings("ac_vrf", []string{"tenant-b"})).FilterField(zap.String("in_config", inConfig)).Len() != 1 {
					t.Errorf("no warning names tenant-b and %q: %+v", inConfig, logs.All())
				}
				wantDropped(t, next, DroppedMember{Device: r.device, Name: name, Reason: "its AC is in VRF tenant-b"})
				checkLeft(t, next, logs, name, r.device, r.join, 0)
			})
		}
	}
}

func vlanPort(t *testing.T) string {
	parent := addDummy(t, "sp0")
	if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "sp0.7", ParentIndex: parent.Attrs().Index}, VlanId: 7}); err != nil {
		t.Skipf("VLAN device: %v", err)
	}
	return "sp0.7"
}

// Every other recorded port is joined, as after a reboot of the host. The
// devices are gone and the ports have no master then.
func TestStartJoinsRecordedMembers(t *testing.T) {
	acs := func(vrf string, ac ManagedAC) func(*testing.T, *ResourceManager) {
		return func(t *testing.T, m *ResourceManager) { saveACs(t, m, map[string][]ManagedAC{vrf: {ac}}) }
	}
	untagged := ManagedAC{Interface: "sp0"}
	for _, tc := range []struct {
		name  string
		only  string // the kind of device the case is about; "" for all
		setup func(*testing.T, *ResourceManager)
	}{
		{name: "no AC", setup: func(*testing.T, *ResourceManager) {}},
		{name: "own AC", setup: acs("tenant-a", untagged)},
		{name: "global AC", setup: acs("global", untagged)},
		{name: "tagged AC of another VRF", setup: acs("tenant-b", ManagedAC{Interface: "sp0", VLAN: 7})},
		{name: "trunk with the VLANs of other VRFs", setup: func(t *testing.T, m *ResourceManager) {
			saveACs(t, m, map[string][]ManagedAC{
				"tenant-a": {untagged, {Interface: "sp0", VLAN: 6}}, "tenant-b": {{Interface: "sp0", VLAN: 7}}, "tenant-c": {{Interface: "sp0", VLAN: 8}},
			})
		}},
		{name: "AC in a VRF on the same table", only: "tenant-a", setup: func(t *testing.T, m *ResourceManager) {
			if _, err := m.CreateVrf("tenant-b", 101, nil, nil, false); err != nil {
				t.Fatal(err)
			}
			acs("tenant-b", untagged)(t, m)
		}},
		{name: "AC in a VRF that has the bridge", only: "br-a", setup: func(t *testing.T, m *ResourceManager) {
			if _, err := m.CreateVrf("tenant-b", 102, []string{"br-a"}, nil, false); err != nil {
				t.Fatal(err)
			}
			acs("tenant-b", untagged)(t, m)
		}},
		{name: "bridge recorded without an owner", only: "br-a", setup: func(t *testing.T, m *ResourceManager) {
			m.state.Bridges[0].VRF = ""
			acs("tenant-b", untagged)(t, m)
		}},
	} {
		for _, r := range memberRecords {
			if tc.only != "" && tc.only != r.device {
				continue
			}
			t.Run(tc.name+"/"+r.name, func(t *testing.T) {
				withTestNetns(t)
				m := newTestManager(t)
				addDummy(t, "sp0")
				recordPort(t, m, r.name, "sp0")
				tc.setup(t, m)
				delLink(t, "br-a")
				delLink(t, "tenant-a")
				if got := masterOf(t, "sp0"); got != 0 {
					t.Fatalf("sp0 has master %d before the start", got)
				}
				next, _ := startOver(t, m, ConfigPorts{})
				wantOnlyIn(t, next, "sp0", r.device)
			})
		}
	}
}

// What the config adds in this start counts like what the state file has.
func TestServesLocked(t *testing.T) {
	irb := func(owner string) *ManagedState {
		return &ManagedState{
			IRBs:    []ManagedIRB{{BridgeName: "br-a", OwnerVRF: owner, L3VRF: "tenant-a"}},
			Bridges: []ManagedBridge{{Name: "br-a", VRF: "evi-a"}},
		}
	}
	tables := &ManagedState{VRFs: []ManagedVrf{{Name: "tenant-a", TableID: 100, Members: []string{"br-a"}}}}
	configTable := []ConfigVrfDevice{{Name: "evi-a", TableID: 100}, {Name: "tenant-b", TableID: 200}}
	bridge := memberList{device: "br-a", vrf: "evi-a", bridge: true}
	device := memberList{device: "tenant-a", vrf: "tenant-a"}
	for _, tc := range []struct {
		name   string
		m      *ResourceManager
		bridge map[string]bool
		device map[string]bool
	}{
		{"nothing", &ResourceManager{state: &ManagedState{}},
			map[string]bool{"evi-a": true, "tenant-a": false}, map[string]bool{"tenant-a": true, "evi-a": false}},
		{"IRB", &ResourceManager{state: irb("evi-a")},
			map[string]bool{"tenant-a": true, "tenant-b": false}, map[string]bool{"evi-a": true, "tenant-b": false}},
		{"IRB of another bridge", &ResourceManager{state: &ManagedState{
			IRBs: []ManagedIRB{{BridgeName: "br-x", OwnerVRF: "evi-x", L3VRF: "tenant-x"}}}},
			map[string]bool{"tenant-x": false}, map[string]bool{"evi-x": false}},
		{"IRB recorded without an owner", &ResourceManager{state: irb("")},
			map[string]bool{"tenant-a": true}, map[string]bool{"evi-a": true, "tenant-b": false}},
		{"IRB of the config", &ResourceManager{state: &ManagedState{},
			configPorts: ConfigPorts{IRBs: []ConfigIRB{{Bridge: "br-a", Owner: "evi-a", L3VRF: "tenant-a"}}}},
			map[string]bool{"tenant-a": true, "tenant-b": false}, map[string]bool{"evi-a": true, "tenant-b": false}},
		{"bridge in the VRF, table of the config", &ResourceManager{state: tables, configDevices: configTable},
			map[string]bool{"tenant-a": true, "tenant-b": false}, map[string]bool{"evi-a": true, "tenant-b": false}},
		{"bridge in the VRF by the config", &ResourceManager{state: &ManagedState{},
			configPorts: ConfigPorts{Members: map[string][]string{"tenant-a": {"br-a"}}}},
			map[string]bool{"tenant-a": true, "tenant-b": false}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for vrf, want := range tc.bridge {
				if got := tc.m.servesLocked(bridge, vrf); got != want {
					t.Errorf("br-a serves %s: %t, want %t", vrf, got, want)
				}
			}
			for vrf, want := range tc.device {
				if got := tc.m.servesLocked(device, vrf); got != want {
					t.Errorf("tenant-a serves %s: %t, want %t", vrf, got, want)
				}
			}
		})
	}
}

// The config moves an AC to the underlay from the VRF the state file has it
// in: no tenant has the port then.
func TestConfigGlobalACReleasesThePort(t *testing.T) {
	m := &ResourceManager{
		state: &ManagedState{VrfObjects: &ManagedVrfObjects{Entries: []ManagedVrfObject{
			{Name: "tenant-b", RuntimeACs: []ManagedAC{{Interface: "sp0"}, {Interface: "sp1"}}},
		}}},
		configPorts: ConfigPorts{ACs: []ConfigAC{{VRF: "global", Interface: "sp0"}}},
	}
	if got, want := m.portOwnersLocked().acs, map[acKey]string{{"sp1", 0}: "tenant-b"}; !maps.Equal(got, want) {
		t.Errorf("tenant ACs = %v, want %v", got, want)
	}
}

// The command for a VRF that opted out keeps the opt-out: without the flag
// the create would close the table.
func TestJoinCommandKeepsTheOptOut(t *testing.T) {
	optOut := true
	m := &ResourceManager{state: &ManagedState{VRFs: []ManagedVrf{{Name: "tenant-a", TableID: 101, NoUnreachableDefault: &optOut}}}}
	port := memberPort{name: "sp0", link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sp0"}}}
	want := "vinbero vrf create --name tenant-a --table-id 101 --members sp0 --no-unreachable-default"
	if got := m.joinCommandLocked(memberList{device: "tenant-a", vrf: "tenant-a"}, port); got != want {
		t.Errorf("join command = %q, want %q", got, want)
	}
}

// The parent of a VLAN device moved in from another network namespace is an
// ifindex of that one.
func TestACOfVLANDeviceWithForeignParent(t *testing.T) {
	byIndex := linkByIndex
	t.Cleanup(func() { linkByIndex = byIndex })
	linkByIndex = func(int) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sp0", Index: 5}}, nil
	}
	o := portOwners{acs: map[acKey]string{{"sp0", 7}: "tenant-b"}}
	for nsid, want := range map[int][]string{-1: {"tenant-b"}, 3: nil} {
		vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "v7", ParentIndex: 5, NetNsID: nsid}, VlanId: 7}
		if got, err := o.acVRFsOf(vlan); err != nil || !slices.Equal(got, want) {
			t.Errorf("namespace id %d: %v (%v), want %v", nsid, got, err, want)
		}
	}
}

// The config names its members at every start: such a port is moved from
// another master, whatever AC it has.
func TestStartTakesConfigMembers(t *testing.T) {
	for _, r := range memberRecords {
		t.Run(r.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			recordPort(t, m, r.name, "sp0")
			if r.name == "runtime bridge member" {
				t.Skip("the config has no runtime members")
			}
			addOtherBridge(t, "br-op")
			setMaster(t, "sp0", "br-op")

			next, err := NewResourceManager(m.statePath, zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			next.SetConfigPorts(ConfigPorts{
				Members: map[string][]string{r.device: {"sp0"}},
				ACs:     []ConfigAC{{VRF: "tenant-b", Interface: "sp0"}},
			})
			if err := next.Reconcile(); err != nil {
				t.Fatal(err)
			}
			wantOnlyIn(t, next, "sp0", r.device)
		})
	}
}

// The config names the port for another device than the record does: the
// start does not join it to the recorded one until the config is applied.
func TestStartLeavesPortTheConfigHasElsewhere(t *testing.T) {
	for _, r := range memberRecords {
		t.Run(r.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			recordPort(t, m, r.name, "sp0")
			setMaster(t, "sp0", "")
			next, logs := startOver(t, m, ConfigPorts{Members: map[string][]string{"br-b": {"sp0"}}})
			if got, in := masterOf(t, "sp0"), recordsOf(next, "sp0"); got != 0 || len(in) != 0 {
				t.Errorf("sp0 has master %d and is recorded in %v", got, in)
			}
			if logs.FilterField(zap.String("recorded_in", r.device)).FilterField(zap.Strings("config_device", []string{"br-b"})).Len() != 1 || logs.Len() != 1 {
				t.Errorf("want one warning about %s and br-b, got %+v", r.device, logs.All())
			}
		})
	}
}

// A mistake in the config names the port elsewhere, and the start fails after
// it wrote the state file. The next start with the mistake gone finds the
// record and joins the port.
func TestFailedStartKeepsTheMember(t *testing.T) {
	for _, r := range memberRecords {
		for name, tc := range map[string]struct {
			config ConfigPorts
			master string
		}{
			"config member": {config: ConfigPorts{Members: map[string][]string{"br-b": {"sp0"}}}},
			"AC":            {config: ConfigPorts{ACs: []ConfigAC{{VRF: "tenant-b", Interface: "sp0"}}}},
			"other master":  {master: "br-op"},
		} {
			t.Run(r.name+"/"+name, func(t *testing.T) {
				withTestNetns(t)
				m := newTestManager(t)
				addDummy(t, "sp0")
				addOtherBridge(t, "br-op")
				recordPort(t, m, r.name, "sp0")
				setMaster(t, "sp0", tc.master)

				failed, err := NewResourceManager(m.statePath, zap.NewNop())
				if err != nil {
					t.Fatal(err)
				}
				failed.SetConfigPorts(tc.config)
				if err := failed.Reconcile(); err != nil {
					t.Fatal(err)
				}
				if in := recordsOf(failed, "sp0"); len(in) != 0 {
					t.Fatalf("sp0 is recorded in %v during the start", in)
				}
				if err := failed.Save(); err != nil {
					t.Fatal(err)
				}

				setMaster(t, "sp0", "")
				next, _ := startOver(t, m, ConfigPorts{})
				wantOnlyIn(t, next, "sp0", r.device)
			})
		}
	}
}

// A device that got the port during the start keeps it in the file too.
func TestStartInProgressRecordsAMovedPortOnce(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "sp0")
	recordPort(t, m, "bridge member", "sp0")
	next, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	next.SetConfigPorts(ConfigPorts{Members: map[string][]string{"br-b": {"sp0"}}})
	if err := next.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, err := next.CreateBridge("br-b", 200, []string{"sp0"}, "tenant-b"); err != nil {
		t.Fatal(err)
	}
	wantOnlyIn(t, next, "sp0", "br-b")
	saved, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if in := recordsOf(saved, "sp0"); !slices.Equal(in, []string{"br-b"}) {
		t.Errorf("the file records sp0 in %v, want br-b only", in)
	}
}

// The port gets another master after the start looked at its records: it is
// looked at again when it is joined.
func TestStartLeavesPortEnslavedMeanwhile(t *testing.T) {
	for _, r := range memberRecords {
		t.Run(r.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			recordPort(t, m, r.name, "sp0")
			setMaster(t, "sp0", "")
			addOtherBridge(t, "br-op")
			byName := linkByName
			t.Cleanup(func() { linkByName = byName })
			linkByName = func(name string) (netlink.Link, error) {
				l, err := byName(name)
				setMaster(t, "sp0", "br-op")
				return l, err
			}
			next, logs := startOver(t, m, ConfigPorts{})
			linkByName = byName
			checkLeft(t, next, logs, "sp0", r.device, r.join, linkIndex(t, "br-op"))
		})
	}
}

// The L2 circuit of another tenant's port does not hold the table of the VRF
// that records its name open.
func TestStartClosesTableOfLeftPort(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "sp0")
	recordPort(t, m, "VRF member", "sp0")
	table := m.state.VRFs[0].TableID
	addOtherBridge(t, "br-op")
	setMaster(t, "sp0", "br-op")
	next, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	next.SetTableCloseGuard(memberGuard("sp0"))
	if err := next.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if held := next.TablesHeldOpen(); len(held) != 0 {
		t.Errorf("tables held open: %v", held)
	}
	wantUnreachable(t, table, 1)
}

// A lookup of the recorded device that fails does not make its own port
// another one's.
func TestStartKeepsPortWhenDeviceLookupFails(t *testing.T) {
	for _, r := range memberRecords {
		t.Run(r.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			recordPort(t, m, r.name, "sp0")
			byName := linkByName
			t.Cleanup(func() { linkByName = byName })
			linkByName = func(name string) (netlink.Link, error) {
				if name == r.device {
					return nil, unix.ENOBUFS
				}
				return byName(name)
			}
			next, logs := startOver(t, m, ConfigPorts{})
			wantOnlyIn(t, next, "sp0", r.device)
			if logs.Len() != 0 {
				t.Errorf("warnings: %+v", logs.All())
			}
		})
	}
}

// A port listed under its name and an altname is warned about once.
func TestStartWarnsOnceAboutTwoNames(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	port := addDummy(t, "sp0")
	recordPort(t, m, "bridge member", "sp0")
	if err := netlink.LinkAddAltName(port, "sp0-long"); err != nil {
		t.Skipf("altnames: %v", err)
	}
	m.state.Bridges[0].Members = []string{"sp0", "sp0-long"}
	if err := m.persist(); err != nil {
		t.Fatal(err)
	}
	addOtherBridge(t, "br-op")
	setMaster(t, "sp0", "br-op")
	next, logs := startOver(t, m, ConfigPorts{})
	if b, _ := next.GetBridgeByName("br-a"); len(b.Members) != 0 || logs.Len() != 1 {
		t.Errorf("br-a records %v, warnings %+v", b.Members, logs.All())
	}
}

// The bridge was put into the VRF device by hand.
func TestStartJoinsPortOfBridgeInTheVRF(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "sp0")
	recordPort(t, m, "bridge member", "sp0")
	if _, err := m.CreateVrf("tenant-b", 102, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	setMaster(t, "br-a", "tenant-b")
	setMaster(t, "sp0", "")
	next, _ := startOver(t, m, ConfigPorts{ACs: []ConfigAC{{VRF: "tenant-b", Interface: "sp0"}}})
	wantOnlyIn(t, next, "sp0", "br-a")
}

// Two devices record the port and neither has it: the one of the VRF with its
// AC keeps it, though it is not the last to declare it.
func TestStartSettlesSharedMemberByAC(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "sp0")
	recordPort(t, m, "bridge member", "sp0")
	setMaster(t, "sp0", "")
	m.state.VRFs[0].Name = "tenant-b"
	m.state.VRFs[0].Members = []string{"sp0"}
	delLink(t, "tenant-a")
	saveACs(t, m, map[string][]ManagedAC{"tenant-a": {{Interface: "sp0"}}})
	next, logs := startOver(t, m, ConfigPorts{})
	wantOnlyIn(t, next, "sp0", "br-a")
	if logs.Len() != 1 || logs.FilterMessageSnippet("its AC is in another VRF").FilterField(zap.String("kept_in", "br-a")).Len() != 1 {
		t.Errorf("warnings = %+v", logs.All())
	}
	wantDropped(t, next)
	if err := next.RemoveBridgeMember("br-a", "sp0"); err != nil {
		t.Fatal(err)
	}
	wantDropped(t, next)
}

// Both devices can have a port with the AC it has, a bridge and the L3 VRF of
// its IRB: the one of the AC's own VRF gets it.
func TestStartSettlesSharedMemberInTheVRFOfItsAC(t *testing.T) {
	for vrf, device := range map[string]string{"evi-a": "br-a", "tenant-a": "tenant-a"} {
		t.Run(vrf, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			recordPort(t, m, "bridge member", "sp0")
			m.state.Bridges[0].VRF = "evi-a"
			m.state.VRFs[0].Members = []string{"sp0"}
			m.state.IRBs = []ManagedIRB{{BridgeName: "br-a", OwnerVRF: "evi-a", L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:01", AnycastIPv4: "10.0.1.1/24"}}
			saveACs(t, m, map[string][]ManagedAC{vrf: {{Interface: "sp0"}}})
			setMaster(t, "sp0", "")
			next, logs := startOver(t, m, ConfigPorts{})
			wantOnlyIn(t, next, "sp0", device)
			if logs.FilterField(zap.String("kept_in", device)).Len() != 1 || logs.Len() != 1 {
				t.Errorf("warnings = %+v", logs.All())
			}
		})
	}
}

// What the warning says about a port whose AC stays in another VRF: a join by
// command holds until the host reboots, one of the config's holds after it.
func TestJoinOfAPortWithItsACElsewhere(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "sp0")
	recordPort(t, m, "bridge member", "sp0")
	saveACs(t, m, map[string][]ManagedAC{"tenant-b": {{Interface: "sp0"}}})
	reboot := func(cfg ConfigPorts) *ResourceManager {
		delLink(t, "br-a")
		delLink(t, "tenant-a")
		next, _ := startOver(t, m, cfg)
		return next
	}
	next := reboot(ConfigPorts{})
	reason := DroppedMember{Device: "br-a", Name: "sp0", Reason: "its AC is in VRF tenant-b"}
	wantDropped(t, next, reason)
	if _, err := next.CreateBridge("br-a", 100, []string{"sp0"}, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	wantOnlyIn(t, next, "sp0", "br-a")
	wantDropped(t, next)
	next, _ = startOver(t, m, ConfigPorts{})
	wantOnlyIn(t, next, "sp0", "br-a")
	wantDropped(t, reboot(ConfigPorts{}), reason)
	wantDropped(t, reboot(ConfigPorts{})) // reported until the next start only

	if _, err := next.CreateBridge("br-a", 100, []string{"sp0"}, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	for name, members := range map[string]map[string][]string{
		"the port in the bridge":     {"br-a": {"sp0"}},
		"the bridge in the AC's VRF": {"tenant-b": {"br-a"}},
	} {
		next = reboot(ConfigPorts{Members: members})
		if in := recordsOf(next, "sp0"); !slices.Equal(in, []string{"br-a"}) || masterOf(t, "sp0") != linkIndex(t, "br-a") {
			t.Errorf("%s: sp0 is recorded in %v", name, in)
		}
	}
}

// The start's list of dropped members forgets a port that joined a device,
// whatever happens to it later, and those of a deleted device.
func TestDroppedMemberIsForgotten(t *testing.T) {
	join := func(t *testing.T, m *ResourceManager) {
		if _, err := m.CreateBridge("br-a", 100, []string{"sp0"}, "tenant-a"); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, kind string
		then       func(*testing.T, *ResourceManager)
	}{
		{"joined under its other name", "bridge member", join},
		{"joined and removed", "runtime bridge member", func(t *testing.T, m *ResourceManager) {
			join(t, m)
			if err := m.RemoveBridgeMember("br-a", "sp0"); err != nil {
				t.Fatal(err)
			}
		}},
		{"bridge created again", "bridge member", func(t *testing.T, m *ResourceManager) {
			if err := m.DeleteBridge("br-a"); err != nil {
				t.Fatal(err)
			}
			if _, err := m.CreateBridge("br-a", 100, nil, "tenant-a"); err != nil {
				t.Fatal(err)
			}
		}},
		{"VRF created again", "VRF member", func(t *testing.T, m *ResourceManager) {
			if err := m.DeleteVrf("tenant-a"); err != nil {
				t.Fatal(err)
			}
			if _, err := m.CreateVrf("tenant-a", 101, nil, nil, false); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			if err := netlink.LinkAddAltName(addDummy(t, "sp0"), "sp0-alternative"); err != nil {
				t.Skipf("altnames: %v", err)
			}
			recordPort(t, m, tc.kind, "sp0-alternative")
			setMaster(t, "sp0", "")
			saveACs(t, m, map[string][]ManagedAC{"tenant-b": {{Interface: "sp0"}}})
			next, _ := startOver(t, m, ConfigPorts{})
			if got := next.DroppedMembers(); len(got) != 1 || got[0].Name != "sp0-alternative" {
				t.Fatalf("dropped members = %+v", got)
			}
			tc.then(t, next)
			wantDropped(t, next)
		})
	}
}

// A lookup that fails does not stop the start of a port with one record: it
// stays in the master it has, recorded if that is the recorded device, and a
// VLAN device without a master is joined.
func TestStartWithFailedLookups(t *testing.T) {
	for _, r := range memberRecords {
		for _, tc := range []struct {
			name, port, master string // master before the start: "" none
			recorded           bool
		}{
			{"in the recorded device", "sp0", r.device, true},
			{"in another device", "sp0", "br-op", false},
			{"VLAN device without a master", "sp0.7", "", true},
		} {
			t.Run(r.name+"/"+tc.name, func(t *testing.T) {
				withTestNetns(t)
				m := newTestManager(t)
				vlanPort(t)
				recordPort(t, m, r.name, tc.port)
				addOtherBridge(t, "br-op")
				setMaster(t, tc.port, tc.master)
				want := masterOf(t, tc.port)
				if tc.master == "" {
					want = linkIndex(t, r.device)
				}

				byIndex := linkByIndex
				t.Cleanup(func() { linkByIndex = byIndex })
				linkByIndex = func(int) (netlink.Link, error) { return nil, unix.ENOBUFS }
				next, _ := startOver(t, m, ConfigPorts{})
				if got := masterOf(t, tc.port); got != want {
					t.Errorf("%s has master %d, want %d", tc.port, got, want)
				}
				if in := recordsOf(next, tc.port); slices.Contains(in, r.device) != tc.recorded {
					t.Errorf("%s is recorded in %v", tc.port, in)
				}
			})
		}
	}
}

func linkIndex(t *testing.T, name string) int {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l.Attrs().Index
}
