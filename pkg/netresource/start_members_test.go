package netresource

import (
	"errors"
	"fmt"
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

// createAgain repeats the create or attach of the record's device, with these
// members in the request, and returns the warnings it logged.
func createAgain(m *ResourceManager, record string, members ...string) (*observer.ObservedLogs, error) {
	core, logs := observer.New(zap.WarnLevel)
	m.logger = zap.New(core)
	var err error
	if record == "VRF member" {
		_, err = m.CreateVrf("tenant-a", 101, members, nil, false)
	} else {
		_, err = m.CreateBridge("br-a", 100, members, "tenant-a")
	}
	return logs, err
}

// joinsByRecord are the two calls that join a port because a record names it,
// by the same rules: the next start, and a create or attach repeated during
// this one, as the config's are.
var joinsByRecord = map[string]func(t *testing.T, m *ResourceManager, record string, cfg ConfigPorts) (*ResourceManager, *observer.ObservedLogs){
	"start": func(t *testing.T, m *ResourceManager, _ string, cfg ConfigPorts) (*ResourceManager, *observer.ObservedLogs) {
		return startOver(t, m, cfg)
	},
	"create again": func(t *testing.T, m *ResourceManager, record string, cfg ConfigPorts) (*ResourceManager, *observer.ObservedLogs) {
		m.SetConfigPorts(cfg)
		logs, err := createAgain(m, record)
		if err != nil {
			t.Fatalf("create again: %v", err)
		}
		m.StartComplete()
		return m, logs
	},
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
func TestJoinByRecordLeavesPortOfOtherVRF(t *testing.T) {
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
			{name: "outer VLAN of a stacked VLAN device", port: stackedPort, acs: inB(ManagedAC{Interface: "sp0", VLAN: 7})},
			{name: "inner VLAN of a stacked VLAN device", port: stackedPort, acs: inB(ManagedAC{Interface: "sp0.7", VLAN: 9})},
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
			for call, join := range joinsByRecord {
				t.Run(r.name+"/"+tc.name+"/"+call, func(t *testing.T) {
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
					next, logs := join(t, m, r.name, tc.acs(t, m))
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
}

func vlanPort(t *testing.T) string {
	addDummy(t, "sp0")
	return addVLAN(t, "sp0", 7)
}

func stackedPort(t *testing.T) string { return addVLAN(t, vlanPort(t), 9) }

func addVLAN(t *testing.T, parent string, vlan int) string {
	name := fmt.Sprintf("%s.%d", parent, vlan)
	if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: linkIndex(t, parent)}, VlanId: vlan}); err != nil {
		t.Skipf("VLAN device: %v", err)
	}
	return name
}

// Every other recorded port is joined, as after a reboot of the host. The
// devices are gone and the ports have no master then.
func TestJoinByRecordTakesRecordedMembers(t *testing.T) {
	acs := func(vrf string, ac ManagedAC) func(*testing.T, *ResourceManager) {
		return func(t *testing.T, m *ResourceManager) { saveACs(t, m, map[string][]ManagedAC{vrf: {ac}}) }
	}
	untagged := ManagedAC{Interface: "sp0"}
	for _, tc := range []struct {
		name  string
		only  string                  // the kind of device the case is about; "" for all
		port  func(*testing.T) string // nil is sp0
		start bool                    // the case is one of a start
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
		{name: "inner VLAN of stacked devices on the lowest port", port: stackedPort, setup: acs("tenant-b", ManagedAC{Interface: "sp0", VLAN: 9})},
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
		// A repeated attach names the owner.
		{name: "bridge recorded without an owner", only: "br-a", start: true, setup: func(t *testing.T, m *ResourceManager) {
			m.state.Bridges[0].VRF = ""
			acs("tenant-b", untagged)(t, m)
		}},
	} {
		for _, r := range memberRecords {
			if tc.only != "" && tc.only != r.device {
				continue
			}
			for call, join := range joinsByRecord {
				if tc.start && call != "start" {
					continue
				}
				t.Run(tc.name+"/"+r.name+"/"+call, func(t *testing.T) {
					withTestNetns(t)
					m := newTestManager(t)
					port := "sp0"
					if tc.port != nil {
						port = tc.port(t)
					} else {
						addDummy(t, port)
					}
					recordPort(t, m, r.name, port)
					tc.setup(t, m)
					delLink(t, "br-a")
					delLink(t, "tenant-a")
					if got := masterOf(t, port); got != 0 {
						t.Fatalf("%s has master %d before the start", port, got)
					}
					next, logs := join(t, m, r.name, ConfigPorts{})
					wantOnlyIn(t, next, port, r.device)
					if logs.Len() != 0 {
						t.Errorf("warnings = %+v", logs.All())
					}
				})
			}
		}
	}
}

// After the start a create goes by the ACs there are then: the config can
// declare one that a command removed. It drops a recorded port that is
// another tenant's by now, which does not fail it. The ports its request names
// join whatever their ACs, under each of their names.
func TestCreateAgainAfterTheStart(t *testing.T) {
	for _, r := range memberRecords {
		t.Run(r.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			addDummy(t, "sp1")
			recordPort(t, m, r.name, "sp0")
			m.SetConfigPorts(ConfigPorts{ACs: []ConfigAC{{VRF: "tenant-b", Interface: "sp0"}}})
			acs := map[acKey]string{}
			m.SetACLookup(acsOf(acs))
			m.StartComplete()
			again := func(members ...string) *observer.ObservedLogs {
				t.Helper()
				logs, err := createAgain(m, r.name, members...)
				if err != nil {
					t.Fatalf("create again with %v: %v", members, err)
				}
				return logs
			}
			setMaster(t, "sp0", "")
			if logs := again(); logs.Len() != 0 {
				t.Errorf("warnings = %+v", logs.All())
			}
			wantOnlyIn(t, m, "sp0", r.device)

			delLink(t, "sp0")
			if err := netlink.LinkAddAltName(addDummy(t, "sp0"), "sp0-alternative"); err != nil {
				t.Skipf("altnames: %v", err)
			}
			acs[acKey{"sp0", 0}] = "tenant-b"
			if logs, err := createAgain(m, r.name, "lo"); err == nil || logs.Len() != 0 {
				t.Errorf("a create the kernel refuses: %v, warnings %+v", err, logs.All())
			}
			wantDropped(t, m)
			if in := recordsOf(m, "sp0"); !slices.Equal(in, []string{r.device}) {
				t.Errorf("after a create that failed sp0 is recorded in %v", in)
			}

			logs := again("sp1")
			wantOnlyIn(t, m, "sp1", r.device)
			wantDropped(t, m, DroppedMember{Device: r.device, Name: "sp0", Reason: "its AC is in VRF tenant-b"})
			if in := recordsOf(m, "sp0"); masterOf(t, "sp0") != 0 || len(in) != 0 || logs.FilterField(zap.String("member", "sp0")).Len() != 1 || logs.Len() != 1 {
				t.Errorf("sp0 has master %d, is recorded in %v, warnings %+v", masterOf(t, "sp0"), in, logs.All())
			}

			for _, name := range []string{"sp0", "sp0-alternative"} {
				if logs := again(name); logs.Len() != 0 {
					t.Errorf("a create that names %s warned: %+v", name, logs.All())
				}
				wantDropped(t, m)
				if in := recordsOf(m, "sp0"); !slices.Equal(in, []string{r.device}) || masterOf(t, "sp0") != linkIndex(t, r.device) {
					t.Errorf("after a create that names %s sp0 has master %d and is recorded in %v", name, masterOf(t, "sp0"), in)
				}
				// The port already belongs to this device. Repeating the
				// call without naming it must keep that explicit choice.
				if logs := again(); logs.Len() != 0 {
					t.Errorf("already joined: warnings %+v", logs.All())
				}
				wantOnlyIn(t, m, "sp0", r.device)
				wantDropped(t, m)
				setMaster(t, "sp0", "")
			}
		})
	}
}

// The start joins a member of the config whatever its ACs, and so does a create
// after it, which leaves the port in another master, as it does without an AC.
func TestCreateAgainTakesMemberOfTheConfig(t *testing.T) {
	for _, r := range memberRecords {
		t.Run(r.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			if err := netlink.LinkAddAltName(addDummy(t, "sp0"), "sp0-alternative"); err != nil {
				t.Skipf("altnames: %v", err)
			}
			recordPort(t, m, r.name, "sp0")
			setMaster(t, "sp0", "")
			m.SetConfigPorts(ConfigPorts{Members: map[string][]string{r.device: {"sp0-alternative"}}})
			m.SetACLookup(acsOf(map[acKey]string{{"sp0", 0}: "tenant-b"}))
			m.StartComplete()
			logs, err := createAgain(m, r.name)
			if err != nil || logs.Len() != 0 {
				t.Errorf("create again: %v, warnings %+v", err, logs.All())
			}
			wantOnlyIn(t, m, "sp0", r.device)
			addOtherBridge(t, "br-op")
			setMaster(t, "sp0", "br-op")
			if _, err := createAgain(m, r.name); err != nil {
				t.Fatal(err)
			}
			if got := masterOf(t, "sp0"); got != linkIndex(t, "br-op") {
				t.Errorf("a create took sp0 from br-op, its master is %d", got)
			}
			wantDropped(t, m, DroppedMember{Device: r.device, Name: "sp0", Reason: "it has another master, br-op"})
		})
	}
}

// What the config declares and a command took away since the start does not
// let the bridge have the port of another VRF. Nor does a bridge record of an
// earlier version, without the owner: the request names it.
func TestCreateAgainGoesByWhatThereIsNow(t *testing.T) {
	for name, setup := range map[string]func(*ResourceManager){
		"IRB": func(m *ResourceManager) {
			m.SetConfigPorts(ConfigPorts{IRBs: []ConfigIRB{{Bridge: "br-a", Owner: "tenant-a", L3VRF: "tenant-b"}}})
		},
		"VRF device on the same table": func(m *ResourceManager) {
			m.SetConfigVrfDevices([]ConfigVrfDevice{{Name: "tenant-b", TableID: 101}})
		},
		"bridge in the VRF device": func(m *ResourceManager) {
			m.SetConfigPorts(ConfigPorts{Members: map[string][]string{"tenant-b": {"br-a"}}})
		},
		"record without an owner": func(m *ResourceManager) { m.state.Bridges[0].VRF = "" },
	} {
		t.Run(name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "sp0")
			recordPort(t, m, "bridge member", "sp0")
			setMaster(t, "sp0", "")
			setup(m)
			m.SetACLookup(acsOf(map[acKey]string{{"sp0", 0}: "tenant-b"}))
			m.StartComplete()
			if _, err := createAgain(m, "bridge member"); err != nil {
				t.Fatal(err)
			}
			if got := masterOf(t, "sp0"); got != 0 {
				t.Errorf("sp0 of tenant-b has master %d", got)
			}
			wantDropped(t, m, DroppedMember{Device: "br-a", Name: "sp0", Reason: "its AC is in VRF tenant-b"})
		})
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
	owners := m.portOwnersLocked()
	for port, want := range map[string]string{"sp0": "", "sp1": "tenant-b"} {
		if got := strings.Join(owners.vrfsOf([]string{port}, 0, 0), " "); got != want {
			t.Errorf("tenant with the AC of %s = %q, want %q", port, got, want)
		}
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

// A bridge can be the member of one VRF device only, so with ACs in two
// others the config cannot keep the port in it that way.
func TestRejoinOfPortWithACsOfTwoVRFs(t *testing.T) {
	m := &ResourceManager{state: &ManagedState{VRFs: []ManagedVrf{{Name: "tenant-b", TableID: 102}, {Name: "tenant-c", TableID: 103}}}}
	port := memberPort{name: "sp0", link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sp0"}}}
	want := zap.String("in_config", "add sp0 to bridge.members of VRF tenant-a")
	if got := m.rejoinLocked(memberList{device: "br-a", vrf: "tenant-a", bridge: true}, port, []string{"tenant-b", "tenant-c"}); !slices.Contains(got, want) {
		t.Errorf("fields = %+v, want %+v", got, want)
	}
}

// Until the start is complete the file has the dropped members, but not one
// that another record kept.
func TestFileKeepsDroppedMembersUntilComplete(t *testing.T) {
	left := func(name string) leftMember {
		return leftMember{DroppedMember: DroppedMember{Device: "tenant-b", Name: name}, names: []string{name}}
	}
	m := &ResourceManager{
		state: &ManagedState{
			Bridges: []ManagedBridge{{Name: "br-a", Members: []string{"sp0"}}},
			VRFs:    []ManagedVrf{{Name: "tenant-b", Members: []string{"sp2"}}},
		},
		leftMembers: []leftMember{left("sp0"), left("sp1")},
	}
	if got, want := m.withLeftMembersLocked().VRFs[0].Members, []string{"sp2", "sp1"}; !slices.Equal(got, want) {
		t.Errorf("the file has the members %v, want %v", got, want)
	}
	m.startComplete = true
	if got := m.withLeftMembersLocked().VRFs[0].Members; !slices.Equal(got, []string{"sp2"}) {
		t.Errorf("after the start the file has the members %v", got)
	}
}

// acsOf is an AC lookup over acs.
func acsOf(acs map[acKey]string) ACLookup {
	return func(names []string, _ int, vlan uint16) (vrfs []string) {
		for _, name := range names {
			if vrf := acs[acKey{name, vlan}]; vrf != "" {
				vrfs = append(vrfs, vrf)
			}
		}
		return vrfs
	}
}

// XDP on the lowest port of stacked VLAN devices sees the outer tag, never the
// inner one, and XDP on the device between them the inner one.
func TestACsOfStackedVLANDevices(t *testing.T) {
	links := []netlink.Link{
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sp0", Index: 1, NetNsID: -1}},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "sp0.7", Index: 2, ParentIndex: 1, NetNsID: -1}, VlanId: 7},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "sp0.7.9", Index: 3, ParentIndex: 2, NetNsID: -1}, VlanId: 9},
		// Made anew between the lookups: its parent is above it.
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "loop", Index: 4, ParentIndex: 4, NetNsID: -1}, VlanId: 7},
	}
	byIndex := linkByIndex
	t.Cleanup(func() { linkByIndex = byIndex })
	linkByIndex = func(i int) (netlink.Link, error) { return links[i-1], nil }
	o := portOwners{vrfsOf: acsOf(map[acKey]string{
		{"sp0.7.9", 0}: "own", {"sp0.7", 9}: "inner", {"sp0", 7}: "outer",
		{"sp0", 9}: "no-1", {"sp0", 0}: "no-2", {"sp0.7", 0}: "no-3", {"sp0.7", 7}: "no-4", {"loop", 7}: "loop",
	})}
	for i, want := range map[int][]string{2: {"own", "inner", "outer"}, 3: {"loop"}} {
		if got, err := o.acVRFsOf(links[i]); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v (%v), want %v", links[i].Attrs().Name, got, err, want)
		}
	}
}

func TestACOfVLANDeviceWithoutParentIndex(t *testing.T) {
	byIndex := linkByIndex
	t.Cleanup(func() { linkByIndex = byIndex })
	linkByIndex = func(i int) (netlink.Link, error) {
		t.Fatalf("looked up parent ifindex %d", i)
		return nil, nil
	}
	o := portOwners{vrfsOf: acsOf(map[acKey]string{{"v7", 0}: "own"})}
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "v7", NetNsID: -1}, VlanId: 7}
	if got, err := o.acVRFsOf(vlan); err != nil || !slices.Equal(got, []string{"own"}) {
		t.Fatalf("ACs = %v, %v", got, err)
	}
}

// A stale bridge record can have the same device name as a VRF record.
// A plan for the VRF must only change that record.
func TestLeavePlannedMatchesDeviceKind(t *testing.T) {
	m := newTestManager(t)
	m.state.Bridges = []ManagedBridge{{Name: "blue", Members: []string{"sp0"}}}
	m.state.VRFs = []ManagedVrf{{Name: "blue", Members: []string{"sp0"}}}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.leavePlannedLocked(memberPlan{left: []leftPort{{
		list: memberList{device: "blue"},
		port: memberPort{name: "sp0", link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sp0"}}},
		vrfs: []string{"tenant-b"},
	}}})
	if len(m.state.VRFs[0].Members) != 0 || !slices.Equal(m.state.Bridges[0].Members, []string{"sp0"}) {
		t.Errorf("VRF members %v, bridge members %v", m.state.VRFs[0].Members, m.state.Bridges[0].Members)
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
	o := portOwners{vrfsOf: acsOf(map[acKey]string{{"sp0", 7}: "tenant-b"})}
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
	for _, name := range []string{"sp0", "sp0-alternative"} {
		t.Run(name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			if err := netlink.LinkAddAltName(addDummy(t, "sp0"), "sp0-alternative"); err != nil {
				t.Skipf("altnames: %v", err)
			}
			recordPort(t, m, "bridge member", "sp0")
			setMaster(t, "sp0", "")
			m.state.VRFs[0].Name = "tenant-b"
			m.state.VRFs[0].Members = []string{name}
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
		})
	}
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

func TestRemoveBridgeMemberKeepsDroppedVRFPort(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	m.state.Bridges = []ManagedBridge{{Name: "blue"}}
	m.state.VRFs = []ManagedVrf{{Name: "blue", Members: []string{"sp0"}}}
	m.mu.Lock()
	m.leavePlannedLocked(memberPlan{left: []leftPort{{
		list: memberList{device: "blue"},
		port: memberPort{name: "sp0", link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sp0"}}},
		vrfs: []string{"tenant-b"},
	}}})
	m.mu.Unlock()
	if err := m.RemoveBridgeMember("blue", "sp0"); err != nil {
		t.Fatal(err)
	}
	if got := m.DroppedMembers(); len(got) != 1 || got[0].Device != "blue" || got[0].Name != "sp0" {
		t.Errorf("dropped VRF member lost on bridge removal: %v", got)
	}
	// Before StartComplete, a failed start must leave the original
	// VRF member on disk without adding it to the bridge.
	saved, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	vrfs, bridges := saved.RecordedMembers()
	if !slices.Equal(vrfs["blue"], []string{"sp0"}) || len(bridges["blue"]) != 0 {
		t.Errorf("saved VRF members %v, bridge members %v", vrfs, bridges)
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
		{"removed under its other name", "bridge member", func(t *testing.T, m *ResourceManager) {
			if err := m.RemoveBridgeMember("br-a", "sp0"); err != nil {
				t.Fatal(err)
			}
		}},
		{"joined under its other name", "bridge member", join},
		{"joined without the recorded name", "bridge member", func(t *testing.T, m *ResourceManager) {
			port, err := netlink.LinkByName("sp0")
			if err == nil {
				err = netlink.LinkDelAltName(port, "sp0-alternative")
			}
			if err != nil {
				t.Fatal(err)
			}
			join(t, m)
		}},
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

// The RPC listener starts just before StartComplete. Removing the last
// dropped port in that window must not lose the startup save on a write error.
func TestStartCompleteRetriesDroppedPortRemoval(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "sp0")
	recordPort(t, m, "bridge member", "sp0")
	setMaster(t, "sp0", "")
	next, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	next.SetConfigPorts(ConfigPorts{Members: map[string][]string{"br-b": {"sp0"}}})
	if err := next.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := next.DroppedMembers(); len(got) != 1 || got[0].Name != "sp0" {
		t.Fatalf("dropped members = %v", got)
	}
	fail := true
	writeHook(t, func([]byte) error {
		if fail {
			return errors.New("state write failed")
		}
		return nil
	})
	if err := next.RemoveBridgeMember("br-a", "sp0"); !errors.Is(err, ErrPersist) {
		t.Fatalf("remove: %v, want ErrPersist", err)
	}
	wantDropped(t, next)
	fail = false
	next.StartComplete()
	saved, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if in := recordsOf(saved, "sp0"); len(in) != 0 {
		t.Errorf("removed port still recorded in %v", in)
	}
}
