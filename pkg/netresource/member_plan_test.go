package netresource

import (
	"errors"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A create or adopt that fails gives every port back to the master it had,
// whatever made it fail: a member that does not exist, or one the kernel
// refuses (lo, which no bridge or VRF takes) after others were moved. A
// device the call made is gone.
func TestFailedCreateGivesMembersBack(t *testing.T) {
	create := map[string]func(m *ResourceManager, name string, members []string) error{
		"vrf": func(m *ResourceManager, name string, members []string) error {
			_, err := m.CreateVrf(name, 300, members, nil, false)
			return err
		},
		"bridge": func(m *ResourceManager, name string, members []string) error {
			_, err := m.CreateBridge(name, 300, members, "evi-new")
			return err
		},
	}
	device := map[string]func(name string) netlink.Link{
		"vrf": func(name string) netlink.Link {
			return &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: name}, Table: 300}
		},
		"bridge": func(name string) netlink.Link {
			return &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}
		},
	}
	for kind, do := range create {
		for _, bad := range []string{"nosuchif0", "lo"} {
			for _, adopt := range []bool{false, true} {
				name := kind + " create with " + bad
				if adopt {
					name = kind + " adopt with " + bad
				}
				t.Run(name, func(t *testing.T) {
					withTestNetns(t)
					m := newTestManager(t)
					addDummy(t, "mv-a0")
					addDummy(t, "mv-free0")
					old, err := m.CreateBridge("br-old", 100, []string{"mv-a0"}, "evi-old")
					if err != nil {
						t.Fatalf("CreateBridge: %v", err)
					}
					if adopt {
						if err := netlink.LinkAdd(device[kind]("dev-new")); errors.Is(err, unix.EOPNOTSUPP) {
							t.Skipf("kernel lacks the vrf module: %v", err)
						} else if err != nil {
							t.Fatal(err)
						}
					}

					if err := do(m, "dev-new", []string{"mv-a0", "mv-free0", bad}); err == nil {
						t.Fatal("want an error")
					} else if errors.Is(err, unix.EOPNOTSUPP) && bad != "lo" {
						t.Skipf("kernel lacks the vrf module: %v", err)
					}
					if got := masterOf(t, "mv-a0"); got != int(old) {
						t.Errorf("mv-a0 has master %d after the failure, want br-old (%d)", got, old)
					}
					if got := masterOf(t, "mv-free0"); got != 0 {
						t.Errorf("mv-free0 has master %d after the failure, want none", got)
					}
					if _, err := netlink.LinkByName("dev-new"); (err == nil) != adopt {
						t.Errorf("dev-new after the failure: lookup error %v, adopt %v", err, adopt)
					}
					if len(m.ListVrfs()) != 0 || len(m.ListBridges()) != 1 {
						t.Errorf("the failed call left a record: vrfs %+v bridges %+v", m.ListVrfs(), m.ListBridges())
					}
				})
			}
		}
	}
}

// The port the kernel refuses is given back too: it has already lost its
// master by then. A bridge cannot be the port of another bridge.
func TestFailedCreateGivesRefusedPortBack(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-port"}}); err != nil {
		t.Fatal(err)
	}
	vrf, err := m.CreateVrf("vrf-old", 100, []string{"br-port"}, nil, false)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	}
	if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br-new", 100, []string{"br-port"}, "evi-new"); err == nil {
		t.Fatal("a bridge as a bridge port: want an error")
	}
	if got := masterOf(t, "br-port"); got != int(vrf) {
		t.Errorf("br-port has master %d after the failure, want vrf-old (%d)", got, vrf)
	}
}

func delLink(t *testing.T, name string) {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", name, err)
	}
	if err := netlink.LinkDel(l); err != nil {
		t.Fatalf("LinkDel %s: %v", name, err)
	}
}

// A create without members over a bridge that was removed behind Vinbero's
// back, or removed and made again empty, puts the recorded ports back. One
// that has another master by now stays there and leaves the record; one that
// is not on the host stays recorded if it was declared, and goes if it was a
// runtime member.
func TestRecreateBridgeTakesRecordedMembers(t *testing.T) {
	for name, remake := range map[string]bool{"device gone": false, "empty device in its place": true} {
		t.Run(name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			for _, p := range []string{"re-a0", "re-moved0", "re-gone0", "re-rt0", "re-rtgone0", "re-rtmvd0", "re-new0"} {
				addDummy(t, p)
			}
			if _, err := m.CreateBridge("br-re", 100, []string{"re-a0", "re-moved0", "re-gone0"}, "evi-re"); err != nil {
				t.Fatalf("CreateBridge: %v", err)
			}
			for _, p := range []string{"re-rt0", "re-rtgone0", "re-rtmvd0"} {
				if err := m.AddBridgeMember("br-re", p); err != nil {
					t.Fatalf("AddBridgeMember %s: %v", p, err)
				}
			}
			delLink(t, "br-re")
			delLink(t, "re-gone0")
			delLink(t, "re-rtgone0")
			other := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-op"}}
			if err := netlink.LinkAdd(other); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{"re-moved0", "re-rtmvd0"} {
				l, err := netlink.LinkByName(p)
				if err != nil {
					t.Fatal(err)
				}
				if err := netlink.LinkSetMaster(l, other); err != nil {
					t.Fatal(err)
				}
			}
			if remake {
				if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-re"}}); err != nil {
					t.Fatal(err)
				}
			}

			ifindex, err := m.CreateBridge("br-re", 100, []string{"re-new0"}, "evi-re")
			if err != nil {
				t.Fatalf("CreateBridge again: %v", err)
			}
			for _, p := range []string{"re-a0", "re-rt0", "re-new0"} {
				if got := masterOf(t, p); got != int(ifindex) {
					t.Errorf("%s has master %d, want br-re (%d)", p, got, ifindex)
				}
			}
			for _, p := range []string{"re-moved0", "re-rtmvd0"} {
				if got := masterOf(t, p); got != other.Index {
					t.Errorf("%s has master %d, want br-op (%d): the request did not name it", p, got, other.Index)
				}
			}
			got, _ := m.GetBridgeByName("br-re")
			if !slices.Equal(got.Members, []string{"re-a0", "re-gone0", "re-new0"}) ||
				!slices.Equal(got.RuntimeMembers, []string{"re-rt0"}) {
				t.Errorf("record = members %v runtime %v", got.Members, got.RuntimeMembers)
			}
			if _, bridges := m.RecordedMembers(); !slices.Equal(bridges["br-re"], []string{"re-a0", "re-gone0", "re-new0", "re-rt0"}) {
				t.Errorf("RecordedMembers = %v", bridges)
			}
		})
	}
}

// The same for a VRF. The recorded members go into the recorded table only:
// another table is refused, as it is while the device is there.
func TestRecreateVrfTakesRecordedMembers(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "rv-a0")
	addDummy(t, "rv-moved0")
	if _, err := m.CreateVrf("vrf-re", 100, []string{"rv-a0", "rv-moved0"}, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	delLink(t, "vrf-re")
	other := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-op"}}
	if err := netlink.LinkAdd(other); err != nil {
		t.Fatal(err)
	}
	if moved, err := netlink.LinkByName("rv-moved0"); err != nil {
		t.Fatal(err)
	} else if err := netlink.LinkSetMaster(moved, other); err != nil {
		t.Fatal(err)
	}

	if _, err := m.CreateVrf("vrf-re", 200, nil, nil, false); err == nil {
		t.Error("a tracked VRF on another table: want an error")
	}
	if _, err := netlink.LinkByName("vrf-re"); err == nil {
		t.Error("the refused create made the device")
	}
	// Also when a device on that table has taken the name.
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-re"}, Table: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateVrf("vrf-re", 200, nil, nil, false); err == nil {
		t.Error("a device on another table under the name of a tracked VRF: want an error")
	}
	if got := masterOf(t, "rv-a0"); got != 0 {
		t.Errorf("rv-a0 has master %d after the refused adopt, want none", got)
	}
	wantUnreachable(t, 200, 0)
	delLink(t, "vrf-re")

	ifindex, err := m.CreateVrf("vrf-re", 100, nil, nil, false)
	if err != nil {
		t.Fatalf("CreateVrf again: %v", err)
	}
	if got := masterOf(t, "rv-a0"); got != int(ifindex) {
		t.Errorf("rv-a0 has master %d, want vrf-re (%d)", got, ifindex)
	}
	if masterOf(t, "rv-moved0") != other.Index {
		t.Error("rv-moved0 was taken from br-op though the request did not name it")
	}
	if got, _ := m.GetVrfByName("vrf-re"); !slices.Equal(got.Members, []string{"rv-a0"}) {
		t.Errorf("recorded members = %v, want [rv-a0]", got.Members)
	}
}

// A tracked bridge whose device is gone keeps its identity: its members do
// not go into a bridge with another bd_id or owner.
func TestRecreateBridgeKeepsIdentity(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateBridge("br-id", 100, nil, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	delLink(t, "br-id")
	if _, err := m.CreateBridge("br-id", 200, nil, "evi-a"); err == nil {
		t.Error("another bd_id: want an error")
	}
	if _, err := m.CreateBridge("br-id", 100, nil, "evi-b"); err == nil {
		t.Error("another owner: want an error")
	}
	if _, err := netlink.LinkByName("br-id"); err == nil {
		t.Error("a refused create made the device")
	}
}

// The table check sees the ports the VRF is to have, by their interface
// names: a recorded port that is put back counts though the record has its
// altname, and one that now has another master does not.
func TestTableCheckSeesPlannedPorts(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAddAltName(addDummy(t, "tc-0"), "tc-alternative-name"); err != nil {
		t.Skipf("altnames: %v", err)
	}
	if _, err := m.CreateVrf("vrf-tc", 100, []string{"tc-alternative-name"}, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	m.FinishBoot()
	m.SetTableCloseGuard(memberGuard("tc-0"))
	port, err := netlink.LinkByName("tc-0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNoMaster(port); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateVrf("vrf-tc", 100, nil, nil, false); err == nil {
		t.Error("a recorded port with an L2 circuit went back into a closed VRF")
	}
	if got := masterOf(t, "tc-0"); got != 0 {
		t.Errorf("tc-0 has master %d after the refused adopt, want none", got)
	}

	other := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-op"}}
	if err := netlink.LinkAdd(other); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMaster(port, other); err != nil {
		t.Fatal(err)
	}
	m.SetTableCloseGuard(memberGuard("tc-0", "tc-alternative-name"))
	if _, err := m.CreateVrf("vrf-tc", 100, nil, nil, false); err != nil {
		t.Errorf("a port that stays in another device refused the adopt: %v", err)
	}
	if got, _ := m.GetVrfByName("vrf-tc"); len(got.Members) != 0 {
		t.Errorf("vrf-tc still records %v", got.Members)
	}
}

// The cleanup of a failed create removes the device it made, not one that
// has its name by then.
func TestRemoveFailedDeviceByIndex(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	made := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-made"}}
	if err := netlink.LinkAdd(made); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetName(made, "br-renamed"); err != nil {
		t.Fatal(err)
	}
	addDummy(t, "br-made")
	m.removeFailedDevice(made)
	if _, err := netlink.LinkByName("br-made"); err != nil {
		t.Errorf("the other device with the name is gone: %v", err)
	}
	if _, err := netlink.LinkByName("br-renamed"); err == nil {
		t.Error("the device of the failed create is still there")
	}
}

// A runtime member the kernel refuses fails neither the start nor the attach
// the config makes after it; the members after it still go in.
func TestRefusedRuntimeMemberDoesNotFailAttach(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	for _, p := range []string{"rf-bad0", "rf-ok0"} {
		addDummy(t, p)
	}
	if _, err := m.CreateBridge("br-rf", 100, nil, "evi-rf"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	for _, p := range []string{"rf-bad0", "rf-ok0"} {
		if err := m.AddBridgeMember("br-rf", p); err != nil {
			t.Fatalf("AddBridgeMember: %v", err)
		}
	}
	// The name is now a bridge's, which cannot be a bridge port.
	delLink(t, "rf-bad0")
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "rf-bad0"}}); err != nil {
		t.Fatal(err)
	}
	delLink(t, "br-rf")
	again, err := m.CreateBridge("br-rf", 100, nil, "evi-rf")
	if err != nil {
		t.Fatalf("attach over the gone bridge: %v", err)
	}
	if got := masterOf(t, "rf-ok0"); got != int(again) {
		t.Errorf("rf-ok0 has master %d after the attach, want br-rf (%d)", got, again)
	}
	m2 := restarted(t, m)
	ifindex, err := m2.CreateBridge("br-rf", 100, nil, "evi-rf")
	if err != nil {
		t.Fatalf("attach after the start: %v", err)
	}
	if got := masterOf(t, "rf-ok0"); got != int(ifindex) {
		t.Errorf("rf-ok0 has master %d, want br-rf (%d)", got, ifindex)
	}
	if got, _ := m2.GetBridgeByName("br-rf"); !slices.Equal(got.RuntimeMembers, []string{"rf-bad0", "rf-ok0"}) {
		t.Errorf("runtime members = %v, want both still", got.RuntimeMembers)
	}
}

// A create adopts a device renamed outside Vinbero through the altname that
// keeps the Vinbero name, but not an altname of another managed device: that
// device is not this one, and a later detach of this name would delete it.
func TestAdoptableDeviceByNameOrOwnAltname(t *testing.T) {
	byName := linkByName
	t.Cleanup(func() { linkByName = byName })

	// Another managed bridge's altname is the requested name.
	m := newTestManager(t)
	m.mu.Lock()
	m.state.Bridges = append(m.state.Bridges, ManagedBridge{Name: "br9", BdID: 9, Ifindex: 5})
	m.mu.Unlock()
	other := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "br9", AltNames: []string{"br1"}, Index: 5}}
	linkByName = func(string) (netlink.Link, error) { return other, nil }
	if l, idx := m.adoptableDevice("br1"); l != nil || idx != 0 {
		t.Errorf("adoptableDevice adopted another managed device by its altname: %v, %d", l, idx)
	}

	// The other managed device's record still has an older ifindex: its own
	// name identifies it.
	moved := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "br9", AltNames: []string{"br1"}, Index: 9}}
	linkByName = func(string) (netlink.Link, error) { return moved, nil }
	if l, idx := m.adoptableDevice("br1"); l != nil || idx != 0 {
		t.Errorf("adoptableDevice adopted a managed device whose record has an older ifindex: %v, %d", l, idx)
	}

	// The device of this record under another name: the documented repair.
	r := newTestManager(t)
	r.mu.Lock()
	r.state.VRFs = append(r.state.VRFs, ManagedVrf{Name: "vrf-r", TableID: 100, Ifindex: 6})
	r.mu.Unlock()
	own := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue", AltNames: []string{"vrf-r"}, Index: 6}}
	linkByName = func(string) (netlink.Link, error) { return own, nil }
	if l, idx := r.adoptableDevice("vrf-r"); l != own || idx != 6 {
		t.Errorf("adoptableDevice = %v, %d, want the renamed device of the record", l, idx)
	}

	// The link's own name always counts.
	same := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "br1", Index: 7}}
	linkByName = func(string) (netlink.Link, error) { return same, nil }
	if l, idx := r.adoptableDevice("br1"); l != same || idx != 7 {
		t.Errorf("adoptableDevice = %v, %d, want the link named br1", l, idx)
	}
}

// A VRF device renamed outside Vinbero with its VRF name kept as an altname
// is still adopted by a later create (the documented repair): the name
// resolves through the altname, and creating a device under it would fail
// because the name is taken.
func TestCreateVrfAdoptsARenamedDeviceByItsAltname(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-r", 100, false)
	link, err := netlink.LinkByName("vrf-r")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetName(link, "vrf-blue"); err != nil {
		t.Fatalf("rename the VRF device: %v", err)
	}
	link, err = netlink.LinkByName("vrf-blue")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAddAltName(link, "vrf-r"); err != nil {
		t.Fatalf("keep the VRF name as an altname: %v", err)
	}
	if _, err := m.CreateVrf("vrf-r", 100, nil, nil, false); err != nil {
		t.Fatalf("CreateVrf after a rename with the VRF name as an altname: %v", err)
	}
	if got, _ := m.GetVrfByName("vrf-r"); got.Ifindex != uint32(link.Attrs().Index) {
		t.Errorf("record ifindex = %d, want the renamed device %d", got.Ifindex, link.Attrs().Index)
	}
}
