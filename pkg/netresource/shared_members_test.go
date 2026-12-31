package netresource

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// restarted is a manager over the same state file after a start.
func restarted(t *testing.T, m *ResourceManager) *ResourceManager {
	t.Helper()
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return m2
}

// wantOnlyIn checks that device is the port's master and that its record is
// the only one that lists the port.
func wantOnlyIn(t *testing.T, m *ResourceManager, port, device string) {
	t.Helper()
	dev, err := netlink.LinkByName(device)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", device, err)
	}
	if got := masterOf(t, port); got != dev.Attrs().Index {
		t.Errorf("%s has master %d, want %s (%d)", port, got, device, dev.Attrs().Index)
	}
	vrfs, bridges := m.RecordedMembers()
	var in []string
	for _, rec := range []map[string][]string{vrfs, bridges} {
		for name, members := range rec {
			if slices.Contains(members, port) {
				in = append(in, name)
			}
		}
	}
	if !slices.Equal(in, []string{device}) {
		t.Errorf("%s is recorded in %v, want only %s", port, in, device)
	}
}

// A port named as a member of another managed device moves there for good:
// its old device's record drops it, so a start does not move it back.
func TestMovedPortLeavesOldRecord(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	for _, p := range []string{"mp-vb0", "mp-bv0", "mp-bb0", "mp-vv0", "mp-rt0", "mp-stay0"} {
		addDummy(t, p)
	}
	if _, err := m.CreateVrf("vrf-a", 100, []string{"mp-vb0", "mp-vv0", "mp-stay0"}, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br-a", 100, []string{"mp-bv0", "mp-bb0"}, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := m.AddBridgeMember("br-a", "mp-rt0"); err != nil {
		t.Fatalf("AddBridgeMember: %v", err)
	}

	// Into devices made by the call, and into one that is there.
	if _, err := m.CreateBridge("br-b", 200, []string{"mp-vb0", "mp-bb0"}, "evi-b"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateVrf("vrf-b", 200, []string{"mp-vv0", "mp-rt0"}, nil, false); err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateVrf("vrf-b", 200, []string{"mp-bv0"}, nil, false); err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}

	check := func(m *ResourceManager) {
		t.Helper()
		for port, device := range map[string]string{
			"mp-vb0": "br-b", "mp-bb0": "br-b",
			"mp-vv0": "vrf-b", "mp-rt0": "vrf-b", "mp-bv0": "vrf-b",
			"mp-stay0": "vrf-a",
		} {
			wantOnlyIn(t, m, port, device)
		}
	}
	check(m)
	// On disk before a start could settle it: the old record and the new one
	// change in one write.
	saved, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	check(saved)
	check(restarted(t, m))
}

// The old record drops the port also when it lists another of its names.
func TestMovedPortLeavesOldRecordByAltname(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAddAltName(addDummy(t, "ma-0"), "ma-alternative-name"); err != nil {
		t.Skipf("altnames: %v", err)
	}
	if _, err := m.CreateBridge("br-a", 100, []string{"ma-alternative-name"}, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateBridge("br-b", 200, []string{"ma-0"}, "evi-b"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if got, _ := m.GetBridgeByName("br-a"); len(got.Members) != 0 {
		t.Errorf("br-a still records %v", got.Members)
	}
	wantOnlyIn(t, m, "ma-0", "br-b")
}

// A port released behind Vinbero's back and then added to another bridge at
// runtime leaves the record of its old device too.
func TestAddedMemberLeavesOldRecord(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	port := addDummy(t, "am-0")
	if _, err := m.CreateBridge("br-a", 100, []string{"am-0"}, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateBridge("br-b", 200, nil, "evi-b"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := netlink.LinkSetNoMaster(port); err != nil {
		t.Fatal(err)
	}
	if err := m.AddBridgeMember("br-b", "am-0"); err != nil {
		t.Fatalf("AddBridgeMember: %v", err)
	}
	wantOnlyIn(t, m, "am-0", "br-b")
	wantOnlyIn(t, restarted(t, m), "am-0", "br-b")
}

// A create that fails leaves the old record as it was.
func TestFailedMoveKeepsOldRecord(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "fm-0")
	if _, err := m.CreateBridge("br-a", 100, []string{"fm-0"}, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateBridge("br-b", 200, []string{"fm-0", "lo"}, "evi-b"); err == nil {
		t.Fatal("lo as a bridge port: want an error")
	}
	wantOnlyIn(t, m, "fm-0", "br-a")
}

// A state file that lists a port in two devices, as one written before the
// old record was updated does, is settled at the start with a warning. The
// device that has the port keeps it; when none has it, the last one that
// declares it does.
// TestStartLeavesSharedMemberWithItsMaster has the port in a third device.
func TestReconcileSettlesSharedMember(t *testing.T) {
	const none = ""
	for _, tc := range []struct {
		name         string
		master, want string
		runtime      bool // br-s has the port as a runtime member
	}{
		{name: "bridge has it", master: "br-s", want: "br-s"},
		{name: "bridge has it as a runtime member", master: "br-s", want: "br-s", runtime: true},
		{name: "VRF has it", master: "vrf-s", want: "vrf-s"},
		{name: "none has it", master: none, want: "vrf-s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			port := addDummy(t, "sm-0")
			if _, err := m.CreateVrf("vrf-s", 100, nil, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("kernel lacks the vrf module: %v", err)
			} else if err != nil {
				t.Fatalf("CreateVrf: %v", err)
			}
			if _, err := m.CreateBridge("br-s", 100, nil, "evi-s"); err != nil {
				t.Fatalf("CreateBridge: %v", err)
			}
			m.state.VRFs[0].Members = []string{"sm-0"}
			if tc.runtime {
				m.state.Bridges[0].RuntimeMembers = []string{"sm-0"}
			} else {
				m.state.Bridges[0].Members = []string{"sm-0"}
			}
			if err := m.persist(); err != nil {
				t.Fatal(err)
			}
			if tc.master != none {
				master, err := netlink.LinkByName(tc.master)
				if err != nil {
					t.Fatal(err)
				}
				if err := netlink.LinkSetMaster(port, master); err != nil {
					t.Fatal(err)
				}
			}

			core, logs := observer.New(zap.WarnLevel)
			m2, err := NewResourceManager(m.statePath, zap.New(core))
			if err != nil {
				t.Fatalf("reload: %v", err)
			}
			if err := m2.Reconcile(); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			wantOnlyIn(t, m2, "sm-0", tc.want)
			got := logs.FilterField(zap.String("kept_in", tc.want)).FilterField(zap.String("member", "sm-0"))
			if got.Len() != 1 {
				t.Errorf("warnings = %+v, want one that names sm-0 and %s", logs.All(), tc.want)
			}

			// The settled record is on disk: the next start has no warning.
			core, logs = observer.New(zap.WarnLevel)
			if m2, err = NewResourceManager(m.statePath, zap.New(core)); err != nil {
				t.Fatalf("reload: %v", err)
			}
			if err := m2.Reconcile(); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			wantOnlyIn(t, m2, "sm-0", tc.want)
			if logs.Len() != 0 {
				t.Errorf("the second start warned: %+v", logs.All())
			}
		})
	}
}

// A device outside the records has the port: it stays there, and both records
// drop it.
func TestStartLeavesSharedMemberWithItsMaster(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "sm-0")
	recordPort(t, m, "bridge member", "sm-0")
	m.state.VRFs[0].Members = []string{"sm-0"}
	if err := m.persist(); err != nil {
		t.Fatal(err)
	}
	addOtherBridge(t, "br-op")
	setMaster(t, "sm-0", "br-op")
	want := masterOf(t, "sm-0")
	next, logs := startOver(t, m, ConfigPorts{})
	if got := masterOf(t, "sm-0"); got != want {
		t.Errorf("sm-0 has master %d, want br-op (%d)", got, want)
	}
	if in := recordsOf(next, "sm-0"); len(in) != 0 {
		t.Errorf("sm-0 is recorded in %v", in)
	}
	left := logs.FilterField(zap.String("master", "br-op"))
	if logs.Len() != 2 || left.Len() != 2 {
		t.Errorf("want one warning for each record, both with br-op, got %+v", logs.All())
	}
}

// A lookup that fails while a shared port is settled stops the start: taken
// as a missing port or master, it would give the port away for good.
func TestReconcileSharedMemberLookupFails(t *testing.T) {
	for name, fail := range map[string]func(){
		"port":   func() { linkByName = func(string) (netlink.Link, error) { return nil, unix.ENOBUFS } },
		"master": func() { linkByIndex = func(int) (netlink.Link, error) { return nil, unix.ENOBUFS } },
	} {
		t.Run(name, func(t *testing.T) {
			withTestNetns(t)
			m := newTestManager(t)
			addDummy(t, "lf-0")
			if _, err := m.CreateBridge("br-b", 200, nil, "evi-b"); err != nil {
				t.Fatalf("CreateBridge: %v", err)
			}
			if _, err := m.CreateBridge("br-a", 100, []string{"lf-0"}, "evi-a"); err != nil {
				t.Fatalf("CreateBridge: %v", err)
			}
			m.state.Bridges[0].Members = []string{"lf-0"}
			byName, byIndex := linkByName, linkByIndex
			t.Cleanup(func() { linkByName, linkByIndex = byName, byIndex })
			fail()
			if err := m.Reconcile(); !errors.Is(err, unix.ENOBUFS) {
				t.Errorf("Reconcile = %v, want ENOBUFS", err)
			}
			for _, b := range m.ListBridges() {
				if !slices.Equal(b.Members, []string{"lf-0"}) {
					t.Errorf("%s records %v after the failed start, want lf-0 still", b.Name, b.Members)
				}
			}
		})
	}
}

// A runtime add does not put a port into a device that took a managed
// bridge's name.
func TestAddBridgeMemberRefusesNonBridge(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	port := addDummy(t, "nb-0")
	if _, err := m.CreateBridge("br-a", 100, []string{"nb-0"}, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateBridge("br-b", 200, nil, "evi-b"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	delLink(t, "br-b")
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "br-b"}, Table: 300}); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNoMaster(port); err != nil {
		t.Fatal(err)
	}
	if err := m.AddBridgeMember("br-b", "nb-0"); err == nil {
		t.Error("a VRF under a managed bridge's name: want an error")
	}
	if got := masterOf(t, "nb-0"); got != 0 {
		t.Errorf("nb-0 has master %d, want none", got)
	}
	if got, _ := m.GetBridgeByName("br-a"); !slices.Equal(got.Members, []string{"nb-0"}) {
		t.Errorf("br-a records %v, want nb-0 still", got.Members)
	}
}

// A runtime member put back into a bridge made again leaves the other
// records as a declared one does.
func TestRestoredRuntimeMemberLeavesOtherRecord(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "rr-0")
	if _, err := m.CreateBridge("br-a", 100, nil, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := m.AddBridgeMember("br-a", "rr-0"); err != nil {
		t.Fatalf("AddBridgeMember: %v", err)
	}
	if _, err := m.CreateBridge("br-b", 200, nil, "evi-b"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	m.state.Bridges[1].Members = []string{"rr-0"}
	delLink(t, "br-a")
	if _, err := m.CreateBridge("br-a", 100, nil, "evi-a"); err != nil {
		t.Fatalf("CreateBridge again: %v", err)
	}
	wantOnlyIn(t, m, "rr-0", "br-a")
}

// A failed lookup of a port only one device records does not stop the start:
// nothing has to be decided about it.
func TestReconcileUnsharedMemberLookupFails(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "ul-0")
	if _, err := m.CreateBridge("br-a", 100, nil, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := m.AddBridgeMember("br-a", "ul-0"); err != nil {
		t.Fatalf("AddBridgeMember: %v", err)
	}
	byName := linkByName
	t.Cleanup(func() { linkByName = byName })
	linkByName = func(string) (netlink.Link, error) { return nil, unix.ENOBUFS }
	if err := m.Reconcile(); err != nil {
		t.Errorf("Reconcile: %v", err)
	}
	wantOnlyIn(t, m, "ul-0", "br-a")
}

// The lookup of a declared member that fails stops the start also when the
// other record has the port under another name: the two are not seen to be
// one port then.
func TestReconcileSharedMemberAltnameLookupFails(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAddAltName(addDummy(t, "al-0"), "al-alternative-name"); err != nil {
		t.Skipf("altnames: %v", err)
	}
	if _, err := m.CreateBridge("br-a", 100, []string{"al-0"}, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateBridge("br-b", 200, nil, "evi-b"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	m.state.Bridges[1].Members = []string{"al-alternative-name"}
	byName := linkByName
	t.Cleanup(func() { linkByName = byName })
	linkByName = func(name string) (netlink.Link, error) {
		if name == "al-alternative-name" {
			return nil, unix.ENOBUFS
		}
		return byName(name)
	}
	if err := m.Reconcile(); !errors.Is(err, unix.ENOBUFS) {
		t.Errorf("Reconcile = %v, want ENOBUFS", err)
	}
	wantOnlyIn(t, m, "al-0", "br-a")

	// With the lookup back, the two names are one port, and br-a has it.
	linkByName = byName
	if err := m.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantOnlyIn(t, m, "al-0", "br-a")
	if got, _ := m.GetBridgeByName("br-b"); len(got.Members) != 0 {
		t.Errorf("br-b still records %v", got.Members)
	}
}

// A runtime member whose altname lookup fails is still matched with another
// record that names the same port through the successful lookup's linkNames:
// the boot stops instead of moving the port to the other device.
func TestReconcileSharedRuntimeAltnameLookupFails(t *testing.T) {
	t.Run("runtime altname fails and VRF declared primary succeeds", func(t *testing.T) {
		withTestNetns(t)
		m := newTestManager(t)
		port := addDummy(t, "ra-0")
		if err := netlink.LinkAddAltName(port, "ra-alternative-name"); err != nil {
			t.Skipf("altnames: %v", err)
		}
		if _, err := m.CreateBridge("br-a", 100, nil, "evi-a"); err != nil {
			t.Fatalf("CreateBridge: %v", err)
		}
		if err := m.AddBridgeMember("br-a", "ra-alternative-name"); err != nil {
			t.Fatalf("AddBridgeMember: %v", err)
		}
		if _, err := m.CreateVrf("vrf-b", 200, nil, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("kernel lacks the vrf module: %v", err)
		} else if err != nil {
			t.Fatalf("CreateVrf: %v", err)
		}
		m.state.VRFs[0].Members = []string{"ra-0"}

		br, err := netlink.LinkByName("br-a")
		if err != nil {
			t.Fatal(err)
		}
		byName := linkByName
		t.Cleanup(func() { linkByName = byName })
		linkByName = func(name string) (netlink.Link, error) {
			if name == "ra-alternative-name" {
				return nil, unix.ENOBUFS
			}
			return byName(name)
		}
		if err := m.Reconcile(); !errors.Is(err, unix.ENOBUFS) {
			t.Errorf("Reconcile = %v, want ENOBUFS", err)
		}
		if got := masterOf(t, "ra-0"); got != br.Attrs().Index {
			t.Errorf("ra-0 master = %d, want br-a (%d)", got, br.Attrs().Index)
		}
		if got, _ := m.GetBridgeByName("br-a"); !slices.Equal(got.RuntimeMembers, []string{"ra-alternative-name"}) {
			t.Errorf("br-a runtime members = %v, want [ra-alternative-name]", got.RuntimeMembers)
		}
		if got, _ := m.GetVrfByName("vrf-b"); !slices.Equal(got.Members, []string{"ra-0"}) {
			t.Errorf("vrf-b members = %v, want [ra-0]", got.Members)
		}

		// With the lookup back, br-a keeps the port and vrf-b drops it.
		linkByName = byName
		if err := m.Reconcile(); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if got := masterOf(t, "ra-0"); got != br.Attrs().Index {
			t.Errorf("ra-0 master = %d, want br-a (%d)", got, br.Attrs().Index)
		}
		if got, _ := m.GetBridgeByName("br-a"); !slices.Equal(got.RuntimeMembers, []string{"ra-alternative-name"}) {
			t.Errorf("br-a runtime members = %v, want [ra-alternative-name]", got.RuntimeMembers)
		}
		if got, _ := m.GetVrfByName("vrf-b"); len(got.Members) != 0 {
			t.Errorf("vrf-b still records %v", got.Members)
		}
	})

	t.Run("runtime primary succeeds and second runtime altname fails", func(t *testing.T) {
		withTestNetns(t)
		m := newTestManager(t)
		port := addDummy(t, "rb-0")
		if err := netlink.LinkAddAltName(port, "rb-alternative-name"); err != nil {
			t.Skipf("altnames: %v", err)
		}
		if _, err := m.CreateBridge("br-a", 100, nil, "evi-a"); err != nil {
			t.Fatalf("CreateBridge: %v", err)
		}
		if err := m.AddBridgeMember("br-a", "rb-0"); err != nil {
			t.Fatalf("AddBridgeMember: %v", err)
		}
		if _, err := m.CreateBridge("br-b", 200, nil, "evi-b"); err != nil {
			t.Fatalf("CreateBridge: %v", err)
		}
		m.state.Bridges[1].RuntimeMembers = []string{"rb-alternative-name"}

		byName := linkByName
		t.Cleanup(func() { linkByName = byName })
		linkByName = func(name string) (netlink.Link, error) {
			if name == "rb-alternative-name" {
				return nil, unix.ENOBUFS
			}
			return byName(name)
		}
		if err := m.Reconcile(); !errors.Is(err, unix.ENOBUFS) {
			t.Errorf("Reconcile = %v, want ENOBUFS", err)
		}
	})

	t.Run("same device declared primary succeeds and runtime altname fails", func(t *testing.T) {
		withTestNetns(t)
		m := newTestManager(t)
		port := addDummy(t, "rc-0")
		if err := netlink.LinkAddAltName(port, "rc-alternative-name"); err != nil {
			t.Skipf("altnames: %v", err)
		}
		if _, err := m.CreateBridge("br-a", 100, []string{"rc-0"}, "evi-a"); err != nil {
			t.Fatalf("CreateBridge: %v", err)
		}
		m.state.Bridges[0].RuntimeMembers = []string{"rc-alternative-name"}

		byName := linkByName
		t.Cleanup(func() { linkByName = byName })
		linkByName = func(name string) (netlink.Link, error) {
			if name == "rc-alternative-name" {
				return nil, unix.ENOBUFS
			}
			return byName(name)
		}
		if err := m.Reconcile(); err != nil {
			t.Errorf("Reconcile on unshared device with failed runtime altname = %v, want nil", err)
		}
	})
}

// A device two records name, one by its altname, keeps the port in the
// record under its own name.
func TestSharedMemberKeptUnderPrimaryName(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "pn-0")
	if _, err := m.CreateBridge("br-prod", 100, []string{"pn-0"}, "evi-p"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	br, err := netlink.LinkByName("br-prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAddAltName(br, "br-alias"); err != nil {
		t.Skipf("altnames: %v", err)
	}
	m.state.Bridges = []ManagedBridge{{Name: "br-alias", BdID: 200, Members: []string{"pn-0"}}, m.state.Bridges[0]}
	if err := m.settleMembersLocked(); err != nil {
		t.Fatal(err)
	}
	wantOnlyIn(t, m, "pn-0", "br-prod")
}

// A member removed by one of its names does not come back with the next
// attach because the record had another.
func TestRemovedMemberStaysRemovedByAnyName(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAddAltName(addDummy(t, "rm-0"), "rm-alternative-name"); err != nil {
		t.Skipf("altnames: %v", err)
	}
	if _, err := m.CreateBridge("br-a", 100, []string{"rm-alternative-name"}, "evi-a"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := m.RemoveBridgeMember("br-a", "rm-0"); err != nil {
		t.Fatalf("RemoveBridgeMember: %v", err)
	}
	if _, err := m.CreateBridge("br-a", 100, nil, "evi-a"); err != nil {
		t.Fatalf("CreateBridge again: %v", err)
	}
	if got := masterOf(t, "rm-0"); got != 0 {
		t.Errorf("rm-0 has master %d after its removal and an attach, want none", got)
	}
	if got, _ := m.GetBridgeByName("br-a"); len(got.Members) != 0 {
		t.Errorf("br-a still records %v", got.Members)
	}
}

// A VRF on a table the kernel reserves takes no port: a create naming a
// port of another managed device is refused before the port moves, and a
// state file that records such a VRF fails the boot with the records of the
// ports as they were, also after it removed the VRF's leftover routes and
// saved. The start after the repair settles them as any other.
func TestReservedTableVrfLeavesMembers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shared bool // vrf-res lists the port too, as a file written before the move updated the old record
	}{
		{name: "moved away from another VRF"},
		{name: "listed by the refused VRF too", shared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestNetns(t)
			mainRoutes(t)
			m := newTestManager(t)
			addDummy(t, "rv-0")
			if _, err := m.CreateVrf("vrf-a", 100, []string{"rv-0"}, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("kernel lacks the vrf module: %v", err)
			} else if err != nil {
				t.Fatalf("CreateVrf: %v", err)
			}
			if _, err := m.CreateBridge("br-b", 200, []string{"rv-0"}, "evi-b"); err != nil {
				t.Fatalf("CreateBridge: %v", err)
			}
			if _, err := m.CreateVrf("vrf-r", unix.RT_TABLE_MAIN, []string{"rv-0"}, nil, false); err == nil {
				t.Fatal("CreateVrf on the main table: want it refused")
			}
			wantNoLink(t, "vrf-r")
			wantOnlyIn(t, m, "rv-0", "br-b")

			// An earlier version recorded vrf-res and added its routes.
			res := ManagedVrf{Name: "vrf-res", TableID: unix.RT_TABLE_MAIN, UnreachableDefaultAdded: []string{familyIPv4, familyIPv6}}
			if tc.shared {
				res.Members = []string{"rv-0"}
			}
			m.state.VRFs = append(m.state.VRFs, res)
			if err := m.persist(); err != nil {
				t.Fatal(err)
			}
			for _, family := range []string{familyIPv4, familyIPv6} {
				if err := netlink.RouteAdd(unreachableDefault(unix.RT_TABLE_MAIN, family)); err != nil {
					t.Fatalf("add the %s route of the earlier run: %v", family, err)
				}
			}

			m2, err := NewResourceManager(m.statePath, zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			// The repair the error names takes the VRF's ports out of the
			// other records: with no master after the device is deleted, a
			// port two records list may go to the other one.
			if err := m2.Reconcile(); err == nil || !strings.Contains(err.Error(), "take them out of every other entry and config members list") {
				t.Fatalf("Reconcile with vrf-res on the main table = %v, want it refused with the repair for its ports", err)
			}
			wantUnreachable(t, unix.RT_TABLE_MAIN, 0)
			wantNoLink(t, "vrf-res")
			saved, err := NewResourceManager(m.statePath, zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			vrfs, bridges := saved.RecordedMembers()
			var wantRes []string
			if tc.shared {
				wantRes = []string{"rv-0"}
			}
			if !slices.Equal(bridges["br-b"], []string{"rv-0"}) || len(vrfs["vrf-a"]) != 0 || !slices.Equal(vrfs["vrf-res"], wantRes) {
				t.Errorf("saved members: vrfs %v, bridges %v; want rv-0 in br-b, none in vrf-a, %v in vrf-res", vrfs, bridges, wantRes)
			}
			if br, err := netlink.LinkByName("br-b"); err != nil || masterOf(t, "rv-0") != br.Attrs().Index {
				t.Errorf("rv-0 is not in br-b (%v)", err)
			}

			// The repair the error asks for: another table_id.
			saved.state.VRFs[len(saved.state.VRFs)-1].TableID = 300
			if err := saved.persist(); err != nil {
				t.Fatal(err)
			}
			m3 := restarted(t, saved)
			wantOnlyIn(t, m3, "rv-0", "br-b")
			wantOnlyIn(t, restarted(t, m3), "rv-0", "br-b")
		})
	}
}
