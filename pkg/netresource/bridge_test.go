package netresource

import (
	"errors"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// A managed bridge that is also a member of a managed VRF, and a VLAN on
// top of it that is a member too, go with the bridge's delete: both are
// dropped from the VRF's record, so the next start does not fail to
// enslave them. A member that stays is kept.
func TestDeleteBridgeDropsItFromVrfMembers(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateBridge("br-c269", 269, nil, "evi-c269"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	br, err := netlink.LinkByName("br-c269")
	if err != nil {
		t.Fatal(err)
	}
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "brc269.10", ParentIndex: br.Attrs().Index}, VlanId: 10}
	if err := netlink.LinkAdd(vlan); err != nil {
		t.Fatalf("add vlan: %v", err)
	}
	// A VLAN on the bridge that is a port of another bridge.
	vlan20 := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "brc269.20", ParentIndex: br.Attrs().Index}, VlanId: 20}
	if err := netlink.LinkAdd(vlan20); err != nil {
		t.Fatalf("add vlan: %v", err)
	}
	if _, err := m.CreateBridge("br-o269", 271, []string{"brc269.20"}, "evi-o269"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	addDummy(t, "dm-c269")
	members := []string{"br-c269", "brc269.10", "dm-c269"}
	// A VXLAN on the bridge, which the kernel deletes with it.
	vx := &netlink.Vxlan{LinkAttrs: netlink.LinkAttrs{Name: "vx-c269"}, VxlanId: 269, VtepDevIndex: br.Attrs().Index, Port: 4789}
	if err := netlink.LinkAdd(vx); err == nil {
		members = append(members, "vx-c269")
	} else {
		t.Logf("no VXLAN on this kernel (%v); left out", err)
	}
	if _, err := m.CreateVrf("red-c269", 269, members, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}

	if err := m.DeleteBridge("br-c269"); err != nil {
		t.Fatalf("DeleteBridge: %v", err)
	}
	vrfs, _ := m.RecordedMembers()
	if got := vrfs["red-c269"]; !slices.Equal(got, []string{"dm-c269"}) {
		t.Fatalf("VRF members after the bridge delete = %v, want [dm-c269]", got)
	}
	if other, _ := m.GetBridgeByName("br-o269"); len(other.Members) != 0 {
		t.Fatalf("other bridge's members = %v, want none", other.Members)
	}

	// The next start: Reconcile of the saved state succeeds.
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile after the bridge delete: %v", err)
	}
	if vrfs, _ := m2.RecordedMembers(); !slices.Equal(vrfs["red-c269"], []string{"dm-c269"}) {
		t.Fatalf("saved VRF members = %v, want [dm-c269]", vrfs["red-c269"])
	}
}

// A bridge already deleted outside Vinbero is dropped from the members as
// well.
func TestDeleteBridgeAlreadyGoneDropsItFromVrfMembers(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateBridge("br-g269", 270, nil, "evi-g269"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateVrf("red-g269", 270, []string{"br-g269"}, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	delLink(t, "br-g269")
	if err := m.DeleteBridge("br-g269"); err != nil {
		t.Fatalf("DeleteBridge: %v", err)
	}
	if vrfs, _ := m.RecordedMembers(); len(vrfs["red-g269"]) != 0 {
		t.Fatalf("VRF members = %v, want none", vrfs["red-g269"])
	}
}

// A bridge whose name another kind of device took drops the name from the
// members as well: the next start would move that device into the VRF.
func TestDeleteBridgeNameTakenDropsItFromVrfMembers(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateBridge("br-t269", 272, nil, "evi-t269"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateVrf("red-t269", 272, []string{"br-t269"}, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	delLink(t, "br-t269")
	addDummy(t, "br-t269")
	if err := m.DeleteBridge("br-t269"); err != nil {
		t.Fatalf("DeleteBridge: %v", err)
	}
	if _, err := netlink.LinkByName("br-t269"); err != nil {
		t.Fatalf("the other device was deleted: %v", err)
	}
	if vrfs, _ := m.RecordedMembers(); len(vrfs["red-t269"]) != 0 {
		t.Fatalf("VRF members = %v, want none", vrfs["red-t269"])
	}
}

// An interface deleted and made again under its name between the listings
// around the bridge delete is not counted as gone with it.
func TestLinksGoneWithKeepsANameMadeAgain(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	old := addDummy(t, "dm-again")
	gone := addDummy(t, "dm-gone")
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-again"}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatal(err)
	}
	brLink, err := netlink.LinkByName("br-again")
	if err != nil {
		t.Fatal(err)
	}
	before := []netlink.Link{old, gone, brLink}
	for _, name := range []string{"dm-again", "dm-gone", "br-again"} {
		delLink(t, name)
	}
	addDummy(t, "dm-again") // a new ifindex under the old name
	var names []string
	for _, p := range m.linksGoneWith("br-again", brLink, before) {
		names = append(names, p.name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"br-again", "dm-gone"}) {
		t.Fatalf("gone = %v, want [br-again dm-gone]", names)
	}
}

// A bridge whose interfaces cannot be listed before the delete (the kernel
// interrupts every dump) is deleted all the same, and only its name leaves
// the members.
func TestDeleteBridgeListingInterruptedDropsOnlyItsName(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateBridge("br-i269", 273, nil, "evi-i269"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	br, err := netlink.LinkByName("br-i269")
	if err != nil {
		t.Fatal(err)
	}
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "bri269.10", ParentIndex: br.Attrs().Index}, VlanId: 10}
	if err := netlink.LinkAdd(vlan); err != nil {
		t.Fatalf("add vlan: %v", err)
	}
	if _, err := m.CreateVrf("red-i269", 273, []string{"br-i269", "bri269.10"}, nil, false); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	} else if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	listed := 0
	orig := listLinks
	listLinks = func() ([]netlink.Link, error) {
		if listed++; listed == 1 {
			return nil, netlink.ErrDumpInterrupted
		}
		return orig()
	}
	defer func() { listLinks = orig }()

	if err := m.DeleteBridge("br-i269"); err != nil {
		t.Fatalf("DeleteBridge: %v", err)
	}
	if _, err := netlink.LinkByName("br-i269"); err == nil {
		t.Fatal("the bridge is still there")
	}
	if _, ok := m.GetBridgeByName("br-i269"); ok {
		t.Fatal("the bridge record is still there")
	}
	if vrfs, _ := m.RecordedMembers(); !slices.Equal(vrfs["red-i269"], []string{"bri269.10"}) {
		t.Fatalf("VRF members = %v, want [bri269.10]", vrfs["red-i269"])
	}
}
