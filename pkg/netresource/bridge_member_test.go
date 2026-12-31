package netresource

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

func addDummy(t *testing.T, name string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("dummy add %s: %v", name, err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", name, err)
	}
	return l
}

func masterOf(t *testing.T, name string) int {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", name, err)
	}
	return l.Attrs().MasterIndex
}

// A managed bridge that was removed and made again outside Vinbero has
// another ifindex, which the bridge's FDB watcher did not follow: a MAC
// learned on the new device would not be advertised. Adding a port there
// must be refused with ErrBridgeRecreated, and the port left alone, until
// the bridge is attached again.
func TestBridgeMember_RefusesARecreatedBridge(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "mem-r0")
	old, err := m.CreateBridge("br-r", 602, nil, "evi-r")
	if err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	br, err := netlink.LinkByName("br-r")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(br); err != nil {
		t.Fatal(err)
	}
	// Take the freed ifindex so the new device gets another one.
	addDummy(t, "filler-r0")
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-r"}}); err != nil {
		t.Fatal(err)
	}
	newBr, err := netlink.LinkByName("br-r")
	if err != nil {
		t.Fatal(err)
	}
	if uint32(newBr.Attrs().Index) == old {
		t.Skipf("the kernel gave the new bridge the old ifindex %d", old)
	}
	if err := m.AddBridgeMember("br-r", "mem-r0"); !errors.Is(err, ErrBridgeRecreated) {
		t.Fatalf("AddBridgeMember on a recreated bridge: %v, want ErrBridgeRecreated", err)
	}
	if got := masterOf(t, "mem-r0"); got != 0 {
		t.Errorf("mem-r0 has master %d, want none", got)
	}
	if got, _ := m.GetBridgeByName("br-r"); len(got.RuntimeMembers) != 0 {
		t.Errorf("runtime members = %v, want none", got.RuntimeMembers)
	}
}

// AddBridgeMember enslaves and records a runtime member, idempotently, and
// refuses to steal a port enslaved elsewhere; RemoveBridgeMember releases it
// and forgets both kinds of member.
func TestBridgeMember_AddRemove(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "mem-a0")
	addDummy(t, "mem-b0")
	addDummy(t, "mem-c0")
	ifindex, err := m.CreateBridge("br-mem", 600, []string{"mem-a0"}, "evi-mem")
	if err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if _, err := m.CreateBridge("br-other", 601, []string{"mem-c0"}, "evi-other"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}

	for range 2 {
		if err := m.AddBridgeMember("br-mem", "mem-b0"); err != nil {
			t.Fatalf("AddBridgeMember: %v", err)
		}
	}
	if masterOf(t, "mem-b0") != int(ifindex) {
		t.Error("mem-b0 not enslaved")
	}
	got, _ := m.GetBridgeByName("br-mem")
	if !slices.Equal(got.Members, []string{"mem-a0"}) || !slices.Equal(got.RuntimeMembers, []string{"mem-b0"}) {
		t.Errorf("state = members %v runtime %v", got.Members, got.RuntimeMembers)
	}
	// A declared member is not duplicated as a runtime member.
	if err := m.AddBridgeMember("br-mem", "mem-a0"); err != nil {
		t.Errorf("AddBridgeMember of a declared member: %v", err)
	}
	if got, _ := m.GetBridgeByName("br-mem"); len(got.RuntimeMembers) != 1 {
		t.Errorf("runtime members = %v", got.RuntimeMembers)
	}
	if err := m.AddBridgeMember("br-mem", "mem-c0"); err == nil {
		t.Error("a port of another bridge must be refused, not moved")
	}
	if err := m.AddBridgeMember("br-mem", "ghost0"); err == nil {
		t.Error("a missing port: want error")
	}
	if err := m.AddBridgeMember("br-nope", "mem-b0"); err == nil {
		t.Error("an unmanaged bridge: want error")
	}

	for _, member := range []string{"mem-a0", "mem-b0"} {
		if err := m.RemoveBridgeMember("br-mem", member); err != nil {
			t.Fatalf("RemoveBridgeMember(%s): %v", member, err)
		}
		if masterOf(t, member) != 0 {
			t.Errorf("%s still enslaved", member)
		}
	}
	got, _ = m.GetBridgeByName("br-mem")
	if len(got.Members) != 0 || len(got.RuntimeMembers) != 0 {
		t.Errorf("state after remove = members %v runtime %v", got.Members, got.RuntimeMembers)
	}
	// Not a member (and enslaved elsewhere): succeeds without touching it.
	if err := m.RemoveBridgeMember("br-mem", "mem-c0"); err != nil {
		t.Errorf("RemoveBridgeMember of a non-member: %v", err)
	}
	if masterOf(t, "mem-c0") == 0 {
		t.Error("removing a non-member released another bridge's port")
	}
	if err := m.RemoveBridgeMember("br-mem", "ghost0"); err != nil {
		t.Errorf("RemoveBridgeMember of a missing port: %v", err)
	}
}

// A port that goes between RemoveBridgeMember's lookup and its release (a
// pod's veth, removed by the kernel a moment after the pod's namespace) is
// gone: the removal succeeds and forgets the member.
func TestBridgeMember_RemoveGoneAfterLookup(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "mem-g0")
	if _, err := m.CreateBridge("br-gone", 602, nil, "evi-gone"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := m.AddBridgeMember("br-gone", "mem-g0"); err != nil {
		t.Fatalf("AddBridgeMember: %v", err)
	}
	m.memberByName = func(name string) (netlink.Link, error) {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return l, err
		}
		if err := netlink.LinkDel(l); err != nil {
			t.Fatalf("delete %s after the lookup: %v", name, err)
		}
		return l, nil
	}
	if err := m.RemoveBridgeMember("br-gone", "mem-g0"); err != nil {
		t.Fatalf("RemoveBridgeMember with the port gone after the lookup: %v", err)
	}
	if got, _ := m.GetBridgeByName("br-gone"); len(got.Members) != 0 || len(got.RuntimeMembers) != 0 {
		t.Errorf("state after remove = members %v runtime %v", got.Members, got.RuntimeMembers)
	}
}

// A member add whose state write failed is written by the retry, even though
// the member is already recorded in memory.
func TestBridgeMember_RetryAfterPersistFailure(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "mem-p0")
	if _, err := m.CreateBridge("br-p", 800, nil, ""); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	// The rename cannot win while the state path is a directory.
	if err := os.Remove(m.statePath); err != nil {
		t.Fatalf("remove state: %v", err)
	}
	if err := os.Mkdir(m.statePath, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := m.AddBridgeMember("br-p", "mem-p0"); !errors.Is(err, ErrPersist) {
		t.Fatalf("AddBridgeMember with a failing persist = %v, want ErrPersist", err)
	}
	if err := os.Remove(m.statePath); err != nil {
		t.Fatalf("rmdir: %v", err)
	}
	if err := m.AddBridgeMember("br-p", "mem-p0"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got, _ := m2.GetBridgeByName("br-p"); !slices.Equal(got.RuntimeMembers, []string{"mem-p0"}) {
		t.Errorf("persisted runtime members = %v", got.RuntimeMembers)
	}
}

// Reconcile re-enslaves runtime members, drops the ones that vanished or
// whose name another bridge now holds instead of failing the boot, and
// persists the pruned list.
func TestReconcile_RuntimeMembers(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "rt-keep0")
	gone := addDummy(t, "rt-gone0")
	taken := addDummy(t, "rt-taken0")
	if _, err := m.CreateBridge("br-rt", 700, nil, ""); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	for _, member := range []string{"rt-keep0", "rt-gone0", "rt-taken0"} {
		if err := m.AddBridgeMember("br-rt", member); err != nil {
			t.Fatalf("AddBridgeMember(%s): %v", member, err)
		}
	}
	// Simulate a reboot: the bridge and one workload veth are gone, the other
	// port lost its master.
	br, err := netlink.LinkByName("br-rt")
	if err != nil {
		t.Fatalf("LinkByName: %v", err)
	}
	if err := netlink.LinkDel(br); err != nil {
		t.Fatalf("LinkDel bridge: %v", err)
	}
	if err := netlink.LinkDel(gone); err != nil {
		t.Fatalf("LinkDel member: %v", err)
	}
	other := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-other"}}
	if err := netlink.LinkAdd(other); err != nil {
		t.Fatalf("LinkAdd br-other: %v", err)
	}
	if err := netlink.LinkSetMaster(taken, other); err != nil {
		t.Fatalf("enslave rt-taken0 elsewhere: %v", err)
	}

	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile must not fail on a vanished runtime member: %v", err)
	}
	m2.StartComplete()
	got, _ := m2.GetBridgeByName("br-rt")
	if !slices.Equal(got.RuntimeMembers, []string{"rt-keep0"}) {
		t.Errorf("runtime members = %v, want [rt-keep0]", got.RuntimeMembers)
	}
	if masterOf(t, "rt-keep0") != int(got.Ifindex) {
		t.Error("rt-keep0 not re-enslaved to the recreated bridge")
	}
	m3, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got, _ := m3.GetBridgeByName("br-rt"); !slices.Equal(got.RuntimeMembers, []string{"rt-keep0"}) {
		t.Errorf("persisted runtime members = %v", got.RuntimeMembers)
	}
}

// EnslavedRuntimeMembers lists the runtime members that are still ports of
// the bridge, so a detach is refused only while a workload's port is on it.
// A bridge device that is gone has no ports: removing a member then only
// forgets it.
func TestBridgeMember_EnslavedRuntimeMembers(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addDummy(t, "mem-d0")
	addDummy(t, "mem-r0")
	addDummy(t, "mem-r1")
	if _, err := m.CreateBridge("br-rt", 603, []string{"mem-d0"}, "evi-rt"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if got, err := m.EnslavedRuntimeMembers("br-rt"); err != nil || len(got) != 0 {
		t.Fatalf("EnslavedRuntimeMembers with only a declared member = %v, %v", got, err)
	}
	for _, member := range []string{"mem-r0", "mem-r1"} {
		if err := m.AddBridgeMember("br-rt", member); err != nil {
			t.Fatalf("AddBridgeMember(%s): %v", member, err)
		}
	}
	if got, err := m.EnslavedRuntimeMembers("br-rt"); err != nil || !slices.Equal(got, []string{"mem-r0", "mem-r1"}) {
		t.Fatalf("EnslavedRuntimeMembers = %v, %v; want [mem-r0 mem-r1]", got, err)
	}
	r1, _ := netlink.LinkByName("mem-r1")
	if err := netlink.LinkDel(r1); err != nil {
		t.Fatal(err)
	}
	if got, err := m.EnslavedRuntimeMembers("br-rt"); err != nil || !slices.Equal(got, []string{"mem-r0"}) {
		t.Fatalf("EnslavedRuntimeMembers with mem-r1 gone = %v, %v; want [mem-r0]", got, err)
	}
	if got, err := m.EnslavedRuntimeMembers("br-unmanaged"); err != nil || len(got) != 0 {
		t.Errorf("EnslavedRuntimeMembers of an unmanaged bridge = %v, %v", got, err)
	}

	br, _ := netlink.LinkByName("br-rt")
	if err := netlink.LinkDel(br); err != nil {
		t.Fatal(err)
	}
	if got, err := m.EnslavedRuntimeMembers("br-rt"); err != nil || len(got) != 0 {
		t.Errorf("EnslavedRuntimeMembers with the bridge gone = %v, %v", got, err)
	}
	if err := m.RemoveBridgeMember("br-rt", "mem-r0"); err != nil {
		t.Fatalf("RemoveBridgeMember with the bridge gone: %v", err)
	}
	if got, _ := m.GetBridgeByName("br-rt"); slices.Contains(got.RuntimeMembers, "mem-r0") {
		t.Errorf("runtime members after the remove = %v", got.RuntimeMembers)
	}
	// A detach that deleted the bridge but could not save that leaves the
	// VRF naming a bridge that is not managed any more.
	if err := m.DeleteBridge("br-rt"); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveBridgeMember("br-rt", "mem-r0"); err != nil {
		t.Errorf("RemoveBridgeMember of a bridge neither managed nor there: %v", err)
	}
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-rt"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveBridgeMember("br-rt", "mem-r0"); err == nil {
		t.Error("RemoveBridgeMember of a bridge that is there but not managed succeeded")
	}
	// A link of another type that took the name is no bridge: its ports are
	// not the bridge's.
	br, _ = netlink.LinkByName("br-rt")
	if err := netlink.LinkDel(br); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateBridge("br-rt", 603, nil, "evi-rt"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddBridgeMember("br-rt", "mem-r0"); err != nil {
		t.Fatal(err)
	}
	br, _ = netlink.LinkByName("br-rt")
	if err := netlink.LinkDel(br); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "br-rt"}, Table: 603}); err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	taker, _ := netlink.LinkByName("br-rt")
	port, _ := netlink.LinkByName("mem-r0")
	if err := netlink.LinkSetMaster(port, taker); err != nil {
		t.Fatal(err)
	}
	if got, err := m.EnslavedRuntimeMembers("br-rt"); err != nil || len(got) != 0 {
		t.Errorf("EnslavedRuntimeMembers with a VRF of the bridge's name = %v, %v", got, err)
	}
	if err := m.RemoveBridgeMember("br-rt", "mem-r0"); err != nil {
		t.Errorf("RemoveBridgeMember with a VRF of the bridge's name: %v", err)
	}
	if masterOf(t, "mem-r0") != taker.Attrs().Index {
		t.Error("RemoveBridgeMember took the port out of the VRF")
	}
	if err := m.AddBridgeMember("br-rt", "mem-d0"); err == nil || masterOf(t, "mem-d0") != 0 {
		t.Errorf("AddBridgeMember with a VRF of the bridge's name = %v", err)
	}
}
