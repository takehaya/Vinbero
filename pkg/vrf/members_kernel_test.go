package vrf

import (
	"os"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// inScratchNetns runs fn in a new network namespace on a locked thread.
func inScratchNetns(t *testing.T, fn func()) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (netns, VRF, dummy and VLAN devices)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := netns.Set(orig); err != nil {
			t.Errorf("return to the original netns: %v", err)
		}
		ns.Close()
	}()
	fn()
}

// Against the kernel: the read of one VRF's ports holds that device's
// ports and the parent of its VLAN port, which is not itself a port, and
// nothing else; each as a read of every link reports it.
func TestSnapshotMembersKernel(t *testing.T) {
	inScratchNetns(t, func() {
		add := func(l netlink.Link) netlink.Link {
			t.Helper()
			if err := netlink.LinkAdd(l); err != nil {
				t.Fatalf("add %s: %v", l.Attrs().Name, err)
			}
			got, err := netlink.LinkByName(l.Attrs().Name)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		enslave := func(l, master netlink.Link) {
			t.Helper()
			if err := netlink.LinkSetMaster(l, master); err != nil {
				t.Fatalf("enslave %s: %v", l.Attrs().Name, err)
			}
		}
		vrfK := add(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-k"}, Table: 4242})
		vrfX := add(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-x"}, Table: 4243})
		p1 := add(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "p1"}})
		up := add(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "up"}})
		vlan := add(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "up.7", ParentIndex: up.Attrs().Index}, VlanId: 7})
		x1 := add(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "x1"}})
		add(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "free"}})
		enslave(p1, vrfK)
		enslave(vlan, vrfK)
		enslave(x1, vrfX)

		dev := uint32(vrfK.Attrs().Index)
		ports, err := dumpPorts(dev)
		if err != nil {
			t.Fatal(err)
		}
		var listed []string
		for _, l := range ports {
			listed = append(listed, l.Attrs().Name)
		}
		slices.Sort(listed)
		t.Logf("the kernel listed %v for the ports of vrf-k", listed)

		got, err := SnapshotMembers(dev)
		if err != nil {
			t.Fatal(err)
		}
		all, err := SnapshotLinks()
		if err != nil {
			t.Fatal(err)
		}
		want := Links{}
		for _, i := range []int{p1.Attrs().Index, vlan.Attrs().Index, up.Attrs().Index} {
			want[uint32(i)] = all[uint32(i)]
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SnapshotMembers(vrf-k) = %v, want %v", got, want)
		}
	})
}

// Against the kernel: a read of every link carries a VRF device's altnames,
// through which vinberod may have adopted it.
func TestSnapshotLinksAltNamesKernel(t *testing.T) {
	inScratchNetns(t, func() {
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf0"}, Table: 4244}); err != nil {
			t.Fatal(err)
		}
		dev, err := netlink.LinkByName("vrf0")
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkAddAltName(dev, "tenant-production"); err != nil {
			t.Skipf("the kernel takes no altname: %v", err)
		}
		all, err := SnapshotLinks()
		if err != nil {
			t.Fatal(err)
		}
		got := all[uint32(dev.Attrs().Index)]
		if !got.IsVrf || got.VrfTable != 4244 || !slices.Contains(got.AltNames, "tenant-production") {
			t.Errorf("vrf0 = %+v, want a VRF on table 4244 with altname tenant-production", got)
		}
	})
}
