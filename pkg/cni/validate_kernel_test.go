package cni

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A pod cannot join two L2 networks with the same subnet: the second ADD
// would succeed and its traffic leave through the first interface.
func TestConfigurePodL2RefusesARoutedSubnet(t *testing.T) {
	podNS := withHostAndPodNetns(t)
	k := kernelNetops{}
	add := func(ifName, addr string) error {
		t.Helper()
		host, tmp := vethNames("two-nets", ifName)
		if _, err := k.CreateVeth(podNS, ifName, host, tmp, 1422); err != nil {
			t.Fatalf("CreateVeth %s: %v", ifName, err)
		}
		return k.ConfigurePodL2(PodL2Config{Netns: podNS, IfName: ifName, Address: netip.MustParsePrefix(addr)})
	}
	if err := add("net1", "10.200.1.5/16"); err != nil {
		t.Fatalf("first network: %v", err)
	}
	if err := add("net2", "10.200.2.5/16"); err == nil || !strings.Contains(err.Error(), "10.200.0.0/16 through net1") {
		t.Errorf("second network with the same subnet = %v", err)
	}
	pod, closeNS, err := openNetns(podNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNS()
	l, err := pod.LinkByName("net2")
	if err != nil {
		t.Fatal(err)
	}
	if addrs, err := pod.AddrList(l, unix.AF_INET); err != nil || len(addrs) != 0 {
		t.Errorf("refused interface has addresses %v, %v", addrs, err)
	}
	// A fallback route that gives way to the connected one is no conflict.
	if err := pod.RouteAdd(&netlink.Route{Dst: mustCIDR("10.201.0.0/16"), Type: unix.RTN_BLACKHOLE, Priority: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := add("net4", "10.201.1.5/16"); err != nil {
		t.Errorf("network with a blackhole fallback: %v", err)
	}
	// One with metric 0 stays first.
	if err := pod.RouteAdd(&netlink.Route{Dst: mustCIDR("10.202.0.0/16"), Type: unix.RTN_BLACKHOLE}); err != nil {
		t.Fatal(err)
	}
	if err := add("net5", "10.202.1.5/16"); err == nil || !strings.Contains(err.Error(), "metric 0 that drops 10.202.0.0/16") {
		t.Errorf("network behind a blackhole with metric 0 = %v", err)
	}
	// Another subnet, one inside the first included, is fine.
	if err := add("net3", "10.200.7.5/24"); err != nil {
		t.Errorf("network with another prefix: %v", err)
	}
}

// vinberod reports a VRF from its records. When the device is gone, or a
// device made outside Vinbero has its name, ADD says so instead of wiring
// the pod into it.
func TestEnslaveHostNamesAVRFChangedOutsideVinbero(t *testing.T) {
	podNS := withHostAndPodNetns(t)
	k := kernelNetops{}
	host, tmp := vethNames("c1", "net1")
	if _, err := k.CreateVeth(podNS, "net1", host, tmp, 1436); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		if err := k.EnslaveHost(host, "tenant-a", 100); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("EnslaveHost = %v, want an error with %q", err, want)
		}
		l, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatal(err)
		}
		if l.Attrs().MasterIndex != 0 {
			t.Error("the veth was enslaved")
		}
	}
	check("its device is gone")
	dev := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 200}
	if err := netlink.LinkAdd(dev); err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	check("is on table 200, not 100")
	if err := netlink.LinkDel(dev); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}}); err != nil {
		t.Fatal(err)
	}
	check("is a bridge")
}

func TestCheckVRFAndHasPorts(t *testing.T) {
	podNS := withHostAndPodNetns(t)
	k := kernelNetops{}
	add := func() uint32 {
		t.Helper()
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
			t.Skipf("no VRF support: %v", err)
		}
		l, err := netlink.LinkByName("tenant-a")
		if err != nil {
			t.Fatal(err)
		}
		return uint32(l.Attrs().Index)
	}
	old := add()
	for _, ifindex := range []uint32{0, old} {
		if err := k.CheckVRF("tenant-a", 100, ifindex); err != nil {
			t.Errorf("CheckVRF with ifindex %d: %v", ifindex, err)
		}
	}
	if err := k.CheckVRF("tenant-a", 200, old); err == nil {
		t.Error("CheckVRF passed a VRF on another table")
	}
	if used, err := k.HasPorts("tenant-a"); err != nil || used {
		t.Errorf("HasPorts of an empty VRF = %v, %v", used, err)
	}
	host, tmp := vethNames("c1", "net1")
	if _, err := k.CreateVeth(podNS, "net1", host, tmp, 1436); err != nil {
		t.Fatal(err)
	}
	if err := k.EnslaveHost(host, "tenant-a", 100); err != nil {
		t.Fatal(err)
	}
	if used, err := k.HasPorts("tenant-a"); err != nil || !used {
		t.Errorf("HasPorts with a port = %v, %v", used, err)
	}
	l, err := netlink.LinkByName("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	add()
	if err := k.CheckVRF("tenant-a", 100, old); err == nil || !strings.Contains(err.Error(), "made again outside Vinbero") {
		t.Errorf("CheckVRF of a device made again = %v", err)
	}
}
