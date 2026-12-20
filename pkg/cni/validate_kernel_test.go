package cni

import (
	"net/netip"
	"strings"
	"testing"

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
	if addrs, _ := pod.AddrList(l, unix.AF_INET); len(addrs) != 0 {
		t.Errorf("refused interface has addresses %v", addrs)
	}
	// Another subnet, one inside the first included, is fine.
	if err := add("net3", "10.200.7.5/24"); err != nil {
		t.Errorf("network with another prefix: %v", err)
	}
}
