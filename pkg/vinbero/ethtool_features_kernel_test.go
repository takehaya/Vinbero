package vinbero

import (
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// A veth offers both RX VLAN features, on and changeable: the ethtool
// netlink requests read them and turn them off and on again.
func TestEthtoolFeaturesKernel(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "ft0", "ft1")
	l, err := netlink.LinkByName("ft0")
	if err != nil {
		t.Fatal(err)
	}
	ifindex := l.Attrs().Index
	ns, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	c, err := openEthtoolConn(ns)
	_ = ns.Close()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.close()
	f, err := c.readFeatures(ifindex)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	for _, name := range rxVlanFeatures {
		if !f.active[name] || !f.changeable(name) {
			t.Fatalf("%s: active %v changeable %v, want both on a veth", name, f.active[name], f.changeable(name))
		}
	}
	if f.changeable("tx-lockless") {
		t.Fatalf("tx-lockless is fixed on a veth, read as changeable")
	}
	for _, on := range []bool{false, true} {
		if err := c.setFeatures(ifindex, rxVlanFeatures, on); err != nil {
			t.Fatalf("set %v: %v", on, err)
		}
		f, err := c.readFeatures(ifindex)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		for _, name := range rxVlanFeatures {
			if f.active[name] != on {
				t.Fatalf("after setting %v, %s is %v", on, name, f.active[name])
			}
		}
		if !f.active["tx-checksum-ip-generic"] {
			t.Fatalf("a feature not named in the request changed: %v", f.active)
		}
	}
}
