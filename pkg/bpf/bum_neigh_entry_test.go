package bpf

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

// neighEntry reads the entry of one address on one device: the entry of
// the same address on another device is not it, and an address without an
// entry reads as none. KeepNeighResolved reads it per flood next hop instead
// of listing the device's neighbours for each.
func TestNeighEntryReadsOneEntry(t *testing.T) {
	var links [2]netlink.Link
	for i, name := range []string{"bumne-a", "bumne-b"} {
		d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(d); err != nil {
			t.Skipf("cannot create a dummy device: %v", err)
		}
		t.Cleanup(func() { _ = netlink.LinkDel(d) })
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		links[i] = l
	}
	v4, v6 := net.ParseIP("192.0.2.7"), net.ParseIP("fd00:be::7")
	macs := []net.HardwareAddr{{0x02, 0, 0, 0, 0, 0x0a}, {0x02, 0, 0, 0, 0, 0x0b}}
	for i, l := range links {
		for _, ip := range []net.IP{v4, v6} {
			if err := netlink.NeighAdd(&netlink.Neigh{
				LinkIndex: l.Attrs().Index, Family: ipFamily(ip), IP: ip,
				HardwareAddr: macs[i], State: netlink.NUD_PERMANENT,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, l := range links {
		for _, ip := range []net.IP{v4, v6} {
			n, err := neighEntry(uint32(l.Attrs().Index), ip)
			if err != nil || n == nil {
				t.Fatalf("%s on %s: %+v, %v", ip, l.Attrs().Name, n, err)
			}
			if !n.IP.Equal(ip) || n.LinkIndex != l.Attrs().Index || n.HardwareAddr.String() != macs[i].String() || n.State&netlink.NUD_PERMANENT == 0 {
				t.Errorf("%s on %s: read %+v", ip, l.Attrs().Name, n)
			}
		}
	}
	for _, ip := range []net.IP{net.ParseIP("192.0.2.8"), net.ParseIP("fd00:be::8")} {
		if n, err := neighEntry(uint32(links[0].Attrs().Index), ip); n != nil || err != nil {
			t.Errorf("%s without an entry: %+v, %v; want none", ip, n, err)
		}
	}
}
