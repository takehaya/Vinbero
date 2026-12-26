package netresource

import (
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A port the VRF device enslaves, and releases when it is deleted, keeps
// its configured global IPv6 addresses with their flags and lifetimes. The
// VRF driver takes the port down and up, which removes every IPv6 address
// with keep_addr_on_down at 0.
func TestVrfMemberKeepsItsIPv6Addresses(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ce0"}}); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName("ce0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	add := func(cidr string, flags, preferred, valid int) {
		t.Helper()
		a, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatal(err)
		}
		a.Flags, a.PreferedLft, a.ValidLft = flags, preferred, valid
		if err := netlink.AddrAdd(link, a); err != nil {
			t.Fatalf("add %s: %v", cidr, err)
		}
	}
	const forever = 0xffffffff
	add("192.0.2.1/24", 0, 0, 0)
	add("2001:db8:1::1/64", unix.IFA_F_NODAD|unix.IFA_F_NOPREFIXROUTE, 0, 0)
	add("2001:db8:2::1/48", unix.IFA_F_NODAD, 0, forever) // deprecated, never expires
	get := func(cidr string) *netlink.Addr {
		t.Helper()
		list, err := netlink.AddrList(link, netlink.FAMILY_ALL)
		if err != nil {
			t.Fatal(err)
		}
		for i := range list {
			if list[i].IPNet.String() == cidr {
				return &list[i]
			}
		}
		return nil
	}
	check := func(when string) {
		t.Helper()
		if get("192.0.2.1/24") == nil {
			t.Fatalf("%s: the IPv4 address is gone", when)
		}
		a := get("2001:db8:1::1/64")
		if a == nil {
			t.Fatalf("%s: 2001:db8:1::1/64 is gone", when)
		}
		if want := unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE | unix.IFA_F_PERMANENT; a.Flags&want != want {
			t.Fatalf("%s: 2001:db8:1::1/64 flags %#x, want %#x set", when, a.Flags, want)
		}
		b := get("2001:db8:2::1/48")
		if b == nil {
			t.Fatalf("%s: 2001:db8:2::1/48 is gone", when)
		}
		if b.PreferedLft != 0 || b.Flags&unix.IFA_F_DEPRECATED == 0 || b.Flags&unix.IFA_F_PERMANENT == 0 {
			t.Fatalf("%s: 2001:db8:2::1/48 preferred %d flags %#x, want deprecated and permanent", when, b.PreferedLft, b.Flags)
		}
	}
	check("before")
	if _, err := m.CreateVrf("vrfaddr0", 100, []string{"ce0"}, nil, false); err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if l, _ := netlink.LinkByName("ce0"); l.Attrs().MasterIndex == 0 {
		t.Fatal("ce0 is not enslaved")
	}
	check("after the enslave")
	if err := m.DeleteVrf("vrfaddr0"); err != nil {
		t.Fatalf("DeleteVrf: %v", err)
	}
	check("after the VRF delete")
}

// Addresses from router advertisements, temporary and link-local ones are
// left to the kernel, which makes them again.
func TestConfiguredIPv6AddrsLeavesKernelMadeOnes(t *testing.T) {
	mk := func(cidr string, scope, flags int) netlink.Addr {
		a, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatal(err)
		}
		a.Scope, a.Flags = scope, flags
		return *a
	}
	in := []netlink.Addr{
		mk("2001:db8::1/64", unix.RT_SCOPE_UNIVERSE, unix.IFA_F_PERMANENT|unix.IFA_F_NODAD|unix.IFA_F_TENTATIVE),
		mk("2001:db8::2/64", unix.RT_SCOPE_UNIVERSE, unix.IFA_F_MANAGETEMPADDR), // SLAAC
		mk("2001:db8::3/64", unix.RT_SCOPE_UNIVERSE, unix.IFA_F_TEMPORARY),
		mk("fe80::1/64", unix.RT_SCOPE_LINK, unix.IFA_F_PERMANENT),
	}
	out := configuredIPv6Addrs(in)
	if len(out) != 1 || out[0].IPNet.String() != "2001:db8::1/64" || out[0].Flags != unix.IFA_F_NODAD {
		t.Fatalf("configuredIPv6Addrs = %+v, want only 2001:db8::1/64 with NODAD", out)
	}
}

// A member port that the rollback of a failed VRF create gives back to no
// master keeps its configured IPv6 address: the second member, itself a
// VRF device, is refused by the kernel after the first one moved.
func TestVrfMemberKeepsItsIPv6AddressesOnARollback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ce0"}}); err != nil {
		t.Fatal(err)
	}
	ce0, err := netlink.LinkByName("ce0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(ce0); err != nil {
		t.Fatal(err)
	}
	a, _ := netlink.ParseAddr("2001:db8:1::1/64")
	a.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(ce0, a); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "ce1"}, Table: 300}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateVrf("vrfx", 100, []string{"ce0", "ce1"}, nil, false); err == nil {
		t.Fatal("CreateVrf succeeded with a VRF device as a member")
	}
	ce0, _ = netlink.LinkByName("ce0")
	if ce0.Attrs().MasterIndex != 0 {
		t.Fatalf("ce0 has master %d after the rollback, want none", ce0.Attrs().MasterIndex)
	}
	if got := linkAddrs(t, "ce0", netlink.FAMILY_V6); !hasAddr(got, "2001:db8:1::1/64") {
		t.Fatalf("ce0 after the rollback: %v, want 2001:db8:1::1/64", got)
	}
}
