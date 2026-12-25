package apply

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The start removes the neighbours an earlier run's applier wrote on the
// bridges it is given, and only those: a permanent entry without
// extern_learn (an operator's), a noarp extern_learn entry (what FRR writes
// for a remote host) and the entries of another bridge stay.
func TestPurgeEarlierRunSVINeighborsKernel(t *testing.T) {
	port := inTestNetns(t)
	br := addTestBridge(t, "br0")
	if err := netlink.LinkSetMaster(port, br); err != nil {
		t.Fatal(err)
	}
	other := addTestBridge(t, "br1")
	ops := NewNetlinkIRBNeighOps()
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x10}
	ours := []string{"10.0.0.1", "2001:db8::1"}
	for _, ip := range ours {
		if err := ops.SetPermanentNeigh(br.Attrs().Index, netip.MustParseAddr(ip), mac); err != nil {
			t.Fatalf("set %s: %v", ip, err)
		}
	}
	if err := ops.SetPermanentNeigh(other.Attrs().Index, netip.MustParseAddr("10.0.0.1"), mac); err != nil {
		t.Fatal(err)
	}
	addTestNeigh(t, br, "10.0.0.2", netlink.NUD_PERMANENT, 0)
	addTestNeigh(t, br, "10.0.0.3", netlink.NUD_NOARP, netlink.NTF_EXT_LEARNED)

	n, err := PurgeEarlierRunSVINeighbors(ops, []int{br.Attrs().Index})
	if err != nil || n != len(ours) {
		t.Fatalf("PurgeEarlierRunSVINeighbors = %d, %v; want %d, nil", n, err, len(ours))
	}
	got := neighIPs(t, br)
	for _, ip := range ours {
		if got[ip] {
			t.Errorf("%s: the earlier run's neighbour is still on br0", ip)
		}
	}
	for _, ip := range []string{"10.0.0.2", "10.0.0.3"} {
		if !got[ip] {
			t.Errorf("%s: a neighbour vinberod did not write was removed from br0", ip)
		}
	}
	if !neighIPs(t, other)["10.0.0.1"] {
		t.Error("the neighbour of a bridge that was not named was removed")
	}
}

func addTestBridge(t *testing.T, name string) netlink.Link {
	t.Helper()
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(br); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func addTestNeigh(t *testing.T, link netlink.Link, ip string, state, flags int) {
	t.Helper()
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		Family:       unix.AF_INET,
		State:        state,
		Flags:        flags,
		IP:           net.ParseIP(ip),
		HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x20},
	}); err != nil {
		t.Fatalf("add neighbour %s: %v", ip, err)
	}
}

func neighIPs(t *testing.T, link netlink.Link) map[string]bool {
	t.Helper()
	neighs, err := netlink.NeighList(link.Attrs().Index, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]bool)
	for _, n := range neighs {
		if len(n.HardwareAddr) == 6 {
			out[n.IP.String()] = true
		}
	}
	return out
}
