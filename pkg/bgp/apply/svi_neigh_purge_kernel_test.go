package apply

import (
	"errors"
	"net"
	"net/netip"
	"strings"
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
	purge := NewNetlinkSVINeighPurgeOps()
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

	n, err := PurgeEarlierRunSVINeighbors(purge, []int{br.Attrs().Index})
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

// namespaceNeighOps holds permanent extern_learn neighbours per ifindex and
// counts the lists of the namespace. The first list skips hide, as a
// neighbour dump does that skips an entry when the table changes between
// its messages; with keep set, DelPermanentNeigh leaves the entry.
type namespaceNeighOps struct {
	entries map[int]map[netip.Addr]net.HardwareAddr
	hide    netip.Addr
	keep    bool
	delErr  map[int]error
	lists   int
}

func newNamespaceNeighOps(ifindexes ...int) *namespaceNeighOps {
	f := &namespaceNeighOps{entries: make(map[int]map[netip.Addr]net.HardwareAddr)}
	for _, idx := range ifindexes {
		f.entries[idx] = make(map[netip.Addr]net.HardwareAddr)
	}
	return f
}

func (f *namespaceNeighOps) DelPermanentNeigh(idx int, ip netip.Addr) error {
	if err := f.delErr[idx]; err != nil {
		return err
	}
	if !f.keep {
		delete(f.entries[idx], ip)
	}
	return nil
}

func (f *namespaceNeighOps) ListAllPermanentLearnedNeigh() (map[int]map[netip.Addr]net.HardwareAddr, error) {
	f.lists++
	out := make(map[int]map[netip.Addr]net.HardwareAddr)
	for idx, entries := range f.entries {
		out[idx] = make(map[netip.Addr]net.HardwareAddr)
		for ip, mac := range entries {
			if f.lists == 1 && ip == f.hide {
				continue
			}
			out[idx][ip] = mac
		}
	}
	return out, nil
}

func (f *namespaceNeighOps) left(idx int) int { return len(f.entries[idx]) }

var testNeighMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}

// An entry the first list skipped is found by the next one and removed.
func TestPurgeEarlierRunSVINeighborsListsAgain(t *testing.T) {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	ops := newNamespaceNeighOps(7)
	ops.entries[7][a], ops.entries[7][b] = testNeighMAC, testNeighMAC
	ops.hide = b
	n, err := PurgeEarlierRunSVINeighbors(ops, []int{7})
	if err != nil || n != 2 || ops.left(7) != 0 {
		t.Fatalf("PurgeEarlierRunSVINeighbors = %d, %v, left %v; want 2, nil, none", n, err, ops.entries)
	}
	if ops.lists != 3 {
		t.Errorf("%d lists, want 3: the last finds none", ops.lists)
	}
}

// The number of lists does not depend on the number of bridges: each pass
// lists the namespace once for all of them. The neighbours of a bridge that
// was not named stay, and no bridges means no list.
func TestPurgeEarlierRunSVINeighborsListsOncePerPass(t *testing.T) {
	const bridges, other = 50, 1000
	var named []int
	ops := newNamespaceNeighOps(other)
	ops.entries[other][netip.MustParseAddr("10.1.0.1")] = testNeighMAC
	for i := 1; i <= bridges; i++ {
		named = append(named, i)
		ops.entries[i] = map[netip.Addr]net.HardwareAddr{netip.AddrFrom4([4]byte{10, 0, byte(i), 1}): testNeighMAC}
	}
	ops.hide = netip.AddrFrom4([4]byte{10, 0, 3, 1})
	n, err := PurgeEarlierRunSVINeighbors(ops, named)
	if err != nil || n != bridges {
		t.Fatalf("PurgeEarlierRunSVINeighbors = %d, %v; want %d, nil", n, err, bridges)
	}
	for _, idx := range named {
		if ops.left(idx) != 0 {
			t.Errorf("bridge %d keeps %d neighbours", idx, ops.left(idx))
		}
	}
	if ops.left(other) != 1 {
		t.Error("the neighbour of a bridge that was not named was removed")
	}
	if ops.lists != 3 {
		t.Errorf("%d lists for %d bridges, want 3: one that finds all but one, one that finds that one, one that finds none", ops.lists, bridges)
	}

	empty := newNamespaceNeighOps()
	if n, err := PurgeEarlierRunSVINeighbors(empty, nil); n != 0 || err != nil || empty.lists != 0 {
		t.Errorf("no bridges: %d removed, %v, %d lists; want 0, nil, 0", n, err, empty.lists)
	}
}

// A neighbour that cannot be removed is reported and does not stop the
// others: the entry the first list skipped on another bridge is still
// found and removed, and the failed one is not tried again.
func TestPurgeEarlierRunSVINeighborsDeleteFailure(t *testing.T) {
	const failBr, skipBr = 7, 8
	ops := newNamespaceNeighOps(failBr, skipBr)
	ops.entries[failBr][netip.MustParseAddr("10.0.0.1")] = testNeighMAC
	ops.hide = netip.MustParseAddr("10.0.1.1")
	ops.entries[skipBr][ops.hide] = testNeighMAC
	ops.delErr = map[int]error{failBr: errors.New("operation not permitted")}
	n, err := PurgeEarlierRunSVINeighbors(ops, []int{failBr, skipBr})
	if err == nil || strings.Count(err.Error(), "operation not permitted") != 1 {
		t.Errorf("error %v, want the one failed removal reported once", err)
	}
	if n != 1 || ops.left(skipBr) != 0 || ops.left(failBr) != 1 {
		t.Errorf("removed %d, left %v; want the skipped entry of bridge %d removed", n, ops.entries, skipBr)
	}
	if ops.lists != 3 {
		t.Errorf("%d lists, want 3", ops.lists)
	}
}

// Entries a list still finds after the last pass are reported.
func TestPurgeEarlierRunSVINeighborsReportsWhatStays(t *testing.T) {
	ops := newNamespaceNeighOps(7)
	ops.entries[7][netip.MustParseAddr("10.0.0.1")] = testNeighMAC
	ops.keep = true
	n, err := PurgeEarlierRunSVINeighbors(ops, []int{7})
	if err == nil || n != sviNeighPurgePasses || ops.lists != sviNeighPurgePasses+1 {
		t.Fatalf("PurgeEarlierRunSVINeighbors = %d, %v after %d lists; want %d and an error after %d lists",
			n, err, ops.lists, sviNeighPurgePasses, sviNeighPurgePasses+1)
	}
}
