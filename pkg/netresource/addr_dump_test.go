package netresource

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// countAddrDumps counts the address dumps of the test: of every link
// (host), and of each link alone (perLink, by ifindex).
func countAddrDumps(t *testing.T) (host func() int, perLink func() map[int]int) {
	t.Helper()
	var mu sync.Mutex
	hosts, links := 0, map[int]int{}
	old := addrDump
	addrDump = func(ifindex, family int) ([]netlink.Addr, error) {
		mu.Lock()
		if ifindex == 0 {
			hosts++
		} else {
			links[ifindex]++
		}
		mu.Unlock()
		return old(ifindex, family)
	}
	t.Cleanup(func() { addrDump = old })
	return func() int {
			mu.Lock()
			defer mu.Unlock()
			return hosts
		}, func() map[int]int {
			mu.Lock()
			defer mu.Unlock()
			out := make(map[int]int, len(links))
			for k, v := range links {
				out[k] = v
			}
			return out
		}
}

// A start lists the addresses of the namespace once, however many IRBs it
// puts back on their bridges, also when it moves every bridge into its VRF
// again (after a reboot): the read-back after a move lists that bridge
// alone. An attach lists no other link's addresses. So the work per IRB
// does not grow with the IRB count or with the addresses on the host.
func TestIRB_StartListsTheAddressesOnce(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	m, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateVrf("tenant-a", 100, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	const irbs = 4
	for i := range irbs + 1 {
		br := fmt.Sprintf("br%d", 100+i)
		if _, err := m.CreateBridge(br, uint16(100+i), nil, "evi-"+br); err != nil {
			t.Fatal(err)
		}
		if i == irbs {
			break // attached below
		}
		if err := m.ConfigureIRB(br, "tenant-a", fmt.Sprintf("02:00:00:00:01:%02x", i),
			fmt.Sprintf("10.10.%d.1/24", i), fmt.Sprintf("2001:db8:%x::1/64", i+1), "evi-"+br, "asymmetric", false); err != nil {
			t.Fatal(err)
		}
	}
	stubMACAssignType(t, netAddrSet)
	// As after a reboot: the bridges are out of their VRF, each with an
	// IPv6 address of the operator's, which the move must keep.
	for i := range irbs {
		br, _ := netlink.LinkByName(fmt.Sprintf("br%d", 100+i))
		if err := netlink.LinkSetNoMaster(br); err != nil {
			t.Fatal(err)
		}
		a, _ := netlink.ParseAddr(fmt.Sprintf("2001:db8:ff:%x::1/64", i+1))
		a.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(br, a); err != nil {
			t.Fatal(err)
		}
	}

	host, perLink := countAddrDumps(t)
	m2, err := restart(t, statePath)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got := host(); got != 1 {
		t.Errorf("the start dumped the addresses of every link %d times for %d IRBs, want once", got, irbs)
	}
	vrf, _ := netlink.LinkByName("tenant-a")
	for i := range irbs {
		name := fmt.Sprintf("br%d", 100+i)
		br, _ := netlink.LinkByName(name)
		if n := perLink()[br.Attrs().Index]; n != 1 {
			t.Errorf("the start listed the addresses of %s alone %d times, want once (the read-back after the move)", name, n)
		}
		if br.Attrs().MasterIndex != vrf.Attrs().Index {
			t.Errorf("%s is not in tenant-a after the start", name)
		}
		got := linkAddrs(t, name, netlink.FAMILY_ALL)
		for _, want := range []string{fmt.Sprintf("10.10.%d.1/24", i), fmt.Sprintf("2001:db8:%x::1/64", i+1), fmt.Sprintf("2001:db8:ff:%x::1/64", i+1)} {
			if !hasAddr(got, want) {
				t.Errorf("%s after the start: %v, want %s", name, got, want)
			}
		}
	}

	newBr, _ := netlink.LinkByName(fmt.Sprintf("br%d", 100+irbs))
	beforeAttach := perLink()
	if err := m2.ConfigureIRB(newBr.Attrs().Name, "tenant-a", "02:00:00:00:01:ff",
		"10.10.99.1/24", "2001:db8:99::1/64", "evi-new", "asymmetric", false); err != nil {
		t.Fatalf("ConfigureIRB: %v", err)
	}
	if got := host(); got != 1 {
		t.Errorf("an attach dumped the addresses of every link (%d dumps after the start's one)", got-1)
	}
	for idx, n := range perLink() {
		if idx != newBr.Attrs().Index && n != beforeAttach[idx] {
			t.Errorf("the attach of %s listed the addresses of ifindex %d", newBr.Attrs().Name, idx)
		}
	}
}

// The dump of one link's addresses reads them as netlink.AddrList does:
// prefix, peer, flags, scope, lifetimes and label, and no other link's.
func TestDumpLinkAddrsMatchesAddrList(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	var links []netlink.Link
	for _, name := range []string{"d0", "d1"} {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			t.Fatal(err)
		}
		l, _ := netlink.LinkByName(name)
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		links = append(links, l)
	}
	adds := []struct {
		link int
		cidr string
		edit func(*netlink.Addr)
	}{
		{0, "192.0.2.1/24", func(a *netlink.Addr) { a.Label = "d0:x" }},
		{0, "192.0.2.9/32", func(a *netlink.Addr) { a.Peer, _ = netlink.ParseIPNet("198.51.100.1/32") }},
		{0, "2001:db8:1::1/64", func(a *netlink.Addr) { a.Flags = 0x2; /* NODAD */ a.ValidLft, a.PreferedLft = 3000, 2000 }},
		{0, "2001:db8:2::1/128", func(a *netlink.Addr) { a.Peer, _ = netlink.ParseIPNet("2001:db8:2::2/128") }},
		{1, "203.0.113.1/24", nil},
		{1, "2001:db8:9::1/64", nil},
	}
	for _, x := range adds {
		a, err := netlink.ParseAddr(x.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if x.edit != nil {
			x.edit(a)
		}
		if err := netlink.AddrAdd(links[x.link], a); err != nil {
			t.Fatalf("add %s: %v", x.cidr, err)
		}
	}
	const forever = 0xffffffff
	key := func(list []netlink.Addr) []string {
		var out []string
		for _, a := range list {
			// The finite lifetimes run down between the two reads.
			lft := func(v int) string {
				switch {
				case v == forever:
					return "forever"
				case v > 2900 && v <= 3000:
					return "3000"
				case v > 1900 && v <= 2000:
					return "2000"
				}
				return fmt.Sprint(v)
			}
			// DAD may end between the two reads, so TENTATIVE is not compared.
			out = append(out, fmt.Sprintf("%s peer=%v flags=%#x scope=%d label=%q bcast=%v lft=%s/%s",
				a.IPNet, a.Peer, a.Flags&^unix.IFA_F_TENTATIVE, a.Scope, a.Label, a.Broadcast, lft(a.ValidLft), lft(a.PreferedLft)))
		}
		slices.Sort(out)
		return out
	}
	// The kernel answers with the named link's addresses alone: the dump
	// does not grow with the other links'.
	sock, err := strictRouteSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		msgs, err := linkAddrMsgs(sock, links[0].Attrs().Index, fam)
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) == 0 {
			t.Errorf("family %d: no address of d0 in the reply", fam)
		}
		for _, b := range msgs {
			if idx := int(nl.DeserializeIfAddrmsg(b).Index); idx != links[0].Attrs().Index {
				t.Errorf("family %d: the reply for d0 has an address of ifindex %d", fam, idx)
			}
		}
	}
	for _, fam := range []int{netlink.FAMILY_ALL, netlink.FAMILY_V4, netlink.FAMILY_V6} {
		for _, l := range links {
			want, err := netlink.AddrList(l, fam)
			if err != nil {
				t.Fatal(err)
			}
			got, err := dumpLinkAddrs(l.Attrs().Index, fam)
			if err != nil {
				t.Fatalf("dumpLinkAddrs %s: %v", l.Attrs().Name, err)
			}
			if g, w := key(got), key(want); !slices.Equal(g, w) {
				t.Errorf("%s family %d:\n got %q\nwant %q", l.Attrs().Name, fam, g, w)
			}
		}
	}
}
