package netresource

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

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

// A start reads each IRB bridge's addresses right before that bridge's move,
// in one strict-check dump of that bridge alone: an address someone else adds
// to a later IRB bridge while an earlier bridge is being reconciled stays
// through its move into the L3 VRF, and no full-namespace dump runs.
func TestIRB_StartKeepsAddressAddedBeforeBridgeTurn(t *testing.T) {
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

	// While br100 is being reconciled, someone else adds a global IPv6
	// address to br103 before br103's turn.
	const lateCIDR = "2001:db8:ee:4::1/64"
	addedLate := false
	oldMAC := macAssignType
	macAssignType = func(name string, ifindex int) (int, error) {
		if name == "br100" && !addedLate {
			addedLate = true
			brLast, err := netlink.LinkByName("br103")
			if err != nil {
				t.Errorf("lookup br103: %v", err)
			} else {
				late, _ := netlink.ParseAddr(lateCIDR)
				late.Flags = unix.IFA_F_NODAD
				if err := netlink.AddrAdd(brLast, late); err != nil {
					t.Errorf("add late address to br103: %v", err)
				}
			}
		}
		return netAddrSet, nil
	}
	t.Cleanup(func() { macAssignType = oldMAC })

	host, perLink := countAddrDumps(t)
	m2, err := restart(t, statePath)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !addedLate {
		t.Fatal("the hook on br100 did not run")
	}
	if got := host(); got != 0 {
		t.Errorf("the start dumped the addresses of every link %d times, want 0", got)
	}
	vrf, _ := netlink.LinkByName("tenant-a")
	for i := range irbs {
		name := fmt.Sprintf("br%d", 100+i)
		br, _ := netlink.LinkByName(name)
		// 1 strict-check dump before the move + 1 IPv6 read-back after the move.
		if n := perLink()[br.Attrs().Index]; n != 2 {
			t.Errorf("the start listed the addresses of %s alone %d times, want 2 (before and after the move)", name, n)
		}
		if br.Attrs().MasterIndex != vrf.Attrs().Index {
			t.Errorf("%s is not in tenant-a after the start", name)
		}
		got := linkAddrs(t, name, netlink.FAMILY_ALL)
		wants := []string{
			fmt.Sprintf("10.10.%d.1/24", i),
			fmt.Sprintf("2001:db8:%x::1/64", i+1),
			fmt.Sprintf("2001:db8:ff:%x::1/64", i+1),
		}
		if name == "br103" {
			wants = append(wants, lateCIDR)
		}
		for _, want := range wants {
			if !hasAddr(got, want) {
				t.Errorf("%s after the start: %v, want %s", name, got, want)
			}
		}
	}

	// A warm restart (bridges already in tenant-a) lists each bridge once.
	beforeWarm := perLink()
	if _, err := restart(t, statePath); err != nil {
		t.Fatalf("warm Reconcile: %v", err)
	}
	for i := range irbs {
		name := fmt.Sprintf("br%d", 100+i)
		br, _ := netlink.LinkByName(name)
		if n := perLink()[br.Attrs().Index] - beforeWarm[br.Attrs().Index]; n != 1 {
			t.Errorf("warm start listed %s %d times, want 1", name, n)
		}
	}

	newBr, _ := netlink.LinkByName(fmt.Sprintf("br%d", 100+irbs))
	beforeAttach := perLink()
	if err := m2.ConfigureIRB(newBr.Attrs().Name, "tenant-a", "02:00:00:00:01:ff",
		"10.10.99.1/24", "2001:db8:99::1/64", "evi-new", "asymmetric", false); err != nil {
		t.Fatalf("ConfigureIRB: %v", err)
	}
	if got := host(); got != 0 {
		t.Errorf("an attach dumped the addresses of every link (%d dumps)", got)
	}
	for idx, n := range perLink() {
		if idx != newBr.Attrs().Index && n != beforeAttach[idx] {
			t.Errorf("the attach of %s listed the addresses of ifindex %d", newBr.Attrs().Name, idx)
		}
	}
}

// Per-bridge address listing cost in a test namespace does not grow with the
// number of addresses on other interfaces of the host: the kernel sends only
// the asked bridge's addresses in one strict-check dump.
func TestIRB_BridgeAddrCostDoesNotGrowWithHostAddresses(t *testing.T) {
	_, statePath := irbTestSetup(t)
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}

	countReplyMsgs := func() int {
		sock, err := strictRouteSocket()
		if err != nil {
			t.Fatal(err)
		}
		defer sock.Close()
		msgs, err := linkAddrMsgs(sock, br.Attrs().Index, netlink.FAMILY_ALL)
		if err != nil {
			t.Fatal(err)
		}
		return len(msgs)
	}
	measureList := func() time.Duration {
		const runs = 25
		samples := make([]time.Duration, runs)
		for i := range runs {
			t0 := time.Now()
			if _, err := listLinkAddrs(br, netlink.FAMILY_ALL); err != nil {
				t.Fatal(err)
			}
			samples[i] = time.Since(t0)
		}
		slices.Sort(samples)
		return samples[runs/2]
	}

	msgsFew := countReplyMsgs()
	durFew := measureList()
	durStartFew := func() time.Duration {
		t0 := time.Now()
		if _, err := restart(t, statePath); err != nil {
			t.Fatal(err)
		}
		return time.Since(t0)
	}()

	// Add 1,000 addresses (500 IPv4 + 500 IPv6) across 10 other interfaces.
	for d := range 10 {
		name := fmt.Sprintf("host%d", d)
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			t.Fatal(err)
		}
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		for j := range 50 {
			v4, _ := netlink.ParseAddr(fmt.Sprintf("10.200.%d.%d/32", d, j+1))
			if err := netlink.AddrAdd(l, v4); err != nil {
				t.Fatal(err)
			}
			v6, _ := netlink.ParseAddr(fmt.Sprintf("2001:db8:cafe:%x::%x/128", d+1, j+1))
			v6.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(l, v6); err != nil {
				t.Fatal(err)
			}
		}
	}

	msgsMany := countReplyMsgs()
	durMany := measureList()
	durStartMany := func() time.Duration {
		t0 := time.Now()
		if _, err := restart(t, statePath); err != nil {
			t.Fatal(err)
		}
		return time.Since(t0)
	}()

	t.Logf("br100 strict-check FAMILY_ALL dump: few_addrs=(%d msgs, median %s, reconcile %s) many_addrs_1000=(%d msgs, median %s, reconcile %s)",
		msgsFew, durFew, durStartFew, msgsMany, durMany, durStartMany)
	if msgsMany != msgsFew {
		t.Fatalf("reply message count for br100 grew from %d to %d after adding 1,000 host addresses", msgsFew, msgsMany)
	}
}

// The dump of one link's addresses reads them as netlink.AddrList does:
// prefix, peer, flags, scope, lifetimes and label, and no other link's, in
// one strict-check dump for FAMILY_ALL too.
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
	// The kernel answers with the named link's addresses alone, in one dump
	// for FAMILY_ALL as well as per family: the dump does not grow with the
	// other links'.
	sock, err := strictRouteSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	for _, fam := range []int{netlink.FAMILY_ALL, netlink.FAMILY_V4, netlink.FAMILY_V6} {
		msgs, err := linkAddrMsgs(sock, links[0].Attrs().Index, fam)
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) == 0 {
			t.Errorf("family %d: no address of d0 in the reply", fam)
		}
		seenFams := map[int]bool{}
		for _, b := range msgs {
			hdr := nl.DeserializeIfAddrmsg(b)
			seenFams[int(hdr.Family)] = true
			if idx := int(hdr.Index); idx != links[0].Attrs().Index {
				t.Errorf("family %d: the reply for d0 has an address of ifindex %d", fam, idx)
			}
		}
		if fam == netlink.FAMILY_ALL && (!seenFams[netlink.FAMILY_V4] || !seenFams[netlink.FAMILY_V6]) {
			t.Errorf("FAMILY_ALL one-dump reply families = %v, want both IPv4 and IPv6", seenFams)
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
