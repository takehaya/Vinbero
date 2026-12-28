package netlinkwatch

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// localSink is a fake of the local prefix maps that records what the
// watcher writes, as "vrf prefix".
type localSink struct {
	onPut  func()
	mu     sync.Mutex
	set    map[string]struct{}
	puts   map[string]int
	clears map[string]int
}

func newLocalSink() *localSink {
	return &localSink{set: map[string]struct{}{}, puts: map[string]int{}, clears: map[string]int{}}
}

func (s *localSink) PutLocalPrefix(vrf uint32, prefix netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onPut != nil {
		s.onPut()
	}
	key := fmt.Sprintf("%d %s", vrf, prefix)
	s.set[key] = struct{}{}
	s.puts[key]++
	return nil
}

func (s *localSink) DeleteLocalPrefix(vrf uint32, prefix netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := fmt.Sprintf("%d %s", vrf, prefix)
	delete(s.set, key)
	s.clears[key]++
	return nil
}

func (s *localSink) LocalPrefixCapacity() int { return 1 << 20 }

func (s *localSink) has(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.set[key]
	return ok
}

func (s *localSink) dump() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.set))
	for k := range s.set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// waitLocal waits until each of want is declared (present) or not.
func waitLocal(t *testing.T, s *localSink, present bool, want ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		missing := ""
		for _, k := range want {
			if s.has(k) != present {
				missing = k
				break
			}
		}
		if missing == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%q declared = %v after 5s, want %v; declared: %v", missing, !present, present, s.dump())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func addDummy(t *testing.T, name string, master netlink.Link) netlink.Link {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	if master != nil {
		attrs.MasterIndex = master.Attrs().Index
	}
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	return l
}

func addVRF(t *testing.T, name string, table uint32) netlink.Link {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: attrs, Table: table}); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	return l
}

func addAddr(t *testing.T, l netlink.Link, cidr string) *netlink.Addr {
	t.Helper()
	a, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatal(err)
	}
	a.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(l, a); err != nil {
		t.Fatalf("add %s to %s: %v", cidr, l.Attrs().Name, err)
	}
	return a
}

// The watcher writes the connected prefixes and own addresses of the
// global VRF's tables and of each VRF table it follows: those present at the
// start, those added later, those of a table followed after its routes
// were added; and it withdraws what is removed and what an unfollowed
// table held. Other routes are not declared.
func TestLocalPrefixWatcherFollowsTables(t *testing.T) {
	inTestNetns(t)
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	d0 := addDummy(t, "lpw0", nil)
	addAddr(t, d0, "10.77.0.1/24")
	addAddr(t, d0, "2001:db8:77::1/64")

	sink := newLocalSink()
	// The first map write comes after the table dumps, before the worker
	// drains the subscription. Only a queued event can supply this address.
	sink.onPut = sync.OnceFunc(func() { addAddr(t, d0, "2001:db8:77::2/64") })
	w, stop, err := StartLocalPrefixWatcher(context.Background(), zap.NewNop(), sink,
		map[uint32][]uint32{unix.RT_TABLE_MAIN: {0}, unix.RT_TABLE_LOCAL: {0}})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	// Present at the start: written before the start returns.
	for _, k := range []string{"0 10.77.0.0/24", "0 10.77.0.1/32", "0 10.77.0.255/32",
		"0 2001:db8:77::/64", "0 127.0.0.1/32"} {
		if !sink.has(k) {
			t.Fatalf("%q not written by the start; written: %v", k, sink.dump())
		}
	}
	// Even with NODAD, the kernel can install the local /128 after
	// AddrAdd returns. The first address may arrive by either path.
	waitLocal(t, sink, true, "0 2001:db8:77::1/128", "0 2001:db8:77::2/128")
	if n := w.listings.Load(); n != 1 {
		t.Fatalf("%d listings of every table at the start, want 1", n)
	}
	// Link-local and multicast destinations are the data plane's already.
	for _, k := range sink.dump() {
		for _, bad := range []string{" fe80:", " ff", " 224.", " 255.255.255.255"} {
			if strings.Contains(k, bad) {
				t.Fatalf("%q is declared", k)
			}
		}
	}

	// Added later.
	a78 := addAddr(t, d0, "10.78.0.1/24")
	waitLocal(t, sink, true, "0 10.78.0.0/24", "0 10.78.0.1/32")

	// Other kernel routes are not: a static route to a CE, a route with a
	// gateway.
	_, ce, _ := net.ParseCIDR("10.200.0.0/24")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: d0.Attrs().Index, Dst: ce, Protocol: unix.RTPROT_STATIC, Scope: netlink.SCOPE_LINK}); err != nil {
		t.Fatal(err)
	}
	_, via, _ := net.ParseCIDR("10.201.0.0/24")
	if err := netlink.RouteAdd(&netlink.Route{Dst: via, Gw: net.ParseIP("10.77.0.2"), Protocol: unix.RTPROT_KERNEL}); err != nil {
		t.Fatal(err)
	}

	// A VRF followed before its port gets an address.
	v5 := addVRF(t, "lpwvrf5", 1005)
	w.Track(1005, 5)
	d1 := addDummy(t, "lpw1", v5)
	addAddr(t, d1, "10.99.0.1/24")
	waitLocal(t, sink, true, "5 10.99.0.0/24", "5 10.99.0.1/32", "5 10.99.0.255/32")

	// A VRF followed after its port got an address (the address event came
	// before the VRF was known).
	v6 := addVRF(t, "lpwvrf6", 1006)
	d2 := addDummy(t, "lpw2", v6)
	addAddr(t, d2, "10.98.0.1/24")
	addAddr(t, d2, "2001:db8:98::1/64")
	time.Sleep(100 * time.Millisecond)
	if sink.has("6 10.98.0.0/24") {
		t.Fatal("a table not followed is declared")
	}
	w.Track(1006, 6)
	waitLocal(t, sink, true, "6 10.98.0.0/24", "6 10.98.0.1/32", "6 2001:db8:98::/64", "6 2001:db8:98::1/128")

	// A second VRF can use the same kernel table. Both receive changes.
	w.Track(1006, 7)
	waitLocal(t, sink, true, "7 10.98.0.1/32", "6 10.98.0.1/32")
	second := addAddr(t, d2, "10.96.0.1/24")
	waitLocal(t, sink, true, "7 10.96.0.0/24", "6 10.96.0.0/24")
	if err := netlink.AddrDel(d2, second); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, false, "7 10.96.0.0/24", "6 10.96.0.0/24")
	w.Untrack(1006, 7)
	waitLocal(t, sink, false, "7 10.98.0.1/32")
	waitLocal(t, sink, true, "6 10.98.0.1/32")

	// Removed.
	if err := netlink.AddrDel(d0, a78); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, false, "0 10.78.0.0/24", "0 10.78.0.1/32")

	// A table no longer followed (its VRF deleted at run time).
	w.Untrack(1006, 7) // another VRF's: nothing changes
	time.Sleep(50 * time.Millisecond)
	if !sink.has("6 10.98.0.0/24") {
		t.Fatal("untracked for another VRF")
	}
	w.Untrack(1006, 6)
	waitLocal(t, sink, false, "6 10.98.0.0/24", "6 10.98.0.1/32", "6 2001:db8:98::/64", "6 2001:db8:98::1/128")
	if err := netlink.LinkDel(v6); err != nil {
		t.Fatal(err)
	}

	// A port of a followed VRF deleted: its routes go and are withdrawn.
	if err := netlink.LinkDel(d1); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, false, "5 10.99.0.0/24", "5 10.99.0.1/32", "5 10.99.0.255/32")
	// Without listing every table again.
	if n := w.listings.Load(); n != 1 {
		t.Fatalf("%d listings of every table after the device was deleted, want 1", n)
	}

	time.Sleep(100 * time.Millisecond)
	for _, k := range sink.dump() {
		switch k {
		case "0 10.200.0.0/24", "0 10.201.0.0/24":
			t.Fatalf("%q is declared", k)
		}
	}
	// What stays is the global VRF's own.
	waitLocal(t, sink, true, "0 10.77.0.0/24", "0 10.77.0.1/32", "0 2001:db8:77::1/128")

	// The VRF device of a followed table deleted, the table still followed
	// (vinberod stops following it when the VRF goes): the port leaves the
	// VRF, and the routes the kernel removed with the table are withdrawn.
	v8 := addVRF(t, "lpwvrf8", 1008)
	w.Track(1008, 8)
	d8 := addDummy(t, "lpw8", v8)
	addAddr(t, d8, "10.88.0.1/24")
	waitLocal(t, sink, true, "8 10.88.0.0/24", "8 10.88.0.1/32", "8 10.88.0.255/32")
	if err := netlink.LinkDel(v8); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, false, "8 10.88.0.0/24", "8 10.88.0.1/32", "8 10.88.0.255/32")
	waitLocal(t, sink, true, "0 10.88.0.0/24", "0 10.88.0.1/32")

	// A connected route replaced by one through a gateway: the kernel sends
	// the new route only.
	d3 := addDummy(t, "lpw3", nil)
	addAddr(t, d3, "10.66.0.1/24")
	d4 := addDummy(t, "lpw4", nil)
	addAddr(t, d4, "10.67.0.1/24")
	waitLocal(t, sink, true, "0 10.66.0.0/24", "0 10.66.0.1/32")
	_, sub66, _ := net.ParseCIDR("10.66.0.0/24")
	if err := netlink.RouteReplace(&netlink.Route{Dst: sub66, Gw: net.ParseIP("10.67.0.2"), LinkIndex: d4.Attrs().Index, Protocol: unix.RTPROT_STATIC}); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, false, "0 10.66.0.0/24")
	waitLocal(t, sink, true, "0 10.66.0.1/32")
	// And back.
	if err := netlink.RouteReplace(&netlink.Route{Dst: sub66, LinkIndex: d3.Attrs().Index, Protocol: unix.RTPROT_KERNEL, Scope: netlink.SCOPE_LINK, Src: net.ParseIP("10.66.0.1")}); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, true, "0 10.66.0.0/24")
	// A connected route replaced by another connected one stays local
	// throughout: no withdrawal in between.
	sink.mu.Lock()
	cleared := sink.clears["0 10.66.0.0/24"]
	sink.mu.Unlock()
	if err := netlink.RouteReplace(&netlink.Route{Dst: sub66, LinkIndex: d3.Attrs().Index, Protocol: unix.RTPROT_KERNEL, Scope: netlink.SCOPE_LINK}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	sink.mu.Lock()
	again := sink.clears["0 10.66.0.0/24"]
	sink.mu.Unlock()
	if again != cleared || !sink.has("0 10.66.0.0/24") {
		t.Fatalf("a replace by a connected route withdrew the prefix (%d withdrawals, %d before)", again, cleared)
	}

	// A device set down: the kernel removes its IPv4 connected and
	// broadcast routes without a notification (the local route of the
	// address stays: it is still the node's), and adds them again when it
	// comes up.
	if err := netlink.LinkSetDown(d0); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, false, "0 10.77.0.0/24", "0 10.77.0.255/32")
	waitLocal(t, sink, true, "0 10.77.0.1/32")
	if err := netlink.LinkSetUp(d0); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, true, "0 10.77.0.0/24", "0 10.77.0.1/32", "0 10.77.0.255/32")

	// None of it needed a listing of every table, and nothing was written
	// twice while it stayed local.
	if n := w.listings.Load(); n != 1 {
		t.Fatalf("%d listings of every table, want the start's alone", n)
	}
	sink.mu.Lock()
	lo127 := sink.puts["0 127.0.0.1/32"]
	sink.mu.Unlock()
	if lo127 != 1 {
		t.Fatalf("127.0.0.1/32 written %d times, want 1", lo127)
	}
}

func silentLocalSetup(t *testing.T) (*localSink, netlink.Link, *netlink.Addr) {
	inTestNetns(t)
	d := addDummy(t, "lpsilent", nil)
	addr := addAddr(t, d, "10.81.0.1/24")
	d2 := addDummy(t, "lpsrc", nil)
	addAddr(t, d2, "10.82.0.1/24")
	sink := newLocalSink()
	_, stop, err := StartLocalPrefixWatcher(context.Background(), zap.NewNop(), sink, map[uint32][]uint32{unix.RT_TABLE_MAIN: {0}, unix.RT_TABLE_LOCAL: {0}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return sink, d, addr
}

func TestLocalPrefixSilentNexthop(t *testing.T) {
	sink, _, _ := silentLocalSetup(t)
	ip(t, "nexthop", "add", "id", "77", "dev", "lpsilent")
	ip(t, "route", "add", "10.83.0.0/24", "nhid", "77", "proto", "kernel")
	waitLocal(t, sink, true, "0 10.83.0.0/24")
	ip(t, "nexthop", "del", "id", "77")
	waitLocal(t, sink, false, "0 10.83.0.0/24")
}

func TestLocalPrefixSilentAlias(t *testing.T) {
	sink, _, _ := silentLocalSetup(t)
	ip(t, "route", "add", "10.84.0.0/24", "via", "10.81.0.2", "proto", "static")
	ip(t, "route", "append", "10.84.0.0/24", "dev", "lpsilent", "proto", "kernel", "scope", "link")
	waitLocal(t, sink, true, "0 10.84.0.0/24")
	ip(t, "route", "replace", "10.84.0.0/24", "via", "10.81.0.3", "proto", "static")
	ip(t, "route", "del", "10.84.0.0/24", "via", "10.81.0.3")
	ip(t, "route", "add", "10.85.0.0/24", "dev", "lpsilent", "proto", "kernel", "scope", "link")
	waitLocal(t, sink, true, "0 10.85.0.0/24")
	waitLocal(t, sink, true, "0 10.84.0.0/24")
}

func TestLocalPrefixSilentAddress(t *testing.T) {
	sink, d, addr := silentLocalSetup(t)
	ip(t, "route", "add", "10.86.0.0/24", "dev", "lpsilent", "proto", "kernel", "scope", "link")
	ip(t, "route", "add", "10.87.0.0/24", "dev", "lpsrc", "proto", "kernel", "scope", "link", "src", "10.81.0.1")
	waitLocal(t, sink, true, "0 10.86.0.0/24", "0 10.87.0.0/24")
	if err := netlink.AddrDel(d, addr); err != nil {
		t.Fatal(err)
	}
	waitLocal(t, sink, false, "0 10.86.0.0/24", "0 10.87.0.0/24")
}

// Carrier loss removes routes through nexthop objects but leaves the
// address and connected subnet in place on the administratively up link.
func TestLocalPrefixCarrierLoss(t *testing.T) {
	sink, _, _ := silentLocalSetup(t)
	ip(t, "nexthop", "add", "id", "79", "dev", "lpsilent")
	ip(t, "route", "add", "10.83.0.0/24", "nhid", "79", "proto", "kernel")
	waitLocal(t, sink, true, "0 10.83.0.0/24")
	ip(t, "link", "set", "lpsilent", "carrier", "off")
	waitLocal(t, sink, false, "0 10.83.0.0/24")
	waitLocal(t, sink, true, "0 10.81.0.0/24", "0 10.81.0.1/32")
}

func TestLocalPrefixPreferredSourceAliases(t *testing.T) {
	sink, _, _ := silentLocalSetup(t)
	ip(t, "route", "add", "10.84.0.0/24", "dev", "lpsilent", "proto", "kernel", "scope", "link")
	ip(t, "route", "append", "10.84.0.0/24", "dev", "lpsilent", "proto", "kernel", "scope", "link", "src", "10.81.0.1")
	waitLocal(t, sink, true, "0 10.84.0.0/24")
	ip(t, "route", "del", "10.84.0.0/24", "dev", "lpsilent", "src", "10.81.0.1")
	ip(t, "route", "add", "10.85.0.0/24", "dev", "lpsilent", "proto", "kernel", "scope", "link")
	waitLocal(t, sink, true, "0 10.85.0.0/24")
	waitLocal(t, sink, true, "0 10.84.0.0/24")
	ip(t, "route", "del", "10.84.0.0/24", "dev", "lpsilent")
	waitLocal(t, sink, false, "0 10.84.0.0/24")
}
