package netlinkwatch

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// kernelWatch starts a watcher of table 100 (redistribute static and
// connected) in the test's network namespace with one dummy port up, and
// returns the port and the sink once the prunes its subscriptions start with
// are over, so a removal the test sees comes from the events it causes. The
// second prunes come after 100 ms, and none on a timer. Its passes do not
// wait for each other (listingGate), so marker orders them as it says.
func kernelWatch(t *testing.T, name string) (netlink.Link, *lockedSink) {
	t.Helper()
	inTestNetns(t)
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("LinkAdd: %v", err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatalf("LinkSetUp: %v", err)
	}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay, w.pruneEvery, w.listSpacing = 100*time.Millisecond, 0, 0
	w.linkList = netlink.LinkList // in the test's namespace
	pruned := make(chan struct{}, 64)
	w.onPruneDone = func() {
		select {
		case pruned <- struct{}{}:
		default:
		}
	}
	opened := make(chan struct{}, 3)
	w.linkSubscribe = signalOpen(w.linkSubscribe, opened)
	w.addrSubscribe = signalOpen(w.addrSubscribe, opened)
	w.nexthopSubscribe = signalOpen(w.nexthopSubscribe, opened)
	if err := w.RegisterTable(100, []string{"static", "connected"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Stop)
	<-w.Listed()
	// Each of the three subscriptions starts a prune and its second one once
	// it is open.
	for range 3 {
		select {
		case <-opened:
		case <-time.After(5 * time.Second):
			t.Fatal("the link, address and nexthop subscriptions did not all open")
		}
	}
	for n := 0; ; {
		select {
		case <-pruned:
			n++
			continue
		case <-time.After(500 * time.Millisecond):
		}
		if n == 0 {
			t.Fatal("the subscriptions started no prune")
		}
		break
	}
	return l, sink
}

// signalOpen wraps subscribe to send on opened each time it opens a
// subscription.
func signalOpen[U, O any](subscribe func(chan<- U, <-chan struct{}, O) error, opened chan<- struct{}) func(chan<- U, <-chan struct{}, O) error {
	return func(ch chan<- U, done <-chan struct{}, o O) error {
		err := subscribe(ch, done, o)
		if err == nil {
			select {
			case opened <- struct{}{}:
			default:
			}
		}
		return err
	}
}

func staticRoute(t *testing.T, cidr string, oif, metric int) *netlink.Route {
	t.Helper()
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	return &netlink.Route{Table: 100, Dst: dst, LinkIndex: oif, Priority: metric, Protocol: unix.RTPROT_STATIC}
}

func mustRouteAdd(t *testing.T, r *netlink.Route) {
	t.Helper()
	if err := netlink.RouteAdd(r); err != nil {
		t.Fatalf("RouteAdd %v: %v", r, err)
	}
}

func waitCall(t *testing.T, sink *lockedSink, cidr string, added bool) {
	t.Helper()
	want := sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: added}
	eventually(t, want.prefix.String(), func() bool { return slices.Contains(sink.get(), want) })
}

// marker adds two routes of its own, one after the other has been
// delivered, and waits until the watcher delivered the second. The watcher
// handles the events queued behind a removal before it reads the table for
// it, so the first can reach the sink before that read; the second was not
// queued yet then, so whatever the watcher did for the events before the
// first has reached the sink once the second has.
func marker(t *testing.T, sink *lockedSink, oif int, first, second string) {
	t.Helper()
	for _, cidr := range []string{first, second} {
		mustRouteAdd(t, staticRoute(t, cidr, oif, 0))
		waitCall(t, sink, cidr, true)
	}
}

// assertNotRemoved checks that cidr has not been removed, after the second
// prune of kernelWatch had time to run.
func assertNotRemoved(t *testing.T, sink *lockedSink, cidr string) {
	t.Helper()
	time.Sleep(400 * time.Millisecond)
	notRemovedYet(t, sink, cidr)
}

// notRemovedYet checks that none of cidrs has been removed so far, so that a
// removal the test waits for next comes from what it does next.
func notRemovedYet(t *testing.T, sink *lockedSink, cidrs ...string) {
	t.Helper()
	for _, cidr := range cidrs {
		gone := sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: false}
		if slices.Contains(sink.get(), gone) {
			t.Fatalf("%s delivered as removed while the table still holds a route for it: %v", cidr, sink.get())
		}
	}
}

// Deleting one of two routes of a prefix leaves it advertised; deleting the
// last one removes it. The kernel keeps forwarding on the route that is left.
func TestRouteWatcherRemovesAPrefixWithItsLastRoute_Kernel(t *testing.T) {
	l, sink := kernelWatch(t, "rtlast0")
	oif := l.Attrs().Index
	low, high := staticRoute(t, "10.20.0.0/24", oif, 100), staticRoute(t, "10.20.0.0/24", oif, 200)
	mustRouteAdd(t, low)
	mustRouteAdd(t, high)
	waitCall(t, sink, "10.20.0.0/24", true)

	if err := netlink.RouteDel(low); err != nil {
		t.Fatalf("RouteDel: %v", err)
	}
	marker(t, sink, oif, "10.29.0.1/32", "10.29.0.2/32")
	assertNotRemoved(t, sink, "10.20.0.0/24")

	if err := netlink.RouteDel(high); err != nil {
		t.Fatalf("RouteDel: %v", err)
	}
	waitCall(t, sink, "10.20.0.0/24", false)
}

// Removing one next hop of an IPv6 multipath route sends RTM_DELROUTE for
// that next hop only; the prefix stays.
func TestRouteWatcherKeepsAMultipathPrefixWhenALegGoes_Kernel(t *testing.T) {
	l, sink := kernelWatch(t, "rtmp0")
	ip(t, "link", "add", "rtmp1", "type", "dummy")
	ip(t, "link", "set", "rtmp1", "up")
	ip(t, "-6", "route", "add", "2001:db8:20::/64", "table", "100", "proto", "static",
		"nexthop", "via", "fe80::1", "dev", "rtmp0", "nexthop", "via", "fe80::2", "dev", "rtmp1")
	waitCall(t, sink, "2001:db8:20::/64", true)

	ip(t, "-6", "route", "del", "2001:db8:20::/64", "table", "100", "proto", "static", "via", "fe80::2", "dev", "rtmp1")
	marker(t, sink, l.Attrs().Index, "10.29.0.3/32", "10.29.0.4/32")
	assertNotRemoved(t, sink, "2001:db8:20::/64")

	ip(t, "-6", "route", "del", "2001:db8:20::/64", "table", "100", "proto", "static")
	waitCall(t, sink, "2001:db8:20::/64", false)
}

// Setting a port down drops its IPv4 routes without an RTM_DELROUTE; their
// prefixes are removed.
func TestRouteWatcherRemovesTheRoutesOfAPortSetDown_Kernel(t *testing.T) {
	l, sink := kernelWatch(t, "rtdown0")
	if err := netlink.AddrAdd(l, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 21, 0, 1), Mask: net.CIDRMask(24, 32)}}); err != nil {
		t.Fatal(err)
	}
	// The connected route of the address lands in main; give table 100 one.
	mustRouteAdd(t, &netlink.Route{Table: 100, Dst: &net.IPNet{IP: net.IPv4(10, 21, 0, 0).To4(), Mask: net.CIDRMask(24, 32)}, LinkIndex: l.Attrs().Index, Protocol: unix.RTPROT_KERNEL, Scope: netlink.SCOPE_LINK})
	mustRouteAdd(t, staticRoute(t, "10.22.0.0/24", l.Attrs().Index, 0))
	waitCall(t, sink, "10.21.0.0/24", true)
	waitCall(t, sink, "10.22.0.0/24", true)

	notRemovedYet(t, sink, "10.21.0.0/24", "10.22.0.0/24")
	if err := netlink.LinkSetDown(l); err != nil {
		t.Fatalf("LinkSetDown: %v", err)
	}
	waitCall(t, sink, "10.21.0.0/24", false)
	waitCall(t, sink, "10.22.0.0/24", false)
}

// Deleting the last IPv4 address of a port drops the IPv4 routes through it
// without an RTM_DELROUTE.
func TestRouteWatcherRemovesTheRoutesOfAPortThatLostItsAddress_Kernel(t *testing.T) {
	l, sink := kernelWatch(t, "rtaddr0")
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 23, 0, 1), Mask: net.CIDRMask(24, 32)}}
	if err := netlink.AddrAdd(l, addr); err != nil {
		t.Fatal(err)
	}
	gw := staticRoute(t, "10.24.0.0/24", l.Attrs().Index, 0)
	gw.Gw = net.IPv4(10, 23, 0, 2)
	mustRouteAdd(t, gw)
	waitCall(t, sink, "10.24.0.0/24", true)

	notRemovedYet(t, sink, "10.24.0.0/24")
	if err := netlink.AddrDel(l, addr); err != nil {
		t.Fatalf("AddrDel: %v", err)
	}
	waitCall(t, sink, "10.24.0.0/24", false)
}

// Deleting a nexthop object deletes the IPv4 routes that use it without an
// RTM_DELROUTE.
func TestRouteWatcherRemovesTheRoutesOfADeletedNexthop_Kernel(t *testing.T) {
	_, sink := kernelWatch(t, "rtnh0")
	ip(t, "nexthop", "add", "id", "77", "dev", "rtnh0")
	ip(t, "route", "add", "10.25.0.0/24", "nhid", "77", "table", "100", "proto", "static")
	ip(t, "-6", "nexthop", "add", "id", "78", "dev", "rtnh0")
	ip(t, "-6", "route", "add", "2001:db8:25::/64", "nhid", "78", "table", "100", "proto", "static")
	waitCall(t, sink, "10.25.0.0/24", true)
	waitCall(t, sink, "2001:db8:25::/64", true)

	notRemovedYet(t, sink, "10.25.0.0/24", "2001:db8:25::/64")
	ip(t, "nexthop", "del", "id", "77")
	waitCall(t, sink, "10.25.0.0/24", false)
	// Let the second prune of that deletion run first, without removing the
	// IPv6 prefix, so its removal comes from its own deletion.
	assertNotRemoved(t, sink, "2001:db8:25::/64")
	ip(t, "nexthop", "del", "id", "78")
	waitCall(t, sink, "2001:db8:25::/64", false)
}

// A link that loses carrier has its nexthop objects deleted with the routes
// that use them, without an RTM_DELNEXTHOP or an RTM_DELROUTE.
func TestRouteWatcherRemovesTheRoutesOfANexthopWhoseLinkLostCarrier_Kernel(t *testing.T) {
	_, sink := kernelWatch(t, "rtcar0")
	ip(t, "nexthop", "add", "id", "79", "dev", "rtcar0")
	ip(t, "route", "add", "10.26.0.0/24", "nhid", "79", "table", "100", "proto", "static")
	waitCall(t, sink, "10.26.0.0/24", true)

	notRemovedYet(t, sink, "10.26.0.0/24")
	ip(t, "link", "set", "rtcar0", "carrier", "off") // rtcar0 stays up
	waitCall(t, sink, "10.26.0.0/24", false)
}

// A bridge loses carrier with its last forwarding port. Its own routes stay
// advertised, but the kernel deletes the nexthop objects through it with the
// routes that use them, as for any other link.
func TestRouteWatcherRemovesTheRoutesOfANexthopWhoseBridgeLostCarrier_Kernel(t *testing.T) {
	_, sink := kernelWatch(t, "rtbrw0")
	ip(t, "link", "add", "rtbr0", "type", "bridge")
	ip(t, "link", "add", "rtbp0", "type", "dummy")
	ip(t, "link", "set", "rtbp0", "master", "rtbr0")
	ip(t, "link", "set", "rtbp0", "up")
	ip(t, "link", "set", "rtbr0", "up")
	ip(t, "nexthop", "add", "id", "81", "dev", "rtbr0")
	ip(t, "route", "add", "10.33.0.0/24", "nhid", "81", "table", "100", "proto", "static")
	ip(t, "route", "add", "10.34.0.0/24", "dev", "rtbr0", "table", "100", "proto", "static")
	waitCall(t, sink, "10.33.0.0/24", true)
	waitCall(t, sink, "10.34.0.0/24", true)

	notRemovedYet(t, sink, "10.33.0.0/24")
	ip(t, "link", "set", "rtbp0", "carrier", "off") // rtbr0 stays up
	waitCall(t, sink, "10.33.0.0/24", false)
	notRemovedYet(t, sink, "10.34.0.0/24")
}

// ip runs ip(8) in the test's network namespace: the child inherits the
// namespace of the locked thread that starts it.
func ip(t *testing.T, args ...string) {
	t.Helper()
	path, err := exec.LookPath("ip")
	if err != nil {
		t.Skipf("ip(8): %v", err)
	}
	if out, err := exec.Command(path, args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
}

// A port that loses carrier keeps its routes, marked linkdown, without a
// route event: the prefixes whose routes all go through it are withdrawn,
// connected, static and IPv6 alike, a multipath prefix with a leg on another
// port stays, and carrier coming back advertises them again, with a route
// added through the port while it had no carrier.
func TestRouteWatcherWithdrawsThePrefixesOfAPortWithoutCarrier_Kernel(t *testing.T) {
	_, sink := kernelWatch(t, "rtld0")
	ip(t, "link", "add", "rtld1", "type", "dummy")
	ip(t, "link", "set", "rtld1", "up")
	ip(t, "route", "add", "10.30.0.0/24", "dev", "rtld0", "table", "100", "proto", "kernel", "scope", "link")
	ip(t, "route", "add", "10.31.0.0/24", "dev", "rtld0", "table", "100", "proto", "static")
	ip(t, "-6", "route", "add", "2001:db8:31::/64", "dev", "rtld0", "table", "100", "proto", "static")
	ip(t, "route", "add", "10.32.0.0/24", "table", "100", "proto", "static", "nexthop", "dev", "rtld0", "nexthop", "dev", "rtld1")
	withdrawn := []string{"10.30.0.0/24", "10.31.0.0/24", "2001:db8:31::/64"}
	for _, cidr := range append(slices.Clone(withdrawn), "10.32.0.0/24") {
		waitCall(t, sink, cidr, true)
	}

	ip(t, "link", "set", "rtld0", "carrier", "off") // rtld0 stays up
	for _, cidr := range withdrawn {
		waitCall(t, sink, cidr, false)
	}
	ip(t, "route", "add", "10.33.0.0/24", "dev", "rtld0", "table", "100", "proto", "static")
	other, err := netlink.LinkByName("rtld1")
	if err != nil {
		t.Fatal(err)
	}
	marker(t, sink, other.Attrs().Index, "10.39.0.1/32", "10.39.0.2/32")
	assertNotRemoved(t, sink, "10.32.0.0/24")
	if slices.Contains(sink.get(), sinkCall{table: 100, prefix: netip.MustParsePrefix("10.33.0.0/24"), added: true}) {
		t.Fatal("a route through a port without carrier was advertised")
	}

	ip(t, "link", "set", "rtld0", "carrier", "on")
	for _, cidr := range withdrawn {
		want := sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: true}
		eventually(t, cidr+" advertised again", func() bool { return countCalls(sink.get(), want) == 2 })
	}
	waitCall(t, sink, "10.33.0.0/24", true)
}

// A static default route, which the kernel sends without RTA_DST, is
// redistributed from its route event as 0.0.0.0/0 and ::/0.
func TestRouteWatcherRedistributesAStaticDefaultRoute_Kernel(t *testing.T) {
	_, sink := kernelWatch(t, "rtdf0")
	ip(t, "route", "add", "default", "dev", "rtdf0", "table", "100", "proto", "static")
	ip(t, "-6", "route", "add", "default", "dev", "rtdf0", "table", "100", "proto", "static")
	waitCall(t, sink, "0.0.0.0/0", true)
	waitCall(t, sink, "::/0", true)
}
