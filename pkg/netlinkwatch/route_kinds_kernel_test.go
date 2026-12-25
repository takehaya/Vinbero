package netlinkwatch

import (
	"context"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"go.uber.org/zap"
)

// Of the routes the kernel adds to a VRF's table for the addresses of its
// port and device, the subnets and the addresses themselves are
// redistributed, the /32 on the VRF device (which has only a local route)
// included, and the IPv4 broadcast, the IPv6 anycast and multicast routes
// and the IPv6 link-local prefixes are not. A static blackhole is, and so are
// IPv4 link-local prefixes: a connected /30 and a static /32, withdrawn when
// they go. A watcher started after them lists the same routes. A static
// route to the broadcast address is advertised, and removed with it although
// the kernel's broadcast route of the address is left.
func TestRouteWatcherRedistributesTheUnicastRoutesOfAVRF_Kernel(t *testing.T) {
	l, sink := kernelWatch(t, "rtkind0")
	// A forwarding host adds the IPv6 subnet-router anycast routes.
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	ip(t, "link", "add", "rtkvrf", "type", "vrf", "table", "100")
	ip(t, "link", "set", "rtkvrf", "up")
	ip(t, "link", "set", "rtkind0", "master", "rtkvrf")
	ip(t, "link", "set", "rtkind0", "up")
	ip(t, "addr", "add", "10.1.1.1/24", "dev", "rtkind0")
	ip(t, "-6", "addr", "add", "2001:db8:1::1/64", "dev", "rtkind0", "nodad")
	ip(t, "addr", "add", "10.9.9.9/32", "dev", "rtkvrf")
	ip(t, "route", "add", "blackhole", "10.50.0.0/24", "table", "100", "proto", "static")
	ip(t, "addr", "add", "169.254.10.1/30", "dev", "rtkind0")
	ip(t, "route", "add", "169.254.169.254/32", "dev", "rtkind0", "table", "100", "proto", "static")
	kept := []string{"10.1.1.0/24", "10.1.1.1/32", "10.9.9.9/32", "2001:db8:1::/64", "2001:db8:1::1/128", "10.50.0.0/24",
		"169.254.10.0/30", "169.254.10.1/32", "169.254.169.254/32"}
	for _, cidr := range kept {
		waitCall(t, sink, cidr, true)
	}
	marker(t, sink, l.Attrs().Index, "10.29.0.1/32", "10.29.0.2/32")
	checkLeftOut := func(calls []sinkCall) {
		t.Helper()
		for _, call := range calls {
			if call.added && inSkippedPrefix(call.prefix) {
				t.Errorf("%s delivered as added", call.prefix)
			}
		}
		for _, cidr := range []string{"10.1.1.255/32", "169.254.10.3/32", "2001:db8:1::/128", "ff00::/8", "fe80::/64", "fe80::/128"} {
			if slices.Contains(calls, sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: true}) {
				t.Errorf("%s delivered as added", cidr)
			}
		}
	}
	checkLeftOut(sink.get())

	// A watcher started now finds the same routes by listing the table.
	listing := &lockedSink{}
	lw := NewRouteWatcher(listing, zap.NewNop())
	if err := lw.RegisterTable(100, []string{"static", "connected"}); err != nil {
		t.Fatal(err)
	}
	if err := lw.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lw.Stop)
	select {
	case <-lw.Listed():
	case <-time.After(10 * time.Second):
		t.Fatal("no listing at start")
	}
	lw.Stop()
	for _, cidr := range kept {
		prefix := netip.MustParsePrefix(cidr)
		if !slices.Contains(listing.get(), sinkCall{table: 100, prefix: prefix, added: true}) || !lw.Holds(100, prefix) {
			t.Errorf("listing at start left out %s", cidr)
		}
	}
	checkLeftOut(listing.get())

	ip(t, "route", "add", "10.1.1.255/32", "dev", "rtkind0", "table", "100", "proto", "static", "metric", "100")
	waitCall(t, sink, "10.1.1.255/32", true)
	ip(t, "route", "del", "10.1.1.255/32", "dev", "rtkind0", "table", "100", "proto", "static", "metric", "100")
	waitCall(t, sink, "10.1.1.255/32", false)

	notRemovedYet(t, sink, "169.254.169.254/32", "169.254.10.0/30", "169.254.10.1/32")
	ip(t, "route", "del", "169.254.169.254/32", "dev", "rtkind0", "table", "100", "proto", "static")
	waitCall(t, sink, "169.254.169.254/32", false)
	notRemovedYet(t, sink, "169.254.10.0/30", "169.254.10.1/32")
	ip(t, "addr", "del", "169.254.10.1/30", "dev", "rtkind0")
	waitCall(t, sink, "169.254.10.0/30", false)
	waitCall(t, sink, "169.254.10.1/32", false)
}

// Replacing a static route with one of protocol boot, which is not
// redistributed, sends no RTM_DELROUTE; the prefix is removed all the same.
func TestRouteWatcherRemovesAPrefixWhoseRouteIsReplaced_Kernel(t *testing.T) {
	_, sink := kernelWatch(t, "rtrepl0")
	ip(t, "route", "add", "10.61.0.0/24", "dev", "rtrepl0", "table", "100", "proto", "static")
	waitCall(t, sink, "10.61.0.0/24", true)
	ip(t, "route", "replace", "10.61.0.0/24", "dev", "rtrepl0", "table", "100", "proto", "boot")
	waitCall(t, sink, "10.61.0.0/24", false)
}
