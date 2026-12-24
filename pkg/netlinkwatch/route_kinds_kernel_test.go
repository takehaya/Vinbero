package netlinkwatch

import (
	"net/netip"
	"os"
	"slices"
	"testing"
)

// Of the routes the kernel adds to a VRF's table for the addresses of its
// port and device, the subnets and the addresses themselves are
// redistributed, the /32 on the VRF device (which has only a local route)
// included, and the IPv4 broadcast, the IPv6 anycast and multicast routes
// and the link-local prefixes are not. A static blackhole is. A static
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
	for _, cidr := range []string{"10.1.1.0/24", "10.1.1.1/32", "10.9.9.9/32", "2001:db8:1::/64", "2001:db8:1::1/128", "10.50.0.0/24"} {
		waitCall(t, sink, cidr, true)
	}
	marker(t, sink, l.Attrs().Index, "10.29.0.1/32", "10.29.0.2/32")
	for _, call := range sink.get() {
		if call.added && inSkippedPrefix(call.prefix) {
			t.Errorf("%s delivered as added", call.prefix)
		}
	}
	for _, cidr := range []string{"10.1.1.255/32", "2001:db8:1::/128", "ff00::/8", "fe80::/64", "fe80::/128"} {
		if slices.Contains(sink.get(), sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: true}) {
			t.Errorf("%s delivered as added", cidr)
		}
	}

	ip(t, "route", "add", "10.1.1.255/32", "dev", "rtkind0", "table", "100", "proto", "static", "metric", "100")
	waitCall(t, sink, "10.1.1.255/32", true)
	ip(t, "route", "del", "10.1.1.255/32", "dev", "rtkind0", "table", "100", "proto", "static", "metric", "100")
	waitCall(t, sink, "10.1.1.255/32", false)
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
