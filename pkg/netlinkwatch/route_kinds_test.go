package netlinkwatch

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// routeKind is one kind of route a VRF table can hold, and whether
// redistribution advertises it.
type routeKind struct {
	name  string
	proto int
	typ   int
	cidr  string
	kept  bool
}

// routeKinds are the routes the kernel adds next to the addresses of a VRF
// port and device, and those an operator adds, with what is advertised of
// each: broadcast, anycast and multicast routes and IPv6 link-local and
// multicast prefixes are left out, local and blackhole routes and IPv4
// link-local prefixes are not.
var routeKinds = []routeKind{
	{name: "connected IPv4 subnet", proto: unix.RTPROT_KERNEL, typ: unix.RTN_UNICAST, cidr: "10.1.1.0/24", kept: true},
	{name: "local IPv4 address", proto: unix.RTPROT_KERNEL, typ: unix.RTN_LOCAL, cidr: "10.1.1.1/32", kept: true},
	{name: "local IPv4 /32 of a loopback", proto: unix.RTPROT_KERNEL, typ: unix.RTN_LOCAL, cidr: "10.9.9.9/32", kept: true},
	{name: "connected IPv6 subnet", proto: unix.RTPROT_KERNEL, typ: unix.RTN_UNICAST, cidr: "2001:db8:1::/64", kept: true},
	{name: "local IPv6 address", proto: unix.RTPROT_KERNEL, typ: unix.RTN_LOCAL, cidr: "2001:db8:1::1/128", kept: true},
	{name: "static blackhole", proto: unix.RTPROT_STATIC, typ: unix.RTN_BLACKHOLE, cidr: "10.50.0.0/24", kept: true},
	{name: "static unicast", proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "10.51.0.0/24", kept: true},
	{name: "IPv4 broadcast", proto: unix.RTPROT_KERNEL, typ: unix.RTN_BROADCAST, cidr: "10.1.1.255/32"},
	{name: "IPv6 subnet-router anycast", proto: unix.RTPROT_KERNEL, typ: unix.RTN_ANYCAST, cidr: "2001:db8:1::/128"},
	{name: "IPv6 multicast route", proto: unix.RTPROT_KERNEL, typ: unix.RTN_MULTICAST, cidr: "ff00::/8"},
	{name: "multicast route outside the multicast ranges", proto: unix.RTPROT_STATIC, typ: unix.RTN_MULTICAST, cidr: "10.60.0.0/24"},
	{name: "IPv6 link-local subnet", proto: unix.RTPROT_KERNEL, typ: unix.RTN_UNICAST, cidr: "fe80::/64"},
	{name: "local IPv6 link-local address", proto: unix.RTPROT_KERNEL, typ: unix.RTN_LOCAL, cidr: "fe80::1/128"},
	{name: "link-local anycast", proto: unix.RTPROT_KERNEL, typ: unix.RTN_ANYCAST, cidr: "fe80::/128"},
	{name: "connected IPv4 link-local /16", proto: unix.RTPROT_KERNEL, typ: unix.RTN_UNICAST, cidr: "169.254.0.0/16", kept: true},
	{name: "connected IPv4 link-local /30", proto: unix.RTPROT_KERNEL, typ: unix.RTN_UNICAST, cidr: "169.254.10.0/30", kept: true},
	{name: "local IPv4 link-local address", proto: unix.RTPROT_KERNEL, typ: unix.RTN_LOCAL, cidr: "169.254.10.1/32", kept: true},
	{name: "IPv4 link-local broadcast", proto: unix.RTPROT_KERNEL, typ: unix.RTN_BROADCAST, cidr: "169.254.10.3/32"},
	{name: "static IPv4 link-local host", proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "169.254.169.254/32", kept: true},
	{name: "static unicast IPv4 multicast prefix", proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "224.0.0.0/4"},
	{name: "static unicast IPv6 multicast prefix", proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "ff02::/16"},
	{name: "IPv4-mapped IPv6 prefix", proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "::ffff:10.0.0.0/120"},
	{name: "IPv4-mapped IPv6 link-local address", proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "::ffff:169.254.1.1/128"},
}

func (k routeKind) route(t *testing.T) netlink.Route {
	r := newRoute(100, k.proto, mustIPNet(t, k.cidr))
	r.Type = k.typ
	return r
}

// A route event of each kind reaches the sink only for the kinds that are
// redistributed, in a VRF table and in main (the underlay).
func TestRouteEventsLeaveOutNonUnicastRoutes(t *testing.T) {
	for _, table := range []uint32{100, unix.RT_TABLE_MAIN} {
		for _, k := range routeKinds {
			t.Run(fmt.Sprintf("table %d/%s", table, k.name), func(t *testing.T) {
				sink := &fakeSink{}
				w := NewRouteWatcher(sink, zap.NewNop())
				if err := w.RegisterTable(table, []string{"connected", "static"}); err != nil {
					t.Fatal(err)
				}
				r := k.route(t)
				r.Table = int(table)
				w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r})
				want := []sinkCall(nil)
				if k.kept {
					want = []sinkCall{{table: table, prefix: netip.MustParsePrefix(k.cidr), added: true}}
				}
				if !slices.Equal(sink.calls, want) {
					t.Errorf("sink got %v, want %v", sink.calls, want)
				}
			})
		}
	}
}

// A listing of a table holding every kind delivers the same prefixes as
// their events.
func TestTableListingLeavesOutNonUnicastRoutes(t *testing.T) {
	var routes []netlink.Route
	var want []netip.Prefix
	for _, k := range routeKinds {
		routes = append(routes, k.route(t))
		if k.kept {
			want = append(want, netip.MustParsePrefix(k.cidr))
		}
	}
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.routeList = func(uint32) ([]netlink.Route, error) { return routes, nil }
	if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
		t.Fatal(err)
	}
	if err := syncTable(w, 100); err != nil {
		t.Fatal(err)
	}
	var got []netip.Prefix
	for _, c := range sink.calls {
		if !c.added {
			t.Errorf("listing removed %v", c.prefix)
		}
		got = append(got, c.prefix)
	}
	slices.SortFunc(got, comparePrefix)
	slices.SortFunc(want, comparePrefix)
	if !slices.Equal(got, want) {
		t.Errorf("listing delivered %v, want %v", got, want)
	}
}

// A route of each kind that is redistributed is withdrawn when it is
// deleted and no route is left for its prefix.
func TestRouteEventsWithdrawKeptKindsOnRemoval(t *testing.T) {
	for _, k := range routeKinds {
		if !k.kept {
			continue
		}
		t.Run(k.name, func(t *testing.T) {
			sink := &fakeSink{}
			w := NewRouteWatcher(sink, zap.NewNop())
			t.Cleanup(w.Stop)
			w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return nil, nil }
			if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
				t.Fatal(err)
			}
			if err := syncTable(w, 100); err != nil {
				t.Fatal(err)
			}
			r := k.route(t)
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r})
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: r})
			if err := w.recheckRemoved(); err != nil {
				t.Fatal(err)
			}
			prefix := netip.MustParsePrefix(k.cidr)
			want := []sinkCall{{table: 100, prefix: prefix, added: true}, {table: 100, prefix: prefix, added: false}}
			if !slices.Equal(sink.calls, want) {
				t.Errorf("sink got %v, want %v", sink.calls, want)
			}
		})
	}
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// A prefix with one route that is redistributed and one that is not (the
// kernel's broadcast route of a subnet, and a static route to the same
// address) is removed with the route that is redistributed, whatever is
// left of the other, and kept while that route is.
func TestRemovalOfAPrefixWithOneSkippedAndOneKeptRoute(t *testing.T) {
	broadcast := routeKind{proto: unix.RTPROT_KERNEL, typ: unix.RTN_BROADCAST, cidr: "10.1.1.255/32"}.route(t)
	static := routeKind{proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "10.1.1.255/32"}.route(t)
	static.Priority = 100
	prefix := netip.MustParsePrefix("10.1.1.255/32")
	for _, tc := range []struct {
		name    string
		deleted netlink.Route
		left    netlink.Route
		want    []sinkCall
	}{
		{name: "the skipped route goes", deleted: broadcast, left: static,
			want: []sinkCall{{table: 100, prefix: prefix, added: true}}},
		{name: "the kept route goes", deleted: static, left: broadcast,
			want: []sinkCall{{table: 100, prefix: prefix, added: true}, {table: 100, prefix: prefix, added: false}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSink{}
			w := NewRouteWatcher(sink, zap.NewNop())
			t.Cleanup(w.Stop)
			table := []netlink.Route{broadcast, static}
			w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return table, nil }
			if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
				t.Fatal(err)
			}
			if err := syncTable(w, 100); err != nil {
				t.Fatal(err)
			}
			table = []netlink.Route{tc.left}
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: tc.deleted})
			if err := w.recheckRemoved(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(sink.calls, tc.want) {
				t.Errorf("sink got %v, want %v", sink.calls, tc.want)
			}
		})
	}
}

// inSkippedPrefix takes the prefixes within the IPv6 link-local range or a
// multicast range, and not those that only cover one nor IPv4 link-local
// prefixes.
func TestInSkippedPrefix(t *testing.T) {
	for cidr, want := range map[string]bool{
		"fe80::/10":          true,
		"fe80::1/128":        true,
		"febf::/16":          true,
		"fe80::/9":           false,
		"fec0::/10":          false,
		"ff00::/8":           true,
		"ff02::1/128":        true,
		"::/0":               false,
		"169.254.1.0/24":     false,
		"169.254.169.254/32": false,
		"169.0.0.0/8":        false,
		"239.1.1.1/32":       true,
		"224.0.0.0/3":        false,
		"0.0.0.0/0":          false,
		"10.0.0.0/8":         false,
		"2001:db8::/32":      false,
		"192.168.0.0/16":     false,
		"255.255.255.255/32": false,
	} {
		if got := inSkippedPrefix(netip.MustParsePrefix(cidr)); got != want {
			t.Errorf("inSkippedPrefix(%s) = %v, want %v", cidr, got, want)
		}
	}
}

// A route that is not redistributed and replaces the one that was in place
// (NLM_F_REPLACE, no RTM_DELROUTE) removes the prefix unless another route
// that is redistributed is left; one added next to it changes nothing.
func TestRouteReplacedByOneNotRedistributed(t *testing.T) {
	static := routeKind{proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, cidr: "10.61.0.0/24"}.route(t)
	other := static
	other.Priority = 200
	boot := routeKind{proto: unix.RTPROT_BOOT, typ: unix.RTN_UNICAST, cidr: "10.61.0.0/24"}.route(t)
	multicast := routeKind{proto: unix.RTPROT_STATIC, typ: unix.RTN_MULTICAST, cidr: "10.61.0.0/24"}.route(t)
	prefix := netip.MustParsePrefix("10.61.0.0/24")
	added, removed := sinkCall{table: 100, prefix: prefix, added: true}, sinkCall{table: 100, prefix: prefix, added: false}
	for _, tc := range []struct {
		name    string
		by      netlink.Route
		flags   uint16
		before  []netlink.Route
		after   []netlink.Route
		want    []sinkCall
		recheck bool
	}{
		{name: "by another protocol", by: boot, flags: unix.NLM_F_REPLACE, before: []netlink.Route{static}, after: []netlink.Route{boot},
			want: []sinkCall{added, removed}, recheck: true},
		{name: "by a multicast route", by: multicast, flags: unix.NLM_F_REPLACE, before: []netlink.Route{static}, after: []netlink.Route{multicast},
			want: []sinkCall{added, removed}, recheck: true},
		{name: "with another kept route left", by: boot, flags: unix.NLM_F_REPLACE, before: []netlink.Route{static, other}, after: []netlink.Route{boot, other},
			want: []sinkCall{added, added}, recheck: true},
		{name: "added next to it", by: boot, flags: unix.NLM_F_CREATE | unix.NLM_F_APPEND, before: []netlink.Route{static}, after: []netlink.Route{static, boot},
			want: []sinkCall{added}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSink{}
			w := NewRouteWatcher(sink, zap.NewNop())
			t.Cleanup(w.Stop)
			table := tc.before
			w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return table, nil }
			if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
				t.Fatal(err)
			}
			if err := syncTable(w, 100); err != nil {
				t.Fatal(err)
			}
			table = tc.after
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, NlFlags: tc.flags, Route: tc.by})
			if got := len(w.removed) > 0; got != tc.recheck {
				t.Fatalf("recheck noted %v, want %v", got, tc.recheck)
			}
			if err := w.recheckRemoved(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(sink.calls, tc.want) {
				t.Errorf("sink got %v, want %v", sink.calls, tc.want)
			}
		})
	}
}

// A static default route, which the kernel sends without RTA_DST, is
// redistributed as 0.0.0.0/0 or ::/0 (a PE sending the VPN a default); the
// unreachable default of protocol boot that Vinbero adds to a VRF table is not.
func TestDefaultRouteIsRedistributed(t *testing.T) {
	protos := map[int]struct{}{unix.RTPROT_STATIC: {}}
	for _, tc := range []struct {
		family, proto, typ int
		want               string
	}{
		{family: unix.AF_INET, proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, want: "0.0.0.0/0"},
		{family: unix.AF_INET6, proto: unix.RTPROT_STATIC, typ: unix.RTN_UNICAST, want: "::/0"},
		{family: unix.AF_INET, proto: unix.RTPROT_BOOT, typ: unix.RTN_UNREACHABLE},
		{family: unix.AF_INET6, proto: unix.RTPROT_BOOT, typ: unix.RTN_UNREACHABLE},
	} {
		msg := nl.NewRtMsg()
		msg.Family, msg.Protocol, msg.Type, msg.Table = uint8(tc.family), uint8(tc.proto), uint8(tc.typ), 100
		r, ok, err := netlinksub.DecodeRoute(msg.Serialize())
		if err != nil || !ok {
			t.Fatalf("DecodeRoute: %v %v", ok, err)
		}
		p, ok := redistributed(protos, &r)
		if got := map[bool]string{true: p.String()}[ok]; got != tc.want {
			t.Errorf("default route of family %d, protocol %d: redistributed %q, want %q", tc.family, tc.proto, got, tc.want)
		}
	}
}
