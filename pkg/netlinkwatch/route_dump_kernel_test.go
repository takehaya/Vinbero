package netlinkwatch

import (
	"fmt"
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// A route the netlink library cannot decode (an SRv6 encapsulation with an
// HMAC TLV) in the table does not keep the watcher from reading it: the last
// route of another prefix going still removes that prefix.
func TestRouteWatcherRemovesAPrefixNextToARouteTheLibraryCannotDecode_Kernel(t *testing.T) {
	l, sink := kernelWatch(t, "rthmac0")
	ip(t, "-6", "route", "add", "2001:db8:30::/64", "table", "100", "proto", "static", "dev", "rthmac0")
	waitCall(t, sink, "2001:db8:30::/64", true)
	ip(t, "-6", "route", "add", "fc00:9::/64", "table", "100", "encap", "seg6", "mode", "encap",
		"segs", "fc00::1", "hmac", "1", "dev", "rthmac0")
	if _, err := netlinksub.ListTableRoutes(unix.AF_INET6, 100); err == nil {
		t.Fatal("the library lists a table holding an SRv6 route with an HMAC TLV; this test needs a route it cannot decode")
	}
	marker(t, sink, l.Attrs().Index, "10.29.0.11/32", "10.29.0.12/32")
	// The undecodable event of the HMAC route's addition has every table
	// pruned again later; let that run first, without removing the prefix,
	// so the removal comes from the deletion below.
	assertNotRemoved(t, sink, "2001:db8:30::/64")

	ip(t, "-6", "route", "del", "2001:db8:30::/64", "table", "100", "proto", "static")
	waitCall(t, sink, "2001:db8:30::/64", false)
}

// dumpTableRoutes reads the fields the watcher uses as the library does,
// for each family, for a table below and above 255, and for main.
func TestDumpTableRoutesMatchesTheLibrary_Kernel(t *testing.T) {
	inTestNetns(t)
	for _, name := range []string{"rtdump0", "rtdump1"} {
		ip(t, "link", "add", name, "type", "dummy")
		ip(t, "link", "set", name, "up")
	}
	ip(t, "addr", "add", "10.40.0.1/24", "dev", "rtdump0")
	for _, table := range []string{"100", "1000"} {
		ip(t, "route", "add", "10.41.0.0/24", "table", table, "proto", "static", "dev", "rtdump0", "metric", "5")
		ip(t, "route", "add", "default", "table", table, "proto", "static", "via", "10.40.0.2")
		ip(t, "route", "add", "blackhole", "10.42.0.0/24", "table", table)
		ip(t, "route", "add", "10.43.0.0/24", "table", table, "nexthop", "via", "10.40.0.2", "nexthop", "dev", "rtdump1")
		ip(t, "-6", "route", "add", "2001:db8:41::/64", "table", table, "proto", "static", "dev", "rtdump0")
		ip(t, "-6", "route", "add", "default", "table", table, "dev", "rtdump1")
		ip(t, "-6", "route", "add", "2001:db8:43::/64", "table", table, "proto", "static",
			"nexthop", "via", "fe80::1", "dev", "rtdump0", "nexthop", "via", "fe80::2", "dev", "rtdump1")
	}
	for _, table := range []uint32{100, 1000, unix.RT_TABLE_MAIN} {
		for _, family := range []int{unix.AF_INET, unix.AF_INET6, unix.AF_UNSPEC} {
			want, err := netlinksub.ListTableRoutes(family, table)
			if err != nil {
				t.Fatalf("library listing of table %d family %d: %v", table, family, err)
			}
			got, err := dumpTableRoutes(family, table)
			if err != nil {
				t.Fatalf("dumpTableRoutes(%d, %d): %v", family, table, err)
			}
			if g, w := routeKeys(got), routeKeys(want); !slices.Equal(g, w) {
				t.Errorf("table %d family %d:\n got  %v\n want %v", table, family, g, w)
			}
			if table != unix.RT_TABLE_MAIN && len(want) < 3 {
				t.Errorf("table %d family %d: the library lists %d routes, want the test's", table, family, len(want))
			}
		}
	}
}

// routeKeys returns the fields the watcher reads of each route, sorted.
func routeKeys(routes []netlink.Route) []string {
	keys := make([]string, 0, len(routes))
	for i := range routes {
		r := &routes[i]
		keys = append(keys, fmt.Sprintf("family=%d table=%d proto=%d type=%d dst=%v oif=%d metric=%d oifs=%v",
			r.Family, r.Table, r.Protocol, r.Type, r.Dst, r.LinkIndex, r.Priority, routeOifs(r)))
	}
	slices.Sort(keys)
	return keys
}

// A redistributed route the netlink library cannot decode sends events the
// route subscription drops; the tables are read again then, so the prefix
// is added when the route comes and removed when it goes.
func TestRouteWatcherFollowsARouteTheLibraryCannotDecode_Kernel(t *testing.T) {
	_, sink := kernelWatch(t, "rthmac1")
	ip(t, "-6", "route", "add", "fc00:a::/64", "table", "100", "proto", "static", "encap", "seg6", "mode", "encap",
		"segs", "fc00::1", "hmac", "1", "dev", "rthmac1")
	waitCall(t, sink, "fc00:a::/64", true)
	// Let the later prune of the addition run first, without removing the
	// prefix, so the removal comes from the deletion.
	assertNotRemoved(t, sink, "fc00:a::/64")
	ip(t, "-6", "route", "del", "fc00:a::/64", "table", "100", "proto", "static")
	waitCall(t, sink, "fc00:a::/64", false)
}

// A first IPv4 route larger than the first part of a dump on a socket that
// never received does not end the dump empty. The route has 600 next hops,
// about 10 KiB: more than that first part, one page capped near 8 KiB, with
// pages of 4 KiB to 64 KiB.
func TestDumpTableRoutesReadsALargeFirstRoute_Kernel(t *testing.T) {
	inTestNetns(t)
	ip(t, "link", "add", "rtbig0", "type", "dummy")
	ip(t, "link", "set", "rtbig0", "up")
	ip(t, "addr", "add", "10.50.0.1/16", "dev", "rtbig0")
	l, err := netlink.LinkByName("rtbig0")
	if err != nil {
		t.Fatal(err)
	}
	var hops []*netlink.NexthopInfo
	for i := range 600 {
		hops = append(hops, &netlink.NexthopInfo{LinkIndex: l.Attrs().Index, Gw: net.IPv4(10, 50, byte(i/200+1), byte(i%200+2))})
	}
	_, dst, _ := net.ParseCIDR("1.0.0.0/8")
	if err := netlink.RouteAdd(&netlink.Route{Table: 100, Dst: dst, Protocol: unix.RTPROT_STATIC, MultiPath: hops}); err != nil {
		t.Fatal(err)
	}
	ip(t, "route", "add", "200.0.0.0/24", "table", "100", "proto", "static", "dev", "rtbig0")
	got, err := dumpTableRoutes(unix.AF_INET, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("dumpTableRoutes read %d routes, want 2: %v", len(got), routeKeys(got))
	}
	// A device-filtered listing must still reach the following route.
	linked, err := listLinkRoutes(unix.AF_INET, 100, l.Attrs().Index)
	if err != nil || !slices.ContainsFunc(linked, func(r netlink.Route) bool { return r.Dst.String() == "200.0.0.0/24" }) {
		t.Fatalf("filtered listing missed the route after the large one: %v, %v", routeKeys(linked), err)
	}
	// Where the kernel cannot allocate the larger buffer, it uses the one of
	// a socket that never received: a dump of one family then ends with no
	// route and no error, and a dump of both families fails, which is why a
	// removal is confirmed by one.
	if got, err := dumpTable(unix.AF_INET, 100, false); err != nil || len(got) != 0 {
		t.Logf("an IPv4 dump with the small first buffer read %d routes, err %v; the kernel no longer ends it empty", len(got), err)
	}
	if got, err := dumpTable(unix.AF_UNSPEC, 100, false); err == nil {
		t.Fatalf("a dump of both families with the small first buffer read %d routes without an error", len(got))
	}
}
