package netlinksub

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// inScratchNetns runs fn in a new network namespace on a locked thread.
func inScratchNetns(t *testing.T, fn func()) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (netns, dummy device, routes)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := netns.Set(orig); err != nil {
			t.Errorf("return to the original netns: %v", err)
		}
		ns.Close()
	}()
	fn()
}

// routeTables fills a scratch namespace: n IPv4 and n IPv6 routes in each of
// the tables, on one dummy device.
func routeTables(t *testing.T, n int, tables ...int) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "d0"}}); err != nil {
		t.Fatal(err)
	}
	d0, err := netlink.LinkByName("d0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(d0); err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		for i := range n {
			for _, cidr := range []string{fmt.Sprintf("10.%d.%d.0/24", table%256, i), fmt.Sprintf("2001:db8:%x:%x::/64", table, i)} {
				_, dst, _ := net.ParseCIDR(cidr)
				if err := netlink.RouteAdd(&netlink.Route{LinkIndex: d0.Attrs().Index, Dst: dst, Table: table}); err != nil {
					t.Fatalf("add %s table %d: %v", cidr, table, err)
				}
			}
		}
	}
}

// kernelSends counts the routes the kernel sends for the request the library
// builds for a dump of family and table (the table in the header below 256,
// as RTA_TABLE from 256), on a socket with or without strict checking.
func kernelSends(t *testing.T, family int, table int, strict bool) int {
	t.Helper()
	s, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if strict {
		if err := unix.SetsockoptInt(s.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1); err != nil {
			t.Fatal(err)
		}
	}
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: s}}
	msg := &nl.RtMsg{}
	msg.Family = uint8(family)
	if table >= 256 {
		msg.Table = unix.RT_TABLE_UNSPEC
	} else {
		msg.Table = uint8(table)
	}
	req.AddData(msg)
	if table >= 256 {
		req.AddData(nl.NewRtAttr(unix.RTA_TABLE, nl.Uint32Attr(uint32(table))))
	}
	n := 0
	if err := req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func([]byte) bool { n++; return true }); err != nil {
		t.Fatalf("dump family %d table %d (strict %v): %v", family, table, strict, err)
	}
	return n
}

func routeStrings(routes []netlink.Route) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, fmt.Sprintf("%d %v", r.Table, r))
	}
	slices.Sort(out)
	return out
}

// With strict checking the kernel sends only the requested table, and the
// routes listed are the same as from the request without it: for a table in
// the header and one past 255, an empty table, AF_UNSPEC and IPv6 alone.
func TestListTableRoutesKernel(t *testing.T) {
	inScratchNetns(t, func() {
		routeTables(t, 3, 100, 300)
		d0, err := netlink.LinkByName("d0")
		if err != nil {
			t.Fatal(err)
		}
		for i := range 40 { // a busy table no request asks for
			_, dst, _ := net.ParseCIDR(fmt.Sprintf("10.200.%d.0/24", i))
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: d0.Attrs().Index, Dst: dst, Table: 200}); err != nil {
				t.Fatal(err)
			}
		}
		for _, tc := range []struct {
			family int
			table  int
			want   int
		}{
			{unix.AF_UNSPEC, 100, 6},
			{unix.AF_UNSPEC, 300, 6},
			{unix.AF_UNSPEC, 101, 0},
			{unix.AF_INET6, 100, 3},
			{unix.AF_INET6, unix.RT_TABLE_MAIN, -1},
		} {
			name := fmt.Sprintf("family %d table %d", tc.family, tc.table)
			got, err := ListTableRoutes(tc.family, uint32(tc.table))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			old, err := netlink.RouteListFiltered(tc.family, &netlink.Route{Table: tc.table}, netlink.RT_FILTER_TABLE)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(routeStrings(got), routeStrings(old)) {
				t.Errorf("%s: listed %v, without strict checking %v", name, routeStrings(got), routeStrings(old))
			}
			if tc.want >= 0 && len(got) != tc.want {
				t.Errorf("%s: listed %d routes, want %d", name, len(got), tc.want)
			}
			strict, loose := kernelSends(t, tc.family, tc.table, true), kernelSends(t, tc.family, tc.table, false)
			t.Logf("%s: the kernel sent %d routes with strict checking, %d without", name, strict, loose)
			if strict > len(got) || strict >= loose {
				t.Errorf("%s: the kernel sent %d routes with strict checking (listed %d), %d without", name, strict, len(got), loose)
			}
		}
	})
}

// The helper's request goes out with strict checking: only then does an
// IPv4 dump of a table the kernel does not have fail with ENOENT (without
// it the kernel sends every route and the library keeps none).
func TestListTableRoutesIsStrict(t *testing.T) {
	inScratchNetns(t, func() {
		routeTables(t, 1, 100)
		if _, err := ListTableRoutes(unix.AF_INET, 4000); !errors.Is(err, unix.ENOENT) {
			t.Fatalf("IPv4 dump of a missing table: %v, want ENOENT (the request had no strict checking)", err)
		}
		if routes, err := ListTableRoutes(unix.AF_UNSPEC, 4000); err != nil || len(routes) != 0 {
			t.Fatalf("AF_UNSPEC dump of a missing table: %d routes, %v; want none and no error", len(routes), err)
		}
	})
}

// A route the netlink library cannot decode (a seg6 encapsulation with an
// HMAC TLV) costs a table nothing but its encapsulations: every route is
// listed with the next hops the library gives, encapsulated routes and
// multipath members included, with a *RoutesUndecodedError. One whose next
// hop is not a gateway is left out and counted. A route in another table is
// neither listed nor counted.
func TestListTableRoutesWithAnUndecodableRoute(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2 for the HMAC key")
	}
	inScratchNetns(t, func() {
		const table = 300 // past 255: the request names it in RTA_TABLE
		routeTables(t, 2, 100, table)
		// Run on this locked thread, so in the scratch namespace.
		ip := func(stdin, args string) {
			t.Helper()
			cmd := exec.Command("ip", strings.Fields(args)...)
			cmd.Stdin = strings.NewReader(stdin)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("ip %v: %v: %s", args, err, out)
			}
		}
		for _, tb := range []string{"100", "300"} {
			ip("", "-6 route add fc00:7::/64 table "+tb+" nexthop via fe80::1 dev d0 nexthop via fe80::2 dev d0")
			ip("", "-6 route add fc00:8::/64 table "+tb+" encap seg6 mode encap segs fc00::1 via fe80::3 dev d0")
			ip("", "-6 route add fc00:9::/64 table "+tb+" nexthop via fe80::4 dev d0"+
				" nexthop encap seg6 mode encap segs fc00::1 via fe80::5 dev d0")
		}
		before := map[int][]string{}
		for _, family := range []int{unix.AF_INET6, unix.AF_UNSPEC} {
			routes, err := ListTableRoutes(family, table)
			if err != nil {
				t.Fatal(err)
			}
			before[family] = nextHopStrings(routes)
		}
		every, err := ListTableRoutes(unix.AF_INET6, unix.RT_TABLE_UNSPEC)
		if err != nil {
			t.Fatal(err)
		}
		ip("secret\n", "sr hmac set 7 sha256")
		hmac := func(dst, tb string) {
			ip("", "-6 route add "+dst+" encap seg6 mode encap segs fc00::1 hmac 7 via fe80::6 dev d0 table "+tb)
		}
		hmac("fc00:5::/64", "300")
		hmac("fc00:6::/64", "100")
		if _, err := netlink.RouteListFiltered(unix.AF_INET6, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE); err == nil {
			t.Skip("the netlink library decodes a seg6 HMAC route now")
		}
		check := func(family, leftOut int) {
			t.Helper()
			got, err := ListTableRoutes(family, table)
			var undecoded *RoutesUndecodedError
			if !errors.As(err, &undecoded) || undecoded.LeftOut != leftOut {
				t.Fatalf("family %d: error %v, want a RoutesUndecodedError with %d routes left out", family, err, leftOut)
			}
			i := slices.IndexFunc(got, func(r netlink.Route) bool { return r.Dst != nil && r.Dst.String() == "fc00:5::/64" })
			if i < 0 {
				t.Fatalf("family %d: the HMAC route is not listed: %v", family, routeStrings(got))
			}
			if !got[i].Gw.Equal(net.ParseIP("fe80::6")) || got[i].LinkIndex == 0 {
				t.Errorf("family %d: the HMAC route's next hop is %v on %d, want fe80::6 on d0", family, got[i].Gw, got[i].LinkIndex)
			}
			if g := nextHopStrings(slices.Delete(got, i, i+1)); !slices.Equal(g, before[family]) {
				t.Errorf("family %d: decoded %v, the library decoded %v before the HMAC route", family, g, before[family])
			}
		}
		check(unix.AF_INET6, 0)
		check(unix.AF_UNSPEC, 0)

		// Table 0 is every table, as it is for the library.
		got, err := ListTableRoutes(unix.AF_INET6, unix.RT_TABLE_UNSPEC)
		var undecoded *RoutesUndecodedError
		if !errors.As(err, &undecoded) || undecoded.LeftOut != 0 {
			t.Fatalf("every table: error %v, want a RoutesUndecodedError with none left out", err)
		}
		got = slices.DeleteFunc(got, func(r netlink.Route) bool {
			return r.Dst != nil && (r.Dst.String() == "fc00:5::/64" || r.Dst.String() == "fc00:6::/64")
		})
		if g, want := nextHopStrings(got), nextHopStrings(every); !slices.Equal(g, want) {
			t.Errorf("every table: decoded %v besides the HMAC routes, the library decoded %v before them", g, want)
		}
		ip("", "route add 10.99.0.0/24 via inet6 fe80::7 dev d0 table 300")
		check(unix.AF_UNSPEC, 1)

		// A lookup that matches such a route gives its next hop too; one that
		// matches none keeps its errno.
		hmac("fc00:a::/64", "254")
		dst := net.ParseIP("fc00:a::1")
		if _, err := netlink.RouteGetWithOptions(dst, &netlink.RouteGetOptions{FIBMatch: true}); err == nil {
			t.Error("the netlink library decodes the lookup's answer: the test shows nothing")
		}
		matched, err := MatchedRoute(dst)
		if err != nil || len(matched) != 1 || !matched[0].Gw.Equal(net.ParseIP("fe80::6")) || matched[0].LinkIndex == 0 ||
			matched[0].Dst == nil || matched[0].Dst.String() != "fc00:a::/64" {
			t.Errorf("lookup that matches the HMAC route: %v, %v; want fc00:a::/64 via fe80::6", matched, err)
		}
		if _, err := MatchedRoute(net.ParseIP("fc00:b::1")); !errors.Is(err, unix.ENETUNREACH) {
			t.Errorf("lookup without a route: %v, want ENETUNREACH", err)
		}

		// The kernel sends the one table, as it does for the library.
		msgs, err := dumpTable(unix.AF_INET6, table)
		if err != nil {
			t.Fatal(err)
		}
		if want := len(before[unix.AF_INET6]) + 1; len(msgs) != want {
			t.Errorf("the kernel sent %d routes for the second read, want the table's %d", len(msgs), want)
		}
	})
}

// nextHopStrings are the parts of routes decodeRoute decodes.
func nextHopStrings(routes []netlink.Route) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		s := fmt.Sprintf("family %d table %d type %d proto %d scope %d tos %d flags %d dst %v src %v gw %v dev %d metric %d",
			r.Family, r.Table, r.Type, r.Protocol, r.Scope, r.Tos, r.Flags, r.Dst, r.Src, r.Gw, r.LinkIndex, r.Priority)
		for _, nh := range r.MultiPath {
			s += fmt.Sprintf(" nexthop dev %d gw %v weight %d flags %d", nh.LinkIndex, nh.Gw, nh.Hops, nh.Flags)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
