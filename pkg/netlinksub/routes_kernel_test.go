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

// ListTableRoutesNoEncap decodes what the library decodes of where a route
// sends a packet, for a table in the header and one past 255, every table
// (0), IPv6 alone and every family, multipath and encapsulated routes and a
// route via an IPv6 gateway included. A route the library cannot decode (a
// seg6 encapsulation with an HMAC TLV) fails the library's listing, and is
// listed here with its next hop; FIBMatchNoEncap answers a lookup that
// matches it, and a lookup that matches nothing keeps its errno.
func TestListTableRoutesNoEncap(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2 for the HMAC key")
	}
	inScratchNetns(t, func() {
		routeTables(t, 2, 100, 300)
		// Run on this locked thread, so in the scratch namespace.
		ip := func(stdin, args string) {
			t.Helper()
			cmd := exec.Command("ip", strings.Fields(args)...)
			cmd.Stdin = strings.NewReader(stdin)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("ip %v: %v: %s", args, err, out)
			}
		}
		for _, tb := range []string{"100", "300", "254"} {
			ip("", "-6 route add fc00:7::/64 table "+tb+" nexthop via fe80::1 dev d0 nexthop via fe80::2 dev d0")
			ip("", "-6 route add fc00:8::/64 table "+tb+" encap seg6 mode encap segs fc00::1 via fe80::3 dev d0")
			ip("", "-6 route add fc00:9::/64 table "+tb+" nexthop via fe80::4 dev d0"+
				" nexthop encap seg6 mode encap segs fc00::1 via fe80::5 dev d0")
			ip("", "route add 10.99.0.0/24 via inet6 fe80::7 dev d0 table "+tb)
		}
		type query struct{ family, table int }
		queries := []query{
			{unix.AF_INET6, 100}, {unix.AF_UNSPEC, 100}, {unix.AF_INET6, 300}, {unix.AF_UNSPEC, 300},
			{unix.AF_INET6, unix.RT_TABLE_MAIN}, {unix.AF_INET6, unix.RT_TABLE_UNSPEC},
		}
		before := map[query][]string{}
		for _, q := range queries {
			lib, err := ListTableRoutes(q.family, uint32(q.table))
			if err != nil {
				t.Fatal(err)
			}
			got, err := ListTableRoutesNoEncap(q.family, uint32(q.table))
			if err != nil {
				t.Fatal(err)
			}
			before[q] = nextHopStrings(lib)
			if g := nextHopStrings(got); !slices.Equal(g, before[q]) {
				t.Errorf("%+v: decoded %v, the library decoded %v", q, g, before[q])
			}
		}

		ip("secret\n", "sr hmac set 7 sha256")
		for _, tb := range []string{"100", "300", "254"} {
			ip("", "-6 route add fc00:5::/64 encap seg6 mode encap segs fc00::1 hmac 7 via fe80::6 dev d0 table "+tb)
		}
		if _, err := ListTableRoutes(unix.AF_INET6, 300); err == nil {
			t.Skip("the netlink library decodes a seg6 HMAC route now")
		}
		for _, q := range queries {
			got, err := ListTableRoutesNoEncap(q.family, uint32(q.table))
			if err != nil {
				t.Fatalf("%+v: %v", q, err)
			}
			var rest []netlink.Route
			hmac := 0
			for _, r := range got {
				if r.Dst.String() != "fc00:5::/64" {
					rest = append(rest, r)
					continue
				}
				hmac++
				if !r.Gw.Equal(net.ParseIP("fe80::6")) || r.LinkIndex == 0 {
					t.Errorf("%+v: the HMAC route's next hop is %v on %d, want fe80::6 on d0", q, r.Gw, r.LinkIndex)
				}
			}
			want := 1
			if q.table == unix.RT_TABLE_UNSPEC {
				want = 3
			}
			if hmac != want {
				t.Errorf("%+v: %d HMAC routes listed, want %d", q, hmac, want)
			}
			if g := nextHopStrings(rest); !slices.Equal(g, before[q]) {
				t.Errorf("%+v: besides the HMAC routes decoded %v, the library decoded %v before them", q, g, before[q])
			}
		}

		dst := net.ParseIP("fc00:5::1")
		if _, err := netlink.RouteGetWithOptions(dst, &netlink.RouteGetOptions{FIBMatch: true}); err == nil {
			t.Error("the netlink library decodes the lookup's answer: the test shows nothing")
		}
		matched, err := FIBMatchNoEncap(dst)
		if err != nil || len(matched) != 1 || !matched[0].Gw.Equal(net.ParseIP("fe80::6")) || matched[0].LinkIndex == 0 ||
			matched[0].Dst.String() != "fc00:5::/64" {
			t.Errorf("lookup that matches the HMAC route: %v, %v; want fc00:5::/64 via fe80::6", matched, err)
		}
		lib, err := netlink.RouteGetWithOptions(net.ParseIP("fc00:7::1"), &netlink.RouteGetOptions{FIBMatch: true})
		if err != nil {
			t.Fatal(err)
		}
		if matched, err := FIBMatchNoEncap(net.ParseIP("fc00:7::1")); err != nil || !slices.Equal(nextHopStrings(matched), nextHopStrings(lib)) {
			t.Errorf("lookup of a multipath route: %v, %v; the library gives %v", nextHopStrings(matched), err, nextHopStrings(lib))
		}
		if _, err := FIBMatchNoEncap(net.ParseIP("fc00:b::1")); !errors.Is(err, unix.ENETUNREACH) {
			t.Errorf("lookup without a route: %v, want ENETUNREACH", err)
		}
	})
}

// nextHopStrings are the parts of routes DecodeRoute decodes.
func nextHopStrings(routes []netlink.Route) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		s := fmt.Sprintf("family %d table %d type %d proto %d scope %d tos %d flags %d dst %v src %v gw %v via %v dev %d iif %d metric %d",
			r.Family, r.Table, r.Type, r.Protocol, r.Scope, r.Tos, r.Flags, r.Dst, r.Src, r.Gw, r.Via, r.LinkIndex, r.ILinkIndex, r.Priority)
		for _, nh := range r.MultiPath {
			s += fmt.Sprintf(" nexthop dev %d gw %v via %v weight %d flags %d", nh.LinkIndex, nh.Gw, nh.Via, nh.Hops, nh.Flags)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// ListTableProtocolRoutesNoEncap lists the routes of one protocol in one
// table, of both families, as the library lists them with its protocol
// filter, and passes over a route of another protocol it could not decode.
func TestListTableProtocolRoutesNoEncap(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2 for the HMAC key")
	}
	inScratchNetns(t, func() {
		routeTables(t, 2, unix.RT_TABLE_MAIN, 100)
		ip := func(stdin, args string) {
			t.Helper()
			cmd := exec.Command("ip", strings.Fields(args)...)
			cmd.Stdin = strings.NewReader(stdin)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("ip %v: %v: %s", args, err, out)
			}
		}
		for _, tb := range []string{"100", "254"} {
			ip("", "-6 route add fc00:7::/64 proto bgp metric 986 table "+tb+" nexthop via fe80::1 dev d0 nexthop via fe80::2 dev d0")
			ip("", "route add 10.99.0.0/24 proto bgp table "+tb+" dev d0")
			ip("", "-6 route add fc00:8::/64 proto static table "+tb+" via fe80::3 dev d0")
		}
		bgp := &netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_BGP}
		lib, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, bgp, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			t.Fatal(err)
		}
		if len(lib) != 2 {
			t.Fatalf("the library lists %d BGP routes in main, want 2", len(lib))
		}
		ip("secret\n", "sr hmac set 7 sha256")
		ip("", "-6 route add fc00:5::/64 encap seg6 mode encap segs fc00::1 hmac 7 via fe80::6 dev d0")
		got, err := ListTableProtocolRoutesNoEncap(unix.AF_UNSPEC, unix.RT_TABLE_MAIN, unix.RTPROT_BGP)
		if err != nil {
			t.Fatal(err)
		}
		if g, w := nextHopStrings(got), nextHopStrings(lib); !slices.Equal(g, w) {
			t.Errorf("decoded %v, the library decoded %v", g, w)
		}
		all, err := ListTableProtocolRoutesNoEncap(unix.AF_UNSPEC, unix.RT_TABLE_MAIN, unix.RTPROT_UNSPEC)
		if err != nil || len(all) <= len(got) {
			t.Errorf("every protocol: %d routes, %v; want more than the %d BGP ones", len(all), err, len(got))
		}
	})
}
