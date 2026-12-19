package netlinksub

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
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
