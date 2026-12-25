package netlinkwatch

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
)

// mainUpdate is an event of a route of the main table to dst; edit sets the
// rest.
func mainUpdate(t *testing.T, typ uint16, dst string, edit func(*netlink.Route)) netlink.RouteUpdate {
	t.Helper()
	r := netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Family: unix.AF_INET6, Dst: mustIPNet(t, dst)}
	if r.Dst.IP.To4() != nil {
		r.Family = unix.AF_INET
	}
	if edit != nil {
		edit(&r)
	}
	return netlink.RouteUpdate{Type: typ, Route: r}
}

func via(gw string, ifindex int) func(*netlink.Route) {
	return func(r *netlink.Route) { r.Gw, r.LinkIndex = net.ParseIP(gw), ifindex }
}

func dev(ifindex int) func(*netlink.Route) {
	return func(r *netlink.Route) { r.LinkIndex = ifindex }
}

func multipath(hops ...*netlink.NexthopInfo) func(*netlink.Route) {
	return func(r *netlink.Route) { r.MultiPath = hops }
}

func hop(gw string, ifindex int) *netlink.NexthopInfo {
	return &netlink.NexthopInfo{Gw: net.ParseIP(gw), LinkIndex: ifindex}
}

func nextHops(spec ...any) []fib.NextHop {
	var out []fib.NextHop
	for i := 0; i < len(spec); i += 2 {
		out = append(out, fib.NextHop{Gw: netip.MustParseAddr(spec[i].(string)), Ifindex: spec[i+1].(int), Weight: 1})
	}
	return out
}

// A next hop resolves over the most specific route of the others' routes in
// the main table, the one with the lowest metric among those of its prefix;
// Vinbero's own routes are not among them. It does not resolve over the
// default route or a route it cannot forward over, and needs no resolving in
// a connected network (for IPv4, in any connected network that holds it).
func TestMainTableResolve(t *testing.T) {
	table := NewMainTable()
	for _, u := range []netlink.RouteUpdate{
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:1::/64", dev(2)),
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", func(r *netlink.Route) { via("fe80::1", 2)(r); r.Priority = 20 }),
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", func(r *netlink.Route) { via("fe80::5", 2)(r); r.Priority = 1024 }),
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::1/128", func(r *netlink.Route) {
			via("fe80::9", 2)(r)
			r.Protocol, r.Priority = unix.RTPROT_BGP, fib.RouteMetric
		}),
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::2/128", func(r *netlink.Route) { via("fe80::7", 3)(r); r.Tos = 4 }),
		mainUpdate(t, unix.RTM_NEWROUTE, "::/0", via("fe80::99", 2)),
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:dead::/48", func(r *netlink.Route) { r.Type = unix.RTN_BLACKHOLE }),
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:e::/48", func(r *netlink.Route) {
			via("fe80::1", 2)(r)
			r.Encap = &netlink.SEG6Encap{Mode: 1, Segments: []net.IP{net.ParseIP("fc00::1")}}
		}),
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:a::/48", multipath(hop("fe80::1", 2), hop("", 3), &netlink.NexthopInfo{Gw: net.ParseIP("fe80::3"), LinkIndex: 4, Flags: unix.RTNH_F_DEAD})),
		mainUpdate(t, unix.RTM_NEWROUTE, "10.0.0.0/8", dev(5)),
		mainUpdate(t, unix.RTM_NEWROUTE, "10.1.0.0/16", via("10.0.0.254", 5)),
		mainUpdate(t, unix.RTM_NEWROUTE, "192.168.0.0/16", via("10.0.0.254", 5)),
		mainUpdate(t, unix.RTM_NEWROUTE, "198.51.100.0/24", func(r *netlink.Route) {
			r.Via, r.LinkIndex = &netlink.Via{AddrFamily: unix.AF_INET6, Addr: net.ParseIP("fe80::4")}, 6
		}),
	} {
		table.Update(u)
	}
	for addr, want := range map[string][]fib.NextHop{
		"fd00:1::5":       nil,                                    // connected
		"fd00:ff::1":      nextHops("fe80::1", 2),                 // not over Vinbero's /128, nor the higher metric
		"fd00:ff::2":      nextHops("fe80::1", 2),                 // a route with a TOS is left out
		"fd00:77::1":      nil,                                    // the default route only
		"fd00:dead::1":    nil,                                    // blackhole
		"fd00:e::1":       nil,                                    // encapsulated
		"fd00:a::1":       nextHops("fe80::1", 2, "fd00:a::1", 3), // the dead next hop is left out
		"fe80::1":         nil,                                    // link-local
		"10.1.2.3":        nil,                                    // IPv4 in a connected network, behind a router too
		"192.168.1.1":     nextHops("10.0.0.254", 5),
		"198.51.100.7":    nextHops("fe80::4", 6),
		"::ffff:10.1.2.3": nil,
	} {
		if got := table.Resolve(netip.MustParseAddr(addr)); !slices.Equal(got, want) {
			t.Errorf("Resolve(%s) = %+v, want %+v", addr, got, want)
		}
	}
	if got := table.Resolve(netip.MustParseAddr("fd00:ff::1%eth0")); got != nil {
		t.Errorf("a zoned next hop resolved to %+v", got)
	}
	var none *MainTable
	if got := none.Resolve(netip.MustParseAddr("fd00:ff::1")); got != nil {
		t.Errorf("a nil table resolved to %+v", got)
	}
}

// Events change the copy as the kernel changes the table: an IPv6 event of a
// removed next hop names that next hop only, an appended IPv4 route of a
// metric that has one is not used, and the IPv4 route of another removal
// leaves the one the copy keeps. Each change names its prefix.
func TestMainTableUpdate(t *testing.T) {
	table := NewMainTable()
	addr := netip.MustParseAddr("fd00:ff::1")
	apply := func(u netlink.RouteUpdate, changes bool) {
		t.Helper()
		p, ok := table.Update(u)
		if ok != changes || ok && p != netip.MustParsePrefix(u.Dst.String()) {
			t.Errorf("Update(%v %v) = %v, %v; want a change %v", u.Type, u.Dst, p, ok, changes)
		}
	}
	apply(mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", multipath(hop("fe80::1", 2), hop("fe80::2", 3))), true)
	apply(mainUpdate(t, unix.RTM_DELROUTE, "fd00:ff::/48", via("fe80::1", 2)), true)
	if got := table.Resolve(addr); !slices.Equal(got, nextHops("fe80::2", 3)) {
		t.Errorf("after one next hop was removed: %+v", got)
	}
	if table.HasLink(2) || !table.HasLink(3) {
		t.Errorf("links 2 and 3: %v %v, want only 3", table.HasLink(2), table.HasLink(3))
	}
	apply(mainUpdate(t, unix.RTM_DELROUTE, "fd00:ff::/48", via("fe80::2", 3)), true)
	if got := table.Resolve(addr); got != nil || len(table.prefixes()) != 0 || table.HasLink(3) {
		t.Errorf("after the last next hop was removed: %+v, prefixes %v", got, table.prefixes())
	}

	v4 := netip.MustParseAddr("192.168.1.1")
	apply(mainUpdate(t, unix.RTM_NEWROUTE, "192.168.0.0/16", via("10.0.0.1", 5)), true)
	appended := mainUpdate(t, unix.RTM_NEWROUTE, "192.168.0.0/16", via("10.0.0.2", 5))
	appended.NlFlags = unix.NLM_F_APPEND
	apply(appended, false)
	apply(mainUpdate(t, unix.RTM_DELROUTE, "192.168.0.0/16", via("10.0.0.2", 5)), true)
	if got := table.Resolve(v4); !slices.Equal(got, nextHops("10.0.0.1", 5)) {
		t.Errorf("IPv4 after the alternative went: %+v", got)
	}
	apply(mainUpdate(t, unix.RTM_NEWROUTE, "192.168.0.0/16", via("10.0.0.3", 5)), true) // replaced
	if got := table.Resolve(v4); !slices.Equal(got, nextHops("10.0.0.3", 5)) {
		t.Errorf("IPv4 after a replace: %+v", got)
	}

	own := mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", func(r *netlink.Route) {
		via("fe80::1", 2)(r)
		r.Protocol, r.Priority = unix.RTPROT_BGP, fib.RouteMetric
	})
	apply(own, false)
	other := mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", func(r *netlink.Route) { via("fe80::1", 2)(r); r.Table = 100 })
	apply(other, false)
	apply(mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", func(r *netlink.Route) { r.Type = unix.RTN_UNREACHABLE }), true)
	apply(mainUpdate(t, unix.RTM_DELROUTE, "fd00:ff::/48", func(r *netlink.Route) { r.Type = unix.RTN_UNREACHABLE }), true)
	if got := table.prefixes(); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}) {
		t.Errorf("prefixes = %v", got)
	}
}

// A listing replaces the copy, the events that arrived meanwhile are applied
// on top of it, and the prefixes that differ are returned. A failed listing
// leaves the copy as it was; one that did not read encapsulations leaves its
// routes out of resolving.
func TestMainTableListing(t *testing.T) {
	table := NewMainTable()
	table.Update(mainUpdate(t, unix.RTM_NEWROUTE, "fd00:1::/64", dev(2)))
	table.Update(mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", via("fe80::1", 2)))
	table.Update(mainUpdate(t, unix.RTM_NEWROUTE, "fd00:a::/48", via("fe80::1", 2)))

	table.beginListing()
	listed := []netlink.Route{
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:1::/64", dev(2)).Route,
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:ff::/48", via("fe80::2", 2)).Route,
		mainUpdate(t, unix.RTM_NEWROUTE, "fd00:b::/48", via("fe80::1", 2)).Route,
	}
	// The event reports its change itself; the listing reports the others.
	if _, ok := table.Update(mainUpdate(t, unix.RTM_NEWROUTE, "fd00:c::/48", via("fe80::1", 2))); !ok {
		t.Error("an event during the listing changed nothing")
	}
	changed := table.endListing(listed, true, false)
	slices.SortFunc(changed, byAddr)
	want := []netip.Prefix{
		netip.MustParsePrefix("fd00:a::/48"), netip.MustParsePrefix("fd00:b::/48"), netip.MustParsePrefix("fd00:ff::/48"),
	}
	slices.SortFunc(want, byAddr)
	if !slices.Equal(changed, want) {
		t.Errorf("changed = %v, want %v", changed, want)
	}
	if got := table.Resolve(netip.MustParseAddr("fd00:c::1")); !slices.Equal(got, nextHops("fe80::1", 2)) {
		t.Errorf("the route added during the listing resolves to %+v", got)
	}

	table.beginListing()
	if changed := table.endListing(nil, false, false); changed != nil || len(table.prefixes()) != 4 {
		t.Errorf("a failed listing changed %v, left %v", changed, table.prefixes())
	}
	table.beginListing()
	table.endListing(listed, true, true)
	if got := table.Resolve(netip.MustParseAddr("fd00:ff::1")); got != nil {
		t.Errorf("a route listed without its encapsulation resolves to %+v", got)
	}
	if got := table.Resolve(netip.MustParseAddr("fd00:1::1")); got != nil {
		t.Errorf("a connected network resolves to %+v", got)
	}
}

// A link's first event, one that sets it up or down, and its deletion are
// changes; another event of the same state is not.
func TestLinkChanged(t *testing.T) {
	up := map[int]bool{}
	event := func(typ uint16, flags uint32) netlink.LinkUpdate {
		u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: typ}}
		u.Index, u.Flags = 3, flags
		return u
	}
	for i, tc := range []struct {
		u    netlink.LinkUpdate
		want bool
	}{
		{event(unix.RTM_NEWLINK, unix.IFF_UP), true},
		{event(unix.RTM_NEWLINK, unix.IFF_UP|unix.IFF_RUNNING), false},
		{event(unix.RTM_NEWLINK, 0), true},
		{event(unix.RTM_NEWLINK, 0), false},
		{event(unix.RTM_DELLINK, 0), true},
		{event(unix.RTM_NEWLINK, 0), true},
	} {
		if got := linkChanged(tc.u, up); got != tc.want {
			t.Errorf("event %d: changed = %v, want %v", i, got, tc.want)
		}
	}
}

// Against the kernel: the copy is filled before WatchMainRoutes returns, and
// follows routes that are added, replaced and removed; when a link goes down,
// the IPv4 routes the kernel removes without an event leave it, by a listing.
func TestWatchMainRoutesKeepsTable(t *testing.T) {
	inTestNetns(t)
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mt0"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"fd00:1::1/64", "10.0.0.1/24"} {
		addr, _ := netlink.ParseAddr(a)
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatal(err)
		}
	}
	idx := link.Attrs().Index
	add := func(dst, gw string) *netlink.Route {
		t.Helper()
		r := &netlink.Route{LinkIndex: idx, Dst: mustIPNet(t, dst), Gw: net.ParseIP(gw), Protocol: unix.RTPROT_STATIC}
		if err := netlink.RouteReplace(r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	add("fd00:ff::/48", "fd00:1::2")
	add("192.168.0.0/16", "10.0.0.2")

	table := NewMainTable()
	changes := make(chan MainRouteChanges, 64)
	stop, err := WatchMainRoutes(t.Context(), zap.NewNop(), table, func(c MainRouteChanges) error {
		changes <- c
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resolves := func(addr string, want []fib.NextHop) {
		t.Helper()
		var got []fib.NextHop
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if got = table.Resolve(netip.MustParseAddr(addr)); slices.Equal(got, want) {
				return
			}
		}
		t.Fatalf("Resolve(%s) = %+v, want %+v", addr, got, want)
	}
	resolves("fd00:ff::1", nextHops("fd00:1::2", idx))
	resolves("192.168.1.1", nextHops("10.0.0.2", idx))

	moved := add("fd00:ff::/48", "fd00:1::3")
	resolves("fd00:ff::1", nextHops("fd00:1::3", idx))
	if err := netlink.RouteDel(moved); err != nil {
		t.Fatal(err)
	}
	resolves("fd00:ff::1", nil)

	changedPrefix := func(p string) {
		t.Helper()
		want := netip.MustParsePrefix(p)
		for deadline := time.After(5 * time.Second); ; {
			select {
			case c := <-changes:
				if slices.Contains(c.Changed, want) {
					return
				}
			case <-deadline:
				t.Fatalf("no change of %s reported", p)
			}
		}
	}
	changedPrefix("fd00:ff::/48")
	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}
	resolves("192.168.1.1", nil)
	changedPrefix("192.168.0.0/16")
}
