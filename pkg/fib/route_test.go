package fib

import (
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func TestIPNetToPrefix(t *testing.T) {
	// A 4-in-6 net.IP must render as a plain IPv4 prefix.
	v4 := &net.IPNet{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(24, 32)}
	if p, ok := IPNetToPrefix(v4); !ok || p.String() != "10.0.0.0/24" || !p.Addr().Is4() {
		t.Errorf("IPNetToPrefix(10.0.0.0/24) = %q ok=%v is4=%v", p, ok, p.Addr().Is4())
	}
	_, v6, _ := net.ParseCIDR("2001:db8::/64")
	if p, ok := IPNetToPrefix(v6); !ok || p.String() != "2001:db8::/64" {
		t.Errorf("IPNetToPrefix(2001:db8::/64) = %q ok=%v", p, ok)
	}
}

// withTestNetns moves the calling goroutine's OS thread into a fresh
// network namespace with one up dummy interface, so route mutations
// never touch the host's real routing table. Requires CAP_NET_ADMIN
// (run via `go test -exec sudo`).
func withTestNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("netns.Get: %v", err)
	}
	ns, err := netns.New() // creates the namespace and enters it
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatalf("netns.New (needs root / CAP_NET_ADMIN): %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = orig.Close()
		_ = ns.Close()
		runtime.UnlockOSThread()
	})

	// A dummy interface with an address gives routes a valid on-link
	// nexthop scope.
	dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "fibtest0"}}
	if err := netlink.LinkAdd(dummy); err != nil {
		t.Fatalf("LinkAdd dummy: %v", err)
	}
	if err := netlink.LinkSetUp(dummy); err != nil {
		t.Fatalf("LinkSetUp: %v", err)
	}
	addr, err := netlink.ParseAddr("fd00:f1b::1/64")
	if err != nil {
		t.Fatalf("ParseAddr: %v", err)
	}
	if err := netlink.AddrAdd(dummy, addr); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
}

func TestKernelInjector_AddListDelete(t *testing.T) {
	withTestNetns(t)
	inj := NewKernelInjector()
	r := Route{
		Prefix:   netip.MustParsePrefix("fd00:dead::/64"),
		NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}},
	}
	if err := inj.Add(r); err != nil {
		t.Fatalf("Add: %v", err)
	}
	routes, err := inj.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(routes) != 1 {
		t.Fatalf("List = %d routes, want 1", len(routes))
	}
	if routes[0].Prefix != r.Prefix {
		t.Errorf("listed prefix = %s, want %s", routes[0].Prefix, r.Prefix)
	}
	if len(routes[0].NextHops) != 1 || routes[0].NextHops[0].Gw != r.NextHops[0].Gw {
		t.Errorf("listed nexthops = %v, want %v", routes[0].NextHops, r.NextHops)
	}

	if err := inj.Delete(r.Prefix); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	routes, err = inj.List()
	if err != nil {
		t.Fatalf("List after delete: %v", err)
	}
	if len(routes) != 0 {
		t.Errorf("after Delete, List = %d routes, want 0", len(routes))
	}
}

func TestKernelInjector_AddIsIdempotent(t *testing.T) {
	withTestNetns(t)
	inj := NewKernelInjector()
	r := Route{
		Prefix:   netip.MustParsePrefix("fd00:beef::/64"),
		NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}},
	}
	if err := inj.Add(r); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	if err := inj.Add(r); err != nil {
		t.Errorf("second Add (must be idempotent via RouteReplace): %v", err)
	}
}

func TestKernelInjector_DeleteAbsentIsNoop(t *testing.T) {
	withTestNetns(t)
	inj := NewKernelInjector()
	if err := inj.Delete(netip.MustParsePrefix("fd00:0:0:99::/64")); err != nil {
		t.Errorf("Delete of an absent prefix should be a no-op, got %v", err)
	}
}

// TestKernelInjector_ListFiltersByProtocol confirms List only returns
// Vinbero's RTPROT_BGP routes, not entries other daemons own.
func TestKernelInjector_ListFiltersByProtocol(t *testing.T) {
	withTestNetns(t)
	link, err := netlink.LinkByName("fibtest0")
	if err != nil {
		t.Fatalf("LinkByName: %v", err)
	}
	// A non-BGP (static) route installed directly: List must skip it.
	staticDst := &net.IPNet{IP: net.ParseIP("fd00:cafe::"), Mask: net.CIDRMask(64, 128)}
	if err := netlink.RouteAdd(&netlink.Route{
		Dst:       staticDst,
		LinkIndex: link.Attrs().Index,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_STATIC),
	}); err != nil {
		t.Fatalf("RouteAdd static: %v", err)
	}

	inj := NewKernelInjector()
	bgpPrefix := netip.MustParsePrefix("fd00:dead::/64")
	if err := inj.Add(Route{Prefix: bgpPrefix, NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}}}); err != nil {
		t.Fatalf("Add BGP route: %v", err)
	}

	routes, err := inj.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(routes) != 1 {
		t.Fatalf("List = %d routes, want 1 (BGP-only, static excluded)", len(routes))
	}
	if routes[0].Prefix != bgpPrefix {
		t.Errorf("listed prefix = %s, want %s", routes[0].Prefix, bgpPrefix)
	}
}

// TestWeightToHops pins the conversion at the netlink boundary. The kernel
// carries rtnh_hops, which is one less than the weight it documents, so
// passing a weight straight through would silently give every next hop one
// extra share.
func TestWeightToHops(t *testing.T) {
	cases := []struct{ weight, hops int }{
		{0, 0}, // unset reads as an equal share
		{1, 0},
		{2, 1},
		{16, 15},
		{-3, 0}, // nonsense weight must not underflow into a huge share
	}
	for _, c := range cases {
		if got := weightToHops(c.weight); got != c.hops {
			t.Errorf("weightToHops(%d) = %d, want %d", c.weight, got, c.hops)
		}
	}
}

// A prefix reachable through several PEs must reach the kernel as a real
// multipath route and come back describing the same next hops, weights
// included. The weight is where this is easy to get wrong: it round trips
// through rtnh_hops, which is one less.
func TestKernelInjector_MultipathRoundTrip(t *testing.T) {
	withTestNetns(t)
	inj := NewKernelInjector()

	prefix := netip.MustParsePrefix("2001:db8:abcd::/64")
	want := Route{
		Prefix: prefix,
		NextHops: []NextHop{
			{Gw: netip.MustParseAddr("fd00:f1b::2"), Weight: 1},
			{Gw: netip.MustParseAddr("fd00:f1b::3"), Weight: 3},
		},
	}
	if err := inj.Add(want); err != nil {
		t.Fatalf("Add multipath: %v", err)
	}

	routes, err := inj.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var got *Route
	for i := range routes {
		if routes[i].Prefix == prefix {
			got = &routes[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("multipath route not listed; got %v", routes)
	}
	if len(got.NextHops) != 2 {
		t.Fatalf("read back %d next hops, want 2: %+v", len(got.NextHops), got.NextHops)
	}
	byGw := map[string]int{}
	for _, nh := range got.NextHops {
		byGw[nh.Gw.String()] = nh.Weight
	}
	for _, w := range want.NextHops {
		if got := byGw[w.Gw.String()]; got != w.Weight {
			t.Errorf("next hop %s weight = %d, want %d (rtnh_hops conversion)",
				w.Gw, got, w.Weight)
		}
	}

	if err := inj.Delete(prefix); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

// One next hop must stay a plain gateway route. The kernel normalizes a
// one-element multipath to that form anyway, so encoding it as multipath
// would make the route stop comparing equal to itself after a round trip.
func TestKernelInjector_SingleNextHopIsNotMultipath(t *testing.T) {
	r := Route{
		Prefix:   netip.MustParsePrefix("2001:db8:1::/64"),
		NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}},
	}
	nl, err := toNetlinkRoute(r)
	if err != nil {
		t.Fatalf("toNetlinkRoute: %v", err)
	}
	if len(nl.MultiPath) != 0 {
		t.Errorf("single next hop encoded as multipath: %v", nl.MultiPath)
	}
	if nl.Gw == nil {
		t.Error("single next hop must set Gw")
	}
}

// A next hop with neither a gateway nor an interface has nothing for the
// kernel to resolve against. The old single-address field could not express
// it; the list can, so it has to be rejected rather than turned into an
// opaque netlink failure or a route that installs and blackholes.
func TestToNetlinkRouteRejectsUnresolvableNextHop(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:1::/64")
	gw := netip.MustParseAddr("fd00:f1b::2")

	cases := []struct {
		name    string
		hops    []NextHop
		wantErr bool
	}{
		{"empty single", []NextHop{{}}, true},
		{"empty among several", []NextHop{{Gw: gw}, {}}, true},
		{"gateway only", []NextHop{{Gw: gw}}, false},
		{"interface only", []NextHop{{Ifindex: 1}}, false},
		// No next hop at all is a directly connected route, which is a
		// different thing and stays legal.
		{"none", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := toNetlinkRoute(Route{Prefix: prefix, NextHops: c.hops})
			if c.wantErr && err == nil {
				t.Error("unresolvable next hop was accepted")
			}
			if !c.wantErr && err != nil {
				t.Errorf("valid next hop rejected: %v", err)
			}
		})
	}
}

// A dump the kernel interrupts is read again, a bounded number of times, and
// any other error is returned at once.
func TestListComplete(t *testing.T) {
	other := errors.New("netlink failed")
	for _, c := range []struct {
		name      string
		errs      []error // of each read; the last one repeats
		wantErr   error
		wantReads int
	}{
		{"complete", []error{nil}, nil, 1},
		{"interrupted twice", []error{netlink.ErrDumpInterrupted, netlink.ErrDumpInterrupted, nil}, nil, 3},
		{"always interrupted", []error{netlink.ErrDumpInterrupted}, netlink.ErrDumpInterrupted, listAttempts},
		{"another error", []error{other}, other, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			reads := 0
			_, err := listComplete(func() ([]netlink.Route, error) {
				reads++
				return nil, c.errs[min(reads, len(c.errs))-1]
			})
			if !errors.Is(err, c.wantErr) || reads != c.wantReads {
				t.Errorf("err %v after %d reads, want %v after %d", err, reads, c.wantErr, c.wantReads)
			}
		})
	}
}

// A route that netlink cannot decode does not fail the listing, in the main
// table, where Vinbero's routes are, or in another. An SRv6 route with an
// HMAC is one.
func TestKernelInjector_ListIgnoresUndecodableRoute(t *testing.T) {
	for _, table := range []string{"main", "100"} {
		t.Run(table, func(t *testing.T) {
			withTestNetns(t)
			out, err := exec.Command("ip", "-6", "route", "add", "fd00:cafe::/64", "encap", "seg6", "mode", "encap",
				"segs", "fd00:9::1", "hmac", "7", "dev", "fibtest0", "table", table).CombinedOutput()
			if err != nil {
				t.Skipf("this host cannot add an SRv6 route with an HMAC: %v: %s", err, out)
			}
			inj := NewKernelInjector()
			prefix := netip.MustParsePrefix("fd00:dead::/64")
			if err := inj.Add(Route{Prefix: prefix, NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}}}); err != nil {
				t.Fatalf("Add: %v", err)
			}
			if got, err := inj.List(); err != nil || len(got) != 1 || got[0].Prefix != prefix {
				t.Errorf("List = %v, %v; want our route", got, err)
			}
		})
	}
}

// The table, protocol and metric are documented for operators, and they are
// how a later version finds the routes this one leaves.
func TestKernelInjector_RouteAttributes(t *testing.T) {
	withTestNetns(t)
	prefix := netip.MustParsePrefix("fd00:dead::/64")
	if err := NewKernelInjector().Add(Route{Prefix: prefix, NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}}}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	got, err := netlink.RouteGet(net.ParseIP("fd00:dead::1"))
	if err != nil || len(got) != 1 {
		t.Fatalf("lookup = %v, %v; want one route", got, err)
	}
	if r := got[0]; r.Table != unix.RT_TABLE_MAIN || r.Protocol != unix.RTPROT_BGP || r.Priority != 986 {
		t.Errorf("table %d protocol %d metric %d, want main, bgp, 986", r.Table, r.Protocol, r.Priority)
	}
}

// A received default route is listed and deleted like any other.
func TestKernelInjector_DefaultRoute(t *testing.T) {
	withTestNetns(t)
	inj := NewKernelInjector()
	prefix := netip.MustParsePrefix("::/0")
	if err := inj.Add(Route{Prefix: prefix, NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}}}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got, err := inj.List(); err != nil || len(got) != 1 || got[0].Prefix != prefix {
		t.Fatalf("List = %v, %v; want the default route", got, err)
	}
	if err := inj.Delete(prefix); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, err := inj.List(); err != nil || len(got) != 0 {
		t.Errorf("List after Delete = %v, %v; want none", got, err)
	}
}

// foreignRoutes are routes to prefix that other programs could install: each
// shares the protocol, the metric or the table with a Vinbero route, and none
// shares all three. "static, our metric" uses the reserved metric: it is not
// listed or deleted on its own, but an install would replace it.
func foreignRoutes(prefix netip.Prefix) map[string]*netlink.Route {
	dst := &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), 128)}
	gw := net.ParseIP("fd00:f1b::7")
	return map[string]*netlink.Route{
		"bgp, lower metric":   {Dst: dst, Gw: gw, Protocol: unix.RTPROT_BGP, Priority: 20},
		"bgp, default metric": {Dst: dst, Gw: gw, Protocol: unix.RTPROT_BGP},
		"static":              {Dst: dst, Gw: gw, Protocol: unix.RTPROT_STATIC},
		"static, our metric":  {Dst: dst, Gw: gw, Protocol: unix.RTPROT_STATIC, Priority: RouteMetric},
		"bgp, other table":    {Dst: dst, Gw: gw, Protocol: unix.RTPROT_BGP, Priority: RouteMetric, Table: 100},
	}
}

// gateways returns the gateways of the routes to prefix in table.
func gateways(t *testing.T, prefix netip.Prefix, table int) []string {
	t.Helper()
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("list table %d: %v", table, err)
	}
	var out []string
	for _, r := range routes {
		if p, ok := IPNetToPrefix(r.Dst); ok && p == prefix {
			out = append(out, r.Gw.String())
		}
	}
	slices.Sort(out)
	return out
}

// A route another program installed is neither listed nor deleted, whether or
// not Vinbero has a route to the same prefix. Listing it would make the
// removal of an earlier run's routes act on it.
func TestKernelInjector_LeavesForeignRoutes(t *testing.T) {
	prefix := netip.MustParsePrefix("fd00:dead::/64")
	for name, foreign := range foreignRoutes(prefix) {
		t.Run(name, func(t *testing.T) {
			withTestNetns(t)
			inj := NewKernelInjector()
			table := foreign.Table
			if table == 0 {
				table = unix.RT_TABLE_MAIN
			}
			if err := netlink.RouteAdd(foreign); err != nil {
				t.Fatalf("add the foreign route: %v", err)
			}
			if got, err := inj.List(); err != nil || len(got) != 0 {
				t.Errorf("List = %v, %v; want no route", got, err)
			}
			if err := inj.Delete(prefix); err != nil {
				t.Errorf("Delete without a route of our own: %v", err)
			}
			if got := gateways(t, prefix, table); !slices.Equal(got, []string{"fd00:f1b::7"}) {
				t.Fatalf("routes after Delete = %v, want the foreign one", got)
			}
		})
	}
}

// Vinbero's route exists next to another program's route to the same prefix:
// installing, updating and deleting it leaves the other one in place.
func TestKernelInjector_OwnRouteNextToForeign(t *testing.T) {
	prefix := netip.MustParsePrefix("fd00:dead::/64")
	via := func(gw string) Route {
		return Route{Prefix: prefix, NextHops: []NextHop{{Gw: netip.MustParseAddr(gw)}}}
	}
	for _, name := range []string{"bgp, lower metric", "bgp, default metric", "static"} {
		t.Run(name, func(t *testing.T) {
			withTestNetns(t)
			inj := NewKernelInjector()
			if err := netlink.RouteAdd(foreignRoutes(prefix)[name]); err != nil {
				t.Fatalf("add the foreign route: %v", err)
			}
			for _, gw := range []string{"fd00:f1b::2", "fd00:f1b::3"} {
				if err := inj.Add(via(gw)); err != nil {
					t.Fatalf("Add via %s: %v", gw, err)
				}
				if got := gateways(t, prefix, unix.RT_TABLE_MAIN); !slices.Equal(got, []string{gw, "fd00:f1b::7"}) {
					t.Fatalf("routes after Add = %v, want ours via %s and the foreign one", got, gw)
				}
			}
			if got, err := inj.List(); err != nil || len(got) != 1 || got[0].NextHops[0].Gw.String() != "fd00:f1b::3" {
				t.Errorf("List = %v, %v; want our route only", got, err)
			}
			if err := inj.Delete(prefix); err != nil {
				t.Fatalf("Delete: %v", err)
			}
			if got := gateways(t, prefix, unix.RT_TABLE_MAIN); !slices.Equal(got, []string{"fd00:f1b::7"}) {
				t.Errorf("routes after Delete = %v, want the foreign one", got)
			}
		})
	}
}

// The BGP route is used before one to the same prefix that was added without
// a metric, and that one is used again once the BGP route is deleted.
func TestKernelInjector_PreferredOverDefaultMetric(t *testing.T) {
	withTestNetns(t)
	prefix := netip.MustParsePrefix("fd00:dead::/64")
	if err := netlink.RouteAdd(foreignRoutes(prefix)["static"]); err != nil {
		t.Fatalf("add the static route: %v", err)
	}
	lookup := func(want string) {
		t.Helper()
		got, err := netlink.RouteGet(net.ParseIP("fd00:dead::1"))
		if err != nil || len(got) != 1 || got[0].Gw.String() != want {
			t.Errorf("lookup = %v, %v; want the route via %s", got, err, want)
		}
	}
	inj := NewKernelInjector()
	if err := inj.Add(Route{Prefix: prefix, NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}}}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	lookup("fd00:f1b::2")
	if err := inj.Delete(prefix); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	lookup("fd00:f1b::7")
}
