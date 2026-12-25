package netlinkwatch

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
)

// msgTo is a unicast route of the main table to dst; edits set the rest.
func msgTo(dst string, edits ...func(*mainMsg)) mainMsg {
	p := netip.MustParsePrefix(dst)
	m := mainMsg{family: unix.AF_INET6, table: unix.RT_TABLE_MAIN, typ: unix.RTN_UNICAST, dst: p.Masked()}
	if p.Addr().Is4() {
		m.family = unix.AF_INET
	}
	for _, e := range edits {
		e(&m)
	}
	return m
}

func added(dst string, edits ...func(*mainMsg)) mainUpdate {
	return mainUpdate{typ: unix.RTM_NEWROUTE, msg: msgTo(dst, edits...)}
}

func removed(dst string, edits ...func(*mainMsg)) mainUpdate {
	return mainUpdate{typ: unix.RTM_DELROUTE, msg: msgTo(dst, edits...)}
}

func mhop(gw string, ifindex int) mainHop {
	h := mainHop{ifindex: int32(ifindex), weight: 1}
	if gw != "" {
		h.gw = netip.MustParseAddr(gw)
	}
	return h
}

func via(gw string, ifindex int) func(*mainMsg) {
	return func(m *mainMsg) { m.hops = []mainHop{mhop(gw, ifindex)} }
}

// dev is a route on link over ifindex, of the link scope for IPv4 as the
// kernel adds the route of an address.
func dev(ifindex int) func(*mainMsg) {
	return func(m *mainMsg) {
		via("", ifindex)(m)
		if m.family == unix.AF_INET {
			m.scope = unix.RT_SCOPE_LINK
		}
	}
}

func multipath(hops ...mainHop) func(*mainMsg) {
	return func(m *mainMsg) { m.hops = hops }
}

func metric(n int) func(*mainMsg) { return func(m *mainMsg) { m.metric = n } }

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
// a connected network (for IPv4, in any connected network that holds it, by
// any route).
// filledTable is a table whose copies of both families are filled, and
// empty.
func filledTable() *MainTable {
	t := NewMainTable()
	for fam := range t.fams {
		t.fams[fam] = familyCopy{mainState: newMainState(), filled: true}
	}
	return t
}

// waitFilled waits until the copy of each family of fams is filled.
func waitFilled(t *testing.T, table *MainTable, fams ...int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		table.mu.RLock()
		filled := !slices.ContainsFunc(fams, func(fam int) bool { return !table.fams[fam].filled })
		table.mu.RUnlock()
		if filled {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the copies of families %v are not filled", fams)
		}
	}
}

func TestMainTableResolve(t *testing.T) {
	table := filledTable()
	dead := mhop("fe80::3", 4)
	dead.dead = true
	for _, u := range []mainUpdate{
		added("fd00:1::/64", dev(2)),
		added("fd00:ff::/48", via("fe80::1", 2), metric(20)),
		added("fd00:ff::/48", via("fe80::5", 2), metric(1024)),
		added("fd00:ff::1/128", via("fe80::9", 2), func(m *mainMsg) { m.protocol, m.metric = unix.RTPROT_BGP, fib.RouteMetric }),
		added("fd00:ff::2/128", via("fe80::7", 3), func(m *mainMsg) { m.tos = 4 }),
		added("fd00:ff::3/128", via("fe80::7", 3), func(m *mainMsg) { m.srcLen = 64 }),
		added("::/0", via("fe80::99", 2)),
		added("fd00:dead::/48", func(m *mainMsg) { m.typ = unix.RTN_BLACKHOLE }),
		added("fd00:e::/48", via("fe80::1", 2), func(m *mainMsg) { m.encap = true }),
		added("fd00:f::/48", via("fd00:9::1", 2), func(m *mainMsg) { m.hops[0].opaque = true }),
		added("fd00:c::/48", via("fe80::1", 2), func(m *mainMsg) { m.nhid = 7 }),
		added("fe80::/64", via("fd00:ff::9", 2)), // a link-local network is left out
		added("fd00:2::/64", via("fe80::1", 2)),
		added("fd00:2::/64", dev(3)), // not a sibling: a route of its own of the same metric
		added("fd00:b::/48", func(m *mainMsg) { m.nhid = 7 }),
		added("fd00:a::/48", multipath(mhop("fe80::1", 2), mhop("", 3), dead)),
		added("::ffff:192.168.0.0/112", via("fe80::8", 2)),
		added("10.0.0.0/8", dev(5), metric(256)),
		added("10.1.0.0/16", via("10.0.0.254", 5)),
		added("192.0.2.0/24", dev(5), metric(256)),
		added("192.0.2.0/24", via("10.0.0.253", 5), metric(20)),
		added("192.168.0.0/16", via("10.0.0.254", 5)),
		added("198.51.100.0/24", via("fe80::4", 6)),
		added("203.0.113.0/24", via("", 5)), // on link, but of the global scope
		added("203.0.113.9/32", via("10.0.0.252", 5)),
	} {
		table.Update(u)
	}
	for addr, want := range map[string][]fib.NextHop{
		"fd00:1::5":          nil,                                    // connected
		"fd00:ff::1":         nextHops("fe80::1", 2),                 // not over Vinbero's /128, nor the higher metric
		"fd00:ff::2":         nextHops("fe80::1", 2),                 // a route with a TOS is left out
		"fd00:ff::3":         nextHops("fe80::1", 2),                 // and one with a source prefix
		"fd00:77::1":         nil,                                    // the default route only
		"fd00:dead::1":       nil,                                    // blackhole
		"fd00:e::1":          nil,                                    // encapsulated
		"fd00:f::1":          nil,                                    // onlink
		"fd00:b::1":          nil,                                    // a nexthop object without its next hops
		"fd00:c::1":          nextHops("fe80::1", 2),                 // a nexthop object with its next hops (nexthop_compat_mode)
		"fd00:2::1":          nil,                                    // connected by a route of the metric of a gateway route
		"fd00:a::1":          nextHops("fe80::1", 2, "fd00:a::1", 3), // the dead next hop is left out
		"fe80::1":            nil,                                    // link-local
		"::ffff:192.168.1.1": nil,                                    // IPv4-mapped: an IPv4 gateway to the kernel
		"10.1.2.3":           nil,                                    // IPv4 in a connected network, behind a router too
		"192.0.2.9":          nil,                                    // connected by a route of a higher metric
		"192.168.1.1":        nextHops("10.0.0.254", 5),
		"198.51.100.7":       nextHops("fe80::4", 6),
		"203.0.113.9":        nextHops("10.0.0.252", 5), // a device route of the global scope does not connect
	} {
		if got := table.Resolve(netip.MustParseAddr(addr)); !slices.Equal(got, want) {
			t.Errorf("Resolve(%s) = %+v, want %+v", addr, got, want)
		}
	}
	if slices.Contains(table.prefixes(), netip.MustParsePrefix("fe80::/64")) {
		t.Error("a route to a link-local network was copied")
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
// removed next hop names that next hop only; an IPv4 route appended to a
// metric that has one is an alternative, used once the first is removed, and
// a replace takes the first one's place. Each change names its prefix, other
// than the default route's.
func TestMainTableUpdate(t *testing.T) {
	table := filledTable()
	addr := netip.MustParseAddr("fd00:ff::1")
	apply := func(u mainUpdate, changes bool) {
		t.Helper()
		p, ok := table.Update(u)
		if ok != changes || ok && p != u.msg.dst {
			t.Errorf("Update(%d %v) = %v, %v; want a change %v", u.typ, u.msg.dst, p, ok, changes)
		}
	}
	apply(added("fd00:ff::/48", multipath(mhop("fe80::1", 2), mhop("fe80::2", 3))), true)
	apply(removed("fd00:ff::/48", via("fe80::1", 2)), true)
	if got := table.Resolve(addr); !slices.Equal(got, nextHops("fe80::2", 3)) {
		t.Errorf("after one next hop was removed: %+v", got)
	}
	if table.hasLink(1, 2, false) || !table.hasLink(1, 3, true) {
		t.Errorf("links 2 and 3: %v %v, want only 3", table.hasLink(1, 2, false), table.hasLink(1, 3, true))
	}
	apply(removed("fd00:ff::/48", via("fe80::2", 3)), true)
	if got := table.Resolve(addr); got != nil || len(table.prefixes()) != 0 || table.hasLink(1, 3, false) {
		t.Errorf("after the last next hop was removed: %+v, prefixes %v", got, table.prefixes())
	}

	// A connected route and a route over a gateway of the same IPv6 network
	// and metric are routes of their own: the gateway route neither hides
	// the connected one nor goes with it.
	onLink := netip.MustParseAddr("fd00:1::9")
	apply(added("fd00:1::/64", dev(2)), true)
	apply(added("fd00:1::/64", via("fe80::1", 2)), true)
	if got := table.Resolve(onLink); got != nil {
		t.Errorf("a gateway route of the metric hid the connected route: %+v", got)
	}
	apply(removed("fd00:1::/64", dev(2)), true)
	apply(added("fd00:1::/64", dev(3)), true)
	apply(removed("fd00:1::/64", dev(3)), true)
	if got := table.Resolve(onLink); !slices.Equal(got, nextHops("fe80::1", 2)) {
		t.Errorf("after the connected route was removed: %+v", got)
	}
	apply(removed("fd00:1::/64", via("fe80::1", 2)), true)

	// A sibling that cannot be resolved over keeps the route from being
	// resolved over only while it is there.
	opaque := mhop("fe80::2", 3)
	opaque.opaque = true
	apply(added("fd00:ff::/48", multipath(mhop("fe80::1", 2), opaque)), true)
	if got := table.Resolve(addr); got != nil {
		t.Errorf("resolved over an onlink sibling: %+v", got)
	}
	apply(removed("fd00:ff::/48", via("fe80::2", 3)), true)
	if got := table.Resolve(addr); !slices.Equal(got, nextHops("fe80::1", 2)) {
		t.Errorf("after the onlink sibling was removed: %+v", got)
	}
	apply(removed("fd00:ff::/48", via("fe80::1", 2)), true)

	// A gateway route with an encapsulation is a sibling too: its event alone
	// has it at the top level, the event of a sibling appended to it in the
	// multipath attribute.
	encapHop := mhop("fe80::3", 2)
	encapHop.opaque = true
	encap := func(m *mainMsg) { m.encap = true }
	apply(added("fd00:ff::/48", via("fe80::3", 2), encap), true)
	apply(added("fd00:ff::/48", multipath(mhop("fe80::1", 2), encapHop)), true)
	apply(removed("fd00:ff::/48", via("fe80::3", 2), encap), true)
	if got := table.Resolve(addr); !slices.Equal(got, nextHops("fe80::1", 2)) {
		t.Errorf("after the encapsulated sibling was removed: %+v", got)
	}
	apply(removed("fd00:ff::/48", via("fe80::1", 2)), true)
	if got := table.prefixes(); len(got) != 0 {
		t.Errorf("left %v", got)
	}

	v4 := netip.MustParseAddr("192.168.1.1")
	resolves := func(want []fib.NextHop) {
		t.Helper()
		if got := table.Resolve(v4); !slices.Equal(got, want) {
			t.Errorf("Resolve(%s) = %+v, want %+v", v4, got, want)
		}
	}
	apply(added("192.168.0.0/16", via("10.0.0.1", 5)), true)
	appended := added("192.168.0.0/16", via("10.0.0.2", 5))
	appended.nlflags = unix.NLM_F_APPEND
	apply(appended, true)
	resolves(nextHops("10.0.0.1", 5))
	apply(removed("192.168.0.0/16", via("10.0.0.1", 5)), true)
	resolves(nextHops("10.0.0.2", 5))
	replaced := added("192.168.0.0/16", via("10.0.0.3", 5))
	replaced.nlflags = unix.NLM_F_REPLACE
	apply(replaced, true)
	resolves(nextHops("10.0.0.3", 5))
	apply(added("192.168.0.0/16", via("10.0.0.4", 5)), true) // prepended
	resolves(nextHops("10.0.0.4", 5))
	apply(removed("192.168.0.0/16", via("10.0.0.9", 5)), true) // not there
	resolves(nextHops("10.0.0.4", 5))
	apply(removed("192.168.0.0/16", via("10.0.0.4", 5)), true)
	apply(removed("192.168.0.0/16", via("10.0.0.3", 5)), true)
	resolves(nil)

	// The kernel holds an IPv4 route of a metric once, as told apart by all
	// it keeps of it: an event of one the copy has changes nothing, and two
	// that differ in their protocol only are two routes.
	apply(added("192.168.0.0/16", via("10.0.0.1", 5)), true)
	again := added("192.168.0.0/16", via("10.0.0.1", 5))
	again.nlflags = unix.NLM_F_APPEND
	apply(again, true)
	static := added("192.168.0.0/16", via("10.0.0.1", 5), func(m *mainMsg) { m.protocol = unix.RTPROT_STATIC })
	static.nlflags = unix.NLM_F_APPEND
	apply(static, true)
	apply(removed("192.168.0.0/16", via("10.0.0.1", 5), func(m *mainMsg) { m.protocol = unix.RTPROT_STATIC }), true)
	resolves(nextHops("10.0.0.1", 5))
	apply(removed("192.168.0.0/16", via("10.0.0.1", 5)), true)
	resolves(nil)

	own := added("fd00:ff::/48", via("fe80::1", 2), func(m *mainMsg) { m.protocol, m.metric = unix.RTPROT_BGP, fib.RouteMetric })
	apply(own, false)
	apply(added("fd00:ff::/48", via("fe80::1", 2), func(m *mainMsg) { m.table = 100 }), false)
	apply(added("::/0", via("fe80::1", 2)), false)
	apply(added("fd00:ff::/48", func(m *mainMsg) { m.typ = unix.RTN_UNREACHABLE }), true)
	apply(removed("fd00:ff::/48", func(m *mainMsg) { m.typ = unix.RTN_UNREACHABLE }), true)
	if got := table.prefixes(); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("::/0")}) {
		t.Errorf("prefixes = %v", got)
	}
}

// A listing replaces the copy, keeping the order of the routes of a metric,
// the events that arrived meanwhile are applied on top of it, and the
// prefixes that differ are returned. A failed listing leaves the copy as it
// was.
func TestMainTableListing(t *testing.T) {
	table := filledTable()
	table.Update(added("fd00:1::/64", dev(2)))
	table.Update(added("fd00:ff::/48", via("fe80::1", 2)))
	table.Update(added("fd00:a::/48", via("fe80::1", 2)))

	table.beginListing(1)
	listed := []mainMsg{
		msgTo("fd00:1::/64", dev(2)),
		msgTo("fd00:ff::/48", via("fe80::2", 2)),
		msgTo("fd00:b::/48", via("fe80::1", 2)),
		msgTo("::/0", via("fe80::1", 2)),
		msgTo("192.168.0.0/16", via("10.0.0.1", 5)), // of the other family
	}
	// An event during the listing is reported, and applied, and reported
	// again, once the listing is done; until then the copy stays as it was.
	if _, ok := table.Update(added("fd00:c::/48", via("fe80::1", 2))); !ok {
		t.Error("an event during the listing changed nothing")
	}
	if got := table.Resolve(netip.MustParseAddr("fd00:a::1")); !slices.Equal(got, nextHops("fe80::1", 2)) {
		t.Errorf("during the listing the copy resolves to %+v", got)
	}
	changed, anyRemoved := table.endListing(1, listed, true)
	if anyRemoved {
		t.Error("a listing without a removal reported one")
	}
	slices.SortFunc(changed, byAddr)
	want := []netip.Prefix{
		netip.MustParsePrefix("fd00:a::/48"), netip.MustParsePrefix("fd00:b::/48"), netip.MustParsePrefix("fd00:c::/48"),
		netip.MustParsePrefix("fd00:ff::/48"),
	}
	if !slices.Equal(changed, want) {
		t.Errorf("changed = %v, want %v", changed, want)
	}
	if got := table.Resolve(netip.MustParseAddr("fd00:c::1")); !slices.Equal(got, nextHops("fe80::1", 2)) {
		t.Errorf("the route added during the listing resolves to %+v", got)
	}
	if got := table.Resolve(netip.MustParseAddr("192.168.1.1")); got != nil {
		t.Errorf("an IPv4 route of the IPv6 listing resolves to %+v", got)
	}
	table.beginListing(1)
	table.Update(added("fd00:d::/48", via("fe80::1", 2)))
	if changed, _ := table.endListing(1, nil, false); !slices.Equal(changed, []netip.Prefix{netip.MustParsePrefix("fd00:d::/48")}) ||
		len(table.prefixes()) != 6 {
		t.Errorf("a failed listing changed %v, left %v", changed, table.prefixes())
	}

	// A copy that is not filled resolves nothing and keeps no event; the
	// listing that fills it reports the family's default prefix, and an event
	// of a route it has already is not applied twice.
	table.drop(0)
	if _, ok := table.Update(added("10.1.0.0/16", via("10.0.0.1", 5))); ok {
		t.Error("an event changed a copy that is not filled")
	}
	table.beginListing(0)
	appended := added("192.168.0.0/16", via("10.0.0.2", 5))
	appended.nlflags = unix.NLM_F_APPEND
	table.Update(appended)
	changed, _ = table.endListing(0, []mainMsg{
		msgTo("192.168.0.0/16", via("10.0.0.1", 5)),
		msgTo("192.168.0.0/16", via("10.0.0.2", 5)),
	}, true)
	if !slices.Equal(changed, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) {
		t.Errorf("the listing that filled the IPv4 copy changed %v, want 0.0.0.0/0", changed)
	}
	if got := table.Resolve(netip.MustParseAddr("192.168.1.1")); !slices.Equal(got, nextHops("10.0.0.1", 5)) {
		t.Errorf("the first IPv4 route listed resolves to %+v", got)
	}
	table.Update(removed("192.168.0.0/16", via("10.0.0.2", 5)))
	table.Update(removed("192.168.0.0/16", via("10.0.0.1", 5)))
	if got := table.Resolve(netip.MustParseAddr("192.168.1.1")); got != nil {
		t.Errorf("the IPv4 routes removed after the listing resolve to %+v", got)
	}
	if table.Resolve(netip.MustParseAddr("10.1.0.1")) != nil {
		t.Error("the event before the IPv4 listing was applied")
	}
}

// A failed listing of a copy not filled yet, at first or after a drop, leaves
// it empty and reports nothing, though events arrived meanwhile; the next
// listing fills it and reports the family's default prefix. A removal
// during a listing is reported.
func TestMainTableFailedFill(t *testing.T) {
	for fam, u := range []mainUpdate{
		added("10.0.0.0/24", via("192.0.2.1", 2)),
		added("2001:db8::/64", via("fe80::1", 2)),
	} {
		table := NewMainTable()
		for range 2 {
			table.beginListing(fam)
			table.Update(u)
			if changed, _ := table.endListing(fam, nil, false); changed != nil || len(table.prefixes()) != 0 || table.fams[fam].filled {
				t.Errorf("family %d: a failed fill changed %v, left %v", fam, changed, table.prefixes())
			}
			table.beginListing(fam)
			gone := u
			gone.typ = unix.RTM_DELROUTE
			table.Update(gone)
			changed, anyRemoved := table.endListing(fam, []mainMsg{u.msg}, true)
			if want := netip.PrefixFrom(zeroAddr(familyAF(fam)), 0); !slices.Equal(changed, []netip.Prefix{want}) || !anyRemoved {
				t.Errorf("family %d: the fill changed %v, removed %v; want %v, true", fam, changed, anyRemoved, want)
			}
			if !table.fams[fam].filled || len(table.prefixes()) != 0 {
				t.Errorf("family %d: after the fill, prefixes %v", fam, table.prefixes())
			}
			table.drop(fam)
		}
	}
}

// A next hop waits for its family's copy until a listing fills it; one
// Resolve does not look up never does.
func TestMainTableWaits(t *testing.T) {
	table := NewMainTable()
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	if !table.Waits(v4) || !table.Waits(v6) || table.Waits(netip.MustParseAddr("fe80::1")) || table.Waits(netip.Addr{}) {
		t.Fatal("an empty table: Waits is not true for the next hops it looks up only")
	}
	table.beginListing(0)
	table.endListing(0, nil, true)
	if table.Waits(v4) || !table.Waits(v6) {
		t.Error("after the IPv4 copy is filled, an IPv4 next hop still waits, or an IPv6 one does not")
	}
	if (*MainTable)(nil).Waits(v4) {
		t.Error("a nil table waits")
	}
}

// A route over a nexthop object that is replaced in place, which the kernel
// sends again with NLM_F_REPLACE, takes the place of the route over that
// object, not of the first route of its metric: a connected route of the
// prefix and metric stays. A replace of a route not over an object, or over
// one no route of the metric goes over, still takes the first one's place,
// and an IPv6 route over an object is removed by its own object.
func TestMainTableNexthopObjectReplaced(t *testing.T) {
	nhid := func(id uint32) func(*mainMsg) { return func(m *mainMsg) { m.nhid = id } }
	flagged := func(u mainUpdate, flags uint16) mainUpdate {
		u.nlflags = flags
		return u
	}
	replaced := func(u mainUpdate) mainUpdate { return flagged(u, unix.NLM_F_REPLACE) }
	for _, tc := range []struct {
		name, prefix, onLink, gw1, gw2 string
	}{
		{"IPv4", "192.168.0.0/16", "192.168.1.1", "10.0.0.2", "10.0.0.3"},
		{"IPv6", "2001:db8::/64", "2001:db8::9", "fd00:1::2", "fd00:1::3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := filledTable()
			addr := netip.MustParseAddr(tc.onLink)
			table.Update(added(tc.prefix, dev(2)))
			table.Update(flagged(added(tc.prefix, via(tc.gw1, 3), nhid(5)), unix.NLM_F_APPEND))
			table.Update(replaced(added(tc.prefix, via(tc.gw2, 3), nhid(5))))
			if got := table.Resolve(addr); got != nil {
				t.Errorf("after the object was replaced, Resolve(%s) = %+v, want nil: the connected route is gone", addr, got)
			}
			fam := familyIndex(addr)
			table.mu.RLock()
			rs := slices.Clone(table.fams[fam].routes[netip.MustParsePrefix(tc.prefix)])
			table.mu.RUnlock()
			if len(rs) != 2 || rs[0].nhid != 0 || rs[1].nhid != 5 || rs[1].hops[0].gw != netip.MustParseAddr(tc.gw2) {
				t.Errorf("routes %+v, want the connected one and the one over object 5 via %s", rs, tc.gw2)
			}
			if table.fams[fam].links[3] != 1 {
				t.Errorf("next hops over link 3: %d, want 1", table.fams[fam].links[3])
			}
			table.Update(replaced(added(tc.prefix, via(tc.gw1, 3), nhid(6))))
			if got := table.Resolve(addr); !slices.Equal(got, nextHops(tc.gw1, 3)) {
				t.Errorf("a replace over another object: Resolve(%s) = %+v, want over %s", addr, got, tc.gw1)
			}
			if fam == 1 {
				// The removal of one of two routes over different objects
				// with the same next hops leaves the other.
				table.Update(flagged(added(tc.prefix, via(tc.gw1, 3), nhid(7)), unix.NLM_F_APPEND))
				table.Update(removed(tc.prefix, via(tc.gw1, 3), nhid(7)))
				table.mu.RLock()
				rs := slices.Clone(table.fams[fam].routes[netip.MustParsePrefix(tc.prefix)])
				table.mu.RUnlock()
				if len(rs) != 2 || rs[0].nhid != 6 || rs[1].nhid != 5 {
					t.Errorf("after the route over object 7 was removed: %+v, want those over 6 and 5", rs)
				}
			}
		})
	}
}

// A route over a nexthop object is the route over that object, whatever
// next hops and type its events spell out: a removal with the object's next hops of
// now, after a member of its group was deleted without a route event,
// removes it, and an event of it from before a listing that spells out the
// object's later next hops adds no second one.
func TestMainTableRouteOverObjectByObject(t *testing.T) {
	nhid := func(m *mainMsg) { m.nhid = 5 }
	flagged := func(u mainUpdate, flags uint16) mainUpdate {
		u.nlflags = flags
		return u
	}
	replaced := func(u mainUpdate) mainUpdate { return flagged(u, unix.NLM_F_REPLACE) }
	for _, tc := range []struct{ name, prefix, gw1, gw2 string }{
		{"IPv4", "192.168.0.0/16", "10.0.0.2", "10.0.0.3"},
		{"IPv6", "2001:db8::/64", "fd00:1::2", "fd00:1::3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := filledTable()
			fam := familyIndex(netip.MustParsePrefix(tc.prefix).Addr())
			both := multipath(mhop(tc.gw1, 3), mhop(tc.gw2, 3))
			table.Update(added(tc.prefix, both, nhid))
			table.Update(removed(tc.prefix, via(tc.gw1, 3), nhid))
			if len(table.prefixes()) != 0 || len(table.fams[fam].links) != 0 {
				t.Fatalf("after the removal: prefixes %v, links %v", table.prefixes(), table.fams[fam].links)
			}

			// The object is replaced by a blackhole one: the kernel then
			// gives its routes that type.
			table.Update(flagged(added(tc.prefix, dev(2)), unix.NLM_F_APPEND))
			table.Update(flagged(added(tc.prefix, via(tc.gw1, 3), nhid), unix.NLM_F_APPEND))
			table.Update(replaced(added(tc.prefix, nhid, func(m *mainMsg) { m.typ = unix.RTN_BLACKHOLE })))
			table.Update(removed(tc.prefix, dev(2)))
			table.Update(removed(tc.prefix, nhid, func(m *mainMsg) { m.typ = unix.RTN_BLACKHOLE }))
			if len(table.prefixes()) != 0 {
				t.Fatalf("after the routes were removed: routes %+v", table.fams[fam].routes)
			}
			if fam == 0 {
				// An unreachable route over the object is a route of its own.
				unreachable := func(m *mainMsg) { m.typ = unix.RTN_UNREACHABLE }
				table.Update(added(tc.prefix, via(tc.gw1, 3), nhid))
				table.Update(flagged(added(tc.prefix, via(tc.gw1, 3), nhid, unreachable), unix.NLM_F_APPEND))
				table.Update(removed(tc.prefix, via(tc.gw1, 3), nhid, unreachable))
				if got := table.Resolve(netip.MustParseAddr("192.168.1.1")); !slices.Equal(got, nextHops(tc.gw1, 3)) {
					t.Errorf("after the unreachable route was removed: Resolve = %+v, want over %s", got, tc.gw1)
				}
				// Both routes over the object, of either type, turn blackhole
				// with it, and back.
				table.Update(flagged(added(tc.prefix, via(tc.gw1, 3), nhid, unreachable), unix.NLM_F_APPEND))
				blackhole := func(m *mainMsg) { m.typ = unix.RTN_BLACKHOLE }
				table.Update(replaced(added(tc.prefix, nhid, blackhole)))
				table.Update(replaced(added(tc.prefix, nhid, blackhole)))
				rs := table.fams[fam].routes[netip.MustParsePrefix(tc.prefix)]
				if len(rs) != 2 || rs[0].typ != unix.RTN_BLACKHOLE || rs[1].typ != unix.RTN_BLACKHOLE || table.fams[fam].links[3] != 0 {
					t.Errorf("after the object turned blackhole: %+v, links %v", rs, table.fams[fam].links)
				}
				table.Update(replaced(added(tc.prefix, via(tc.gw1, 3), nhid)))
				table.Update(replaced(added(tc.prefix, via(tc.gw1, 3), nhid, unreachable)))
				if got := table.Resolve(netip.MustParseAddr("192.168.1.1")); !slices.Equal(got, nextHops(tc.gw1, 3)) {
					t.Errorf("after the object turned back: Resolve = %+v, want over %s", got, tc.gw1)
				}
				table.Update(removed(tc.prefix, via(tc.gw1, 3), nhid, unreachable))
				table.Update(removed(tc.prefix, via(tc.gw1, 3), nhid))
			}

			table.beginListing(fam)
			table.Update(added(tc.prefix, via(tc.gw1, 3), nhid))
			listed := msgTo(tc.prefix, via(tc.gw2, 3), nhid)
			table.endListing(fam, []mainMsg{listed}, true)
			table.mu.RLock()
			rs := slices.Clone(table.fams[fam].routes[netip.MustParsePrefix(tc.prefix)])
			table.mu.RUnlock()
			if len(rs) != 1 || rs[0].hops[0].gw != netip.MustParseAddr(tc.gw2) {
				t.Errorf("after the listing: %+v, want the one route over the object as listed", rs)
			}
		})
	}
}

// rtAttr is a route attribute as the kernel sends it.
func rtAttr(typ int, v []byte) []byte { return nl.NewRtAttr(typ, v).Serialize() }

func u32(n uint32) []byte {
	b := make([]byte, 4)
	nl.NativeEndian().PutUint32(b, n)
	return b
}

// rtNexthop is one next hop of RTA_MULTIPATH with its attributes.
func rtNexthop(ifindex int, flags uint8, attrs ...[]byte) []byte {
	body := slices.Concat(attrs...)
	b := make([]byte, unix.SizeofRtNexthop, unix.SizeofRtNexthop+len(body))
	nl.NativeEndian().PutUint16(b[0:], uint16(unix.SizeofRtNexthop+len(body)))
	b[2] = flags
	nl.NativeEndian().PutUint32(b[4:], uint32(ifindex))
	return append(b, body...)
}

// A route message is decoded with what the library leaves out: the source
// prefix, an encapsulation of one next hop, the onlink flag, and an
// IPv4-mapped destination as an IPv6 one.
func TestDecodeMainMsg(t *testing.T) {
	rtm := func(family, dstLen, srcLen uint8, flags uint32) []byte {
		m := nl.NewRtMsg()
		m.Family, m.Dst_len, m.Src_len, m.Table, m.Type, m.Flags = family, dstLen, srcLen, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, flags
		return m.Serialize()
	}
	gw := func(s string) []byte { return rtAttr(unix.RTA_GATEWAY, netip.MustParseAddr(s).AsSlice()) }
	v6 := slices.Concat(rtm(unix.AF_INET6, 48, 64, 0),
		rtAttr(unix.RTA_DST, netip.MustParseAddr("fd00:ff::").AsSlice()),
		rtAttr(unix.RTA_PRIORITY, u32(20)),
		rtAttr(unix.RTA_TABLE, u32(unix.RT_TABLE_MAIN)),
		rtAttr(unix.RTA_MULTIPATH, slices.Concat(
			rtNexthop(2, 0, gw("fe80::1")),
			rtNexthop(3, unix.RTNH_F_DEAD|unix.RTNH_F_ONLINK, gw("fe80::2"), rtAttr(unix.RTA_ENCAP, []byte{0, 0, 0, 0})),
		)))
	msg, ok, err := decodeMainMsg(v6)
	if err != nil || !ok {
		t.Fatalf("decodeMainMsg = %v, %v", ok, err)
	}
	dead := mhop("fe80::2", 3)
	dead.dead, dead.opaque = true, true
	if msg.dst != netip.MustParsePrefix("fd00:ff::/48") || msg.srcLen != 64 || msg.metric != 20 || msg.encap || msg.onlink ||
		!slices.Equal(msg.hops, []mainHop{mhop("fe80::1", 2), dead}) {
		t.Errorf("decoded %+v", msg)
	}

	via4 := slices.Concat(rtm(unix.AF_INET, 24, 0, unix.RTNH_F_ONLINK),
		rtAttr(unix.RTA_DST, []byte{198, 51, 100, 0}),
		rtAttr(unix.RTA_OIF, u32(6)),
		rtAttr(unix.RTA_PREFSRC, []byte{192, 0, 2, 1}),
		rtAttr(rtaNHID, u32(5)),
		rtAttr(unix.RTA_VIA, append([]byte{unix.AF_INET6, 0}, netip.MustParseAddr("fe80::4").AsSlice()...)))
	if msg, _, err = decodeMainMsg(via4); err != nil || msg.dst != netip.MustParsePrefix("198.51.100.0/24") || !msg.onlink || msg.nhid != 5 ||
		msg.prefsrc != netip.MustParseAddr("192.0.2.1") || !slices.Equal(msg.hops, []mainHop{mhop("fe80::4", 6)}) {
		t.Errorf("decoded %+v, %v", msg, err)
	}

	mapped := slices.Concat(rtm(unix.AF_INET6, 128, 0, 0), rtAttr(unix.RTA_DST, netip.MustParseAddr("::ffff:192.0.2.1").AsSlice()))
	if msg, _, err = decodeMainMsg(mapped); err != nil || msg.dst != netip.MustParsePrefix("::ffff:192.0.2.1/128") {
		t.Errorf("decoded %+v, %v", msg, err)
	}
	if _, _, err := decodeMainMsg(slices.Concat(rtm(unix.AF_INET, 33, 0, 0), rtAttr(unix.RTA_DST, []byte{10, 0, 0, 0}))); err == nil {
		t.Error("a prefix length beyond the address decoded")
	}
	if _, ok, err := decodeMainMsg(rtm(unix.AF_MPLS, 20, 0, 0)); ok || err != nil {
		t.Errorf("an MPLS route decoded: %v %v", ok, err)
	}
}

// A route over a link set down lately, and a listing that still holds one,
// have the table listed again: the route may have been removed after the
// link event was read.
func TestRouteOverDownLink(t *testing.T) {
	w := newMainRouteWatch(0, zap.NewNop(), nil)
	w.table = filledTable()
	w.markLink(7, true)
	if !w.overDownLink(0, []mainHop{mhop("10.0.0.1", 7)}) || w.overDownLink(0, []mainHop{mhop("10.0.0.1", 8)}) {
		t.Error("over a link set down: want only link 7")
	}
	if got := w.downLinks(); !slices.Equal(got, []int{7}) {
		t.Errorf("down links %v, want [7]", got)
	}
	// Up again, the link still has a route over it listed again, whose event
	// may come after the kernel removed it, but no longer has a listing
	// checked again.
	w.markLink(7, false)
	if !w.overDownLink(0, []mainHop{mhop("10.0.0.1", 7)}) {
		t.Error("link 7 set up again right after it was set down")
	}
	if got := w.downLinks(); len(got) != 0 {
		t.Errorf("down links %v after link 7 is up again", got)
	}
	w.markLink(8, false)
	if w.overDownLink(0, []mainHop{mhop("10.0.0.1", 8)}) {
		t.Error("link 8 was not set down")
	}
	updates := make(chan mainUpdate, 1)
	updates <- added("192.168.0.0/16", via("10.0.0.1", 7), func(m *mainMsg) { m.table = 100 })
	close(updates)
	w.readTable(context.Background(), 0, updates)
	if _, relist, _ := w.take(); relist[0] {
		t.Error("a route of another table over a link set down asked for a listing")
	}
	updates = make(chan mainUpdate, 1)
	updates <- added("192.168.0.0/16", via("10.0.0.1", 7))
	close(updates)
	w.readTable(context.Background(), 0, updates)
	if _, relist, settle := w.take(); !relist[0] || !settle[0] || relist[1] {
		t.Error("a route over a link set down did not ask for a listing")
	}

	// Links set down before downFor are forgotten with the next link event.
	w.down[9] = linkDown{at: time.Now().Add(-downFor), down: true}
	w.markLink(10, false)
	if _, ok := w.down[9]; ok {
		t.Error("a link set down long ago is still recorded")
	}
}

// A link's first event, one that sets it up or down or changes its carrier,
// and its deletion are changes; another event of the same state is not.
func TestLinkChanged(t *testing.T) {
	up := map[int]uint32{}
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
		{event(unix.RTM_NEWLINK, unix.IFF_UP|unix.IFF_LOWER_UP), true},
		{event(unix.RTM_NEWLINK, unix.IFF_UP), true},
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

// A link that loses its carrier has the table listed again when the copy
// routes over it, but is not taken for a link set down: the kernel keeps its
// routes, so a listing that still has them is not checked again.
func TestCarrierLossListsAgain(t *testing.T) {
	w := newMainRouteWatch(0, zap.NewNop(), nil)
	w.table = filledTable()
	w.table.Update(added("192.168.0.0/16", via("10.0.0.1", 4)))
	updates := make(chan netlink.LinkUpdate, 2)
	for _, flags := range []uint32{unix.IFF_UP | unix.IFF_LOWER_UP, unix.IFF_UP} {
		u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
		u.Index, u.Flags = 4, flags
		updates <- u
	}
	close(updates)
	w.readLinks(context.Background(), updates, map[int]uint32{})
	if _, relist, _ := w.take(); !relist[0] || relist[1] {
		t.Error("a carrier loss did not ask for a listing")
	}
	if got := w.downLinks(); len(got) != 0 {
		t.Errorf("down links %v after a carrier loss", got)
	}
}

// Against the kernel: the copy of a family is filled once a next hop of it is
// held, and follows routes that are added, replaced and removed; when a link
// goes down, the IPv4 routes the kernel removes without an event leave it, by
// a listing.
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
	table.Hold(netip.MustParseAddr("fd00:ff::1"))
	table.Hold(netip.MustParseAddr("192.168.1.1"))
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

	waitChanged(t, changes, "fd00:ff::/48")
	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}
	resolves("192.168.1.1", nil)
	waitChanged(t, changes, "192.168.0.0/16")
}

// waitChanged waits until changes report a change of p.
func waitChanged(t *testing.T, changes <-chan MainRouteChanges, p string) {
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

// Against the kernel: the copy kept from the events of IPv6 routes of one
// network and metric, a connected one among them, and of IPv4 routes
// appended and removed, is what a listing of the table makes of it.
func TestMainTableEventsMatchListing(t *testing.T) {
	inTestNetns(t)
	for _, l := range []struct{ name, v6, v4 string }{{"mt0", "fd00:1::1/64", "10.0.0.1/24"}, {"mt1", "fd00:2::1/64", "10.0.1.1/24"}} {
		ip(t, "link", "add", l.name, "type", "dummy")
		ip(t, "link", "set", l.name, "up")
		ip(t, "-6", "addr", "add", l.v6, "dev", l.name, "nodad")
		ip(t, "addr", "add", l.v4, "dev", l.name)
	}
	table := NewMainTable()
	stop, err := WatchMainRoutes(t.Context(), zap.NewNop(), table, func(MainRouteChanges) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	table.Hold(netip.MustParseAddr("fd00:ff::1"))
	table.Hold(netip.MustParseAddr("192.168.1.1"))
	waitFilled(t, table, 0, 1)
	mt1, err := netlink.LinkByName("mt1")
	if err != nil {
		t.Fatal(err)
	}
	// A gateway route of the connected network's metric, and siblings.
	ip(t, "-6", "route", "append", "fd00:1::/64", "via", "fd00:2::2", "dev", "mt1", "metric", "256", "proto", "static")
	ip(t, "-6", "route", "add", "fd00:ff::/48", "via", "fd00:2::2", "dev", "mt1", "proto", "static")
	ip(t, "-6", "route", "append", "fd00:ff::/48", "via", "fd00:2::3", "dev", "mt1", "proto", "static")
	ip(t, "route", "add", "192.168.0.0/16", "via", "10.0.1.2", "proto", "static")
	ip(t, "route", "append", "192.168.0.0/16", "via", "10.0.1.3")
	ip(t, "route", "append", "192.168.0.0/16", "via", "10.0.1.4", "proto", "static")
	ip(t, "route", "del", "192.168.0.0/16", "via", "10.0.1.2", "proto", "static")
	// A replace by a route of the other kind, sibling or not, takes the first
	// route's place.
	ip(t, "-6", "route", "add", "fd00:dd::/48", "dev", "mt0", "proto", "static")
	ip(t, "-6", "route", "replace", "fd00:dd::/48", "via", "fd00:2::2", "dev", "mt1", "proto", "static")
	ip(t, "-6", "route", "add", "fd00:cc::/48", "via", "fd00:2::2", "dev", "mt1", "proto", "static")
	ip(t, "-6", "route", "append", "fd00:cc::/48", "via", "fd00:2::3", "dev", "mt1", "proto", "static")
	ip(t, "-6", "route", "replace", "fd00:cc::/48", "dev", "mt0", "proto", "static")
	ip(t, "-6", "route", "add", "fd00:ee::/48", "via", "fd00:2::2", "dev", "mt1", "proto", "static")
	ip(t, "-6", "route", "del", "fd00:ee::/48") // a last event to wait for

	for deadline := time.Now().Add(5 * time.Second); table.Resolve(netip.MustParseAddr("fd00:ee::1")) != nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the copy did not follow the events")
		}
	}
	idx := mt1.Attrs().Index
	for addr, want := range map[string][]fib.NextHop{
		"fd00:1::9":   nil, // connected, beside the gateway route
		"fd00:ff::1":  nextHops("fd00:2::2", idx, "fd00:2::3", idx),
		"fd00:dd::1":  nextHops("fd00:2::2", idx),
		"fd00:cc::1":  nil, // on link
		"192.168.1.1": nextHops("10.0.1.3", idx),
	} {
		if got := table.Resolve(netip.MustParseAddr(addr)); !slices.Equal(got, want) {
			t.Errorf("Resolve(%s) = %+v, want %+v", addr, got, want)
		}
	}
	for fam := range table.fams {
		table.beginListing(fam)
		listed, err := listMainTable(familyAF(fam))
		if err != nil {
			t.Fatal(err)
		}
		if changed, _ := table.endListing(fam, listed, true); len(changed) != 0 {
			t.Errorf("a listing changed %v", changed)
		}
	}
	ip(t, "-6", "route", "del", "fd00:1::/64", "dev", "mt0")
	for deadline := time.Now().Add(5 * time.Second); !slices.Equal(table.Resolve(netip.MustParseAddr("fd00:1::9")), nextHops("fd00:2::2", idx)); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("with the connected route gone, Resolve = %+v", table.Resolve(netip.MustParseAddr("fd00:1::9")))
		}
	}
}

// Against the kernel: no family is copied, subscribed to or listed while no
// next hop of it is held. The first one held has its family listed, which
// reports the family's default prefix; a next hop released and held again
// within keepFor lists nothing, and keepFor after the last one is released
// the copy is dropped, to be listed again for the next one held.
func TestMainTableKeptWhileHeld(t *testing.T) {
	inTestNetns(t)
	ip(t, "link", "add", "mt0", "type", "dummy")
	ip(t, "link", "set", "mt0", "up")
	ip(t, "-6", "addr", "add", "fd00:1::1/64", "dev", "mt0", "nodad")
	ip(t, "addr", "add", "10.0.0.1/24", "dev", "mt0")
	ip(t, "-6", "route", "add", "fd00:ff::/48", "via", "fd00:1::2", "proto", "static")
	ip(t, "route", "add", "192.168.0.0/16", "via", "10.0.0.2", "proto", "static")
	mt0, err := netlink.LinkByName("mt0")
	if err != nil {
		t.Fatal(err)
	}
	idx := mt0.Attrs().Index

	table := NewMainTable()
	table.keepFor = 300 * time.Millisecond
	changes := make(chan MainRouteChanges, 64)
	stop, err := WatchMainRoutes(t.Context(), zap.NewNop(), table, func(c MainRouteChanges) error {
		changes <- c
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	listings := func() [2]int {
		table.mu.RLock()
		defer table.mu.RUnlock()
		return table.listings
	}
	ip(t, "-6", "route", "add", "fd00:ee::/48", "via", "fd00:1::2", "proto", "static")
	time.Sleep(200 * time.Millisecond)
	if n := listings(); n != [2]int{} || len(table.prefixes()) != 0 {
		t.Fatalf("without a next hop held: listings %v, prefixes %v", n, table.prefixes())
	}
	for len(changes) > 0 {
		if c := <-changes; len(c.Changed) > 0 {
			t.Errorf("a change of a family not copied: %v", c.Changed)
		}
	}

	loopback := netip.MustParseAddr("fd00:ff::1")
	table.Hold(loopback)
	waitFilled(t, table, 1)
	if got := table.Resolve(loopback); !slices.Equal(got, nextHops("fd00:1::2", idx)) {
		t.Errorf("Resolve(%s) = %+v", loopback, got)
	}
	if got := table.Resolve(netip.MustParseAddr("192.168.1.1")); got != nil || listings()[0] != 0 {
		t.Errorf("IPv4 without a next hop held: resolves to %+v, listings %v", got, listings())
	}
	waitChanged(t, changes, "::/0")
	// A flap within keepFor.
	table.Release(loopback)
	table.Hold(loopback)
	time.Sleep(2 * table.keepFor)
	if got := table.Resolve(loopback); listings() != [2]int{0, 1} || got == nil {
		t.Errorf("after a flap: listings %v, Resolve = %+v", listings(), got)
	}

	table.Release(loopback)
	for deadline := time.Now().Add(5 * time.Second); len(table.prefixes()) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the IPv6 copy was not dropped")
		}
	}
	if got := table.Resolve(loopback); got != nil {
		t.Errorf("Resolve(%s) after the drop = %+v", loopback, got)
	}
	ip(t, "-6", "route", "replace", "fd00:ff::/48", "via", "fd00:1::3", "proto", "static")
	table.Hold(loopback)
	waitFilled(t, table, 1)
	if got := table.Resolve(loopback); listings() != [2]int{0, 2} || !slices.Equal(got, nextHops("fd00:1::3", idx)) {
		t.Errorf("held again: listings %v, Resolve = %+v", listings(), got)
	}
}

// Against the kernel: the IPv4 routes the kernel removes without an event
// when an address is deleted leave the copy, by a listing: those through a
// link that loses its last IPv4 address, and those whose preferred source
// was the address, through another link (Linux 7.0 reports those). The
// deletion of an address that no route of the copy goes over or comes from
// lists nothing.
func TestMainTableFollowsAddressDeletion(t *testing.T) {
	for _, tc := range []struct {
		name, del, dev string
		route          []string
	}{
		{"last address of the link", "10.0.0.1/24", "mt0", []string{"via", "10.0.0.2", "dev", "mt0"}},
		{"preferred source", "10.9.0.1/32", "src0", []string{"via", "10.0.0.2", "dev", "mt0", "src", "10.9.0.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inTestNetns(t)
			for _, l := range []struct{ name, addr string }{{"mt0", "10.0.0.1/24"}, {"mt1", "10.0.1.1/24"}, {"src0", "10.9.0.1/32"}, {"other0", "10.8.0.1/32"}} {
				ip(t, "link", "add", l.name, "type", "dummy")
				ip(t, "link", "set", l.name, "up")
				ip(t, "addr", "add", l.addr, "dev", l.name)
			}
			ip(t, append([]string{"route", "add", "192.0.2.0/24", "proto", "static"}, tc.route...)...)
			ip(t, "route", "add", "192.0.0.0/16", "via", "10.0.1.2", "proto", "static")
			mt0, err := netlink.LinkByName("mt0")
			if err != nil {
				t.Fatal(err)
			}
			mt1, err := netlink.LinkByName("mt1")
			if err != nil {
				t.Fatal(err)
			}
			table := NewMainTable()
			stop, err := WatchMainRoutes(t.Context(), zap.NewNop(), table, func(MainRouteChanges) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			nh := netip.MustParseAddr("192.0.2.1")
			table.Hold(nh)
			waitFilled(t, table, 0)
			if got := table.Resolve(nh); !slices.Equal(got, nextHops("10.0.0.2", mt0.Attrs().Index)) {
				t.Fatalf("Resolve(%s) = %+v", nh, got)
			}
			listings := func() int {
				table.mu.RLock()
				defer table.mu.RUnlock()
				return table.listings[0]
			}
			time.Sleep(1500 * time.Millisecond) // the listings of the links set up are done
			before := listings()
			ip(t, "addr", "del", "10.8.0.1/32", "dev", "other0")
			time.Sleep(300 * time.Millisecond)
			if n := listings() - before; n != 0 {
				t.Errorf("the deletion of an address no route is through or from listed the table %d times", n)
			}

			ip(t, "addr", "del", tc.del, "dev", tc.dev)
			want := nextHops("10.0.1.2", mt1.Attrs().Index)
			var got []fib.NextHop
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				if got = table.Resolve(nh); slices.Equal(got, want) {
					return
				}
			}
			t.Fatalf("after the address is deleted, Resolve(%s) = %+v, want %+v", nh, got, want)
		})
	}
}

// Against the kernel: an IPv4 address deleted from a link that keeps another
// lists nothing, also one with a network of its own; the deletion of its last one has the copy take the dead hop
// of a multipath route over it, and an address added again, more than
// downFor and the second listing later, has it take the hop the kernel
// revives without an event.
// The IPv6 routes over the link stay as they are when all its IPv6
// addresses are deleted and one is added again.
func TestMainTableFollowsAddressAddedAgain(t *testing.T) {
	inTestNetns(t)
	for _, l := range []struct{ name, v4, v6 string }{{"mt0", "10.0.0.1/24", "2001:db8::1/64"}, {"mt1", "10.0.1.1/24", "2001:db8:1::1/64"}} {
		ip(t, "link", "add", l.name, "type", "dummy")
		ip(t, "link", "set", l.name, "up")
		ip(t, "addr", "add", l.v4, "dev", l.name)
		ip(t, "-6", "addr", "add", l.v6, "dev", l.name, "nodad")
	}
	ip(t, "addr", "add", "10.0.5.1/32", "dev", "mt0")
	ip(t, "addr", "add", "10.0.6.1/24", "dev", "mt0")
	ip(t, "route", "add", "192.0.2.0/24", "proto", "static", "nexthop", "via", "10.0.0.2", "dev", "mt0", "nexthop", "via", "10.0.1.2", "dev", "mt1")
	ip(t, "-6", "route", "add", "2001:db8:99::/64", "proto", "static", "nexthop", "via", "2001:db8::2", "dev", "mt0", "nexthop", "via", "2001:db8:1::2", "dev", "mt1")
	mt0, err := netlink.LinkByName("mt0")
	if err != nil {
		t.Fatal(err)
	}
	mt1, err := netlink.LinkByName("mt1")
	if err != nil {
		t.Fatal(err)
	}
	table := NewMainTable()
	table.downFor = 300 * time.Millisecond
	stop, err := WatchMainRoutes(t.Context(), zap.NewNop(), table, func(MainRouteChanges) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	nh4, nh6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:99::1")
	table.Hold(nh4)
	table.Hold(nh6)
	waitFilled(t, table, 0, 1)
	both4 := nextHops("10.0.0.2", mt0.Attrs().Index, "10.0.1.2", mt1.Attrs().Index)
	both6 := nextHops("2001:db8::2", mt0.Attrs().Index, "2001:db8:1::2", mt1.Attrs().Index)
	resolves := func(nh netip.Addr, want []fib.NextHop, what string) {
		t.Helper()
		var got []fib.NextHop
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if got = table.Resolve(nh); slices.Equal(got, want) {
				return
			}
		}
		out, _ := exec.Command("ip", "route", "show", "table", "main").CombinedOutput()
		t.Fatalf("%s: Resolve(%s) = %+v, want %+v; kernel:\n%s", what, nh, got, want, out)
	}
	resolves(nh4, both4, "at the start")
	resolves(nh6, both6, "at the start")
	listings := func() int {
		table.mu.RLock()
		defer table.mu.RUnlock()
		return table.listings[0]
	}
	time.Sleep(1500 * time.Millisecond) // the listings of the links set up are done
	before := listings()
	for _, vip := range []string{"10.0.5.1/32", "10.0.6.1/24"} {
		ip(t, "addr", "del", vip, "dev", "mt0")
		time.Sleep(300 * time.Millisecond)
		if n := listings() - before; n != 0 {
			t.Errorf("the deletion of %s from a link that keeps another address listed the table %d times", vip, n)
		}
	}

	ip(t, "addr", "del", "10.0.0.1/24", "dev", "mt0")
	resolves(nh4, nextHops("10.0.1.2", mt1.Attrs().Index), "after the last address is deleted")
	time.Sleep(defaultSettleDelay + 3*table.downFor) // after the second listing, and downFor
	ip(t, "addr", "add", "10.0.0.1/24", "dev", "mt0")
	resolves(nh4, both4, "after the address is added again")

	ip(t, "-6", "addr", "flush", "dev", "mt0")
	if out, err := exec.Command("ip", "-6", "route", "show", "2001:db8:99::/64").CombinedOutput(); err != nil || strings.Contains(string(out), "dead") {
		t.Fatalf("the kernel marked an IPv6 next hop dead when the addresses of its link were deleted (%v):\n%s", err, out)
	}
	ip(t, "-6", "addr", "add", "2001:db8::1/64", "dev", "mt0", "nodad")
	time.Sleep(300 * time.Millisecond)
	resolves(nh6, both6, "after the IPv6 addresses are deleted and one is added again")
}

// Against the kernel: a nexthop object replaced in place leaves the copy what
// a listing of the table makes of it, with the connected route of the same
// prefix and metric before the route over the object.
func TestMainTableNexthopObjectReplacedInKernel(t *testing.T) {
	inTestNetns(t)
	ip(t, "link", "add", "mt0", "type", "dummy")
	ip(t, "link", "set", "mt0", "up")
	ip(t, "-6", "addr", "add", "fd00:1::1/64", "dev", "mt0", "nodad")
	ip(t, "addr", "add", "10.0.0.1/24", "dev", "mt0")
	ip(t, "link", "add", "mt2", "type", "dummy")
	ip(t, "link", "set", "mt2", "up")
	path, err := exec.LookPath("ip")
	if err != nil {
		t.Skipf("ip(8): %v", err)
	}
	if out, err := exec.Command(path, "nexthop", "add", "id", "5", "via", "10.0.0.2", "dev", "mt0").CombinedOutput(); err != nil {
		t.Skipf("nexthop objects: %v: %s", err, out)
	}
	ip(t, "nexthop", "add", "id", "6", "via", "fd00:1::2", "dev", "mt0")
	ip(t, "route", "add", "192.168.0.0/16", "dev", "mt2", "proto", "static")
	ip(t, "route", "append", "192.168.0.0/16", "nhid", "5", "proto", "static")
	ip(t, "-6", "route", "add", "2001:db8::/64", "dev", "mt2", "proto", "static")
	ip(t, "-6", "route", "append", "2001:db8::/64", "nhid", "6", "proto", "static")
	table := NewMainTable()
	stop, err := WatchMainRoutes(t.Context(), zap.NewNop(), table, func(MainRouteChanges) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	v4, v6 := netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2001:db8::9")
	table.Hold(v4)
	table.Hold(v6)
	waitFilled(t, table, 0, 1)
	ip(t, "nexthop", "replace", "id", "5", "via", "10.0.0.3", "dev", "mt0")
	ip(t, "nexthop", "replace", "id", "6", "via", "fd00:1::3", "dev", "mt0")
	// Last events to wait for.
	ip(t, "route", "add", "192.0.2.0/24", "via", "10.0.0.2", "proto", "static")
	ip(t, "-6", "route", "add", "fd00:ee::/48", "via", "fd00:1::2", "proto", "static")
	for _, a := range []string{"192.0.2.1", "fd00:ee::1"} {
		for deadline := time.Now().Add(5 * time.Second); table.Resolve(netip.MustParseAddr(a)) == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the copy did not follow the events: Resolve(%s) = nil", a)
			}
		}
	}
	for _, a := range []netip.Addr{v4, v6} {
		if got := table.Resolve(a); got != nil {
			t.Errorf("Resolve(%s) = %+v, want nil: the prefix is connected", a, got)
		}
	}
	for fam := range table.fams {
		table.beginListing(fam)
		listed, err := listMainTable(familyAF(fam))
		if err != nil {
			t.Fatal(err)
		}
		if changed, _ := table.endListing(fam, listed, true); len(changed) != 0 {
			t.Errorf("a listing changed %v", changed)
		}
	}
}

// mayHoldIPv4 tells apart a route over the link of an address and one with
// it as preferred source, counting the routes the events logged while the
// copy is listed add, and every route before the copy is filled.
func TestMayHoldIPv4(t *testing.T) {
	table := NewMainTable()
	holds := func(ifindex int, src string) [2]bool {
		over, from := table.mayHoldIPv4(ifindex, netip.MustParseAddr(src))
		return [2]bool{over, from}
	}
	if got := holds(9, "10.9.0.1"); got != [2]bool{true, true} {
		t.Errorf("before the copy is filled: %v, want both", got)
	}
	table.beginListing(0)
	table.endListing(0, nil, true)
	src := func(a string) func(*mainMsg) { return func(m *mainMsg) { m.prefsrc = netip.MustParseAddr(a) } }
	table.Update(added("192.0.2.0/24", via("10.0.0.2", 2), src("10.9.0.1")))
	table.Update(mainUpdate{typ: unix.RTM_NEWROUTE, nlflags: unix.NLM_F_APPEND, msg: msgTo("192.0.2.0/24", via("10.0.0.3", 2), src("10.9.0.1"))})
	for _, tc := range []struct {
		ifindex int
		src     string
		want    [2]bool
	}{
		{9, "10.9.0.1", [2]bool{false, true}}, // the preferred source, on another link
		{2, "10.0.0.1", [2]bool{true, false}}, // an address of the routes' link
		{2, "10.9.0.1", [2]bool{true, true}},
		{8, "10.8.0.1", [2]bool{false, false}}, // neither
	} {
		if got := holds(tc.ifindex, tc.src); got != tc.want {
			t.Errorf("mayHoldIPv4(%d, %s) = %v, want %v", tc.ifindex, tc.src, got, tc.want)
		}
	}
	table.beginListing(0)
	table.Update(added("198.51.100.0/24", via("10.0.5.2", 5), src("10.7.0.1")))
	table.Update(added("203.0.113.0/24", via("10.0.6.2", 6), func(m *mainMsg) { m.table = 100 })) // a VRF's
	table.Update(added("203.0.113.0/24", via("10.0.7.2", 7), func(m *mainMsg) {
		m.protocol, m.metric = unix.RTPROT_BGP, fib.RouteMetric // Vinbero's own
	}))
	for _, tc := range []struct {
		ifindex int
		src     string
		want    [2]bool
	}{
		{8, "10.8.0.1", [2]bool{false, false}}, // during a listing, of no route
		{5, "10.0.5.1", [2]bool{true, false}},  // of the link of a route logged meanwhile
		{9, "10.7.0.1", [2]bool{false, true}},  // its preferred source
		{2, "10.0.0.1", [2]bool{true, false}},  // of the copy listed
		{6, "10.0.6.1", [2]bool{false, false}}, // of a route of another table
		{7, "10.0.7.1", [2]bool{false, false}}, // of a route of Vinbero's own
	} {
		if got := holds(tc.ifindex, tc.src); got != tc.want {
			t.Errorf("while listed: mayHoldIPv4(%d, %s) = %v, want %v", tc.ifindex, tc.src, got, tc.want)
		}
	}
	table.endListing(0, nil, false)
	table.Update(mainUpdate{typ: unix.RTM_NEWROUTE, nlflags: unix.NLM_F_REPLACE, msg: msgTo("192.0.2.0/24", via("10.0.0.4", 2))})
	table.Update(removed("192.0.2.0/24", via("10.0.0.3", 2), src("10.9.0.1")))
	table.Update(removed("198.51.100.0/24", via("10.0.5.2", 5), src("10.7.0.1")))
	if got := holds(9, "10.9.0.1"); got[1] || len(table.fams[0].srcs) != 0 {
		t.Errorf("with no route of the source left: %v, sources %v", got, table.fams[0].srcs)
	}
	// The kernel's route to the network of an address, which it removes
	// with an event, does not count by its source, during a listing either.
	kernel := func(m *mainMsg) { m.protocol, m.scope = unix.RTPROT_KERNEL, unix.RT_SCOPE_LINK }
	table.Update(added("10.0.9.0/24", dev(2), src("10.0.9.1"), kernel))
	table.beginListing(0)
	table.Update(added("10.0.8.0/24", dev(2), src("10.0.8.1"), kernel))
	if got, got2 := holds(9, "10.0.9.1"), holds(9, "10.0.8.1"); got[1] || got2[1] || len(table.fams[0].srcs) != 0 {
		t.Errorf("the kernel's routes of an address count by their source: %v %v, sources %v", got, got2, table.fams[0].srcs)
	}
	table.endListing(0, nil, false)
}

// addrWatch is a watch over a filled table with a route over link 2, a
// multipath one over links 3 and 4 whose hop over 4 is dead, and one from
// the preferred source 10.9.0.1; the links of has have an IPv4 address, and
// lookups counts the lookups of each link.
func addrWatch(t *testing.T, has map[int]bool) (w *mainRouteWatch, lookups map[int]int) {
	t.Helper()
	w = newMainRouteWatch(0, zap.NewNop(), nil)
	w.table = filledTable()
	w.table.Update(added("192.0.2.0/24", via("10.0.0.2", 2)))
	dead := mhop("10.0.4.2", 4)
	dead.dead = true
	w.table.Update(added("198.51.100.0/24", multipath(mhop("10.0.3.2", 3), dead)))
	w.table.Update(added("203.0.113.0/24", via("10.0.3.3", 3), func(m *mainMsg) { m.prefsrc = netip.MustParseAddr("10.9.0.1") }))
	lookups = map[int]int{}
	w.hasIPv4 = func(ifindex int) bool {
		lookups[ifindex]++
		return has[ifindex]
	}
	return w, lookups
}

func addrEvent(addr string, ifindex int, add bool) netlink.AddrUpdate {
	ip := netip.MustParseAddr(addr).AsSlice()
	return netlink.AddrUpdate{LinkAddress: net.IPNet{IP: ip, Mask: net.CIDRMask(8*len(ip), 8*len(ip))}, LinkIndex: ifindex, NewAddr: add}
}

// readAddrs looks a link up once for a burst of address deletions on it, and
// lists the IPv4 copy only when the link has no IPv4 address left; it records
// the link of every IPv4 address deletion, so that an IPv4 route over it
// read after lists the copy again.
func TestReadAddrs(t *testing.T) {
	read := func(w *mainRouteWatch, events ...netlink.AddrUpdate) (relist [2]bool) {
		updates := make(chan netlink.AddrUpdate, len(events))
		for _, u := range events {
			updates <- u
		}
		close(updates)
		w.readAddrs(t.Context(), updates)
		_, relist, _ = w.take()
		return relist
	}
	w, lookups := addrWatch(t, map[int]bool{2: true})
	if relist := read(w, addrEvent("10.8.0.1", 8, false), addrEvent("10.0.0.9", 2, false), addrEvent("10.0.0.8", 2, false)); relist[0] {
		t.Error("deletions of a link without routes and of a link that keeps an address listed the copy")
	}
	if !maps.Equal(lookups, map[int]int{2: 1}) {
		t.Errorf("lookups %v, want link 2 once", lookups)
	}
	if !w.overDownLink(0, []mainHop{mhop("10.8.0.9", 8)}) {
		t.Error("an IPv4 route over the link of an address deleted that listed nothing does not list the copy")
	}
	if w.overDownLink(0, []mainHop{mhop("10.0.0.9", 2)}) {
		t.Error("an IPv4 route over a link that a lookup found an address on lists the copy")
	}
	if w.overDownLink(1, []mainHop{mhop("fd00::9", 8)}) {
		t.Error("an IPv6 route over the link of an IPv4 address deleted lists the copy")
	}

	w, lookups = addrWatch(t, nil)
	if relist := read(w, addrEvent("10.0.0.1", 2, false), addrEvent("10.0.0.9", 2, false), addrEvent("10.0.3.1", 3, false)); !relist[0] || relist[1] {
		t.Errorf("deletions of the last addresses of links routed over: families listed %v, want IPv4 only", relist)
	}
	if len(lookups) != 1 {
		t.Errorf("lookups %v, want one: the listing asked for covers the other link", lookups)
	}

	w, lookups = addrWatch(t, nil)
	if relist := read(w, addrEvent("10.9.0.1", 9, false), addrEvent("10.0.0.1", 2, false)); !relist[0] || len(lookups) != 0 {
		t.Errorf("a deletion of a preferred source: listed %v, lookups %v; want a listing, none", relist[0], lookups)
	}
	w, lookups = addrWatch(t, map[int]bool{2: true})
	if relist := read(w, addrEvent("10.0.0.1", 2, false), addrEvent("10.0.0.1", 2, true)); !relist[0] || len(lookups) != 0 {
		t.Errorf("an address deleted and added again before the lookup: listed %v, lookups %v; want a listing, none", relist[0], lookups)
	}
	w, _ = addrWatch(t, nil)
	if relist := read(w, addrEvent("fd00::1", 2, false), addrEvent("::ffff:10.0.0.1", 2, false), addrEvent("fd00::1", 4, true)); relist[0] || relist[1] {
		t.Errorf("IPv6 addresses listed %v", relist)
	}
	if w.overDownLink(0, []mainHop{mhop("10.0.0.9", 2)}) {
		t.Error("an IPv6 address deletion recorded the link")
	}
}

// An IPv4 address added to a link lists the IPv4 copy when the copy has a
// dead next hop over it, which the kernel revives, also one that a listing
// meanwhile may have read, and within downFor after a lookup of the link
// that found another address, which may be the one added.
func TestAddressAdditionLists(t *testing.T) {
	w, _ := addrWatch(t, map[int]bool{2: true})
	a := addrChecks{pending: map[int]bool{}, kept: map[int]time.Time{}}
	read := func(events ...netlink.AddrUpdate) bool {
		for _, u := range events {
			w.readAddr(u, &a)
		}
		w.lookUpAddrs(&a)
		_, relist, _ := w.take()
		return relist[0]
	}
	for _, tc := range []struct {
		name string
		u    netlink.AddrUpdate
		want bool
	}{
		{"of a link with a dead hop", addrEvent("10.0.4.1", 4, true), true},
		{"of a link with live hops only", addrEvent("10.0.3.1", 3, true), false},
		{"of a link without routes", addrEvent("10.0.8.1", 8, true), false},
	} {
		if got := read(tc.u); got != tc.want {
			t.Errorf("an addition %s listed %v, want %v", tc.name, got, tc.want)
		}
	}
	if read(addrEvent("10.0.0.9", 2, false)) {
		t.Fatal("a deletion on a link that keeps an address listed the copy")
	}
	if !read(addrEvent("10.0.0.1", 2, true)) {
		t.Error("an addition after a lookup that found an address did not list the copy")
	}
	if !w.overDownLink(0, []mainHop{mhop("10.0.0.9", 2)}) {
		t.Error("after that addition, an IPv4 route over the link does not list the copy")
	}
	if read(addrEvent("10.0.0.7", 2, true)) {
		t.Error("a second addition listed the copy")
	}
	w.table.downFor = time.Millisecond
	read(addrEvent("10.0.0.9", 2, false))
	time.Sleep(2 * time.Millisecond)
	if read(addrEvent("10.0.0.1", 2, true)) {
		t.Error("an addition downFor after the lookup listed the copy")
	}

	w.table.beginListing(0)
	if !read(addrEvent("10.0.3.1", 3, true)) || read(addrEvent("10.0.8.1", 8, true)) {
		t.Error("while listed, an addition lists the copy only for a link that a route goes over")
	}
	w.table.Update(added("192.168.0.0/16", via("10.0.8.2", 8)))
	if !read(addrEvent("10.0.8.1", 8, true)) {
		t.Error("while listed, an addition to the link of a route logged meanwhile did not list the copy")
	}
}

// Against the kernel: linkHasIPv4 looks the link up in the namespace of the
// watch, whatever thread it runs on, and finds its IPv4 addresses only.
func TestLinkHasIPv4(t *testing.T) {
	inTestNetns(t)
	ns, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	ip(t, "link", "add", "mt0", "type", "dummy")
	ip(t, "link", "set", "mt0", "up")
	ip(t, "-6", "addr", "add", "2001:db8::1/64", "dev", "mt0", "nodad")
	mt0, err := netlink.LinkByName("mt0")
	if err != nil {
		t.Fatal(err)
	}
	w := newMainRouteWatch(ns, zap.NewNop(), nil)
	has := func() bool {
		got := make(chan bool)
		go func() { got <- w.hasIPv4(mt0.Attrs().Index) }() // on a thread of the host's namespace
		return <-got
	}
	if has() {
		t.Error("a link with an IPv6 address only has an IPv4 address")
	}
	ip(t, "addr", "add", "10.0.0.1/24", "dev", "mt0")
	if !has() {
		t.Error("a link with an IPv4 address has none")
	}
	ip(t, "addr", "del", "10.0.0.1/24", "dev", "mt0")
	if has() {
		t.Error("a link whose IPv4 address was deleted still has one")
	}
	if w.hasIPv4(1 << 20) {
		t.Error("a link that does not exist has an IPv4 address")
	}
}
