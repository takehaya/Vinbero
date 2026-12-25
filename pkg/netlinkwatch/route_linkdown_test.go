package netlinkwatch

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func init() {
	// Unit tests do not read the host's links; the kernel tests set
	// netlink.LinkList in their own namespace (kernelWatch).
	defaultLinkList = nil
}

// unicast is a unicast route of table 100 through oif.
func unicast(t *testing.T, proto int, cidr string, oif int) netlink.Route {
	t.Helper()
	r := newRouteWithOif(100, proto, mustIPNet(t, cidr), oif)
	r.Type = unix.RTN_UNICAST
	return r
}

func carrierEvent(oif int, carrier bool) netlink.LinkUpdate {
	u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
	u.Index, u.Flags = int32(oif), unix.IFF_UP
	if carrier {
		u.Flags |= unix.IFF_RUNNING | unix.IFF_LOWER_UP
	}
	return u
}

func call(cidr string, added bool) sinkCall {
	return sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: added}
}

// newDownWatcher is a watcher of table 100 (connected and static) with no
// settle delay, whose links down have lost carrier.
func newDownWatcher(t *testing.T, sink *fakeSink, down ...int) *RouteWatcher {
	t.Helper()
	w := NewRouteWatcher(sink, zap.NewNop())
	t.Cleanup(w.Stop) // no settle timer outlives the test
	w.settleDelay = 0
	if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
		t.Fatal(err)
	}
	for _, l := range down {
		w.onLinkUpdate(carrierEvent(l, false))
	}
	w.takePending()
	return w
}

// A unicast route whose next hops all go through links without carrier
// does not make its prefix advertised, from an event or from a listing; a
// next hop through a link with carrier, another route of the prefix, a local
// or host route and a route without a link of its own do.
func TestRoutesThroughLinksWithoutCarrierAreHeldBack(t *testing.T) {
	down := unicast(t, unix.RTPROT_STATIC, "10.1.0.0/24", 10)
	oneLeg := unicast(t, unix.RTPROT_STATIC, "10.3.0.0/24", 0)
	oneLeg.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 10}, {LinkIndex: 11}}
	allLegs := unicast(t, unix.RTPROT_STATIC, "10.4.0.0/24", 0)
	allLegs.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 10}, {LinkIndex: 12}}
	blackhole := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.5.0.0/24"))
	blackhole.Type = unix.RTN_BLACKHOLE
	low := unicast(t, unix.RTPROT_STATIC, "10.6.0.0/24", 10)
	high := unicast(t, unix.RTPROT_STATIC, "10.6.0.0/24", 11)
	low.Priority, high.Priority = 100, 200
	local := unicast(t, unix.RTPROT_KERNEL, "10.7.0.1/32", 10)
	local.Type = unix.RTN_LOCAL
	host := unicast(t, unix.RTPROT_STATIC, "10.8.0.0/24", 10)
	host.Scope = netlink.SCOPE_HOST
	v6 := unicast(t, unix.RTPROT_STATIC, "2001:db8:1::/64", 10)
	routes := []netlink.Route{down, oneLeg, allLegs, blackhole, low, high, local, host, v6}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.3.0.0/24"), netip.MustParsePrefix("10.5.0.0/24"), netip.MustParsePrefix("10.6.0.0/24"),
		netip.MustParsePrefix("10.7.0.1/32"), netip.MustParsePrefix("10.8.0.0/24"),
	}
	t.Run("events", func(t *testing.T) {
		sink := &fakeSink{}
		w := newDownWatcher(t, sink, 10, 12)
		for _, r := range routes {
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r})
		}
		if got := addedPrefixes(t, sink.calls); !slices.Equal(got, want) {
			t.Errorf("events delivered %v, want %v", got, want)
		}
	})
	t.Run("listing", func(t *testing.T) {
		sink := &fakeSink{}
		w := newDownWatcher(t, sink, 10, 12)
		w.routeList = func(uint32) ([]netlink.Route, error) { return routes, nil }
		if err := syncTable(w, 100); err != nil {
			t.Fatal(err)
		}
		if got := addedPrefixes(t, sink.calls); !slices.Equal(got, want) {
			t.Errorf("listing delivered %v, want %v", got, want)
		}
	})
}

// addedPrefixes returns the prefixes of calls, sorted, failing on a removal.
func addedPrefixes(t *testing.T, calls []sinkCall) []netip.Prefix {
	t.Helper()
	var got []netip.Prefix
	for _, c := range calls {
		if !c.added {
			t.Errorf("removed %v", c.prefix)
		}
		got = append(got, c.prefix)
	}
	slices.SortFunc(got, comparePrefix)
	return got
}

// routeTable is a table a test adds routes to.
type routeTable struct {
	mu     sync.Mutex
	routes []netlink.Route
}

func (c *routeTable) list(int, uint32) ([]netlink.Route, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.routes), nil
}

func (c *routeTable) add(r netlink.Route) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.routes = append(c.routes, r)
}

// A link that loses carrier sends no route event: the prefixes whose routes
// all go through it are withdrawn, and advertised again when carrier comes
// back, with a route added through the link meanwhile. The prefixes of
// other links stay.
func TestCarrierLossWithdrawsAndCarrierBackAdvertisesAgain(t *testing.T) {
	shortResubscribe(t)
	const oifA, oifB = 10, 20
	table := &routeTable{routes: []netlink.Route{
		unicast(t, unix.RTPROT_STATIC, "10.1.0.0/24", oifA),
		unicast(t, unix.RTPROT_STATIC, "10.2.0.0/24", oifB),
	}}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay, w.pruneEvery, w.listSpacing = 0, 0, 0
	w.routeListFamily = table.list
	f := startUnnotified(t, w)
	eventually(t, "the first listing", func() bool { return slices.Contains(sink.get(), call("10.1.0.0/24", true)) })

	f.links.last() <- carrierEvent(oifA, false)
	eventually(t, "withdrawal on carrier loss", func() bool { return slices.Contains(sink.get(), call("10.1.0.0/24", false)) })

	added := unicast(t, unix.RTPROT_STATIC, "10.3.0.0/24", oifA)
	table.add(added)
	rch, _ := f.routes.last()
	rch <- netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: added}
	marker := unicast(t, unix.RTPROT_STATIC, "10.9.0.1/32", oifB)
	table.add(marker)
	rch <- netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: marker}
	eventually(t, "the marker", func() bool { return slices.Contains(sink.get(), call("10.9.0.1/32", true)) })
	if slices.Contains(sink.get(), call("10.3.0.0/24", true)) {
		t.Fatal("a route through a link without carrier was advertised")
	}

	f.links.last() <- carrierEvent(oifA, true)
	eventually(t, "advertisement on carrier back", func() bool {
		return countCalls(sink.get(), call("10.1.0.0/24", true)) == 2 && slices.Contains(sink.get(), call("10.3.0.0/24", true))
	})
	if slices.Contains(sink.get(), call("10.2.0.0/24", false)) {
		t.Fatal("a prefix of another link was withdrawn")
	}
}

// A link whose carrier comes back within the settle delay costs no update;
// one without carrier for longer has its prefixes withdrawn by the second
// prune of its event, a settle delay after it.
func TestCarrierLossWithinTheSettleDelayWithdrawsNothing(t *testing.T) {
	shortResubscribe(t)
	const oif = 10
	table := &routeTable{routes: []netlink.Route{unicast(t, unix.RTPROT_STATIC, "10.1.0.0/24", oif)}}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay, w.pruneEvery, w.listSpacing = 300*time.Millisecond, 0, 0
	pruneDone := make(chan struct{}, 16)
	w.onPruneDone = func() { pruneDone <- struct{}{} }
	w.routeListFamily = table.list
	f := startUnnotified(t, w)
	// The prunes of the subscriptions, and their second ones.
	for {
		select {
		case <-pruneDone:
			continue
		case <-time.After(3 * w.settleDelay):
		}
		break
	}

	f.links.last() <- carrierEvent(oif, false)
	waitPrune(t, pruneDone, "the first prune")
	f.links.last() <- carrierEvent(oif, true)
	time.Sleep(3 * w.settleDelay)
	if calls := sink.get(); !slices.Equal(calls, []sinkCall{call("10.1.0.0/24", true)}) {
		t.Fatalf("a short loss of carrier delivered %v", calls)
	}

	lost := time.Now()
	f.links.last() <- carrierEvent(oif, false)
	eventually(t, "withdrawal after the settle delay", func() bool { return slices.Contains(sink.get(), call("10.1.0.0/24", false)) })
	if d := time.Since(lost); d < w.settleDelay {
		t.Fatalf("withdrawn %v after carrier loss, before the settle delay", d)
	}
}

// A route waiting the settle delay keeps a prefix that is advertised, from
// an event or a listing, and adds none.
func TestAWaitingRouteKeepsAnAdvertisedPrefixAndAddsNone(t *testing.T) {
	table := &routeTable{routes: []netlink.Route{
		unicast(t, unix.RTPROT_STATIC, "10.1.0.0/24", 10),
		unicast(t, unix.RTPROT_STATIC, "10.2.0.0/24", 10),
	}}
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	t.Cleanup(w.Stop)
	w.settleDelay = time.Hour
	w.routeListFamily = table.list
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	first := table.routes[0]
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: first})
	w.onLinkUpdate(carrierEvent(10, false))
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: first})
	w.kickReconcileAll()
	if err := w.pruneGone(); err != nil {
		t.Fatal(err)
	}
	if want := []sinkCall{call("10.1.0.0/24", true), call("10.1.0.0/24", true)}; !slices.Equal(sink.calls, want) {
		t.Errorf("delivered %v, want %v", sink.calls, want)
	}
}

// Carrier coming back reads only the tables with a route held back through
// the link, and takes them out; a deleted link and an unregistered table
// are forgotten, and carrier back on a link with nothing held reads
// nothing.
func TestCarrierBackReadsOnlyTheTablesHeldThroughTheLink(t *testing.T) {
	read := map[uint32]int{}
	var mu sync.Mutex
	w := newDownWatcher(t, &fakeSink{}, 10, 11)
	w.routeListFamily = func(_ int, table uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		read[table]++
		return nil, nil
	}
	for _, table := range []uint32{101, 102} {
		if err := w.RegisterTable(table, []string{"static"}); err != nil {
			t.Fatal(err)
		}
	}
	held := unicast(t, unix.RTPROT_STATIC, "10.1.0.0/24", 10)
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: held})
	held.Table, held.LinkIndex = 101, 11
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: held})
	unknown := newRoute(102, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24")) // no oif
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: unknown})
	if len(w.downTables[10]) != 1 || len(w.downTables[11]) != 1 {
		t.Fatalf("held links %v, want 10 in table 100 and 11 in table 101", w.downTables)
	}

	w.onLinkUpdate(carrierEvent(10, true))
	if err := w.pruneGone(); err != nil {
		t.Fatal(err)
	}
	if read[100] == 0 || read[101] != 0 || read[102] != 0 {
		t.Errorf("tables read %v, want only 100", read)
	}
	if _, ok := w.downTables[10]; ok {
		t.Error("a link that came back kept its tables")
	}
	w.UnregisterTable(101)
	if len(w.downTables) != 0 {
		t.Errorf("an unregistered table is still noted: %v", w.downTables)
	}
	w.onLinkUpdate(linkDelEvent(11))
	if len(w.linkDown) != 0 {
		t.Errorf("a deleted link is still down: %v", w.linkDown)
	}
	w.takePending()
	w.onLinkUpdate(carrierEvent(12, true))
	if p := w.takePending(); p.up != nil || p.all || p.links != nil {
		t.Errorf("carrier back on a link with nothing held asked for %+v", p)
	}
}

// The links are listed when the watcher starts and each time the link
// subscription starts: a link down then waits from that listing (its routes
// add nothing), keeps its time over a later listing, and a link that is
// gone at a later listing is forgotten and has its tables read again.
func TestLinkListingsSeedAndForgetTheLinksWithoutCarrier(t *testing.T) {
	links := []netlink.Link{
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 10, RawFlags: unix.IFF_UP}},
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, RawFlags: unix.IFF_UP}},
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, RawFlags: unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP}},
	}
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	t.Cleanup(w.Stop)
	w.settleDelay = time.Hour
	w.linkList = func() ([]netlink.Link, error) { return links, nil }
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	w.listLinks()
	for _, oif := range []int{10, 11} {
		w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: unicast(t, unix.RTPROT_STATIC, "10.1.0.0/24", oif)})
	}
	if len(sink.calls) != 0 || len(w.linkDown) != 4 {
		t.Fatalf("delivered %v with links down %v", sink.calls, w.linkDown)
	}
	first := w.linkDown[linkFamily{10, unix.AF_INET}]

	links = []netlink.Link{
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 10, RawFlags: unix.IFF_UP}},
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, RawFlags: unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP}},
	}
	w.listLinks()
	if got := w.linkDown[linkFamily{10, unix.AF_INET}]; !got.Equal(first) {
		t.Error("a link still down lost its time")
	}
	if _, ok := w.linkDown[linkFamily{11, unix.AF_INET}]; ok {
		t.Error("a link gone is still down")
	}
	if _, ok := w.takePending().up[100]; !ok {
		t.Error("the table of a link gone is not read again")
	}
}

// A dormant port (carrier, not running) forwards IPv4 and not IPv6, and its
// event prunes its tables.
func TestADormantPortHoldsBackOnlyItsIPv6Routes(t *testing.T) {
	sink := &fakeSink{}
	w := newDownWatcher(t, sink)
	dormant := carrierEvent(10, true)
	dormant.Flags &^= unix.IFF_RUNNING
	w.onLinkUpdate(dormant)
	if _, ok := w.takePending().links[10]; !ok {
		t.Error("a dormant link was not pruned")
	}
	for _, cidr := range []string{"10.1.0.0/24", "2001:db8:1::/64"} {
		w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: unicast(t, unix.RTPROT_STATIC, cidr, 10)})
	}
	if !slices.Equal(sink.calls, []sinkCall{call("10.1.0.0/24", true)}) {
		t.Errorf("a dormant port delivered %v, want its IPv4 route only", sink.calls)
	}
}

// A bridge without carrier (no local port forwards) keeps the routes
// through it: IRB reaches the remote hosts of its bridge domain.
func TestABridgeWithoutCarrierKeepsItsRoutes(t *testing.T) {
	sink := &fakeSink{}
	w := newDownWatcher(t, sink)
	u := carrierEvent(10, false)
	u.Link = &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 10}}
	w.onLinkUpdate(u)
	w.linkList = func() ([]netlink.Link, error) {
		return []netlink.Link{&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 11, RawFlags: unix.IFF_UP}}}, nil
	}
	w.listLinks()
	for _, oif := range []int{10, 11} {
		w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: unicast(t, unix.RTPROT_KERNEL, "10.1.0.0/24", oif)})
	}
	if len(sink.calls) != 2 {
		t.Errorf("routes through bridges without carrier delivered %v", sink.calls)
	}
}
