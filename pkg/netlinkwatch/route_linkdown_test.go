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

// linkdownRoutes are routes of table 100 with next hops marked down, each
// with whether its prefix is advertised: only when a next hop is not down,
// or when the route has no next hop of its own.
func linkdownRoutes(t *testing.T) ([]netlink.Route, []netip.Prefix) {
	t.Helper()
	down := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)
	down.Flags = unix.RTNH_F_LINKDOWN
	dead := newRouteWithOif(100, unix.RTPROT_KERNEL, mustIPNet(t, "10.2.0.0/24"), 10)
	dead.Flags = unix.RTNH_F_LINKDOWN | unix.RTNH_F_DEAD
	oneLeg := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.0.0/24"))
	oneLeg.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 10, Flags: unix.RTNH_F_LINKDOWN}, {LinkIndex: 11}}
	allLegs := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.4.0.0/24"))
	allLegs.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 10, Flags: unix.RTNH_F_LINKDOWN}, {LinkIndex: 11, Flags: unix.RTNH_F_DEAD}}
	blackhole := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.5.0.0/24"))
	blackhole.Type = unix.RTN_BLACKHOLE
	low := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.6.0.0/24"), 10)
	low.Flags, low.Priority = unix.RTNH_F_LINKDOWN, 100
	high := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.6.0.0/24"), 11)
	high.Priority = 200
	v6 := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "2001:db8:1::/64"), 10)
	v6.Flags = unix.RTNH_F_LINKDOWN
	routes := []netlink.Route{down, dead, oneLeg, allLegs, blackhole, low, high, v6}
	return routes, []netip.Prefix{
		netip.MustParsePrefix("10.3.0.0/24"), netip.MustParsePrefix("10.5.0.0/24"), netip.MustParsePrefix("10.6.0.0/24"),
	}
}

// A route whose next hops are all down (the link has no carrier) does not
// make its prefix advertised, from an event or from a listing; another
// next hop or another route of the prefix that is not down does.
func TestRoutesWhoseNextHopsAreAllDownAreHeldBack(t *testing.T) {
	routes, want := linkdownRoutes(t)
	t.Run("events", func(t *testing.T) {
		sink := &fakeSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
			t.Fatal(err)
		}
		for _, r := range routes {
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r})
		}
		if got := addedPrefixes(t, sink.calls); !slices.Equal(got, want) {
			t.Errorf("events delivered %v, want %v", got, want)
		}
	})
	t.Run("listing", func(t *testing.T) {
		sink := &fakeSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		w.routeList = func(uint32) ([]netlink.Route, error) { return routes, nil }
		if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
			t.Fatal(err)
		}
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

// carrierTable is a table whose routes the test marks down and up, as the
// kernel does when a link loses carrier and gets it back, without a route
// event.
type carrierTable struct {
	mu     sync.Mutex
	routes []netlink.Route
}

func (c *carrierTable) list(int, uint32) ([]netlink.Route, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.routes), nil
}

// mark sets the flags of the routes through oif.
func (c *carrierTable) mark(oif, flags int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.routes {
		if c.routes[i].LinkIndex == oif {
			c.routes[i].Flags = flags
		}
	}
}

func (c *carrierTable) add(r netlink.Route) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.routes = append(c.routes, r)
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

// A link that loses carrier keeps its routes, marked down, and the kernel
// sends no route event: the prefixes whose routes all go through it are
// withdrawn, and advertised again when carrier comes back, with a route
// added through the link meanwhile. The prefixes of other links stay.
func TestCarrierLossWithdrawsAndCarrierBackAdvertisesAgain(t *testing.T) {
	shortResubscribe(t)
	const oifA, oifB = 10, 20
	table := &carrierTable{routes: []netlink.Route{
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), oifA),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24"), oifB),
	}}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay, w.pruneEvery, w.listSpacing = 0, 0, 0
	w.routeListFamily = table.list
	f := startUnnotified(t, w)
	eventually(t, "the first listing", func() bool { return slices.Contains(sink.get(), call("10.1.0.0/24", true)) })

	table.mark(oifA, unix.RTNH_F_LINKDOWN)
	f.links.last() <- carrierEvent(oifA, false)
	eventually(t, "withdrawal on carrier loss", func() bool { return slices.Contains(sink.get(), call("10.1.0.0/24", false)) })

	// A route added through the link while it has no carrier is held back.
	added := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.0.0/24"), oifA)
	added.Flags = unix.RTNH_F_LINKDOWN
	table.add(added)
	rch, _ := f.routes.last()
	rch <- netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: added}
	marker := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.9.0.1/32"), oifB)
	table.add(marker)
	rch <- netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: marker}
	eventually(t, "the marker", func() bool { return slices.Contains(sink.get(), call("10.9.0.1/32", true)) })
	if slices.Contains(sink.get(), call("10.3.0.0/24", true)) {
		t.Fatal("a route through a link without carrier was advertised")
	}

	table.mark(oifA, 0)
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
	table := &carrierTable{routes: []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), oif)}}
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

	table.mark(oif, unix.RTNH_F_LINKDOWN)
	f.links.last() <- carrierEvent(oif, false)
	waitPrune(t, pruneDone, "the first prune")
	table.mark(oif, 0)
	f.links.last() <- carrierEvent(oif, true)
	time.Sleep(3 * w.settleDelay)
	if calls := sink.get(); !slices.Equal(calls, []sinkCall{call("10.1.0.0/24", true)}) {
		t.Fatalf("a short loss of carrier delivered %v", calls)
	}

	table.mark(oif, unix.RTNH_F_LINKDOWN)
	lost := time.Now()
	f.links.last() <- carrierEvent(oif, false)
	eventually(t, "withdrawal after the settle delay", func() bool { return slices.Contains(sink.get(), call("10.1.0.0/24", false)) })
	if d := time.Since(lost); d < w.settleDelay {
		t.Fatalf("withdrawn %v after carrier loss, before the settle delay", d)
	}
}

// A table registered again or unregistered drops the links noted for it, and
// a deleted link drops its own.
func TestHeldLinksFollowTheTablesAndLinks(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	w.settleDelay = 0
	for _, table := range []uint32{100, 101} {
		if err := w.RegisterTable(table, []string{"static"}); err != nil {
			t.Fatal(err)
		}
	}
	held := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)
	held.Flags = unix.RTNH_F_LINKDOWN
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: held})
	held.Table, held.LinkIndex = 101, 11
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: held})
	if len(w.held.byLink[10]) != 1 || len(w.held.byLink[11]) != 1 {
		t.Fatalf("held links %v, want 10 in table 100 and 11 in table 101", w.held.byLink)
	}
	w.UnregisterTable(100)
	if _, ok := w.held.byLink[10]; ok {
		t.Errorf("unregistered table still noted: %v", w.held.byLink)
	}
	w.onLinkUpdate(linkDelEvent(11))
	if len(w.held.byLink) != 0 {
		t.Errorf("deleted link still noted: %v", w.held.byLink)
	}
	// Carrier on a link with nothing held asks for no listing.
	w.takePending()
	w.onLinkUpdate(carrierEvent(12, true))
	if p := w.takePending(); p.up != nil || p.all || p.links != nil {
		t.Errorf("carrier back on a link with nothing held asked for %+v", p)
	}
}

// Carrier that comes back unnoticed is caught by the next listing of both
// families that only removes (a dual-stack table with other prefixes): it
// finds the noted route no longer marked and has the table read again with
// its adds.
func TestARemovalListingFindingAHeldRouteBackReadsItsTableWithAdds(t *testing.T) {
	const oif = 10
	table := &carrierTable{routes: []netlink.Route{
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), oif),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24"), oif+1),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "2001:db8:2::/64"), oif+1),
	}}
	table.mark(oif, unix.RTNH_F_LINKDOWN)
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay = 0
	w.routeListFamily = table.list
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.resync(); err != nil {
		t.Fatal(err)
	}
	if len(sink.calls) != 2 || len(w.held.byLink[oif]) != 1 {
		t.Fatalf("calls %v, held %v: want the prefixes of the other link advertised and the link noted", sink.calls, w.held.byLink)
	}
	sink.calls = nil
	table.mark(oif, 0) // carrier back, its event missed
	w.kickPruneAll()
	if err := w.pruneGone(); err != nil {
		t.Fatal(err)
	}
	if len(sink.calls) != 0 {
		t.Fatalf("a removal-only listing delivered %v", sink.calls)
	}
	if err := w.pruneGone(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sink.calls, []sinkCall{call("10.1.0.0/24", true)}) {
		t.Fatalf("the read after it delivered %v", sink.calls)
	}
	if len(w.held.byLink) != 0 {
		t.Errorf("link still noted after its table was read with adds: %v", w.held.byLink)
	}
}

// A route found marked through a link with no event of a loss of carrier
// (an event queued before carrier came back, or marks read before the
// kernel cleared them) waits the settle delay: it adds no prefix, and when
// the delay has passed the link's tables are pruned and those it was held
// in are read with their adds, which holds it back only if it is still
// marked then.
func TestAMarkedRouteThroughALinkWithCarrierWaitsTheSettleDelay(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay = 50 * time.Millisecond
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	w.onLinkUpdate(carrierEvent(10, true))
	stale := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)
	stale.Flags = unix.RTNH_F_LINKDOWN
	if _, st := w.heldBack(&stale); st != holdWaiting {
		t.Fatalf("marks first seen: state %d, want waiting", st)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: stale})
	if len(sink.calls) != 0 {
		t.Fatalf("a marked route added its prefix: %v", sink.calls)
	}
	eventually(t, "the prune of the link and the read of its table", func() bool {
		w.pendingMu.Lock()
		defer w.pendingMu.Unlock()
		_, pruned := w.pendingLinks[10]
		_, read := w.pendingUp[100]
		return pruned && read
	})
	if _, st := w.heldBack(&stale); st != holdHeld {
		t.Error("a route still marked a settle delay later is not held back")
	}
}

// A route waiting the settle delay keeps a prefix that is advertised, from
// an event or a listing, and adds none.
func TestAWaitingRouteKeepsAnAdvertisedPrefixAndAddsNone(t *testing.T) {
	table := &carrierTable{routes: []netlink.Route{
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24"), 10),
	}}
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay = time.Hour
	w.routeListFamily = table.list
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	first := table.routes[0]
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: first})
	table.mark(10, unix.RTNH_F_LINKDOWN)
	w.onLinkUpdate(carrierEvent(10, false))
	first.Flags = unix.RTNH_F_LINKDOWN
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: first})
	w.kickReconcileAll()
	if err := w.pruneGone(); err != nil {
		t.Fatal(err)
	}
	if want := []sinkCall{call("10.1.0.0/24", true), call("10.1.0.0/24", true)}; !slices.Equal(sink.calls, want) {
		t.Errorf("delivered %v, want %v", sink.calls, want)
	}
}

// A read for carrier coming back reads only the tables with a route held
// back through the link, not every table with a prefix of unknown links.
func TestCarrierBackReadsOnlyTheTablesHeldThroughTheLink(t *testing.T) {
	read := map[uint32]int{}
	var mu sync.Mutex
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay = 0
	w.routeListFamily = func(_ int, table uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		read[table]++
		return nil, nil
	}
	for _, table := range []uint32{100, 101} {
		if err := w.RegisterTable(table, []string{"static"}); err != nil {
			t.Fatal(err)
		}
	}
	held := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)
	held.Flags = unix.RTNH_F_LINKDOWN
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: held})
	unknown := newRoute(101, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24")) // no oif
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: unknown})
	w.takePending()
	w.onLinkUpdate(carrierEvent(10, true))
	if err := w.pruneGone(); err != nil {
		t.Fatal(err)
	}
	if read[100] == 0 || read[101] != 0 {
		t.Errorf("tables read %v, want only 100", read)
	}
}

// noteListedHeld has a table read again with its adds when a listing of
// both families that adds nothing (a prune or a recheck) finds a noted link
// without a held route, or when carrier came back on a link it held a route
// through after it took its count; a listing that adds forgets the link.
func TestAListingNotesHeldLinksAndCatchesCarrierBack(t *testing.T) {
	newWatcher := func(t *testing.T) *RouteWatcher {
		w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
		w.settleDelay = 0
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		return w
	}
	readAgain := func(w *RouteWatcher) bool {
		_, ok := w.takePending().up[100]
		return ok
	}
	for _, mode := range []syncMode{syncRemove, syncRecheck, syncAddMissing, syncAddAll} {
		w := newWatcher(t)
		w.held.add(10, 100)
		r := tableReg{gen: w.regGen[100], family: unix.AF_UNSPEC, mode: mode}
		w.noteListedHeld(100, r, map[int]struct{}{}, w.carrierSeq())
		adds := mode == syncAddMissing || mode == syncAddAll
		if got := readAgain(w); got == adds {
			t.Errorf("mode %d: read again %v", mode, got)
		}
		if _, noted := w.held.byLink[10][100]; noted == adds {
			t.Errorf("mode %d: link noted %v", mode, noted)
		}
	}
	for _, back := range []bool{false, true} {
		w := newWatcher(t)
		if !back {
			w.onLinkUpdate(carrierEvent(10, true))
		}
		since := w.carrierSeq()
		if back {
			w.onLinkUpdate(carrierEvent(10, true))
		}
		w.takePending()
		r := tableReg{gen: w.regGen[100], family: unix.AF_INET, mode: syncRemove}
		w.noteListedHeld(100, r, map[int]struct{}{10: {}}, since)
		if got := readAgain(w); got != back {
			t.Errorf("carrier back after the count %v: read again %v", back, got)
		}
	}
}

// A link subscription that starts again forgets the losses of carrier and
// the marks seen: a link whose routes are still marked waits the settle
// delay again from the first read that finds them.
func TestALinkResubscriptionForgetsTheLossesOfCarrier(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	w.settleDelay = time.Hour
	w.carrierLost = map[int]time.Time{10: time.Now().Add(-2 * time.Hour)}
	w.marksSeen = map[linkFamily]time.Time{{12, unix.AF_INET}: time.Now()}
	w.kickHeldAll()
	if len(w.carrierLost) != 0 || len(w.marksSeen) != 0 {
		t.Errorf("after a resubscription: lost %v, marks %v", w.carrierLost, w.marksSeen)
	}
	marked := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)
	marked.Flags = unix.RTNH_F_LINKDOWN
	if _, st := w.heldBack(&marked); st != holdWaiting {
		t.Errorf("a marked route after a resubscription: state %d, want waiting", st)
	}
}

// Marks seen on a link with no event are forgotten when a route through it
// has a next hop that is not down, and only for that next hop's link; until
// then the link counts as without carrier for the links a listing keeps.
func TestMarksSeenAreForgottenOnALiveNextHop(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	w.settleDelay = time.Hour
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	marked := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))
	marked.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 10, Flags: unix.RTNH_F_LINKDOWN}, {LinkIndex: 11, Flags: unix.RTNH_F_LINKDOWN}}
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: marked})
	if len(w.marksSeen) != 2 {
		t.Fatalf("marks seen %v, want links 10 and 11", w.marksSeen)
	}
	w.held.add(10, 100)
	w.noteListedHeld(100, tableReg{gen: w.regGen[100], family: unix.AF_UNSPEC, mode: syncAddMissing}, map[int]struct{}{}, w.carrierSeq())
	if _, noted := w.held.byLink[10][100]; !noted {
		t.Error("a listing forgot a link whose marks were seen")
	}
	oneLive := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24"))
	oneLive.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 10, Flags: unix.RTNH_F_LINKDOWN}, {LinkIndex: 11}}
	oneLive.Type = unix.RTN_UNICAST
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: oneLive})
	if _, ok := w.marksSeen[linkFamily{10, unix.AF_INET}]; !ok || len(w.marksSeen) != 1 {
		t.Errorf("marks seen %v, want only link 10", w.marksSeen)
	}
	live := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.0.0/24"), 10)
	live.Type = unix.RTN_UNICAST
	w.routeList = func(uint32) ([]netlink.Route, error) { return []netlink.Route{live}, nil }
	if err := syncTable(w, 100); err != nil {
		t.Fatal(err)
	}
	if len(w.marksSeen) != 0 || w.marksSeenN.Load() != 0 {
		t.Errorf("marks seen %v after a listing of a live route", w.marksSeen)
	}
}

// A loss of carrier after the last event said the link had carrier waits the
// settle delay anew, even when a time is left from marks read stale or kept
// over a resubscription; a route event held back just before carrier came
// back reads its table again; and a listing that adds keeps a noted link
// still without carrier, whose route a dump may have skipped.
func TestTheHoldsOfALinkFollowItsLastEvent(t *testing.T) {
	marked := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)
	marked.Flags = unix.RTNH_F_LINKDOWN
	newWatcher := func(t *testing.T) *RouteWatcher {
		w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
		w.settleDelay = time.Second
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		return w
	}
	t.Run("stale marks", func(t *testing.T) {
		w := newWatcher(t)
		w.onLinkUpdate(carrierEvent(10, true))
		if _, st := w.heldBack(&marked); st == holdHeld {
			t.Fatal("marks read after carrier came back held the route back")
		}
		w.marksSeen[linkFamily{10, unix.AF_INET}] = time.Now().Add(-time.Hour) // the marks were stale
		w.onLinkUpdate(carrierEvent(10, false))
		if _, st := w.heldBack(&marked); st == holdHeld {
			t.Error("a new loss of carrier was held back at once")
		}
	})
	t.Run("resubscription", func(t *testing.T) {
		w := newWatcher(t)
		w.carrierLost = map[int]time.Time{10: time.Now().Add(-time.Hour)}
		w.kickHeldAll() // carrier came back unseen
		w.onLinkUpdate(carrierEvent(10, false))
		if _, st := w.heldBack(&marked); st == holdHeld {
			t.Error("a loss of carrier after a resubscription was held back at once")
		}
	})
	t.Run("event", func(t *testing.T) {
		w := newWatcher(t)
		since := w.carrierSeq()
		w.onLinkUpdate(carrierEvent(10, true))
		w.takePending()
		w.noteHeld(100, w.regGen[100], []int{10}, since)
		if _, ok := w.takePending().up[100]; !ok {
			t.Error("a route held back just before carrier came back does not read its table again")
		}
	})
	t.Run("skipped", func(t *testing.T) {
		w := newWatcher(t)
		w.held.add(10, 100)
		w.carrierLost = map[int]time.Time{10: time.Now().Add(-time.Hour)}
		w.noteListedHeld(100, tableReg{gen: w.regGen[100], family: unix.AF_UNSPEC, mode: syncAddMissing}, map[int]struct{}{}, w.carrierSeq())
		if _, noted := w.held.byLink[10][100]; !noted {
			t.Error("a listing forgot a link still without carrier")
		}
		w.noteListedHeld(100, tableReg{gen: w.regGen[100], family: unix.AF_UNSPEC, mode: syncRemove}, map[int]struct{}{}, w.carrierSeq())
		if p := w.takePending(); p.up != nil {
			t.Errorf("a prune read again a table for a link still without carrier: %+v", p)
		}
	})
}

// Neither a local route, which the kernel never marks, nor a live route of
// the other family (IPv6 marks the routes of a dormant link, IPv4 does not)
// forgets the marks seen on a link, so its marked routes are held back once
// the settle delay has passed.
func TestMarksSeenStayForALocalRouteOrTheOtherFamily(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	w.settleDelay = 20 * time.Millisecond
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	marked := newRouteWithOif(100, unix.RTPROT_KERNEL, mustIPNet(t, "2001:db8:1::/64"), 10)
	marked.Flags = unix.RTNH_F_LINKDOWN
	if _, st := w.heldBack(&marked); st != holdWaiting {
		t.Fatalf("marks first seen: state %d, want waiting", st)
	}
	local := newRouteWithOif(100, unix.RTPROT_KERNEL, mustIPNet(t, "2001:db8:1::1/128"), 10)
	local.Type = unix.RTN_LOCAL
	v4 := newRouteWithOif(100, unix.RTPROT_KERNEL, mustIPNet(t, "10.1.0.0/24"), 10)
	v4.Type = unix.RTN_UNICAST
	for _, r := range []netlink.Route{local, v4} {
		w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r})
	}
	time.Sleep(2 * w.settleDelay)
	if _, st := w.heldBack(&marked); st != holdHeld {
		t.Errorf("a marked route a settle delay later: state %d, want held", st)
	}
}

// Neither does an IPv4 route of scope host, which the kernel never marks;
// and a dormant link (carrier, not running) has its tables pruned, as IPv6
// marks its routes down.
func TestMarksSeenStayForAHostRouteAndADormantLinkIsPruned(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	w.settleDelay = time.Hour
	marked := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.10.0.0/24"), 10)
	marked.Flags = unix.RTNH_F_LINKDOWN
	w.heldBack(&marked)
	host := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.9.0.0/24"), 10)
	host.Type, host.Scope = unix.RTN_UNICAST, netlink.SCOPE_HOST
	w.noteLive(&host)
	if len(w.marksSeen) != 1 {
		t.Errorf("a host route forgot the marks seen: %v", w.marksSeen)
	}
	w.takePending()
	dormant := carrierEvent(11, true)
	dormant.Flags &^= unix.IFF_RUNNING
	w.onLinkUpdate(dormant)
	if _, ok := w.takePending().links[11]; !ok {
		t.Error("a dormant link was not pruned")
	}
	if _, lost := w.carrierLost[11]; lost {
		t.Error("a dormant link was taken to lose carrier")
	}
}
