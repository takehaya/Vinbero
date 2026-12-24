package netlinkwatch

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

type familyListCall struct {
	family int
	table  uint32
}

func linkDelEvent(ifindex int) netlink.LinkUpdate {
	u := netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:   &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: ifindex}},
	}
	u.IfInfomsg.Index = int32(ifindex)
	return u
}

func newRouteWithOif(table uint32, proto int, dst *net.IPNet, oif int) netlink.Route {
	r := newRoute(table, proto, dst)
	r.LinkIndex = oif
	return r
}

func waitPrune(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for prune pass: %s", what)
	}
}

// TestRouteWatcherSkipsDumpsOnUnrelatedAndCleanPodDel counts route-table dumps
// during link deletions that cannot affect any tracked route: an unrelated
// host veth (e.g. a peer veth in main) and a pod veth whose RTM_DELROUTE
// already arrived before RTM_DELLINK. Neither link deletion triggers a dump;
// the RTM_DELROUTE triggers two of the table's IPv4 routes, which find no
// route left for the prefix.
func TestRouteWatcherSkipsDumpsOnUnrelatedAndCleanPodDel(t *testing.T) {
	shortResubscribe(t)
	var mu sync.Mutex
	table := []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.10/32"), 10)}
	var calls []familyListCall
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
	pruneDone := make(chan struct{}, 16)
	w.onPruneDone = func() { pruneDone <- struct{}{} }
	rsubs := &fakeRouteSubs{}
	lsubs := &fakeLinkSubs{}
	w.subscribe = rsubs.subscribe
	lsubs.install(w)
	w.routeListFamily = func(family int, tb uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, familyListCall{family: family, table: tb})
		if tb != 100 {
			return nil, nil
		}
		var out []netlink.Route
		for _, r := range table {
			p, ok := redistributed(map[int]struct{}{unix.RTPROT_STATIC: {}}, int(r.Protocol), r.Dst)
			if ok && prefixMatchesFamily(p, family) {
				out = append(out, r)
			}
		}
		return out, nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	callCount := func() int { mu.Lock(); defer mu.Unlock(); return len(calls) }
	// Wait for Start's resync and the initial link-subscription prune.
	waitPrune(t, pruneDone, "initial link-subscription prune")
	<-w.Listed()
	rch, _ := rsubs.last()
	lch, _ := lsubs.last()
	base := callCount()

	// 1. Unrelated host link deleted (oif 99 has no tracked route in table 100).
	lch <- linkDelEvent(99)
	waitPrune(t, pruneDone, "unrelated RTM_DELLINK(99)")
	if got := callCount(); got != base {
		t.Fatalf("unrelated RTM_DELLINK triggered %d route dump(s), want 0 (calls=%v)", got-base, calls[base:])
	}

	// 2. Clean Pod DEL: RTM_DELROUTE removes 10.1.0.10/32 before RTM_DELLINK(10).
	mu.Lock()
	table = nil
	mu.Unlock()
	rch <- netlink.RouteUpdate{
		Type:  unix.RTM_DELROUTE,
		Route: newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.10/32"), 10),
	}
	delCall := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.10/32"), added: false}
	eventually(t, "RTM_DELROUTE withdraw", func() bool { return slices.Contains(sink.get(), delCall) })
	mu.Lock()
	got := slices.Clone(calls[base:])
	mu.Unlock()
	if want := []familyListCall{{family: unix.AF_INET, table: 100}, {family: unix.AF_UNSPEC, table: 100}}; !slices.Equal(got, want) {
		t.Fatalf("the RTM_DELROUTE of a clean Pod DEL dumped %v, want %v", got, want)
	}
	lch <- linkDelEvent(10)
	waitPrune(t, pruneDone, "clean Pod DEL RTM_DELLINK(10)")
	if n := callCount(); n != base+2 {
		t.Fatalf("the RTM_DELLINK of a clean Pod DEL triggered %d dump(s), want 0 (calls=%v)", n-base-2, calls[base+2:])
	}
}

// TestRouteWatcherPrunesRoutesLearnedOnlyFromDump verifies that routes learned
// solely from a Start resync dump or from SyncTable (never RTM_NEWROUTE) still
// record their oif and are pruned when that link is deleted.
func TestRouteWatcherPrunesRoutesLearnedOnlyFromDump(t *testing.T) {
	shortResubscribe(t)
	t.Run("from_start_resync", func(t *testing.T) {
		var mu sync.Mutex
		table := []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.1/32"), 20)}
		var calls []familyListCall
		sink := &lockedSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
		w.subscribe = (&fakeRouteSubs{}).subscribe
		lsubs := &fakeLinkSubs{}
		lsubs.install(w)
		w.routeListFamily = func(family int, tb uint32) ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, familyListCall{family: family, table: tb})
			return slices.Clone(table), nil
		}
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		eventually(t, "initial dumps", func() bool { mu.Lock(); defer mu.Unlock(); return len(calls) >= 2 })

		mu.Lock()
		table = nil
		base := len(calls)
		mu.Unlock()
		lch, _ := lsubs.last()
		lch <- linkDelEvent(20)
		wantDel := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.2.0.1/32"), added: false}
		eventually(t, "prune of dump-learned route", func() bool { return slices.Contains(sink.get(), wantDel) })
		mu.Lock()
		after := slices.Clone(calls[base:])
		mu.Unlock()
		// Two: a removal is confirmed by a second listing, of both families.
		if !slices.Equal(after, []familyListCall{{family: unix.AF_INET, table: 100}, {family: unix.AF_UNSPEC, table: 100}}) {
			t.Errorf("prune dumps = %v, want an AF_INET dump of table 100 and a dump of both families", after)
		}
	})

	t.Run("from_dump_table", func(t *testing.T) {
		var mu sync.Mutex
		table := []netlink.Route{newRouteWithOif(200, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.2/32"), 21)}
		var calls []familyListCall
		sink := &lockedSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
		w.subscribe = (&fakeRouteSubs{}).subscribe
		lsubs := &fakeLinkSubs{}
		lsubs.install(w)
		w.routeListFamily = func(family int, tb uint32) ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, familyListCall{family: family, table: tb})
			return slices.Clone(table), nil
		}
		if err := w.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		<-w.Listed()
		eventually(t, "link subscribe", func() bool { _, n := lsubs.last(); return n == 1 })

		if err := w.RegisterTable(200, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		if err := w.SyncTable(200); err != nil {
			t.Fatal(err)
		}
		wantAdd := sinkCall{table: 200, prefix: netip.MustParsePrefix("10.2.0.2/32"), added: true}
		eventually(t, "the listing SyncTable asked for", func() bool { return slices.Contains(sink.get(), wantAdd) })
		mu.Lock()
		table = nil
		base := len(calls)
		mu.Unlock()
		lch, _ := lsubs.last()
		lch <- linkDelEvent(21)
		wantDel := sinkCall{table: 200, prefix: netip.MustParsePrefix("10.2.0.2/32"), added: false}
		eventually(t, "prune of a route SyncTable listed", func() bool { return slices.Contains(sink.get(), wantDel) })
		mu.Lock()
		after := slices.Clone(calls[base:])
		mu.Unlock()
		if !slices.Equal(after, []familyListCall{{family: unix.AF_INET, table: 200}, {family: unix.AF_UNSPEC, table: 200}}) {
			t.Errorf("prune dumps = %v, want an AF_INET dump of table 200 and a dump of both families", after)
		}
	})
}

// TestRouteWatcherPrunesMultipathLegDeleted verifies that a multipath route
// with LinkIndex==0 and nexthop legs on multiple interfaces triggers a prune
// when any leg's link is deleted, does not dump for an unrelated link when all
// legs have known ifindexes, and conservatively prunes on any link deletion if
// any multipath leg has an unknown ifindex (LinkIndex<=0).
func TestRouteWatcherPrunesMultipathLegDeleted(t *testing.T) {
	shortResubscribe(t)

	t.Run("all_known_legs", func(t *testing.T) {
		mpRoute := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.0.0/24"))
		mpRoute.MultiPath = []*netlink.NexthopInfo{
			{LinkIndex: 30},
			{LinkIndex: 31},
		}
		var mu sync.Mutex
		table := []netlink.Route{mpRoute}
		var calls []familyListCall
		sink := &lockedSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
		pruneDone := make(chan struct{}, 16)
		w.onPruneDone = func() { pruneDone <- struct{}{} }
		w.subscribe = (&fakeRouteSubs{}).subscribe
		lsubs := &fakeLinkSubs{}
		lsubs.install(w)
		w.routeListFamily = func(family int, tb uint32) ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, familyListCall{family: family, table: tb})
			return slices.Clone(table), nil
		}
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		waitPrune(t, pruneDone, "initial link-subscription prune")
		<-w.Listed()
		lch, _ := lsubs.last()

		// Unrelated link deletion does not dump.
		mu.Lock()
		base := len(calls)
		mu.Unlock()
		lch <- linkDelEvent(99)
		waitPrune(t, pruneDone, "unrelated RTM_DELLINK(99)")
		mu.Lock()
		got := len(calls)
		mu.Unlock()
		if got != base {
			t.Fatalf("unrelated RTM_DELLINK dumped multipath table %d times, want 0", got-base)
		}

		// Deleting one nexthop leg (31) triggers prune and withdraws the route.
		mu.Lock()
		table = nil
		mu.Unlock()
		lch <- linkDelEvent(31)
		wantDel := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.3.0.0/24"), added: false}
		eventually(t, "multipath leg prune", func() bool { return slices.Contains(sink.get(), wantDel) })
	})

	t.Run("partial_unknown_leg", func(t *testing.T) {
		mpRoute := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.1.0/24"))
		mpRoute.MultiPath = []*netlink.NexthopInfo{
			{LinkIndex: 30},
			{LinkIndex: 0},
		}
		var mu sync.Mutex
		table := []netlink.Route{mpRoute}
		sink := &lockedSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
		pruneDone := make(chan struct{}, 16)
		w.onPruneDone = func() { pruneDone <- struct{}{} }
		w.subscribe = (&fakeRouteSubs{}).subscribe
		lsubs := &fakeLinkSubs{}
		lsubs.install(w)
		w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(table), nil
		}
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		waitPrune(t, pruneDone, "initial link-subscription prune")
		<-w.Listed()
		lch, _ := lsubs.last()

		// Deleting an ifindex not equal to 30 must still trigger a prune because
		// the second leg has LinkIndex==0 (sentinel 0 recorded).
		mu.Lock()
		table = nil
		mu.Unlock()
		lch <- linkDelEvent(77)
		wantDel := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.3.1.0/24"), added: false}
		eventually(t, "partial-unknown multipath prune", func() bool { return slices.Contains(sink.get(), wantDel) })
	})
}

// TestRouteWatcherPrunesUnknownLinkSentinelZero verifies that a tracked route
// with no positive LinkIndex (sentinel 0) conservatively prunes on any link
// deletion so routes without an explicit oif are never left stale.
func TestRouteWatcherPrunesUnknownLinkSentinelZero(t *testing.T) {
	shortResubscribe(t)
	var mu sync.Mutex
	table := []netlink.Route{newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.4.0.0/24"))} // LinkIndex == 0
	lists := 0
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
	w.subscribe = (&fakeRouteSubs{}).subscribe
	lsubs := &fakeLinkSubs{}
	lsubs.install(w)
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		lists++
		return slices.Clone(table), nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	eventually(t, "initial dumps", func() bool { mu.Lock(); defer mu.Unlock(); return lists >= 2 })

	mu.Lock()
	table = nil
	mu.Unlock()
	lch, _ := lsubs.last()
	lch <- linkDelEvent(99)
	wantDel := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.4.0.0/24"), added: false}
	eventually(t, "sentinel-0 prune on arbitrary RTM_DELLINK", func() bool { return slices.Contains(sink.get(), wantDel) })
}

// TestRouteWatcherPendingOverflowAndReconnectFallback verifies both safety
// fallbacks: overflowing maxPendingLinks collapses to a full prune, and a
// link-subscription reconnect triggers a full prune even with no RTM_DELLINK.
func TestRouteWatcherPendingOverflowAndReconnectFallback(t *testing.T) {
	shortResubscribe(t)

	t.Run("pending_overflow", func(t *testing.T) {
		defer func(prev int) { maxPendingLinks = prev }(maxPendingLinks)
		maxPendingLinks = 2

		sink := &lockedSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		var calls []familyListCall
		w.routeListFamily = func(family int, tb uint32) ([]netlink.Route, error) {
			calls = append(calls, familyListCall{family: family, table: tb})
			return nil, nil // route is gone
		}
		// Seed a route on LinkIndex 50.
		w.handleRouteUpdate(netlink.RouteUpdate{
			Type:  unix.RTM_NEWROUTE,
			Route: newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.5.0.1/32"), 50),
		})
		// Queue 3 unrelated links (> maxPendingLinks=2): must collapse to pendingAll.
		w.kickPruneLink(91)
		w.kickPruneLink(92)
		w.kickPruneLink(93)
		if err := w.pruneGone(); err != nil {
			t.Fatalf("pruneGone: %v", err)
		}
		wantDel := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.5.0.1/32"), added: false}
		if !slices.Contains(sink.get(), wantDel) {
			t.Fatalf("pending-set overflow did not fall back to full prune: calls=%v sink=%v", calls, sink.get())
		}
	})

	t.Run("link_reconnect", func(t *testing.T) {
		var mu sync.Mutex
		table := []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.5.0.2/32"), 51)}
		lists := 0
		sink := &lockedSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
		pruneDone := make(chan struct{}, 16)
		w.onPruneDone = func() { pruneDone <- struct{}{} }
		w.subscribe = (&fakeRouteSubs{}).subscribe
		lsubs := &fakeLinkSubs{}
		lsubs.install(w)
		w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			lists++
			return slices.Clone(table), nil
		}
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		<-w.Listed()
		eventually(t, "first link subscription", func() bool { _, n := lsubs.last(); return n == 1 })
		// Drain the initial link-subscribe prune before clearing the route
		// table so the withdrawal below can only come from the reconnect.
		waitPrune(t, pruneDone, "initial link-subscription prune")

		// Route disappears while link subscription drops; reconnect must prune it.
		mu.Lock()
		table = nil
		mu.Unlock()
		ch, _ := lsubs.last()
		close(ch)
		eventually(t, "second link subscription", func() bool { _, n := lsubs.last(); return n == 2 })
		wantDel := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.5.0.2/32"), added: false}
		eventually(t, "reconnect full prune", func() bool { return slices.Contains(sink.get(), wantDel) })
	})
}

// TestRouteWatcherMixedFamilyTablePrunesOnlyAffectedFamily verifies that in a
// table holding both IPv4 and IPv6 routes, deleting an IPv4-only link dumps
// AF_INET without withdrawing the IPv6 route, deleting an IPv6-only link
// dumps AF_INET6 without withdrawing IPv4, and a shared link dumps
// AF_UNSPEC. The listing that confirms a removal dumps AF_UNSPEC each time
// and still withdraws only in the affected family.
func TestRouteWatcherMixedFamilyTablePrunesOnlyAffectedFamily(t *testing.T) {
	shortResubscribe(t)
	v4Route := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.6.0.1/32"), 60)
	v6Route := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "2001:db8:6::1/128"), 61)
	v4Shared := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.6.0.2/32"), 62)
	v6Shared := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "2001:db8:6::2/128"), 62)

	var mu sync.Mutex
	table := []netlink.Route{v4Route, v6Route, v4Shared, v6Shared}
	var calls []familyListCall
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
	w.subscribe = (&fakeRouteSubs{}).subscribe
	lsubs := &fakeLinkSubs{}
	lsubs.install(w)
	w.routeListFamily = func(family int, tb uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, familyListCall{family: family, table: tb})
		var out []netlink.Route
		for _, r := range table {
			p, ok := redistributed(map[int]struct{}{unix.RTPROT_STATIC: {}}, int(r.Protocol), r.Dst)
			if ok && prefixMatchesFamily(p, family) {
				out = append(out, r)
			}
		}
		return out, nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	eventually(t, "initial dumps", func() bool { mu.Lock(); defer mu.Unlock(); return len(calls) >= 2 })
	lch, _ := lsubs.last()

	// 1. Delete IPv4-only link 60: must dump AF_INET only and keep IPv6 routes.
	mu.Lock()
	table = []netlink.Route{v6Route, v4Shared, v6Shared}
	base := len(calls)
	mu.Unlock()
	lch <- linkDelEvent(60)
	delV4 := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.6.0.1/32"), added: false}
	eventually(t, "v4 prune", func() bool { return slices.Contains(sink.get(), delV4) })
	mu.Lock()
	gotCalls := slices.Clone(calls[base:])
	mu.Unlock()
	// Two: a removal is confirmed by a second listing, of both families.
	if !slices.Equal(gotCalls, []familyListCall{{family: unix.AF_INET, table: 100}, {family: unix.AF_UNSPEC, table: 100}}) {
		t.Fatalf("v4-only link deletion dumped %v, want AF_INET/100, then AF_UNSPEC/100", gotCalls)
	}
	delV6 := sinkCall{table: 100, prefix: netip.MustParsePrefix("2001:db8:6::1/128"), added: false}
	if slices.Contains(sink.get(), delV6) {
		t.Fatal("AF_INET prune falsely withdrew an IPv6 route")
	}

	// 2. Delete IPv6-only link 61: must dump AF_INET6 only and keep v4Shared.
	mu.Lock()
	table = []netlink.Route{v4Shared, v6Shared}
	base = len(calls)
	mu.Unlock()
	lch <- linkDelEvent(61)
	eventually(t, "v6 prune", func() bool { return slices.Contains(sink.get(), delV6) })
	mu.Lock()
	gotCalls = slices.Clone(calls[base:])
	mu.Unlock()
	if !slices.Equal(gotCalls, []familyListCall{{family: unix.AF_INET6, table: 100}, {family: unix.AF_UNSPEC, table: 100}}) {
		t.Fatalf("v6-only link deletion dumped %v, want AF_INET6/100, then AF_UNSPEC/100", gotCalls)
	}
	delV4Shared := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.6.0.2/32"), added: false}
	if slices.Contains(sink.get(), delV4Shared) {
		t.Fatal("AF_INET6 prune falsely withdrew an IPv4 route")
	}

	// 3. Delete dual-stack link 62: must dump AF_UNSPEC and withdraw both.
	mu.Lock()
	table = nil
	base = len(calls)
	mu.Unlock()
	lch <- linkDelEvent(62)
	delV6Shared := sinkCall{table: 100, prefix: netip.MustParsePrefix("2001:db8:6::2/128"), added: false}
	eventually(t, "dual-stack prune", func() bool {
		s := sink.get()
		return slices.Contains(s, delV4Shared) && slices.Contains(s, delV6Shared)
	})
	mu.Lock()
	gotCalls = slices.Clone(calls[base:])
	mu.Unlock()
	if !slices.Equal(gotCalls, []familyListCall{{family: unix.AF_UNSPEC, table: 100}, {family: unix.AF_UNSPEC, table: 100}}) {
		t.Fatalf("dual-stack link deletion dumped %v, want [AF_UNSPEC/100] twice", gotCalls)
	}
}

// TestRouteWatcherSingleFamilyENOENTWithdrawsLastRoute_Kernel verifies on a
// real kernel netns that deleting the last IPv4 device in a routing table
// (which makes a strict-check AF_INET dump return ENOENT) withdraws the route
// cleanly rather than failing and retrying.
func TestRouteWatcherSingleFamilyENOENTWithdrawsLastRoute_Kernel(t *testing.T) {
	inTestNetns(t)
	dev := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "rtenoent0"}}
	if err := netlink.LinkAdd(dev); err != nil {
		t.Fatalf("LinkAdd: %v", err)
	}
	if err := netlink.LinkSetUp(dev); err != nil {
		t.Fatalf("LinkSetUp: %v", err)
	}
	l, err := netlink.LinkByName("rtenoent0")
	if err != nil {
		t.Fatal(err)
	}
	_, dst, _ := net.ParseCIDR("10.88.0.1/32")
	if err := netlink.RouteAdd(&netlink.Route{
		Table: 100, Dst: dst, LinkIndex: l.Attrs().Index, Protocol: unix.RTPROT_STATIC,
	}); err != nil {
		t.Fatalf("RouteAdd: %v", err)
	}

	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()

	wantAdd := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.88.0.1/32"), added: true}
	eventually(t, "initial kernel route add", func() bool { return slices.Contains(sink.get(), wantAdd) })

	// Deleting the device drops its IPv4 route without RTM_DELROUTE and
	// empties table 100 (AF_INET strict dump returns ENOENT).
	if err := netlink.LinkDel(l); err != nil {
		t.Fatalf("LinkDel: %v", err)
	}
	wantDel := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.88.0.1/32"), added: false}
	eventually(t, "kernel ENOENT prune withdraw", func() bool { return slices.Contains(sink.get(), wantDel) })
}
