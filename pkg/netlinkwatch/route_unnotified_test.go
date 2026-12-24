package netlinkwatch

import (
	"context"
	"errors"
	"maps"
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

type fakeSubs[U any, O any] struct {
	mu    sync.Mutex
	chans []chan<- U
}

func (f *fakeSubs[U, O]) subscribe(ch chan<- U, _ <-chan struct{}, _ O) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chans = append(f.chans, ch)
	return nil
}

// closeAll closes the channels handed out, as the library does when a
// subscription ends, so the watcher's drains return.
func (f *fakeSubs[U, O]) closeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ch := range f.chans {
		close(ch)
	}
	f.chans = nil
}

func (f *fakeSubs[U, O]) last() chan<- U {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.chans) == 0 {
		return nil
	}
	return f.chans[len(f.chans)-1]
}

// unnotifiedFakes are a watcher's subscriptions, all fakes.
type unnotifiedFakes struct {
	routes   *fakeRouteSubs
	links    *fakeSubs[netlink.LinkUpdate, netlink.LinkSubscribeOptions]
	addrs    *fakeSubs[netlink.AddrUpdate, netlink.AddrSubscribeOptions]
	nexthops *fakeSubs[nexthopUpdate, subscribeOpts]
}

// startUnnotified starts w on fakes and waits for its first listing and its
// three subscriptions. Stopping w and closing the fakes is a cleanup.
func startUnnotified(t *testing.T, w *RouteWatcher) unnotifiedFakes {
	t.Helper()
	f := unnotifiedFakes{
		routes:   &fakeRouteSubs{},
		links:    &fakeSubs[netlink.LinkUpdate, netlink.LinkSubscribeOptions]{},
		addrs:    &fakeSubs[netlink.AddrUpdate, netlink.AddrSubscribeOptions]{},
		nexthops: &fakeSubs[nexthopUpdate, subscribeOpts]{},
	}
	w.subscribe = f.routes.subscribe
	w.linkSubscribe, w.addrSubscribe, w.nexthopSubscribe = f.links.subscribe, f.addrs.subscribe, f.nexthops.subscribe
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		w.Stop()
		f.links.closeAll()
		f.addrs.closeAll()
		f.nexthops.closeAll()
		f.routes.mu.Lock()
		for _, ch := range f.routes.chans {
			close(ch)
		}
		f.routes.mu.Unlock()
	})
	<-w.Listed()
	eventually(t, "three subscriptions", func() bool {
		return f.links.last() != nil && f.addrs.last() != nil && f.nexthops.last() != nil
	})
	return f
}

// The kernel removes routes without an RTM_DELROUTE when a link is set
// down, when an IPv4 address is deleted and when a nexthop object is
// deleted: each of these events makes the watcher read the tables with
// routes that may be gone and remove the prefixes whose route is. A link
// that is up, a new address and an IPv6 address deletion read nothing.
func TestRouteWatcherPrunesOnUnnotifiedRemovals(t *testing.T) {
	shortResubscribe(t)
	const oifA, oifB = 10, 20
	var mu sync.Mutex
	table := []netlink.Route{
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), oifA),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24"), oifB),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.0.0/24"), oifB),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.4.0.0/24"), oifA),
	}
	lists := 0
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	// The checks below time the prunes; the gate's wait is tested apart.
	w.settleDelay, w.pruneEvery, w.listSpacing = 0, 0, 0
	pruneDone := make(chan struct{}, 16)
	w.onPruneDone = func() { pruneDone <- struct{}{} }
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		lists++
		return slices.Clone(table), nil
	}
	f := startUnnotified(t, w)
	links, addrs, nexthops := f.links, f.addrs, f.nexthops
	// Let the prunes of the three subscriptions finish.
	quiet := func() {
		for {
			select {
			case <-pruneDone:
			case <-time.After(100 * time.Millisecond):
				return
			}
		}
	}
	quiet()
	listed := func() int { mu.Lock(); defer mu.Unlock(); return lists }
	drop := func(cidr string) {
		mu.Lock()
		defer mu.Unlock()
		table = slices.DeleteFunc(table, func(r netlink.Route) bool { return r.Dst.String() == cidr })
	}
	removed := func(cidr string) sinkCall {
		return sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: false}
	}
	nothingRead := func(what string, send func()) {
		t.Helper()
		n := listed()
		send()
		time.Sleep(50 * time.Millisecond)
		quiet()
		if listed() != n {
			t.Errorf("%s read the table", what)
		}
	}

	// Events that remove no route.
	nothingRead("a link that is up", func() {
		u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
		u.Index, u.Flags = oifA, unix.IFF_UP|unix.IFF_RUNNING|unix.IFF_LOWER_UP
		links.last() <- u
	})
	nothingRead("a new IPv4 address", func() {
		addrs.last() <- netlink.AddrUpdate{LinkIndex: oifA, NewAddr: true, LinkAddress: net.IPNet{IP: net.IPv4(10, 1, 0, 1), Mask: net.CIDRMask(24, 32)}}
	})
	nothingRead("a deleted IPv6 address", func() {
		addrs.last() <- netlink.AddrUpdate{LinkIndex: oifA, LinkAddress: net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)}}
	})
	nothingRead("a link without routes set down", func() {
		u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
		u.Index = 99
		links.last() <- u
	})

	// The link of 10.1.0.0/24 is set down.
	drop("10.1.0.0/24")
	u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
	u.Index = oifA
	links.last() <- u
	eventually(t, "removal on link down", func() bool { return slices.Contains(sink.get(), removed("10.1.0.0/24")) })

	// An IPv4 address is deleted.
	drop("10.2.0.0/24")
	addrs.last() <- netlink.AddrUpdate{LinkIndex: 99, LinkAddress: net.IPNet{IP: net.IPv4(10, 9, 0, 1), Mask: net.CIDRMask(24, 32)}}
	eventually(t, "removal on address deletion", func() bool { return slices.Contains(sink.get(), removed("10.2.0.0/24")) })

	// A nexthop object is deleted.
	drop("10.3.0.0/24")
	nexthops.last() <- nexthopUpdate{}
	eventually(t, "removal on nexthop deletion", func() bool { return slices.Contains(sink.get(), removed("10.3.0.0/24")) })

	// The link of 10.4.0.0/24 loses carrier: the kernel deletes its nexthop
	// objects, and the routes using them, without an event of either.
	drop("10.4.0.0/24")
	u = netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
	u.Index, u.Flags = oifA, unix.IFF_UP
	links.last() <- u
	eventually(t, "removal on carrier loss", func() bool { return slices.Contains(sink.get(), removed("10.4.0.0/24")) })
}

// An event is pruned for a second time a settle delay later: the kernel can
// still list the routes it is about to remove when the event arrives, and an
// RTM_NEWROUTE sent before the event can arrive after it.
func TestRouteWatcherPrunesAgainAfterTheEvent(t *testing.T) {
	shortResubscribe(t)
	const oif = 10
	p, q := "10.1.0.0/24", "10.2.0.0/24"
	var mu sync.Mutex
	table := []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, p), oif)}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay, w.pruneEvery, w.listSpacing = 300*time.Millisecond, 0, 0
	pruneDone := make(chan struct{}, 16)
	w.onPruneDone = func() { pruneDone <- struct{}{} }
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(table), nil
	}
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

	u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
	u.Index = oif
	f.links.last() <- u
	waitPrune(t, pruneDone, "the first prune")
	// The first prune still listed p. The kernel removes it now, and the
	// RTM_NEWROUTE of q, through the same link and removed with it, arrives.
	mu.Lock()
	table = nil
	mu.Unlock()
	rch, _ := f.routes.last()
	rch <- netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, q), oif)}
	added := sinkCall{table: 100, prefix: netip.MustParsePrefix(q), added: true}
	eventually(t, "the late add", func() bool { return slices.Contains(sink.get(), added) })
	if slices.Contains(sink.get(), sinkCall{table: 100, prefix: netip.MustParsePrefix(p), added: false}) {
		t.Fatal("the first prune removed a prefix the table still listed")
	}
	for _, cidr := range []string{p, q} {
		gone := sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: false}
		eventually(t, "the second prune removing "+cidr, func() bool { return slices.Contains(sink.get(), gone) })
	}
}

// The second prune of an event that comes while the timer of an earlier one
// runs waits for a timer of its own, so it too comes a whole delay after its
// event.
func TestSecondPrunesWaitAWholeDelay(t *testing.T) {
	w := NewRouteWatcher(&lockedSink{}, zap.NewNop())
	w.settleDelay = time.Hour
	w.kickPruneSettled(1)
	w.kickPruneSettled(2)
	w.pendingMu.Lock()
	armed, next := maps.Clone(w.settleArmed.links), maps.Clone(w.settleNext.links)
	w.pendingMu.Unlock()
	if !maps.Equal(armed, map[int]struct{}{1: {}}) || !maps.Equal(next, map[int]struct{}{2: {}}) {
		t.Fatalf("armed %v, next %v; want link 1 on the running timer and link 2 on the next", armed, next)
	}
	w.takePendingLinks()
	w.pendingMu.Lock()
	w.settleTimer.Stop()
	w.pendingMu.Unlock()
	w.kickSettled() // the first timer fires
	links, _ := w.takePendingLinks()
	w.pendingMu.Lock()
	armed, timer := maps.Clone(w.settleArmed.links), w.settleTimer
	w.pendingMu.Unlock()
	if !maps.Equal(links, map[int]struct{}{1: {}}) || !maps.Equal(armed, map[int]struct{}{2: {}}) || timer == nil {
		t.Fatalf("pruned %v and armed %v (timer %v); want link 1 pruned and link 2 on a new timer", links, armed, timer != nil)
	}
	w.Stop()
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	if w.settleTimer != nil {
		t.Fatal("Stop left a timer")
	}
}

// Every table is pruned at a fixed interval too, for a route whose removal
// no event showed, and a prefix the table holds that is not delivered as
// added (a prune removed it while two dumps skipped its route) is added
// back. No subscription runs, so no other prune does.
func TestRouteWatcherPrunesEveryInterval(t *testing.T) {
	shortResubscribe(t)
	var mu sync.Mutex
	table := []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay, w.pruneEvery, w.listSpacing = 0, 50*time.Millisecond, 0
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(table), nil
	}
	routes := &fakeRouteSubs{}
	w.subscribe = routes.subscribe
	w.linkSubscribe, w.addrSubscribe, w.nexthopSubscribe = nil, nil, nil
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		w.Stop()
		routes.mu.Lock()
		for _, ch := range routes.chans {
			close(ch)
		}
		routes.mu.Unlock()
	})
	<-w.Listed()
	mu.Lock()
	table = nil
	mu.Unlock()
	gone := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: false}
	eventually(t, "the removal by the interval prune", func() bool { return slices.Contains(sink.get(), gone) })

	n := len(sink.get())
	mu.Lock()
	table = []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10)}
	mu.Unlock()
	back := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}
	eventually(t, "the add back by the interval prune", func() bool { return slices.Contains(sink.get()[n:], back) })
}

// The library drops a route event it cannot decode and reports it to the
// subscription's ErrorCallback; the tables are read again then, which
// removes a prefix whose route went, adds one that came, and delivers one
// that stays again as added, so the exporter reviews it as on the event.
func TestRouteWatcherRereadsTheTablesOnARouteEventItCannotDecode(t *testing.T) {
	var mu sync.Mutex
	stays := newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.0.0/24"), 10)
	table := []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), 10), stays}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay, w.pruneEvery = 0, 0
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(table), nil
	}
	routes := &fakeRouteSubs{}
	w.subscribe = routes.subscribe
	w.linkSubscribe, w.addrSubscribe, w.nexthopSubscribe = nil, nil, nil
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		w.Stop()
		routes.mu.Lock()
		for _, ch := range routes.chans {
			close(ch)
		}
		routes.mu.Unlock()
	})
	<-w.Listed()
	routes.mu.Lock()
	onErr := routes.onErr
	routes.mu.Unlock()

	mu.Lock()
	table = []netlink.Route{newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24"), 10), stays}
	mu.Unlock()
	n := len(sink.get())
	onErr(errors.New("DecodeSEG6Encap: error parsing Segment List"))
	gone := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: false}
	came := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.2.0.0/24"), added: true}
	again := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.3.0.0/24"), added: true}
	eventually(t, "the re-read after the undecodable event", func() bool {
		got := sink.get()[n:]
		return slices.Contains(got, gone) && slices.Contains(got, came) && slices.Contains(got, again)
	})
}
