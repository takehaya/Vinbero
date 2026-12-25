package netlinkwatch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func shortResubscribe(t *testing.T) {
	t.Helper()
	minD, maxD := netlinksub.MinDelay, netlinksub.MaxDelay
	netlinksub.MinDelay, netlinksub.MaxDelay = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { netlinksub.MinDelay, netlinksub.MaxDelay = minD, maxD })
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// fakeNeighSubs hands out subscriptions whose channels the test closes and
// feeds; the first fails is the number of attempts after the first that
// fail.
type fakeNeighSubs struct {
	mu    sync.Mutex
	chans []chan<- netlink.NeighUpdate
	fails int
	tries int
}

func (f *fakeNeighSubs) subscribe(ch chan<- netlink.NeighUpdate, _ <-chan struct{}, o netlink.NeighSubscribeOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tries++
	if f.tries > 1 && f.tries <= 1+f.fails {
		return errors.New("no buffer space available")
	}
	if o.ListExisting {
		return errors.New("ListExisting sends its request to the group's other subscribers")
	}
	f.chans = append(f.chans, ch)
	return nil
}

func (f *fakeNeighSubs) last() (chan<- netlink.NeighUpdate, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.chans) == 0 {
		return nil, 0
	}
	return f.chans[len(f.chans)-1], len(f.chans)
}

// An FDB subscription that ends is subscribed again, past failed attempts,
// and the FDB is replayed again, so a MAC learned while it was down still
// reaches fdb_map; updates on the new subscription are applied.
func TestFDBWatcherResubscribesAndReplays(t *testing.T) {
	shortResubscribe(t)
	macA := net.HardwareAddr{0x02, 0, 0, 0, 0, 0xa}
	macB := net.HardwareAddr{0x02, 0, 0, 0, 0, 0xb}
	macC := net.HardwareAddr{0x02, 0, 0, 0, 0, 0xc}
	var mu sync.Mutex
	fdb := []netlink.Neigh{{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: macA}}
	ops := &lockedFdbMapOps{fakeFdbMapOps: &fakeFdbMapOps{}}
	subs := &fakeNeighSubs{fails: 2}
	w := &FDBWatcher{
		mapOps:  ops,
		logger:  zap.NewNop(),
		allowed: make(map[int]uint16),
		neighList: func(int, int) ([]netlink.Neigh, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(fdb), nil
		},
		subscribe: subs.subscribe,
		done:      make(chan struct{}),
	}
	w.RegisterBridge(10, 100)
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	if got := ops.learned(); !slices.Equal(got, []string{macA.String()}) {
		t.Fatalf("Start replayed %v, want %s", got, macA)
	}

	// Learned while the subscription is down.
	mu.Lock()
	fdb = append(fdb, netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: macB})
	mu.Unlock()
	first, _ := subs.last()
	close(first)
	eventually(t, "a second subscription", func() bool { _, n := subs.last(); return n == 2 })
	eventually(t, "the replay after the resubscribe", func() bool { return slices.Contains(ops.learned(), macB.String()) })

	second, _ := subs.last()
	second <- netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: macC}}
	eventually(t, "an update on the new subscription", func() bool { return slices.Contains(ops.learned(), macC.String()) })
	subs.mu.Lock()
	tries := subs.tries
	subs.mu.Unlock()
	if tries != 4 {
		t.Errorf("subscribe called %d times, want 4 (the first, two failures, the one that came back)", tries)
	}
}

type fakeRouteSubs struct {
	mu    sync.Mutex
	chans []chan<- netlink.RouteUpdate
	onErr func(error) // the ErrorCallback of the last subscription
}

func (f *fakeRouteSubs) subscribe(ch chan<- netlink.RouteUpdate, _ <-chan struct{}, o netlink.RouteSubscribeOptions) error {
	if o.ListExisting {
		return errors.New("ListExisting sends its request to the group's other subscribers")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chans = append(f.chans, ch)
	f.onErr = o.ErrorCallback
	return nil
}

func (f *fakeRouteSubs) last() (chan<- netlink.RouteUpdate, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.chans) == 0 {
		return nil, 0
	}
	return f.chans[len(f.chans)-1], len(f.chans)
}

// Start replays the registered tables. After a subscription that ended
// comes back, the tables are resynced: a route added meanwhile is delivered
// as added, and a prefix whose route was deleted meanwhile as removed.
func TestRouteWatcherResyncsAfterResubscribe(t *testing.T) {
	shortResubscribe(t)
	r := func(cidr string) netlink.Route {
		return newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, cidr))
	}
	var mu sync.Mutex
	table := []netlink.Route{r("10.1.0.0/24"), r("10.2.0.0/24")}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	subs := &fakeRouteSubs{}
	w.subscribe = subs.subscribe
	// Only the route resubscription lists the table: no prune can make its
	// change in its place.
	w.linkSubscribe, w.addrSubscribe, w.nexthopSubscribe, w.pruneEvery = nil, nil, nil, 0
	w.routeList = func(tb uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		if tb != 100 {
			return nil, nil
		}
		return slices.Clone(table), nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	call := func(cidr string, added bool) sinkCall {
		return sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: added}
	}
	eventually(t, "the replay at Start", func() bool {
		c := sink.get()
		return slices.Contains(c, call("10.1.0.0/24", true)) && slices.Contains(c, call("10.2.0.0/24", true))
	})

	mu.Lock()
	table = []netlink.Route{r("10.1.0.0/24"), r("10.3.0.0/24")} // 10.2 deleted, 10.3 added while down
	mu.Unlock()
	n0 := len(sink.get())
	first, _ := subs.last()
	close(first)
	eventually(t, "the resync after the resubscribe", func() bool {
		c := sink.get()[n0:]
		return slices.Contains(c, call("10.2.0.0/24", false)) && slices.Contains(c, call("10.3.0.0/24", true))
	})
	if slices.Contains(sink.get()[n0:], call("10.1.0.0/24", false)) {
		t.Error("the resync removed a prefix whose route is still there")
	}

	// A removed prefix is not removed again by the next resync.
	n1 := len(sink.get())
	second, _ := subs.last()
	close(second)
	eventually(t, "a third subscription", func() bool { _, n := subs.last(); return n == 3 })
	eventually(t, "the second resync", func() bool { return slices.Contains(sink.get()[n1:], call("10.3.0.0/24", true)) })
	if slices.Contains(sink.get()[n1:], call("10.2.0.0/24", false)) {
		t.Error("a prefix removed by the last resync was removed again")
	}
}

// The resync delivers its removals before its adds, so a sink with a prefix
// cap has room for the route that replaced a deleted one.
func TestRouteWatcherResyncRemovesFirst(t *testing.T) {
	shortResubscribe(t)
	r := func(cidr string) netlink.Route { return newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, cidr)) }
	var mu sync.Mutex
	table := []netlink.Route{r("10.1.0.0/24")}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	subs := &fakeRouteSubs{}
	w.subscribe = subs.subscribe
	// Only the route resubscription lists the table: no prune can make its
	// change in its place.
	w.linkSubscribe, w.addrSubscribe, w.nexthopSubscribe, w.pruneEvery = nil, nil, nil, 0
	w.routeList = func(uint32) ([]netlink.Route, error) {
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
	add1 := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}
	eventually(t, "the replay at Start", func() bool { return slices.Contains(sink.get(), add1) })
	mu.Lock()
	table = []netlink.Route{r("10.2.0.0/24")}
	mu.Unlock()
	first, _ := subs.last()
	close(first)
	del1 := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: false}
	add2 := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.2.0.0/24"), added: true}
	eventually(t, "the resync", func() bool { return slices.Contains(sink.get(), add2) })
	c := sink.get()
	if i, j := slices.Index(c, del1), slices.Index(c, add2); i < 0 || i > j {
		t.Errorf("resync delivered %v: the removal must come before the add", c)
	}
}

// A change read under a table's registration is dropped once the table is
// registered again (with another protocol list, whose own replay covers it)
// or unregistered.
func TestRouteWatcherDropsChangesOfAReplacedRegistration(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	w.mu.RLock()
	gen := w.regGen[100]
	w.mu.RUnlock()
	p := netip.MustParsePrefix("10.1.0.0/24")
	w.sendAs(100, gen, p, true)
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	w.sendAs(100, gen, p, false)
	w.UnregisterTable(100)
	w.send(100, p, true)
	if len(sink.calls) != 1 || !sink.calls[0].added {
		t.Errorf("sink got %v, want only the add read under the current registration", sink.calls)
	}
}

// A listing that fails after a resubscribe or at Start is repeated until it
// succeeds, for the routes and for the FDB.
func TestWatchersRetryAFailedListing(t *testing.T) {
	shortResubscribe(t)
	t.Run("routes", func(t *testing.T) {
		var mu sync.Mutex
		fail := false
		table := []netlink.Route{newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))}
		sink := &lockedSink{}
		w := NewRouteWatcher(sink, zap.NewNop())
		subs := &fakeRouteSubs{}
		w.subscribe = subs.subscribe
		// Only the route resubscription lists the table: no prune can take
		// the failure in its place.
		w.linkSubscribe, w.addrSubscribe, w.nexthopSubscribe, w.pruneEvery = nil, nil, nil, 0
		w.routeList = func(uint32) ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			if fail {
				fail = false
				return nil, errors.New("results may be incomplete or inconsistent")
			}
			return slices.Clone(table), nil
		}
		if err := w.RegisterTable(100, []string{"static"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		add1 := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}
		eventually(t, "the replay at Start", func() bool { return slices.Contains(sink.get(), add1) })
		mu.Lock()
		table, fail = nil, true
		mu.Unlock()
		first, _ := subs.last()
		close(first)
		del1 := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: false}
		eventually(t, "the removal from the repeated resync", func() bool { return slices.Contains(sink.get(), del1) })
	})
	t.Run("FDB", func(t *testing.T) {
		mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0xd}
		var mu sync.Mutex
		fails := 1
		ops := &lockedFdbMapOps{fakeFdbMapOps: &fakeFdbMapOps{}}
		w := &FDBWatcher{
			mapOps:  ops,
			logger:  zap.NewNop(),
			allowed: make(map[int]uint16),
			neighList: func(int, int) ([]netlink.Neigh, error) {
				mu.Lock()
				defer mu.Unlock()
				if fails > 0 {
					fails--
					return nil, errors.New("results may be incomplete or inconsistent")
				}
				return []netlink.Neigh{{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac}}, nil
			},
			subscribe: (&fakeNeighSubs{}).subscribe,
			done:      make(chan struct{}),
		}
		w.RegisterBridge(10, 100)
		if err := w.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		eventually(t, "the repeated replay", func() bool { return slices.Contains(ops.learned(), mac.String()) })
	})
}

type fakeLinkSubs struct {
	mu    sync.Mutex
	chans []chan<- netlink.LinkUpdate
}

func (f *fakeLinkSubs) subscribe(ch chan<- netlink.LinkUpdate, _ <-chan struct{}, _ netlink.LinkSubscribeOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chans = append(f.chans, ch)
	return nil
}

// install has w follow f for its link events, leaves the address and
// nexthop events out, and prunes once per event and never on a timer.
func (f *fakeLinkSubs) install(w *RouteWatcher) {
	w.linkSubscribe = f.subscribe
	w.addrSubscribe = nil
	w.nexthopSubscribe = nil
	w.settleDelay = 0
	w.pruneEvery = 0
}

func (f *fakeLinkSubs) last() (chan<- netlink.LinkUpdate, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.chans) == 0 {
		return nil, 0
	}
	return f.chans[len(f.chans)-1], len(f.chans)
}

// The kernel drops the IPv4 routes of a deleted device without an
// RTM_DELROUTE: a link deletion makes the watcher remove the prefixes whose
// route is gone, and deliver nothing for the others. A bridge port leaving
// its bridge (RTM_DELLINK of family AF_BRIDGE) is not a deletion. A link
// subscription that comes back looks again.
func TestRouteWatcherRemovesRoutesOfADeletedLink(t *testing.T) {
	shortResubscribe(t)
	r := func(cidr string) netlink.Route { return newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, cidr)) }
	var mu sync.Mutex
	table := []netlink.Route{r("10.1.0.1/32"), r("10.1.0.2/32"), r("10.1.0.3/32")}
	lists := 0
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
	w.subscribe = (&fakeRouteSubs{}).subscribe
	links := &fakeLinkSubs{}
	links.install(w)
	w.routeList = func(uint32) ([]netlink.Route, error) {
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
	call := func(cidr string, added bool) sinkCall {
		return sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: added}
	}
	eventually(t, "the replay at Start", func() bool { return len(sink.get()) == 3 })
	eventually(t, "a link subscription", func() bool { _, n := links.last(); return n == 1 })
	listed := func() int { mu.Lock(); defer mu.Unlock(); return lists }
	// Start's resync and the look of the first link subscription.
	eventually(t, "the listing of the first link subscription", func() bool { return listed() >= 2 })

	// A bridge port leaving its bridge: no listing, nothing delivered.
	ch, _ := links.last()
	n0 := listed()
	port := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_DELLINK}}
	port.Family = unix.AF_BRIDGE
	ch <- port
	up := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
	up.Flags = unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP
	ch <- up
	time.Sleep(50 * time.Millisecond)
	if listed() != n0 || len(sink.get()) != 3 {
		t.Errorf("a bridge port leaving or a link that is up listed the tables (%d -> %d) or delivered %v", n0, listed(), sink.get()[3:])
	}

	// The pod veth of 10.1.0.2 is deleted; its route went with it.
	mu.Lock()
	table = []netlink.Route{r("10.1.0.1/32"), r("10.1.0.3/32")}
	mu.Unlock()
	n1 := len(sink.get())
	ch <- netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_DELLINK}}
	eventually(t, "the removal of 10.1.0.2", func() bool { return slices.Contains(sink.get()[n1:], call("10.1.0.2/32", false)) })
	if got := sink.get()[n1:]; len(got) != 1 {
		t.Errorf("a link deletion delivered %v, want only the removal of 10.1.0.2", got)
	}

	// Deleted while the link subscription was down: caught when it is back.
	mu.Lock()
	table = []netlink.Route{r("10.1.0.1/32")}
	mu.Unlock()
	close(ch)
	eventually(t, "a second link subscription", func() bool { _, n := links.last(); return n == 2 })
	eventually(t, "the removal of 10.1.0.3", func() bool { return slices.Contains(sink.get(), call("10.1.0.3/32", false)) })
	if slices.Contains(sink.get(), call("10.1.0.1/32", false)) {
		t.Error("removed a prefix whose route is still there")
	}
}

// A listing after a link deletion that fails is retried, so the removal is
// not lost until the next deletion.
func TestRouteWatcherRetriesAFailedPrune(t *testing.T) {
	shortResubscribe(t)
	r := func(cidr string) netlink.Route { return newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, cidr)) }
	var mu sync.Mutex
	table := []netlink.Route{r("10.1.0.1/32"), r("10.1.0.2/32")}
	failNext := false
	lists := 0
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.listSpacing = 0 // passes run in event order; route_gate_test.go covers the wait
	w.subscribe = (&fakeRouteSubs{}).subscribe
	links := &fakeLinkSubs{}
	links.install(w)
	w.routeList = func(uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		lists++
		if failNext {
			failNext = false
			return nil, errors.New("results may be incomplete or inconsistent")
		}
		return slices.Clone(table), nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	eventually(t, "the replay at Start", func() bool { return len(sink.get()) == 2 })
	eventually(t, "a link subscription", func() bool { _, n := links.last(); return n == 1 })
	// Start's resync and the look of the first link subscription.
	eventually(t, "the first listings", func() bool { mu.Lock(); defer mu.Unlock(); return lists >= 2 })
	mu.Lock()
	table = []netlink.Route{r("10.1.0.1/32")}
	failNext = true
	mu.Unlock()
	ch, _ := links.last()
	ch <- netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_DELLINK}}
	del := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.2/32"), added: false}
	eventually(t, "the removal after the retry", func() bool { return slices.Contains(sink.get(), del) })
}

// Listed closes only once a resync delivered every route the watched tables
// held: not after a listing that failed, and with the routes already handed
// to the sink when it does.
func TestRouteWatcherListedAfterTheRoutesAreDelivered(t *testing.T) {
	shortResubscribe(t)
	r := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.subscribe = (&fakeRouteSubs{}).subscribe
	fail := make(chan struct{})
	var mu sync.Mutex
	lists := 0
	w.routeList = func(uint32) ([]netlink.Route, error) {
		mu.Lock()
		lists++
		n := lists
		mu.Unlock()
		if n == 1 {
			<-fail // the test checks Listed while the first listing is still in progress
			return nil, errors.New("dump interrupted")
		}
		return []netlink.Route{r}, nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	select {
	case <-w.Listed():
		t.Fatal("Listed closed before any listing completed")
	default:
	}
	close(fail)
	select {
	case <-w.Listed():
	case <-time.After(5 * time.Second):
		t.Fatal("Listed did not close after the retried listing")
	}
	want := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}
	if !slices.Contains(sink.get(), want) {
		t.Errorf("Listed closed before the route reached the sink: %v", sink.get())
	}
	mu.Lock()
	defer mu.Unlock()
	if lists < 2 {
		t.Errorf("Listed closed after %d listings; the first one failed", lists)
	}
}
