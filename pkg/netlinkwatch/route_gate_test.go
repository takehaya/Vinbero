package netlinkwatch

import (
	"context"
	"encoding/binary"
	"errors"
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

// After a pass that took d, the gate lets the next one start spacing*d after
// it ended, and no later than maxListWait after.
func TestListingGateWaitsSpacingTimesTheLastPass(t *testing.T) {
	g := listingGate{spacing: 4}
	defer g.stop()
	t0 := time.Now()
	if !g.ready(t0) {
		t.Fatal("the first pass waited")
	}
	end := t0.Add(10 * time.Millisecond)
	g.ran(t0, end)
	if g.ready(end.Add(39 * time.Millisecond)) {
		t.Fatal("a pass started before four times the last one had passed")
	}
	if g.wake == nil {
		t.Fatal("no timer set for the pass that waits")
	}
	if g.ready(end.Add(41 * time.Millisecond)) {
		t.Fatal("a pass started while the timer of the waiting one was set")
	}
	select {
	case <-g.wake:
	case <-time.After(5 * time.Second):
		t.Fatal("the timer did not fire")
	}
	g.fired()
	if !g.ready(end.Add(41 * time.Millisecond)) {
		t.Fatal("the pass still waited after four times the last one")
	}

	g.ran(end, end.Add(time.Hour))
	if !g.ready(end.Add(time.Hour + maxListWait)) {
		t.Fatalf("a pass waited longer than %v", maxListWait)
	}
}

// A pass run while another waited (follow runs it before a listing the gate
// does not hold) drops the timer of the one that waited: the next pass
// waits from the one that ran.
func TestListingGateWaitsFromAPassRunEarly(t *testing.T) {
	g := listingGate{spacing: 4}
	defer g.stop()
	t0 := time.Now()
	g.ran(t0, t0.Add(2*time.Second)) // the next waits 8 s
	if g.ready(t0.Add(3 * time.Second)) {
		t.Fatal("a pass started within the wait")
	}
	g.ran(t0.Add(3*time.Second), t0.Add(3*time.Second+time.Millisecond))
	if g.wake != nil {
		t.Fatal("the timer of the pass that waited is still set")
	}
	if !g.ready(t0.Add(3*time.Second + 5*time.Millisecond)) {
		t.Fatal("a pass still waited for the wait of the pass before the one that ran")
	}
}

// Removals that keep coming while each listing of the table takes long are
// listed together, so the listings take at most about a fifth of the time,
// and every removal is still delivered.
func TestRemovalsListTheTableAtMostAShareOfTheTime(t *testing.T) {
	const (
		prefixes = 400
		listCost = 20 * time.Millisecond
		every    = 2 * time.Millisecond
	)
	route := func(i int) netlink.Route {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, uint32(10<<24+i<<8))
		return newRoute(100, unix.RTPROT_STATIC, &net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)})
	}
	var mu sync.Mutex
	table := map[int]netlink.Route{}
	for i := range prefixes {
		table[i] = route(i)
	}
	var busy time.Duration
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	lsubs := &fakeLinkSubs{}
	lsubs.install(w)
	w.linkSubscribe = nil
	rsubs := &fakeRouteSubs{}
	w.subscribe = rsubs.subscribe
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		start := time.Now()
		mu.Lock()
		out := make([]netlink.Route, 0, len(table))
		for _, r := range table {
			out = append(out, r)
		}
		mu.Unlock()
		time.Sleep(listCost)
		mu.Lock()
		busy += time.Since(start)
		mu.Unlock()
		return out, nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer stopFakes(w, rsubs, lsubs)
	<-w.Listed()
	ch, _ := rsubs.last()
	mu.Lock()
	busy = 0
	mu.Unlock()
	start := time.Now()
	for i := range prefixes {
		mu.Lock()
		r := table[i]
		delete(table, i)
		mu.Unlock()
		ch <- netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: r}
		time.Sleep(every)
	}
	eventually(t, "every removal", func() bool {
		for i := range prefixes {
			p, _ := netip.ParsePrefix(route(i).Dst.String())
			if w.Holds(100, p) {
				return false
			}
		}
		return true
	})
	wall := time.Since(start)
	mu.Lock()
	share := busy.Seconds() / wall.Seconds()
	mu.Unlock()
	// A fifth, and room for the listing that ran when the last removal
	// came.
	if share > 0.35 {
		t.Fatalf("listings took %.0f%% of %v", 100*share, wall)
	}
}

// gatedWatch starts a watcher of table 100 (static) holding prefixes routes
// 10.0.i.0/24, whose listings take listCost each, with no link, address or
// nexthop subscription. del deletes route i from the table and returns its
// RTM_DELROUTE. After one removal the gate holds the next pass for about
// eight listings.
func gatedWatch(t *testing.T, prefixes int, listCost time.Duration, subscribe func(chan<- netlink.RouteUpdate, <-chan struct{}, netlink.RouteSubscribeOptions) error) (w *RouteWatcher, sink *lockedSink, del func(i int) netlink.RouteUpdate) {
	t.Helper()
	route := func(i int) netlink.Route {
		return newRoute(100, unix.RTPROT_STATIC, &net.IPNet{IP: net.IPv4(10, 0, byte(i), 0).To4(), Mask: net.CIDRMask(24, 32)})
	}
	var mu sync.Mutex
	table := map[int]netlink.Route{}
	for i := range prefixes {
		table[i] = route(i)
	}
	sink = &lockedSink{}
	w = NewRouteWatcher(sink, zap.NewNop())
	(&fakeLinkSubs{}).install(w)
	w.linkSubscribe = nil
	w.subscribe = subscribe
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		mu.Lock()
		out := make([]netlink.Route, 0, len(table))
		for _, r := range table {
			out = append(out, r)
		}
		mu.Unlock()
		time.Sleep(listCost)
		return out, nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-w.Listed()
	return w, sink, func(i int) netlink.RouteUpdate {
		mu.Lock()
		delete(table, i)
		mu.Unlock()
		return netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: route(i)}
	}
}

func removalOrder(calls []sinkCall) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range calls {
		if !c.added {
			out = append(out, c.prefix)
		}
	}
	return out
}

// Removals the gate holds are delivered, in the order of their events,
// before a table listing the gate does not hold, which would deliver them in
// no order (a max_prefixes refill would advertise a prefix already gone).
func TestRemovalsTheGateHoldsGoBeforeASyncTableListing(t *testing.T) {
	rsubs := &fakeRouteSubs{}
	w, sink, del := gatedWatch(t, 32, 100*time.Millisecond, rsubs.subscribe)
	defer stopFakes(w, rsubs, &fakeLinkSubs{})
	ch, _ := rsubs.last()
	ch <- del(31)
	eventually(t, "the first removal", func() bool { return len(removalOrder(sink.get())) == 1 })
	// The gate now holds the next pass for about 800 ms.
	var want []netip.Prefix
	for i := 30; i >= 0; i-- {
		u := del(i)
		want = append(want, netip.MustParsePrefix(u.Dst.String()))
		ch <- u
	}
	// Let the follow goroutine receive them all before the listing.
	time.Sleep(20 * time.Millisecond)
	if got := removalOrder(sink.get()); len(got) != 1 {
		t.Fatalf("the gate did not hold the removals: %v", got)
	}
	if err := w.SyncTable(100); err != nil {
		t.Fatal(err)
	}
	eventually(t, "every removal", func() bool { return len(removalOrder(sink.get())) >= 32 })
	if got := removalOrder(sink.get())[1:]; !slices.Equal(got, want) {
		t.Fatalf("removals delivered in the order %v, want the events' %v", got, want)
	}
}

// A removal the gate holds is delivered when the route subscription ends,
// before the watcher subscribes again, which can take long.
func TestARemovalTheGateHoldsIsNotHeldByAResubscription(t *testing.T) {
	shortResubscribe(t)
	var mu sync.Mutex
	var first chan<- netlink.RouteUpdate
	subscribe := func(ch chan<- netlink.RouteUpdate, _ <-chan struct{}, _ netlink.RouteSubscribeOptions) error {
		mu.Lock()
		defer mu.Unlock()
		if first != nil {
			return errors.New("no buffer space available")
		}
		first = ch
		return nil
	}
	w, sink, del := gatedWatch(t, 2, 100*time.Millisecond, subscribe)
	defer w.Stop()
	mu.Lock()
	ch := first
	mu.Unlock()
	ch <- del(1)
	eventually(t, "the first removal", func() bool { return len(removalOrder(sink.get())) == 1 })
	ch <- del(0)
	time.Sleep(20 * time.Millisecond)
	close(ch)
	eventually(t, "the removal held by the gate", func() bool { return len(removalOrder(sink.get())) == 2 })
}
