package netlinkwatch

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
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
// does not hold) does not shorten the wait of the next one, and lengthens
// it when it took longer; the timer of the pass that waited is dropped.
func TestListingGateKeepsItsWaitAfterAPassRunEarly(t *testing.T) {
	g := listingGate{spacing: 4}
	defer g.stop()
	t0 := time.Now()
	g.ran(t0, t0.Add(time.Second)) // the next waits 4 s
	if g.ready(t0.Add(2 * time.Second)) {
		t.Fatal("a pass started within the wait")
	}
	g.ran(t0.Add(2*time.Second), t0.Add(2*time.Second+time.Millisecond))
	if g.wake != nil {
		t.Fatal("the timer of the pass that waited is still set")
	}
	if g.ready(t0.Add(4 * time.Second)) {
		t.Fatal("a short pass run early shortened the wait")
	}
	g.ran(t0.Add(4*time.Second), t0.Add(4500*time.Millisecond)) // early, waits 2 s
	if g.ready(t0.Add(6 * time.Second)) {
		t.Fatal("a long pass run early did not lengthen the wait")
	}
	g.stop()
	g.fired()
	if !g.ready(t0.Add(6500*time.Millisecond + time.Millisecond)) {
		t.Fatal("a pass waited past the wait of the passes before")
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
	// came and for a loaded host; without the gate, nearly all of it.
	if share > 0.5 {
		t.Fatalf("listings took %.0f%% of %v", 100*share, wall)
	}
}

// gatedTable is the table 100 of gatedWatch: routes 10.0.i.0/24 through
// link 5, whose listings take cost each.
type gatedTable struct {
	mu       sync.Mutex
	table    map[int]netlink.Route
	cost     time.Duration
	families []int         // the family of each listing
	hold     chan struct{} // when set, the next listing waits until it is closed
	held     chan struct{} // receives when a listing waits on hold
}

func gatedRoute(i int) netlink.Route {
	return newRouteWithOif(100, unix.RTPROT_STATIC, &net.IPNet{IP: net.IPv4(10, 0, byte(i), 0).To4(), Mask: net.CIDRMask(24, 32)}, 5)
}

func gatedPrefix(i int) netip.Prefix {
	return netip.MustParsePrefix(gatedRoute(i).Dst.String())
}

func (g *gatedTable) list(family int, _ uint32) ([]netlink.Route, error) {
	g.mu.Lock()
	hold := g.hold
	g.hold = nil
	g.families = append(g.families, family)
	g.mu.Unlock()
	if hold != nil {
		g.held <- struct{}{}
		<-hold
	}
	g.mu.Lock()
	out := make([]netlink.Route, 0, len(g.table))
	for _, r := range g.table {
		out = append(out, r)
	}
	cost := g.cost
	g.mu.Unlock()
	time.Sleep(cost)
	return out, nil
}

func (g *gatedTable) setCost(d time.Duration) {
	g.mu.Lock()
	g.cost = d
	g.mu.Unlock()
}

// listed returns the families of the listings so far.
func (g *gatedTable) listed() []int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.families)
}

// del deletes route i from the table and returns its RTM_DELROUTE.
func (g *gatedTable) del(i int) netlink.RouteUpdate {
	g.mu.Lock()
	delete(g.table, i)
	g.mu.Unlock()
	return netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: gatedRoute(i)}
}

// add adds route i to the table and returns its RTM_NEWROUTE.
func (g *gatedTable) add(i int) netlink.RouteUpdate {
	g.mu.Lock()
	g.table[i] = gatedRoute(i)
	g.mu.Unlock()
	return netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: gatedRoute(i)}
}

// holdNext has the next listing wait until the returned func is called.
func (g *gatedTable) holdNext() (release func()) {
	hold := make(chan struct{})
	g.mu.Lock()
	g.hold = hold
	g.mu.Unlock()
	return func() { close(hold) }
}

// gatedWatch starts a watcher of a gatedTable of prefixes routes, with no
// link, address or nexthop subscription.
func gatedWatch(t *testing.T, prefixes int, cost time.Duration, subscribe func(chan<- netlink.RouteUpdate, <-chan struct{}, netlink.RouteSubscribeOptions) error) (*RouteWatcher, *lockedSink, *gatedTable) {
	t.Helper()
	g := &gatedTable{table: map[int]netlink.Route{}, cost: cost, held: make(chan struct{}, 1)}
	for i := range prefixes {
		g.table[i] = gatedRoute(i)
	}
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	(&fakeLinkSubs{}).install(w)
	w.linkSubscribe = nil
	w.subscribe = subscribe
	w.routeListFamily = g.list
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-w.Listed()
	return w, sink, g
}

// subscribeOnce is a route subscription that opens once and then fails, so
// the watcher keeps trying to subscribe again. tries counts the attempts.
type subscribeOnce struct {
	mu    sync.Mutex
	ch    chan<- netlink.RouteUpdate
	tries int
}

func (s *subscribeOnce) subscribe(ch chan<- netlink.RouteUpdate, _ <-chan struct{}, _ netlink.RouteSubscribeOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tries++
	if s.ch != nil {
		return errors.New("no buffer space available")
	}
	s.ch = ch
	return nil
}

func (s *subscribeOnce) get() (chan<- netlink.RouteUpdate, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ch, s.tries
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

// heldBehindAPass sends the removal of route first, holds the pass it
// starts in its listing for hold, and meanwhile queues the updates of then
// and the add of route 40 behind it: the watcher receives them as soon as
// that pass ends, so a removal among them waits for the gate (four times as
// long as the pass took), and the delivery of 40 holds the watcher until
// the returned func is called (on every exit of the test, too: a test
// registers the cleanup that stops the watcher before it calls this).
func heldBehindAPass(t *testing.T, w *RouteWatcher, g *gatedTable, ch chan<- netlink.RouteUpdate, first int, hold time.Duration, then ...netlink.RouteUpdate) (release func()) {
	t.Helper()
	block := &blockSink{prefix: gatedPrefix(40), blocked: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	release = func() { once.Do(func() { close(block.release) }) }
	t.Cleanup(release)
	w.AddSink(block)
	holdListing := g.holdNext()
	ch <- g.del(first)
	<-g.held
	for _, u := range then {
		ch <- u
	}
	ch <- g.add(40)
	time.Sleep(hold)
	holdListing()
	<-block.blocked
	return release
}

// Removals the gate holds are delivered, in the order of their events,
// before a table listing the gate does not hold, which would deliver them in
// no order (a max_prefixes refill would advertise a prefix already gone).
func TestRemovalsTheGateHoldsGoBeforeASyncTableListing(t *testing.T) {
	rsubs := &fakeRouteSubs{}
	w, sink, g := gatedWatch(t, 32, 20*time.Millisecond, rsubs.subscribe)
	t.Cleanup(func() { stopFakes(w, rsubs, &fakeLinkSubs{}) })
	ch, _ := rsubs.last()
	var want []netip.Prefix
	var removals []netlink.RouteUpdate
	for i := 30; i >= 0; i-- {
		removals = append(removals, g.del(i))
		want = append(want, gatedPrefix(i))
	}
	// The gate holds them for more than a second.
	release := heldBehindAPass(t, w, g, ch, 31, 300*time.Millisecond, removals...)
	if got := removalOrder(sink.get()); len(got) != 1 {
		t.Fatalf("the gate did not hold the removals: %v", got)
	}
	before := len(g.listed())
	if err := w.SyncTable(100); err != nil {
		t.Fatal(err)
	}
	release()
	eventually(t, "every removal", func() bool { return len(removalOrder(sink.get())) >= 32 })
	if got := removalOrder(sink.get())[1:]; !slices.Equal(got, want) {
		t.Fatalf("removals delivered in the order %v, want the events' %v", got, want)
	}
	// The recheck of the removals (IPv4, then both families as they are
	// gone), then the listing SyncTable asked for.
	want2 := []int{unix.AF_INET, unix.AF_UNSPEC, unix.AF_UNSPEC}
	eventually(t, "the listing SyncTable asked for", func() bool { return len(g.listed()) >= before+len(want2) })
	if got := g.listed()[before:]; !slices.Equal(got, want2) {
		t.Fatalf("listings %v after SyncTable, want %v", got, want2)
	}
}

// A SyncTable signal that asks for no listing, because an earlier listing
// took its request or its table was unregistered since, does not make a
// removal the gate holds go early.
func TestAStaleSyncTableSignalDoesNotPassTheGate(t *testing.T) {
	for name, signal := range map[string]func(t *testing.T, w *RouteWatcher){
		"request taken": func(_ *testing.T, w *RouteWatcher) {
			select {
			case w.syncKick <- struct{}{}:
			default:
			}
		},
		"table unregistered": func(t *testing.T, w *RouteWatcher) {
			if err := w.RegisterTable(200, []string{"static"}); err != nil {
				t.Fatal(err)
			}
			if err := w.SyncTable(200); err != nil {
				t.Fatal(err)
			}
			w.UnregisterTable(200)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rsubs := &fakeRouteSubs{}
			w, _, g := gatedWatch(t, 3, 20*time.Millisecond, rsubs.subscribe)
			t.Cleanup(func() { stopFakes(w, rsubs, &fakeLinkSubs{}) })
			ch, _ := rsubs.last()
			// The gate holds the removal of 1 for about two seconds.
			release := heldBehindAPass(t, w, g, ch, 2, 500*time.Millisecond, g.del(1))
			signal(t, w)
			release()
			eventually(t, "the requests of unregistered tables forgotten", func() bool {
				w.mu.RLock()
				defer w.mu.RUnlock()
				return len(w.syncPending) == 0
			})
			time.Sleep(300 * time.Millisecond)
			if !w.Holds(100, gatedPrefix(1)) {
				t.Fatal("a SyncTable signal that asks for no listing ran the pass the gate held")
			}
			eventually(t, "the removal the gate held", func() bool { return !w.Holds(100, gatedPrefix(1)) })
		})
	}
}

// A removal the gate holds is delivered when the route subscription ends,
// before the watcher subscribes again, which can take long.
func TestARemovalTheGateHoldsIsNotHeldByAResubscription(t *testing.T) {
	shortResubscribe(t)
	subs := &subscribeOnce{}
	w, sink, g := gatedWatch(t, 2, 20*time.Millisecond, subs.subscribe)
	t.Cleanup(w.Stop)
	ch, _ := subs.get()
	// The gate holds the removal of 0 for about two seconds; the
	// subscription ends while the watcher is held in the delivery of 40.
	release := heldBehindAPass(t, w, g, ch, 1, 500*time.Millisecond, g.del(0))
	if got := removalOrder(sink.get()); len(got) != 1 {
		t.Fatalf("the gate did not hold the second removal: %v", got)
	}
	close(ch)
	release()
	eventually(t, "the removal held by the gate", func() bool { return len(removalOrder(sink.get())) == 2 })
	eventually(t, "a resubscription", func() bool { _, n := subs.get(); return n > 1 })
}

// A prune asked for while a pass runs is done when the route subscription
// ends right after, before the watcher subscribes again, even when the
// watcher sees the end of the subscription before the prune's signal (the
// order of the two is random, so it is tried several times).
func TestAPruneAskedForIsNotHeldByAResubscription(t *testing.T) {
	shortResubscribe(t)
	for i := range 8 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			subs := &subscribeOnce{}
			w, sink, g := gatedWatch(t, 3, 0, subs.subscribe)
			t.Cleanup(w.Stop)
			ch, _ := subs.get()
			release := g.holdNext()
			ch <- g.del(2)
			<-g.held // the pass of that removal waits in its listing
			g.del(1) // removed without an event, as a link set down does
			w.kickPruneLink(5)
			close(ch)
			release()
			eventually(t, "the prune of link 5", func() bool { return !w.Holds(100, gatedPrefix(1)) })
			if !w.Holds(100, gatedPrefix(0)) {
				t.Fatalf("a prefix whose route is left was removed: %+v", sink.get())
			}
		})
	}
}

// blockSink blocks the first delivery of one added prefix until released;
// later ones (a listing delivers it as added again) pass.
type blockSink struct {
	prefix  netip.Prefix
	blocked chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockSink) OnRoute(_ uint32, p netip.Prefix, added bool) {
	if added && p == b.prefix {
		b.once.Do(func() {
			b.blocked <- struct{}{}
			<-b.release
		})
	}
}

// A prune asked for while a removal waits for the gate is done by the pass
// of that removal, even when the watcher sees the gate's timer before the
// prune's signal (the order of the two is random, so it is tried several
// times): it would otherwise wait for the gate once more.
func TestAPruneAskedForGoesWithThePassTheGateLetsThrough(t *testing.T) {
	for i := range 4 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			rsubs := &fakeRouteSubs{}
			w, sink, g := gatedWatch(t, 4, 20*time.Millisecond, rsubs.subscribe)
			t.Cleanup(func() { stopFakes(w, rsubs, &fakeLinkSubs{}) })
			ch, _ := rsubs.last()
			start := time.Now()
			// The gate holds the removal of 2 for about four times as long
			// as the pass of 3 took.
			release := heldBehindAPass(t, w, g, ch, 3, 200*time.Millisecond, g.del(2))
			took := time.Since(start)
			if got := removalOrder(sink.get()); len(got) != 1 {
				t.Fatalf("the gate did not hold the second removal: %v", got)
			}
			time.Sleep(5*took + 50*time.Millisecond)
			// The gate's timer has fired. Ask for a prune of link 5 whose
			// route went without an event, and make the passes long: the
			// one after the next waits about 1.6 s.
			g.del(1)
			w.kickPruneLink(5)
			g.setCost(200 * time.Millisecond)
			release()
			eventually(t, "the removal that waited", func() bool { return !w.Holds(100, gatedPrefix(2)) })
			removed := time.Now()
			eventually(t, "the prune", func() bool { return !w.Holds(100, gatedPrefix(1)) })
			if d := time.Since(removed); d > 1400*time.Millisecond {
				t.Fatalf("the prune came %v after the removal it waited with", d)
			}
		})
	}
}
