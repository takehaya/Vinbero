package netlinkwatch

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// blockingList is a table listing the test holds open: each call reports
// that it started and waits until the test releases it.
type blockingList struct {
	mu      sync.Mutex
	routes  []netlink.Route
	hold    bool
	started chan struct{}
	release chan struct{}
}

func newBlockingList(routes ...netlink.Route) *blockingList {
	return &blockingList{routes: routes, started: make(chan struct{}, 8), release: make(chan struct{})}
}

func (b *blockingList) list(uint32) ([]netlink.Route, error) {
	b.mu.Lock()
	hold := b.hold
	routes := slices.Clone(b.routes)
	b.mu.Unlock()
	if hold {
		b.started <- struct{}{}
		<-b.release
	}
	return routes, nil
}

func (b *blockingList) setHold(hold bool) {
	b.mu.Lock()
	b.hold = hold
	b.mu.Unlock()
}

// stopFakes stops w and closes the channels of its subscriptions, as the
// library does when one is ended, so the watcher's drains return.
func stopFakes(w *RouteWatcher, routes *fakeRouteSubs, links *fakeLinkSubs) {
	w.Stop()
	routes.mu.Lock()
	for _, ch := range routes.chans {
		close(ch)
	}
	routes.mu.Unlock()
	links.mu.Lock()
	for _, ch := range links.chans {
		close(ch)
	}
	links.mu.Unlock()
}

// A table listed under one registration delivers nothing once the table is
// registered again before the listing's routes reach the sink: the new
// registration may not redistribute their protocol, and would then drop
// their removal, leaving them advertised.
func TestSyncTableDropsAListingOfAReplacedRegistration(t *testing.T) {
	static := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))
	lst := newBlockingList(static)
	lst.setHold(true)
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.routeList = lst.list
	if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- syncTable(w, 100) }()
	<-lst.started
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	close(lst.release)
	if err := <-done; err != nil {
		t.Fatalf("SyncTable: %v", err)
	}
	if got := sink.get(); len(got) != 0 {
		t.Errorf("sink got %v, want nothing read under the replaced registration", got)
	}
}

// SyncTable lists a table registered after Start under the registration
// current when the listing runs, so a bind replaced while its listing is in
// flight advertises nothing the new one does not redistribute.
func TestSyncTableListsUnderTheCurrentRegistration(t *testing.T) {
	static := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))
	kernel := newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "10.2.0.0/24"))
	lst := newBlockingList(static, kernel)
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	rsubs := &fakeRouteSubs{}
	w.subscribe = rsubs.subscribe
	lsubs := &fakeLinkSubs{}
	w.linkSubscribe = lsubs.subscribe
	w.routeList = lst.list
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer stopFakes(w, rsubs, lsubs)
	<-w.Listed()
	lst.setHold(true)
	if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.SyncTable(100); err != nil {
		t.Fatal(err)
	}
	<-lst.started
	lst.setHold(false)
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	if err := w.SyncTable(100); err != nil {
		t.Fatal(err)
	}
	close(lst.release)
	add := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.2.0.0/24"), added: true}
	eventually(t, "the listing of the current registration", func() bool { return slices.Contains(sink.get(), add) })
	for _, c := range sink.get() {
		if c.prefix == netip.MustParsePrefix("10.1.0.0/24") {
			t.Errorf("sink got %v: the static route was redistributed only by the replaced registration", c)
		}
	}
}

// A listing SyncTable asked for that fails is retried, so the routes the
// table held when it was registered are still delivered.
func TestSyncTableRetriesAFailedListing(t *testing.T) {
	shortResubscribe(t)
	var mu sync.Mutex
	fail := false
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	rsubs := &fakeRouteSubs{}
	w.subscribe = rsubs.subscribe
	lsubs := &fakeLinkSubs{}
	w.linkSubscribe = lsubs.subscribe
	w.routeList = func(table uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			fail = false
			return nil, errors.New("no buffer space available")
		}
		if table != 100 {
			return nil, nil
		}
		return []netlink.Route{newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))}, nil
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer stopFakes(w, rsubs, lsubs)
	<-w.Listed()
	mu.Lock()
	fail = true
	mu.Unlock()
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.SyncTable(100); err != nil {
		t.Fatal(err)
	}
	add := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}
	eventually(t, "the route after the retry", func() bool { return slices.Contains(sink.get(), add) })
}

// Holds is what a sink checks a change with once it holds its own lock: a
// route delivered under a registration that was dropped meanwhile is not held
// any more, also after the table is registered again.
func TestHoldsForgetsAReplacedRegistration(t *testing.T) {
	w := NewRouteWatcher(&lockedSink{}, zap.NewNop())
	w.routeList = func(uint32) ([]netlink.Route, error) {
		return []netlink.Route{newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))}, nil
	}
	p := netip.MustParsePrefix("10.1.0.0/24")
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := syncTable(w, 100); err != nil {
		t.Fatal(err)
	}
	if !w.Holds(100, p) {
		t.Fatal("a delivered route is not held")
	}
	w.UnregisterTable(100)
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	if w.Holds(100, p) {
		t.Error("a route of the dropped registration is still held")
	}
}

// Listings that keep failing do not put off the retry already waiting: it
// lists every table, so the first table gets its routes after the first
// wait however many listings fail meanwhile.
func TestFailingListingsDoNotPutOffTheRetry(t *testing.T) {
	oldMin, oldMax := netlinksub.MinDelay, netlinksub.MaxDelay
	netlinksub.MinDelay, netlinksub.MaxDelay = 200*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { netlinksub.MinDelay, netlinksub.MaxDelay = oldMin, oldMax })
	var lists atomic.Int32
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	rsubs, lsubs := &fakeRouteSubs{}, &fakeLinkSubs{}
	w.subscribe, w.linkSubscribe = rsubs.subscribe, lsubs.subscribe
	w.routeList = func(table uint32) ([]netlink.Route, error) {
		// Table 100 fails its first listing only, table 200 every one.
		if table == 200 || lists.Add(1) == 1 {
			return nil, errors.New("no buffer space available")
		}
		return []netlink.Route{newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"))}, nil
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer stopFakes(w, rsubs, lsubs)
	<-w.Listed()
	for _, table := range []uint32{100, 200} {
		if err := w.RegisterTable(table, []string{"static"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SyncTable(100); err != nil {
		t.Fatal(err)
	}
	add := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}
	deadline := time.Now().Add(2 * time.Second)
	for !slices.Contains(sink.get(), add) {
		if time.Now().After(deadline) {
			t.Fatal("the failing listings of table 200 put off the retry of table 100")
		}
		if err := w.SyncTable(200); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
