package netlinkwatch

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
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

// A table listed under one registration delivers nothing once the table is
// registered again before the listing's routes reach the sink: the new
// registration may not redistribute their protocol, and would then drop
// their removal, leaving them advertised.
func TestDumpTableDropsAListingOfAReplacedRegistration(t *testing.T) {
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
	go func() { done <- w.DumpTable(100) }()
	<-lst.started
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	close(lst.release)
	if err := <-done; err != nil {
		t.Fatalf("DumpTable: %v", err)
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
	w.subscribe = (&fakeRouteSubs{}).subscribe
	w.linkSubscribe = (&fakeLinkSubs{}).subscribe
	w.routeList = lst.list
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	<-w.Listed()
	lst.setHold(true)
	if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
		t.Fatal(err)
	}
	w.SyncTable(100)
	<-lst.started
	lst.setHold(false)
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	w.SyncTable(100)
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
	w.subscribe = (&fakeRouteSubs{}).subscribe
	w.linkSubscribe = (&fakeLinkSubs{}).subscribe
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
	defer w.Stop()
	<-w.Listed()
	mu.Lock()
	fail = true
	mu.Unlock()
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	w.SyncTable(100)
	add := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}
	eventually(t, "the route after the retry", func() bool { return slices.Contains(sink.get(), add) })
}
