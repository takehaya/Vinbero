package netlinkwatch

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// syncTable runs a listing SyncTable asked for on the test's goroutine, as
// the watcher's does, and returns its error.
func syncTable(w *RouteWatcher, table uint32) error {
	if err := w.SyncTable(table); err != nil {
		return err
	}
	return w.syncRequested()
}

// SyncTable replays a registered table's existing routes through the same
// protocol allowlist as the live path: a route of a protocol outside the
// registered keywords is dropped (RTPROT_BGP is never redistributed, so a
// received route cannot be advertised back out), a route with no destination
// carries no prefix, and both address families are delivered.
func TestSyncTableReplaysFilteredRoutes(t *testing.T) {
	tests := []struct {
		name      string
		protocols []string
		route     netlink.Route
		want      []sinkCall
	}{
		{
			name:      "registered protocol is replayed",
			protocols: []string{"static"},
			route:     newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24")),
			want:      []sinkCall{{table: 100, prefix: netip.MustParsePrefix("10.1.0.0/24"), added: true}},
		},
		{
			name:      "connected route is dropped when only static is registered",
			protocols: []string{"static"},
			route:     newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "10.2.0.0/24")),
		},
		{
			name:      "BGP-protocol route is never redistributed",
			protocols: []string{"static"},
			route:     newRoute(100, unix.RTPROT_BGP, mustIPNet(t, "10.3.0.0/24")),
		},
		{
			name:      "route without a destination carries no prefix",
			protocols: []string{"static"},
			route:     newRoute(100, unix.RTPROT_STATIC, nil),
		},
		{
			name:      "IPv6 prefix is replayed",
			protocols: []string{"static"},
			route:     newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "2001:db8::/64")),
			want:      []sinkCall{{table: 100, prefix: netip.MustParsePrefix("2001:db8::/64"), added: true}},
		},
		{
			name:      "connected keyword accepts kernel-protocol routes",
			protocols: []string{"connected"},
			route:     newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "192.0.2.0/24")),
			want:      []sinkCall{{table: 100, prefix: netip.MustParsePrefix("192.0.2.0/24"), added: true}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := &fakeSink{}
			w := NewRouteWatcher(sink, zap.NewNop())
			if err := w.RegisterTable(100, tt.protocols); err != nil {
				t.Fatalf("RegisterTable: %v", err)
			}
			w.routeList = func(uint32) ([]netlink.Route, error) {
				return []netlink.Route{tt.route}, nil
			}
			if err := syncTable(w, 100); err != nil {
				t.Fatalf("SyncTable: %v", err)
			}
			if !slices.Equal(sink.calls, tt.want) {
				t.Errorf("delivered %+v, want %+v", sink.calls, tt.want)
			}
		})
	}
}

// A listing failure is returned for a retry instead of being taken as an
// empty table, and no route reaches the sink.
func TestSyncTableReturnsListError(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	w.routeList = func(uint32) ([]netlink.Route, error) {
		return nil, errors.New("results may be incomplete or inconsistent")
	}
	if err := syncTable(w, 100); err == nil {
		t.Fatal("the listing should return the listing failure")
	}
	if len(sink.calls) != 0 {
		t.Errorf("a failed listing delivered %+v", sink.calls)
	}
}

// Start returns the subscription error instead of running a watcher that
// would receive no updates.
func TestRouteWatcherStartReturnsSubscribeError(t *testing.T) {
	w := NewRouteWatcher(nil, zap.NewNop())
	w.subscribe = func(chan<- netlink.RouteUpdate, <-chan struct{}, netlink.RouteSubscribeOptions) error {
		return errors.New("no buffer space available")
	}
	if err := w.Start(context.Background()); err == nil {
		t.Fatal("Start should return the subscription error")
	}
	w.Stop()
}

// chanRouteSink delivers each change on a channel, so a test can wait for one
// without polling.
type chanRouteSink struct {
	ch chan sinkCall
}

func (c *chanRouteSink) OnRoute(table uint32, prefix netip.Prefix, added bool) {
	c.ch <- sinkCall{table: table, prefix: prefix, added: added}
}

// Route updates arriving on the subscription are forwarded by the follow loop
// after the Start-time resync, not only by the exported replay.
func TestRouteWatcherForwardsUpdatesFromTheSubscription(t *testing.T) {
	sink := &chanRouteSink{ch: make(chan sinkCall, 1)}
	w := NewRouteWatcher(nil, zap.NewNop())
	subs := &fakeRouteSubs{}
	w.subscribe = subs.subscribe
	w.routeList = func(uint32) ([]netlink.Route, error) { return nil, nil }
	w.AddSink(sink)
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer w.Stop()
	select {
	case <-w.Listed():
	case <-time.After(5 * time.Second):
		t.Fatal("the Start-time resync did not complete")
	}
	ch, _ := subs.last()
	if ch == nil {
		t.Fatal("the route subscription was not opened")
	}
	ch <- netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "198.51.100.0/24")),
	}
	want := sinkCall{table: 100, prefix: netip.MustParsePrefix("198.51.100.0/24"), added: true}
	select {
	case got := <-sink.ch:
		if got != want {
			t.Errorf("delivered %+v, want %+v", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the update on the subscription did not reach the sink")
	}
}

// AddSink(nil) registers nothing, so a route delivered while it would still
// be registered reaches no sink and does not panic on a nil RouteSink.
func TestAddSinkNilIsNoop(t *testing.T) {
	w := NewRouteWatcher(nil, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	remove := w.AddSink(nil)
	defer remove()
	w.handleRouteUpdate(netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "192.0.2.1/32")),
	})
}

// A sink added while routes are being delivered is registered under the
// watcher's lock; concurrent adds and removals must not lose a delivery to a
// sink that stays registered for the whole run.
func TestRouteSinkRegistryIsConcurrencySafe(t *testing.T) {
	primary := &fakeSink{}
	w := NewRouteWatcher(primary, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	route := newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "192.0.2.0/24"))

	const updates = 100
	var churn sync.WaitGroup
	for i := 0; i < 4; i++ {
		churn.Add(1)
		go func() {
			defer churn.Done()
			for j := 0; j < 50; j++ {
				remove := w.AddSink(&fakeSink{})
				remove()
			}
		}()
	}
	var sends sync.WaitGroup
	sends.Add(1)
	go func() {
		defer sends.Done()
		for i := 0; i < updates; i++ {
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: route})
		}
	}()
	churn.Wait()
	sends.Wait()
	if len(primary.calls) != updates {
		t.Errorf("the stable sink received %d routes, want %d", len(primary.calls), updates)
	}
}
