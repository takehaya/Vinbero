package netlinkwatch

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// MainRouteChanges are changes of the IPv4 and IPv6 routes in the kernel's
// main table, each prefix once.
type MainRouteChanges struct {
	// Gone are the prefixes a Vinbero BGP route (RTPROT_BGP, fib.RouteMetric)
	// was removed for, by the kernel or by any program, this daemon included.
	Gone []netip.Prefix
	// Connected are the destinations of added routes without a gateway: an
	// address in one is directly connected, which the kernel asks of the
	// gateway of a route.
	Connected []netip.Prefix
	// Missed is set when the subscription was down, or an earlier call failed,
	// so that other changes may have happened too.
	Missed bool
}

// mainRouteWatch collects changes for the goroutine that handles them.
type mainRouteWatch struct {
	ns     netns.NsHandle
	logger *zap.Logger
	sub    *netlinksub.State
	handle func(MainRouteChanges) error
	wake   chan struct{}

	mu              sync.Mutex
	gone, connected map[netip.Prefix]struct{}
	missed          bool
}

// WatchMainRoutes calls handle with the changes of the IPv4 and IPv6 main
// table in the calling thread's network namespace, until stop is called; stop
// returns once handle does not run any more. handle runs on a goroutine of its own, in that
// namespace: the changes that arrive while it runs, those its own writes cause
// among them, are read meanwhile and merged for its next call, so a handle that
// writes many routes does not overflow the subscription. When it returns an
// error, it is called again after a wait, with Missed set in place of what it
// was called with; other changes reach it meanwhile.
func WatchMainRoutes(ctx context.Context, logger *zap.Logger, handle func(MainRouteChanges) error) (stop func(), err error) {
	ns, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("watch the main routing table: %w", err)
	}
	w := newMainRouteWatch(ns, logger.Named("mainroute.watch"), handle)
	updates, end, err := w.subscribe()
	if err != nil {
		_ = ns.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop = func() {
		cancel()
		wg.Wait()
		_ = ns.Close()
	}
	wg.Go(func() { w.follow(ctx, updates, end) })
	entered := make(chan error, 1)
	wg.Go(func() {
		err := enterNetns(ns)
		entered <- err
		if err == nil {
			w.run(ctx)
		}
	})
	if err := <-entered; err != nil {
		stop()
		return nil, fmt.Errorf("watch the main routing table: enter the network namespace: %w", err)
	}
	return stop, nil
}

func newMainRouteWatch(ns netns.NsHandle, logger *zap.Logger, handle func(MainRouteChanges) error) *mainRouteWatch {
	return &mainRouteWatch{
		ns:        ns,
		logger:    logger,
		sub:       netlinksub.New(logger, "main table routes"),
		handle:    handle,
		wake:      make(chan struct{}, 1),
		gone:      make(map[netip.Prefix]struct{}),
		connected: make(map[netip.Prefix]struct{}),
	}
}

// subscribe opens the route event stream; closing end ends it.
func (w *mainRouteWatch) subscribe() (<-chan netlink.RouteUpdate, chan struct{}, error) {
	updates, end := make(chan netlink.RouteUpdate, 256), make(chan struct{})
	if err := netlink.RouteSubscribeWithOptions(updates, end, netlink.RouteSubscribeOptions{
		Namespace:         &w.ns,
		ReceiveBufferSize: 1 << 20,
		ErrorCallback:     w.sub.OnError,
	}); err != nil {
		close(end)
		return nil, nil, fmt.Errorf("subscribe to the main routing table: %w", err)
	}
	return updates, end, nil
}

// follow records the subscription's changes until ctx ends, and subscribes
// again each time the subscription ends.
func (w *mainRouteWatch) follow(ctx context.Context, updates <-chan netlink.RouteUpdate, end chan struct{}) {
	for {
		w.record(ctx, updates)
		close(end)
		go drain(updates)
		if ctx.Err() != nil || !w.sub.Again(ctx.Done(), func() (err error) {
			updates, end, err = w.subscribe()
			return err
		}) {
			return
		}
		w.add(MainRouteChanges{Missed: true})
	}
}

// record adds each update's change until updates is closed or ctx ends.
func (w *mainRouteWatch) record(ctx context.Context, updates <-chan netlink.RouteUpdate) {
	for {
		select {
		case <-ctx.Done():
			return
		case u, ok := <-updates:
			if !ok {
				return
			}
			w.add(mainRouteChange(u))
		}
	}
}

// mainRouteChange is the change u stands for, if any.
func mainRouteChange(u netlink.RouteUpdate) MainRouteChanges {
	if u.Table != unix.RT_TABLE_MAIN || (u.Family != unix.AF_INET6 && u.Family != unix.AF_INET) || u.Dst == nil {
		return MainRouteChanges{}
	}
	p, ok := fib.IPNetToPrefix(u.Dst)
	switch {
	case !ok:
	case u.Type == unix.RTM_DELROUTE && u.Protocol == unix.RTPROT_BGP && u.Priority == fib.RouteMetric:
		return MainRouteChanges{Gone: []netip.Prefix{p}}
	case u.Type == unix.RTM_NEWROUTE && onLink(&u.Route):
		return MainRouteChanges{Connected: []netip.Prefix{p}}
	}
	return MainRouteChanges{}
}

// onLink reports whether r sends to its destination directly, at least over
// one of its next hops.
func onLink(r *netlink.Route) bool {
	if r.Type != unix.RTN_UNICAST || r.Via != nil || len(r.Gw) > 0 {
		return false
	}
	return len(r.MultiPath) == 0 || slices.ContainsFunc(r.MultiPath, func(nh *netlink.NexthopInfo) bool {
		return len(nh.Gw) == 0 && nh.Via == nil
	})
}

// add merges c into what the next call of handle gets, and wakes it.
func (w *mainRouteWatch) add(c MainRouteChanges) {
	if len(c.Gone) == 0 && len(c.Connected) == 0 && !c.Missed {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, p := range c.Gone {
		w.gone[p] = struct{}{}
	}
	for _, p := range c.Connected {
		w.connected[p] = struct{}{}
	}
	w.missed = w.missed || c.Missed
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *mainRouteWatch) take() MainRouteChanges {
	w.mu.Lock()
	defer w.mu.Unlock()
	c := MainRouteChanges{
		Gone:      slices.Collect(maps.Keys(w.gone)),
		Connected: slices.Collect(maps.Keys(w.connected)),
		Missed:    w.missed,
	}
	clear(w.gone)
	clear(w.connected)
	w.missed = false
	return c
}

// run calls handle with the recorded changes until ctx ends. The call that makes
// up for a failed one keeps its time, whatever changes arrive before.
func (w *mainRouteWatch) run(ctx context.Context) {
	listing := netlinksub.NewListing(w.logger, "main table routes")
	var again <-chan time.Time
	for {
		var c MainRouteChanges
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
			c = w.take()
		case <-again:
			again = nil
			c.Missed = true
		}
		if err := w.handle(c); err != nil && again == nil {
			again = listing.Result(err)
		} else if err == nil && c.Missed {
			again = listing.Result(nil)
		}
	}
}
