package netlinkwatch

import (
	"context"
	"errors"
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
	// Changed are the prefixes whose routes in the MainTable changed: other
	// programs' routes that were added, replaced or removed, and those a
	// listing of the table found different. A next hop in one of them may
	// resolve differently now.
	Changed []netip.Prefix
	// Missed is set when the subscription was down, or an earlier call failed,
	// so that other changes may have happened too.
	Missed bool
}

// mainRouteWatch collects changes for the goroutine that handles them.
type mainRouteWatch struct {
	ns     netns.NsHandle
	logger *zap.Logger
	sub    *netlinksub.State
	// linkSub follows the link subscription (followLinks).
	linkSub *netlinksub.State
	handle  func(MainRouteChanges) error
	wake    chan struct{}
	// table is the copy of the main table kept for resolving next hops, nil
	// when none is kept.
	table *MainTable
	// settleDelay is the wait before the second listing a link change asks
	// for (see followLinks).
	settleDelay time.Duration

	mu                       sync.Mutex
	gone, connected, changed map[netip.Prefix]struct{}
	missed, relist           bool
}

// WatchMainRoutes calls handle with the changes of the IPv4 and IPv6 main
// table in the calling thread's network namespace, until stop is called; stop
// returns once handle does not run any more. handle runs on a goroutine of its own, in that
// namespace: the changes that arrive while it runs, those its own writes cause
// among them, are read meanwhile and merged for its next call, so a handle that
// writes many routes does not overflow the subscription. When it returns an
// error, it is called again after a wait, with Missed set in place of what it
// was called with; other changes reach it meanwhile.
//
// A non-nil table is filled with the table's routes before WatchMainRoutes
// returns, and kept current until stop: from the route events, and by listing
// the table again when changes were missed and when a link a route of the
// copy goes over changes (followLinks). The changes it makes are in Changed.
func WatchMainRoutes(ctx context.Context, logger *zap.Logger, table *MainTable, handle func(MainRouteChanges) error) (stop func(), err error) {
	ns, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("watch the main routing table: %w", err)
	}
	w := newMainRouteWatch(ns, logger.Named("mainroute.watch"), handle)
	w.table = table
	updates, end, err := w.subscribe()
	if err != nil {
		_ = ns.Close()
		return nil, err
	}
	var links <-chan netlink.LinkUpdate
	var linksEnd chan struct{}
	if table != nil {
		if links, linksEnd, err = w.subscribeLinks(); err != nil {
			close(end)
			go drain(updates)
			_ = ns.Close()
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop = func() {
		cancel()
		wg.Wait()
		_ = ns.Close()
	}
	wg.Go(func() { w.follow(ctx, updates, end) })
	if table != nil {
		wg.Go(func() { w.followLinks(ctx, links, linksEnd) })
	}
	entered := make(chan error, 1)
	wg.Go(func() {
		err := enterNetns(ns)
		if err == nil {
			w.listFirst()
		}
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
		ns:          ns,
		logger:      logger,
		sub:         netlinksub.New(logger, "main table routes"),
		linkSub:     netlinksub.New(logger, "main table links"),
		handle:      handle,
		wake:        make(chan struct{}, 1),
		settleDelay: defaultSettleDelay,
		gone:        make(map[netip.Prefix]struct{}),
		connected:   make(map[netip.Prefix]struct{}),
		changed:     make(map[netip.Prefix]struct{}),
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
			c := mainRouteChange(u)
			if w.table != nil {
				if p, ok := w.table.Update(u); ok {
					c.Changed = []netip.Prefix{p}
				}
			}
			w.add(c)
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
	if len(c.Gone) == 0 && len(c.Connected) == 0 && len(c.Changed) == 0 && !c.Missed {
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
	for _, p := range c.Changed {
		w.changed[p] = struct{}{}
	}
	w.missed = w.missed || c.Missed
	w.wakeLocked()
}

// requestListing asks run to list the table again before the next call of
// handle.
func (w *mainRouteWatch) requestListing() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.relist = true
	w.wakeLocked()
}

func (w *mainRouteWatch) wakeLocked() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// take returns the changes for the next call of handle, and whether the
// table is to be listed first.
func (w *mainRouteWatch) take() (MainRouteChanges, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c := MainRouteChanges{
		Gone:      slices.Collect(maps.Keys(w.gone)),
		Connected: slices.Collect(maps.Keys(w.connected)),
		Changed:   slices.Collect(maps.Keys(w.changed)),
		Missed:    w.missed,
	}
	relist := w.relist
	clear(w.gone)
	clear(w.connected)
	clear(w.changed)
	w.missed, w.relist = false, false
	return c, relist
}

// run calls handle with the recorded changes until ctx ends. The call that makes
// up for a failed one keeps its time, whatever changes arrive before. Before
// a call with Missed set, and one a link change asked for, the table is
// listed again; a link change asks for a second listing settleDelay later.
// A listing that fails is made up for as a failed call is.
func (w *mainRouteWatch) run(ctx context.Context) {
	listing := netlinksub.NewListing(w.logger, "main table routes")
	var again, settle <-chan time.Time
	for {
		var c MainRouteChanges
		relist := false
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
			c, relist = w.take()
			if relist && settle == nil {
				settle = time.After(w.settleDelay)
			}
		case <-settle:
			settle, relist = nil, true
		case <-again:
			again = nil
			c.Missed = true
		}
		var listErr error
		if relist || c.Missed {
			listErr = w.listAgain(&c)
		}
		if err := errors.Join(listErr, w.handle(c)); err != nil && again == nil {
			again = listing.Result(err)
		} else if err == nil && c.Missed {
			again = listing.Result(nil)
		}
	}
}

// listFirst fills the table before WatchMainRoutes returns. When the listing
// fails, the first call of handle has Missed set, and lists it again.
func (w *mainRouteWatch) listFirst() {
	if w.table == nil {
		return
	}
	var c MainRouteChanges
	if err := w.listAgain(&c); err != nil {
		w.logger.Warn("list the main routing table; next hops are given to the kernel unresolved until it is listed", zap.Error(err))
		w.add(MainRouteChanges{Missed: true})
	}
}

// listAgain lists the table into w.table, and adds to c the prefixes whose
// routes the listing changed.
func (w *mainRouteWatch) listAgain(c *MainRouteChanges) error {
	if w.table == nil {
		return nil
	}
	w.table.beginListing()
	routes, encapUnknown, err := listMainRoutes()
	c.Changed = append(c.Changed, w.table.endListing(routes, err == nil, encapUnknown)...)
	return err
}

// listMainRoutes lists the IPv4 and IPv6 routes of the main table. When the
// library cannot decode a route, such as one whose seg6 encapsulation carries
// an HMAC TLV, the routes are read without their encapsulations, and
// encapUnknown is set.
func listMainRoutes() (routes []netlink.Route, encapUnknown bool, err error) {
	for range listAttempts {
		routes, err = netlinksub.ListTableRoutes(unix.AF_UNSPEC, unix.RT_TABLE_MAIN)
		if err == nil {
			return routes, false, nil
		}
		if errors.Is(err, netlink.ErrDumpInterrupted) {
			continue
		}
		routes, err = netlinksub.ListTableRoutesNoEncap(unix.AF_UNSPEC, unix.RT_TABLE_MAIN)
		if err == nil {
			return routes, true, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return nil, false, fmt.Errorf("list the main routing table: %w", err)
}

// listAttempts bounds how often listMainRoutes reads the table while the
// kernel interrupts the dump, which it does when the table changes meanwhile.
const listAttempts = 5
