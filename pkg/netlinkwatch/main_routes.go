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
	// LinkLocal are the interfaces whose IPv6 link-local network is among
	// Connected: the kernel takes a link-local gateway on them again.
	LinkLocal []int
	// Changed are the prefixes whose routes in the MainTable changed: other
	// programs' routes that were added, replaced or removed, and those a
	// listing of the table found different. A next hop in one of them may
	// resolve differently now. A family's default prefix (0.0.0.0/0, ::/0)
	// stands for the whole family: its copy was filled, and any next hop of
	// it may resolve differently.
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
	// linkSub follows the link subscription (followLinks), addrSub the
	// address subscription (followAddrs).
	linkSub *netlinksub.State
	addrSub *netlinksub.State
	handle  func(MainRouteChanges) error
	wake    chan struct{}
	// table is the copy of the main table kept for resolving next hops, nil
	// when none is kept; fams follow its IPv4 and IPv6 copies.
	table *MainTable
	fams  [2]familyWatch
	// settleDelay is the wait before the second listing a link change asks
	// for (see followLinks).
	settleDelay time.Duration

	mu                       sync.Mutex
	gone, connected, changed map[netip.Prefix]struct{}
	linkLocal                map[int]struct{}
	missed                   bool
	// relist are the families to be listed before the next call of handle,
	// settle those to be listed again settleDelay later.
	relist, settle [2]bool
	// down are the links an event set down or deleted, with when, so that a
	// route over one that the copy takes in later has the table listed again
	// (see followLinks); addrGone are the links an IPv4 address of was
	// deleted, with when, for the IPv4 routes over them.
	down     map[int]linkDown
	addrGone map[int]time.Time
	// hasIPv4 reports whether a link has an IPv4 address (linkHasIPv4).
	hasIPv4 func(ifindex int) bool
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
// A non-nil table keeps the copy of a family while a next hop of it is held
// (MainTable.Hold), current from the route events of the family and by
// listing it again when its events were missed, when a link a route of the
// copy goes over changes (followLinks), when such a link loses its last
// IPv4 address or the preferred source of an IPv4 route of the copy is
// deleted, and when an IPv4 address is added to a link that a dead next hop
// of the copy goes over (followAddrs), until stop. The changes it makes are in Changed. Its
// subscriptions and listings are retried on their own: one
// that fails leaves the other family and the changes above as they are.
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
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop = func() {
		cancel()
		wg.Wait()
		if table != nil {
			table.setWake(nil)
		}
		_ = ns.Close()
	}
	wg.Go(func() { w.follow(ctx, updates, end) })
	if table != nil {
		table.setWake(w.wakeUp)
		wg.Go(func() { w.followLinks(ctx) })
		wg.Go(func() { w.followAddrs(ctx) })
	}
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
	w := &mainRouteWatch{
		ns:          ns,
		logger:      logger,
		sub:         netlinksub.New(logger, "main table routes"),
		linkSub:     netlinksub.New(logger, "main table links"),
		addrSub:     netlinksub.New(logger, "main table addresses"),
		fams:        [2]familyWatch{newFamilyWatch(logger, "IPv4"), newFamilyWatch(logger, "IPv6")},
		down:        make(map[int]linkDown),
		addrGone:    make(map[int]time.Time),
		handle:      handle,
		wake:        make(chan struct{}, 1),
		settleDelay: defaultSettleDelay,
		gone:        make(map[netip.Prefix]struct{}),
		connected:   make(map[netip.Prefix]struct{}),
		changed:     make(map[netip.Prefix]struct{}),
		linkLocal:   make(map[int]struct{}),
	}
	w.hasIPv4 = w.linkHasIPv4
	return w
}

// subscribe opens the route event stream; closing end ends it.
func (w *mainRouteWatch) subscribe() (<-chan netlink.RouteUpdate, chan struct{}, error) {
	updates, end := make(chan netlink.RouteUpdate, 256), make(chan struct{})
	if err := netlinksub.Subscribe(func(force bool) error {
		return netlink.RouteSubscribeWithOptions(updates, end, netlink.RouteSubscribeOptions{
			Namespace:              &w.ns,
			ReceiveBufferSize:      1 << 20,
			ReceiveBufferForceSize: force,
			ErrorCallback:          w.sub.OnError,
		})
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
	case u.Type == unix.RTM_NEWROUTE && onLink(&u.Route) && p.Addr().Is6() && p.Addr().IsLinkLocalUnicast() && u.LinkIndex > 0:
		return MainRouteChanges{Connected: []netip.Prefix{p}, LinkLocal: []int{u.LinkIndex}}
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
	for _, i := range c.LinkLocal {
		w.linkLocal[i] = struct{}{}
	}
	w.missed = w.missed || c.Missed
	w.wakeLocked()
}

// requestListing asks run to list the copy of family fam again before the
// next call of handle, and with settle once more settleDelay later.
func (w *mainRouteWatch) requestListing(fam int, settle bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.relist[fam] = true
	w.settle[fam] = w.settle[fam] || settle
	w.wakeLocked()
}

// listingAsked reports whether a listing of family fam is asked for and not
// started yet.
func (w *mainRouteWatch) listingAsked(fam int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.relist[fam]
}

func (w *mainRouteWatch) wakeLocked() { w.wakeUp() }

// wakeUp has run look at the recorded changes and at the families held.
func (w *mainRouteWatch) wakeUp() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// take returns the changes for the next call of handle, and the families to
// be listed first, now and settleDelay later.
func (w *mainRouteWatch) take() (c MainRouteChanges, relist, settle [2]bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c = MainRouteChanges{
		Gone:      slices.Collect(maps.Keys(w.gone)),
		Connected: slices.Collect(maps.Keys(w.connected)),
		Changed:   slices.Collect(maps.Keys(w.changed)),
		LinkLocal: slices.Collect(maps.Keys(w.linkLocal)),
		Missed:    w.missed,
	}
	relist, settle = w.relist, w.settle
	clear(w.gone)
	clear(w.connected)
	clear(w.changed)
	clear(w.linkLocal)
	w.missed, w.relist, w.settle = false, [2]bool{}, [2]bool{}
	return c, relist, settle
}

// run calls handle with the recorded changes until ctx ends. The call that makes
// up for a failed one keeps its time, whatever changes arrive before. It also
// starts and drops the copies of the table's families (steerCopies), and
// lists a copy again before the call of handle when that was asked for
// (requestListing); a link change asks for a second listing settleDelay
// after the last one asked for, and so does a listing that still holds a
// route over a link set down (listCopies).
func (w *mainRouteWatch) run(ctx context.Context) {
	listing := netlinksub.NewListing(w.logger, "main table routes")
	var again, settle <-chan time.Time
	var settling [2]bool
	w.steerCopies(ctx, [2]bool{}, false)
	for {
		var c MainRouteChanges
		var relist, settleAsked, dropDue [2]bool
		select {
		case <-ctx.Done():
			w.steerCopies(ctx, dropDue, true)
			return
		case <-w.wake:
			c, relist, settleAsked = w.take()
		case <-settle:
			settle, relist, settling = nil, settling, [2]bool{}
		case <-again:
			again = nil
			c.Missed = true
		case <-w.fams[0].again:
			w.fams[0].again, relist[0] = nil, true
		case <-w.fams[1].again:
			w.fams[1].again, relist[1] = nil, true
		case <-w.fams[0].dropAt:
			w.fams[0].dropAt, dropDue[0] = nil, true
		case <-w.fams[1].dropAt:
			w.fams[1].dropAt, dropDue[1] = nil, true
		}
		w.steerCopies(ctx, dropDue, false)
		recheck := w.listCopies(&c, relist)
		settle = w.settleLater(settle, &settling, settleAsked, recheck)
		if !c.Missed && len(c.Gone) == 0 && len(c.Connected) == 0 && len(c.Changed) == 0 {
			continue
		}
		if err := w.handle(c); err != nil && again == nil {
			again = listing.Result(err)
		} else if err == nil && c.Missed {
			again = listing.Result(nil)
		}
	}
}

// settleLater adds to settling the families asked to be listed settleDelay
// after the last ask (asked), and those whose listing still holds a route
// over a link set down (recheck), which do not put off a listing already
// waited for; a family whose copy is not kept is left out. It returns the
// timer of that listing.
func (w *mainRouteWatch) settleLater(settle <-chan time.Time, settling *[2]bool, asked, recheck [2]bool) <-chan time.Time {
	for fam := range settling {
		kept := w.fams[fam].stop != nil
		asked[fam] = asked[fam] && kept
		settling[fam] = settling[fam] || asked[fam] || recheck[fam]
	}
	if asked != [2]bool{} || settle == nil && recheck != [2]bool{} {
		return time.After(w.settleDelay)
	}
	return settle
}
