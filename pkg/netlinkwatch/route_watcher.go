package netlinkwatch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"sync"
	"time"

	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// RouteSink consumes VRF-local route changes the RouteWatcher observes. The
// auto-advertise exporter (pkg/bgp/export) satisfies it; keeping it an
// interface lets the watcher be tested without a BGP session.
type RouteSink interface {
	OnRoute(table uint32, prefix netip.Prefix, added bool)
}

// protocolNames maps the operator-facing redistribute keywords to the kernel
// route protocols they cover. The set is an allowlist: only the listed
// protocols are redistributed, so routes Vinbero installs itself (RTPROT_BGP)
// can never match and a received route is never advertised back out. "static"
// covers RTPROT_STATIC only (controller-authored static routes); RTPROT_BOOT,
// the default protocol for an unqualified `ip route add`, is intentionally
// excluded so a casually-added route does not leak into the VPN. Of the
// routes of these protocols, redistributed leaves out the broadcast, anycast
// and multicast ones and the IPv6 link-local and the multicast prefixes.
var protocolNames = map[string][]int{
	"connected": {unix.RTPROT_KERNEL},
	"static":    {unix.RTPROT_STATIC},
}

// RouteWatcher watches Linux route updates via Netlink and forwards the ones
// belonging to a registered VRF table (and a redistributed protocol) to a
// RouteSink. It mirrors FDBWatcher's lifecycle: subscribe in Start, drain on a
// goroutine, stop by closing done.
type RouteWatcher struct {
	logger  *zap.Logger
	mu      sync.RWMutex
	watched map[uint32]map[int]struct{} // table id -> allowed RTPROT_* set
	// sinks receives every matching route change, in registration order. The
	// first entry is the sink NewRouteWatcher was built with.
	sinks      []routeSinkEntry
	nextSinkID uint64
	// added holds, per table, the prefixes delivered as added and not
	// removed since, mapped to the set of outgoing interface indices (oifs)
	// observed on their routes (0 = unknown/no-oif sentinel, which matches
	// any link deletion). Guarded by mu.
	added map[uint32]map[netip.Prefix]map[int]struct{}
	// regGen numbers each table's registration, so a resync that read a
	// table under one registration delivers nothing once it is replaced.
	// Guarded by mu.
	regGen  map[uint32]uint64
	nextGen uint64
	// syncPending holds the tables SyncTable asked follow to list; syncKick
	// wakes follow for them. Guarded by mu.
	syncPending map[uint32]struct{}
	syncKick    chan struct{}
	// removed holds, per table, the prefixes an RTM_DELROUTE or a
	// replacement (noteReplaced) named since the last recheckRemoved, under
	// the registration the event was read under. Only the goroutine that
	// follows the subscription touches it.
	removed map[uint32]*removedRoutes
	// listSpacing is how many times as long as the last listing pass that
	// route, link, address or nexthop events started the next one waits
	// after it ended (listingGate). Tests set it before Start.
	listSpacing int
	// subscribe opens the route event stream; routeEach lists a table, and
	// routeList / routeListFamily replace it in tests.
	subscribe       func(ch chan<- netlink.RouteUpdate, done <-chan struct{}, options netlink.RouteSubscribeOptions) error
	routeList       func(table uint32) ([]netlink.Route, error)
	routeListFamily func(family int, table uint32) ([]netlink.Route, error)
	routeEach       func(family int, table uint32, fn func(*netlink.Route)) error
	// subSt follows the subscription and logs its state changes.
	subSt *netlinksub.State
	// linkSubscribe, addrSubscribe and nexthopSubscribe open the link,
	// address and nexthop event streams (tests replace them, nil leaves one
	// out), and linkSt, addrSt and nexthopSt follow them. The kernel drops
	// some routes without an RTM_DELROUTE (followUnnotified), so such an
	// event records the ifindex of the link whose routes may be gone in
	// pendingLinks (collapsing to pendingAll when every link may be
	// concerned, on overflow or on reconnect) and signals linkGone; follow
	// then prunes only tables and families with tracked routes on those
	// links (pruneGone).
	linkSubscribe    func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, options netlink.LinkSubscribeOptions) error
	addrSubscribe    func(ch chan<- netlink.AddrUpdate, done <-chan struct{}, options netlink.AddrSubscribeOptions) error
	nexthopSubscribe func(ch chan<- nexthopUpdate, done <-chan struct{}, options subscribeOpts) error
	linkSt           *netlinksub.State
	addrSt           *netlinksub.State
	nexthopSt        *netlinksub.State
	linkGone         chan struct{}
	pendingMu        sync.Mutex
	pendingLinks     map[int]struct{}
	pendingAll       bool
	// pendingMode is what the pending prune delivers besides removals:
	// syncAddMissing for kickReconcileAll, syncAddAll for kickResyncAll.
	pendingMode syncMode
	// pendingUp are the tables the pending prune reads with their adds
	// (syncAddMissing), as carrier came back on a link they hold a route
	// held back through (kickCarrierUp).
	pendingUp map[uint32]struct{}
	// carrierLost holds when each link that is without carrier, or down,
	// was first seen so; a route through it is held back only a settle delay
	// later (heldBack). Guarded by pendingMu.
	carrierLost map[int]time.Time
	// held holds, per link and per table, the watched tables with a route
	// held back through a link (heldBack). Guarded by mu.
	held heldIndex
	// carrierUpSeq counts carrier coming back (kickCarrierUp) and link
	// subscriptions starting (kickHeldAll); carrierUpAt holds its value at
	// the last time on each link since the last start, and carrierUpAll its
	// value at that start. Guarded by pendingMu.
	carrierUpSeq, carrierUpAll uint64
	carrierUpAt                map[int]uint64
	// marksSeen holds when routes of each family through each link with no
	// event of a loss of carrier were first found marked down (heldBack),
	// until the link's next event. Guarded by pendingMu.
	marksSeen map[linkFamily]time.Time
	// dormant holds the links whose last event said they have carrier and
	// are not running. Guarded by pendingMu.
	dormant map[int]struct{}
	// readLater holds the links with a read of their held tables pending
	// (readHeldLater). Guarded by pendingMu.
	readLater map[int]struct{}
	// settleDelay is the wait before the second prune of an event, and
	// pruneEvery the interval of the prune of every table (0: none; tests
	// set them before Start). settleArmed are the second prunes settleTimer
	// runs, settleNext those of the events that came after it was set;
	// stopped is set by Stop so no timer is set after it. Guarded by
	// pendingMu.
	settleDelay time.Duration
	pruneEvery  time.Duration
	settleArmed pruneSet
	settleNext  pruneSet
	settleTimer *time.Timer
	stopped     bool
	onPruneDone func() // test hook called when a pruneGone pass finishes
	// listed is closed the first time a resync delivered every route of the
	// watched tables (Listed).
	listed     chan struct{}
	listedOnce sync.Once
	done       chan struct{}
	wg         sync.WaitGroup
}

// removedRoutes are the prefixes of one table whose route an RTM_DELROUTE
// or a replacement removed, and the links of those routes (of the route
// that replaced it, for a replacement: the kernel names no other), waiting
// for recheckRemoved to read the table.
type removedRoutes struct {
	reg      tableReg
	prefixes map[netip.Prefix]struct{}
	seq      []netip.Prefix       // the prefix of each removal, in order
	last     map[netip.Prefix]int // the index in seq of each prefix's last removal
	oifs     map[int]struct{}
}

// order returns the prefixes in the order of their last removal.
func (r *removedRoutes) order() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(r.last))
	for i, p := range r.seq {
		if r.last[p] == i {
			out = append(out, p)
		}
	}
	return out
}

// routeSinkEntry is one registered sink and the id its removal is keyed by.
type routeSinkEntry struct {
	id   uint64
	sink RouteSink
}

// maxPendingLinks caps distinct deleted ifindexes tracked between prune
// passes before collapsing to a full prune of all watched tables. Tests may
// lower it.
var maxPendingLinks = 256

// NewRouteWatcher creates a RouteWatcher that delivers matching route changes
// to sink. Further consumers attach with AddSink.
func NewRouteWatcher(sink RouteSink, logger *zap.Logger) *RouteWatcher {
	w := &RouteWatcher{
		logger:    logger.Named("route.watch"),
		watched:   make(map[uint32]map[int]struct{}),
		added:     make(map[uint32]map[netip.Prefix]map[int]struct{}),
		regGen:    make(map[uint32]uint64),
		syncKick:  make(chan struct{}, 1),
		subscribe: netlink.RouteSubscribeWithOptions,
		routeEach: eachTableFamilyRoute,
		done:      make(chan struct{}),

		linkSubscribe:    netlink.LinkSubscribeWithOptions,
		addrSubscribe:    netlink.AddrSubscribeWithOptions,
		nexthopSubscribe: subscribeNexthops,
		linkGone:         make(chan struct{}, 1),
		settleDelay:      defaultSettleDelay,
		pruneEvery:       defaultPruneEvery,
		listSpacing:      defaultListSpacing,
		listed:           make(chan struct{}),
	}
	w.subSt = netlinksub.New(w.logger, "routes")
	w.linkSt = netlinksub.New(w.logger, "route watch: links")
	w.addrSt = netlinksub.New(w.logger, "route watch: addresses")
	w.nexthopSt = netlinksub.New(w.logger, "route watch: nexthops")
	if sink != nil {
		w.nextSinkID++
		w.sinks = append(w.sinks, routeSinkEntry{id: w.nextSinkID, sink: sink})
	}
	return w
}

// AddSink registers an additional consumer and returns a remove func that is
// safe to call more than once. Sinks are notified in registration order.
func (w *RouteWatcher) AddSink(sink RouteSink) func() {
	if sink == nil {
		return func() {}
	}
	w.mu.Lock()
	w.nextSinkID++
	id := w.nextSinkID
	w.sinks = append(w.sinks, routeSinkEntry{id: id, sink: sink})
	w.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			for i, e := range w.sinks {
				if e.id == id {
					w.sinks = append(w.sinks[:i], w.sinks[i+1:]...)
					return
				}
			}
		})
	}
}

// RegisterTable registers the given routing table for redistribution: once
// Start is running, routes in that table whose protocol is covered by protocols
// (the redistribute keywords "connected" / "static") are forwarded to the sink.
// An unknown keyword is rejected so a config typo surfaces instead of silently
// redistributing nothing.
func (w *RouteWatcher) RegisterTable(table uint32, protocols []string) error {
	set := make(map[int]struct{})
	for _, name := range protocols {
		protos, ok := protocolNames[name]
		if !ok {
			return fmt.Errorf("unknown redistribute protocol %q (want connected|static)", name)
		}
		for _, p := range protos {
			set[p] = struct{}{}
		}
	}
	if len(set) == 0 {
		return fmt.Errorf("table %d: redistribute list is empty", table)
	}
	w.mu.Lock()
	w.watched[table] = set
	w.nextGen++
	w.regGen[table] = w.nextGen
	w.mu.Unlock()
	w.logger.Info("registered VRF table for route redistribution",
		zap.Uint32("table", table), zap.Strings("protocols", protocols))
	return nil
}

// UnregisterTable stops forwarding routes for a table.
func (w *RouteWatcher) UnregisterTable(table uint32) {
	w.mu.Lock()
	delete(w.watched, table)
	delete(w.added, table)
	delete(w.regGen, table)
	w.held.dropTable(table)
	w.mu.Unlock()
}

// Start subscribes to route updates in the calling thread's network
// namespace and begins forwarding. Before the first update it replays the
// registered tables' existing routes, so prefixes present before startup are
// advertised too, matching FDBWatcher; the updates that arrived meanwhile
// follow, so the latest state wins. A subscription that ends (e.g. an ENOBUFS
// overflow) is subscribed again (netlinksub) and the tables are resynced:
// their routes are delivered as adds again, and a prefix delivered before
// whose route is gone now is delivered as removed. An RTM_DELROUTE removes a
// prefix only once the table holds no redistributed route for it
// (recheckRemoved). A link deleted or set down, a deleted IPv4 address and a
// deleted nexthop object make it remove the prefixes whose route the kernel
// dropped with them without an RTM_DELROUTE (followUnnotified). A route
// whose next hops are all down (a link without carrier) does not keep its
// prefix once the link has been so for a settle delay, and carrier coming
// back adds it again (route_linkdown.go). These
// listings read whole tables, so after one, the next waits until four times
// as long as it took has passed (at most 10 seconds), and handles the events
// of that time together (listingGate): a removal on a large table can wait
// that long.
func (w *RouteWatcher) Start(ctx context.Context) error {
	ns, err := netns.Get()
	if err != nil {
		return fmt.Errorf("route watcher: %w", err)
	}
	linkNs, err := netns.Get()
	if err != nil {
		_ = ns.Close()
		return fmt.Errorf("route watcher: %w", err)
	}
	updates, stop, err := w.subscribeRoutes()
	if err != nil {
		_ = ns.Close()
		_ = linkNs.Close()
		return err
	}
	w.wg.Go(func() {
		defer func() { _ = ns.Close() }()
		w.follow(ctx, ns, updates, stop)
	})
	w.wg.Go(func() {
		defer func() { _ = linkNs.Close() }()
		w.followUnnotified(ctx, linkNs)
	})
	return nil
}

// deletedLinkIndex extracts the interface's ifindex from a link event,
// returning 0 when unavailable (which falls back to a full prune of all
// watched tables).
func deletedLinkIndex(u netlink.LinkUpdate) int {
	if u.IfInfomsg.Index > 0 {
		return int(u.IfInfomsg.Index)
	}
	if u.Link != nil && u.Attrs().Index > 0 {
		return u.Attrs().Index
	}
	return 0
}

// kickPruneAll asks follow to prune every watched table that holds tracked
// routes (used on a subscription's connect/reconnect, overflow, and events
// that do not name the link).
func (w *RouteWatcher) kickPruneAll() {
	w.kickPruneLink(0)
}

// kickReconcileAll asks follow to prune every watched table and to deliver
// as added the redistributed prefixes a table holds that are not delivered
// as added: a prefix a prune removed while its route was there (two dumps
// that both skipped it) comes back.
func (w *RouteWatcher) kickReconcileAll() {
	w.kickPruneAs(syncAddMissing)
}

// kickResyncAll is kickReconcileAll that delivers as added every
// redistributed prefix the tables hold, as a resync does, so a sink reviews
// them all as after a route event.
func (w *RouteWatcher) kickResyncAll() {
	w.kickPruneAs(syncAddAll)
}

// kickPruneAs asks follow to prune every watched table and to deliver at
// least what mode delivers besides removals.
func (w *RouteWatcher) kickPruneAs(mode syncMode) {
	w.pendingMu.Lock()
	w.pendingMode = max(w.pendingMode, mode)
	w.pendingMu.Unlock()
	w.kickPruneLink(0)
}

// kickPruneLink records ifindex as a link whose routes may be gone (<=0 or
// overflow collapses to pendingAll) and signals follow to run pruneGone.
func (w *RouteWatcher) kickPruneLink(ifindex int) {
	w.pendingMu.Lock()
	if ifindex <= 0 || w.pendingAll {
		w.pendingAll = true
		w.pendingLinks = nil
	} else {
		if w.pendingLinks == nil {
			w.pendingLinks = make(map[int]struct{})
		}
		w.pendingLinks[ifindex] = struct{}{}
		if len(w.pendingLinks) > maxPendingLinks {
			w.pendingAll = true
			w.pendingLinks = nil
		}
	}
	w.pendingMu.Unlock()
	w.signalPrune()
}

// signalPrune wakes follow for the prune asked for.
func (w *RouteWatcher) signalPrune() {
	select {
	case w.linkGone <- struct{}{}:
	default:
	}
}

func (w *RouteWatcher) takePendingLinks() (map[int]struct{}, bool) {
	p := w.takePending()
	return p.links, p.all
}

// pendingPrune is a prune asked for: the links whose routes may be gone (or
// all), what it delivers besides removals (kickPruneAs), and the tables it
// reads with their adds (kickCarrierUp).
type pendingPrune struct {
	links map[int]struct{}
	all   bool
	mode  syncMode
	up    map[uint32]struct{}
}

// takePending takes the prune asked for so far.
func (w *RouteWatcher) takePending() pendingPrune {
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	p := pendingPrune{links: w.pendingLinks, all: w.pendingAll, mode: w.pendingMode, up: w.pendingUp}
	w.pendingLinks, w.pendingAll, w.pendingMode, w.pendingUp = nil, false, syncRemove, nil
	return p
}

// subscribeRoutes subscribes to route updates in the calling thread's
// network namespace. Closing stop ends the subscription. The tables are listed with requests of their own: the
// library's ListExisting would send its request to every other subscriber of
// the route group (netlinksub).
func (w *RouteWatcher) subscribeRoutes() (<-chan netlink.RouteUpdate, chan struct{}, error) {
	updates := make(chan netlink.RouteUpdate, 256)
	stop := make(chan struct{})
	if err := w.subscribe(updates, stop, netlink.RouteSubscribeOptions{
		// A larger socket buffer reduces the chance of an ENOBUFS overflow
		// during a route-churn burst.
		ReceiveBufferSize: 1 << 20,
		ErrorCallback:     w.onRouteSubError,
	}); err != nil {
		close(stop)
		return nil, nil, fmt.Errorf("subscribe to route updates: %w", err)
	}
	return updates, stop, nil
}

// onRouteSubError is the route subscription's ErrorCallback. Besides
// recording the error, it has every table read again as a resync reads it,
// delivering each prefix the table holds as added, and pruned again a
// settle delay later. The library drops an event it cannot decode (a route
// with an SRv6 encapsulation that carries an HMAC TLV, for one) and reports
// it here; that event may have added or removed a redistributed route,
// which the table dump can read, and a sink reviews the prefixes left as it
// would on the event (the exporter asks a plugin for its SID again).
func (w *RouteWatcher) onRouteSubError(err error) {
	w.subSt.OnError(err)
	w.kickResyncAll()
	w.pruneLater(0)
}

// follow resyncs the tables, then forwards the subscription's updates until
// the watcher stops. It subscribes again in ns each time the subscription
// ends and resyncs then, and repeats a resync that failed when its retry
// fires. The tables that RTM_DELROUTEs removed routes from, and the prunes
// asked for, are listed when the listing gate lets them (listDue).
func (w *RouteWatcher) follow(ctx context.Context, ns netns.NsHandle, updates <-chan netlink.RouteUpdate, stop chan struct{}) {
	if err := enterNetns(ns); err != nil {
		w.logger.Warn("route watcher: cannot enter the network namespace it watches; a resync may list another", zap.Error(err))
	}
	quit := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-w.done:
		}
		close(quit)
	}()
	listing := netlinksub.NewListing(w.logger, "routes")
	again := w.resyncOnce(listing)
	gate := listingGate{spacing: w.listSpacing}
	defer gate.stop()
	pruneDue := false
	// resubscribe subscribes again once the subscription ended and resyncs;
	// false means the watcher stops.
	resubscribe := func() bool {
		close(stop)
		if !w.subSt.Again(quit, func() error {
			var err error
			updates, stop, err = w.subscribeRoutes()
			return err
		}) {
			return false
		}
		again = w.resyncOnce(listing)
		return true
	}
	// takeSignal takes a prune asked for whose signal is not received yet,
	// so the pass about to run does it too.
	takeSignal := func() {
		select {
		case <-w.linkGone:
			pruneDue = true
		default:
		}
	}
	// pass runs the listing pass that is due (listDue) and records its time
	// in the gate; false means the watcher stops.
	pass := func() bool {
		takeSignal()
		start := time.Now()
		ok, err := w.listDue(updates, pruneDue)
		pruneDue = false
		if !ok {
			// The resync reads every table, the ones with removed routes
			// too, and covers the prune.
			w.removed = nil
			return resubscribe()
		}
		gate.ran(start, time.Now())
		// A failed listing is retried as a resync, whose removals cover
		// the prune, as one already waiting does.
		if err != nil && again == nil {
			again = listing.Result(err)
		}
		return true
	}
	// passFirst runs the pass that is due, whatever the gate says, before a
	// listing the gate does not hold: a resync delivers removals in no
	// particular order, and a resubscription can take long. A prune asked
	// for whose signal is not received yet is due too.
	passFirst := func() bool {
		takeSignal()
		return (!pruneDue && len(w.removed) == 0) || pass()
	}
	for {
		select {
		case <-quit:
			close(stop)
			go drain(updates)
			return
		case <-again:
			if !passFirst() {
				return
			}
			again = w.resyncOnce(listing)
		case <-w.syncKick:
			// A signal left by a request an earlier listing took asks
			// for nothing.
			if !w.syncWaiting() {
				break
			}
			// A failed listing is retried as a resync, which lists every
			// table with its adds. One already waiting covers this table
			// too: it keeps its time, so failures that keep coming do not
			// put it off.
			if !passFirst() {
				return
			}
			if err := w.syncRequested(); err != nil && again == nil {
				again = listing.Result(err)
			}
		case <-w.linkGone:
			pruneDue = true
		case <-gate.wake:
			gate.fired()
		case update, ok := <-updates:
			if !ok {
				if !passFirst() || !resubscribe() {
					return
				}
				continue
			}
			w.handleRouteUpdate(update)
		}
		if (pruneDue || len(w.removed) > 0) && gate.ready(time.Now()) && !pass() {
			return
		}
	}
}

// listDue rechecks the tables RTM_DELROUTEs and replacements removed
// routes from (recheckRemoved) and runs the prune asked for when pruneDue.
// It takes the prunes asked for so far first: one asked for while this pass
// runs (a second prune whose timer fires) waits for the route updates that
// come meanwhile, on the next pass. Then it handles the route updates
// already queued, so a burst of removals (a deleted VRF device, a link whose
// IPv6 routes go) reads each table once, and an explicit RTM_DELROUTE that
// preceded RTM_DELLINK removes the link's routes before the prune decides
// whether a table dump is needed. ok is false when the subscription ended
// meanwhile; nothing was listed then.
func (w *RouteWatcher) listDue(updates <-chan netlink.RouteUpdate, pruneDue bool) (bool, error) {
	var pending pendingPrune
	if pruneDue {
		pending = w.takePending()
	}
	if !w.drainBufferedRoutes(updates) {
		return false, nil
	}
	err := w.recheckRemoved()
	if pruneDue {
		err = errors.Join(err, w.prune(pending))
	}
	return true, err
}

// Listed is closed once a resync, the one Start runs or a retry of it, has
// delivered every redistributed route of the watched tables to the sinks:
// what the tables held at Start has reached them. A sink that acts on a
// route synchronously (the exporter advertises it) is done with them then.
func (w *RouteWatcher) Listed() <-chan struct{} { return w.listed }

// resyncOnce resyncs, closes listed after the first resync that completes,
// and returns the retry channel of listing (nil when it completed).
func (w *RouteWatcher) resyncOnce(listing *netlinksub.Listing) <-chan time.Time {
	err := w.resync()
	if err == nil {
		w.listedOnce.Do(func() { close(w.listed) })
	}
	return listing.Result(err)
}

// resync delivers as removed each prefix of a watched table delivered as
// added whose route is gone, then every redistributed route of the table as
// added: removals first, so a prefix cap (max_prefixes) frees its room
// before the adds. A table whose listing fails is left as it is, and the
// error is returned for a retry.
func (w *RouteWatcher) resync() error {
	return w.listTables(syncAddAll, nil, true, nil)
}

// pruneGone is resync without the adds: it removes the prefixes whose route
// is gone and delivers nothing else, for the events of followUnnotified (the
// kernel drops, for example, the IPv4 routes of a device deleted or set down
// without an RTM_DELROUTE). It inspects only tables and address families
// that hold a tracked route matching the pending link(s) (or all tables with
// tracked routes on reconnect/overflow). After kickReconcileAll it lists
// every table and also delivers as added the prefixes they hold that are not
// delivered as added.
func (w *RouteWatcher) pruneGone() error {
	return w.prune(w.takePending())
}

// prune is pruneGone for a prune already taken.
func (w *RouteWatcher) prune(p pendingPrune) error {
	err := w.listTables(p.mode, p.links, p.all, p.up)
	if w.onPruneDone != nil {
		w.onPruneDone()
	}
	return err
}

// recheckRemoved reads each table an RTM_DELROUTE or a replacement
// (noteReplaced) removed a route from, in the family of the removed
// prefixes, and delivers as removed only the prefixes delivered as added for
// which the table holds no redistributed route any more. Another route of
// the prefix (a second metric, a remaining next hop of an IPv6 multipath
// route) keeps it: the kernel forwards on it, and it sends no event that
// would add the prefix again. The kernel sends an IPv4 RTM_DELROUTE before
// it takes the route out of the table, which a dump can read without waiting
// for it, so a prefix the listing keeps may be kept by the removed route
// itself: the links of the removed routes are pruned again a settle delay
// later (pruneLater). A replacement is notified once the replaced route is
// gone, and its links are those of the route that replaced it. A table whose
// listing fails keeps its prefixes, and the error is returned so a resync,
// which removes those whose route is gone, follows.
func (w *RouteWatcher) recheckRemoved() error {
	removed := w.removed
	w.removed = nil
	var errs []error
	for table, r := range removed {
		reg := r.reg
		reg.mode, reg.only, reg.order = syncRecheck, r.prefixes, r.order()
		if err := w.syncOneTable(table, reg); err != nil {
			errs = append(errs, err)
			continue
		}
		if !w.holdsAny(table, r.prefixes) {
			continue
		}
		for oif := range r.oifs {
			w.pruneLater(oif)
		}
	}
	return errors.Join(errs...)
}

// holdsAny reports whether any of prefixes is delivered as added in table.
func (w *RouteWatcher) holdsAny(table uint32, prefixes map[netip.Prefix]struct{}) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	for p := range prefixes {
		if _, ok := w.added[table][p]; ok {
			return true
		}
	}
	return false
}

func (w *RouteWatcher) drainBufferedRoutes(updates <-chan netlink.RouteUpdate) bool {
	for n := len(updates); n > 0; n-- {
		select {
		case update, ok := <-updates:
			if !ok {
				return false
			}
			w.handleRouteUpdate(update)
		default:
			return true
		}
	}
	return true
}

// eachTableRoute hands each route of one table and family to fn, from the
// listing hooks of a test or from a dump (routeEach).
func (w *RouteWatcher) eachTableRoute(family int, table uint32, fn func(*netlink.Route)) error {
	var routes []netlink.Route
	var err error
	switch {
	case w.routeListFamily != nil:
		routes, err = w.routeListFamily(family, table)
	case w.routeList != nil:
		routes, err = w.routeList(table)
	default:
		return w.routeEach(family, table, fn)
	}
	if err != nil {
		return err
	}
	for i := range routes {
		fn(&routes[i])
	}
	return nil
}

// pruneFamilyLocked returns the address family to dump for table during a
// prune (AF_INET, AF_INET6, or AF_UNSPEC), or (0, false) if no tracked prefix
// in table is affected by the pending link deletions. Caller holds w.mu.RLock.
func (w *RouteWatcher) pruneFamilyLocked(table uint32, links map[int]struct{}, all bool) (int, bool) {
	var needV4, needV6 bool
	for p, oifs := range w.added[table] {
		if !oifMatchesDeleted(oifs, links, all) {
			continue
		}
		if p.Addr().Is4() {
			needV4 = true
		} else {
			needV6 = true
		}
		if needV4 && needV6 {
			return unix.AF_UNSPEC, true
		}
	}
	switch {
	case needV4:
		return unix.AF_INET, true
	case needV6:
		return unix.AF_INET6, true
	default:
		return 0, false
	}
}

func oifMatchesDeleted(oifs, deleted map[int]struct{}, all bool) bool {
	if all {
		return true
	}
	if _, unknown := oifs[0]; unknown || len(oifs) == 0 {
		return true
	}
	for oif := range oifs {
		if _, hit := deleted[oif]; hit {
			return true
		}
	}
	return false
}

func prefixMatchesFamily(p netip.Prefix, family int) bool {
	switch family {
	case unix.AF_INET:
		return p.Addr().Is4()
	case unix.AF_INET6:
		return p.Addr().Is6()
	default:
		return true
	}
}

func routeOifs(r *netlink.Route) []int {
	var oifs []int
	unknown := false
	if r.LinkIndex > 0 {
		oifs = append(oifs, r.LinkIndex)
	}
	for _, nh := range r.MultiPath {
		if nh == nil || nh.LinkIndex <= 0 {
			unknown = true
			continue
		}
		oifs = append(oifs, nh.LinkIndex)
	}
	if len(oifs) == 0 || unknown {
		oifs = append(oifs, 0)
	}
	return oifs
}

// syncMode is what a listing of a table delivers besides the removals.
type syncMode int

const (
	syncRemove     syncMode = iota // removals only
	syncAddMissing                 // and adds of the prefixes not delivered as added
	syncAddAll                     // and adds of every prefix
	// syncRecheck is syncRemove for the prefixes of an RTM_DELROUTE or a
	// replacement (only), and each of them delivered again as the event
	// left it (redeliverRechecked), so a sink reviews what it advertises as
	// for any other route event (the exporter asks a plugin for its SID
	// again).
	syncRecheck
)

// tableReg is a listing of one table: its registration (protocols and gen),
// the family listed, what it delivers, and the prefixes it may remove (nil:
// any), in the order their removals are delivered.
type tableReg struct {
	protos map[int]struct{}
	gen    uint64
	family int
	mode   syncMode
	only   map[netip.Prefix]struct{}
	order  []netip.Prefix
}

// listTables is resync (syncAddAll) and pruneGone. The tables of up are
// read whole, with at least the adds of syncAddMissing; a prune asked for
// only them (kickCarrierUp) reads no other table.
func (w *RouteWatcher) listTables(mode syncMode, deletedLinks map[int]struct{}, all bool, up map[uint32]struct{}) error {
	w.mu.RLock()
	tables := make(map[uint32]tableReg, len(w.watched))
	for t, p := range w.watched {
		fam := unix.AF_UNSPEC
		if _, back := up[t]; back {
			tables[t] = tableReg{protos: p, gen: w.regGen[t], family: fam, mode: max(mode, syncAddMissing)}
			continue
		}
		if mode == syncRemove && !all && len(deletedLinks) == 0 && len(up) > 0 {
			continue
		}
		if mode == syncRemove {
			var needed bool
			fam, needed = w.pruneFamilyLocked(t, deletedLinks, all)
			if !needed {
				continue
			}
		}
		tables[t] = tableReg{protos: p, gen: w.regGen[t], family: fam, mode: mode}
	}
	w.mu.RUnlock()
	var errs []error
	for table, r := range tables {
		if err := w.syncOneTable(table, r); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// syncOneTable lists one table under the registration r and delivers as
// removed the prefixes delivered as added (of r.only, when set) that it does
// not hold, then the adds r.mode asks for. A dump of a table that changes
// while it is read can skip a route (an IPv4 dump resumes within a trie leaf
// by position), so a prefix is removed only when a second listing misses it
// too. The second listing reads both address families: when the first
// route of a one-family dump does not fit the kernel's first buffer, the
// dump ends with no route and no error, while a dump of both families
// fails then. The adds come from the last listing: a route gone by then, or
// replaced by one that is not redistributed, is not added.
func (w *RouteWatcher) syncOneTable(table uint32, r tableReg) error {
	held, since := map[int]struct{}{}, w.carrierSeq()
	present, err := w.listPresent(table, r, r.family, held)
	if err != nil {
		return err
	}
	latest := present
	if w.missingAny(table, r, present) {
		if latest, err = w.listPresent(table, r, unix.AF_UNSPEC, held); err != nil {
			return err
		}
		addPresent(present, latest)
	}
	w.noteListedHeld(table, r, held, since)
	gone, untracked := w.reconcileAddedLocked(table, r, present)
	if r.order != nil {
		// The order in which the prefixes lost their last route: a prefix
		// max_prefixes held back that went first does not take the place
		// another one frees.
		gone = inOrder(gone, r.order)
	}
	for _, p := range gone {
		w.sendRouteAs(table, r.gen, p, false, nil)
	}
	switch r.mode {
	case syncAddAll:
		for p, oifs := range latest {
			w.sendRouteAs(table, r.gen, p, true, mapKeys(oifs))
		}
	case syncAddMissing:
		for _, p := range untracked {
			if oifs, ok := latest[p]; ok {
				w.sendRouteAs(table, r.gen, p, true, mapKeys(oifs))
			}
		}
	case syncRecheck:
		w.redeliverRechecked(table, r, latest, present, gone)
	}
	return nil
}

// redeliverRechecked delivers each prefix of a recheck (r.order) again as
// the event that named it left it: as added when the last listing holds
// it, as removed when no listing does and this recheck did not remove it
// already (it was removed before). Every route event reached the
// sinks before the recheck existed, and the exporter asks a plugin for the
// SID of a claimed VRF again on each. A prefix only the first listing held
// stays as it is.
func (w *RouteWatcher) redeliverRechecked(table uint32, r tableReg, latest, present map[netip.Prefix]map[int]struct{}, gone []netip.Prefix) {
	removedNow := make(map[netip.Prefix]struct{}, len(gone))
	for _, p := range gone {
		removedNow[p] = struct{}{}
	}
	for _, p := range r.order {
		if oifs, ok := latest[p]; ok {
			w.sendRouteAs(table, r.gen, p, true, mapKeys(oifs))
			continue
		}
		_, removed := removedNow[p]
		if _, ok := present[p]; !ok && !removed {
			w.sendRouteAs(table, r.gen, p, false, nil)
		}
	}
}

// addPresent adds to dst the prefixes of src, and the links of src to those
// of dst. It leaves src as it is and shares none of its maps.
func addPresent(dst, src map[netip.Prefix]map[int]struct{}) {
	for p, oifs := range src {
		if dst[p] == nil {
			dst[p] = maps.Clone(oifs)
			continue
		}
		maps.Copy(dst[p], oifs)
	}
}

// listPresent lists the redistributed prefixes of one table and of r's
// family, each with the outgoing interface indices of its routes, from a
// dump of family dump. A route held back (heldBack) gives no prefix; its
// links are added to held.
func (w *RouteWatcher) listPresent(table uint32, r tableReg, dump int, held map[int]struct{}) (map[netip.Prefix]map[int]struct{}, error) {
	present := map[netip.Prefix]map[int]struct{}{}
	err := w.eachTableRoute(dump, table, func(route *netlink.Route) {
		p, ok := redistributed(r.protos, route)
		if !ok || !prefixMatchesFamily(p, r.family) {
			return
		}
		if links, state := w.heldBack(route); !w.keepsPrefix(table, p, state) {
			for _, l := range links {
				held[l] = struct{}{}
			}
			return
		}
		if present[p] == nil {
			present[p] = map[int]struct{}{}
		}
		for _, oif := range routeOifs(route) {
			present[p][oif] = struct{}{}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("table %d: %w", table, err)
	}
	return present, nil
}

// missingAny reports whether table, under the registration r, holds a
// prefix of r's family delivered as added that present lacks.
func (w *RouteWatcher) missingAny(table uint32, r tableReg, present map[netip.Prefix]map[int]struct{}) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.regGen[table] != r.gen {
		return false
	}
	for p := range w.added[table] {
		if _, ok := present[p]; !ok && prefixMatchesFamily(p, r.family) && inOnly(r.only, p) {
			return true
		}
	}
	return false
}

// inOrder returns the prefixes of set in the order of order, which holds
// them all.
func inOrder(set, order []netip.Prefix) []netip.Prefix {
	in := make(map[netip.Prefix]struct{}, len(set))
	for _, p := range set {
		in[p] = struct{}{}
	}
	out := make([]netip.Prefix, 0, len(set))
	for _, p := range order {
		if _, ok := in[p]; ok {
			out = append(out, p)
		}
	}
	return out
}

func inOnly(only map[netip.Prefix]struct{}, p netip.Prefix) bool {
	if only == nil {
		return true
	}
	_, ok := only[p]
	return ok
}

// reconcileAddedLocked returns the tracked prefixes of r's family (and of
// r.only, when set) in table missing from present, and the prefixes of
// present not tracked, and refreshes the stored oif sets of surviving
// prefixes.
func (w *RouteWatcher) reconcileAddedLocked(table uint32, r tableReg, present map[netip.Prefix]map[int]struct{}) (gone, untracked []netip.Prefix) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if cur, watched := w.regGen[table]; !watched || cur != r.gen {
		return nil, nil
	}
	for p := range w.added[table] {
		if !prefixMatchesFamily(p, r.family) {
			continue
		}
		if oifs, ok := present[p]; ok {
			w.added[table][p] = oifs
		} else if inOnly(r.only, p) {
			gone = append(gone, p)
		}
	}
	for p := range present {
		if _, ok := w.added[table][p]; !ok {
			untracked = append(untracked, p)
		}
	}
	return gone, untracked
}

func mapKeys(m map[int]struct{}) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func (w *RouteWatcher) handleRouteUpdate(u netlink.RouteUpdate) {
	table := uint32(u.Table)
	w.mu.RLock()
	protos, watched := w.watched[table]
	gen := w.regGen[table]
	w.mu.RUnlock()
	if !watched {
		return
	}
	switch u.Type {
	case unix.RTM_NEWROUTE:
		if !w.deliverRoute(table, gen, protos, &u.Route) && u.NlFlags&unix.NLM_F_REPLACE != 0 {
			w.noteReplaced(table, gen, protos, &u.Route)
		}
	case unix.RTM_DELROUTE:
		if prefix, ok := redistributed(protos, &u.Route); ok {
			w.noteRemoved(table, gen, protos, prefix, &u.Route)
		}
	}
}

// noteReplaced notes for recheckRemoved the prefix of a route that is not
// redistributed and replaced another route in place (NLM_F_REPLACE), when
// the prefix is delivered as added: the route it replaced may have been the
// one redistributed, of another protocol or type, and the kernel sends no
// RTM_DELROUTE for it.
func (w *RouteWatcher) noteReplaced(table uint32, gen uint64, protos map[int]struct{}, r *netlink.Route) {
	if r.Dst == nil {
		return
	}
	prefix, ok := fib.IPNetToPrefix(r.Dst)
	if !ok || !w.Holds(table, prefix) {
		return
	}
	w.noteRemoved(table, gen, protos, prefix, r)
}

// noteRemoved records prefix and the links of r, a removed route of it (or
// the route that replaced one, noteReplaced), for recheckRemoved, under the
// table's registration gen. The table may hold another route of the prefix.
// Prefixes noted under an earlier registration are dropped: their removals
// would be dropped as well.
func (w *RouteWatcher) noteRemoved(table uint32, gen uint64, protos map[int]struct{}, prefix netip.Prefix, r *netlink.Route) {
	family := unix.AF_INET6
	if prefix.Addr().Is4() {
		family = unix.AF_INET
	}
	if w.removed == nil {
		w.removed = make(map[uint32]*removedRoutes)
	}
	e := w.removed[table]
	if e == nil || e.reg.gen != gen {
		e = &removedRoutes{
			reg:      tableReg{protos: protos, gen: gen, family: family},
			prefixes: map[netip.Prefix]struct{}{},
			last:     map[netip.Prefix]int{},
			oifs:     map[int]struct{}{},
		}
		w.removed[table] = e
	}
	if e.reg.family != family {
		e.reg.family = unix.AF_UNSPEC
	}
	e.prefixes[prefix] = struct{}{}
	e.last[prefix] = len(e.seq)
	e.seq = append(e.seq, prefix)
	for _, oif := range routeOifs(r) {
		e.oifs[oif] = struct{}{}
	}
}

// deliverRoute applies the redistribute protocol allowlist of the table's
// registration gen to one added route and forwards it to every registered
// sink, recording its outgoing interface indices (removals go through
// noteRemoved and recheckRemoved instead). A route checked against a
// registration that was replaced meanwhile is dropped: the new one may not
// redistribute its protocol, and would then drop its removal. A route held
// back (heldBack) is not forwarded. It reports whether the route is
// forwarded.
func (w *RouteWatcher) deliverRoute(table uint32, gen uint64, protos map[int]struct{}, r *netlink.Route) bool {
	prefix, ok := redistributed(protos, r)
	if !ok {
		return false
	}
	if downLinks(r) != nil {
		since := w.carrierSeq()
		if links, state := w.heldBack(r); !w.keepsPrefix(table, prefix, state) {
			w.noteHeld(table, gen, links, since)
			return false
		}
	}
	w.sendRouteAs(table, gen, prefix, true, routeOifs(r))
	return true
}

// redistributed returns the prefix of a route the table's registration
// redistributes: one of a protocol of the allowlist protos, of a type that
// reaches a destination of its own (skippedRouteTypes), whose prefix is not
// IPv6 link-local or multicast (skippedPrefixes). It is the one check of every
// route the watcher adds, keeps or removes, so the underlay, the built-in
// VPN and EVPN RT5 and the claimed exports all leave out the same routes. Of
// the routes it passes, those whose next hops are all down are held back
// (heldBack): they neither add nor keep a prefix, and their removal is
// rechecked like any other.
func redistributed(protos map[int]struct{}, r *netlink.Route) (netip.Prefix, bool) {
	if _, allow := protos[int(r.Protocol)]; !allow {
		return netip.Prefix{}, false
	}
	if _, skip := skippedRouteTypes[r.Type]; skip {
		return netip.Prefix{}, false
	}
	// Both route decoders give a default route the destination 0.0.0.0/0 or
	// ::/0, so it is redistributed like any other prefix: a static default
	// in a VRF table is how a PE sends the other PEs of the VPN a default.
	// The unreachable default Vinbero adds to a VRF table is of protocol
	// boot, and the underlay leaves /0 out (export). Only a route built
	// without a destination has none.
	if r.Dst == nil {
		return netip.Prefix{}, false
	}
	// An IPv6 route within ::ffff:0:0/96 (IPv4-mapped) gets an IPv4 address
	// with its IPv6 length, which is no valid prefix: no family carries it.
	p, ok := fib.IPNetToPrefix(r.Dst)
	if !ok || !p.IsValid() || inSkippedPrefix(p) {
		return netip.Prefix{}, false
	}
	return p, true
}

// skippedRouteTypes are the route types that are never redistributed. The
// kernel adds them itself next to an address of a port in the table: the
// IPv4 broadcast address of the subnet (RTN_BROADCAST), the IPv6
// subnet-router anycast addresses of a forwarding host (RTN_ANYCAST) and
// ff00::/8 (RTN_MULTICAST), all of protocol kernel. None needs a route of
// its own: the first two lie within the route of their subnet, and a
// receiving Vinbero hands multicast to its kernel. A route of type local
// (the address itself) is redistributed: an IPv4 /32 on a loopback or VRF
// device has no other route. Blackhole, unreachable and prohibit routes are
// too, as the operator's way to advertise a prefix covered elsewhere or
// dropped here.
var skippedRouteTypes = map[int]struct{}{
	unix.RTN_BROADCAST: {},
	unix.RTN_ANYCAST:   {},
	unix.RTN_MULTICAST: {},
}

// skippedPrefixes are the IPv6 link-local range and the multicast ranges. A
// route whose prefix lies within one is never redistributed, whatever its
// type: the kernel adds fe80::/64 (unicast) and the local route of each
// port's link-local address. Such an address means nothing beyond its link,
// and a receiving Vinbero hands packets to these ranges to its kernel before
// the headend lookup, so their routes would only take up max_prefixes and
// headend entries. IPv4 169.254.0.0/16 is not among them: inside a VRF it is
// ordinary unicast (a static route to a metadata address, a /30 on a
// tunnel), which the headend encapsulates like any other prefix, and the
// kernel adds no route in it on its own; its broadcast routes stay out by
// their type.
var skippedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// inSkippedPrefix reports whether p lies within one of skippedPrefixes. A
// shorter prefix that covers one, such as the default route, does not.
func inSkippedPrefix(p netip.Prefix) bool {
	for _, s := range skippedPrefixes {
		if p.Bits() >= s.Bits() && s.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// send records the change in added and forwards it to every registered sink.
func (w *RouteWatcher) send(table uint32, prefix netip.Prefix, added bool) {
	w.sendAs(table, 0, prefix, added)
}

// sendAs is send for a change read under the table's registration gen (0:
// any). A change for a table that is not watched, or whose registration is
// not gen any more, is dropped.
func (w *RouteWatcher) sendAs(table uint32, gen uint64, prefix netip.Prefix, added bool) {
	w.sendRouteAs(table, gen, prefix, added, nil)
}

func (w *RouteWatcher) sendRouteAs(table uint32, gen uint64, prefix netip.Prefix, added bool, oifs []int) {
	// Copy the sink list so delivery runs without holding w.mu: a sink may
	// call back into the watcher (RegisterTable / Holds).
	w.mu.Lock()
	cur, watched := w.regGen[table]
	if !watched || (gen != 0 && cur != gen) {
		w.mu.Unlock()
		return
	}
	if added {
		if w.added[table] == nil {
			w.added[table] = map[netip.Prefix]map[int]struct{}{}
		}
		if w.added[table][prefix] == nil {
			w.added[table][prefix] = map[int]struct{}{}
		}
		if len(oifs) == 0 {
			w.added[table][prefix][0] = struct{}{}
		} else {
			for _, oif := range oifs {
				w.added[table][prefix][oif] = struct{}{}
			}
		}
	} else {
		delete(w.added[table], prefix)
	}
	sinks := make([]RouteSink, 0, len(w.sinks))
	for _, e := range w.sinks {
		sinks = append(sinks, e.sink)
	}
	w.mu.Unlock()
	for _, sink := range sinks {
		sink.OnRoute(table, prefix, added)
	}
}

// Holds reports whether prefix was delivered as added and not removed since.
// UnregisterTable forgets what a table held; RegisterTable alone does not,
// so a table registered again without it still holds what the earlier
// registration delivered. A change is recorded under the watcher's lock and
// handed to the sinks after it is released, so a sink can receive one whose
// registration was replaced on the way. A sink that replaces registrations with
// UnregisterTable and then RegisterTable, under a lock of its own, asks this
// under that lock: the change is current when Holds equals its added.
func (w *RouteWatcher) Holds(table uint32, prefix netip.Prefix) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	_, ok := w.added[table][prefix]
	return ok
}

// Stop ends the watch and waits for the drain goroutine to exit.
func (w *RouteWatcher) Stop() {
	select {
	case <-w.done:
	default:
		close(w.done)
	}
	w.wg.Wait()
	w.pendingMu.Lock()
	w.stopped = true
	if w.settleTimer != nil {
		w.settleTimer.Stop()
		w.settleTimer = nil
	}
	w.pendingMu.Unlock()
}

// SyncTable has a table registered after Start listed the way a resync
// lists it: its redistributed routes are delivered as adds, and a prefix
// delivered before whose route is gone as removed. The resync Start runs
// only covers the tables registered before it; a table registered later
// (e.g. a VRF bound at runtime over RPC) needs this to pick up the routes
// already present. It returns at once. The routine that follows the
// subscription lists the table, between two route events, under the
// registration current then: a table registered again meanwhile is listed
// with its new protocols, and nothing read under the earlier registration
// is delivered. A listing that fails is retried as a resync, after the
// resync's waits. Before Start the request waits for it. A table that is not
// registered is an error.
func (w *RouteWatcher) SyncTable(table uint32) error {
	w.mu.Lock()
	if _, watched := w.watched[table]; !watched {
		w.mu.Unlock()
		return fmt.Errorf("table %d is not registered", table)
	}
	if w.syncPending == nil {
		w.syncPending = make(map[uint32]struct{})
	}
	w.syncPending[table] = struct{}{}
	w.mu.Unlock()
	select {
	case w.syncKick <- struct{}{}:
	default:
	}
	return nil
}

// syncWaiting reports whether SyncTable asked for a listing that is not
// done yet of a table that is still registered, and forgets the requests
// for tables unregistered since, as syncRequested does.
func (w *RouteWatcher) syncWaiting() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for t := range w.syncPending {
		if _, ok := w.watched[t]; !ok {
			delete(w.syncPending, t)
		}
	}
	return len(w.syncPending) > 0
}

// syncRequested lists the tables SyncTable asked for that are still
// registered, and returns the errors of those whose listing failed.
func (w *RouteWatcher) syncRequested() error {
	w.mu.Lock()
	tables := make(map[uint32]tableReg, len(w.syncPending))
	for t := range w.syncPending {
		if protos, ok := w.watched[t]; ok {
			tables[t] = tableReg{protos: protos, gen: w.regGen[t], family: unix.AF_UNSPEC, mode: syncAddAll}
		}
	}
	w.syncPending = nil
	w.mu.Unlock()
	var errs []error
	for table, r := range tables {
		if err := w.syncOneTable(table, r); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// eachTableFamilyRoute hands each route of one table and address family to
// fn (dumpTableEach). Under NETLINK_GET_STRICT_CHK a single-family dump of a
// table with no routes in that family returns ENOENT; map that to no route
// so pruning the last route of a table succeeds.
func eachTableFamilyRoute(family int, table uint32, fn func(*netlink.Route)) error {
	err := dumpTableEach(family, table, true, fn)
	if family != unix.AF_UNSPEC && errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}
