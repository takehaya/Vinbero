package netlinkwatch

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// LocalPrefixMaps are the maps the watcher writes the local prefixes into.
// *bpf.MapOperations satisfies it.
type LocalPrefixMaps interface {
	// PutLocalPrefix writes one local prefix; at the capacity of its
	// family's map it fails with bpf.ErrLocalPrefixFull.
	PutLocalPrefix(vrfID uint32, prefix netip.Prefix) error
	// DeleteLocalPrefix removes one; a prefix not held is no error.
	DeleteLocalPrefix(vrfID uint32, prefix netip.Prefix) error
	LocalPrefixCapacity() int
}

// localPrefixRetry is how long the watcher waits before it writes or removes
// again what a map refused for another reason than its capacity.
const localPrefixRetry = 5 * time.Second

// linkRelistDelay is how long the watcher waits after a device was set
// down before it lists the device's routes. The kernel announces the new
// link state before it removes the device's IPv4 routes, and serves a route
// dump meanwhile: a listing at once could still see them.
const linkRelistDelay = 200 * time.Millisecond

// localPrefix is one local prefix of one VRF.
type localPrefix struct {
	vrf    uint32
	prefix netip.Prefix
}

// localRouteID tells apart the routes of one prefix: the kernel keeps a
// route per table, type, device, metric, TOS and preferred source.
type localRouteID struct {
	table    uint32
	typ      int
	oif      int
	priority int
	tos      int
	source   netip.Addr
	scope    netlink.Scope
	proto    netlink.RouteProtocol
}

// Several VRF devices can share one Linux routing table.
type tableMember struct{ table, vrf uint32 }

// heldRoute is one route the watcher holds.
type heldRoute struct {
	lp localPrefix
	id localRouteID
}

// family is the index of lp's family in the per-family state.
func (lp localPrefix) family() int {
	if lp.prefix.Addr().Is4() {
		return 0
	}
	return 1
}

type localQueued struct {
	update netlink.RouteUpdate
	// track and untrack change the tables followed, in queue order with
	// the route changes.
	track, untrack bool
	table, vrf     uint32
	// checkLink requests a device listing after a link or nexthop event.
	// addrGone is an IPv4 address deletion, linkGone a device deletion.
	checkLink, linkGone, addrGone int
	source                        netip.Addr
}

// Replace these indexes as a unit only after a successful resync.
type localRouteIndex struct {
	routes  map[localPrefix]map[localRouteID]struct{}
	byTable map[tableMember]map[heldRoute]struct{}
	// byLink holds, per device and table, the routes through the device.
	byLink map[int]map[uint32]map[heldRoute]struct{}
	// Only a link holding connected IPv4 routes needs a check when
	// an address disappears. In particular a device with only service
	// addresses (/32) needs no listing on each address change.
	connected4 map[int]int
	// Preferred IPv4 source -> output devices and their route counts.
	bySource map[netip.Addr]map[int]int
}

// LocalPrefixWatcher writes into local_prefix_v4_map and local_prefix_v6_map,
// per VRF, the destinations of the VRF's kernel routing tables the node
// serves itself: the connected prefixes (routes of the kernel protocol
// without a gateway) and the routes of type local, broadcast and anycast.
// The global VRF's tables are main and local. IPv6 link-local and multicast
// destinations are left out: the data plane hands them to the kernel
// already. It is the maps' only writer.
//
// A route change updates only the VRFs using its table. A
// table followed late (Track) is listed then, so routes added before are
// not missed; a table no longer followed (Untrack) is withdrawn. A device
// deleted or set down has its routes in the followed tables listed again,
// since the kernel removes its IPv4 routes without a notification; that
// costs the routes held through the device. After a subscription was lost,
// every followed table is listed again and the maps are brought to it.
//
// A prefix that does not fit (its family's map is at capacity) waits and
// goes by the headend entries meanwhile; the first one of each such episode
// is logged. It is written once a removal frees a place.
type LocalPrefixWatcher struct {
	observer atomic.Pointer[KernelObserver]
	maps     LocalPrefixMaps
	logger   *zap.Logger
	ns       netns.NsHandle
	sub      *netlinksub.State
	wake     chan struct{}

	mu     sync.Mutex
	queue  []localQueued
	missed bool

	// The rest is the run goroutine's (and Start's before it runs).
	tables map[uint32]map[uint32]struct{}
	localRouteIndex
	// pendingLinks collects devices due for a filtered listing.
	pendingLinks map[int]struct{}

	// written are the prefixes the maps hold. waiting are, per family, the
	// local prefixes refused for capacity, and full whether that family's
	// episode was logged. unwritten and undeleted are the writes and
	// removals refused for another reason, tried again after
	// localPrefixRetry.
	written   map[localPrefix]struct{}
	used      [2]int
	waiting   [2]map[localPrefix]struct{}
	full      [2]bool
	unwritten map[localPrefix]struct{}
	undeleted map[localPrefix]struct{}

	failed bool
	// listings counts the listings of every followed table (resync).
	listings atomic.Int64
	// resyncAfter is when a resync that failed is tried again; changes
	// meanwhile wait for it instead of each listing every table.
	resyncAfter time.Time
}

// StartLocalPrefixWatcher follows tables (kernel table -> VRF IDs) in the
// calling thread's network namespace. It lists them and writes their local
// prefixes into maps, which it expects empty, before it returns. A failed initial
// listing stops startup. stop ends the watcher and returns once it
// does not write the maps any more.
func StartLocalPrefixWatcher(ctx context.Context, logger *zap.Logger, maps LocalPrefixMaps, tables map[uint32][]uint32) (w *LocalPrefixWatcher, stop func(), err error) {
	ns, err := netns.Get()
	if err != nil {
		return nil, nil, fmt.Errorf("watch local prefixes: %w", err)
	}
	w = &LocalPrefixWatcher{
		maps:      maps,
		logger:    logger.Named("localprefix"),
		ns:        ns,
		wake:      make(chan struct{}, 1),
		tables:    make(map[uint32]map[uint32]struct{}, len(tables)),
		written:   make(map[localPrefix]struct{}),
		waiting:   [2]map[localPrefix]struct{}{{}, {}},
		unwritten: make(map[localPrefix]struct{}),
		undeleted: make(map[localPrefix]struct{}),
	}
	w.resetIndex()
	w.sub = netlinksub.New(w.logger, "local prefixes")
	for t, ids := range tables {
		for _, v := range ids {
			w.join(t, v)
		}
	}
	sock, err := w.subscribe()
	if err != nil {
		_ = ns.Close()
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop = func() {
		cancel()
		wg.Wait()
		_ = ns.Close()
	}
	wg.Go(func() { w.follow(ctx, sock) })
	// The changes that arrive while the tables are listed are queued and
	// applied after the listing.
	if err := w.resync(); err != nil {
		stop()
		return nil, nil, fmt.Errorf("list initial local prefixes: %w", err)
	}
	wg.Go(func() {
		if err := enterNetns(ns); err != nil {
			w.logger.Error("local prefixes: enter the network namespace", zap.Error(err))
			return
		}
		w.run(ctx)
	})
	return w, stop, nil
}

// KernelObserver receives the stream before the local-prefix filter.
type KernelObserver struct {
	Active      func() bool
	Route       func(netlink.RouteUpdate)
	Link        func(netlink.LinkAttrs, bool)
	Resync      func(bool)
	Prune       func(int)
	SourceLinks func(netip.Addr, func(int))
}

func (w *LocalPrefixWatcher) SetObserver(o *KernelObserver) { w.observer.Store(o) }

// Track follows table as the kernel table of vrfID, from now on. Its routes
// are listed then. Other VRFs sharing the table keep their prefixes.
func (w *LocalPrefixWatcher) Track(table, vrfID uint32) {
	w.enqueue(localQueued{track: true, table: table, vrf: vrfID})
}

// Untrack stops following table as the table of vrfID and withdraws its
// local prefixes. A table followed for another VRF by then stays.
func (w *LocalPrefixWatcher) Untrack(table, vrfID uint32) {
	w.enqueue(localQueued{untrack: true, table: table, vrf: vrfID})
}

func (w *LocalPrefixWatcher) enqueue(q localQueued) {
	w.mu.Lock()
	w.queue = append(w.queue, q)
	w.mu.Unlock()
	w.kick()
}

func (w *LocalPrefixWatcher) kick() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Subscribe to routes and links on one socket. Separate readers can deliver
// a route after its device was deleted, with no later DELROUTE to undo it.
func (w *LocalPrefixWatcher) subscribe() (*nl.NetlinkSocket, error) {
	s, err := nl.Subscribe(unix.NETLINK_ROUTE,
		unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_LINK,
		unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_NEXTHOP)
	if err != nil {
		return nil, fmt.Errorf("subscribe to local prefixes: %w", err)
	}
	if err := netlinksub.SetReceiveBuffer(s, 1<<20); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (w *LocalPrefixWatcher) follow(ctx context.Context, s *nl.NetlinkSocket) {
	for {
		stop := context.AfterFunc(ctx, s.Close)
		err := w.receive(ctx, s)
		if stop() {
			s.Close()
		}
		if ctx.Err() != nil {
			return
		}
		w.sub.OnError(err)
		if !w.sub.Again(ctx.Done(), func() (err error) {
			if err = enterNetns(w.ns); err != nil {
				return err
			}
			s, err = w.subscribe()
			return err
		}) {
			return
		}
		if o := w.observer.Load(); o != nil && o.Active() {
			o.Resync(true)
		}
		w.mu.Lock()
		w.missed = true
		w.mu.Unlock()
		w.kick()
	}
}

func (w *LocalPrefixWatcher) receive(ctx context.Context, s *nl.NetlinkSocket) error {
	for ctx.Err() == nil {
		msgs, from, err := s.Receive()
		if err != nil {
			return err
		}
		if from.Pid != nl.PidKernel {
			continue
		}
		for _, m := range msgs {
			if err := w.record(m.Header.Type, m.Header.Flags, m.Data); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (w *LocalPrefixWatcher) record(typ, flags uint16, data []byte) error {
	switch typ {
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		r, ok, err := netlinksub.DecodeRoute(data)
		if !ok || err != nil {
			return err
		}
		u := netlink.RouteUpdate{Type: typ, NlFlags: flags, Route: r}
		if o := w.observer.Load(); o != nil && o.Active() {
			o.Route(u)
		}
		// A replace removes the old route without a separate notification.
		if _, ok := localRoutePrefix(&r); ok || replaces(u) {
			w.enqueue(localQueued{update: u})
		}
	case unix.RTM_DELADDR:
		return w.deletedAddress(data)
	case unix.RTM_DELNEXTHOP:
		return w.deletedNexthop(data)
	case unix.RTM_NEWLINK, unix.RTM_DELLINK:
		if len(data) < unix.SizeofIfInfomsg {
			return fmt.Errorf("short link notification (%d bytes)", len(data))
		}
		link := nl.DeserializeIfInfomsg(data)
		if link.Family == unix.AF_BRIDGE {
			return nil // a port leaving its bridge, not a device deletion
		}
		if o := w.observer.Load(); o != nil && o.Active() {
			if l, err := netlink.LinkDeserialize(nil, data); err == nil {
				o.Link(*l.Attrs(), typ == unix.RTM_DELLINK)
			} else {
				o.Resync(true)
			}
		}
		if typ == unix.RTM_DELLINK {
			w.enqueue(localQueued{linkGone: int(link.Index)})
		} else if link.Flags&unix.IFF_UP == 0 || link.Flags&unix.IFF_RUNNING == 0 {
			w.enqueue(localQueued{checkLink: int(link.Index)})
		}
	}
	return nil
}

// The address may be a preferred source on a different device.
func (w *LocalPrefixWatcher) deletedAddress(data []byte) error {
	if len(data) < unix.SizeofIfAddrmsg {
		return errors.New("short address notification")
	}
	a := nl.DeserializeIfAddrmsg(data)
	attrs, err := nl.ParseRouteAttr(data[a.Len():])
	if err != nil {
		return err
	}
	event := localQueued{addrGone: int(a.Index)}
	for _, attr := range attrs {
		if attr.Attr.Type == unix.IFA_LOCAL {
			event.source, err = addrOf(attr.Value)
			if err != nil {
				return err
			}
			break
		}
	}
	w.enqueue(event)
	return nil
}

// Linux can silently remove the IPv4 routes through this nexthop.
// A direct nexthop's NHA_OIF names the device to check.
func (w *LocalPrefixWatcher) deletedNexthop(data []byte) error {
	if len(data) < unix.SizeofNhmsg {
		return errors.New("short nexthop notification")
	}
	attrs, err := nl.ParseRouteAttr(data[unix.SizeofNhmsg:])
	if err != nil {
		return err
	}
	for _, a := range attrs {
		if a.Attr.Type == unix.NHA_OIF {
			index, err := uint32Of(a.Value)
			if err != nil {
				return err
			}
			w.enqueue(localQueued{checkLink: index})
		}
	}
	return nil
}

// run applies the queued changes until ctx ends.
func (w *LocalPrefixWatcher) run(ctx context.Context) {
	var again, relist <-chan time.Time
	var due map[int]struct{}
	if w.failed {
		again = time.After(localPrefixRetry)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case <-again:
			again = nil
			w.retry()
		case <-relist:
			relist = nil
			for index := range due {
				w.relistLink(index)
			}
			due = nil
		}
		w.mu.Lock()
		q, missed := w.queue, w.missed
		w.queue, w.missed = nil, false
		w.mu.Unlock()
		w.apply(q, missed)
		if w.failed && again == nil {
			again = time.After(localPrefixRetry)
		}
		if len(w.pendingLinks) > 0 && relist == nil {
			// Events arriving after this point get a full delay of their own.
			due, w.pendingLinks = w.pendingLinks, nil
			relist = time.After(linkRelistDelay)
		}
	}
}

func (w *LocalPrefixWatcher) scheduleLink(index int) {
	if o := w.observer.Load(); len(w.byLink[index]) == 0 && (o == nil || !o.Active()) {
		return
	}
	if w.pendingLinks == nil {
		w.pendingLinks = make(map[int]struct{})
	}
	w.pendingLinks[index] = struct{}{}
}

// apply applies q in order; after a missed subscription it lists every
// table again instead.
func (w *LocalPrefixWatcher) apply(q []localQueued, missed bool) {
	for _, item := range q {
		switch {
		case item.track:
			w.track(item.table, item.vrf)
		case item.untrack:
			w.untrack(item.table, item.vrf)
		case missed:
		case item.linkGone != 0:
			delete(w.pendingLinks, item.linkGone)
			w.dropLink(item.linkGone)
		case item.checkLink != 0:
			w.scheduleLink(item.checkLink)
		case item.addrGone != 0:
			if o := w.observer.Load(); o != nil && o.Active() && o.SourceLinks != nil && item.source.IsValid() {
				o.SourceLinks(item.source, w.scheduleLink)
			}
			for index := range w.bySource[item.source] {
				w.scheduleLink(index)
			}
			if o := w.observer.Load(); w.connected4[item.addrGone] > 0 || o != nil && o.Active() {
				w.scheduleLink(item.addrGone)
			}
		default:
			w.change(item.update)
		}
	}
	if !missed {
		return
	}
	if time.Now().Before(w.resyncAfter) {
		// A resync failed a moment ago: the retry runs it, with a timer of
		// its own whatever else wakes the watcher.
		w.mu.Lock()
		w.missed = true
		w.mu.Unlock()
		w.failed = true
		return
	}
	if err := w.resync(); err != nil {
		w.logger.Warn("local prefix tables not all listed after the route subscription was lost; retrying", zap.Error(err))
		w.failed = true
		w.resyncAfter = time.Now().Add(localPrefixRetry)
	}
}

func (w *LocalPrefixWatcher) join(table, vrfID uint32) bool {
	if w.tables[table] == nil {
		w.tables[table] = make(map[uint32]struct{})
	}
	if _, ok := w.tables[table][vrfID]; ok {
		return false
	}
	w.tables[table][vrfID] = struct{}{}
	return true
}

func (w *LocalPrefixWatcher) track(table, vrfID uint32) {
	if !w.join(table, vrfID) {
		return
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := listTable(family, table)
		if err != nil {
			// A missed route is found by the resync the retry runs.
			w.logger.Warn("list a VRF table for its local prefixes", zap.Uint32("table", table), zap.Error(err))
			w.mu.Lock()
			w.missed = true
			w.mu.Unlock()
			w.kick()
			continue
		}
		for i := range routes {
			w.add(vrfID, &routes[i])
		}
	}
}

func (w *LocalPrefixWatcher) untrack(table, vrfID uint32) {
	delete(w.tables[table], vrfID)
	if len(w.tables[table]) == 0 {
		delete(w.tables, table)
	}
	for h := range w.byTable[tableMember{table, vrfID}] {
		w.drop(h.lp, h.id)
	}
}

// listTable lists one family of a table, again when the kernel interrupted
// the dump (the table changed under it), a few times.
func listTable(family int, table uint32) ([]netlink.Route, error) {
	for attempt := 1; ; attempt++ {
		routes, err := dumpTableRoutes(family, table)
		if errors.Is(err, unix.ENOENT) || family == unix.AF_INET6 && (errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EAFNOSUPPORT)) {
			return nil, nil // a VRF table may not yet exist for this family
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) || attempt == 3 {
			return routes, err
		}
	}
}

// relistLink lists the routes through ifindex in each followed table that
// holds one, and drops the held ones the kernel no longer has. A device
// deleted meanwhile, or a table gone with its VRF device, has none left.
func (w *LocalPrefixWatcher) relistLink(ifindex int) {
	if o := w.observer.Load(); o != nil && o.Active() && o.Prune != nil {
		o.Prune(ifindex)
	}
	for table := range w.byLink[ifindex] {
		present := make(map[heldRoute]struct{})
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			routes, err := listLinkRoutes(family, table, ifindex)
			if errors.Is(err, unix.ENODEV) {
				w.dropLink(ifindex)
				return
			}
			if errors.Is(err, unix.ENOENT) || family == unix.AF_INET6 && (errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EAFNOSUPPORT)) {
				continue // no such table (any more): nothing is present
			}
			if err != nil {
				w.logger.Warn("list the routes of a device for its local prefixes", zap.Int("ifindex", ifindex), zap.Uint32("table", table), zap.Error(err))
				w.mu.Lock()
				w.missed = true
				w.mu.Unlock()
				w.kick()
				return
			}
			for i := range routes {
				for vrfID := range w.tables[table] {
					if lp, id, ok := localKey(vrfID, &routes[i]); ok && id.oif == ifindex {
						present[heldRoute{lp, id}] = struct{}{}
						w.add(vrfID, &routes[i])
					}
				}
			}
		}
		w.dropThrough(ifindex, table, present)
	}
}

// dropLink drops every held route through ifindex: the device is gone, and
// so are its routes.
func (w *LocalPrefixWatcher) dropLink(ifindex int) {
	for table := range w.byLink[ifindex] {
		w.dropThrough(ifindex, table, nil)
	}
}

// dropThrough drops the held routes of table through ifindex that are not
// in keep. It walks only the routes held through that device in that table.
func (w *LocalPrefixWatcher) dropThrough(ifindex int, table uint32, keep map[heldRoute]struct{}) {
	for h := range w.byLink[ifindex][table] {
		if _, ok := keep[h]; !ok {
			w.drop(h.lp, h.id)
		}
	}
}

// Prime the socket as for a whole-table listing. A large first route
// could otherwise make the kernel return an empty successful dump.
func listLinkRoutes(family int, table uint32, ifindex int) ([]netlink.Route, error) {
	var routes []netlink.Route
	err := dumpTableOnLinkEach(family, table, ifindex, true, func(r *netlink.Route) { routes = append(routes, *r) })
	return routes, err
}

// change applies one route change of a followed table.
func (w *LocalPrefixWatcher) change(u netlink.RouteUpdate) {
	for vrfID := range w.tables[uint32(u.Table)] {
		switch u.Type {
		case unix.RTM_NEWROUTE:
			if replaces(u) {
				w.replace(vrfID, &u.Route)
				continue
			}
			w.add(vrfID, &u.Route)
		case unix.RTM_DELROUTE:
			w.remove(vrfID, &u.Route)
		}
	}
}

// replaces reports a route added in place of another (NLM_F_REPLACE). A
// route vinberod installs for BGP (its protocol and metric) replaces only
// another of those, never a connected one: those are left out, so that a
// busy BGP feed does not pass through the watcher.
func replaces(u netlink.RouteUpdate) bool {
	if u.Type != unix.RTM_NEWROUTE || u.NlFlags&unix.NLM_F_REPLACE == 0 || u.Dst == nil {
		return false
	}
	return u.Protocol != unix.RTPROT_BGP || u.Priority != fib.RouteMetric
}

// Linux replaces one of the routes at this metric and TOS, without
// identifying the old route. It may have been a gateway route before a
// connected alias. Keep every candidate until a listing filtered by its
// output device confirms what disappeared. Ordinary updates and replaces
// that overlap no local entry need no listing.
func (w *LocalPrefixWatcher) replace(vrfID uint32, r *netlink.Route) {
	p, ok := fib.IPNetToPrefix(r.Dst)
	if !ok || !p.IsValid() {
		return
	}
	lp := localPrefix{vrf: vrfID, prefix: p.Masked()}
	_, newID, local := localKey(vrfID, r)
	for id := range w.routes[lp] {
		if id.table == uint32(r.Table) && id.tos == r.Tos && id.priority == r.Priority && (!local || id != newID) {
			w.scheduleLink(id.oif)
		}
	}
	w.add(vrfID, r)
}

func localKey(vrfID uint32, r *netlink.Route) (localPrefix, localRouteID, bool) {
	p, ok := localRoutePrefix(r)
	if !ok {
		return localPrefix{}, localRouteID{}, false
	}
	table := uint32(r.Table)
	id := localRouteID{table: table, typ: r.Type, oif: r.LinkIndex, priority: r.Priority, tos: r.Tos, scope: r.Scope, proto: r.Protocol}
	if p.Addr().Is4() && r.Type == unix.RTN_UNICAST {
		if src, ok := netip.AddrFromSlice(r.Src); ok {
			id.source = src.Unmap()
		}
	}
	return localPrefix{vrf: vrfID, prefix: p}, id, true
}

func (w *LocalPrefixWatcher) add(vrfID uint32, r *netlink.Route) {
	if lp, id, ok := localKey(vrfID, r); ok && w.index(lp, id) {
		w.put(lp)
	}
}

// index records one route of lp. It reports whether it is the first.
func (w *LocalPrefixWatcher) index(lp localPrefix, id localRouteID) bool {
	ids := w.routes[lp]
	if ids == nil {
		ids = make(map[localRouteID]struct{})
		w.routes[lp] = ids
	}
	if _, dup := ids[id]; dup {
		return false
	}
	ids[id] = struct{}{}
	if lp.prefix.Addr().Is4() && id.typ == unix.RTN_UNICAST {
		w.connected4[id.oif]++
		if id.source.IsValid() {
			if w.bySource[id.source] == nil {
				w.bySource[id.source] = make(map[int]int)
			}
			w.bySource[id.source][id.oif]++
		}
	}
	h := heldRoute{lp, id}
	if w.byTable[tableMember{id.table, lp.vrf}] == nil {
		w.byTable[tableMember{id.table, lp.vrf}] = make(map[heldRoute]struct{})
	}
	w.byTable[tableMember{id.table, lp.vrf}][h] = struct{}{}
	tables := w.byLink[id.oif]
	if tables == nil {
		tables = make(map[uint32]map[heldRoute]struct{})
		w.byLink[id.oif] = tables
	}
	if tables[id.table] == nil {
		tables[id.table] = make(map[heldRoute]struct{})
	}
	tables[id.table][h] = struct{}{}
	return len(ids) == 1
}

func (w *LocalPrefixWatcher) remove(vrfID uint32, r *netlink.Route) {
	lp, id, ok := localKey(vrfID, r)
	if !ok {
		return
	}
	if _, held := w.routes[lp][id]; held {
		w.drop(lp, id)
	}
}

// drop forgets one held route, and withdraws lp with its last route.
func (w *LocalPrefixWatcher) drop(lp localPrefix, id localRouteID) {
	if w.forget(lp, id) {
		w.del(lp)
	}
}

// forget forgets one held route. It reports whether it was lp's last.
func (w *LocalPrefixWatcher) forget(lp localPrefix, id localRouteID) bool {
	ids := w.routes[lp]
	delete(ids, id)
	if lp.prefix.Addr().Is4() && id.typ == unix.RTN_UNICAST {
		if devices := w.bySource[id.source]; devices != nil {
			devices[id.oif]--
			if devices[id.oif] == 0 {
				delete(devices, id.oif)
			}
			if len(devices) == 0 {
				delete(w.bySource, id.source)
			}
		}
		w.connected4[id.oif]--
		if w.connected4[id.oif] == 0 {
			delete(w.connected4, id.oif)
		}
	}
	h := heldRoute{lp, id}
	if delete(w.byTable[tableMember{id.table, lp.vrf}], h); len(w.byTable[tableMember{id.table, lp.vrf}]) == 0 {
		delete(w.byTable, tableMember{id.table, lp.vrf})
	}
	if tables := w.byLink[id.oif]; tables != nil {
		if delete(tables[id.table], h); len(tables[id.table]) == 0 {
			delete(tables, id.table)
		}
		if len(tables) == 0 {
			delete(w.byLink, id.oif)
		}
	}
	if len(ids) == 0 {
		delete(w.routes, lp)
		return true
	}
	return false
}

func (w *LocalPrefixWatcher) resetIndex() {
	w.routes = make(map[localPrefix]map[localRouteID]struct{})
	w.byTable = make(map[tableMember]map[heldRoute]struct{})
	w.byLink = make(map[int]map[uint32]map[heldRoute]struct{})
	w.connected4 = make(map[int]int)
	w.bySource = make(map[netip.Addr]map[int]int)
}

// put writes lp. One that does not fit waits for a place.
func (w *LocalPrefixWatcher) put(lp localPrefix) {
	delete(w.undeleted, lp)
	if _, ok := w.written[lp]; ok {
		return
	}
	fam := lp.family()
	// Do not mark covering routes for a prefix that has to wait.
	err := bpf.ErrLocalPrefixFull
	if w.used[fam] < w.maps.LocalPrefixCapacity() {
		err = w.maps.PutLocalPrefix(lp.vrf, lp.prefix)
	}
	switch {
	case err == nil:
		w.written[lp] = struct{}{}
		w.used[fam]++
		delete(w.unwritten, lp)
		delete(w.waiting[fam], lp)
	case errors.Is(err, bpf.ErrLocalPrefixFull):
		delete(w.unwritten, lp)
		w.waiting[fam][lp] = struct{}{}
		if !w.full[fam] {
			w.full[fam] = true
			w.logger.Warn("local prefix map full: this prefix and the next ones that do not fit go by the headend entries until a place is free; raise settings.entries.local_prefix.capacity",
				zap.Uint32("vrf_id", lp.vrf), zap.Stringer("prefix", lp.prefix), zap.Int("capacity", w.maps.LocalPrefixCapacity()))
		}
	default:
		// Warned once until it is written: the mark of a covering headend
		// entry in a full trie is refused until the trie has room
		// (bpf.MapOperations.PutLocalPrefix), each retry included.
		delete(w.waiting[fam], lp)
		_, again := w.unwritten[lp]
		w.unwritten[lp] = struct{}{}
		w.failed = true
		if !again {
			w.logger.Warn("local prefix not written; retrying",
				zap.Uint32("vrf_id", lp.vrf), zap.Stringer("prefix", lp.prefix), zap.Error(err))
		}
	}
}

// del removes lp, and writes in its place a prefix of its family that
// waits for one.
func (w *LocalPrefixWatcher) del(lp localPrefix) {
	fam := lp.family()
	delete(w.unwritten, lp)
	if _, ok := w.waiting[fam][lp]; ok {
		delete(w.waiting[fam], lp)
		w.endEpisode(fam)
		return
	}
	if _, ok := w.written[lp]; !ok {
		return
	}
	if err := w.maps.DeleteLocalPrefix(lp.vrf, lp.prefix); err != nil {
		w.undeleted[lp] = struct{}{}
		w.failed = true
		w.logger.Warn("local prefix not removed; retrying",
			zap.Uint32("vrf_id", lp.vrf), zap.Stringer("prefix", lp.prefix), zap.Error(err))
		return
	}
	delete(w.written, lp)
	w.used[fam]--
	delete(w.undeleted, lp)
	for next := range w.waiting[fam] {
		w.put(next)
		break
	}
	w.endEpisode(fam)
}

// endEpisode logs the end of fam's full episode once no prefix waits.
func (w *LocalPrefixWatcher) endEpisode(fam int) {
	if w.full[fam] && len(w.waiting[fam]) == 0 {
		w.full[fam] = false
		w.logger.Info("every local prefix fits in its map again", zap.String("family", [2]string{"ipv4", "ipv6"}[fam]))
	}
}

// retry writes and removes again what a map refused for another reason
// than its capacity. It costs only those prefixes.
func (w *LocalPrefixWatcher) retry() {
	w.failed = false
	for lp := range w.undeleted {
		if len(w.routes[lp]) > 0 {
			delete(w.undeleted, lp) // local again: the map holds it
			continue
		}
		w.del(lp)
	}
	for lp := range w.unwritten {
		if len(w.routes[lp]) == 0 {
			delete(w.unwritten, lp)
			continue
		}
		w.put(lp)
	}
	// A waiter promoted on deletion can fail transiently and then go
	// away before this retry. Fill any such holes with remaining waiters.
	for fam, waiting := range w.waiting {
		for lp := range waiting {
			if w.used[fam] >= w.maps.LocalPrefixCapacity() {
				break
			}
			w.put(lp)
			if _, ok := w.written[lp]; !ok {
				break
			}
		}
		w.endEpisode(fam)
	}
}

// resync lists every followed table and brings the maps to it. It fails
// only when a table could not be listed; a write the maps refuse is tried
// again (put, del).
func (w *LocalPrefixWatcher) resync() error {
	w.listings.Add(1)
	oldIndex := w.localRouteIndex
	w.resetIndex()
	var errs []error
	for table := range w.tables {
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			list, err := listTable(family, table)
			if err != nil {
				errs = append(errs, fmt.Errorf("list table %d: %w", table, err))
				continue
			}
			for i := range list {
				for vrfID := range w.tables[table] {
					if lp, id, ok := localKey(vrfID, &list[i]); ok {
						w.index(lp, id)
					}
				}
			}
		}
	}
	if len(errs) > 0 {
		// A table that could not be listed would read as having lost
		// every local prefix. Keep the index too so Untrack can still
		// remove the prefixes of a VRF deleted before the next listing.
		w.localRouteIndex = oldIndex
		w.mu.Lock()
		w.missed = true
		w.mu.Unlock()
		return errors.Join(errs...)
	}
	// Remove obsolete waiters before a deletion can promote one.
	for _, set := range []map[localPrefix]struct{}{w.waiting[0], w.waiting[1], w.unwritten, w.written} {
		for lp := range set {
			if len(w.routes[lp]) == 0 {
				w.del(lp)
			}
		}
	}
	for lp := range w.routes {
		if _, waits := w.waiting[lp.family()][lp]; !waits {
			w.put(lp)
		}
	}
	return nil
}

// localRoutePrefix is the destination of r if the node serves it itself:
// a route of type local, broadcast or anycast, or a connected one (of the
// kernel protocol, without a gateway). Default routes, IPv6 link-local and
// multicast destinations are not.
func localRoutePrefix(r *netlink.Route) (netip.Prefix, bool) {
	if r.Dst == nil {
		return netip.Prefix{}, false
	}
	switch r.Type {
	case unix.RTN_LOCAL, unix.RTN_BROADCAST, unix.RTN_ANYCAST:
	case unix.RTN_UNICAST:
		// An explicit multipath route or an opaque nexthop without an
		// output device does not identify a directly connected subnet.
		if r.Protocol != unix.RTPROT_KERNEL || r.LinkIndex <= 0 || len(r.MultiPath) != 0 || !onLink(r) {
			return netip.Prefix{}, false
		}
	default:
		return netip.Prefix{}, false
	}
	p, ok := fib.IPNetToPrefix(r.Dst)
	// An IPv4-mapped IPv6 destination unmaps to an invalid prefix.
	if !ok || !p.IsValid() || p.Bits() == 0 {
		return netip.Prefix{}, false
	}
	a := p.Addr()
	// IPv6 link-local is the data plane's already; IPv4 link-local
	// (169.254.0.0/16) is not, and an own address there is kept.
	if a.IsMulticast() || (a.Is6() && a.IsLinkLocalUnicast()) || (a.Is4() && a == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}
