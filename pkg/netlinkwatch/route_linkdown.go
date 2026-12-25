package netlinkwatch

import (
	"maps"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A link that loses carrier keeps its routes: the kernel marks their next
// hops through it RTNH_F_LINKDOWN (and RTNH_F_DEAD as well when
// ignore_routes_with_linkdown is set, or when the link is set down) and
// sends no route event, and clears the marks, again without an event, when
// carrier comes back. The packets the kernel sends through such a next hop
// are lost, so a route whose every next hop is marked is held back: it does
// not make its prefix advertised, as if the table did not hold it
// (heldBack). A link event without carrier already has the tables with routes
// through the link read again (onLinkUpdate); the held routes found there
// are noted per link and table in held, and carrier coming back on the link
// has those tables read again with their adds (kickCarrierUp). A listing
// under way then reads its table again when it held a route through the
// link (carrierBackSince). A listing that only removes and finds a noted
// route no longer marked has its table read again with its adds, so carrier
// that came back unnoticed is caught then as well.
//
// A link that comes back within a settle delay costs no update: a route
// through a link that lost carrier less than w.settleDelay ago is not held
// back yet (carrierLost), so only the second prune of the event, one to two
// settle delays later, withdraws it. A route found marked through a link
// whose last event said it has carrier starts that wait itself, with a prune
// of its own a settle delay later: the event of the loss has not been
// handled yet, or the marks were read before the kernel cleared them. Each
// longer loss of carrier costs one withdrawal and one advertisement of each
// prefix whose routes all go through the link.

// nexthopDown are the flags of a next hop the kernel does not forward on.
const nexthopDown = unix.RTNH_F_LINKDOWN | unix.RTNH_F_DEAD

// downLinks returns the links of r when every next hop of r is down
// (nexthopDown), and nil otherwise. A route of one next hop has its flags
// in the route header, a multipath route those of each next hop. A route
// without a next hop of its own (blackhole, unreachable, prohibit, local,
// or one that uses a nexthop object, whose route messages carry no next hop
// while net.ipv4.nexthop_compat_mode is 0) is never down: the kernel
// marks no local route, and deletes the nexthop objects of a link that
// loses carrier with the routes that use them, or takes them out of their
// groups, whose routes keep the other members.
func downLinks(r *netlink.Route) []int {
	if len(r.MultiPath) == 0 {
		if r.Flags&nexthopDown == 0 {
			return nil
		}
		return []int{r.LinkIndex}
	}
	for _, nh := range r.MultiPath {
		if nh == nil || nh.Flags&nexthopDown == 0 {
			return nil
		}
	}
	links := make([]int, 0, len(r.MultiPath))
	for _, nh := range r.MultiPath {
		links = append(links, nh.LinkIndex)
	}
	return links
}

// holdState is what a route whose next hops are all down does to its
// prefix (heldBack).
type holdState int

const (
	// holdNone: a next hop is not down; the route is like any other.
	holdNone holdState = iota
	// holdWaiting: a link of the route lost carrier less than a settle
	// delay ago; the route keeps its prefix if it is advertised, and adds
	// none.
	holdWaiting
	// holdHeld: the route neither adds nor keeps its prefix.
	holdHeld
)

// heldBack returns the links of r and what r does to its prefix: holdNone
// when a next hop of r is not down, holdWaiting while one of its links lost
// carrier less than a settle delay ago, and holdHeld otherwise. A link with
// no event of a loss of carrier is taken to lose it when its marks are
// first seen (marksSeen), and has its tables pruned, and those with a route
// held back through it read with their adds, a settle delay later: the
// event has not been handled yet, the marks were read before the kernel
// cleared them, or the link lost carrier before the watcher started.
func (w *RouteWatcher) heldBack(r *netlink.Route) ([]int, holdState) {
	links := downLinks(r)
	if links == nil {
		w.noteLive(r)
		return nil, holdNone
	}
	var fresh []int
	state := holdHeld
	fam := routeFamily(r)
	w.pendingMu.Lock()
	for _, l := range links {
		lost, ok := w.carrierLost[l]
		if !ok {
			lost, ok = w.marksSeen[linkFamily{l, fam}]
		}
		if !ok && w.settleDelay > 0 {
			if w.marksSeen == nil {
				w.marksSeen = make(map[linkFamily]time.Time)
			}
			lost = time.Now()
			w.marksSeen[linkFamily{l, fam}] = lost
			w.marksSeenN.Store(int64(len(w.marksSeen)))
			fresh = append(fresh, l)
		}
		if time.Since(lost) < w.settleDelay {
			state = holdWaiting
		}
	}
	w.pendingMu.Unlock()
	for _, l := range fresh {
		w.pruneLater(l)
		time.AfterFunc(w.settleDelay, func() { w.kickHeldThrough(l) })
	}
	return links, state
}

// keepsPrefix reports whether a route in state keeps prefix of table:
// one waiting does while prefix is advertised.
func (w *RouteWatcher) keepsPrefix(table uint32, prefix netip.Prefix, state holdState) bool {
	switch state {
	case holdNone:
		return true
	case holdWaiting:
		w.mu.RLock()
		defer w.mu.RUnlock()
		_, ok := w.added[table][prefix]
		return ok
	default:
		return false
	}
}

// noteHeld records under the table's registration gen that table holds a
// route held back through each of links, so carrier coming back on one of
// them has the table read again; carrier that came back on one after the
// count since was taken, before heldBack, has it read at once.
func (w *RouteWatcher) noteHeld(table uint32, gen uint64, links []int, since uint64) {
	w.mu.Lock()
	if w.regGen[table] != gen {
		w.mu.Unlock()
		return
	}
	set := make(map[int]struct{}, len(links))
	for _, l := range links {
		w.held.add(l, table)
		set[l] = struct{}{}
	}
	w.mu.Unlock()
	if w.carrierBackSince(set, since) {
		w.kickAddBack(map[uint32]struct{}{table: {}})
	}
}

// noteListedHeld records the links of the routes a listing of table under r
// held back (held). A listing of both families read every route of the
// table. A noted link of table it found no held route through is kept while
// the link is still without carrier: its route may be gone, or skipped by a
// dump of a table that changes, and carrier coming back reads the table
// once more either way. Another such link is forgotten by a listing that
// adds; one that does not (a prune or a recheck) has the table read again
// with its adds instead, since carrier came back on the link without the
// watcher seeing it. Carrier coming back on a link of held
// after the listing took since has the table read again too. The walk
// covers only the links noted for table.
func (w *RouteWatcher) noteListedHeld(table uint32, r tableReg, held map[int]struct{}, since uint64) {
	adds := r.mode == syncAddMissing || r.mode == syncAddAll
	readAgain := false
	var down map[int]struct{}
	if r.family == unix.AF_UNSPEC {
		down = w.linksWithoutCarrier()
	}
	w.mu.Lock()
	if w.regGen[table] != r.gen {
		w.mu.Unlock()
		return
	}
	if r.family == unix.AF_UNSPEC {
		for l := range w.held.byTable[table] {
			if _, ok := held[l]; ok {
				continue
			}
			if _, isDown := down[l]; isDown {
				continue
			}
			if !adds {
				readAgain = true
				continue
			}
			w.held.remove(l, table)
		}
	}
	for l := range held {
		w.held.add(l, table)
	}
	w.mu.Unlock()
	if readAgain || w.carrierBackSince(held, since) {
		w.kickAddBack(map[uint32]struct{}{table: {}})
	}
}

// linksWithoutCarrier returns the links whose last event said they lost
// carrier (carrierLost) and those whose routes were last seen marked
// (marksSeen).
func (w *RouteWatcher) linksWithoutCarrier() map[int]struct{} {
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	down := make(map[int]struct{}, len(w.carrierLost)+len(w.marksSeen))
	for l := range w.carrierLost {
		down[l] = struct{}{}
	}
	for k := range w.marksSeen {
		down[k.link] = struct{}{}
	}
	return down
}

// noteLive forgets the marks seen (marksSeen) in r's family on the links
// of the next hops of r that are not down: those links have carrier for
// that family. Only a unicast route of a scope wider than host counts: the
// kernel never marks a local route nor an IPv4 route of scope host, and
// IPv6 marks the routes of a link that is not oper up (dormant) while IPv4
// does not. It takes the lock only while marks are noted.
func (w *RouteWatcher) noteLive(r *netlink.Route) {
	if w.marksSeenN.Load() == 0 || r.Type != unix.RTN_UNICAST || r.Scope >= netlink.SCOPE_HOST {
		return
	}
	live := make([]int, 0, 1+len(r.MultiPath))
	if len(r.MultiPath) == 0 && r.Flags&nexthopDown == 0 {
		live = append(live, r.LinkIndex)
	}
	for _, nh := range r.MultiPath {
		if nh != nil && nh.Flags&nexthopDown == 0 {
			live = append(live, nh.LinkIndex)
		}
	}
	fam := routeFamily(r)
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	for _, l := range live {
		delete(w.marksSeen, linkFamily{l, fam})
	}
	w.marksSeenN.Store(int64(len(w.marksSeen)))
}

// linkFamily is a link and an address family (unix.AF_INET or AF_INET6).
type linkFamily struct {
	link, family int
}

// routeFamily returns the address family of r's destination.
func routeFamily(r *netlink.Route) int {
	if r.Dst != nil && r.Dst.IP.To4() != nil {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// forgetMarksLocked forgets the marks seen on link in both families. The
// caller holds w.pendingMu.
func (w *RouteWatcher) forgetMarksLocked(link int) {
	delete(w.marksSeen, linkFamily{link, unix.AF_INET})
	delete(w.marksSeen, linkFamily{link, unix.AF_INET6})
	w.marksSeenN.Store(int64(len(w.marksSeen)))
}

// carrierSeq returns the count of the carrier events that may have cleared
// the marks of routes (kickCarrierUp, kickHeldAll), for a listing to take
// before it reads a table.
func (w *RouteWatcher) carrierSeq() uint64 {
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	return w.carrierUpSeq
}

// carrierBackSince reports whether carrier may have come back on one of
// links after the count since was taken: a listing that read their routes
// marked then may have read them just before the kernel cleared the marks,
// and noted them after kickCarrierUp looked for its tables.
func (w *RouteWatcher) carrierBackSince(links map[int]struct{}, since uint64) bool {
	if len(links) == 0 {
		return false
	}
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	if w.carrierUpAll > since {
		return true
	}
	for l := range links {
		if w.carrierUpAt[l] > since {
			return true
		}
	}
	return false
}

// heldIndex holds the watched tables with a route held back through each
// link, and the links of each table, so that both a link event and a
// listing of one table touch only their own entries. Guarded by w.mu.
type heldIndex struct {
	byLink  map[int]map[uint32]struct{}
	byTable map[uint32]map[int]struct{}
}

// add records a route of table held back through link.
func (h *heldIndex) add(link int, table uint32) {
	if link <= 0 {
		return
	}
	if h.byLink == nil {
		h.byLink = make(map[int]map[uint32]struct{})
		h.byTable = make(map[uint32]map[int]struct{})
	}
	if h.byLink[link] == nil {
		h.byLink[link] = make(map[uint32]struct{})
	}
	if h.byTable[table] == nil {
		h.byTable[table] = make(map[int]struct{})
	}
	h.byLink[link][table] = struct{}{}
	h.byTable[table][link] = struct{}{}
}

// remove forgets the routes of table held back through link.
func (h *heldIndex) remove(link int, table uint32) {
	delete(h.byLink[link], table)
	if len(h.byLink[link]) == 0 {
		delete(h.byLink, link)
	}
	delete(h.byTable[table], link)
	if len(h.byTable[table]) == 0 {
		delete(h.byTable, table)
	}
}

// dropTable forgets table, which is no longer watched.
func (h *heldIndex) dropTable(table uint32) {
	for l := range h.byTable[table] {
		h.remove(l, table)
	}
}

// dropLink forgets link, which is deleted.
func (h *heldIndex) dropLink(link int) {
	for t := range h.byLink[link] {
		h.remove(link, t)
	}
}

// noteCarrierLost records when ifindex was first seen without carrier (or
// down) since it last had carrier. A time recorded while the last event
// said it had carrier (by heldBack from stale marks, or kept over a
// resubscription by kickHeldAll) is replaced, so it does not cut the settle
// delay of this loss short. Nothing is recorded when there is no settle
// delay, which would hold nothing.
func (w *RouteWatcher) noteCarrierLost(ifindex int) {
	if ifindex <= 0 {
		return
	}
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	_, wasUp := w.carrierUpAt[ifindex]
	delete(w.carrierUpAt, ifindex)
	w.forgetMarksLocked(ifindex)
	if w.settleDelay <= 0 {
		return
	}
	if _, ok := w.carrierLost[ifindex]; ok && !wasUp {
		return
	}
	if w.carrierLost == nil {
		w.carrierLost = make(map[int]time.Time)
	}
	w.carrierLost[ifindex] = time.Now()
}

// kickCarrierUp has the tables with a route held back through ifindex read
// again with their adds (syncAddMissing), when ifindex is up and has
// carrier: the kernel cleared the flags of its next hops without an event.
// A listing under way that held a route through it reads its table again
// (carrierBackSince); a route read marked later, from an event queued
// before this one or before the kernel cleared the flags, is not held back
// yet (heldBack).
func (w *RouteWatcher) kickCarrierUp(ifindex int) {
	w.pendingMu.Lock()
	delete(w.carrierLost, ifindex)
	w.forgetMarksLocked(ifindex)
	w.carrierUpSeq++
	if w.carrierUpAt == nil {
		w.carrierUpAt = make(map[int]uint64)
	}
	w.carrierUpAt[ifindex] = w.carrierUpSeq
	w.pendingMu.Unlock()
	w.kickHeldThrough(ifindex)
}

// kickHeldThrough has the tables with a route held back through ifindex
// read again with their adds.
func (w *RouteWatcher) kickHeldThrough(ifindex int) {
	w.mu.RLock()
	tables := maps.Clone(w.held.byLink[ifindex])
	w.mu.RUnlock()
	w.kickAddBack(tables)
}

// kickHeldAll has every table with a route held back read again with its
// adds: a link subscription that starts, or starts again, may have missed
// carrier coming back on any link, or deleted links. It forgets every loss
// of carrier and every mark seen: a link whose routes are still marked
// starts its wait again from the first read that finds them (heldBack), so
// neither a stale time nor the prune of the new subscription withdraws a
// short flap.
func (w *RouteWatcher) kickHeldAll() {
	w.pendingMu.Lock()
	w.carrierUpSeq++
	w.carrierUpAll, w.carrierUpAt = w.carrierUpSeq, nil
	w.carrierLost, w.marksSeen = nil, nil
	w.marksSeenN.Store(0)
	w.pendingMu.Unlock()
	tables := map[uint32]struct{}{}
	w.mu.RLock()
	for t := range w.held.byTable {
		tables[t] = struct{}{}
	}
	w.mu.RUnlock()
	w.kickAddBack(tables)
}

// kickAddBack asks follow to read tables with their adds.
func (w *RouteWatcher) kickAddBack(tables map[uint32]struct{}) {
	if len(tables) == 0 {
		return
	}
	w.pendingMu.Lock()
	if w.pendingUp == nil {
		w.pendingUp = make(map[uint32]struct{})
	}
	maps.Copy(w.pendingUp, tables)
	w.pendingMu.Unlock()
	w.signalPrune()
}

// forgetLink forgets a deleted link: its routes went with it.
func (w *RouteWatcher) forgetLink(ifindex int) {
	w.pendingMu.Lock()
	delete(w.carrierLost, ifindex)
	delete(w.carrierUpAt, ifindex)
	w.forgetMarksLocked(ifindex)
	w.pendingMu.Unlock()
	w.mu.Lock()
	w.held.dropLink(ifindex)
	w.mu.Unlock()
}
