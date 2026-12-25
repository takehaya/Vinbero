package netlinkwatch

import (
	"maps"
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
	links := make([]int, 0, len(r.MultiPath))
	for _, nh := range r.MultiPath {
		if nh == nil || nh.Flags&nexthopDown == 0 {
			return nil
		}
		links = append(links, nh.LinkIndex)
	}
	return links
}

// heldBack returns the links of r, and true, when r is held back: every next
// hop of r is down, and none of them goes through a link that lost carrier
// less than a settle delay ago. A link that the last event said has carrier
// is taken to lose it now, and has its tables pruned a settle delay later.
func (w *RouteWatcher) heldBack(r *netlink.Route) ([]int, bool) {
	links := downLinks(r)
	if links == nil {
		return nil, false
	}
	var fresh []int
	held := true
	w.pendingMu.Lock()
	for _, l := range links {
		if lost, ok := w.carrierLost[l]; ok {
			held = held && time.Since(lost) >= w.settleDelay
			continue
		}
		if _, up := w.carrierUpAt[l]; up && w.settleDelay > 0 {
			if w.carrierLost == nil {
				w.carrierLost = make(map[int]time.Time)
			}
			w.carrierLost[l] = time.Now()
			fresh = append(fresh, l)
			held = false
		}
	}
	w.pendingMu.Unlock()
	for _, l := range fresh {
		w.pruneLater(l)
	}
	if !held {
		return nil, false
	}
	return links, true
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
// table: one that adds forgets the links of table it found no held route
// through, except those still without carrier, as a dump of a table that
// changes can skip a route; one that does not (a prune or a recheck) has the table read
// again with its adds instead, since carrier came back on such a link
// without the watcher seeing it. Carrier coming back on a link of held
// after the listing took since has the table read again too. The walk
// covers only the links noted for table.
func (w *RouteWatcher) noteListedHeld(table uint32, r tableReg, held map[int]struct{}, since uint64) {
	adds := r.mode == syncAddMissing || r.mode == syncAddAll
	readAgain := false
	down := w.linksWithoutCarrier()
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
			if !adds {
				readAgain = true
				continue
			}
			if _, isDown := down[l]; !isDown {
				w.held.remove(l, table)
			}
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
// carrier (carrierLost).
func (w *RouteWatcher) linksWithoutCarrier() map[int]struct{} {
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	down := make(map[int]struct{}, len(w.carrierLost))
	for l := range w.carrierLost {
		down[l] = struct{}{}
	}
	return down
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
// carrier coming back on any link, and links that were deleted. A link that
// lost carrier more than a settle delay ago is forgotten, which holds its
// routes back as before; one that lost it more recently keeps its time, so
// the prune of the new subscription does not withdraw a short flap, and the
// next loss of carrier on it replaces that time, as carrier may have come
// back meanwhile.
func (w *RouteWatcher) kickHeldAll() {
	w.pendingMu.Lock()
	for l, lost := range w.carrierLost {
		if time.Since(lost) >= w.settleDelay {
			delete(w.carrierLost, l)
		}
	}
	w.carrierUpSeq++
	w.carrierUpAll, w.carrierUpAt = w.carrierUpSeq, nil
	for l := range w.carrierLost {
		if w.carrierUpAt == nil {
			w.carrierUpAt = make(map[int]uint64)
		}
		w.carrierUpAt[l] = w.carrierUpSeq
	}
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
	w.pendingMu.Unlock()
	w.mu.Lock()
	w.held.dropLink(ifindex)
	w.mu.Unlock()
}
