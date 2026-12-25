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
// are noted per link in heldDown, and carrier coming back on the link has
// those tables read again with their adds (kickCarrierUp).
//
// A link that comes back within a settle delay costs no update: a route
// through a link that lost carrier less than w.settleDelay ago is not held
// back yet (carrierLost), so only the second prune of the event, one to two
// settle delays later, withdraws it. Each longer loss of carrier costs one
// withdrawal and one advertisement of each prefix whose routes all go
// through the link.

// nexthopDown are the flags of a next hop the kernel does not forward on.
const nexthopDown = unix.RTNH_F_LINKDOWN | unix.RTNH_F_DEAD

// downLinks returns the links of r when every next hop of r is down
// (nexthopDown), and nil otherwise. A route of one next hop has its flags
// in the route header, a multipath route those of each next hop. A route
// without a next hop of its own (blackhole, unreachable, prohibit, local,
// or one that uses a nexthop object, whose route messages carry no next hop
// while net.ipv4.nexthop_compat_mode is 0) is never down: the kernel
// marks no local route, and deletes the nexthop objects of a link that
// loses carrier with the routes that use them.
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
// less than a settle delay ago.
func (w *RouteWatcher) heldBack(r *netlink.Route) ([]int, bool) {
	links := downLinks(r)
	if links == nil {
		return nil, false
	}
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	for _, l := range links {
		if lost, ok := w.carrierLost[l]; ok && time.Since(lost) < w.settleDelay {
			return nil, false
		}
	}
	return links, true
}

// noteHeld records under the table's registration gen that table holds a
// route held back through each of links, so carrier coming back on one of
// them has the table read again.
func (w *RouteWatcher) noteHeld(table uint32, gen uint64, links []int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.regGen[table] != gen {
		return
	}
	for _, l := range links {
		w.addHeldLocked(l, table)
	}
}

// noteListedHeld records the links of the routes a listing of table under r
// held back (held). A listing of both families read every route of the
// table, so it also forgets the links of table it found no held route
// through. The walk covers only the links with a held route.
func (w *RouteWatcher) noteListedHeld(table uint32, r tableReg, held map[int]struct{}) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.regGen[table] != r.gen {
		return
	}
	if r.family == unix.AF_UNSPEC {
		for l, tables := range w.heldDown {
			if _, ok := held[l]; ok {
				continue
			}
			delete(tables, table)
			if len(tables) == 0 {
				delete(w.heldDown, l)
			}
		}
	}
	for l := range held {
		w.addHeldLocked(l, table)
	}
}

// addHeldLocked records a route of table held back through link. The
// caller holds w.mu.
func (w *RouteWatcher) addHeldLocked(link int, table uint32) {
	if link <= 0 {
		return
	}
	if w.heldDown == nil {
		w.heldDown = make(map[int]map[uint32]struct{})
	}
	if w.heldDown[link] == nil {
		w.heldDown[link] = make(map[uint32]struct{})
	}
	w.heldDown[link][table] = struct{}{}
}

// noteCarrierLost records when ifindex was first seen without carrier (or
// down) since it last had carrier. Nothing is recorded when there is no
// settle delay, which would hold nothing.
func (w *RouteWatcher) noteCarrierLost(ifindex int) {
	if ifindex <= 0 || w.settleDelay <= 0 {
		return
	}
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	if _, ok := w.carrierLost[ifindex]; ok {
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
// A table keeps the link noted until a listing of it finds no held route
// through it, so carrier that comes back while a listing reads the table
// has it read again.
func (w *RouteWatcher) kickCarrierUp(ifindex int) {
	w.pendingMu.Lock()
	delete(w.carrierLost, ifindex)
	w.pendingMu.Unlock()
	w.mu.RLock()
	tables := maps.Clone(w.heldDown[ifindex])
	w.mu.RUnlock()
	w.kickAddBack(tables)
}

// kickHeldAll has every table with a route held back read again with its
// adds: a link subscription that starts, or starts again, may have missed
// carrier coming back. The links that lost carrier are forgotten with it.
func (w *RouteWatcher) kickHeldAll() {
	w.pendingMu.Lock()
	w.carrierLost = nil
	w.pendingMu.Unlock()
	tables := map[uint32]struct{}{}
	w.mu.RLock()
	for _, ts := range w.heldDown {
		maps.Copy(tables, ts)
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
	w.pendingMu.Unlock()
	w.mu.Lock()
	delete(w.heldDown, ifindex)
	w.mu.Unlock()
}
