package netlinkwatch

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
)

// MainTable is a copy of the IPv4 and IPv6 routes of the kernel's main table
// other than Vinbero's own (RTPROT_BGP with fib.RouteMetric), for resolving a
// BGP next hop over the routes of the other programs. Leaving Vinbero's routes
// out keeps a route from resolving over itself, or over another BGP route that
// is resolved over it. Routes with a TOS or a source prefix are left out too,
// as a gateway is looked up without either, and so are the routes to IPv6
// link-local networks, as a link-local next hop is not resolved.
//
// The copy of a family is kept only while a next hop of that family is held
// (Hold), and for keepFor after the last one is released: a router may hold a
// full table of a family that no BGP next hop is resolved over, and copying it
// costs memory and listings (about 230 bytes a route, and a listing of a
// million routes takes one to two seconds), so a family without such a next
// hop is neither subscribed to nor listed. keepFor spares a session that goes
// down and comes back, after a reconnect or a graceful restart, a listing of
// the whole table. Until a family's copy is filled,
// Resolve resolves none of its next hops, which then go to the kernel as they
// are; the listing that fills it reports the family's default prefix in
// Changed, so the routes written meanwhile are written again.
//
// WatchMainRoutes keeps each copy current from the route events of its
// family, which it decodes itself (decodeMainMsg), and lists the family again
// when events may have been missed, when a link that some route of the copy
// goes over is deleted or set up or down, when such a link loses its last
// IPv4 address or the preferred source of an IPv4 route of the copy is
// deleted, and when an IPv4 address is added to a link that a dead next hop
// of the copy goes over: the kernel then removes or revives routes without
// an event (followLinks, followAddrs).
type MainTable struct {
	mu   sync.RWMutex
	fams [2]familyCopy // IPv4, IPv6 (familyIndex)

	// keepFor is how long a family's copy is kept after its last next hop is
	// released.
	keepFor time.Duration
	// downFor is how long WatchMainRoutes remembers a link set down or
	// deleted, or one an IPv4 address of was deleted: a route over it that
	// the copy takes in meanwhile has the table listed again.
	downFor time.Duration

	hmu sync.Mutex
	// held counts the next hops held, by family.
	held [2]int
	// wake tells WatchMainRoutes that a family's count left or reached 0.
	wake func()
	// listings counts the listings of each family (tests).
	listings [2]int
}

// keepCopyFor is the default MainTable.keepFor: longer than a BGP restart time
// (120 s by default) and a connect retry (120 s) together.
const keepCopyFor = 5 * time.Minute

// familyCopy is the copy of the routes of one family.
type familyCopy struct {
	mainState
	// filled is set once a listing filled the copy; before, Resolve resolves
	// nothing of the family and route events change nothing.
	filled bool
	// log holds the events that arrive while the family is listed, to be
	// applied again on top of the listing (nil when it is not listed).
	log []mainUpdate
}

// mainState is what a MainTable holds of the routes of a family.
type mainState struct {
	// routes are the routes of each prefix, by metric, and of one metric in
	// the kernel's order. For IPv4 the first is used and the others are
	// alternatives (`ip route append`). For IPv6 the routes of a metric that
	// can be ECMP siblings (ecmp) are one route with the next hops of all of
	// them; the others, such as a connected route, are routes of their own.
	routes map[netip.Prefix][]mainRoute
	// lengths counts the prefixes of each length, so a lookup tries only the
	// lengths some prefix has.
	lengths [129]int
	// links and live count the next hops over each interface, all of them
	// and those that are not dead; srcs counts the routes of each preferred
	// source.
	links, live map[int]int
	srcs        map[netip.Addr]int
}

// mainUpdate is a route event.
type mainUpdate struct {
	typ     uint16 // RTM_NEWROUTE or RTM_DELROUTE
	nlflags uint16
	msg     mainMsg
}

// mainRoute is one route of a prefix. protocol, scope and prefsrc tell
// apart IPv4 routes of one metric that differ in those only. nhid is the
// nexthop object a route goes over (0 for none), whose next hops the kernel
// spells out in its events and listings unless net.ipv4.nexthop_compat_mode
// is off; without them it has no next hop the copy knows, and is not
// resolved over.
//
// The fields have the widths of the kernel's, which keeps a route of one next
// hop, with its map entry, to about 230 bytes rather than 280.
type mainRoute struct {
	metric               uint32
	nhid                 uint32
	typ, protocol, scope uint8
	prefsrc              netip.Addr
	hops                 []mainHop
}

// mainHop is a next hop of a route: the gateway (zero on link) and the
// interface. opaque is set for a next hop with an encapsulation, which a
// route over its gateway would leave out, or with the onlink flag, whose
// gateway the kernel takes only with that flag; a route with such a next hop
// is not resolved over.
type mainHop struct {
	gw           netip.Addr
	ifindex      int32
	weight       uint16 // 1 to 256
	dead, opaque bool
}

// NewMainTable returns an empty table, which holds no family.
func NewMainTable() *MainTable { return &MainTable{keepFor: keepCopyFor, downFor: downFor} }

func newMainState() mainState {
	return mainState{
		routes: make(map[netip.Prefix][]mainRoute), links: make(map[int]int), live: make(map[int]int),
		srcs: make(map[netip.Addr]int),
	}
}

// Resolve returns the next hops of the route the main table, without
// Vinbero's routes, reaches addr over when that route goes over a gateway:
// the gateways and interfaces a route to a prefix behind addr is written
// with. It returns nil when the kernel takes addr itself as a gateway, or
// rejects it, and the caller gives it addr as before:
//
//   - addr is in a network the table reaches without a gateway (for IPv4, in
//     any such network of the link or host scope, by any route of it, as the
//     kernel accepts an IPv4 gateway in any of them; for IPv6, by a route of
//     the metric used),
//   - the route used is not a unicast route (blackhole, unreachable, ...), has
//     an encapsulation or an onlink next hop, or no next hop of it is up,
//   - only the default route covers addr: a next hop is not resolved over it,
//   - addr is link-local, IPv4-mapped or has a zone,
//   - the copy of addr's family is not filled (see MainTable).
//
// The route used is that of the longest prefix, with the lowest metric, the
// first of that metric whose next hops are not all dead. A next hop of it
// without a gateway (one member of a multipath route) is returned as addr
// over that member's interface.
func (t *MainTable) Resolve(addr netip.Addr) []fib.NextHop {
	if t == nil || !resolvable(addr) {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	c := &t.fams[familyIndex(addr)]
	if !c.filled {
		return nil
	}
	var best *mainRoute
	for bits := addr.BitLen(); bits > 0; bits-- {
		if c.lengths[bits] == 0 {
			continue
		}
		rs := c.routes[netip.PrefixFrom(addr, bits).Masked()]
		r := used(rs)
		if r == nil {
			continue
		}
		if connects(rs, r, addr.Is4()) {
			return nil
		}
		if best == nil {
			best = r
		}
		if addr.Is6() {
			break
		}
	}
	if best == nil {
		return nil
	}
	return best.via(addr)
}

// Waits reports whether addr is a next hop that Resolve looks up but does
// not yet, as the copy of its family is not filled: a gateway the kernel
// refuses meanwhile may resolve once it is, and the listing that fills it
// reports the family in Changed.
func (t *MainTable) Waits(addr netip.Addr) bool {
	if t == nil || !resolvable(addr) {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return !t.fams[familyIndex(addr)].filled
}

// used is the route of rs the kernel uses: the first whose next hops are not
// all dead.
func used(rs []mainRoute) *mainRoute {
	for i := range rs {
		if rs[i].typ != unix.RTN_UNICAST || len(rs[i].hops) == 0 || slices.ContainsFunc(rs[i].hops, func(h mainHop) bool { return !h.dead }) {
			return &rs[i]
		}
	}
	return nil
}

// connects reports whether the routes rs of a prefix, of which used is the
// one the kernel uses, make an address of it a gateway the kernel takes
// directly: for IPv4 any of them that is on link, for IPv6 one on link of
// used's metric (the kernel picks among the routes of one metric that are
// not siblings by the state of their next hops).
func connects(rs []mainRoute, used *mainRoute, v4 bool) bool {
	return slices.ContainsFunc(rs, func(r mainRoute) bool { return (v4 || r.metric == used.metric) && r.onLink(v4) })
}

// onLink reports whether r is a unicast route without a gateway; for IPv4,
// one of the link or host scope, as the kernel looks up an IPv4 gateway among
// those only.
func (r *mainRoute) onLink(v4 bool) bool {
	if r.typ != unix.RTN_UNICAST || len(r.hops) == 0 || v4 && r.scope == unix.RT_SCOPE_UNIVERSE {
		return false
	}
	return !slices.ContainsFunc(r.hops, func(h mainHop) bool { return h.gw.IsValid() })
}

// resolvable reports whether a route may be resolved over r.
func (r *mainRoute) resolvable() bool {
	return r.typ == unix.RTN_UNICAST && len(r.hops) > 0 && !slices.ContainsFunc(r.hops, func(h mainHop) bool { return h.opaque })
}

// ecmp reports whether r is an IPv6 route the kernel makes a sibling of the
// others of its metric that are (rt6_qualify_for_ecmp): every next hop over a
// gateway, with an encapsulation or not, not over a nexthop object, not
// learnt from a router advertisement.
func (r *mainRoute) ecmp() bool {
	return r.typ == unix.RTN_UNICAST && r.nhid == 0 && r.protocol != unix.RTPROT_RA && len(r.hops) > 0 &&
		!slices.ContainsFunc(r.hops, func(h mainHop) bool { return !h.gw.IsValid() })
}

// via are r's live next hops for a route to addr, or nil if r is not one to
// resolve over.
func (r *mainRoute) via(addr netip.Addr) []fib.NextHop {
	if !r.resolvable() {
		return nil
	}
	var out []fib.NextHop
	for _, h := range r.hops {
		if h.dead {
			continue
		}
		gw := h.gw
		if !gw.IsValid() {
			gw = addr
		}
		out = append(out, fib.NextHop{Gw: gw, Ifindex: int(h.ifindex), Weight: int(h.weight)})
	}
	return out
}

// over reports whether a next hop of r goes over ifindex.
func (r *mainRoute) over(ifindex int) bool {
	return slices.ContainsFunc(r.hops, func(h mainHop) bool { return int(h.ifindex) == ifindex })
}

// hasLink reports whether a route of the copy of family fam has a next hop
// over ifindex; with live, one that is not dead.
func (t *MainTable) hasLink(fam, ifindex int, live bool) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if live {
		return t.fams[fam].live[ifindex] > 0
	}
	return t.fams[fam].links[ifindex] > 0
}

// mayHoldIPv4 reports whether the IPv4 copy may hold a route over ifindex
// (over) or with the preferred source src (from): one of the copy, or a route
// of the copy that an event logged while it is listed adds, or any route
// while it is not filled yet, as its first listing may have passed one.
func (t *MainTable) mayHoldIPv4(ifindex int, src netip.Addr) (over, from bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	c := &t.fams[0]
	if !c.filled {
		return true, true
	}
	over, from = c.links[ifindex] > 0, c.srcs[src] > 0
	for _, u := range c.log {
		if over && from {
			break
		}
		_, r, ok := copiedRoute(&u.msg)
		if !ok || u.typ != unix.RTM_NEWROUTE {
			continue
		}
		from = from || src.IsValid() && r.prefsrc == src && r.protocol != unix.RTPROT_KERNEL
		over = over || r.over(ifindex)
	}
	return over, from
}

// mayHoldDeadIPv4 reports whether the IPv4 copy may hold a dead next hop
// over ifindex, which the kernel revives without an event when an IPv4
// address is added to the link: one of the copy, or, while the copy is
// listed, a route that may go over ifindex (mayHoldIPv4), which the listing
// may have read before the address was added.
func (t *MainTable) mayHoldDeadIPv4(ifindex int) bool {
	t.mu.RLock()
	c := &t.fams[0]
	dead, listed := c.links[ifindex] > c.live[ifindex], c.log != nil
	t.mu.RUnlock()
	if dead || !listed {
		return dead
	}
	over, _ := t.mayHoldIPv4(ifindex, netip.Addr{})
	return over
}

// resolvable reports whether Resolve looks addr up at all. An IPv4-mapped
// address is not looked up: pkg/fib gives it to the kernel as an IPv4
// gateway, as before.
func resolvable(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && !addr.IsLinkLocalUnicast() && !addr.Is4In6()
}

// familyIndex is the index in MainTable.fams of the copy addr is looked up
// in.
func familyIndex(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// msgFamily is the index in MainTable.fams of a route message's family.
func msgFamily(m *mainMsg) int {
	if m.family == unix.AF_INET {
		return 0
	}
	return 1
}

// Hold records that a route is to be resolved over addr, which keeps the copy
// of addr's family, and Release that one is no longer; an address Resolve
// does not look up counts for nothing. They do not wait for a listing: a next
// hop of a family whose copy is not filled yet resolves to nothing, and the
// listing that fills it reports the family in Changed.
func (t *MainTable) Hold(addr netip.Addr) { t.count(addr, 1) }

// Release undoes a Hold of addr.
func (t *MainTable) Release(addr netip.Addr) { t.count(addr, -1) }

func (t *MainTable) count(addr netip.Addr, n int) {
	if !resolvable(addr) {
		return
	}
	t.hmu.Lock()
	fam := familyIndex(addr)
	was := t.held[fam] > 0
	t.held[fam] += n
	changed, wake := was != (t.held[fam] > 0), t.wake
	t.hmu.Unlock()
	if changed && wake != nil {
		wake()
	}
}

// holds reports whether a next hop of family fam is held.
func (t *MainTable) holds(fam int) bool {
	t.hmu.Lock()
	defer t.hmu.Unlock()
	return t.held[fam] > 0
}

// setWake sets the function Hold and Release call when a family's count
// leaves or reaches 0.
func (t *MainTable) setWake(wake func()) {
	t.hmu.Lock()
	defer t.hmu.Unlock()
	t.wake = wake
}

// drop forgets the copy of family fam and frees its routes.
func (t *MainTable) drop(fam int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fams[fam] = familyCopy{}
}

// Update applies a route event and returns the prefix whose routes it
// changed, if any. Events of other tables, of Vinbero's routes, of routes
// with a TOS or a source prefix or to a link-local network, and of the
// default route, which no next hop is resolved over, change nothing.
//
// Before the copy of the event's family is filled, an event changes nothing.
// While the family is listed, the copy stays as it is and the event is kept
// to be applied on top of the listing (endListing), which reports its prefix
// again.
func (t *MainTable) Update(u mainUpdate) (netip.Prefix, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := &t.fams[msgFamily(&u.msg)]
	if c.log != nil {
		c.log = append(c.log, u)
	}
	switch {
	case !c.filled:
		return netip.Prefix{}, false
	case c.log != nil:
		return changedBy(u)
	}
	return c.updateLocked(u)
}

// changedBy is the prefix whose routes u changes, if any (updateLocked).
func changedBy(u mainUpdate) (netip.Prefix, bool) {
	p, _, ok := copiedRoute(&u.msg)
	return p, ok && p.Bits() > 0 && (u.typ == unix.RTM_NEWROUTE || u.typ == unix.RTM_DELROUTE)
}

func (t *mainState) updateLocked(u mainUpdate) (netip.Prefix, bool) {
	p, r, ok := copiedRoute(&u.msg)
	if !ok {
		return netip.Prefix{}, false
	}
	switch {
	case u.typ == unix.RTM_NEWROUTE && u.msg.family == unix.AF_INET6:
		t.addIPv6Locked(p, r, u.nlflags)
	case u.typ == unix.RTM_NEWROUTE:
		t.addIPv4Locked(p, r, u.nlflags)
	case u.typ == unix.RTM_DELROUTE && u.msg.family == unix.AF_INET6:
		t.removeIPv6Locked(p, r)
	case u.typ == unix.RTM_DELROUTE:
		t.removeIPv4Locked(p, r)
	default:
		return netip.Prefix{}, false
	}
	return p, p.Bits() > 0
}

// copiedRoute is the part of msg the table keeps, and false for a route it
// does not keep.
func copiedRoute(msg *mainMsg) (netip.Prefix, mainRoute, bool) {
	if msg.table != unix.RT_TABLE_MAIN || msg.tos != 0 || msg.srcLen != 0 || msg.flags&unix.RTM_F_CLONED != 0 ||
		!msg.dst.IsValid() {
		return netip.Prefix{}, mainRoute{}, false
	}
	if msg.protocol == unix.RTPROT_BGP && msg.metric == fib.RouteMetric {
		return netip.Prefix{}, mainRoute{}, false
	}
	if msg.dst.Bits() >= 10 && msg.dst.Addr().IsLinkLocalUnicast() {
		return netip.Prefix{}, mainRoute{}, false // a link-local next hop is not resolved
	}
	r := mainRoute{
		metric: uint32(msg.metric), typ: uint8(msg.typ), protocol: uint8(msg.protocol), scope: uint8(msg.scope),
		prefsrc: msg.prefsrc, nhid: msg.nhid, hops: msg.hops,
	}
	if msg.encap || msg.onlink { // of the route's one next hop
		r.hops = slices.Clone(r.hops)
		for i := range r.hops {
			r.hops[i].opaque = true
		}
	}
	return msg.dst, r, true
}

// metricRange is where p's routes of metric are in rs: from i up to j.
func metricRange(rs []mainRoute, metric uint32) (i, j int) {
	i, _ = slices.BinarySearchFunc(rs, metric, func(e mainRoute, m uint32) int { return cmp.Compare(e.metric, m) })
	j = i
	for j < len(rs) && rs[j].metric == metric {
		j++
	}
	return i, j
}

// addIPv4Locked adds r to p's routes as the kernel does: in place of the
// first route of its metric (NLM_F_REPLACE), after the last one
// (NLM_F_APPEND), or before the first. A route the copy has already, as
// after a listing that the event came before, stays where it is: the kernel
// refuses a second one. A route over a nexthop object that is replaced
// stays where it is too: the kernel sends it again with NLM_F_REPLACE, and
// it takes the place of the route over that object (nexthopRoute).
func (t *mainState) addIPv4Locked(p netip.Prefix, r mainRoute, nlflags uint16) {
	rs := t.routes[p]
	n := len(rs)
	i, j := metricRange(rs, r.metric)
	switch {
	case nlflags&unix.NLM_F_REPLACE != 0 && i < j:
		k := i + max(0, ipv4NexthopRoute(rs[i:j], r))
		t.countLinks(rs[k], -1)
		rs[k] = r
	case slices.ContainsFunc(rs[i:j], func(e mainRoute) bool { return sameIPv4Route(e, r) }):
		return
	case nlflags&unix.NLM_F_APPEND != 0:
		rs = slices.Insert(rs, j, r)
	default:
		rs = slices.Insert(rs, i, r)
	}
	t.putLocked(p, rs, n)
	t.countLinks(r, 1)
}

// nexthopRoute is the index in rs, the routes of r's metric, of the route
// over r's nexthop object that is like r (like), or -1. The kernel sends each
// route over a nexthop object that is replaced in place again, with
// NLM_F_REPLACE, as a program's replace of the first route of a metric is
// sent, and the route stays where it is. A program's replace by a route the
// kernel has already over that object changes nothing and sends nothing,
// unless the two differ only in what the copy does not keep (route metrics
// such as the MTU, realms): the kernel then replaces the first route of the
// metric, and the copy the one over the object.
func nexthopRoute(rs []mainRoute, r mainRoute, like func(mainRoute) bool) int {
	if r.nhid == 0 {
		return -1
	}
	return slices.IndexFunc(rs, func(e mainRoute) bool { return e.nhid == r.nhid && like(e) })
}

// ipv4NexthopRoute is nexthopRoute for IPv4, among the routes like r
// (sameIPv4Attrs): the one of r's type, or for r reported as a blackhole
// route, the first not reported so yet, as the kernel sends each route over
// an object that turned blackhole again, in order; else the first.
func ipv4NexthopRoute(rs []mainRoute, r mainRoute) int {
	like := func(e mainRoute) bool { return sameIPv4Attrs(e, r) }
	first := nexthopRoute(rs, r, like)
	if first < 0 {
		return -1
	}
	pick := func(e mainRoute) bool { return like(e) && e.typ == r.typ }
	if r.typ == unix.RTN_BLACKHOLE {
		pick = func(e mainRoute) bool { return like(e) && e.typ != unix.RTN_BLACKHOLE }
	}
	if k := nexthopRoute(rs, r, pick); k >= 0 {
		return k
	}
	return first
}

// removeIPv4Locked removes the first of p's routes that is r.
func (t *mainState) removeIPv4Locked(p netip.Prefix, r mainRoute) {
	rs := t.routes[p]
	i, j := metricRange(rs, r.metric)
	if k := slices.IndexFunc(rs[i:j], func(e mainRoute) bool { return sameIPv4Route(e, r) }); k >= 0 {
		t.countLinks(rs[i+k], -1)
		t.putLocked(p, slices.Delete(rs, i+k, i+k+1), len(rs))
	}
}

// sameIPv4Route reports whether a and b are one IPv4 route of a metric: the
// kernel keeps a route of a metric once, by all it holds of the route.
func sameIPv4Route(a, b mainRoute) bool {
	return sameIPv4Attrs(a, b) && sameObject(a, b, sameIPv4Hop)
}

// sameIPv4Attrs reports whether a and b have the same type, protocol, scope
// and preferred source. The kernel reports a route over a blackhole nexthop
// object as a blackhole route, whatever its own type, so when one of two
// routes over the same object is reported so, their types tell nothing; the
// kernel holds routes of other types over one object apart.
func sameIPv4Attrs(a, b mainRoute) bool {
	sameType := a.typ == b.typ ||
		a.nhid != 0 && a.nhid == b.nhid && (a.typ == unix.RTN_BLACKHOLE || b.typ == unix.RTN_BLACKHOLE)
	return sameType && a.protocol == b.protocol && a.scope == b.scope && a.prefsrc == b.prefsrc
}

// sameObject reports whether a and b go over the same nexthop object, or,
// over none, over the same next hops (same). The next hops of a route over an
// object are the object's, which change under it without a route event when
// a member of a group is deleted, so they do not tell routes apart.
func sameObject(a, b mainRoute, same func(a, b mainHop) bool) bool {
	return a.nhid == b.nhid && (a.nhid != 0 || slices.EqualFunc(a.hops, b.hops, same))
}

func sameIPv4Hop(a, b mainHop) bool {
	return sameHop(a, b) && a.weight == b.weight && a.opaque == b.opaque
}

// addIPv6Locked adds r to p's routes as the kernel does. A route that can be
// a sibling (ecmp) takes the place of the siblings of its metric, as the
// event of one has the next hops of all of them. Any other that the copy
// has already, over the same nexthop object, or over none and the same next
// hops (sameObject), stays as it is: the kernel holds it once, so its event
// came before a listing that has it. NLM_F_REPLACE replaces the first route
// of the metric that is a sibling, or not, as r is, or the first one when
// none is; a route over a nexthop object replaces the route over that object
// (nexthopRoute). Otherwise r goes after the routes of its metric.
func (t *mainState) addIPv6Locked(p netip.Prefix, r mainRoute, nlflags uint16) {
	if r.ecmp() {
		// An event of a sibling has its next hop first, a listing the first
		// sibling's.
		r.hops = slices.SortedFunc(slices.Values(r.hops), compareHops)
	}
	rs := t.routes[p]
	n := len(rs)
	i, j := metricRange(rs, r.metric)
	k := slices.IndexFunc(rs[i:j], func(e mainRoute) bool {
		if nlflags&unix.NLM_F_REPLACE != 0 || r.ecmp() {
			return e.ecmp() == r.ecmp()
		}
		return !e.ecmp() && sameObject(e, r, sameHop)
	})
	if k >= 0 && nlflags&unix.NLM_F_REPLACE == 0 && !r.ecmp() {
		return // the kernel refuses a second one: the event came before a listing that has it
	}
	if nlflags&unix.NLM_F_REPLACE != 0 {
		if o := nexthopRoute(rs[i:j], r, func(mainRoute) bool { return true }); o >= 0 {
			// A program's replace by a route over an object that a later route
			// of the metric goes over already, which the kernel puts in place
			// of the first route of r's kind, is taken for that object's
			// replace.
			k = o
		}
	}
	if k < 0 && nlflags&unix.NLM_F_REPLACE != 0 && i < j {
		k = 0 // with none of r's kind, the kernel replaces the first route of the metric
	}
	if k >= 0 {
		t.countLinks(rs[i+k], -1)
		rs[i+k] = r
	} else {
		rs = slices.Insert(rs, j, r)
	}
	t.putLocked(p, rs, n)
	t.countLinks(r, 1)
}

// removeIPv6Locked removes r from p's routes. The event of a removed sibling
// has the next hop of that sibling only, which leaves the siblings' route;
// the route goes when none is left. Any other route is removed whole: the one
// of r's metric that is not a sibling and goes over r's nexthop object, or
// over none and r's next hops (sameObject), or, for r without any next hop
// (as a blackhole route is), the first of r's type.
func (t *mainState) removeIPv6Locked(p netip.Prefix, r mainRoute) {
	rs := t.routes[p]
	i, j := metricRange(rs, r.metric)
	k := slices.IndexFunc(rs[i:j], func(e mainRoute) bool {
		if r.ecmp() {
			return e.ecmp()
		}
		return !e.ecmp() && e.typ == r.typ && (len(r.hops) == 0 && e.nhid == r.nhid || sameObject(e, r, sameHop))
	})
	if k < 0 {
		return
	}
	k += i
	old := rs[k]
	t.countLinks(old, -1)
	if r.ecmp() {
		kept := slices.DeleteFunc(slices.Clone(old.hops), func(h mainHop) bool {
			return slices.ContainsFunc(r.hops, func(d mainHop) bool { return sameHop(d, h) })
		})
		if len(kept) > 0 {
			old.hops = kept
			rs[k] = old
			t.countLinks(old, 1)
			return
		}
	}
	t.putLocked(p, slices.Delete(rs, k, k+1), len(rs))
}

func compareHops(a, b mainHop) int {
	if c := a.gw.Compare(b.gw); c != 0 {
		return c
	}
	return cmp.Compare(a.ifindex, b.ifindex)
}

func sameHop(a, b mainHop) bool { return a.gw == b.gw && a.ifindex == b.ifindex }

// putLocked stores rs as p's routes, which numbered before.
func (t *mainState) putLocked(p netip.Prefix, rs []mainRoute, before int) {
	switch {
	case len(rs) == 0 && before > 0:
		delete(t.routes, p)
		t.lengths[p.Bits()]--
		return
	case len(rs) > 0 && before == 0:
		t.lengths[p.Bits()]++
	}
	if len(rs) > 0 {
		t.routes[p] = rs
	}
}

// countLinks counts r, n times, by the interfaces of its next hops and by its
// preferred source. The kernel's own routes (RTPROT_KERNEL), the routes to
// the network of each address, are not counted by their source: the kernel
// removes or replaces them with an event when the address is deleted, so
// they do not have the copy listed again for a VIP of a network of its own.
func (t *mainState) countLinks(r mainRoute, n int) {
	if r.prefsrc.IsValid() && r.protocol != unix.RTPROT_KERNEL {
		addCount(t.srcs, r.prefsrc, n)
	}
	for _, h := range r.hops {
		if h.ifindex <= 0 {
			continue
		}
		addCount(t.links, int(h.ifindex), n)
		if !h.dead {
			addCount(t.live, int(h.ifindex), n)
		}
	}
}

func addCount[K comparable](m map[K]int, k K, n int) {
	if m[k] += n; m[k] <= 0 {
		delete(m, k)
	}
}

// beginListing starts recording the events of family fam that arrive while
// it is listed.
func (t *MainTable) beginListing(fam int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fams[fam].log = []mainUpdate{}
}

// endListing replaces the copy of family fam by the routes listed, in the
// order listed, with the events that arrived since beginListing applied on
// top, and returns the prefixes whose routes differ from before, the default
// route left out, and those of the events. A listing that fills the copy
// returns the family's default prefix instead: every next hop of the family
// may resolve differently. The copy does not change while it is listed
// (Update), so the new one is built and compared with it without the lock:
// Resolve, and Update, wait only for the events to be applied. With ok false
// (the listing failed), the events are applied to the copy as it was, and a
// copy not filled yet stays empty and reports nothing: the next listing
// fills it.
//
// removed reports whether a route of the main table was removed meanwhile,
// Vinbero's own included: a removal can make the dump skip a route that did
// not change and has no event, and the caller lists the family again then.
// An IPv6 dump that the table changes under starts again at the root and
// skips as many routes as it has sent (fib6_dump_table); an IPv4 dump goes on
// at the key it stopped at, after as many routes of it as it had passed, also
// of other tables (fn_trie_dump_leaf).
func (t *MainTable) endListing(fam int, listed []mainMsg, ok bool) (changed []netip.Prefix, removed bool) {
	c := &t.fams[fam]
	if !ok {
		t.mu.Lock()
		defer t.mu.Unlock()
		if c.filled {
			changed = c.applyLogLocked(&c.mainState)
		}
		c.log = nil
		return changed, false
	}
	fresh := familyCopy{mainState: newMainState(), filled: true}
	for i := range listed {
		p, r, ok := copiedRoute(&listed[i])
		switch {
		case !ok || msgFamily(&listed[i]) != fam:
		case fam == 1:
			fresh.addIPv6Locked(p, r, 0) // a dump has the siblings of a metric in one message
		default:
			fresh.addIPv4Locked(p, r, unix.NLM_F_APPEND) // a dump lists the routes of a metric in order
		}
	}
	// Only this goroutine writes c.routes and c.filled (endListing, drop).
	filled := c.filled
	if filled {
		changed = changedPrefixes(c.routes, fresh.routes)
	}
	t.mu.Lock()
	changed = append(changed, c.applyLogLocked(&fresh.mainState)...)
	removed = slices.ContainsFunc(c.log, func(u mainUpdate) bool {
		return u.typ == unix.RTM_DELROUTE && u.msg.table == unix.RT_TABLE_MAIN
	})
	*c = fresh
	t.listings[fam]++
	t.mu.Unlock()
	if !filled {
		return []netip.Prefix{netip.PrefixFrom(zeroAddr(familyAF(fam)), 0)}, removed
	}
	return changed, removed
}

// applyLogLocked applies the events logged while c was listed to s, and
// returns the prefixes they changed.
func (c *familyCopy) applyLogLocked(s *mainState) []netip.Prefix {
	var changed []netip.Prefix
	for _, u := range c.log {
		if p, ok := s.updateLocked(u); ok {
			changed = append(changed, p)
		}
	}
	return changed
}

// familyAF is the address family of the copy at index fam.
func familyAF(fam int) int {
	if fam == 0 {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// changedPrefixes are the prefixes, other than the default route, whose
// routes differ between a and b.
func changedPrefixes(a, b map[netip.Prefix][]mainRoute) []netip.Prefix {
	var out []netip.Prefix
	for p, ra := range a {
		if rb, ok := b[p]; p.Bits() > 0 && (!ok || !slices.EqualFunc(ra, rb, sameRoute)) {
			out = append(out, p)
		}
	}
	for p := range b {
		if _, ok := a[p]; p.Bits() > 0 && !ok {
			out = append(out, p)
		}
	}
	return out
}

func sameRoute(a, b mainRoute) bool {
	return a.metric == b.metric && a.typ == b.typ && sameIPv4Route(a, b) && slices.Equal(a.hops, b.hops)
}

// prefixes are the prefixes of the table (tests).
func (t *MainTable) prefixes() []netip.Prefix {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return slices.Concat(slices.Collect(maps.Keys(t.fams[0].routes)), slices.Collect(maps.Keys(t.fams[1].routes)))
}
