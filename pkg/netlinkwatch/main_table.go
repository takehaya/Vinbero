package netlinkwatch

import (
	"maps"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
)

// MainTable is a copy of the IPv4 and IPv6 routes of the kernel's main table
// other than Vinbero's own (RTPROT_BGP with fib.RouteMetric), for resolving a
// BGP next hop over the routes of the other programs. Leaving Vinbero's routes
// out keeps a route from resolving over itself, or over another BGP route that
// is resolved over it. Routes with a TOS or a source prefix are left out too:
// a gateway is looked up without either.
//
// WatchMainRoutes keeps it current from route events, which it decodes
// itself (decodeMainMsg), and lists the table again when events may have been
// missed, and when a link that some route of the copy goes over is deleted or
// set up or down: the kernel then removes or revives IPv4 routes without an
// event (followLinks).
type MainTable struct {
	mu sync.RWMutex
	// routes are the routes of each prefix, by metric, and of one metric, for
	// IPv4, in the kernel's order: the first is used, the others are
	// alternatives (`ip route append`). IPv6 keeps one route per metric, whose
	// next hops are those of all its siblings.
	routes map[netip.Prefix][]mainRoute
	// lengths counts the prefixes of each length, by family (0 IPv4, 1 IPv6),
	// so a lookup tries only the lengths some prefix has.
	lengths [2][129]int
	// links and live count the next hops over each interface, all of them
	// and those that are not dead.
	links, live map[int]int
	// log holds the events that arrive while the table is listed, to be
	// applied again on top of the listing (nil when it is not listed).
	log []mainUpdate
}

// mainUpdate is a route event.
type mainUpdate struct {
	typ     uint16 // RTM_NEWROUTE or RTM_DELROUTE
	nlflags uint16
	msg     mainMsg
}

// mainRoute is one route of a prefix.
type mainRoute struct {
	metric int
	typ    int
	// opaque is a route not resolved over: one with an encapsulation, which a
	// route over its gateway would leave out; one with an onlink next hop,
	// whose gateway the kernel takes only with the flag; and one without a
	// next hop the copy knows, as a route over a nexthop object can be.
	opaque bool
	hops   []mainHop
}

// mainHop is a next hop of a route: the gateway (zero on link) and the
// interface.
type mainHop struct {
	gw      netip.Addr
	ifindex int
	weight  int
	dead    bool
}

// NewMainTable returns an empty table.
func NewMainTable() *MainTable {
	return &MainTable{routes: make(map[netip.Prefix][]mainRoute), links: make(map[int]int), live: make(map[int]int)}
}

// Resolve returns the next hops of the route the main table, without
// Vinbero's routes, reaches addr over when that route goes over a gateway:
// the gateways and interfaces a route to a prefix behind addr is written
// with. It returns nil when the kernel takes addr itself as a gateway, or
// rejects it, and the caller gives it addr as before:
//
//   - addr is in a network the table reaches without a gateway (for IPv4, in
//     any such network, by any route of it, as the kernel accepts an IPv4
//     gateway in any of them),
//   - the route used is not a unicast route (blackhole, unreachable, ...), has
//     an encapsulation or an onlink next hop, or no next hop of it is up,
//   - only the default route covers addr: a next hop is not resolved over it,
//   - addr is link-local or has a zone.
//
// The route used is that of the longest prefix, with the lowest metric, the
// first of that metric whose next hops are not all dead. A next hop of it
// without a gateway (one member of a multipath route) is returned as addr
// over that member's interface. An IPv4-mapped addr is looked up among the
// IPv6 routes, as the kernel looks up such a gateway.
func (t *MainTable) Resolve(addr netip.Addr) []fib.NextHop {
	if t == nil || !addr.IsValid() || addr.Zone() != "" || addr.IsLinkLocalUnicast() {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	fam := familyIndex(addr)
	var best *mainRoute
	for bits := addr.BitLen(); bits > 0; bits-- {
		if t.lengths[fam][bits] == 0 {
			continue
		}
		rs := t.routes[netip.PrefixFrom(addr, bits).Masked()]
		r := used(rs)
		if r == nil {
			continue
		}
		if r.onLink() || addr.Is4() && slices.ContainsFunc(rs, func(r mainRoute) bool { return r.onLink() }) {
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

// onLink reports whether r is a unicast route without a gateway.
func (r *mainRoute) onLink() bool {
	if r.typ != unix.RTN_UNICAST || len(r.hops) == 0 {
		return false
	}
	return !slices.ContainsFunc(r.hops, func(h mainHop) bool { return h.gw.IsValid() })
}

// via are r's live next hops for a route to addr, or nil if r is not one to
// resolve over.
func (r *mainRoute) via(addr netip.Addr) []fib.NextHop {
	if r.typ != unix.RTN_UNICAST || r.opaque {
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
		out = append(out, fib.NextHop{Gw: gw, Ifindex: h.ifindex, Weight: h.weight})
	}
	return out
}

// HasLink reports whether a route of the table has a next hop over ifindex;
// with live, one that is not dead.
func (t *MainTable) HasLink(ifindex int, live bool) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if live {
		return t.live[ifindex] > 0
	}
	return t.links[ifindex] > 0
}

func familyIndex(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// Update applies a route event and returns the prefix whose routes it
// changed, if any. Events of other tables, of Vinbero's routes, of routes
// with a TOS or a source prefix, and of the default route, which no next hop
// is resolved over, change nothing.
func (t *MainTable) Update(u mainUpdate) (netip.Prefix, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.log != nil {
		t.log = append(t.log, u)
	}
	return t.updateLocked(u)
}

func (t *MainTable) updateLocked(u mainUpdate) (netip.Prefix, bool) {
	p, r, ok := copiedRoute(&u.msg)
	if !ok {
		return netip.Prefix{}, false
	}
	switch {
	case u.typ == unix.RTM_NEWROUTE && u.msg.family == unix.AF_INET6:
		t.setLocked(p, r) // the event has every sibling's next hop
	case u.typ == unix.RTM_NEWROUTE:
		t.addIPv4Locked(p, r, u.nlflags)
	case u.typ == unix.RTM_DELROUTE && u.msg.family == unix.AF_INET6:
		t.removeHopsLocked(p, r) // an event of one sibling has its next hop only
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
	r := mainRoute{metric: msg.metric, typ: msg.typ, opaque: msg.encap || msg.onlink, hops: msg.hops}
	if r.typ == unix.RTN_UNICAST && len(r.hops) == 0 {
		r.opaque = true // over a nexthop object the event does not spell out
	}
	return msg.dst, r, true
}

// metricRange is where p's routes of metric are in rs: from i up to j.
func metricRange(rs []mainRoute, metric int) (i, j int) {
	i, _ = slices.BinarySearchFunc(rs, metric, func(e mainRoute, m int) int { return e.metric - m })
	j = i
	for j < len(rs) && rs[j].metric == metric {
		j++
	}
	return i, j
}

// setLocked makes r p's only route of its metric.
func (t *MainTable) setLocked(p netip.Prefix, r mainRoute) {
	rs := t.routes[p]
	i, j := metricRange(rs, r.metric)
	for _, old := range rs[i:j] {
		t.countLinks(old, -1)
	}
	t.putLocked(p, slices.Replace(rs, i, j, r), len(rs))
	t.countLinks(r, 1)
}

// addIPv4Locked adds r to p's routes as the kernel does: in place of the
// first route of its metric (NLM_F_REPLACE), after the last one
// (NLM_F_APPEND), or before the first.
func (t *MainTable) addIPv4Locked(p netip.Prefix, r mainRoute, nlflags uint16) {
	rs := t.routes[p]
	n := len(rs)
	i, j := metricRange(rs, r.metric)
	switch {
	case nlflags&unix.NLM_F_REPLACE != 0 && i < j:
		t.countLinks(rs[i], -1)
		rs[i] = r
	case nlflags&unix.NLM_F_APPEND != 0:
		rs = slices.Insert(rs, j, r)
	default:
		rs = slices.Insert(rs, i, r)
	}
	t.putLocked(p, rs, n)
	t.countLinks(r, 1)
}

// removeIPv4Locked removes the first of p's routes that is r.
func (t *MainTable) removeIPv4Locked(p netip.Prefix, r mainRoute) {
	rs := t.routes[p]
	i, j := metricRange(rs, r.metric)
	for k := i; k < j; k++ {
		if rs[k].typ == r.typ && slices.EqualFunc(rs[k].hops, r.hops, sameHop) {
			t.countLinks(rs[k], -1)
			t.putLocked(p, slices.Delete(rs, k, k+1), len(rs))
			return
		}
	}
}

// removeHopsLocked removes from p's route with r's metric the next hops of
// r, and the route when none is left or r has none.
func (t *MainTable) removeHopsLocked(p netip.Prefix, r mainRoute) {
	rs := t.routes[p]
	i, j := metricRange(rs, r.metric)
	if i == j {
		return
	}
	old := rs[i]
	kept := slices.DeleteFunc(slices.Clone(old.hops), func(h mainHop) bool {
		return slices.ContainsFunc(r.hops, func(d mainHop) bool { return sameHop(d, h) })
	})
	t.countLinks(old, -1)
	if len(r.hops) > 0 && len(kept) > 0 {
		old.hops = kept
		rs[i] = old
		t.countLinks(old, 1)
		return
	}
	t.putLocked(p, slices.Delete(rs, i, j), len(rs))
}

func sameHop(a, b mainHop) bool { return a.gw == b.gw && a.ifindex == b.ifindex }

// putLocked stores rs as p's routes, which numbered before.
func (t *MainTable) putLocked(p netip.Prefix, rs []mainRoute, before int) {
	fam := familyIndex(p.Addr())
	switch {
	case len(rs) == 0 && before > 0:
		delete(t.routes, p)
		t.lengths[fam][p.Bits()]--
		return
	case len(rs) > 0 && before == 0:
		t.lengths[fam][p.Bits()]++
	}
	if len(rs) > 0 {
		t.routes[p] = rs
	}
}

func (t *MainTable) countLinks(r mainRoute, n int) {
	for _, h := range r.hops {
		if h.ifindex <= 0 {
			continue
		}
		addCount(t.links, h.ifindex, n)
		if !h.dead {
			addCount(t.live, h.ifindex, n)
		}
	}
}

func addCount(m map[int]int, k, n int) {
	if m[k] += n; m[k] <= 0 {
		delete(m, k)
	}
}

// beginListing starts recording the events that arrive while the table is
// listed.
func (t *MainTable) beginListing() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.log = []mainUpdate{}
}

// endListing replaces the table by the routes listed, in the order listed,
// with the events that arrived since beginListing applied on top, and returns
// the prefixes whose routes differ from before, the default route left out.
// With ok false (the listing failed), the table stays as it was and stops
// recording.
func (t *MainTable) endListing(listed []mainMsg, ok bool) []netip.Prefix {
	t.mu.Lock()
	defer t.mu.Unlock()
	events := t.log
	t.log = nil
	if !ok {
		return nil
	}
	old := t.routes
	t.routes = make(map[netip.Prefix][]mainRoute, len(old))
	t.lengths = [2][129]int{}
	clear(t.links)
	clear(t.live)
	for i := range listed {
		if p, r, ok := copiedRoute(&listed[i]); ok {
			t.addIPv4Locked(p, r, unix.NLM_F_APPEND) // a dump lists the routes of a metric in order
		}
	}
	for _, u := range events {
		t.updateLocked(u)
	}
	return changedPrefixes(old, t.routes)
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
	return a.metric == b.metric && a.typ == b.typ && a.opaque == b.opaque && slices.Equal(a.hops, b.hops)
}

// prefixes are the prefixes of the table (tests).
func (t *MainTable) prefixes() []netip.Prefix {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return slices.Collect(maps.Keys(t.routes))
}
