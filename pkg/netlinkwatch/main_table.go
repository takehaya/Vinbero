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
// is resolved over it. Routes with a TOS or a source prefix are left out too,
// as a gateway is looked up without either, and so are the routes to IPv6
// link-local networks, as a link-local next hop is not resolved.
//
// WatchMainRoutes keeps it current from route events, which it decodes
// itself (decodeMainMsg), and lists the table again when events may have been
// missed, and when a link that some route of the copy goes over is deleted or
// set up or down: the kernel then removes or revives IPv4 routes without an
// event (followLinks).
type MainTable struct {
	mu sync.RWMutex
	mainState
	// log holds the events that arrive while the table is listed, to be
	// applied again on top of the listing (nil when it is not listed).
	log []mainUpdate
}

// mainState is what a MainTable holds of the routes.
type mainState struct {
	// routes are the routes of each prefix, by metric, and of one metric in
	// the kernel's order. For IPv4 the first is used and the others are
	// alternatives (`ip route append`). For IPv6 the routes of a metric that
	// can be ECMP siblings (ecmp) are one route with the next hops of all of
	// them; the others, such as a connected route, are routes of their own.
	routes map[netip.Prefix][]mainRoute
	// lengths counts the prefixes of each length, by family (0 IPv4, 1 IPv6),
	// so a lookup tries only the lengths some prefix has.
	lengths [2][129]int
	// links and live count the next hops over each interface, all of them
	// and those that are not dead.
	links, live map[int]int
}

// mainUpdate is a route event.
type mainUpdate struct {
	typ     uint16 // RTM_NEWROUTE or RTM_DELROUTE
	nlflags uint16
	msg     mainMsg
}

// mainRoute is one route of a prefix. protocol, scope and prefsrc tell
// apart IPv4 routes of one metric that differ in those only. nhid is set for
// a route over a nexthop object, whose next hops the kernel spells out in its
// events and listings unless net.ipv4.nexthop_compat_mode is off; without
// them it has no next hop the copy knows, and is not resolved over.
type mainRoute struct {
	metric   int
	typ      int
	protocol int
	scope    int
	prefsrc  netip.Addr
	nhid     bool
	hops     []mainHop
}

// mainHop is a next hop of a route: the gateway (zero on link) and the
// interface. opaque is set for a next hop with an encapsulation, which a
// route over its gateway would leave out, or with the onlink flag, whose
// gateway the kernel takes only with that flag; a route with such a next hop
// is not resolved over.
type mainHop struct {
	gw      netip.Addr
	ifindex int
	weight  int
	dead    bool
	opaque  bool
}

// NewMainTable returns an empty table.
func NewMainTable() *MainTable { return &MainTable{mainState: newMainState()} }

func newMainState() mainState {
	return mainState{routes: make(map[netip.Prefix][]mainRoute), links: make(map[int]int), live: make(map[int]int)}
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
	return r.typ == unix.RTN_UNICAST && !r.nhid && r.protocol != unix.RTPROT_RA && len(r.hops) > 0 &&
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
// with a TOS or a source prefix or to a link-local network, and of the
// default route, which no next hop is resolved over, change nothing.
func (t *MainTable) Update(u mainUpdate) (netip.Prefix, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.log != nil {
		t.log = append(t.log, u)
	}
	return t.updateLocked(u)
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
		metric: msg.metric, typ: msg.typ, protocol: msg.protocol, scope: msg.scope, prefsrc: msg.prefsrc,
		nhid: msg.nhid, hops: msg.hops,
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
func metricRange(rs []mainRoute, metric int) (i, j int) {
	i, _ = slices.BinarySearchFunc(rs, metric, func(e mainRoute, m int) int { return e.metric - m })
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
// refuses a second one.
func (t *mainState) addIPv4Locked(p netip.Prefix, r mainRoute, nlflags uint16) {
	rs := t.routes[p]
	n := len(rs)
	i, j := metricRange(rs, r.metric)
	switch {
	case nlflags&unix.NLM_F_REPLACE != 0 && i < j:
		t.countLinks(rs[i], -1)
		rs[i] = r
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
	return a.typ == b.typ && a.protocol == b.protocol && a.scope == b.scope && a.prefsrc == b.prefsrc &&
		a.nhid == b.nhid && slices.EqualFunc(a.hops, b.hops, sameIPv4Hop)
}

func sameIPv4Hop(a, b mainHop) bool {
	return sameHop(a, b) && a.weight == b.weight && a.opaque == b.opaque
}

// addIPv6Locked adds r to p's routes as the kernel does. A route that can be
// a sibling (ecmp) takes the place of the siblings of its metric, as the
// event of one has the next hops of all of them; any other takes the place
// of the route of its metric over the same next hops, which the kernel holds
// once. NLM_F_REPLACE replaces the first route of the metric that is a
// sibling, or not, as r is. Otherwise r goes after the routes of its metric.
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
		return !e.ecmp() && sameIPv6Hops(e, r)
	})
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
// of r's metric that is not a sibling and goes over r's next hops, or, for r
// without any (as a blackhole route is), the first of r's type.
func (t *mainState) removeIPv6Locked(p netip.Prefix, r mainRoute) {
	rs := t.routes[p]
	i, j := metricRange(rs, r.metric)
	k := slices.IndexFunc(rs[i:j], func(e mainRoute) bool {
		if r.ecmp() {
			return e.ecmp()
		}
		return !e.ecmp() && e.typ == r.typ && (len(r.hops) == 0 || sameIPv6Hops(e, r))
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
	return a.ifindex - b.ifindex
}

func sameIPv6Hops(a, b mainRoute) bool { return slices.EqualFunc(a.hops, b.hops, sameHop) }

func sameHop(a, b mainHop) bool { return a.gw == b.gw && a.ifindex == b.ifindex }

// putLocked stores rs as p's routes, which numbered before.
func (t *mainState) putLocked(p netip.Prefix, rs []mainRoute, before int) {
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

func (t *mainState) countLinks(r mainRoute, n int) {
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
// The table is built from the listing before it is locked, so that Resolve
// does not wait for that. With ok false (the listing failed), the table stays
// as it was and stops recording.
func (t *MainTable) endListing(listed []mainMsg, ok bool) []netip.Prefix {
	if !ok {
		t.mu.Lock()
		t.log = nil
		t.mu.Unlock()
		return nil
	}
	fresh := newMainState()
	for i := range listed {
		p, r, ok := copiedRoute(&listed[i])
		switch {
		case !ok:
		case listed[i].family == unix.AF_INET6:
			fresh.addIPv6Locked(p, r, 0) // a dump has the siblings of a metric in one message
		default:
			fresh.addIPv4Locked(p, r, unix.NLM_F_APPEND) // a dump lists the routes of a metric in order
		}
	}
	t.mu.Lock()
	for _, u := range t.log {
		fresh.updateLocked(u)
	}
	t.log = nil
	old := t.routes
	t.mainState = fresh
	t.mu.Unlock()
	t.mu.RLock()
	defer t.mu.RUnlock()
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
	return a.metric == b.metric && sameIPv4Route(a, b) && slices.Equal(a.hops, b.hops)
}

// prefixes are the prefixes of the table (tests).
func (t *MainTable) prefixes() []netip.Prefix {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return slices.Collect(maps.Keys(t.routes))
}
