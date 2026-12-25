package netlinkwatch

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
)

// MainTable is a copy of the IPv4 and IPv6 routes of the kernel's main table
// other than Vinbero's own (RTPROT_BGP with fib.RouteMetric), for resolving a
// BGP next hop over the routes of the other programs. Leaving Vinbero's routes
// out keeps a route from resolving over itself, or over another BGP route that
// is resolved over it. Routes with a TOS are left out too: a gateway is looked
// up without one.
//
// WatchMainRoutes keeps it current from the route events and lists the table
// again when events may have been missed, and when a link that some route of
// the copy goes over is deleted or set up or down: the kernel then removes or
// revives IPv4 routes without an event.
type MainTable struct {
	mu     sync.RWMutex
	routes map[netip.Prefix][]mainRoute // by prefix, lowest metric first
	// lengths counts the prefixes of each length, by family (0 IPv4, 1 IPv6),
	// so a lookup tries only the lengths some prefix has.
	lengths [2][129]int
	// links counts the routes with a next hop over each interface.
	links map[int]int
	// log holds the events that arrive while the table is listed, to be
	// applied again on top of the listing (nil when it is not listed).
	log []netlink.RouteUpdate
}

// mainRoute is one route of a prefix.
type mainRoute struct {
	metric int
	typ    int
	// opaque is a route not resolved over: one with an encapsulation, which a
	// route over its gateway would leave out, or one without a next hop the
	// copy knows, as a route over a nexthop object can be.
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
	return &MainTable{routes: make(map[netip.Prefix][]mainRoute), links: make(map[int]int)}
}

// Resolve returns the next hops of the route the main table, without
// Vinbero's routes, reaches addr over when that route goes over a gateway:
// the gateways and interfaces a route to a prefix behind addr is written
// with. It returns nil when the kernel takes addr itself as a gateway, or
// rejects it, and the caller gives it addr as before:
//
//   - addr is in a network the table reaches without a gateway (for IPv4, in
//     any such network, as the kernel accepts an IPv4 gateway in any of them),
//   - the most specific route is not a unicast route (blackhole,
//     unreachable, ...), or has an encapsulation, or no next hop is up,
//   - only the default route covers addr: a next hop is not resolved over it,
//   - addr is link-local or has a zone.
//
// A next hop of the route without a gateway (one member of a multipath route)
// is returned as addr over that member's interface.
func (t *MainTable) Resolve(addr netip.Addr) []fib.NextHop {
	if t == nil || !addr.IsValid() || addr.Zone() != "" || addr.IsLinkLocalUnicast() {
		return nil
	}
	addr = addr.Unmap()
	t.mu.RLock()
	defer t.mu.RUnlock()
	fam := familyIndex(addr)
	var best *mainRoute
	for bits := addr.BitLen(); bits > 0; bits-- {
		if t.lengths[fam][bits] == 0 {
			continue
		}
		rs := t.routes[netip.PrefixFrom(addr, bits).Masked()]
		if len(rs) == 0 {
			continue
		}
		r := &rs[0]
		if r.onLink() {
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

// HasLink reports whether a route of the table has a next hop over ifindex.
func (t *MainTable) HasLink(ifindex int) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.links[ifindex] > 0
}

func familyIndex(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// Update applies a route event and returns the prefix whose routes it
// changed, if any. Events of other tables and families, of Vinbero's routes
// and of routes with a TOS change nothing.
func (t *MainTable) Update(u netlink.RouteUpdate) (netip.Prefix, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.log != nil {
		t.log = append(t.log, u)
	}
	return t.updateLocked(u)
}

func (t *MainTable) updateLocked(u netlink.RouteUpdate) (netip.Prefix, bool) {
	p, r, ok := copiedRoute(&u.Route)
	if !ok {
		return netip.Prefix{}, false
	}
	switch u.Type {
	case unix.RTM_NEWROUTE:
		// An IPv4 route appended to a prefix and metric that has one is not
		// used while the first one is; an IPv6 event carries every next hop
		// of the route, an appended one too.
		if u.Family == unix.AF_INET && u.NlFlags&unix.NLM_F_APPEND != 0 && t.find(p, r.metric) >= 0 {
			return netip.Prefix{}, false
		}
		t.setLocked(p, r)
	case unix.RTM_DELROUTE:
		// An IPv6 event of one next hop removed from a multipath route
		// carries that next hop only.
		t.removeLocked(p, r)
	default:
		return netip.Prefix{}, false
	}
	return p, true
}

// copiedRoute is the part of nl the table keeps, and false for a route it
// does not keep.
func copiedRoute(nl *netlink.Route) (netip.Prefix, mainRoute, bool) {
	if nl.Table != unix.RT_TABLE_MAIN || (nl.Family != unix.AF_INET && nl.Family != unix.AF_INET6) ||
		nl.Dst == nil || nl.Tos != 0 || nl.Flags&unix.RTM_F_CLONED != 0 {
		return netip.Prefix{}, mainRoute{}, false
	}
	if nl.Protocol == unix.RTPROT_BGP && nl.Priority == fib.RouteMetric {
		return netip.Prefix{}, mainRoute{}, false
	}
	p, ok := fib.IPNetToPrefix(nl.Dst)
	if !ok {
		return netip.Prefix{}, mainRoute{}, false
	}
	r := mainRoute{metric: nl.Priority, typ: nl.Type, opaque: nl.Encap != nil}
	if len(nl.MultiPath) == 0 {
		if len(nl.Gw) > 0 || nl.Via != nil || nl.LinkIndex > 0 {
			r.hops = []mainHop{{gw: nextHopAddr(nl.Gw, nl.Via), ifindex: nl.LinkIndex, weight: 1,
				dead: nl.Flags&unix.RTNH_F_DEAD != 0}}
		}
	}
	for _, m := range nl.MultiPath {
		r.opaque = r.opaque || m.Encap != nil
		r.hops = append(r.hops, mainHop{gw: nextHopAddr(m.Gw, m.Via), ifindex: m.LinkIndex, weight: m.Hops + 1,
			dead: m.Flags&unix.RTNH_F_DEAD != 0})
	}
	if r.typ == unix.RTN_UNICAST && len(r.hops) == 0 {
		r.opaque = true // over a nexthop object the event does not spell out
	}
	return p.Masked(), r, true
}

func nextHopAddr(gw net.IP, via netlink.Destination) netip.Addr {
	if len(gw) > 0 {
		if a, ok := netip.AddrFromSlice(gw); ok {
			return a.Unmap()
		}
	}
	if v, ok := via.(*netlink.Via); ok && v != nil {
		if a, ok := netip.AddrFromSlice(v.Addr); ok {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}

// find returns the index of p's route with metric, or -1.
func (t *MainTable) find(p netip.Prefix, metric int) int {
	return slices.IndexFunc(t.routes[p], func(r mainRoute) bool { return r.metric == metric })
}

// setLocked makes r p's route with r's metric.
func (t *MainTable) setLocked(p netip.Prefix, r mainRoute) {
	rs := t.routes[p]
	if len(rs) == 0 {
		t.lengths[familyIndex(p.Addr())][p.Bits()]++
	}
	if i := t.find(p, r.metric); i >= 0 {
		t.countLinks(rs[i], -1)
		rs[i] = r
	} else {
		i, _ := slices.BinarySearchFunc(rs, r.metric, func(e mainRoute, m int) int { return e.metric - m })
		rs = slices.Insert(rs, i, r)
	}
	t.countLinks(r, 1)
	t.routes[p] = rs
}

// removeLocked removes from p's route with r's metric the next hops of r,
// and the route when none is left or r has none.
func (t *MainTable) removeLocked(p netip.Prefix, r mainRoute) {
	i := t.find(p, r.metric)
	if i < 0 {
		return
	}
	rs := t.routes[p]
	old := rs[i]
	t.countLinks(old, -1)
	kept := slices.DeleteFunc(slices.Clone(old.hops), func(h mainHop) bool {
		return slices.ContainsFunc(r.hops, func(d mainHop) bool { return d.gw == h.gw && d.ifindex == h.ifindex })
	})
	if len(r.hops) > 0 && len(kept) > 0 && len(kept) < len(old.hops) {
		old.hops = kept
		rs[i] = old
		t.countLinks(old, 1)
		return
	}
	if len(r.hops) > 0 && len(kept) == len(old.hops) {
		t.countLinks(old, 1) // another route of the same metric, which the copy does not keep
		return
	}
	rs = slices.Delete(rs, i, i+1)
	if len(rs) == 0 {
		delete(t.routes, p)
		t.lengths[familyIndex(p.Addr())][p.Bits()]--
		return
	}
	t.routes[p] = rs
}

func (t *MainTable) countLinks(r mainRoute, n int) {
	for _, h := range r.hops {
		if h.ifindex <= 0 {
			continue
		}
		t.links[h.ifindex] += n
		if t.links[h.ifindex] <= 0 {
			delete(t.links, h.ifindex)
		}
	}
}

// beginListing starts recording the events that arrive while the table is
// listed.
func (t *MainTable) beginListing() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.log = []netlink.RouteUpdate{}
}

// endListing replaces the table by the routes listed, with the events that
// arrived since beginListing applied on top, and returns the prefixes whose
// routes differ from before. With ok false (the listing failed), the table
// stays as it was and stops recording. With encapUnknown, the listing did not
// read encapsulations, and no listed route is resolved over until an event
// replaces it.
func (t *MainTable) endListing(listed []netlink.Route, ok, encapUnknown bool) []netip.Prefix {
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
	for i := range listed {
		if p, r, ok := copiedRoute(&listed[i]); ok && t.find(p, r.metric) < 0 {
			r.opaque = r.opaque || encapUnknown
			t.setLocked(p, r) // a later route of the same metric is an IPv4 alternative
		}
	}
	for _, u := range events {
		t.updateLocked(u)
	}
	return changedPrefixes(old, t.routes)
}

// changedPrefixes are the prefixes whose routes differ between a and b.
func changedPrefixes(a, b map[netip.Prefix][]mainRoute) []netip.Prefix {
	var out []netip.Prefix
	for p, ra := range a {
		if rb, ok := b[p]; !ok || !slices.EqualFunc(ra, rb, sameRoute) {
			out = append(out, p)
		}
	}
	for p := range b {
		if _, ok := a[p]; !ok {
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
