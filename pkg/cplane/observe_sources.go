package cplane

import (
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/fib"
)

func (w *hostWatch) snapshot(v *hostView) error {
	switch w.t.name {
	case "link":
		links, err := w.feed.Links()
		for _, l := range links {
			w.link(v, l.Attrs(), false)
		}
		return err
	case "peer":
		return w.feed.Peers(w.ctx, func(p bgp.PeerStatus) {
			if w.keys[p.Neighbor] {
				v.peer(p)
			}
		})
	}
	tables := make(map[uint32]map[netip.Prefix][]string)
	for name, grants := range w.routes {
		id := w.feed.Table(name)
		if id == 0 {
			continue
		}
		if tables[id] == nil {
			tables[id] = map[netip.Prefix][]string{}
		}
		for p, k := range grants {
			tables[id][p] = append(tables[id][p], k)
		}
	}
	w.o.mu.Lock()
	w.tables = tables
	w.o.mu.Unlock()
	for id, keys := range tables {
		routes, err := w.feed.Routes(unix.AF_UNSPEC, id)
		if err != nil {
			return err
		}
		for _, r := range routes {
			for _, key := range keys[routeNetwork(r)] {
				v.route(key, r, false)
			}
		}
	}
	return nil
}

func (w *hostWatch) link(v *hostView, a *netlink.LinkAttrs, removed bool) {
	if old := v.links[a.Index]; old != "" && (removed || a.Name != old) {
		delete(v.links, a.Index)
		v.set(old, nil)
	}
	if !removed && w.keys[a.Name] {
		v.links[a.Index] = a.Name
		v.set(a.Name, &v1.PluginLinkState{Oper: a.OperState.String(), Ifindex: uint32(a.Index)})
	}
}

func (f *HostFeed) Link(a netlink.LinkAttrs, removed bool) {
	eachWatch(&f.links, func(w *hostWatch) {
		if w.loading && !w.keys[a.Name] {
			w.touch(a.Index)
			return
		}
		if w.keys[a.Name] || !w.loading && w.view.links[a.Index] != "" {
			delete(w.touched, a.Index)
			w.applyLocked(func(v *hostView) { w.link(v, &a, removed) })
		}
	})
	if removed || a.RawFlags&unix.IFF_UP == 0 {
		eachWatch(&f.routes, func(w *hostWatch) {
			if w.loading {
				w.touch(a.Index)
				return
			}
			for k := range w.view.byLink[a.Index] {
				r := w.view.candidates[k.key][k.id]
				if removed || r.Family == unix.AF_INET {
					w.view.route(k.key, *r, true)
				}
			}
			w.o.signalLocked()
		})
	}
}

func routeNetwork(r netlink.Route) netip.Prefix {
	if r.Dst == nil || r.Flags&unix.RTM_F_CLONED != 0 {
		return netip.Prefix{}
	}
	p, _ := fib.IPNetToPrefix(r.Dst)
	return p.Masked()
}

// Keep the other metrics for this prefix so a deletion can reveal the
// fallback without a table dump. A link deletion may omit DELROUTE.
type routeID struct {
	link, metric, tos int
	src, gw           string
	protocol          netlink.RouteProtocol
}

func routeIdentity(r netlink.Route) routeID {
	return routeID{r.LinkIndex, r.Priority, r.Tos, r.Src.String(), r.Gw.String(), r.Protocol}
}

type routeMetric struct {
	key string
	id  routeID
}

func (v *hostView) drop(key string, id routeID) {
	delete(v.candidates[key], id)
	delete(v.byLink[id.link], routeMetric{key, id})
	if len(v.byLink[id.link]) == 0 {
		delete(v.byLink, id.link)
	}
}

// IPv6 DELROUTE can name one leg of a multipath NEWROUTE.
func eachLeg(r netlink.Route, visit func(netlink.Route)) {
	if len(r.MultiPath) == 0 {
		visit(r)
		return
	}
	legs := r.MultiPath
	r.MultiPath = nil
	for _, leg := range legs {
		r.LinkIndex, r.Gw = leg.LinkIndex, leg.Gw
		visit(r)
	}
}

func (v *hostView) route(key string, r netlink.Route, removed bool) {
	routes := v.candidates[key]
	if routes == nil {
		routes = map[routeID]*netlink.Route{}
		v.candidates[key] = routes
	}
	eachLeg(r, func(leg netlink.Route) {
		id := routeIdentity(leg)
		if removed || leg.Type != unix.RTN_UNICAST {
			v.drop(key, id)
			return
		}
		routes[id] = &leg
		if v.byLink[leg.LinkIndex] == nil {
			v.byLink[leg.LinkIndex] = map[routeMetric]bool{}
		}
		v.byLink[leg.LinkIndex][routeMetric{key, id}] = true
	})
	var best *v1.PluginKernelRoute
	for _, x := range routes {
		metric, gw := uint32(x.Priority), ""
		if len(x.Gw) != 0 {
			gw = x.Gw.String()
		}
		if best == nil || metric < best.Metric || metric == best.Metric && (gw < best.Nexthop || gw == best.Nexthop && uint32(x.Protocol) < best.Protocol) {
			best = &v1.PluginKernelRoute{Protocol: uint32(x.Protocol), Metric: metric, Nexthop: gw}
		}
	}
	if best == nil {
		v.set(key, nil)
		return
	}
	v.set(key, best)
}

func (f *HostFeed) Route(u netlink.RouteUpdate) {
	eachWatch(&f.routes, func(w *hostWatch) {
		keys := w.tables[uint32(u.Table)]
		if keys == nil {
			return
		}
		for _, key := range keys[routeNetwork(u.Route)] {
			w.applyLocked(func(v *hostView) {
				if u.Type == unix.RTM_NEWROUTE && u.NlFlags&unix.NLM_F_REPLACE != 0 {
					for id := range v.candidates[key] {
						if id.metric == u.Priority && id.tos == u.Tos {
							v.drop(key, id)
						}
					}
				}
				v.route(key, u.Route, u.Type == unix.RTM_DELROUTE)
			})
		}
	})
}

func (v *hostView) peer(p bgp.PeerStatus) {
	if p.SessionState == "" {
		v.set(p.Neighbor, nil)
		return
	}
	state := &v1.PluginPeerState{State: p.SessionState}
	for _, family := range p.Families {
		state.Families = append(state.Families, string(family))
	}
	slices.Sort(state.Families)
	v.set(p.Neighbor, state)
}

func (f *HostFeed) Peer(addr string, status func() bgp.PeerStatus) {
	eachWatch(&f.peers, func(w *hostWatch) {
		if w.keys[addr] {
			p := status()
			w.applyLocked(func(v *hostView) { v.peer(p) })
		}
	})
}

// During a dump the previous name of an interface may still be unknown.
// Keep only its index, then check it against just the granted snapshot.
func (w *hostWatch) touch(index int) {
	if w.touched == nil {
		w.touched = map[int]bool{}
	}
	if len(w.touched) >= 65536 {
		w.again = true
		return
	}
	w.touched[index] = true
}

// Prune runs on the local-prefix watcher's coalesced device check. A
// disappearance removes only the exact candidate present before listing.
// A concurrent NEWROUTE always installs a new pointer.
func (f *HostFeed) Prune(index int) {
	type check struct {
		w *hostWatch
		k routeMetric
		r *netlink.Route
	}
	byTable := map[uint32][]check{}
	eachWatch(&f.routes, func(w *hostWatch) {
		if w.loading {
			w.touch(index)
			return
		}
		for k := range w.view.byLink[index] {
			r := w.view.candidates[k.key][k.id]
			table := uint32(r.Table)
			byTable[table] = append(byTable[table], check{w, k, r})
		}
	})
	for id, checks := range byTable {
		routes, err := f.LinkRoutes(id, index)
		if err != nil {
			f.ResyncKernel(false)
			return
		}
		seen := map[netip.Prefix]map[routeID]bool{}
		for _, c := range checks {
			seen[routeNetwork(*c.r)] = map[routeID]bool{}
		}
		for _, r := range routes {
			if ids := seen[routeNetwork(r)]; ids != nil {
				eachLeg(r, func(leg netlink.Route) { ids[routeIdentity(leg)] = true })
			}
		}
		for _, c := range checks {
			if seen[routeNetwork(*c.r)][c.k.id] {
				continue
			}
			w := c.w
			w.o.mu.Lock()
			if w.loading {
				w.touch(index)
			} else if w.ctx.Err() == nil && w.view.candidates[c.k.key][c.k.id] == c.r {
				w.view.route(c.k.key, *c.r, true)
				w.o.signalLocked()
			}
			w.o.mu.Unlock()
		}
	}
}
