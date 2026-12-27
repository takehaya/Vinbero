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
		if w.loading || w.keys[a.Name] || w.view.links[a.Index] != "" {
			w.applyLocked(func(v *hostView) { w.link(v, &a, removed) })
		}
	})
	if removed || a.RawFlags&unix.IFF_UP == 0 {
		eachWatch(&f.routes, func(w *hostWatch) {
			w.applyLocked(func(v *hostView) {
				for k := range v.byLink[a.Index] {
					r := v.candidates[k.key][k.metric]
					if removed || r.Family == unix.AF_INET {
						v.route(k.key, r, true)
					}
				}
			})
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
type routeMetric struct {
	key    string
	metric int
}

func (v *hostView) route(key string, r netlink.Route, removed bool) {
	routes := v.candidates[key]
	if routes == nil {
		routes = map[int]netlink.Route{}
		v.candidates[key] = routes
	}
	k := routeMetric{key, r.Priority}
	if old, ok := routes[r.Priority]; ok {
		delete(v.byLink[old.LinkIndex], k)
		if len(v.byLink[old.LinkIndex]) == 0 {
			delete(v.byLink, old.LinkIndex)
		}
	}
	if removed || r.Type != unix.RTN_UNICAST {
		delete(routes, r.Priority)
	} else {
		routes[r.Priority] = r
		if v.byLink[r.LinkIndex] == nil {
			v.byLink[r.LinkIndex] = map[routeMetric]bool{}
		}
		v.byLink[r.LinkIndex][k] = true
	}
	var best *v1.PluginKernelRoute
	for metric, x := range routes {
		if best != nil && uint32(metric) >= best.Metric {
			continue
		}
		best = &v1.PluginKernelRoute{Protocol: uint32(x.Protocol), Metric: uint32(metric)}
		if len(x.Gw) != 0 {
			best.Nexthop = x.Gw.String()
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
			w.applyLocked(func(v *hostView) { v.route(key, u.Route, u.Type == unix.RTM_DELROUTE) })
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
