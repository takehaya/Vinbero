package cplane

import (
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// Only undecided lookups need a dump. Group those prefixes by table,
// including registrations that name the same table through different VRFs.
type unresolvedRoutes map[uint32]map[netip.Prefix][]*hostEntry

func (f *HostFeed) readPrefix(e *hostEntry, values hostValues, pending unresolvedRoutes) {
	table, index := f.device(e.vrf)
	f.mu.Lock()
	if len(e.observers) > 0 {
		f.setTableLocked(e, table)
	}
	f.mu.Unlock()
	if v, ok := f.readRoute(e.prefix, table, index); ok {
		values[e] = v
		return
	}
	if pending[table] == nil {
		pending[table] = map[netip.Prefix][]*hostEntry{}
	}
	pending[table][e.prefix] = append(pending[table][e.prefix], e)
}

func (f *HostFeed) setTableLocked(e *hostEntry, table uint32) {
	if e.table == table {
		return
	}
	delete(f.routes[e.routeKey], e)
	if len(f.routes[e.routeKey]) == 0 {
		delete(f.routes, e.routeKey)
	}
	e.table = table
	if table != 0 {
		if f.routes[e.routeKey] == nil {
			f.routes[e.routeKey] = map[*hostEntry]bool{}
		}
		f.routes[e.routeKey][e] = true
	}
}

func (f *HostFeed) device(name string) (uint32, int) {
	if name == vrf.GlobalVRFName {
		return unix.RT_TABLE_MAIN, 0
	}
	if f.vrfs != nil {
		return f.vrfs.DeviceTable(name)
	}
	return 0, 0
}

func routeNetwork(r *netlink.Route) netip.Prefix {
	if r.Dst == nil {
		return netip.Prefix{}
	}
	p, _ := fib.IPNetToPrefix(r.Dst)
	return p.Masked()
}

func (f *HostFeed) Route(u netlink.RouteUpdate) {
	k := routeKey{uint32(u.Table), routeNetwork(&u.Route)}
	f.mu.Lock()
	defer f.mu.Unlock()
	maps.Copy(f.dirty, f.routes[k])
}

// A shorter prefix in the same table proves absence. A throw can hide
// another unicast of the very same prefix, even for /0 or a host route.
// The lookup then reports ENETUNREACH or falls through to another table.
func (f *HostFeed) readRoute(p netip.Prefix, table uint32, index int) (proto.Message, bool) {
	if table == 0 {
		return nil, true
	}
	dst := net.IP(p.Addr().AsSlice())
	if p.Bits() == 0 {
		dst = net.IPv4(240, 0, 0, 1)
		if p.Addr().Is6() {
			dst = net.ParseIP("4000::1")
		}
	}
	routes, err := f.lookup(dst, &netlink.RouteGetOptions{FIBMatch: true, OifIndex: index})
	if err != nil || len(routes) != 1 || uint32(routes[0].Table) != table {
		return nil, false
	}
	r := &routes[0]
	q := routeNetwork(r)
	if q == p {
		if state := routeState(r); state != nil {
			return state, true
		}
	}
	return nil, q.IsValid() && q.Bits() < p.Bits()
}

func routeState(r *netlink.Route) *v1.PluginKernelRoute {
	if r.Type != unix.RTN_UNICAST || r.Flags&unix.RTNH_F_DEAD != 0 {
		return nil
	}
	gw, via := r.Gw, r.Via
	if len(r.MultiPath) > 0 {
		i := slices.IndexFunc(r.MultiPath, func(h *netlink.NexthopInfo) bool { return h.Flags&unix.RTNH_F_DEAD == 0 })
		if i < 0 {
			return nil
		}
		gw, via = r.MultiPath[i].Gw, r.MultiPath[i].Via
	}
	if v, ok := via.(*netlink.Via); ok {
		gw = v.Addr
	}
	state := &v1.PluginKernelRoute{Protocol: uint32(r.Protocol), Metric: uint32(r.Priority)}
	if gw != nil {
		state.Nexthop = gw.String()
	}
	return state
}

func (f *HostFeed) fallback(table uint32, wanted map[netip.Prefix][]*hostEntry, values hostValues) {
	family := -1
	lengths := map[uint8]bool{}
	for p := range wanted {
		lengths[uint8(p.Bits())] = true
		af := netlink.FAMILY_V6
		if p.Addr().Is4() {
			af = netlink.FAMILY_V4
		}
		if family < 0 {
			family = af
		} else if family != af {
			family = unix.AF_UNSPEC
		}
	}
	best := map[netip.Prefix]*v1.PluginKernelRoute{}
	err := f.dump(family, table, lengths, func(r *netlink.Route) {
		p := routeNetwork(r)
		if b := best[p]; wanted[p] == nil || b != nil && b.Metric <= uint32(r.Priority) {
			return
		}
		if state := routeState(r); state != nil {
			best[p] = state
		}
	})
	if err != nil {
		return
	}
	for p, entries := range wanted {
		for _, e := range entries {
			values[e] = nil
			if v := best[p]; v != nil {
				values[e] = v
			}
		}
	}
}
