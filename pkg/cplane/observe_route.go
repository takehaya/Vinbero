package cplane

import (
	"errors"
	"net"
	"net/netip"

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

// A covering route proves absence. A more specific route can hide the
// exact match, as can another policy table or a rejecting route.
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
	if errors.Is(err, unix.ENETUNREACH) {
		// A more specific throw at the network address also returns
		// ENETUNREACH. Keep the single lookup for the default probes
		// and for host routes, which cannot have a longer prefix.
		return nil, p.Bits() == 0 || p.Bits() == p.Addr().BitLen()
	}
	if err != nil || len(routes) != 1 {
		return nil, false
	}
	r := &routes[0]
	if uint32(r.Table) != table {
		return nil, r.Table == unix.RT_TABLE_MAIN
	}
	q := routeNetwork(r)
	if q == p && r.Type == unix.RTN_UNICAST {
		return routeState(r), true
	}
	return nil, q.IsValid() && q.Bits() < p.Bits()
}

func routeState(r *netlink.Route) *v1.PluginKernelRoute {
	gw, via := r.Gw, r.Via
	for _, leg := range r.MultiPath {
		if leg.Flags&unix.RTNH_F_DEAD == 0 {
			gw, via = leg.Gw, leg.Via
			break
		}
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
	family := unix.AF_UNSPEC
	for p := range wanted {
		af := netlink.FAMILY_V6
		if p.Addr().Is4() {
			af = netlink.FAMILY_V4
		}
		if family != unix.AF_UNSPEC && family != af {
			family = unix.AF_UNSPEC
			break
		}
		family = af
	}
	best := map[netip.Prefix]*v1.PluginKernelRoute{}
	err := f.dump(family, table, func(r *netlink.Route) {
		p := routeNetwork(r)
		if wanted[p] == nil || r.Type != unix.RTN_UNICAST || r.Flags&unix.RTNH_F_DEAD != 0 {
			return
		}
		if b := best[p]; b == nil || b.Metric > uint32(r.Priority) {
			best[p] = routeState(r)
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
