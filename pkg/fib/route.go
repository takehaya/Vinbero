// Package fib installs and removes routes in the kernel forwarding
// information base on behalf of BGP-learned prefixes. Vinbero's XDP data
// plane resolves next hops with bpf_fib_lookup, which reads the kernel
// FIB -- so an IPv6 unicast route received over BGP must be pushed into
// the kernel routing table for the data plane to use it.
//
// Every route written here is in the main table, tagged with RTPROT_BGP and
// has the metric RouteMetric, which is reserved for Vinbero there. The metric
// tells Vinbero's routes from everyone else's; the protocol alone does not,
// since other BGP daemons tag theirs with RTPROT_BGP too. An operator lists
// them with `ip -6 route show proto bgp metric 986`.
//
// Nothing tells the routes of two vinberod apart, and each removes those it
// finds when it starts or stops, so a vinberod that receives unicast routes
// must be the only one with BGP enabled in its network namespace.
package fib

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// routeProtocol marks every FIB entry Vinbero installs as BGP-originated.
const routeProtocol = netlink.RouteProtocol(unix.RTPROT_BGP)

// RouteMetric is the metric of every route Vinbero installs. No other program
// may use it in the main table, whatever the protocol of its routes. The
// kernel keeps routes to one prefix with different metrics apart, so replacing
// or deleting a route with this metric leaves the others in place. Within one
// metric it does not: a replace ignores the protocol, and IPv6 can join the
// routes into one multipath route that a delete removes whole.
//
// It is below 1024, the metric an IPv6 route gets when none is given, so a
// BGP route is used before such a route to the same prefix, and above the
// metrics of connected routes (256) and of the usual routing daemons.
const RouteMetric = 986

// NextHop is one way out for a prefix. At least one of Gw and Ifindex must
// be set: with neither there is nothing for the kernel to resolve the hop
// against. (A route with no next hop at all is a different thing and is
// expressed by leaving Route.NextHops empty.)
//
// Weight is the natural 1-based share the kernel documents, NOT the
// rtnh_hops value carried on the wire, which is one less. The conversion
// happens at the netlink boundary so nothing above it has to remember that
// a weight of 1 is encoded as 0. Any weight at or below 1 is read as an
// equal share: a zero weight would mean a next hop that takes no traffic,
// which no caller means by leaving the field unset, and clamping a negative
// one is safer than letting it underflow into an enormous share.
type NextHop struct {
	Gw      netip.Addr // zero value => on-link via Ifindex, which is then required
	Ifindex int        // 0 = let the kernel resolve it from Gw, which is then required
	Weight  int        // <= 1 = an equal share
}

// resolveNextHop validates nh, resolves any interface zone on a gateway when
// Ifindex is unset, enforces that link-local gateways carry an egress
// interface, and strips any zone so AsSlice() produces a wire-ready IP.
func resolveNextHop(nh NextHop, i int, resolveIface func(string) (int, error)) (netip.Addr, int, error) {
	if !nh.Gw.IsValid() && nh.Ifindex == 0 {
		return netip.Addr{}, 0, fmt.Errorf("fib: next hop %d has neither a gateway nor an interface", i)
	}
	ifindex := nh.Ifindex
	if !nh.Gw.IsValid() {
		return netip.Addr{}, ifindex, nil
	}
	zone := nh.Gw.Zone()
	gw := nh.Gw.WithZone("").Unmap()
	if ifindex == 0 && zone != "" {
		idx, err := resolveIface(zone)
		if err != nil {
			return netip.Addr{}, 0, fmt.Errorf("fib: next hop %d resolve interface %q: %w", i, zone, err)
		}
		ifindex = idx
	}
	if gw.Is6() && gw.IsLinkLocalUnicast() && ifindex == 0 {
		return netip.Addr{}, 0, fmt.Errorf("fib: next hop %d link-local IPv6 gateway %s requires an interface or zone", i, nh.Gw)
	}
	return gw, ifindex, nil
}

func defaultResolveIface(name string) (int, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifi.Index, nil
}

// encodeNextHopDest maps a validated, zone-free gateway onto either a plain
// RTA_GATEWAY (same family) or RFC 8950 RTA_VIA (IPv4 prefix over IPv6 next
// hop, which Linux rejects with EINVAL if placed in RTA_GATEWAY).
func encodeNextHopDest(prefix netip.Prefix, gw netip.Addr) (net.IP, netlink.Destination) {
	if !gw.IsValid() {
		return nil, nil
	}
	if prefix.Addr().Is4() && gw.Is6() {
		return nil, &netlink.Via{
			AddrFamily: unix.AF_INET6,
			Addr:       net.IP(gw.AsSlice()),
		}
	}
	return net.IP(gw.AsSlice()), nil
}

func decodeNextHopDest(gw net.IP, via netlink.Destination) netip.Addr {
	if len(gw) > 0 {
		if a, ok := netip.AddrFromSlice(gw); ok {
			return a.Unmap()
		}
	}
	if v, ok := via.(*netlink.Via); ok && v != nil && len(v.Addr) > 0 {
		if a, ok := netip.AddrFromSlice(v.Addr); ok {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}

// Route is a kernel FIB entry Vinbero manages for a BGP-learned prefix. Its
// table, protocol and metric are fixed (see the package comment).
type Route struct {
	Prefix netip.Prefix
	// NextHops is empty for a directly connected route, one element for an
	// ordinary route, and several for a multipath one. A single next hop is
	// deliberately encoded as a plain gateway rather than a one-element
	// multipath: that is the form the kernel hands back, so encoding it any
	// other way would make a route stop comparing equal to itself after a
	// round trip.
	NextHops []NextHop
}

// weightToHops converts a natural 1-based weight to the rtnh_hops value the
// kernel expects.
func weightToHops(weight int) int {
	if weight <= 1 {
		return 0
	}
	return weight - 1
}

// Injector installs and removes routes in the kernel FIB. Implementations
// must be safe for concurrent use.
type Injector interface {
	// Add installs r, replacing any existing Vinbero-owned route for the
	// same prefix. It is idempotent: re-adding an identical route is a
	// no-op from the caller's perspective.
	Add(r Route) error
	// Delete removes the Vinbero-owned route for prefix, and no other route
	// to it. Deleting a prefix that has none is not an error.
	Delete(prefix netip.Prefix) error
	// List returns every Vinbero-owned route, an earlier run's included.
	List() ([]Route, error)
}

// KernelInjector is the production Injector backed by netlink.
type KernelInjector struct{}

var _ Injector = (*KernelInjector)(nil)

// NewKernelInjector returns an Injector that writes to the live kernel
// routing table.
func NewKernelInjector() *KernelInjector { return &KernelInjector{} }

func (*KernelInjector) Add(r Route) error {
	nlRoute, err := toNetlinkRoute(r)
	if err != nil {
		return err
	}
	// RouteReplace is add-or-update: re-installing the same prefix
	// refreshes it in place instead of failing with EEXIST.
	if err := netlink.RouteReplace(nlRoute); err != nil {
		return fmt.Errorf("fib: add route %s: %w", r.Prefix, err)
	}
	return nil
}

func (*KernelInjector) Delete(prefix netip.Prefix) error {
	dst, err := prefixToIPNet(prefix)
	if err != nil {
		return err
	}
	if err := netlink.RouteDel(ownedRoute(dst)); err != nil {
		// ESRCH: the route is already gone. Treat Delete as idempotent
		// so a double-withdraw or a restart mid-teardown is harmless.
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return fmt.Errorf("fib: delete route %s: %w", prefix, err)
	}
	return nil
}

// List reads the main table in one dump of both families and decodes only
// where each route sends a packet (netlinksub), so a route of another
// program that the netlink library cannot decode, such as a seg6
// encapsulation with an HMAC TLV, does not fail the listing. Vinbero's own
// routes carry no encapsulation.
func (*KernelInjector) List() ([]Route, error) {
	nlRoutes, err := listComplete(func() ([]netlink.Route, error) {
		return netlinksub.ListTableProtocolRoutesNoEncap(netlink.FAMILY_ALL, unix.RT_TABLE_MAIN, routeProtocol)
	})
	if err != nil {
		return nil, fmt.Errorf("fib: list routes: %w", err)
	}
	out := make([]Route, 0, len(nlRoutes))
	for i := range nlRoutes {
		// The kernel has no filter for the metric.
		if nlRoutes[i].Priority != RouteMetric {
			continue
		}
		if r, ok := fromNetlinkRoute(&nlRoutes[i]); ok {
			out = append(out, r)
		}
	}
	return out, nil
}

// listAttempts bounds how often listComplete reads the routes.
const listAttempts = 5

// listComplete reads the routes again while the kernel interrupts the dump,
// which it does when another program changes the table meanwhile.
func listComplete(list func() ([]netlink.Route, error)) ([]netlink.Route, error) {
	var routes []netlink.Route
	var err error
	for range listAttempts {
		if routes, err = list(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return routes, err
}

// ownedRoute is a route to dst with the attributes that mark it as Vinbero's.
func ownedRoute(dst *net.IPNet) *netlink.Route {
	return &netlink.Route{
		Dst:      dst,
		Protocol: routeProtocol,
		Table:    unix.RT_TABLE_MAIN,
		Priority: RouteMetric,
	}
}

func toNetlinkRoute(r Route) (*netlink.Route, error) {
	return toNetlinkRouteWithResolver(r, defaultResolveIface)
}

func toNetlinkRouteWithResolver(r Route, resolveIface func(string) (int, error)) (*netlink.Route, error) {
	dst, err := prefixToIPNet(r.Prefix)
	if err != nil {
		return nil, err
	}
	nl := ownedRoute(dst)
	switch len(r.NextHops) {
	case 0:
	case 1:
		gw, ifindex, err := resolveNextHop(r.NextHops[0], 0, resolveIface)
		if err != nil {
			return nil, err
		}
		nl.Gw, nl.Via = encodeNextHopDest(r.Prefix, gw)
		nl.LinkIndex = ifindex
	default:
		nl.MultiPath = make([]*netlink.NexthopInfo, 0, len(r.NextHops))
		for i, nh := range r.NextHops {
			gw, ifindex, err := resolveNextHop(nh, i, resolveIface)
			if err != nil {
				return nil, err
			}
			nlGw, nlVia := encodeNextHopDest(r.Prefix, gw)
			nl.MultiPath = append(nl.MultiPath, &netlink.NexthopInfo{
				LinkIndex: ifindex,
				Hops:      weightToHops(nh.Weight),
				Gw:        nlGw,
				Via:       nlVia,
			})
		}
	}
	return nl, nil
}

func fromNetlinkRoute(nl *netlink.Route) (Route, bool) {
	// Without a Dst there is no prefix to report. The default route has one
	// (0.0.0.0/0 or ::/0).
	if nl.Dst == nil {
		return Route{}, false
	}
	prefix, ok := IPNetToPrefix(nl.Dst)
	if !ok {
		return Route{}, false
	}
	r := Route{Prefix: prefix}
	if len(nl.MultiPath) > 0 {
		for _, info := range nl.MultiPath {
			r.NextHops = append(r.NextHops, NextHop{
				Gw:      decodeNextHopDest(info.Gw, info.Via),
				Ifindex: info.LinkIndex,
				Weight:  info.Hops + 1,
			})
		}
		return r, true
	}
	if len(nl.Gw) > 0 || nl.Via != nil || nl.LinkIndex > 0 {
		r.NextHops = []NextHop{{
			Gw:      decodeNextHopDest(nl.Gw, nl.Via),
			Ifindex: nl.LinkIndex,
			Weight:  1,
		}}
	}
	return r, true
}

func prefixToIPNet(p netip.Prefix) (*net.IPNet, error) {
	if !p.IsValid() {
		return nil, fmt.Errorf("fib: invalid prefix %q", p)
	}
	addr := p.Masked().Addr()
	return &net.IPNet{
		IP:   net.IP(addr.AsSlice()),
		Mask: net.CIDRMask(p.Bits(), addr.BitLen()),
	}, nil
}

// IPNetToPrefix converts a kernel route destination (*net.IPNet) to a
// netip.Prefix, normalizing a 4-in-6 address to a plain IPv4 prefix. ok is
// false when the address cannot be represented as a netip.Addr.
func IPNetToPrefix(n *net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones), true
}
