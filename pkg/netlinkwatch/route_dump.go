package netlinkwatch

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// dumpTableRoutes lists the routes of one routing table, of family
// (AF_INET, AF_INET6, or AF_UNSPEC for both), as netlinksub.ListTableRoutes
// does, but reads only what the watcher uses: the family, table, protocol,
// type, destination, output link and the output links of the next hops. The
// library's listing decodes every attribute and fails the whole listing on
// a route it cannot decode, such as one with an SRv6 encapsulation that
// carries an HMAC TLV; a table holding one would then never be read again,
// and no prefix of it withdrawn. The request asks for strict checking
// (NETLINK_GET_STRICT_CHK), under which the kernel sends the table's routes
// only; a kernel that refuses it sends every table, and the others are
// dropped here. Under strict checking, a dump of one family of a table the
// kernel does not have fails with ENOENT. If the error is
// netlink.ErrDumpInterrupted, the routes may be incomplete.
func dumpTableRoutes(family int, table uint32) ([]netlink.Route, error) {
	return dumpTable(family, table, true)
}

// dumpTable is dumpTableRoutes, with the socket primed (primeReceive) or
// not; a test reads with a socket that is not, as the kernel does when it
// cannot allocate the larger buffer.
func dumpTable(family int, table uint32, prime bool) ([]netlink.Route, error) {
	var routes []netlink.Route
	err := dumpTableEach(family, table, prime, func(r *netlink.Route) { routes = append(routes, *r) })
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		return nil, err
	}
	return routes, err
}

// dumpTableEach is dumpTable handing each route to fn as it is read, so a
// listing of a large table does not hold all of its routes at once. The
// route fn gets is valid only during the call. On an error other than
// netlink.ErrDumpInterrupted, fn may have had a part of the routes.
func dumpTableEach(family int, table uint32, prime bool, fn func(*netlink.Route)) error {
	s, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open a route socket: %w", err)
	}
	defer s.Close()
	_ = unix.SetsockoptInt(s.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	sockets := map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: s}}
	if prime {
		primeReceive(sockets)
	}
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	req.Sockets = sockets
	msg := &nl.RtMsg{}
	msg.Family = uint8(family)
	if table < 256 {
		msg.Table = uint8(table)
		req.AddData(msg)
	} else {
		msg.Table = unix.RT_TABLE_UNSPEC
		b := make([]byte, 4)
		nl.NativeEndian().PutUint32(b, table)
		req.AddData(msg)
		req.AddData(nl.NewRtAttr(unix.RTA_TABLE, b))
	}
	var parseErr error
	// One route read into, rather than one allocated per route.
	var r netlink.Route
	err = req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(m []byte) bool {
		var ok bool
		var err error
		if r, ok, err = parseDumpedRoute(m, family, table); err != nil {
			parseErr = err
			return false
		}
		if ok {
			fn(&r)
		}
		return true
	})
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		return err
	}
	if parseErr != nil {
		return parseErr
	}
	return err
}

// primeReceive sends one small request (the link with index 1, the
// loopback device of every namespace) on the socket of sockets and receives
// the answer, an error included. The kernel builds the first part of a dump
// while the request is sent, in a buffer as large as the largest receive on
// the socket so far (up to 32 KiB), or about one page on a socket that never
// received. A first IPv4 route larger than that buffer (a multipath route
// of a few hundred next hops) ends the dump with no route and no error, and
// every prefix of the table would look gone.
func primeReceive(sockets map[int]*nl.SocketHandle) {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, 0)
	req.Sockets = sockets
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = 1
	req.AddData(msg)
	_ = req.ExecuteIter(unix.NETLINK_ROUTE, 0, func([]byte) bool { return true })
}

// parseDumpedRoute reads the route of one RTM_NEWROUTE message m, and
// reports whether it is an IPv4 or IPv6 unicast-table route of family
// (AF_UNSPEC: either) in table that is not a cloned (cached) one. A dump of
// AF_UNSPEC also holds the entries of other families, such as MPLS routes
// (in main) and multicast routing entries (RTNL_FAMILY_IPMR, in a table of
// their own numbered like the unicast ones), whose destination is no IP
// prefix of the table; they are skipped. Like the library, a route with no
// RTA_DST gets the zero prefix of its length (the default route). An error
// is a message that is not a well-formed route message.
func parseDumpedRoute(m []byte, family int, table uint32) (netlink.Route, bool, error) {
	if len(m) < unix.SizeofRtMsg {
		return netlink.Route{}, false, fmt.Errorf("route message of %d bytes", len(m))
	}
	msg := nl.DeserializeRtMsg(m)
	if msg.Family != unix.AF_INET && msg.Family != unix.AF_INET6 {
		return netlink.Route{}, false, nil
	}
	if family != unix.AF_UNSPEC && int(msg.Family) != family || msg.Flags&unix.RTM_F_CLONED != 0 {
		return netlink.Route{}, false, nil
	}
	attrs, err := nl.ParseRouteAttr(m[msg.Len():])
	if err != nil {
		return netlink.Route{}, false, err
	}
	r := netlink.Route{
		Family:   int(msg.Family),
		Protocol: netlink.RouteProtocol(msg.Protocol),
		Table:    int(msg.Table),
		Type:     int(msg.Type),
		Scope:    netlink.Scope(msg.Scope),
	}
	for _, a := range attrs {
		if err := readRouteAttr(&r, msg, a.Attr.Type, a.Value); err != nil {
			return netlink.Route{}, false, err
		}
	}
	if uint32(r.Table) != table {
		return netlink.Route{}, false, nil
	}
	if r.Dst == nil {
		r.Dst = zeroPrefix(msg)
	}
	return r, true, nil
}

// readRouteAttr sets the field of r that the route attribute typ holds, for
// the attributes parseDumpedRoute reads, and ignores the others.
func readRouteAttr(r *netlink.Route, msg *nl.RtMsg, typ uint16, v []byte) error {
	switch typ {
	case unix.RTA_DST:
		r.Dst = &net.IPNet{IP: net.IP(v), Mask: net.CIDRMask(int(msg.Dst_len), 8*len(v))}
	case unix.RTA_TABLE, unix.RTA_OIF, unix.RTA_PRIORITY:
		if len(v) < 4 {
			return fmt.Errorf("route attribute %d of %d bytes", typ, len(v))
		}
		n := int(nl.NativeEndian().Uint32(v))
		switch typ {
		case unix.RTA_TABLE:
			r.Table = n
		case unix.RTA_OIF:
			r.LinkIndex = n
		default:
			r.Priority = n
		}
	case unix.RTA_MULTIPATH:
		hops, err := readNexthops(v)
		if err != nil {
			return err
		}
		r.MultiPath = hops
	}
	return nil
}

// readNexthops reads the output link of each next hop of an RTA_MULTIPATH
// attribute.
func readNexthops(v []byte) ([]*netlink.NexthopInfo, error) {
	var hops []*netlink.NexthopInfo
	for len(v) > 0 {
		if len(v) < unix.SizeofRtNexthop {
			return nil, errors.New("RTA_MULTIPATH: short next hop")
		}
		nh := nl.DeserializeRtNexthop(v)
		n := int(nh.RtNexthop.Len)
		if n < unix.SizeofRtNexthop || n > len(v) {
			return nil, fmt.Errorf("RTA_MULTIPATH: next hop of length %d in %d bytes", n, len(v))
		}
		hops = append(hops, &netlink.NexthopInfo{LinkIndex: int(nh.RtNexthop.Ifindex), Hops: int(nh.RtNexthop.Hops), Flags: int(nh.RtNexthop.Flags)})
		v = v[n:]
	}
	return hops, nil
}

// zeroPrefix returns the prefix of msg's length at address zero of its
// family, or nil for another family.
func zeroPrefix(msg *nl.RtMsg) *net.IPNet {
	switch msg.Family {
	case unix.AF_INET:
		return &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(int(msg.Dst_len), 8*net.IPv4len)}
	case unix.AF_INET6:
		return &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(int(msg.Dst_len), 8*net.IPv6len)}
	}
	return nil
}
