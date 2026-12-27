package netlinkwatch

import (
	"errors"
	"fmt"

	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// WalkTableRoutes streams routes for a destination-only lookup. Omit
// TOS and source-specific routes and skip prefix lengths the caller
// does not need (nil selects all). The route is valid only in visit.
func WalkTableRoutes(family int, table uint32, lengths map[uint8]bool, visit func(*netlink.Route)) error {
	match := func(msg *nl.RtMsg) bool {
		return msg.Tos == 0 && msg.Src_len == 0 && (lengths == nil || lengths[msg.Dst_len])
	}
	err := dumpTableOnLinkEach(family, table, 0, true, match, visit)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// dumpTableRoutes lists the routes of one routing table, of family
// (AF_INET, AF_INET6, or AF_UNSPEC for both), as netlinksub.ListTableRoutes
// does, but decodes the routes as netlinksub.DecodeRoute does, which passes
// over their encapsulation. The library's listing decodes every attribute
// and fails the whole listing on a route it cannot decode, such as one with
// an SRv6 encapsulation that carries an HMAC TLV; a table holding one would
// then never be read again, and no prefix of it withdrawn. The request asks for strict checking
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
	return dumpTableOnLinkEach(family, table, 0, prime, nil, fn)
}

// A nonzero ifindex asks the kernel to filter the dump by output device.
func dumpTableOnLinkEach(family int, table uint32, ifindex int, prime bool, match func(*nl.RtMsg) bool, fn func(*netlink.Route)) error {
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
	if ifindex != 0 {
		req.AddData(nl.NewRtAttr(unix.RTA_OIF, nl.Uint32Attr(uint32(ifindex))))
	}
	var parseErr error
	// One route read into, rather than one allocated per route.
	var r netlink.Route
	err = req.ExecuteIter(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE, func(m []byte) bool {
		if match != nil && len(m) >= unix.SizeofRtMsg && !match(nl.DeserializeRtMsg(m)) {
			return true
		}
		var ok bool
		var err error
		if r, ok, err = parseDumpedRoute(m, family, table); err != nil {
			parseErr = err
			return false
		}
		if ok && (ifindex == 0 || r.LinkIndex == ifindex) {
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

// headerTable is the table the header of a route of table says: the table
// itself below 256, RT_TABLE_COMPAT above, where RTA_TABLE holds it.
func headerTable(table uint32) uint32 {
	if table < 256 {
		return table
	}
	return unix.RT_TABLE_COMPAT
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

// parseDumpedRoute decodes the route of one RTM_NEWROUTE message m
// (netlinksub.DecodeRoute), and reports whether it is an IPv4 or IPv6
// unicast-table route of family (AF_UNSPEC: either) in table that is not a
// cloned (cached) one. A dump of AF_UNSPEC also holds the entries of other
// families, such as MPLS routes (in main) and multicast routing entries
// (RTNL_FAMILY_IPMR, in a table of their own numbered like the unicast
// ones), whose destination is no IP prefix of the table; they are skipped.
// Like the library, a route with no RTA_DST gets the zero prefix of its
// length (the default route). An error is a message that is not a
// well-formed route message.
func parseDumpedRoute(m []byte, family int, table uint32) (netlink.Route, bool, error) {
	// The header says the family, whether the route is cloned and, for a
	// table below 256, the table (RT_TABLE_COMPAT for any other, as the
	// kernel writes it): a route of none of the listing is skipped before
	// its attributes are read.
	if len(m) >= unix.SizeofRtMsg {
		msg := nl.DeserializeRtMsg(m)
		if family != unix.AF_UNSPEC && int(msg.Family) != family || msg.Flags&unix.RTM_F_CLONED != 0 ||
			uint32(msg.Table) != headerTable(table) {
			return netlink.Route{}, false, nil
		}
	}
	r, ok, err := netlinksub.DecodeRoute(m)
	if err != nil || !ok {
		return netlink.Route{}, false, err
	}
	if uint32(r.Table) != table {
		return netlink.Route{}, false, nil
	}
	return r, true, nil
}
