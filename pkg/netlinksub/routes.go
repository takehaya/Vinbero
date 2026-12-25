package netlinksub

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// ListTableRoutes lists the routes of one routing table, of family
// (unix.AF_UNSPEC for every family), in the calling thread's network
// namespace.
//
// The request goes out on a socket with strict checking
// (NETLINK_GET_STRICT_CHK), under which the kernel reads the table in the
// request and sends that table's routes only. Without it the kernel ignores
// the table and sends every route of every table, and the library drops the
// others. A kernel that refuses the option gets the same request without it,
// and the result is the same either way.
//
// Under strict checking, a dump of one family (not AF_UNSPEC) of a table
// the kernel does not have fails with ENOENT instead of returning nothing.
func ListTableRoutes(family int, table uint32) ([]netlink.Route, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a route socket: %w", err)
	}
	defer h.Close()
	_ = h.SetStrictCheck(true) // refused: the request is sent as without it
	return h.RouteListFiltered(family, &netlink.Route{Table: int(table)}, netlink.RT_FILTER_TABLE)
}

// ListTableRoutesNoEncap lists the routes of one routing table as
// ListTableRoutes does, but decodes them here (DecodeRoute) and not with
// the netlink library: only what says where a route sends a packet, not its
// encapsulation. The library fails a whole listing on one route it cannot
// decode, such as a seg6 encapsulation that carries an HMAC TLV, and a table
// holding such a route could then never be read. Cloned (cached) routes and
// the entries of families other than IPv4 and IPv6 are left out. A dump the
// kernel interrupted returns netlink.ErrDumpInterrupted with the routes
// read.
func ListTableRoutesNoEncap(family int, table uint32) ([]netlink.Route, error) {
	return ListTableProtocolRoutesNoEncap(family, table, unix.RTPROT_UNSPEC)
}

// ListTableProtocolRoutesNoEncap is ListTableRoutesNoEncap for the routes of
// one protocol only (unix.RTPROT_UNSPEC for every protocol). The kernel
// sends only that protocol's routes under strict checking, and the others
// are left out here, before their attributes are read, when it sends them
// all.
func ListTableProtocolRoutesNoEncap(family int, table uint32, protocol netlink.RouteProtocol) ([]netlink.Route, error) {
	sock, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a route socket: %w", err)
	}
	defer sock.Close()
	// The timeouts the library gives a socket of its own.
	if err := sock.SetSendTimeout(&nl.SocketTimeoutTv); err != nil {
		return nil, fmt.Errorf("set the route socket's send timeout: %w", err)
	}
	if err := sock.SetReceiveTimeout(&nl.SocketTimeoutTv); err != nil {
		return nil, fmt.Errorf("set the route socket's receive timeout: %w", err)
	}
	// Refused: the kernel sends every table and protocol, and they are
	// checked below.
	_ = unix.SetsockoptInt(sock.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: sock}}
	msg := &nl.RtMsg{RtMsg: unix.RtMsg{Family: uint8(family), Protocol: uint8(protocol)}}
	req.AddData(msg)
	if table < 256 {
		msg.Table = uint8(table)
	} else {
		req.AddData(nl.NewRtAttr(unix.RTA_TABLE, nl.Uint32Attr(table)))
	}
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		return nil, err
	}
	var routes []netlink.Route
	for _, m := range msgs {
		if protocol != unix.RTPROT_UNSPEC && len(m) >= unix.SizeofRtMsg &&
			nl.DeserializeRtMsg(m).Protocol != uint8(protocol) {
			continue
		}
		r, ok, derr := DecodeRoute(m)
		if derr != nil {
			return nil, derr
		}
		if !ok || family != unix.AF_UNSPEC && r.Family != family || r.Flags&unix.RTM_F_CLONED != 0 ||
			table != unix.RT_TABLE_UNSPEC && uint32(r.Table) != table {
			continue
		}
		routes = append(routes, r)
	}
	return routes, err
}

// FIBMatchNoEncap looks dst up as a packet the host sends meets the ip
// rules, and returns the route that matched, with every next hop of a
// multipath one (RTM_F_FIB_MATCH), as netlink.RouteGetWithOptions does with
// FIBMatch. The route is decoded as ListTableRoutesNoEncap decodes routes,
// so an encapsulation the library cannot decode does not fail the lookup.
func FIBMatchNoEncap(dst net.IP) ([]netlink.Route, error) {
	family, addr := unix.AF_INET6, dst.To16()
	if v4 := dst.To4(); v4 != nil {
		family, addr = unix.AF_INET, v4
	}
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_REQUEST)
	req.AddData(&nl.RtMsg{RtMsg: unix.RtMsg{
		Family: uint8(family), Dst_len: uint8(8 * len(addr)), Flags: unix.RTM_F_LOOKUP_TABLE | unix.RTM_F_FIB_MATCH,
	}})
	req.AddData(nl.NewRtAttr(unix.RTA_DST, addr))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
	if err != nil {
		return nil, err
	}
	var routes []netlink.Route
	for _, m := range msgs {
		r, ok, err := DecodeRoute(m)
		if err != nil {
			return nil, err
		}
		if ok {
			routes = append(routes, r)
		}
	}
	return routes, nil
}

// DecodeRoute decodes a route message: family, table, type, protocol,
// scope, TOS, flags, destination (the zero prefix of its length when there
// is none, as the library has it), preferred source, device, input device,
// gateway or via, metric, and each multipath member's device, gateway or
// via, weight and flags. Everything else, an encapsulation included, is
// passed over, so a route the netlink library cannot decode, such as a seg6
// encapsulation that carries an HMAC TLV, decodes here. It reports false
// for a message of another family than IPv4 and IPv6, and an error for one
// that is not a well-formed route message. The addresses of the route are
// slices of m, except the destination of a route without RTA_DST, which is
// net.IPv4zero or net.IPv6zero and not to be written to.
func DecodeRoute(m []byte) (netlink.Route, bool, error) {
	if len(m) < unix.SizeofRtMsg {
		return netlink.Route{}, false, fmt.Errorf("route message of %d bytes", len(m))
	}
	msg := nl.DeserializeRtMsg(m)
	if msg.Family != unix.AF_INET && msg.Family != unix.AF_INET6 {
		return netlink.Route{}, false, nil
	}
	r := netlink.Route{
		Family: int(msg.Family), Table: int(msg.Table), Type: int(msg.Type),
		Protocol: netlink.RouteProtocol(msg.Protocol), Scope: netlink.Scope(msg.Scope),
		Tos: int(msg.Tos), Flags: int(msg.Flags),
	}
	err := eachAttr(m[msg.Len():], func(typ uint16, v []byte) error {
		return decodeRouteAttr(&r, msg, typ, v)
	})
	if err != nil {
		return netlink.Route{}, false, err
	}
	if r.Dst == nil {
		zero, bits := net.IPv6zero, 8*net.IPv6len
		if msg.Family == unix.AF_INET {
			zero, bits = net.IPv4zero, 8*net.IPv4len
		}
		r.Dst = &net.IPNet{IP: zero, Mask: net.CIDRMask(int(msg.Dst_len), bits)}
	}
	return r, true, nil
}

// eachAttr calls fn with the type and value of each route attribute in b,
// as nl.ParseRouteAttr reads them but without collecting them in a slice,
// and stops at the first error fn returns. Like nl.ParseRouteAttr, it
// checks the length of every attribute first, so an attribute whose length
// does not fit in b is unix.EINVAL whatever fn would have returned.
func eachAttr(b []byte, fn func(typ uint16, v []byte) error) error {
	for rest := b; len(rest) >= unix.SizeofRtAttr; {
		n := int(nl.NativeEndian().Uint16(rest[0:2]))
		if n < unix.SizeofRtAttr || n > len(rest) {
			return unix.EINVAL
		}
		rest = rest[min(rtaAlign(n), len(rest)):]
	}
	for len(b) >= unix.SizeofRtAttr {
		n := int(nl.NativeEndian().Uint16(b[0:2]))
		if err := fn(nl.NativeEndian().Uint16(b[2:4]), b[unix.SizeofRtAttr:n]); err != nil {
			return err
		}
		b = b[min(rtaAlign(n), len(b)):]
	}
	return nil
}

// decodeRouteAttr sets the field of r that the attribute typ holds, for the
// attributes DecodeRoute reads.
func decodeRouteAttr(r *netlink.Route, msg *nl.RtMsg, typ uint16, v []byte) error {
	switch typ {
	case unix.RTA_DST:
		r.Dst = &net.IPNet{IP: net.IP(v), Mask: net.CIDRMask(int(msg.Dst_len), 8*len(v))}
	case unix.RTA_PREFSRC:
		r.Src = net.IP(v)
	case unix.RTA_GATEWAY:
		r.Gw = net.IP(v)
	case unix.RTA_VIA:
		via := &netlink.Via{}
		if err := via.Decode(v); err != nil {
			return err
		}
		r.Via = via
	case unix.RTA_OIF, unix.RTA_IIF, unix.RTA_PRIORITY, unix.RTA_TABLE:
		if len(v) < 4 {
			return fmt.Errorf("route attribute %d of %d bytes", typ, len(v))
		}
		n := int(nl.NativeEndian().Uint32(v))
		switch typ {
		case unix.RTA_OIF:
			r.LinkIndex = n
		case unix.RTA_IIF:
			r.ILinkIndex = n
		case unix.RTA_PRIORITY:
			r.Priority = n
		default:
			r.Table = n
		}
	case unix.RTA_MULTIPATH:
		hops, err := decodeMultipath(v)
		if err != nil {
			return err
		}
		r.MultiPath = hops
	}
	return nil
}

// decodeMultipath decodes the members of an RTA_MULTIPATH attribute. The
// members share one array, and so do their vias, so a route takes the same
// few allocations whatever its number of next hops.
func decodeMultipath(v []byte) ([]*netlink.NexthopInfo, error) {
	count, viaCount := countNexthops(v)
	infos := make([]netlink.NexthopInfo, count)
	hops := make([]*netlink.NexthopInfo, 0, count)
	var vias []netlink.Via
	if viaCount > 0 {
		vias = make([]netlink.Via, 0, viaCount)
	}
	for len(v) > 0 {
		if len(v) < unix.SizeofRtNexthop {
			return nil, errors.New("RTA_MULTIPATH: short next hop")
		}
		nh := nl.DeserializeRtNexthop(v)
		n := int(nh.RtNexthop.Len)
		if n < unix.SizeofRtNexthop || n > len(v) {
			return nil, fmt.Errorf("RTA_MULTIPATH: next hop of length %d in %d bytes", n, len(v))
		}
		i := len(hops)
		info := &infos[i]
		*info = netlink.NexthopInfo{LinkIndex: int(nh.RtNexthop.Ifindex), Hops: int(nh.RtNexthop.Hops), Flags: int(nh.RtNexthop.Flags)}
		err := eachAttr(v[unix.SizeofRtNexthop:n], func(typ uint16, a []byte) error {
			switch typ {
			case unix.RTA_GATEWAY:
				info.Gw = net.IP(a)
			case unix.RTA_VIA:
				vias = append(vias, netlink.Via{}) // within the count: no move
				via := &vias[len(vias)-1]
				info.Via = via
				return via.Decode(a)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		hops = append(hops, info)
		v = v[min(rtaAlign(n), len(v)):]
	}
	return hops, nil
}

// countNexthops counts the members of an RTA_MULTIPATH attribute, and
// those with a via, up to the first member whose length does not fit,
// which decodeMultipath reports.
func countNexthops(v []byte) (members, vias int) {
	for len(v) >= unix.SizeofRtNexthop {
		n := int(nl.DeserializeRtNexthop(v).RtNexthop.Len)
		if n < unix.SizeofRtNexthop || n > len(v) {
			break
		}
		members++
		_ = eachAttr(v[unix.SizeofRtNexthop:n], func(typ uint16, _ []byte) error {
			if typ == unix.RTA_VIA {
				vias++
			}
			return nil
		})
		v = v[min(rtaAlign(n), len(v)):]
	}
	return members, vias
}

// rtaAlign rounds n up to the alignment of a route attribute, which is
// also that of a multipath member (RTA_ALIGN, RTNH_ALIGN).
func rtaAlign(n int) int { return (n + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1) }
