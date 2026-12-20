package netlinksub

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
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
//
// The netlink library refuses a whole dump when it cannot decode one of its
// routes (a seg6 encapsulation carrying an HMAC TLV, for one). The table is
// then read again and decoded here, without that route: the routes returned
// come with a *RoutesLeftOutError, and a caller that can do with the rest of
// the table uses them.
func ListTableRoutes(family int, table uint32) ([]netlink.Route, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a route socket: %w", err)
	}
	defer h.Close()
	_ = h.SetStrictCheck(true) // refused: the request is sent as without it
	routes, err := h.RouteListFiltered(family, &netlink.Route{Table: int(table)}, netlink.RT_FILTER_TABLE)
	if err == nil || !undecoded(err) {
		return routes, err
	}
	return listTableRoutesLeavingOut(family, table, err)
}

// RoutesLeftOutError reports routes of a table ListTableRoutes left out
// because the netlink library cannot decode them. The routes listed with it
// are the rest of the table.
type RoutesLeftOutError struct {
	// LeftOut is how many routes of the table were left out.
	LeftOut int
	// Err is the library's error.
	Err error
}

func (e *RoutesLeftOutError) Error() string {
	return fmt.Sprintf("%d routes left out of the table: %v", e.LeftOut, e.Err)
}

func (e *RoutesLeftOutError) Unwrap() error { return e.Err }

// undecoded reports whether a dump failed in the library's decoding rather
// than on the socket: a socket error is an errno, and an interrupted dump
// comes with its routes.
func undecoded(err error) bool {
	var errno unix.Errno
	return !errors.As(err, &errno) && !errors.Is(err, netlink.ErrDumpInterrupted)
}

// listTableRoutesLeavingOut lists the routes of a table, decoded by
// decodeRoute, leaving out those it does not decode. libErr is why the
// library's list failed.
func listTableRoutesLeavingOut(family int, table uint32, libErr error) ([]netlink.Route, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	req.AddData(&nl.RtMsg{RtMsg: unix.RtMsg{Family: uint8(family)}})
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		return nil, err
	}
	var routes []netlink.Route
	leftOut := 0
	for _, m := range msgs {
		msg := nl.DeserializeRtMsg(m)
		if family != unix.AF_UNSPEC && int(msg.Family) != family || msg.Flags&unix.RTM_F_CLONED != 0 {
			continue
		}
		if routeTable(m) != table {
			continue
		}
		if r, ok := decodeRoute(m); ok {
			routes = append(routes, r)
		} else {
			leftOut++
		}
	}
	return routes, errors.Join(&RoutesLeftOutError{LeftOut: leftOut, Err: libErr}, err)
}

// routeTable is the table of a route message: RTA_TABLE, which a table
// past 255 needs, or else the header's.
func routeTable(m []byte) uint32 {
	msg := nl.DeserializeRtMsg(m)
	attrs, err := nl.ParseRouteAttr(m[msg.Len():])
	if err == nil {
		for _, a := range attrs {
			if a.Attr.Type == unix.RTA_TABLE && len(a.Value) >= 4 {
				return nl.NativeEndian().Uint32(a.Value)
			}
		}
	}
	return uint32(msg.Table)
}

// decodeRoute decodes the parts of a route message a next-hop lookup needs:
// family, table, type, protocol, scope, TOS, flags, destination, preferred
// source, device, input device, gateway, metric and the members of a
// multipath route (device, gateway, weight, flags). It reports false for a
// route it does not decode: one that is not IPv4 or IPv6, carries an
// encapsulation, or names its next hop otherwise than with a gateway (via,
// newdst), or a malformed message.
func decodeRoute(m []byte) (netlink.Route, bool) {
	msg := nl.DeserializeRtMsg(m)
	if msg.Family != unix.AF_INET && msg.Family != unix.AF_INET6 {
		return netlink.Route{}, false
	}
	attrs, err := nl.ParseRouteAttr(m[msg.Len():])
	if err != nil {
		return netlink.Route{}, false
	}
	r := netlink.Route{
		Family: int(msg.Family), Table: int(msg.Table), Type: int(msg.Type),
		Protocol: netlink.RouteProtocol(msg.Protocol), Scope: netlink.Scope(msg.Scope),
		Tos: int(msg.Tos), Flags: int(msg.Flags),
	}
	native := nl.NativeEndian()
	for _, a := range attrs {
		v := a.Value
		switch a.Attr.Type {
		case unix.RTA_DST:
			r.Dst = &net.IPNet{IP: net.IP(v), Mask: net.CIDRMask(int(msg.Dst_len), 8*len(v))}
		case unix.RTA_PREFSRC:
			r.Src = net.IP(v)
		case unix.RTA_GATEWAY:
			r.Gw = net.IP(v)
		case unix.RTA_OIF, unix.RTA_IIF, unix.RTA_PRIORITY, unix.RTA_TABLE:
			if len(v) < 4 {
				return netlink.Route{}, false
			}
			setRouteU32(&r, a.Attr.Type, int(native.Uint32(v)))
		case unix.RTA_MULTIPATH:
			nhs, ok := decodeMultipath(v)
			if !ok {
				return netlink.Route{}, false
			}
			r.MultiPath = nhs
		case unix.RTA_ENCAP, unix.RTA_ENCAP_TYPE, unix.RTA_VIA, unix.RTA_NEWDST:
			return netlink.Route{}, false
		}
	}
	return r, true
}

func setRouteU32(r *netlink.Route, typ uint16, v int) {
	switch typ {
	case unix.RTA_OIF:
		r.LinkIndex = v
	case unix.RTA_IIF:
		r.ILinkIndex = v
	case unix.RTA_PRIORITY:
		r.Priority = v
	case unix.RTA_TABLE:
		r.Table = v
	}
}

// decodeMultipath decodes the members of RTA_MULTIPATH, and reports false
// for one decodeRoute would not decode.
func decodeMultipath(b []byte) ([]*netlink.NexthopInfo, bool) {
	var out []*netlink.NexthopInfo
	for len(b) > 0 {
		if len(b) < unix.SizeofRtNexthop {
			return nil, false
		}
		nh := nl.DeserializeRtNexthop(b)
		n := int(nh.RtNexthop.Len)
		if n < unix.SizeofRtNexthop || n > len(b) {
			return nil, false
		}
		attrs, err := nl.ParseRouteAttr(b[unix.SizeofRtNexthop:n])
		if err != nil {
			return nil, false
		}
		info := &netlink.NexthopInfo{LinkIndex: int(nh.RtNexthop.Ifindex), Hops: int(nh.RtNexthop.Hops), Flags: int(nh.RtNexthop.Flags)}
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_GATEWAY:
				info.Gw = net.IP(a.Value)
			case unix.RTA_ENCAP, unix.RTA_ENCAP_TYPE, unix.RTA_VIA, unix.RTA_NEWDST:
				return nil, false
			}
		}
		out = append(out, info)
		b = b[min(nlmsgAlign(n), len(b)):]
	}
	return out, true
}

func nlmsgAlign(n int) int { return (n + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1) }
