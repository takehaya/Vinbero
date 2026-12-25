package netlinkwatch

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// mainMsg is a route message as the MainTable reads it. It is decoded here
// (decodeMainMsg) and not by the netlink library, which drops a whole event
// it cannot decode (a seg6 encapsulation with an HMAC TLV), does not decode a
// seg6 encapsulation of a multipath next hop, and leaves out the source
// prefix of an IPv6 route.
type mainMsg struct {
	family   int
	table    uint32
	protocol int
	typ      int
	flags    uint32 // rtm_flags
	scope    int
	tos      int
	srcLen   int
	dst      netip.Prefix
	prefsrc  netip.Addr
	metric   int
	// encap is set when the route (not one of its multipath next hops) has an
	// encapsulation, onlink when it has RTNH_F_ONLINK. A multipath next hop
	// with either has opaque set. nhid is the nexthop object the route goes
	// over, 0 for none.
	encap, onlink bool
	nhid          uint32
	hops          []mainHop
}

// decodeMainMsg decodes a route message. It reports false for a message of
// another family than IPv4 and IPv6, and an error for one that is not a
// well-formed route message.
func decodeMainMsg(m []byte) (mainMsg, bool, error) {
	if len(m) < unix.SizeofRtMsg {
		return mainMsg{}, false, fmt.Errorf("route message of %d bytes", len(m))
	}
	rtm := nl.DeserializeRtMsg(m)
	if rtm.Family != unix.AF_INET && rtm.Family != unix.AF_INET6 {
		return mainMsg{}, false, nil
	}
	attrs, err := nl.ParseRouteAttr(m[rtm.Len():])
	if err != nil {
		return mainMsg{}, false, err
	}
	msg := mainMsg{
		family: int(rtm.Family), table: uint32(rtm.Table), protocol: int(rtm.Protocol), typ: int(rtm.Type),
		flags: rtm.Flags, scope: int(rtm.Scope), tos: int(rtm.Tos), srcLen: int(rtm.Src_len),
	}
	single := mainHop{weight: 1, dead: rtm.Flags&unix.RTNH_F_DEAD != 0}
	msg.onlink = rtm.Flags&unix.RTNH_F_ONLINK != 0
	dst := zeroAddr(msg.family)
	for _, a := range attrs {
		if err := msg.decodeAttr(a.Attr.Type, a.Value, &dst, &single); err != nil {
			return mainMsg{}, false, err
		}
	}
	if int(rtm.Dst_len) > dst.BitLen() {
		return mainMsg{}, false, fmt.Errorf("route destination of %d bits with a prefix length of %d", dst.BitLen(), rtm.Dst_len)
	}
	msg.dst = netip.PrefixFrom(dst, int(rtm.Dst_len)).Masked()
	if len(msg.hops) == 0 && (single.gw.IsValid() || single.ifindex > 0) {
		msg.hops = []mainHop{single}
	}
	return msg, true, nil
}

func zeroAddr(family int) netip.Addr {
	if family == unix.AF_INET {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// decodeAttr decodes one attribute of a route message into msg, the
// destination dst and the next hop single of a route without RTA_MULTIPATH.
func (msg *mainMsg) decodeAttr(typ uint16, v []byte, dst *netip.Addr, single *mainHop) error {
	var err error
	switch typ {
	case unix.RTA_DST:
		*dst, err = addrOf(v)
	case unix.RTA_GATEWAY:
		single.gw, err = addrOf(v)
	case unix.RTA_VIA:
		single.gw, err = viaOf(v)
	case unix.RTA_PREFSRC:
		msg.prefsrc, err = addrOf(v)
	case unix.RTA_OIF:
		var i int
		i, err = uint32Of(v)
		single.ifindex = int32(i)
	case unix.RTA_PRIORITY:
		msg.metric, err = uint32Of(v)
	case unix.RTA_TABLE:
		var t int
		t, err = uint32Of(v)
		msg.table = uint32(t)
	case unix.RTA_ENCAP:
		msg.encap = true
	case rtaNHID:
		var id int
		id, err = uint32Of(v)
		msg.nhid = uint32(id)
	case unix.RTA_MULTIPATH:
		err = msg.decodeMultipath(v)
	}
	if err != nil {
		return fmt.Errorf("route attribute %d: %w", typ, err)
	}
	return nil
}

// decodeMultipath decodes the next hops of an RTA_MULTIPATH attribute.
func (msg *mainMsg) decodeMultipath(v []byte) error {
	for len(v) > 0 {
		if len(v) < unix.SizeofRtNexthop {
			return errors.New("short next hop")
		}
		rtnh := nl.DeserializeRtNexthop(v)
		n := int(rtnh.RtNexthop.Len)
		if n < unix.SizeofRtNexthop || n > len(v) {
			return fmt.Errorf("next hop of length %d in %d bytes", n, len(v))
		}
		attrs, err := nl.ParseRouteAttr(v[unix.SizeofRtNexthop:n])
		if err != nil {
			return err
		}
		h := mainHop{
			ifindex: rtnh.RtNexthop.Ifindex, weight: uint16(rtnh.RtNexthop.Hops) + 1,
			dead: rtnh.RtNexthop.Flags&unix.RTNH_F_DEAD != 0, opaque: rtnh.RtNexthop.Flags&unix.RTNH_F_ONLINK != 0,
		}
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_GATEWAY:
				h.gw, err = addrOf(a.Value)
			case unix.RTA_VIA:
				h.gw, err = viaOf(a.Value)
			case unix.RTA_ENCAP:
				h.opaque = true
			}
			if err != nil {
				return err
			}
		}
		msg.hops = append(msg.hops, h)
		v = v[min(nlmsgAlign(n), len(v)):]
	}
	return nil
}

// addrOf is the address in v: an IPv4 one of 4 bytes, an IPv6 one (an
// IPv4-mapped one too) of 16.
func addrOf(v []byte) (netip.Addr, error) {
	switch len(v) {
	case 4:
		return netip.AddrFrom4([4]byte(v)), nil
	case 16:
		return netip.AddrFrom16([16]byte(v)), nil
	}
	return netip.Addr{}, fmt.Errorf("address of %d bytes", len(v))
}

// viaOf is the address of an RTA_VIA attribute (struct rtvia).
func viaOf(v []byte) (netip.Addr, error) {
	if len(v) < 2 {
		return netip.Addr{}, errors.New("short via")
	}
	return addrOf(v[2:])
}

// rtaNHID is RTA_NH_ID, the nexthop object a route goes over.
const rtaNHID = 30

func nlmsgAlign(n int) int { return (n + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1) }

func uint32Of(v []byte) (int, error) {
	if len(v) < 4 {
		return 0, fmt.Errorf("value of %d bytes", len(v))
	}
	return int(nl.NativeEndian().Uint32(v)), nil
}
