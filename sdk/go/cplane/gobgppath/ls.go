package gobgppath

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// LSPath is the topology information in one BGP-LS announcement (RFC 9552
// and RFC 9514). Key includes the entire NLRI, even descriptors not decoded
// here. Local and Remote refer to nodes in the same protocol and domain.
type LSPath struct {
	Key                 cplane.BGPPathKey
	Type                bgp.LsNLRIType
	ProtocolID          uint8
	Identifier          uint64
	Local, Remote       LSNode
	Interface, Neighbor netip.Addr
	LinkIDs             *[2]uint32
	Topologies          []uint16
	Prefix              netip.Prefix
	SID                 netip.Addr
	Attributes          LSAttributes
}

// LSNode is a local or remote node descriptor. Descriptor is its complete
// value, without the type and length, so the two roles compare equal.
type LSNode struct {
	Descriptor             string
	ASN, BGPLSID, OSPFArea uint32
	IGPRouterID            string // raw octets, including the pseudonode ID when present
	BGPRouterID            netip.Addr
}

// LSAttributes holds the supported TLVs of attribute 29. Missing metrics
// are distinct from zero. Discarded means the attribute was malformed.
type LSAttributes struct {
	IGPMetric, TEMetric, PrefixMetric *uint32
	AdminGroup                        uint32
	Algorithms                        []byte
	End                               *LSEndpoint // behavior of LSPath.SID
	EndX                              []LSEndX
	Discarded                         bool
}

type LSEndpoint struct {
	Behavior         uint16
	Flags, Algorithm uint8
}

type LSEndX struct {
	LSEndpoint
	Weight uint8
	SID    netip.Addr
}

// DecodeLS reads an announcement without borrowing the event's buffers.
// For a withdrawal use Route.BGPKey directly. An unsupported NLRI is an
// error, but an unknown TLV is skipped and a malformed LS attribute is
// discarded as a unit, leaving the NLRI usable.
func DecodeLS(r cplane.Route) (*LSPath, error) {
	p := r.BGPPath
	if p == nil {
		return nil, ErrUnavailable
	}
	if p.Codec != cplane.BGPPathCodec {
		return nil, ErrCodec
	}
	if p.EncodingError != "" {
		return nil, fmt.Errorf("%w: %s", ErrEncoding, p.EncodingError)
	}
	key, ok := r.BGPKey()
	if !ok || r.Withdraw || p.AFI != bgp.AFI_LS || p.SAFI != bgp.SAFI_LS || !bytes.Equal(p.RouteKey, p.NLRI) {
		return nil, ErrMalformed
	}
	b := p.NLRI
	if len(b) < 13 || int(binary.BigEndian.Uint16(b[2:])) != len(b)-4 {
		return nil, ErrMalformed
	}
	l := &LSPath{Key: key, Type: bgp.LsNLRIType(binary.BigEndian.Uint16(b)), ProtocolID: b[4], Identifier: binary.BigEndian.Uint64(b[5:])}
	if !lsTLVs(b[13:], l.descriptor) || !l.complete() {
		return nil, fmt.Errorf("%w: LS NLRI type %d", ErrMalformed, l.Type)
	}
	for _, raw := range p.Attributes {
		if len(raw) < 2 || raw[1] != byte(bgp.BGP_ATTR_TYPE_LS) {
			continue
		}
		if !l.Attributes.decode(raw) {
			l.Attributes = LSAttributes{Discarded: true}
		}
		break
	}
	return l, nil
}

func (l *LSPath) complete() bool {
	if l.Local.Descriptor == "" {
		return false
	}
	switch l.Type {
	case bgp.LS_NLRI_TYPE_NODE:
		return true
	case bgp.LS_NLRI_TYPE_LINK:
		return l.Remote.Descriptor != ""
	case bgp.LS_NLRI_TYPE_PREFIX_IPV4, bgp.LS_NLRI_TYPE_PREFIX_IPV6:
		return l.Prefix.IsValid()
	case bgp.LS_NLRI_TYPE_SRV6_SID:
		return l.SID.IsValid()
	default:
		return false
	}
}

// Each length belongs to the enclosing TLV, including at nested levels.
func lsTLVs(b []byte, visit func(uint16, []byte) bool) bool {
	for len(b) > 0 {
		if len(b) < 4 {
			return false
		}
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if n > len(b) || !visit(typ, b[:n]) {
			return false
		}
		b = b[n:]
	}
	return true
}

func (n *LSNode) decode(b []byte) bool {
	if n.Descriptor != "" || len(b) == 0 {
		return false
	}
	n.Descriptor = string(b)
	return lsTLVs(b, func(t uint16, v []byte) bool {
		switch t {
		case bgp.LS_TLV_IGP_ROUTER_ID:
			switch len(v) {
			case 4, 6, 7, 8:
				n.IGPRouterID = string(v)
			default:
				return false
			}
		case bgp.LS_TLV_AS, bgp.LS_TLV_BGP_LS_ID, bgp.LS_TLV_OSPF_AREA, bgp.LS_TLV_BGP_ROUTER_ID:
			if len(v) != 4 {
				return false
			}
			switch t {
			case bgp.LS_TLV_AS:
				n.ASN = binary.BigEndian.Uint32(v)
			case bgp.LS_TLV_BGP_LS_ID:
				n.BGPLSID = binary.BigEndian.Uint32(v)
			case bgp.LS_TLV_OSPF_AREA:
				n.OSPFArea = binary.BigEndian.Uint32(v)
			case bgp.LS_TLV_BGP_ROUTER_ID:
				n.BGPRouterID = netip.AddrFrom4([4]byte(v))
			}
		}
		return true
	})
}

func (l *LSPath) descriptor(t uint16, v []byte) bool {
	switch t {
	case bgp.LS_TLV_LOCAL_NODE_DESC:
		return l.Local.decode(v)
	case bgp.LS_TLV_REMOTE_NODE_DESC:
		return l.Remote.decode(v)
	case bgp.LS_TLV_LINK_ID:
		if len(v) != 8 {
			return false
		}
		l.LinkIDs = &[2]uint32{binary.BigEndian.Uint32(v), binary.BigEndian.Uint32(v[4:])}
	case bgp.LS_TLV_IPV4_INTERFACE_ADDR, bgp.LS_TLV_IPV4_NEIGHBOR_ADDR, bgp.LS_TLV_IPV6_INTERFACE_ADDR, bgp.LS_TLV_IPV6_NEIGHBOR_ADDR:
		ip, ok := netip.AddrFromSlice(v)
		if !ok || ip.Is4() != (t <= bgp.LS_TLV_IPV4_NEIGHBOR_ADDR) {
			return false
		}
		if t == bgp.LS_TLV_IPV4_INTERFACE_ADDR || t == bgp.LS_TLV_IPV6_INTERFACE_ADDR {
			l.Interface = ip
		} else {
			l.Neighbor = ip
		}
	case bgp.LS_TLV_MULTI_TOPO_ID:
		if len(v)%2 != 0 {
			return false
		}
		for len(v) > 0 {
			l.Topologies = append(l.Topologies, binary.BigEndian.Uint16(v)&0xfff)
			v = v[2:]
		}
	case bgp.LS_TLV_IP_REACH_INFO:
		if len(v) < 1 || len(v) != 1+(int(v[0])+7)/8 || l.Prefix.IsValid() {
			return false
		}
		var addr [16]byte
		size := 16
		if l.Type == bgp.LS_NLRI_TYPE_PREFIX_IPV4 {
			size = 4
		}
		if int(v[0]) > 8*size {
			return false
		}
		copy(addr[:], v[1:])
		ip, _ := netip.AddrFromSlice(addr[:size])
		l.Prefix = netip.PrefixFrom(ip, int(v[0])).Masked()
	case bgp.LS_TLV_SRV6_SID_INFO:
		if len(v) != 16 || l.SID.IsValid() {
			return false
		}
		l.SID = netip.AddrFrom16([16]byte(v))
	}
	return true
}

func (a *LSAttributes) decode(raw []byte) bool {
	if len(raw) < 3 || raw[0]&0xe0 != 0x80 {
		return false
	}
	header, size := 3, int(raw[2])
	if raw[0]&0x10 != 0 {
		if len(raw) < 4 {
			return false
		}
		header, size = 4, int(binary.BigEndian.Uint16(raw[2:]))
	}
	return len(raw) == header+size && lsTLVs(raw[header:], a.attribute)
}

func endpoint(v []byte) LSEndpoint { return LSEndpoint{binary.BigEndian.Uint16(v), v[2], v[3]} }

func (a *LSAttributes) attribute(t uint16, v []byte) bool {
	switch t {
	case bgp.LS_TLV_IGP_METRIC:
		var n uint32
		switch len(v) {
		case 1:
			n = uint32(v[0] & 0x3f)
		case 2:
			n = uint32(binary.BigEndian.Uint16(v))
		case 3:
			n = uint32(v[0])<<16 | uint32(binary.BigEndian.Uint16(v[1:]))
		default:
			return false
		}
		a.IGPMetric = &n
	case bgp.LS_TLV_TE_DEFAULT_METRIC, bgp.LS_TLV_PREFIX_METRIC, bgp.LS_TLV_ADMIN_GROUP:
		if len(v) != 4 {
			return false
		}
		n := binary.BigEndian.Uint32(v)
		switch t {
		case bgp.LS_TLV_ADMIN_GROUP:
			a.AdminGroup = n
		case bgp.LS_TLV_TE_DEFAULT_METRIC:
			a.TEMetric = &n
		default:
			a.PrefixMetric = &n
		}
	case bgp.LS_TLV_SR_ALGORITHM:
		if len(v) == 0 {
			return false
		}
		a.Algorithms = slices.Clone(v)
	case bgp.LS_TLV_SRV6_ENDPOINT_BEHAVIOR:
		if len(v) != 4 {
			return false
		}
		e := endpoint(v)
		a.End = &e
	case bgp.LS_TLV_SRV6_END_X_SID:
		if len(v) < 22 || !lsTLVs(v[22:], func(t uint16, v []byte) bool { return t != bgp.LS_TLV_SRV6_SID_STRUCTURE || len(v) == 4 }) {
			return false
		}
		a.EndX = append(a.EndX, LSEndX{endpoint(v), v[4], netip.AddrFrom16([16]byte(v[6:]))})
	}
	return true
}
