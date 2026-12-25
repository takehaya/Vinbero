package gobgp

import (
	"encoding/binary"
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// decodeMUPRoute builds the Vinbero view of a received BGP MUP path (SAFI 85,
// Architecture Type 1 / 3GPP-5G, draft-mpmz-bess-mup-safi). One envelope covers
// all four route types; the type switch fills only the fields that type carries.
// The SRv6 segment SID (interwork/direct locator:function), its SID Structure
// and its endpoint behavior come from the Prefix-SID attribute's SRv6 Services
// TLV via decodeMUPServiceSID, and the MUP Extended Community segment
// identifier (used to resolve a T2ST against its Direct Segment) from
// decodeMUPSegmentID.
//
// Returns nil when the path is not a 3GPP-5G MUP NLRI so the caller skips it.
func decodeMUPRoute(p *apiutil.Path) *bgp.MUPRoute {
	nlri, ok := p.Nlri.(*gobgppkt.MUPNLRI)
	if !ok || nlri.ArchitectureType != gobgppkt.MUP_ARCH_TYPE_3GPP_5G {
		return nil
	}
	r := &bgp.MUPRoute{
		RTs:     decodeRouteTargets(p.Attrs),
		NextHop: decodeNextHop(p.Attrs),
	}
	r.SRv6SID, r.SIDStructure, r.EndpointBehavior = decodeMUPServiceSID(p.Attrs, pathServiceLabel(p))
	r.SegmentIDType, r.SegmentID2, r.SegmentID4 = decodeMUPSegmentID(p.Attrs)

	switch rt := nlri.RouteTypeData.(type) {
	case *gobgppkt.MUPInterworkSegmentDiscoveryRoute:
		r.Type = bgp.MUPRouteTypeISD
		r.RD = rdString(rt.RD)
		r.Prefix = rt.Prefix.String()
	case *gobgppkt.MUPDirectSegmentDiscoveryRoute:
		r.Type = bgp.MUPRouteTypeDSD
		r.RD = rdString(rt.RD)
		r.Address = rt.Address.String()
	case *gobgppkt.MUPType1SessionTransformedRoute:
		r.Type = bgp.MUPRouteTypeT1ST
		r.RD = rdString(rt.RD)
		r.Prefix = rt.Prefix.String()
		// T1ST carries an exact 4-byte TEID (the per-UE downlink tunnel).
		r.TEID = teidToUint32(rt.TEID)
		r.TEIDLen = 32
		r.QFI = rt.QFI
		r.Endpoint = rt.EndpointAddress.String()
		if rt.SourceAddress != nil {
			r.Source = rt.SourceAddress.String()
		}
	case *gobgppkt.MUPType2SessionTransformedRoute:
		r.Type = bgp.MUPRouteTypeT2ST
		r.RD = rdString(rt.RD)
		r.Endpoint = rt.EndpointAddress.String()
		// T2ST carries the TEID as a variable-length prefix: EndpointAddressLength
		// covers the endpoint (32 bits for IPv4, 128 for IPv6) plus the
		// significant TEID bits.
		endpointBits := uint8(32)
		if rt.EndpointAddress.Is6() {
			endpointBits = 128
		}
		// EndpointAddressLength must land within [endpointBits, endpointBits+32]:
		// the endpoint's own width plus 0..32 significant TEID bits (a TEID is
		// 32 bits). Below the endpoint width is malformed and would silently leave
		// TEIDLen=0, installing a match-ALL-TEID wildcard a remote advertiser could
		// use to broaden a session's scope. Above endpointBits+32 yields TEIDLen>32,
		// which the F-TEID map write rejects but which would otherwise linger in the
		// applier's session table and fail every re-reconcile. Drop both at decode
		// time. A length exactly equal to endpointBits is a legitimate "aggregate
		// every TEID" route (TEIDLen=0).
		if rt.EndpointAddressLength < endpointBits || rt.EndpointAddressLength > endpointBits+32 {
			return nil
		}
		r.TEID = teidToUint32(rt.TEID)
		r.TEIDLen = rt.EndpointAddressLength - endpointBits
	default:
		return nil
	}
	return r
}

// decodeMUPServiceSID returns the segment SID, its SID Structure and its
// endpoint behavior. All three come from one Information Sub-TLV of the SRv6
// L3 Service TLV, as in decodeVPNRoute, so the structure and behavior always
// describe the SID returned with them. MUP NLRIs carry no label field, so a
// SID that signals a transposition cannot be rebuilt and is not usable; an
// ISD keeps it as sent (see pathServiceLabel). All three are zero when the
// path has no usable SID, including one whose SID Structure fails validation.
func decodeMUPServiceSID(attrs []gobgppkt.PathAttributeInterface, label serviceLabel) (string, bgp.SIDStructure, uint16) {
	sid, st, behavior, ok := srv6ServiceSID(attrs, label, gobgppkt.TLVTypeSRv6L3Service)
	if !ok {
		return "", bgp.SIDStructure{}, 0
	}
	addr, ok := netip.AddrFromSlice(sid)
	if !ok {
		return "", bgp.SIDStructure{}, 0
	}
	return addr.String(), st, behavior
}

// teidToUint32 extracts the 32-bit TEID value from gobgp's netip.Addr
// representation (a 4-byte IPv4-shaped address, MSB-first). A non-4-byte addr
// (never produced by the gobgp MUP decoder) yields 0.
func teidToUint32(a netip.Addr) uint32 {
	if !a.Is4() {
		return 0
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// decodeMUPSegmentID returns the Direct Segment Identifier of the BGP MUP
// Extended Community (draft-ietf-bess-mup-safi-01 §3.2): its sub-type and its
// six octets of value split after the second (see bgp.MUPRoute), or zeros
// when the route carries none. Each of the three Direct Segment sub-types
// counts (2-octet AS, IPv4 address, 4-octet AS), the first one found; the
// Interwork Segment sub-types do not identify a direct segment.
func decodeMUPSegmentID(attrs []gobgppkt.PathAttributeInterface) (uint8, uint16, uint32) {
	for _, a := range attrs {
		ec, ok := a.(*gobgppkt.PathAttributeExtendedCommunities)
		if !ok {
			continue
		}
		for _, c := range ec.Value {
			if typ, s2, s4, ok := directSegmentID(c); ok {
				return typ, s2, s4
			}
		}
	}
	return 0, 0, 0
}

// directSegmentID reads c when it is a Direct Segment Identifier.
func directSegmentID(c gobgppkt.ExtendedCommunityInterface) (uint8, uint16, uint32, bool) {
	switch m := c.(type) {
	case *gobgppkt.MUPExtended:
		if m.SubType == gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG {
			return bgp.MUPSegmentID2OctetAS, m.SegmentID2, m.SegmentID4, true
		}
	case *gobgppkt.MUPIPv4AddressSpecificExtended:
		if m.SubType == gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG_IPV4 && m.IPv4.Is4() {
			s2, s4 := splitSegmentID(binary.BigEndian.Uint32(m.IPv4.AsSlice()), m.LocalAdmin)
			return bgp.MUPSegmentIDIPv4Address, s2, s4, true
		}
	case *gobgppkt.MUPFourOctetAsSpecificExtended:
		if m.SubType == gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG_4_OCTET_AS {
			s2, s4 := splitSegmentID(m.AS, m.LocalAdmin)
			return bgp.MUPSegmentID4OctetAS, s2, s4, true
		}
	}
	return 0, 0, 0, false
}

// splitSegmentID splits a 4-octet global and a 2-octet local administrator
// after the value's second octet.
func splitSegmentID(global uint32, local uint16) (uint16, uint32) {
	return uint16(global >> 16), global<<16 | uint32(local)
}
