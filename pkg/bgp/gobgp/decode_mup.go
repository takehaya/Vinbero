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
	r.SRv6SID, r.SIDStructure, r.EndpointBehavior = decodeMUPServiceSID(p.Attrs)
	r.SegmentID2, r.SegmentID4 = decodeMUPSegmentID(p.Attrs)

	switch rt := nlri.RouteTypeData.(type) {
	case *gobgppkt.MUPInterworkSegmentDiscoveryRoute:
		r.Type = bgp.MUPRouteTypeISD
		if r.SRv6SID == "" {
			r.SRv6SID, r.SIDStructure, r.EndpointBehavior = transposedMUPSID(p.Attrs)
		}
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
// SID that signals a transposition cannot be rebuilt and is not usable
// (transposedMUPSID tells what an ISD does with one). All three are zero when
// the path has no usable SID, including one whose SID Structure fails
// validation.
func decodeMUPServiceSID(attrs []gobgppkt.PathAttributeInterface) (string, bgp.SIDStructure, uint16) {
	sid, st, behavior, ok := srv6ServiceSID(attrs, serviceLabel{}, gobgppkt.TLVTypeSRv6L3Service)
	if !ok {
		return "", bgp.SIDStructure{}, 0
	}
	addr, ok := netip.AddrFromSlice(sid)
	if !ok {
		return "", bgp.SIDStructure{}, 0
	}
	return addr.String(), st, behavior
}

// transposedMUPSID returns the first SID of the path whose SID Structure
// signals a transposition, as sent: without the transposed bits, which no
// field of a MUP route carries. An ISD keeps it with its structure, because
// the downlink layout refuses a transposition and an ISD refused there keeps
// blocking a shorter ISD; dropping the SID here would send the sessions of
// this ISD's prefix to the shorter one's gateway instead.
func transposedMUPSID(attrs []gobgppkt.PathAttributeInterface) (string, bgp.SIDStructure, uint16) {
	svc := firstServiceTLV(attrs, gobgppkt.TLVTypeSRv6L3Service)
	if svc == nil {
		return "", bgp.SIDStructure{}, 0
	}
	for _, sub := range svc.SubTLVs {
		info, ok := sub.(*gobgppkt.SRv6InformationSubTLV)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(info.SID)
		if !ok || !addr.Is6() {
			continue
		}
		if st, ok := sidStructureOf(info, true); ok && st.TranspositionLen != 0 {
			return addr.String(), st, info.EndpointBehavior
		}
	}
	return "", bgp.SIDStructure{}, 0
}

// rdString renders a route distinguisher, tolerating a nil interface value.
func rdString(rd gobgppkt.RouteDistinguisherInterface) string {
	if rd == nil {
		return ""
	}
	return rd.String()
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

// decodeMUPSegmentID returns the BGP MUP Extended Community segment identifier
// halves (draft §3.2), or (0, 0) when the community is absent. Only the
// Direct Segment sub-type (0) counts: GoBGP also decodes the Interwork Segment
// sub-type into a MUPExtended, and that one does not identify a direct segment.
func decodeMUPSegmentID(attrs []gobgppkt.PathAttributeInterface) (uint16, uint32) {
	for _, a := range attrs {
		ec, ok := a.(*gobgppkt.PathAttributeExtendedCommunities)
		if !ok {
			continue
		}
		for _, c := range ec.Value {
			if mup, ok := c.(*gobgppkt.MUPExtended); ok && mup.SubType == gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG {
				return mup.SegmentID2, mup.SegmentID4
			}
		}
	}
	return 0, 0
}
