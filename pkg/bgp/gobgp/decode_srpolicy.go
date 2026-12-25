package gobgp

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// decodeSRPolicy builds the Vinbero view of a received BGP SR Policy
// (SAFI 73) path. The {Color, Endpoint} key and Distinguisher come from
// the NLRI (RFC 9830); a single CandidatePath (preference + transport
// SID list) comes from the SR Policy Tunnel Encapsulation attribute
// (Tunnel Type 15). One NLRI carries exactly one candidate path.
//
// Returns nil when the path is not a well-formed IPv6 SR Policy. On a
// withdrawal the path carries the NLRI but no attributes, so the
// returned candidate has the default preference and an empty segment
// list; one gobgp makes when a session is lost can keep the attributes of
// the path. The applier keys the removal off {Color, Endpoint,
// Distinguisher} and the event's Source, and ignores the rest.
func decodeSRPolicy(p *apiutil.Path) *bgp.SRPolicy {
	nlri, ok := p.Nlri.(*gobgppkt.SRPolicyNLRI)
	if !ok {
		return nil
	}
	// Endpoint must be a 16-byte IPv6 address. gobgp does not width-validate
	// the NLRI endpoint, so a 4-byte (IPv4) endpoint on the IPv6 family would
	// otherwise decode to an Is4() key that can never match the always-IPv6
	// VPN next hop -- the policy would install but silently never steer.
	if len(nlri.Endpoint) != 16 {
		return nil
	}
	endpoint, ok := netip.AddrFromSlice(nlri.Endpoint)
	if !ok || !endpoint.Is6() {
		return nil
	}
	preference, lists, invalid := decodeSRPolicyTunnel(p.Attrs)
	if p.Withdrawal {
		// A withdrawal carries no tunnel to judge.
		invalid = nil
	}
	llgrStale, _ := decodeLLGRCommunities(p.Attrs)
	rts, otherRTs, noAdvertise := decodeSRPolicyReach(p.Attrs)
	cand := bgp.CandidatePath{
		Origin:              bgp.OriginBGP,
		Originator:          srPolicyOriginator(p),
		Distinguisher:       nlri.Distinguisher,
		Preference:          preference,
		SegmentLists:        lists,
		InvalidSegmentLists: invalid,
		LLGRStale:           llgrStale,
		RouteTargets:        rts,
		OtherRouteTargets:   otherRTs,
		NoAdvertise:         noAdvertise,
	}
	// SegmentList is the single-list view every current consumer reads: the
	// first usable list, which is also what gets programmed until weighted
	// selection lands in the data plane.
	if len(lists) > 0 {
		cand.SegmentList = lists[0].Segments
		cand.SegmentMeta = lists[0].SegmentMeta
	}
	return &bgp.SRPolicy{
		Color:      nlri.Color,
		Endpoint:   endpoint,
		Candidates: []bgp.CandidatePath{cand},
	}
}

// decodeSRPolicyReach returns the headends an SR Policy path is for: the
// addresses of its IPv4-address-specific Route Targets, sorted and without
// duplicates, which RFC 9830 Section 4.2.2 matches against the receiver's
// BGP Identifier; whether it carries a Route Target of another format
// (two-octet or four-octet AS, or IPv6 address), which cannot name one; and
// whether it carries NO_ADVERTISE.
func decodeSRPolicyReach(attrs []gobgppkt.PathAttributeInterface) ([]netip.Addr, bool, bool) {
	var rts []netip.Addr
	otherRTs, noAdvertise := false, false
	for _, a := range attrs {
		switch attr := a.(type) {
		case *gobgppkt.PathAttributeCommunities:
			noAdvertise = noAdvertise || slices.Contains(attr.Value, uint32(gobgppkt.COMMUNITY_NO_ADVERTISE))
		case *gobgppkt.PathAttributeExtendedCommunities:
			for _, c := range attr.Value {
				ip4, isRT := routeTarget(c)
				switch {
				case ip4.IsValid():
					rts = append(rts, ip4)
				case isRT:
					otherRTs = true
				}
			}
		case *gobgppkt.PathAttributeIP6ExtendedCommunities:
			otherRTs = otherRTs || slices.ContainsFunc(attr.Value, isIPv6RouteTarget)
		}
	}
	slices.SortFunc(rts, netip.Addr.Compare)
	return slices.Compact(rts), otherRTs, noAdvertise
}

// isIPv6RouteTarget reports whether c, from the IPv6 Address Specific
// Extended Community attribute (RFC 5701), is a Route Target.
func isIPv6RouteTarget(c gobgppkt.ExtendedCommunityInterface) bool {
	ip6, ok := c.(*gobgppkt.IPv6AddressSpecificExtended)
	return ok && ip6.IsTransitive && ip6.SubType == gobgppkt.EC_SUBTYPE_ROUTE_TARGET
}

// routeTarget reports whether c is a Route Target (a transitive two-octet
// AS, IPv4 address or four-octet AS specific community of sub-type 2), and
// returns its address when it is of the IPv4-address format.
func routeTarget(c gobgppkt.ExtendedCommunityInterface) (netip.Addr, bool) {
	typ, sub := c.GetTypes()
	if sub != gobgppkt.EC_SUBTYPE_ROUTE_TARGET {
		return netip.Addr{}, false
	}
	switch typ {
	case gobgppkt.EC_TYPE_TRANSITIVE_IP4_SPECIFIC:
		if ip4, ok := c.(*gobgppkt.IPv4AddressSpecificExtended); ok {
			return ip4.IPv4, true
		}
		return netip.Addr{}, true
	case gobgppkt.EC_TYPE_TRANSITIVE_TWO_OCTET_AS_SPECIFIC, gobgppkt.EC_TYPE_TRANSITIVE_FOUR_OCTET_AS_SPECIFIC:
		return netip.Addr{}, true
	}
	return netip.Addr{}, false
}

// markSRPolicyHeadend sets NotForThisHeadend on the candidate paths of a
// received SR Policy whose route targets do not name id, this speaker's BGP
// Identifier (RFC 9830 Section 4.2.2).
func markSRPolicyHeadend(p *bgp.SRPolicy, id netip.Addr) {
	if p == nil {
		return
	}
	for i := range p.Candidates {
		p.Candidates[i].NotForThisHeadend = !p.Candidates[i].ForHeadend(id)
	}
}

// srPolicyOriginator returns the originator BGP gives an SR Policy path (RFC
// 9830 Section 2.1). Its AS number is the AS that originated the route. Its
// node address is the IP address of a Route Origin community, else the
// ORIGINATOR_ID, else the Router ID of the peer the path came from.
func srPolicyOriginator(p *apiutil.Path) bgp.Originator {
	var routeOrigin, originatorID netip.Addr
	for _, a := range p.Attrs {
		switch attr := a.(type) {
		case *gobgppkt.PathAttributeExtendedCommunities:
			routeOrigin = routeOriginAddr(attr.Value)
		case *gobgppkt.PathAttributeOriginatorId:
			originatorID = attr.Value
		}
	}
	o := bgp.Originator{ASN: originAS(p), Node: p.PeerID}
	switch {
	case routeOrigin.IsValid():
		o.Node = routeOrigin
	case originatorID.IsValid():
		o.Node = originatorID
	}
	return o
}

// routeOriginAddr returns the address a Route Origin community (RFC 4360
// Section 5) carries, or the zero Addr. The communities of a path have no
// order, so of several the lowest address is taken.
func routeOriginAddr(communities []gobgppkt.ExtendedCommunityInterface) netip.Addr {
	var lowest netip.Addr
	for _, c := range communities {
		ip4, ok := c.(*gobgppkt.IPv4AddressSpecificExtended)
		if !ok || !ip4.IsTransitive || ip4.SubType != gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN {
			continue
		}
		if !lowest.IsValid() || ip4.IPv4.Less(lowest) {
			lowest = ip4.IPv4
		}
	}
	return lowest
}

// originAS returns the AS that originated p: the last one of its AS_PATH, or
// the lowest one of an AS_SET there, which has no order. A path without one was
// originated in the peer's own AS. Confederation segments name member ASes, not
// the origin.
func originAS(p *apiutil.Path) uint32 {
	origin := p.PeerASN
	for _, a := range p.Attrs {
		asPath, ok := a.(*gobgppkt.PathAttributeAsPath)
		if !ok {
			continue
		}
		for _, segment := range asPath.Value {
			ases := segment.GetAS()
			if len(ases) == 0 {
				continue
			}
			switch segment.GetType() {
			case gobgppkt.BGP_ASPATH_ATTR_TYPE_SEQ:
				origin = ases[len(ases)-1]
			case gobgppkt.BGP_ASPATH_ATTR_TYPE_SET:
				origin = slices.Min(ases)
			}
		}
	}
	return origin
}

// decodeSRPolicyTunnel walks the SR Policy tunnel sub-TLVs once and returns
// the candidate path's preference, its valid Segment Lists and those it
// cannot use:
//   - Preference sub-TLV (RFC 9830 type 12); RFC 9256 default when absent.
//   - every Segment List sub-TLV (type 128), each with the share from its
//     nested Weight sub-TLV, or SRPolicyDefaultWeight when it carries none.
//
// A Segment List is valid only when Vinbero can use every segment of it as
// written (decodeSegmentList). One that is not is invalid as a whole, as RFC
// 9256 Section 5.1 requires, and never shortened to the segments that are
// left: <P1, adjacency, PE> installed as <P1, PE> would steer traffic off the
// path the sender asked for while the policy looked up.
//
// An invalid list is refused on its own rather than taking the candidate with
// it: the other lists are independent statements about how to reach the same
// endpoint, and the candidate path stays usable with them. A candidate whose
// lists are ALL invalid has no valid list and so is invalid itself, and the
// next candidate by preference is taken. A path with no SR Policy tunnel, or
// with a tunnel of no Segment List, counts as one invalid entry of Index 0.
func decodeSRPolicyTunnel(attrs []gobgppkt.PathAttributeInterface) (uint32, []bgp.WeightedSegmentList, []bgp.InvalidSegmentList) {
	preference := uint32(bgp.SRPolicyDefaultPreference)
	tlvs, ok := findSRPolicyTunnel(attrs)
	if !ok {
		// GoBGP refuses a Tunnel Encapsulation attribute it cannot decode,
		// one with a segment of Type C to K among them, and drops it from
		// the path (RFC 7606 attribute discard), so such a path arrives here
		// without its tunnel.
		return preference, nil, []bgp.InvalidSegmentList{{Reason: "the path carries no SR Policy tunnel: " +
			"its Tunnel Encapsulation attribute is absent, has no SR Policy tunnel, or was discarded as " +
			"malformed or carrying a segment of Type C to K, which the BGP decoder does not read " +
			"(the preference shown is the default)"}}
	}
	var lists []bgp.WeightedSegmentList
	var invalid []bgp.InvalidSegmentList
	n := 0
	for _, tlv := range tlvs {
		switch v := tlv.(type) {
		case *gobgppkt.TunnelEncapSubTLVSRPreference:
			preference = v.Preference
		case *gobgppkt.TunnelEncapSubTLVSRSegmentList:
			n++
			l, reason := decodeSegmentList(v)
			if reason != "" {
				invalid = append(invalid, bgp.InvalidSegmentList{Index: n, Reason: reason})
				continue
			}
			lists = append(lists, l)
		}
	}
	if n == 0 {
		invalid = append(invalid, bgp.InvalidSegmentList{Reason: "the SR Policy tunnel carries no Segment List"})
	}
	return preference, lists, invalid
}

// decodeSegmentList extracts one Segment List's share, transport SIDs and
// optional per-segment SRv6 Endpoint Behavior and SID Structure metadata.
// reason is empty when the list is valid, and says why it is not otherwise.
// When no segment carries metadata, the returned metadata slice is nil. The
// V-flag of a segment is not acted on: Vinbero does not verify SIDs.
func decodeSegmentList(v *gobgppkt.TunnelEncapSubTLVSRSegmentList) (bgp.WeightedSegmentList, string) {
	weight, ok := segmentListWeight(v)
	if !ok {
		return bgp.WeightedSegmentList{}, "its weight is 0"
	}
	var segments []netip.Addr
	var metas []bgp.SRPolicySegmentMeta
	hasMeta := false
	for i, seg := range v.Segments {
		addr, meta, reason := decodeSegment(seg)
		if reason != "" {
			return bgp.WeightedSegmentList{}, fmt.Sprintf("segment %d %s", i+1, reason)
		}
		segments = append(segments, addr)
		hasMeta = hasMeta || !meta.IsZero()
		metas = append(metas, meta)
	}
	// A list that names no segment carries no path; treating it as an
	// empty-but-valid list would install a policy that encapsulates to
	// nothing.
	if len(segments) == 0 {
		return bgp.WeightedSegmentList{}, "it carries no segment"
	}
	if !hasMeta {
		metas = nil
	}
	return bgp.WeightedSegmentList{Segments: segments, SegmentMeta: metas, Weight: weight}, ""
}

// decodeSegment returns the SRv6 SID of one segment of a Segment List and
// its metadata, or the reason Vinbero cannot use the segment. Only a Type B
// segment (an SRv6 SID) is used. A Type A segment is an SR-MPLS label, which
// an SRv6 headend cannot put on a packet (RFC 9256 Section 5.1 also makes a
// list mixing SR-MPLS and SRv6 segments invalid). Types C to H are SR-MPLS
// segments too: they name a node or adjacency and may carry its SR-MPLS SID.
// Types I to K name an IPv6 node or adjacency and may carry its
// SRv6 SID (RFC 9831); without one, only a topology database, which Vinbero
// does not have, could resolve them. GoBGP decodes none of Types C to K
// today (see decodeSRPolicyTunnel), and one it ever hands over is refused by
// the default case until this function learns to read its SID.
func decodeSegment(seg gobgppkt.TunnelEncapSubTLVInterface) (netip.Addr, bgp.SRPolicySegmentMeta, string) {
	switch s := seg.(type) {
	case *gobgppkt.SegmentTypeB:
		addr, ok := netip.AddrFromSlice(s.SID)
		if !ok || !usableSegmentSID(addr) {
			return netip.Addr{}, bgp.SRPolicySegmentMeta{}, "is of Type B but its SID is not a global-scope IPv6 unicast address"
		}
		return addr, decodeSegmentTypeBMeta(s), ""
	case *gobgppkt.SegmentTypeA:
		return netip.Addr{}, bgp.SRPolicySegmentMeta{}, "is of Type A, an SR-MPLS label, which an SRv6 headend cannot carry"
	default:
		return netip.Addr{}, bgp.SRPolicySegmentMeta{}, fmt.Sprintf("is of segment type %s, which names no SRv6 SID Vinbero can use", segmentTypeCode(seg))
	}
}

// segmentTypeCode returns the type code a segment has on the wire, or "?"
// when it cannot be encoded.
func segmentTypeCode(seg gobgppkt.TunnelEncapSubTLVInterface) string {
	b, err := seg.Serialize()
	if err != nil || len(b) == 0 {
		return "?"
	}
	return strconv.Itoa(int(b[0]))
}

// usableSegmentSID reports whether addr can be a segment of an SRv6 segment
// list: a global-scope IPv6 unicast address that is not IPv4-mapped.
func usableSegmentSID(addr netip.Addr) bool {
	return addr.Is6() && !addr.Is4In6() && addr.IsGlobalUnicast()
}

func decodeSegmentTypeBMeta(b *gobgppkt.SegmentTypeB) bgp.SRPolicySegmentMeta {
	if b.SRv6EBS == nil {
		return bgp.SRPolicySegmentMeta{}
	}
	return bgp.SRPolicySegmentMeta{
		EndpointBehavior: uint16(b.SRv6EBS.Behavior),
		Structure: bgp.SIDStructure{
			LocatorBlockLen: b.SRv6EBS.BlockLen,
			LocatorNodeLen:  b.SRv6EBS.NodeLen,
			FunctionLen:     b.SRv6EBS.FuncLen,
			ArgumentLen:     b.SRv6EBS.ArgLen,
		},
	}
}

// segmentListWeight reads a list's share. ok is false when the list must not
// be used.
//
// An absent Weight sub-TLV and an explicit weight of 0 are NOT the same
// thing, and conflating them overrides what the advertiser asked for. RFC
// 9256 sets the default weight to 1 when none is given, but declares a
// segment list invalid when "its weight is 0" -- an explicit 0 withdraws
// that list from the ECMP set. The distinction is safe to rely on: gobgp
// only allocates Weight when a Weight sub-TLV is actually present on the
// wire, and Vinbero's own advertise path leaves it unset, so a peer that
// omits the weight is never mistaken for one that disabled the list. Reading it as 1 would put a list the sender
// disabled back into service, and if it were the first list it would become
// the one actually programmed.
func segmentListWeight(v *gobgppkt.TunnelEncapSubTLVSRSegmentList) (uint32, bool) {
	if v.Weight == nil {
		return bgp.SRPolicyDefaultWeight, true
	}
	if v.Weight.Weight == 0 {
		return 0, false
	}
	return v.Weight.Weight, true
}

// findSRPolicyTunnel returns the sub-TLVs of the SR Policy tunnel (Tunnel
// Type 15) within the Tunnel Encapsulation attribute. ok is false when the
// path carries no such tunnel.
func findSRPolicyTunnel(attrs []gobgppkt.PathAttributeInterface) ([]gobgppkt.TunnelEncapSubTLVInterface, bool) {
	for _, a := range attrs {
		te, ok := a.(*gobgppkt.PathAttributeTunnelEncap)
		if !ok {
			continue
		}
		for _, tlv := range te.Value {
			if tlv.Type == gobgppkt.TUNNEL_TYPE_SR_POLICY {
				return tlv.Value, true
			}
		}
	}
	return nil, false
}
