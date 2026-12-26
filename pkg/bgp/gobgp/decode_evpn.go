package gobgp

import (
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// decodeEVPNRoute builds Vinbero's EVPNRoute view of a received EVPN NLRI
// (AFI 25 / SAFI 70): RT1 (Ethernet A-D), RT2 (MAC/IP), RT3 (Inclusive
// Multicast), RT4 (Ethernet Segment) and RT5 (IP Prefix).
func decodeEVPNRoute(p *apiutil.Path) *bgp.EVPNRoute {
	nlri, ok := p.Nlri.(*gobgppkt.EVPNNLRI)
	if !ok {
		return nil
	}
	switch rt := nlri.RouteTypeData.(type) {
	case *gobgppkt.EVPNMacIPAdvertisementRoute:
		return decodeEVPNMacIP(p, rt)
	case *gobgppkt.EVPNMulticastEthernetTagRoute:
		return decodeEVPNMulticast(p, rt)
	case *gobgppkt.EVPNEthernetAutoDiscoveryRoute:
		return decodeEVPNEthernetAD(p, rt)
	case *gobgppkt.EVPNEthernetSegmentRoute:
		return decodeEVPNEthernetSegment(p, rt)
	case *gobgppkt.EVPNIPPrefixRoute:
		return decodeEVPNIPPrefix(p, rt)
	default:
		return nil
	}
}

// decodeEVPNEthernetAD decodes an RT1 Ethernet A-D route (RFC 7432 §7.1).
//
// One NLRI type carries two different statements, told apart by the Ethernet
// Tag. Per-ES (tag = MAX-ET) is about the segment as a whole: it advertises
// reachability of the ES and its withdrawal is the mass-withdraw signal that
// lets peers converge off a failed link without waiting for every MAC to be
// withdrawn one by one (RFC 7432 §8.2). Per-EVI (any other tag) is about one
// broadcast domain, and its SRv6 SID is what makes aliasing possible: it
// gives a peer somewhere to send traffic for MACs it has only learned from
// another PE on the same segment.
//
// The Single-Active bit rides on the per-ES route's ESI Label extended
// community and matters because it forbids aliasing: on a single-active
// segment only the DF forwards, so spreading traffic across the PEs
// advertising the ES would black-hole whatever landed on a non-DF.
func decodeEVPNEthernetAD(p *apiutil.Path, rt *gobgppkt.EVPNEthernetAutoDiscoveryRoute) *bgp.EVPNRoute {
	r := &bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeEthernetAD,
		ESI:         esiToArray(rt.ESI),
		EthernetTag: rt.ETag,
		RTs:         decodeRouteTargets(p.Attrs),
		NextHop:     decodeNextHop(p.Attrs),
	}
	r.RD = rdString(rt.RD)
	_, singleActive, haveESILabel := decodeESILabel(p.Attrs)
	if r.IsPerES() && !haveESILabel {
		// RFC 7432 §8.2.1 makes the ESI Label extended community mandatory on
		// a per-ES route, so its absence is a malformed advertisement rather
		// than a statement of all-active. Fail closed: the only decision that
		// turns on this bit is whether the segment may be aliased, and
		// aliasing a segment whose redundancy mode we do not actually know
		// would black-hole traffic landing on a non-DF.
		singleActive = true
	}
	decodeEVPNServiceSID(p, r)
	r.SingleActive = singleActive
	return r
}

// decodeESILabel reads the ESI Label extended community (RFC 7432 §7.5),
// returning its 24-bit label, the Single-Active bit, and whether the
// community was there at all. Callers need the third value because absence
// is not the same as a cleared bit: the community is mandatory on a per-ES
// route, so a missing one means the advertisement is malformed, not that the
// segment is all-active.
func decodeESILabel(attrs []gobgppkt.PathAttributeInterface) (uint32, bool, bool) {
	for _, a := range attrs {
		ec, ok := a.(*gobgppkt.PathAttributeExtendedCommunities)
		if !ok {
			continue
		}
		for _, c := range ec.Value {
			if esi, ok := c.(*gobgppkt.ESILabelExtended); ok {
				return esi.Label, esi.IsSingleActive, true
			}
		}
	}
	return 0, false, false
}

// decodeEVPNEthernetSegment decodes an RT4 Ethernet Segment route (RFC 7432
// §7.6). RT4 carries no SRv6 SID; it signals ES membership with the ES-Import
// route target. The ESI and the originating router IP (the next hop) identify
// which PE attaches to the segment, the inputs to DF election.
func decodeEVPNEthernetSegment(p *apiutil.Path, rt *gobgppkt.EVPNEthernetSegmentRoute) *bgp.EVPNRoute {
	r := &bgp.EVPNRoute{
		Type:       bgp.EVPNRouteTypeEthernetSegment,
		IPAddr:     rt.IPAddress.String(),
		ESI:        esiToArray(rt.ESI),
		ESImportRT: decodeESImportRT(p.Attrs),
		NextHop:    decodeNextHop(p.Attrs),
	}
	r.RD = rdString(rt.RD)
	return r
}

// decodeEVPNMacIP decodes an RT2 MAC/IP Advertisement. The End.DT2U
// service SID rides in the BGP Prefix-SID attribute's SRv6 L2 Service TLV
// (RFC 9252 §6.2); decodeSRv6SID folds in any RFC 9252 transposition
// carried in the NLRI's first label.
func decodeEVPNMacIP(p *apiutil.Path, rt *gobgppkt.EVPNMacIPAdvertisementRoute) *bgp.EVPNRoute {
	r := &bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeMACIP,
		EthernetTag: rt.ETag,
		ESI:         esiToArray(rt.ESI),
		RTs:         decodeRouteTargets(p.Attrs),
		NextHop:     decodeNextHop(p.Attrs),
		RouterMAC:   decodeRouterMAC(p.Attrs),
		Color:       decodeColor(p.Attrs),
	}
	r.MobilitySeq, r.Sticky = decodeMACMobility(p.Attrs)
	r.RD = rdString(rt.RD)
	if len(rt.MacAddress) == 6 {
		r.MAC = rt.MacAddress.String()
	}
	if rt.IPAddress.IsValid() {
		if ip := rt.IPAddress.Unmap(); !ip.IsUnspecified() {
			r.IPAddr = ip.String()
		}
	}
	decodeEVPNServiceSID(p, r)
	// Per RFC 9252 §6.2, MPLS Label2 (when present) carries the transposed
	// bits of the SRv6 L3 Service SID on an IRB RT2; without Label2 there is
	// no L3 label field, so only a non-transposed L3 SID can decode.
	var l3Label serviceLabel
	if len(rt.Labels) > 1 {
		l3Label = evpnServiceLabel(rt.Labels[1])
	}
	if sid, st, beh, ok := srv6ServiceSID(p.Attrs, l3Label, gobgppkt.TLVTypeSRv6L3Service); ok {
		if addr, ok := netip.AddrFromSlice(sid); ok {
			r.L3SRv6SID = addr.String()
			r.L3SIDStructure = st
			r.L3EndpointBehavior = beh
		}
	}
	return r
}

// decodeEVPNMulticast decodes an RT3 Inclusive Multicast Ethernet Tag route
// (RFC 7432 §7.3). The End.DT2M flood SID rides in the Prefix-SID L2 Service
// TLV (RFC 9252 §6.3); any transposed bits are carried in the PMSI Tunnel
// label rather than an NLRI label. RD, Ethernet Tag and originating router IP
// (IPAddr) identify the route.
func decodeEVPNMulticast(p *apiutil.Path, rt *gobgppkt.EVPNMulticastEthernetTagRoute) *bgp.EVPNRoute {
	r := &bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeInclusiveMulticast,
		IPAddr:      rt.IPAddress.String(),
		EthernetTag: rt.ETag,
		RTs:         decodeRouteTargets(p.Attrs),
		NextHop:     decodeNextHop(p.Attrs),
	}
	r.RD = rdString(rt.RD)
	decodeEVPNServiceSID(p, r)
	return r
}

// decodeEVPNServiceSID fills the route's SID, its SID Structure and the
// advertising PE's outer source, all from the one Information Sub-TLV that
// supplies the SID.
func decodeEVPNServiceSID(p *apiutil.Path, r *bgp.EVPNRoute) {
	sid, structure, beh, ok := srv6ServiceSID(p.Attrs, pathServiceLabel(p), gobgppkt.TLVTypeSRv6L2Service)
	if !ok {
		return
	}
	addr, ok := netip.AddrFromSlice(sid)
	if !ok {
		return
	}
	r.SRv6SID = addr.String()
	r.SIDStructure = structure
	r.EndpointBehavior = beh
	r.RemoteSrc = remoteSrcOf(addr, structure, defaultLocatorPrefixLen)
}

// defaultLocatorPrefixLen is the assumed SRv6 locator length (bits) when a
// received SID carries no SID Structure Sub-Sub-TLV. /48 matches Vinbero's
// own encapSource() convention and the locators used in the interop labs.
const defaultLocatorPrefixLen uint8 = 48

// evpnPathLabel returns the label field that carries an EVPN route's
// transposed SID bits (RFC 9252 Sec. 6), all of them 24 bits wide.
//
// Where the bits live differs by route type. RT2 and a per-EVI RT1 use the
// NLRI's MPLS Label (Label1 for the L2 Service TLV). RT3 uses the PMSI
// Tunnel attribute's label (Sec. 6.3). A per-ES RT1 sets its NLRI label to
// 0 and carries the bits in the 24-bit ESI Label field of the ESI Label
// extended community when the ESI filtering approach is used along with the
// Transposition Scheme (Sec. 6.1.1); reading the NLRI label there would drop
// the transposed bits and compose a SID that points somewhere else.
func evpnPathLabel(attrs []gobgppkt.PathAttributeInterface, nlri *gobgppkt.EVPNNLRI) serviceLabel {
	switch rt := nlri.RouteTypeData.(type) {
	case *gobgppkt.EVPNMacIPAdvertisementRoute:
		if len(rt.Labels) == 0 {
			return serviceLabel{}
		}
		return evpnServiceLabel(rt.Labels[0])
	case *gobgppkt.EVPNEthernetAutoDiscoveryRoute:
		if rt.ETag != bgp.EVPNMaxEthernetTag {
			return evpnServiceLabel(rt.Label)
		}
		esiLabel, _, ok := decodeESILabel(attrs)
		if !ok {
			return serviceLabel{}
		}
		return evpnServiceLabel(esiLabel)
	case *gobgppkt.EVPNMulticastEthernetTagRoute:
		label, ok := pmsiLabel(attrs)
		if !ok {
			return serviceLabel{}
		}
		return evpnServiceLabel(label)
	case *gobgppkt.EVPNIPPrefixRoute:
		return evpnServiceLabel(rt.Label)
	default:
		return serviceLabel{}
	}
}

// pmsiLabel returns the label of the PMSI Tunnel attribute (Ingress
// Replication) and whether the attribute is there. RFC 9252 §6.3 places the
// RT3 transposition here, mirroring RT2's NLRI label.
func pmsiLabel(attrs []gobgppkt.PathAttributeInterface) (uint32, bool) {
	for _, a := range attrs {
		if p, ok := a.(*gobgppkt.PathAttributePmsiTunnel); ok {
			return p.Label, true
		}
	}
	return 0, false
}

// decodeEVPNIPPrefix decodes an RT5 IP Prefix route (RFC 9136 / RFC 9252 §6.5).
// The End.DT4 / End.DT6 / End.DT46 service SID rides in the BGP Prefix-SID
// attribute's SRv6 L3 Service TLV, folding in any transposed bits from rt.Label.
func decodeEVPNIPPrefix(p *apiutil.Path, rt *gobgppkt.EVPNIPPrefixRoute) *bgp.EVPNRoute {
	r := &bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeIPPrefix,
		ESI:         esiToArray(rt.ESI),
		EthernetTag: rt.ETag,
		RTs:         decodeRouteTargets(p.Attrs),
		NextHop:     decodeNextHop(p.Attrs),
		Color:       decodeColor(p.Attrs),
		RouterMAC:   decodeRouterMAC(p.Attrs),
	}
	r.RD = rdString(rt.RD)
	r.Prefix = evpnIPPrefixText(rt.IPPrefix, rt.IPPrefixLength)
	if rt.GWIPAddress.IsValid() && !rt.GWIPAddress.IsUnspecified() {
		r.GWIPAddr = rt.GWIPAddress.Unmap().String()
	}
	if sid, st, beh, ok := srv6ServiceSID(p.Attrs, pathServiceLabel(p), gobgppkt.TLVTypeSRv6L3Service); ok {
		if addr, ok := netip.AddrFromSlice(sid); ok {
			r.L3SRv6SID = addr.String()
			r.L3SIDStructure = st
			r.L3EndpointBehavior = beh
		}
	}
	return r
}

// evpnIPPrefixText is the prefix of a received RT5, or "" when there is
// none to read. GoBGP hands the prefix of an IPv4 RT5 as a 4-byte address
// and that of an IPv6 RT5 as a 16-byte one, so the address is read in the
// width it came in: an IPv6 ::ffff:a.b.c.d/N is masked as IPv6 (for N <= 32
// it is an IPv6 prefix such as ::/8, not a.b.c.d/N). One that stays
// IPv4-mapped after masking (N >= 96) is not read: Vinbero advertises no RT5
// under such a prefix (evpnIPPrefixKey), and the importer would read it as
// IPv4 with an IPv6 length.
func evpnIPPrefixText(addr netip.Addr, bits uint8) string {
	if !addr.IsValid() || int(bits) > addr.BitLen() {
		return ""
	}
	p := netip.PrefixFrom(addr, int(bits)).Masked()
	if p.Addr().Is4In6() {
		return ""
	}
	return p.String()
}

// evpnRT5HasESIAndGW reports an RT5 whose ESI and GW IP Address are both
// non-zero. RFC 9136 Sec. 3.2 says they "MUST NOT both be non-zero at the
// same time" and that such a route "SHOULD be treated as withdraw": the two
// fields each name the overlay index the prefix resolves through, and a route
// naming two gives no way to choose.
func evpnRT5HasESIAndGW(p *apiutil.Path) bool {
	nlri, ok := p.Nlri.(*gobgppkt.EVPNNLRI)
	if !ok {
		return false
	}
	rt, ok := nlri.RouteTypeData.(*gobgppkt.EVPNIPPrefixRoute)
	if !ok {
		return false
	}
	return esiToArray(rt.ESI) != [10]byte{} && rt.GWIPAddress.IsValid() && !rt.GWIPAddress.IsUnspecified()
}

func decodeRouterMAC(attrs []gobgppkt.PathAttributeInterface) string {
	for _, a := range attrs {
		ec, ok := a.(*gobgppkt.PathAttributeExtendedCommunities)
		if !ok {
			continue
		}
		for _, c := range ec.Value {
			if rm, ok := c.(*gobgppkt.RouterMacExtended); ok && len(rm.Mac) == 6 {
				return rm.Mac.String()
			}
		}
	}
	return ""
}

// decodeMACMobility returns the sequence number and the sticky flag of the
// MAC Mobility extended community (RFC 7432 Sec. 7.7), 0 and false without
// one. A route must not carry more than one; if it does, the highest
// sequence number is taken, and the MAC is sticky if any says so, so a
// malformed route cannot make a MAC easier to move.
func decodeMACMobility(attrs []gobgppkt.PathAttributeInterface) (uint32, bool) {
	var seq uint32
	sticky := false
	for _, a := range attrs {
		ec, ok := a.(*gobgppkt.PathAttributeExtendedCommunities)
		if !ok {
			continue
		}
		for _, c := range ec.Value {
			if mm, ok := c.(*gobgppkt.MacMobilityExtended); ok {
				seq = max(seq, mm.Sequence)
				sticky = sticky || mm.IsSticky
			}
		}
	}
	return seq, sticky
}

// esiToArray renders a gobgp ESI as the RFC 7432 10-byte identifier:
// one Type octet followed by the 9-octet value (matching the wire
// serialization).
func esiToArray(esi gobgppkt.EthernetSegmentIdentifier) [10]byte {
	var out [10]byte
	out[0] = byte(esi.Type)
	copy(out[1:], esi.Value)
	return out
}
