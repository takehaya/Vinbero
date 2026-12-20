package gobgp

import (
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// decodePrefixSIDSubSubTLVs extracts custom SRv6 Information Sub-Sub-TLVs
// (types 2..254, kept by GoBGP as PrefixSIDUnknownTLV per RFC 9252 §2) from
// the Information Sub-TLV that supplies the path's service SID, so they
// always describe the SID the route carries.
func decodePrefixSIDSubSubTLVs(attrs []gobgppkt.PathAttributeInterface, label serviceLabel, tlvType gobgppkt.TLVType) []bgp.PrefixSIDSubSubTLV {
	info, _, _, ok := selectSRv6Information(attrs, label, tlvType)
	if !ok {
		return nil
	}
	var out []bgp.PrefixSIDSubSubTLV
	for _, ss := range info.SubSubTLVs {
		u, ok := ss.(*gobgppkt.PrefixSIDUnknownTLV)
		if !ok {
			continue
		}
		typ := uint8(u.Type)
		if typ < bgp.MinCustomPrefixSIDSubSubTLVType || typ > bgp.MaxCustomPrefixSIDSubSubTLVType {
			continue
		}
		out = append(out, bgp.PrefixSIDSubSubTLV{
			Type:  typ,
			Value: append([]byte(nil), u.Value...),
		})
	}
	return out
}

// decodeLargeCommunities extracts RFC 8092 BGP Large Communities (type 32).
func decodeLargeCommunities(attrs []gobgppkt.PathAttributeInterface) []bgp.LargeCommunity {
	var out []bgp.LargeCommunity
	for _, a := range attrs {
		lc, ok := a.(*gobgppkt.PathAttributeLargeCommunities)
		if !ok {
			continue
		}
		for _, v := range lc.Values {
			if v == nil {
				continue
			}
			out = append(out, bgp.LargeCommunity{
				GlobalAdmin: v.ASN,
				LocalData1:  v.LocalData1,
				LocalData2:  v.LocalData2,
			})
		}
	}
	return out
}
