package gobgp

import (
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// decodePrefixSIDSubSubTLVs extracts custom SRv6 Information Sub-Sub-TLVs
// (types 2..254, kept by GoBGP as PrefixSIDUnknownTLV per RFC 9252 §2) from
// the first valid SRv6 Information Sub-TLV matching tlvType.
func decodePrefixSIDSubSubTLVs(attrs []gobgppkt.PathAttributeInterface, label serviceLabel, tlvType gobgppkt.TLVType) []bgp.PrefixSIDSubSubTLV {
	info := firstValidSRv6InfoSubTLV(attrs, label, tlvType)
	if info == nil {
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

func firstValidSRv6InfoSubTLV(attrs []gobgppkt.PathAttributeInterface, label serviceLabel, tlvType gobgppkt.TLVType) *gobgppkt.SRv6InformationSubTLV {
	for _, a := range attrs {
		psid, ok := a.(*gobgppkt.PathAttributePrefixSID)
		if !ok {
			continue
		}
		if info := validInfoFromPrefixSID(psid, label, tlvType); info != nil {
			return info
		}
	}
	return nil
}

func validInfoFromPrefixSID(psid *gobgppkt.PathAttributePrefixSID, label serviceLabel, tlvType gobgppkt.TLVType) *gobgppkt.SRv6InformationSubTLV {
	l3 := tlvType == gobgppkt.TLVTypeSRv6L3Service
	for _, tlv := range psid.TLVs {
		svc, ok := tlv.(*gobgppkt.SRv6ServiceTLV)
		if !ok || svc.Type != tlvType {
			continue
		}
		for _, st := range svc.SubTLVs {
			info, ok := st.(*gobgppkt.SRv6InformationSubTLV)
			if !ok || !isValidSRv6InfoSubTLV(info, label, l3) {
				continue
			}
			return info
		}
	}
	return nil
}

func isValidSRv6InfoSubTLV(info *gobgppkt.SRv6InformationSubTLV, label serviceLabel, l3 bool) bool {
	if len(info.SID) != 16 {
		return false
	}
	structure, ok := sidStructureOf(info, l3)
	if !ok {
		return false
	}
	if structure.TranspositionLen == 0 {
		return true
	}
	folded := make([]byte, 16)
	copy(folded, info.SID)
	return foldTransposedLabel(folded, label, structure.TranspositionLen, structure.TranspositionOffset)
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
