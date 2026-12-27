package gobgppath

import (
	"fmt"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

const (
	minCustomSubSubTLVType = 2
	maxCustomSubSubTLVType = 254
	maxSubSubTLVValueBytes = 256
)

// NewCustomSubSubTLV constructs a custom SRv6 Information Sub-Sub-TLV
// (type 2..254, RFC 9252 §2) with its TLV.Length field populated so
// bgp.NewSRv6InformationSubTLV computes the enclosing Sub-TLV length
// accurately.
func NewCustomSubSubTLV(typ uint8, value []byte) (*bgp.PrefixSIDUnknownTLV, error) {
	if typ < minCustomSubSubTLVType || typ > maxCustomSubSubTLVType {
		return nil, fmt.Errorf("gobgppath: Prefix-SID Sub-Sub-TLV type %d must be in [%d,%d]",
			typ, minCustomSubSubTLVType, maxCustomSubSubTLVType)
	}
	if len(value) > maxSubSubTLVValueBytes {
		return nil, fmt.Errorf("gobgppath: Prefix-SID Sub-Sub-TLV value length %d exceeds limit %d",
			len(value), maxSubSubTLVValueBytes)
	}
	return &bgp.PrefixSIDUnknownTLV{
		TLV: bgp.TLV{
			Type:   bgp.TLVType(typ),
			Length: uint16(len(value)),
		},
		Value: append([]byte(nil), value...),
	}, nil
}

// ReadCustomSubSubTLVs returns custom SRv6 Information Sub-Sub-TLVs (types
// 2..254) attached to the SRv6 service SID of serviceType that
// ReadServiceSID reads. It returns ReadServiceSID's error when that SID is
// refused, so the metadata of an unusable SID is never returned.
func ReadCustomSubSubTLVs(attrs []bgp.PathAttributeInterface, serviceType bgp.TLVType) ([]cplane.PrefixSIDSubSubTLV, error) {
	if _, err := ReadServiceSID(attrs, serviceType); err != nil {
		return nil, err
	}
	info, err := firstSRv6InfoSubTLV(attrs, serviceType)
	if err != nil {
		return nil, err
	}
	var out []cplane.PrefixSIDSubSubTLV
	for _, ss := range info.SubSubTLVs {
		u, ok := ss.(*bgp.PrefixSIDUnknownTLV)
		if !ok {
			continue
		}
		typ := uint8(u.Type)
		if typ < minCustomSubSubTLVType || typ > maxCustomSubSubTLVType {
			continue
		}
		out = append(out, cplane.PrefixSIDSubSubTLV{
			Type:  typ,
			Value: append([]byte(nil), u.Value...),
		})
	}
	return out, nil
}

// firstSRv6InfoSubTLV returns the first Information Sub-TLV of the first
// SRv6 Service TLV of serviceType, the one ReadServiceSID reads: RFC 9252
// Sec. 7 says every later Service TLV of the type MUST be ignored, and
// Sec. 3.1 that a receiver SHOULD use the first Information Sub-TLV.
func firstSRv6InfoSubTLV(attrs []bgp.PathAttributeInterface, serviceType bgp.TLVType) (*bgp.SRv6InformationSubTLV, error) {
	svc := firstServiceTLV(attrs, serviceType)
	if svc == nil {
		return nil, ErrMissingSID
	}
	for _, sub := range svc.SubTLVs {
		info, ok := sub.(*bgp.SRv6InformationSubTLV)
		if !ok {
			continue
		}
		if info == nil {
			return nil, ErrInvalidSID
		}
		return info, nil
	}
	return nil, ErrMissingSID
}

// firstServiceTLV returns the first SRv6 Service TLV of serviceType, or nil.
func firstServiceTLV(attrs []bgp.PathAttributeInterface, serviceType bgp.TLVType) *bgp.SRv6ServiceTLV {
	for _, a := range attrs {
		ps, ok := a.(*bgp.PathAttributePrefixSID)
		if !ok || ps == nil {
			continue
		}
		for _, t := range ps.TLVs {
			if svc, ok := t.(*bgp.SRv6ServiceTLV); ok && svc != nil && svc.Type == serviceType {
				return svc
			}
		}
	}
	return nil
}

// ReadLargeCommunities returns RFC 8092 BGP Large Communities from attrs.
func ReadLargeCommunities(attrs []bgp.PathAttributeInterface) []cplane.LargeCommunity {
	var out []cplane.LargeCommunity
	for _, a := range attrs {
		lc, ok := a.(*bgp.PathAttributeLargeCommunities)
		if !ok || lc == nil {
			continue
		}
		for _, v := range lc.Values {
			if v == nil {
				continue
			}
			out = append(out, cplane.LargeCommunity{
				GlobalAdmin: v.ASN,
				LocalData1:  v.LocalData1,
				LocalData2:  v.LocalData2,
			})
		}
	}
	return out
}
