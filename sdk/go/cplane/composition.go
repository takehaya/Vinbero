package cplane

import (
	"encoding/binary"
	"fmt"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

func (c *Client) ApplyComposition(set Composition) error {
	if set.Revision == 0 {
		return fmt.Errorf("composition: nonzero input revision required")
	}
	for _, r := range set.Advertisements {
		if r.Path == nil {
			return fmt.Errorf("composition: missing advertised path")
		}
	}
	if err := c.checkRawAdvertisementsMetadata(set.Advertisements); err != nil {
		return err
	}
	entries := make([]HeadendEntry, 0, len(set.Headends))
	for _, h := range set.Headends {
		entries = append(entries, h.Entry)
	}
	if err := c.checkHeadendVRFs(entries); err != nil {
		return err
	}
	count := 1 + len(set.Headends) + len(set.Uplinks) + len(set.EVPN) + len(set.Advertisements)
	return c.apply(CompositionSet, count, func(i int) []byte {
		var body, chunk wire.Encoder
		if i == 0 {
			chunk.Uint(8, set.Revision)
			if set.PruneMUPOnRefusal {
				chunk.Uint(11, 1)
			}
			return chunk
		}
		i--
		if i < len(set.Headends) {
			h := set.Headends[i]
			body.String(1, h.Context)
			body.Message(2, encodeHeadendBody(h.Entry))
			chunk.Message(4, body)
			return chunk
		}
		i -= len(set.Headends)
		if i < len(set.Uplinks) {
			u := set.Uplinks[i]
			body.String(1, u.Context)
			body.String(2, u.Endpoint)
			body.Uint(3, uint64(u.TEID))
			body.Uint(4, uint64(u.TEIDBits))
			for _, s := range u.Segments {
				body.Message(5, []byte(s))
			}
			body.String(6, u.SrcAddr)
			chunk.Message(5, body)
			return chunk
		}
		i -= len(set.Uplinks)
		if i < len(set.EVPN) {
			e := set.EVPN[i]
			body.String(1, e.Context)
			body.String(2, e.MAC)
			for _, s := range e.Segments {
				body.Message(3, []byte(s))
			}
			body.String(4, e.SrcAddr)
			body.String(5, e.RemoteSrc)
			if e.Flood {
				body.Uint(6, 1)
			}
			chunk.Message(6, body)
			return chunk
		}
		i -= len(set.EVPN)
		r := set.Advertisements[i]
		body.String(1, r.Context)
		body.String(2, r.VRF)
		var path wire.Encoder
		path.String(1, r.Path.Codec)
		path.Uint(2, uint64(r.Path.AFI))
		path.Uint(3, uint64(r.Path.SAFI))
		path.Bytes(4, r.Path.NLRI)
		for _, a := range r.Path.Attributes {
			path.Message(5, a)
		}
		body.Message(3, path)
		chunk.Message(7, body)
		return chunk
	})
}

func (c *Client) checkRawAdvertisementsMetadata(advs []RawAdvertisement) error {
	for _, r := range advs {
		if r.Path == nil || !rawPathHasScopedMetadata(r.Path.Attributes) {
			continue
		}
		if fh, ok := c.Host.(FeatureHost); ok && fh.Features()&FeatureScopedBGPMetadata != 0 {
			return nil
		}
		return ErrNoScopedBGPMetadata
	}
	return nil
}

func rawPathHasScopedMetadata(attrs [][]byte) bool {
	for _, raw := range attrs {
		code, val, ok := parseRawBGPAttr(raw)
		if !ok {
			continue
		}
		if code == 32 { // RFC 8092 LARGE_COMMUNITIES
			return true
		}
		if code == 40 && rawPrefixSIDHasCustomSubSubTLV(val) { // RFC 8669 / 9252 PREFIX_SID
			return true
		}
	}
	return false
}

func parseRawBGPAttr(raw []byte) (code uint8, val []byte, ok bool) {
	if len(raw) < 3 {
		return 0, nil, false
	}
	flags := raw[0]
	code = raw[1]
	hdrLen := 3
	var attrLen int
	if flags&0x10 != 0 {
		if len(raw) < 4 {
			return 0, nil, false
		}
		hdrLen = 4
		attrLen = int(binary.BigEndian.Uint16(raw[2:4]))
	} else {
		attrLen = int(raw[2])
	}
	if hdrLen+attrLen > len(raw) {
		return 0, nil, false
	}
	return code, raw[hdrLen : hdrLen+attrLen], true
}

func rawPrefixSIDHasCustomSubSubTLV(body []byte) bool {
	for len(body) >= 3 {
		tlvType := body[0]
		tlvLen := int(binary.BigEndian.Uint16(body[1:3]))
		if 3+tlvLen > len(body) {
			return false
		}
		tlvVal := body[3 : 3+tlvLen]
		body = body[3+tlvLen:]
		// SRv6 L3 Service (5) or L2 Service (6): 1 reserved byte followed by Sub-TLVs.
		if (tlvType == 5 || tlvType == 6) && len(tlvVal) > 1 && rawSRv6ServiceHasCustomSubSubTLV(tlvVal[1:]) {
			return true
		}
	}
	return false
}

func rawSRv6ServiceHasCustomSubSubTLV(subTLVs []byte) bool {
	for len(subTLVs) >= 3 {
		subType := subTLVs[0]
		subLen := int(binary.BigEndian.Uint16(subTLVs[1:3]))
		if 3+subLen > len(subTLVs) {
			return false
		}
		subVal := subTLVs[3 : 3+subLen]
		subTLVs = subTLVs[3+subLen:]
		// SRv6 Information Sub-TLV (1): reserved(1)+SID(16)+flags(1)+behavior(2)+reserved(1) = 21 bytes.
		if subType == 1 && len(subVal) > 21 && rawSubSubTLVsHaveCustom(subVal[21:]) {
			return true
		}
	}
	return false
}

func rawSubSubTLVsHaveCustom(subSubs []byte) bool {
	for len(subSubs) >= 3 {
		ssType := subSubs[0]
		ssLen := int(binary.BigEndian.Uint16(subSubs[1:3]))
		if 3+ssLen > len(subSubs) {
			return false
		}
		if ssType != 1 { // Type 1 is standard SID Structure; any other type is custom/scoped.
			return true
		}
		subSubs = subSubs[3+ssLen:]
	}
	return false
}
