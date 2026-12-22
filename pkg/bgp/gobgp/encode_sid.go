package gobgp

import (
	"fmt"
	"net/netip"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func buildSRv6ServiceTLV(
	tlvType gobgppkt.TLVType,
	sidStr string,
	behavior gobgppkt.SRBehavior,
	st bgp.SIDStructure,
	customSubs []bgp.PrefixSIDSubSubTLV,
) (*gobgppkt.SRv6ServiceTLV, error) {
	sid, err := netip.ParseAddr(sidStr)
	if err != nil {
		return nil, fmt.Errorf("parse SRv6 SID %q: %w", sidStr, err)
	}
	var subSubs []gobgppkt.PrefixSIDTLVInterface
	if !st.IsZero() {
		// Transposition zeroes SID bits on the wire and places them in the
		// NLRI label (RFC 9252 §4), which this encoder does not perform.
		if st.TranspositionLen != 0 || st.TranspositionOffset != 0 {
			return nil, fmt.Errorf("SID Structure with transposition %d/%d is not supported on advertise",
				st.TranspositionLen, st.TranspositionOffset)
		}
		subSubs = append(subSubs, gobgppkt.NewSRv6SIDStructureSubSubTLV(
			st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen,
			st.ArgumentLen, st.TranspositionLen, st.TranspositionOffset))
	}
	extraSubs, err := buildCustomPrefixSIDSubSubTLVs(customSubs)
	if err != nil {
		return nil, err
	}
	subSubs = append(subSubs, extraSubs...)
	// Sub-sub-TLVs must go through the constructor so GoBGP computes Length.
	infoSubTLV := gobgppkt.NewSRv6InformationSubTLV(sid, behavior, subSubs...)
	return gobgppkt.NewSRv6ServiceTLV(tlvType, infoSubTLV), nil
}

func buildSRv6ServicePrefixSID(
	tlvType gobgppkt.TLVType,
	sidStr string,
	behavior gobgppkt.SRBehavior,
	st bgp.SIDStructure,
	customSubs []bgp.PrefixSIDSubSubTLV,
) (*gobgppkt.PathAttributePrefixSID, error) {
	svcTLV, err := buildSRv6ServiceTLV(tlvType, sidStr, behavior, st, customSubs)
	if err != nil {
		return nil, err
	}
	return gobgppkt.NewPathAttributePrefixSID(svcTLV), nil
}
