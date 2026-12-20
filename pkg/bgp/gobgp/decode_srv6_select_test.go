package gobgp

import (
	"net/netip"
	"testing"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func informationSubTLV(sid string) *gobgppkt.SRv6InformationSubTLV {
	return &gobgppkt.SRv6InformationSubTLV{SID: netip.MustParseAddr(sid).AsSlice()}
}

func l3ServiceTLV(subTLVs ...gobgppkt.PrefixSIDTLVInterface) *gobgppkt.SRv6ServiceTLV {
	return &gobgppkt.SRv6ServiceTLV{
		TLV:     gobgppkt.TLV{Type: gobgppkt.TLVTypeSRv6L3Service},
		SubTLVs: subTLVs,
	}
}

func prefixSID(tlvs ...gobgppkt.PrefixSIDTLVInterface) *gobgppkt.PathAttributePrefixSID {
	return &gobgppkt.PathAttributePrefixSID{TLVs: tlvs}
}

// A Sub-TLV that cannot supply a usable SID must be skipped, not abort the
// walk: a later Information Sub-TLV on the same path may still be valid.
func TestDecodeSRv6SID_SkipsInvalidInformationSubTLV(t *testing.T) {
	psid := prefixSID(l3ServiceTLV(
		&gobgppkt.SRv6InformationSubTLV{SID: []byte{1, 2, 3}},
		informationSubTLV("fd00:1:1::200"),
	))
	if got := decodeSRv6SID([]gobgppkt.PathAttributeInterface{psid}, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != "fd00:1:1::200" {
		t.Errorf("decodeSRv6SID = %q, want the valid second Sub-TLV", got)
	}
}

// A structure whose length fields run past 128 bits is semantically invalid
// (all values are attacker-controlled); the Sub-TLV is skipped and the next
// one is considered.
func TestDecodeSRv6SID_SkipsInvalidStructureThenContinues(t *testing.T) {
	bad := informationSubTLV("fd00:1:1::100")
	bad.SubSubTLVs = []gobgppkt.PrefixSIDTLVInterface{
		// lbl+lnl+fl+al = 32+16+16+0, fit; tl+to = 20+120 overflows.
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 20, 120),
	}
	psid := prefixSID(l3ServiceTLV(bad, informationSubTLV("fd00:1:1::200")))
	if got := decodeSRv6SID([]gobgppkt.PathAttributeInterface{psid}, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != "fd00:1:1::200" {
		t.Errorf("decodeSRv6SID = %q, want the valid second Sub-TLV", got)
	}
}

// Sub-Sub-TLVs of other types are ignored while looking for the structure.
func TestDecodeSRv6SID_SkipsNonStructureSubSubTLV(t *testing.T) {
	info := informationSubTLV("fd00:1:1::100")
	info.SubSubTLVs = []gobgppkt.PrefixSIDTLVInterface{
		informationSubTLV("fd00:9:9::9"),
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 64),
	}
	psid := prefixSID(l3ServiceTLV(info))
	if got := decodeSRv6SID([]gobgppkt.PathAttributeInterface{psid}, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != "fd00:1:1::100" {
		t.Errorf("decodeSRv6SID = %q, want fd00:1:1::100", got)
	}
}

// Sub-TLVs of other types inside a Service TLV are skipped while the walk
// continues to an Information Sub-TLV.
func TestDecodeSRv6SID_SkipsNonInformationSubTLV(t *testing.T) {
	psid := prefixSID(l3ServiceTLV(
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 0, 0),
		informationSubTLV("fd00:1:1::100"),
	))
	if got := decodeSRv6SID([]gobgppkt.PathAttributeInterface{psid}, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != "fd00:1:1::100" {
		t.Errorf("decodeSRv6SID = %q, want fd00:1:1::100", got)
	}
}

// The first usable Information Sub-TLV wins; later ones do not override it.
func TestDecodeSRv6SID_FirstValidInformationSubTLVWins(t *testing.T) {
	psid := prefixSID(l3ServiceTLV(
		informationSubTLV("fd00:1:1::100"),
		informationSubTLV("fd00:1:1::200"),
	))
	if got := decodeSRv6SID([]gobgppkt.PathAttributeInterface{psid}, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != "fd00:1:1::100" {
		t.Errorf("decodeSRv6SID = %q, want the first valid Sub-TLV", got)
	}
}

// A service TLV of the other route type must not supply the SID.
func TestDecodeSRv6SID_IgnoresOtherServiceTLVType(t *testing.T) {
	l2 := &gobgppkt.SRv6ServiceTLV{
		TLV:     gobgppkt.TLV{Type: gobgppkt.TLVTypeSRv6L2Service},
		SubTLVs: []gobgppkt.PrefixSIDTLVInterface{informationSubTLV("fd00:2:2::200")},
	}
	psid := prefixSID(l2, l3ServiceTLV(informationSubTLV("fd00:1:1::100")))
	if got := decodeSRv6SID([]gobgppkt.PathAttributeInterface{psid}, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != "fd00:1:1::100" {
		t.Errorf("decodeSRv6SID = %q, want the L3 Service TLV's SID", got)
	}
}

// Non-Prefix-SID path attributes are skipped while the walk continues.
func TestDecodeSRv6SID_SkipsOtherAttributes(t *testing.T) {
	nh := &gobgppkt.PathAttributeNextHop{Value: netip.MustParseAddr("10.0.0.1")}
	psid := prefixSID(l3ServiceTLV(informationSubTLV("fd00:1:1::100")))
	if got := decodeSRv6SID([]gobgppkt.PathAttributeInterface{nh, psid}, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != "fd00:1:1::100" {
		t.Errorf("decodeSRv6SID = %q, want fd00:1:1::100", got)
	}
}

// RFC 9252 Sec. 7: when a path carries several SRv6 L3 Service TLVs, all but
// the first MUST be ignored. A first TLV with no usable SID leaves the path
// without one; the second TLV must not supply the SID, the behavior or the
// custom Sub-Sub-TLVs.
func TestDecodeSRv6SID_IgnoresServiceTLVsAfterTheFirst(t *testing.T) {
	second := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::200"), gobgppkt.END_DT6,
		&gobgppkt.PrefixSIDUnknownTLV{TLV: gobgppkt.TLV{Type: 2, Length: 1}, Value: []byte{7}})
	psid := prefixSID(
		l3ServiceTLV(&gobgppkt.SRv6InformationSubTLV{SID: []byte{1, 2, 3}}),
		l3ServiceTLV(second),
	)
	attrs := []gobgppkt.PathAttributeInterface{psid}
	label := vpnServiceLabel(0)
	if got := decodeSRv6SID(attrs, label, gobgppkt.TLVTypeSRv6L3Service); got != "" {
		t.Errorf("decodeSRv6SID = %q, want none", got)
	}
	if got := decodeEndpointBehavior(attrs, label, gobgppkt.TLVTypeSRv6L3Service); got != 0 {
		t.Errorf("decodeEndpointBehavior = %#x, want 0", got)
	}
	if got := decodePrefixSIDSubSubTLVs(attrs, label, gobgppkt.TLVTypeSRv6L3Service); got != nil {
		t.Errorf("decodePrefixSIDSubSubTLVs = %v, want nil", got)
	}
}
