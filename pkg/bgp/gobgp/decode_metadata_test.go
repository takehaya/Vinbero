package gobgp

import (
	"net/netip"
	"reflect"
	"testing"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func srv6InfoAttr(t *testing.T, info *gobgppkt.SRv6InformationSubTLV) []gobgppkt.PathAttributeInterface {
	t.Helper()
	return []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, info)),
	}
}

func unknownSubSubTLV(typ uint8, value []byte) *gobgppkt.PrefixSIDUnknownTLV {
	return &gobgppkt.PrefixSIDUnknownTLV{
		TLV:   gobgppkt.TLV{Type: gobgppkt.TLVType(typ), Length: uint16(len(value))},
		Value: value,
	}
}

// Only custom Sub-Sub-TLVs (types 2..254) are part of Vinbero's view; a SID
// Structure (type 1), the reserved types, and anything GoBGP did not keep as
// an unknown TLV are not.
func TestDecodePrefixSIDSubSubTLVs(t *testing.T) {
	sid := netip.MustParseAddr("fd00::1")
	in := srv6InfoAttr(t, gobgppkt.NewSRv6InformationSubTLV(sid, gobgppkt.END_DT4,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 64, 0, 0),
		unknownSubSubTLV(1, []byte{0x11}),
		unknownSubSubTLV(bgp.MinCustomPrefixSIDSubSubTLVType, []byte{0x22}),
		unknownSubSubTLV(99, []byte{0x33, 0x44}),
		unknownSubSubTLV(bgp.MaxCustomPrefixSIDSubSubTLVType, []byte{0x55}),
		unknownSubSubTLV(255, []byte{0x66}),
	))

	got := decodePrefixSIDSubSubTLVs(in, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service)
	want := []bgp.PrefixSIDSubSubTLV{
		{Type: bgp.MinCustomPrefixSIDSubSubTLVType, Value: []byte{0x22}},
		{Type: 99, Value: []byte{0x33, 0x44}},
		{Type: bgp.MaxCustomPrefixSIDSubSubTLVType, Value: []byte{0x55}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decodePrefixSIDSubSubTLVs = %v, want %v", got, want)
	}

	// The values are copies: a consumer may keep the decoded route.
	src := unknownSubSubTLV(7, []byte{1, 2, 3})
	got = decodePrefixSIDSubSubTLVs(srv6InfoAttr(t, gobgppkt.NewSRv6InformationSubTLV(sid, gobgppkt.END_DT4, src)), vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service)
	src.Value[0] = 0xff
	if len(got) != 1 || got[0].Value[0] != 1 {
		t.Fatalf("decoded value = %v, want a copy of [1 2 3]", got)
	}
}

func TestDecodePrefixSIDSubSubTLVs_NoUsableInformationSubTLV(t *testing.T) {
	custom := unknownSubSubTLV(7, []byte{1})
	shortSID := gobgppkt.NewSRv6InformationSubTLV(netip.Addr{}, gobgppkt.END_DT4, custom)
	shortSID.SID = make([]byte, 15)
	badStructure := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), gobgppkt.END_DT4,
		custom, gobgppkt.NewSRv6SIDStructureSubSubTLV(64, 64, 16, 0, 0, 0))

	tests := []struct {
		name string
		in   []gobgppkt.PathAttributeInterface
	}{
		{"no Prefix-SID attribute", nil},
		{"SID is not 16 bytes", srv6InfoAttr(t, shortSID)},
		{"SID Structure lengths exceed the SID", srv6InfoAttr(t, badStructure)},
		{"service TLV of the other type", []gobgppkt.PathAttributeInterface{
			gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service,
				gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), gobgppkt.END_DT4, custom))),
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := decodePrefixSIDSubSubTLVs(tc.in, vpnServiceLabel(0), gobgppkt.TLVTypeSRv6L3Service); got != nil {
				t.Fatalf("decodePrefixSIDSubSubTLVs = %v, want nil", got)
			}
		})
	}
}

// An Information Sub-TLV whose SID Structure asks for transposed bits is
// usable only when the received SID has that bit range zeroed (RFC 9252 §4).
// The SID here has data inside the transposition window, so the real SID
// cannot be rebuilt and the whole Sub-TLV is not part of Vinbero's view.
func TestDecodePrefixSIDSubSubTLVs_RejectsNonZeroTransposedBits(t *testing.T) {
	custom := unknownSubSubTLV(7, []byte{1})
	structure := gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 64)

	clean := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:200::"), gobgppkt.END_DT4, custom, structure)
	if got := decodePrefixSIDSubSubTLVs(srv6InfoAttr(t, clean), vpnServiceLabel(1<<4), gobgppkt.TLVTypeSRv6L3Service); len(got) != 1 {
		t.Fatalf("zeroed transposition window: got %v, want one custom TLV", got)
	}

	dirty := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:200:0:0:1::"), gobgppkt.END_DT4, custom, structure)
	if got := decodePrefixSIDSubSubTLVs(srv6InfoAttr(t, dirty), vpnServiceLabel(1<<4), gobgppkt.TLVTypeSRv6L3Service); got != nil {
		t.Fatalf("non-zero transposition window: got %v, want nil", got)
	}
}

func TestDecodeLargeCommunities(t *testing.T) {
	attr := gobgppkt.NewPathAttributeLargeCommunities([]*gobgppkt.LargeCommunity{
		nil,
		gobgppkt.NewLargeCommunity(65000, 1, 2),
	})
	second := gobgppkt.NewPathAttributeLargeCommunities([]*gobgppkt.LargeCommunity{
		gobgppkt.NewLargeCommunity(4200000000, 3, 4),
	})

	tests := []struct {
		name  string
		attrs []gobgppkt.PathAttributeInterface
		want  []bgp.LargeCommunity
	}{
		{"absent", nil, nil},
		{"nil value skipped", []gobgppkt.PathAttributeInterface{attr}, []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}}},
		{"several attributes in order", []gobgppkt.PathAttributeInterface{attr, second}, []bgp.LargeCommunity{
			{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2},
			{GlobalAdmin: 4200000000, LocalData1: 3, LocalData2: 4},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := decodeLargeCommunities(tc.attrs); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("decodeLargeCommunities = %v, want %v", got, tc.want)
			}
		})
	}
}
