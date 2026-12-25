package gobgp

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// teidAddr builds the netip.Addr (4-byte, MSB-first) gobgp uses to carry a TEID.
func teidAddr(teid uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{
		byte(teid >> 24), byte(teid >> 16), byte(teid >> 8), byte(teid),
	})
}

func mupPath(nlri *gobgppkt.MUPNLRI, attrs ...gobgppkt.PathAttributeInterface) *apiutil.Path {
	return &apiutil.Path{Family: gobgppkt.RF_MUP_IPv4, Nlri: nlri, Attrs: attrs}
}

func TestDecodeMUP_ISD(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("192.0.2.0/24"))

	got := decodeMUPRoute(mupPath(nlri))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.Type != bgp.MUPRouteTypeISD {
		t.Errorf("type = %s, want isd", got.Type)
	}
	if got.RD != "65000:100" || got.Prefix != "192.0.2.0/24" {
		t.Errorf("rd/prefix = %q/%q, want 65000:100/192.0.2.0/24", got.RD, got.Prefix)
	}
}

// mupServiceSID builds a Prefix-SID attribute with one SRv6 L3 Service TLV
// carrying sid, behavior and the given SID Structure.
func mupServiceSID(sid string, behavior gobgppkt.SRBehavior, st *gobgppkt.SRv6SIDStructureSubSubTLV) *gobgppkt.PathAttributePrefixSID {
	info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr(sid), behavior, st)
	return gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, info))
}

// An ISD keeps the SID Structure and endpoint behavior signalled with its SID,
// here the 32/16/8/0 a gateway sends when it does not signal the argument
// length.
func TestDecodeMUP_ISDServiceSID(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("192.0.2.0/24"))
	st := gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 8, 0, 0, 0)

	got := decodeMUPRoute(mupPath(nlri, mupServiceSID("fd00:a:0:100::", gobgppkt.ENDM_GTP4E, st)))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.SRv6SID != "fd00:a:0:100::" {
		t.Errorf("sid = %q, want fd00:a:0:100::", got.SRv6SID)
	}
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8}
	if got.SIDStructure != want {
		t.Errorf("structure = %+v, want %+v", got.SIDStructure, want)
	}
	if got.EndpointBehavior != uint16(gobgppkt.ENDM_GTP4E) {
		t.Errorf("behavior = %d, want End.M.GTP4.E (%d)", got.EndpointBehavior, gobgppkt.ENDM_GTP4E)
	}
}

// Without a Prefix-SID attribute the SID, structure and behavior all stay zero.
func TestDecodeMUP_ISDWithoutPrefixSID(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("192.0.2.0/24"))

	got := decodeMUPRoute(mupPath(nlri))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.SRv6SID != "" || !got.SIDStructure.IsZero() || got.EndpointBehavior != 0 {
		t.Errorf("sid/structure/behavior = %q/%+v/%d, want all zero", got.SRv6SID, got.SIDStructure, got.EndpointBehavior)
	}
}

// An invalid SID Structure makes the whole Information Sub-TLV unusable: the
// SID is dropped together with its structure and behavior.
func TestDecodeMUP_ISDInvalidStructureDropsSID(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("192.0.2.0/24"))
	bad := gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 8, 72, 0, 64) // offset without transposition length

	got := decodeMUPRoute(mupPath(nlri, mupServiceSID("fd00:a:0:100::", gobgppkt.ENDM_GTP4E, bad)))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.SRv6SID != "" || !got.SIDStructure.IsZero() || got.EndpointBehavior != 0 {
		t.Errorf("sid/structure/behavior = %q/%+v/%d, want all zero", got.SRv6SID, got.SIDStructure, got.EndpointBehavior)
	}
}

func TestDecodeMUP_DSD(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPDirectSegmentDiscoveryRoute(rd, netip.MustParseAddr("192.0.2.1"))

	got := decodeMUPRoute(mupPath(nlri))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.Type != bgp.MUPRouteTypeDSD {
		t.Errorf("type = %s, want dsd", got.Type)
	}
	if got.Address != "192.0.2.1" {
		t.Errorf("address = %q, want 192.0.2.1", got.Address)
	}
}

func TestDecodeMUP_T1ST(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	ep := netip.MustParseAddr("203.0.113.5") // gNB N3
	nlri := gobgppkt.NewMUPType1SessionTransformedRoute(
		rd, netip.MustParsePrefix("10.0.0.1/32"), teidAddr(0x12345678), 9, ep, nil)

	got := decodeMUPRoute(mupPath(nlri))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.Type != bgp.MUPRouteTypeT1ST {
		t.Errorf("type = %s, want t1st", got.Type)
	}
	if got.Prefix != "10.0.0.1/32" {
		t.Errorf("ue prefix = %q, want 10.0.0.1/32", got.Prefix)
	}
	// T1ST TEID is exact (32 significant bits).
	if got.TEID != 0x12345678 || got.TEIDLen != 32 {
		t.Errorf("teid = 0x%08X/%d, want 0x12345678/32", got.TEID, got.TEIDLen)
	}
	if got.QFI != 9 {
		t.Errorf("qfi = %d, want 9", got.QFI)
	}
	if got.Endpoint != "203.0.113.5" {
		t.Errorf("endpoint = %q, want 203.0.113.5", got.Endpoint)
	}
}

func TestDecodeMUP_T2ST_TEIDPrefix(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	ep := netip.MustParseAddr("192.0.2.100") // GTP tunnel endpoint (32 bits)
	// EndpointAddressLength = 32 (endpoint) + 8 (TEID prefix bits) = 40.
	nlri := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 40, ep, teidAddr(0xAB000000))

	got := decodeMUPRoute(mupPath(nlri))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.Type != bgp.MUPRouteTypeT2ST {
		t.Errorf("type = %s, want t2st", got.Type)
	}
	if got.Endpoint != "192.0.2.100" {
		t.Errorf("endpoint = %q, want 192.0.2.100", got.Endpoint)
	}
	// TEID is a /8 prefix: value 0xAB000000, significant length 8.
	if got.TEID != 0xAB000000 || got.TEIDLen != 8 {
		t.Errorf("teid = 0x%08X/%d, want 0xAB000000/8", got.TEID, got.TEIDLen)
	}
}

func TestDecodeMUP_SegmentID(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 64, netip.MustParseAddr("192.0.2.100"), teidAddr(0x11223344))
	ext := &gobgppkt.PathAttributeExtendedCommunities{
		Value: []gobgppkt.ExtendedCommunityInterface{gobgppkt.NewMUPExtended(gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG, 7, 0xdeadbeef)},
	}

	got := decodeMUPRoute(mupPath(nlri, ext))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.SegmentID2 != 7 || got.SegmentID4 != 0xdeadbeef {
		t.Errorf("segment id = %d:%08x, want 7:deadbeef", got.SegmentID2, got.SegmentID4)
	}
	// Full 32-bit TEID for prefixlen 64 (32 endpoint + 32 TEID).
	if got.TEID != 0x11223344 || got.TEIDLen != 32 {
		t.Errorf("teid = 0x%08X/%d, want 0x11223344/32", got.TEID, got.TEIDLen)
	}
}

// An Interwork Segment community has the same layout as the Direct Segment
// one but does not name a direct segment: it is not read as the segment id.
func TestDecodeMUP_SegmentIDIgnoresInterworkSegment(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 64, netip.MustParseAddr("192.0.2.100"), teidAddr(0x11223344))
	ext := &gobgppkt.PathAttributeExtendedCommunities{
		Value: []gobgppkt.ExtendedCommunityInterface{
			gobgppkt.NewMUPExtended(gobgppkt.EC_SUBTYPE_MUP_INTERWORK_SEG, 1, 2),
			gobgppkt.NewMUPExtended(gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG, 7, 0xdeadbeef),
		},
	}
	got := decodeMUPRoute(mupPath(nlri, ext))
	if got == nil {
		t.Fatal("decodeMUPRoute returned nil")
	}
	if got.SegmentID2 != 7 || got.SegmentID4 != 0xdeadbeef {
		t.Errorf("segment id = %d:%08x, want 7:deadbeef", got.SegmentID2, got.SegmentID4)
	}
	only := &gobgppkt.PathAttributeExtendedCommunities{
		Value: []gobgppkt.ExtendedCommunityInterface{gobgppkt.NewMUPExtended(gobgppkt.EC_SUBTYPE_MUP_INTERWORK_SEG, 1, 2)},
	}
	if got := decodeMUPRoute(mupPath(nlri, only)); got == nil || got.SegmentID2 != 0 || got.SegmentID4 != 0 {
		t.Errorf("interwork segment only: got %+v, want segment id 0:0", got)
	}
}

// The IPv4 address and 4-octet AS forms of the Direct Segment Identifier
// (draft-ietf-bess-mup-safi-01 §3.2.2, §3.2.3) are read with their sub-type,
// their six octets split after the second; their Interwork Segment
// counterparts are not.
func TestDecodeMUP_SegmentIDForms(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 64, netip.MustParseAddr("192.0.2.100"), teidAddr(0x11223344))
	v4Direct, err := gobgppkt.NewMUPIPv4AddressSpecificExtended(gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG_IPV4, netip.MustParseAddr("198.51.100.7"), 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	v4Interwork, err := gobgppkt.NewMUPIPv4AddressSpecificExtended(gobgppkt.EC_SUBTYPE_MUP_INTERWORK_SEG_IPV4, netip.MustParseAddr("198.51.100.7"), 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ec   gobgppkt.ExtendedCommunityInterface
		typ  uint8
		s2   uint16
		s4   uint32
	}{
		{"IPv4 address", v4Direct, bgp.MUPSegmentIDIPv4Address, 0xc633, 0x64071234},
		{"4-octet AS", gobgppkt.NewMUPFourOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_MUP_DIRECT_SEG_4_OCTET_AS, 4200000001, 7), bgp.MUPSegmentID4OctetAS, 0xfa56, 0xea010007},
		{"interwork IPv4 address", v4Interwork, 0, 0, 0},
		{"interwork 4-octet AS", gobgppkt.NewMUPFourOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_MUP_INTERWORK_SEG_4_OCTET_AS, 4200000001, 7), 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ext := &gobgppkt.PathAttributeExtendedCommunities{Value: []gobgppkt.ExtendedCommunityInterface{tc.ec}}
			got := decodeMUPRoute(mupPath(nlri, ext))
			if got == nil {
				t.Fatal("decodeMUPRoute returned nil")
			}
			if got.SegmentIDType != tc.typ || got.SegmentID2 != tc.s2 || got.SegmentID4 != tc.s4 {
				t.Errorf("segment id = %d %04x:%08x, want %d %04x:%08x", got.SegmentIDType, got.SegmentID2, got.SegmentID4, tc.typ, tc.s2, tc.s4)
			}
		})
	}
}

// IPv6 T2ST: EndpointAddressLength covers the 128-bit endpoint plus the TEID
// prefix bits, so teidLen = EndpointAddressLength - 128.
func TestDecodeMUP_T2ST_IPv6(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	ep := netip.MustParseAddr("2001:db8::1") // GTP6 tunnel endpoint (128 bits)
	// 128 (endpoint) + 8 (TEID prefix bits) = 136.
	nlri := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 136, ep, teidAddr(0xAB000000))

	got := decodeMUPRoute(mupPath(nlri))
	if got == nil || got.Type != bgp.MUPRouteTypeT2ST {
		t.Fatalf("decoded = %+v", got)
	}
	if got.Endpoint != "2001:db8::1" {
		t.Errorf("endpoint = %q, want 2001:db8::1", got.Endpoint)
	}
	if got.TEID != 0xAB000000 || got.TEIDLen != 8 {
		t.Errorf("teid = 0x%08X/%d, want 0xAB000000/8", got.TEID, got.TEIDLen)
	}
}

// A T2ST whose EndpointAddressLength is below the endpoint's own width is
// malformed (it would otherwise install a match-all-TEID wildcard); decode skips it.
func TestDecodeMUP_T2ST_MalformedLength(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	ep := netip.MustParseAddr("192.0.2.100")
	// EndpointAddressLength 24 < 32 (the IPv4 endpoint width) → malformed.
	nlri := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 24, ep, teidAddr(0))
	if got := decodeMUPRoute(mupPath(nlri)); got != nil {
		t.Errorf("decodeMUPRoute(malformed T2ST length) = %+v, want nil", got)
	}
}

// A T2ST whose EndpointAddressLength exceeds the endpoint width + 32 implies a
// TEID prefix longer than the 32-bit TEID. Decode must drop it so it never
// reaches the applier's session table (where it would fail every re-reconcile
// because the F-TEID map write rejects TEIDLen > 32).
func TestDecodeMUP_T2ST_TEIDLenTooLong(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	// IPv4: 32 (endpoint) + 40 = 72 > 64, so TEIDLen would be 40 (> 32).
	v4 := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 72, netip.MustParseAddr("192.0.2.100"), teidAddr(0xAB000000))
	if got := decodeMUPRoute(mupPath(v4)); got != nil {
		t.Errorf("decodeMUPRoute(T2ST IPv4 EAL 72) = %+v, want nil", got)
	}
	// IPv6: 128 + 33 = 161 > 160, so TEIDLen would be 33 (> 32).
	v6 := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 161, netip.MustParseAddr("2001:db8::1"), teidAddr(0xAB000000))
	if got := decodeMUPRoute(mupPath(v6)); got != nil {
		t.Errorf("decodeMUPRoute(T2ST IPv6 EAL 161) = %+v, want nil", got)
	}
	// The exact upper bound (endpointBits + 32) is still valid (full 32-bit TEID).
	ok := gobgppkt.NewMUPType2SessionTransformedRoute(rd, 64, netip.MustParseAddr("192.0.2.100"), teidAddr(0xAB000000))
	if got := decodeMUPRoute(mupPath(ok)); got == nil || got.TEIDLen != 32 {
		t.Errorf("decodeMUPRoute(T2ST EAL 64) = %+v, want TEIDLen 32", got)
	}
}

// A non-MUP NLRI yields nil so the caller skips it.
func TestDecodeMUP_NotMUPNLRI(t *testing.T) {
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	if err != nil {
		t.Fatalf("NewIPAddrPrefix: %v", err)
	}
	p := &apiutil.Path{Family: gobgppkt.RF_MUP_IPv4, Nlri: nlri}
	if got := decodeMUPRoute(p); got != nil {
		t.Errorf("decodeMUPRoute(non-MUP NLRI) = %+v, want nil", got)
	}
}

// pathToRouteEvent recognizes the MUP family and routes it to ev.MUP.
func TestPathToRouteEvent_MUP(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("192.0.2.0/24"))
	ev, ok := pathToRouteEvent(mupPath(nlri))
	if !ok {
		t.Fatal("pathToRouteEvent ok = false, want true")
	}
	if ev.Family != bgp.FamilyMUPIPv4 || ev.MUP == nil {
		t.Errorf("event = {family %s, mup %v}, want {mup_ipv4, non-nil}", ev.Family, ev.MUP)
	}
}
