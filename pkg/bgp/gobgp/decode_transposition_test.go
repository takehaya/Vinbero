package gobgp

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// transposedL2Attrs returns the attributes of an EVPN route whose L2 Service
// SID fd00:1:1:: had tl bits at offset to transposed into a label field, with
// a 32/16/16/16 SID Structure, plus extra attributes (PMSI, ESI Label).
func transposedL2Attrs(tl, to uint8, extra ...gobgppkt.PathAttributeInterface) []gobgppkt.PathAttributeInterface {
	info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT2U,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 16, tl, to))
	rt, _ := gobgppkt.ParseExtendedCommunity(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "65000:100")
	attrs := []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
		gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, info)),
	}
	return append(attrs, extra...)
}

// wireEVPNNLRI serializes nlri and decodes it back, so the label reaches the
// decoder exactly as GoBGP hands it over from an UPDATE.
func wireEVPNNLRI(t *testing.T, nlri *gobgppkt.EVPNNLRI) *gobgppkt.EVPNNLRI {
	t.Helper()
	b, err := nlri.Serialize()
	if err != nil {
		t.Fatalf("serialize EVPN NLRI: %v", err)
	}
	out, err := gobgppkt.NLRIFromSlice(gobgppkt.RF_EVPN, b)
	if err != nil {
		t.Fatalf("decode EVPN NLRI: %v", err)
	}
	return out.(*gobgppkt.EVPNNLRI)
}

func rt2TransposedPath(t *testing.T, label uint32, tl, to uint8) *apiutil.Path {
	t.Helper()
	nlri := wireEVPNNLRI(t, gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT,
		&gobgppkt.EVPNMacIPAdvertisementRoute{
			RD:               gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100),
			ESI:              gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: make([]byte, 9)},
			MacAddressLength: 48,
			MacAddress:       []byte{0x02, 0, 0, 0, 0, 1},
			Labels:           []uint32{label},
		}))
	return &apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: transposedL2Attrs(tl, to)}
}

// Every EVPN label field that carries transposed SID bits is 24 bits wide
// (RFC 9252 Sec. 3.2.1 and 6.1 to 6.3), and the transposed bits are its
// high-order bits. Reading it as a 20-bit MPLS label shifts the function
// by four bits and composes a SID the advertising PE never allocated.
func TestDecodeEVPN_TransposedLabelIs24Bits(t *testing.T) {
	const want = "fd00:1:1:e001::"
	esi := gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}}
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	tid, err := gobgppkt.NewIngressReplTunnelID(netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		path *apiutil.Path
	}{
		{"RT2 MPLS Label1", rt2TransposedPath(t, 0xe00100, 16, 48)},
		{"RT3 PMSI Tunnel label", &apiutil.Path{
			Family: gobgppkt.RF_EVPN,
			Nlri: wireEVPNNLRI(t, gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_INCLUSIVE_MULTICAST_ETHERNET_TAG,
				&gobgppkt.EVPNMulticastEthernetTagRoute{RD: rd, IPAddressLength: 128, IPAddress: netip.MustParseAddr("2001:db8::1")})),
			Attrs: transposedL2Attrs(16, 48,
				gobgppkt.NewPathAttributePmsiTunnel(gobgppkt.PMSI_TUNNEL_TYPE_INGRESS_REPL, false, 0xe00100, tid)),
		}},
		{"per-EVI RT1 MPLS Label", &apiutil.Path{
			Family: gobgppkt.RF_EVPN,
			Nlri:   wireEVPNNLRI(t, gobgppkt.NewEVPNEthernetAutoDiscoveryRoute(rd, esi, 100, 0xe00100)),
			Attrs:  transposedL2Attrs(16, 48),
		}},
		{"per-ES RT1 ESI Label", &apiutil.Path{
			Family: gobgppkt.RF_EVPN,
			Nlri:   wireEVPNNLRI(t, gobgppkt.NewEVPNEthernetAutoDiscoveryRoute(rd, esi, bgp.EVPNMaxEthernetTag, 0)),
			Attrs: transposedL2Attrs(16, 48, gobgppkt.NewPathAttributeExtendedCommunities(
				[]gobgppkt.ExtendedCommunityInterface{gobgppkt.NewESILabelExtended(0xe00100, false)})),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := decodeEVPNRoute(tc.path)
			if r == nil {
				t.Fatal("decodeEVPNRoute returned nil")
			}
			if r.SRv6SID != want {
				t.Errorf("SRv6SID = %q, want %q", r.SRv6SID, want)
			}
		})
	}
}

// RFC 9252 allows an EVPN transposition of up to 24 bits; only one longer
// than the label field makes the SID invalid.
func TestDecodeEVPN_TranspositionLengthBoundIsTheLabelWidth(t *testing.T) {
	if got := decodeEVPNRoute(rt2TransposedPath(t, 0xabcdef, 24, 48)).SRv6SID; got != "fd00:1:1:abcd:ef00::" {
		t.Errorf("TL 24: SRv6SID = %q, want fd00:1:1:abcd:ef00::", got)
	}
	if got := decodeEVPNRoute(rt2TransposedPath(t, 0xabcdef, 25, 48)).SRv6SID; got != "" {
		t.Errorf("TL 25 exceeds the 24-bit label: SRv6SID = %q, want none", got)
	}
}

// A VPN label is 20 bits (RFC 9252 Sec. 5.1 and 5.2): a transposition longer
// than that cannot be carried, so the SID is invalid.
func TestDecodeVPN_TranspositionLengthBoundIsTwentyBits(t *testing.T) {
	info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT6,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 24, 0, 21, 48))
	attrs := []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, info)),
	}
	if got := decodeSRv6SID(attrs, vpnServiceLabel(0xfffff), gobgppkt.TLVTypeSRv6L3Service); got != "" {
		t.Errorf("TL 21 on a VPN label: SRv6SID = %q, want none", got)
	}
}

// GoBGP returns the VPN label octets 80 00 00 unshifted, as the RFC 8277
// withdraw value 0x800000. On an advertisement they are label 0x80000 with
// the bottom-of-stack bit clear, which a receiver must ignore, so function
// 0x8000 transposed into them has to survive.
func TestDecodeVPN_LabelWithBottomOfStackClear(t *testing.T) {
	var stack gobgppkt.MPLSLabelStack
	if err := stack.DecodeFromBytes([]byte{0x80, 0x00, 0x00}); err != nil {
		t.Fatalf("decode label stack: %v", err)
	}
	info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT6,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 48))
	nlri, err := gobgppkt.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("2001:db8::/64"), stack,
		gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100))
	if err != nil {
		t.Fatal(err)
	}
	p := &apiutil.Path{
		Family: gobgppkt.RF_IPv6_VPN,
		Nlri:   nlri,
		Attrs: []gobgppkt.PathAttributeInterface{
			gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, info)),
		},
	}
	if got := decodeVPNRoute(p, bgp.FamilyVPNv6).SRv6SID; got != "fd00:1:1:8000::" {
		t.Errorf("SRv6SID = %q, want fd00:1:1:8000::", got)
	}
}

// A transposition needs a label field to carry the bits taken out of the
// SID. A route without one cannot rebuild the SID, and RFC 9252 Sec. 7 makes
// such a SID invalid; reading the missing field as label 0 would hand out
// the bare locator fd00:1:1:: as a usable SID.
func TestDecodeTranspositionWithoutLabelFieldIsInvalid(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	esi := gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}}

	t.Run("MUP DSD", func(t *testing.T) {
		nlri := gobgppkt.NewMUPDirectSegmentDiscoveryRoute(rd, netip.MustParseAddr("192.0.2.1"))
		got := decodeMUPRoute(mupPath(nlri, mupServiceSID("fd00:1:1::", gobgppkt.END_DT4,
			gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 48))))
		if got == nil {
			t.Fatal("decodeMUPRoute returned nil")
		}
		if got.SRv6SID != "" || got.EndpointBehavior != 0 {
			t.Errorf("SRv6SID/behavior = %q/%#x, want none", got.SRv6SID, got.EndpointBehavior)
		}
	})
	t.Run("RT3 without a PMSI Tunnel attribute", func(t *testing.T) {
		p := &apiutil.Path{
			Family: gobgppkt.RF_EVPN,
			Nlri: gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_INCLUSIVE_MULTICAST_ETHERNET_TAG,
				&gobgppkt.EVPNMulticastEthernetTagRoute{RD: rd, IPAddressLength: 128, IPAddress: netip.MustParseAddr("2001:db8::1")}),
			Attrs: transposedL2Attrs(16, 48),
		}
		if got := decodeEVPNRoute(p); got.SRv6SID != "" || got.RemoteSrc != "" {
			t.Errorf("SRv6SID/RemoteSrc = %q/%q, want none", got.SRv6SID, got.RemoteSrc)
		}
		if ev, ok := pathToRouteEvent(p); !ok || ev.EndpointBehavior != 0 {
			t.Errorf("event behavior = %#x, %v; want none", ev.EndpointBehavior, ok)
		}
	})
	t.Run("per-ES RT1 without an ESI Label", func(t *testing.T) {
		p := &apiutil.Path{
			Family: gobgppkt.RF_EVPN,
			Nlri:   gobgppkt.NewEVPNEthernetAutoDiscoveryRoute(rd, esi, bgp.EVPNMaxEthernetTag, 0),
			Attrs:  transposedL2Attrs(16, 48),
		}
		if got := decodeEVPNRoute(p); got.SRv6SID != "" {
			t.Errorf("SRv6SID = %q, want none", got.SRv6SID)
		}
		if ev, ok := pathToRouteEvent(p); !ok || ev.EndpointBehavior != 0 {
			t.Errorf("event behavior = %#x, %v; want none", ev.EndpointBehavior, ok)
		}
	})
	t.Run("RT3 whose PMSI label is 0 still rebuilds function 0", func(t *testing.T) {
		tid, err := gobgppkt.NewIngressReplTunnelID(netip.MustParseAddr("2001:db8::1"))
		if err != nil {
			t.Fatal(err)
		}
		p := &apiutil.Path{
			Family: gobgppkt.RF_EVPN,
			Nlri: gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_INCLUSIVE_MULTICAST_ETHERNET_TAG,
				&gobgppkt.EVPNMulticastEthernetTagRoute{RD: rd, IPAddressLength: 128, IPAddress: netip.MustParseAddr("2001:db8::1")}),
			Attrs: transposedL2Attrs(16, 48,
				gobgppkt.NewPathAttributePmsiTunnel(gobgppkt.PMSI_TUNNEL_TYPE_INGRESS_REPL, false, 0, tid)),
		}
		if got := decodeEVPNRoute(p); got.SRv6SID != "fd00:1:1::" {
			t.Errorf("SRv6SID = %q, want fd00:1:1::", got.SRv6SID)
		}
	})
}

// The route event's endpoint behavior and custom Sub-Sub-TLVs come from the
// same SID as the route view, so a transposed EVPN SID needs the EVPN label
// there too, not only in the EVPN decoder.
func TestPathToRouteEvent_TransposedEVPNKeepsBehavior(t *testing.T) {
	// A 24-bit transposition, which a 20-bit label reading would refuse,
	// must still give the route its behavior and custom Sub-Sub-TLVs.
	custom := &gobgppkt.PrefixSIDUnknownTLV{
		TLV:   gobgppkt.TLV{Type: gobgppkt.TLVType(bgp.MinCustomPrefixSIDSubSubTLVType), Length: 2},
		Value: []byte{0xab, 0xcd},
	}
	info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT2U,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 16, 24, 48), custom)
	p := rt2TransposedPath(t, 0xe00123, 24, 48)
	p.Attrs = []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, info)),
	}
	p.PeerAddress = netip.MustParseAddr("2001:db8::2")
	ev, ok := pathToRouteEvent(p)
	if !ok || ev.EVPN == nil {
		t.Fatalf("pathToRouteEvent = %+v, %v", ev, ok)
	}
	const want = "fd00:1:1:e001:2300::"
	if ev.EVPN.SRv6SID != want || ev.EndpointBehavior != uint16(gobgppkt.END_DT2U) {
		t.Errorf("SID/behavior = %q/%#x, want %s/%#x", ev.EVPN.SRv6SID, ev.EndpointBehavior, want, uint16(gobgppkt.END_DT2U))
	}
	if len(ev.PrefixSIDSubSubTLVs) != 1 || ev.PrefixSIDSubSubTLVs[0].Type != bgp.MinCustomPrefixSIDSubSubTLVType {
		t.Errorf("PrefixSIDSubSubTLVs = %+v, want the custom Sub-Sub-TLV", ev.PrefixSIDSubSubTLVs)
	}
}

// An EVPN transposition carries Function or Argument bits, both after the
// locator. One that starts inside the locator would let the label rewrite
// the locator, and with it the outer source the receiver derives, so the
// SID is invalid.
func TestDecodeEVPN_TranspositionInsideTheLocatorIsInvalid(t *testing.T) {
	info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1::"), gobgppkt.END_DT2U,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 24, 24, 32))
	p := rt2TransposedPath(t, 0xe00123, 16, 48)
	p.Attrs = []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, info)),
	}
	if got := decodeEVPNRoute(p); got.SRv6SID != "" || got.RemoteSrc != "" {
		t.Errorf("SRv6SID/RemoteSrc = %q/%q, want none", got.SRv6SID, got.RemoteSrc)
	}
}

// A structure with zero locator lengths makes remoteSrcOf assume a /48, so a
// transposition that starts before bit 48 would change the outer source too.
func TestDecodeEVPN_TranspositionBeforeTheAssumedLocatorIsInvalid(t *testing.T) {
	for _, tc := range []struct {
		offset uint8
		want   string
	}{{32, ""}, {48, "fd00:1:0:e001::"}} {
		info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1::"), gobgppkt.END_DT2U,
			gobgppkt.NewSRv6SIDStructureSubSubTLV(0, 0, 64, 0, 16, tc.offset))
		p := rt2TransposedPath(t, 0xe00100, 16, 48)
		p.Attrs = []gobgppkt.PathAttributeInterface{
			gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, info)),
		}
		if got := decodeEVPNRoute(p); got.SRv6SID != tc.want {
			t.Errorf("offset %d: SRv6SID = %q, want %q", tc.offset, got.SRv6SID, tc.want)
		}
	}
}

// An ISD keeps a transposed SID as sent, with its structure, behavior and
// custom Sub-Sub-TLVs: the downlink layout refuses it, and the refused ISD
// must keep blocking a shorter one. A later Sub-TLV does not take its place.
func TestDecodeMUP_ISDKeepsTransposedSID(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("172.16.0.0/24"))
	custom := &gobgppkt.PrefixSIDUnknownTLV{
		TLV:   gobgppkt.TLV{Type: gobgppkt.TLVType(bgp.MinCustomPrefixSIDSubSubTLVType), Length: 1},
		Value: []byte{0xab},
	}
	transposed := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:a::"), gobgppkt.ENDM_GTP4E,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 24, 40, 24, 48), custom)
	linkLocal := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fe80::1"), gobgppkt.ENDM_GTP4E)

	for name, subs := range map[string][]gobgppkt.PrefixSIDTLVInterface{
		"only Sub-TLV":           {transposed},
		"before an unusable SID": {transposed, linkLocal},
	} {
		t.Run(name, func(t *testing.T) {
			p := mupPath(nlri, gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, subs...)))
			ev, ok := pathToRouteEvent(p)
			if !ok || ev.MUP == nil {
				t.Fatalf("pathToRouteEvent = %+v, %v", ev, ok)
			}
			if ev.MUP.SRv6SID != "fd00:a::" || ev.MUP.SIDStructure.TranspositionLen != 24 {
				t.Errorf("SID/structure = %q/%+v, want fd00:a:: with its transposition", ev.MUP.SRv6SID, ev.MUP.SIDStructure)
			}
			if want := uint16(gobgppkt.ENDM_GTP4E); ev.EndpointBehavior != want || ev.MUP.EndpointBehavior != want {
				t.Errorf("behavior = %#x/%#x, want %#x", ev.EndpointBehavior, ev.MUP.EndpointBehavior, want)
			}
			if len(ev.PrefixSIDSubSubTLVs) != 1 {
				t.Errorf("PrefixSIDSubSubTLVs = %+v, want the custom one", ev.PrefixSIDSubSubTLVs)
			}
		})
	}
}

// A transposition that ends past bit 128 makes the structure itself invalid,
// also for an ISD, which otherwise keeps a transposed SID.
func TestDecodeMUP_ISDDropsTranspositionPastTheSID(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("172.16.0.0/24"))
	got := decodeMUPRoute(mupPath(nlri, mupServiceSID("fd00:a::", gobgppkt.ENDM_GTP4E,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 20, 0, 20, 120))))
	if got == nil || got.SRv6SID != "" {
		t.Errorf("decodeMUPRoute = %+v, want no SID", got)
	}
}
