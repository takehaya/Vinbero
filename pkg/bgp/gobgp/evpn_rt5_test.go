package gobgp

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestEncodeDecodeEVPNIPPrefix_RoundTrip(t *testing.T) {
	cases := []struct {
		name         string
		route        bgp.EVPNRoute
		wantBehavior uint16
	}{
		{
			name: "IPv4 interface-less with Color RouterMAC and F4816 SIDStructure",
			route: bgp.EVPNRoute{
				Type:        bgp.EVPNRouteTypeIPPrefix,
				RD:          "65000:100",
				RTs:         []string{"65000:200"},
				EthernetTag: 0,
				Prefix:      "10.10.0.0/24",
				L3SRv6SID:   "fd00:1:1:10::",
				L3SIDStructure: bgp.SIDStructure{
					LocatorBlockLen: 48,
					LocatorNodeLen:  16,
					FunctionLen:     16,
					ArgumentLen:     0,
				},
				NextHop:   "2001:db8::1",
				Color:     100,
				RouterMAC: "02:aa:bb:cc:dd:ee",
			},
			wantBehavior: uint16(gobgppkt.END_DT4),
		},
		{
			name: "IPv6 with End.DT46 override",
			route: bgp.EVPNRoute{
				Type:               bgp.EVPNRouteTypeIPPrefix,
				RD:                 "65000:100",
				RTs:                []string{"65000:200", "65000:201"},
				EthernetTag:        7,
				Prefix:             "2001:db8:50::/48",
				L3SRv6SID:          "fd00:1:1:46::",
				L3EndpointBehavior: uint16(gobgppkt.END_DT46),
				NextHop:            "2001:db8::1",
			},
			wantBehavior: uint16(gobgppkt.END_DT46),
		},
		{
			name: "IPv4 ESI overlay index with SID, no GW IP",
			route: bgp.EVPNRoute{
				Type:      bgp.EVPNRouteTypeIPPrefix,
				RD:        "65000:100",
				RTs:       []string{"65000:200"},
				ESI:       [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
				Prefix:    "192.0.2.0/24",
				L3SRv6SID: "fd00:1:1:10::",
				NextHop:   "2001:db8::1",
			},
			wantBehavior: uint16(gobgppkt.END_DT4),
		},
		{
			name: "IPv4 GW-IP overlay index without SID",
			route: bgp.EVPNRoute{
				Type:        bgp.EVPNRouteTypeIPPrefix,
				RD:          "65000:100",
				RTs:         []string{"65000:200"},
				EthernetTag: 0,
				Prefix:      "192.0.2.0/24",
				GWIPAddr:    "10.0.0.1",
				NextHop:     "2001:db8::1",
			},
			wantBehavior: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _, err := encodeEVPNIPPrefixPath(tc.route)
			if err != nil {
				t.Fatalf("encodeEVPNIPPrefixPath: %v", err)
			}
			for i, attr := range path.Attrs {
				raw, err := attr.Serialize()
				if err != nil {
					t.Fatalf("attr[%d] Serialize: %v", i, err)
				}
				if psid, ok := attr.(*gobgppkt.PathAttributePrefixSID); ok {
					var dec gobgppkt.PathAttributePrefixSID
					if err := dec.DecodeFromBytes(raw); err != nil {
						t.Fatalf("PrefixSID DecodeFromBytes: %v (orig=%+v)", err, psid)
					}
				}
			}

			ev, ok := pathToRouteEvent(path)
			if !ok || ev.EVPN == nil {
				t.Fatalf("pathToRouteEvent returned ok=%v ev=%+v", ok, ev)
			}
			got := ev.EVPN
			if got.Type != bgp.EVPNRouteTypeIPPrefix {
				t.Errorf("Type = %d, want %d", got.Type, bgp.EVPNRouteTypeIPPrefix)
			}
			if got.RD != tc.route.RD || got.EthernetTag != tc.route.EthernetTag || got.Prefix != tc.route.Prefix {
				t.Errorf("NLRI = {%s %d %s}, want {%s %d %s}",
					got.RD, got.EthernetTag, got.Prefix, tc.route.RD, tc.route.EthernetTag, tc.route.Prefix)
			}
			if got.ESI != tc.route.ESI {
				t.Errorf("ESI = %x, want %x", got.ESI, tc.route.ESI)
			}
			if got.GWIPAddr != tc.route.GWIPAddr {
				t.Errorf("GWIPAddr = %q, want %q", got.GWIPAddr, tc.route.GWIPAddr)
			}
			if got.L3SRv6SID != tc.route.L3SRv6SID {
				t.Errorf("L3SRv6SID = %q, want %q", got.L3SRv6SID, tc.route.L3SRv6SID)
			}
			if got.L3SIDStructure != tc.route.L3SIDStructure {
				t.Errorf("L3SIDStructure = %+v, want %+v", got.L3SIDStructure, tc.route.L3SIDStructure)
			}
			if got.L3EndpointBehavior != tc.wantBehavior {
				t.Errorf("L3EndpointBehavior = %d, want %d", got.L3EndpointBehavior, tc.wantBehavior)
			}
			if ev.EndpointBehavior != tc.wantBehavior {
				t.Errorf("ev.EndpointBehavior = %d, want %d (subscriber must read L3 Service TLV for RT5)", ev.EndpointBehavior, tc.wantBehavior)
			}
			if got.Color != tc.route.Color {
				t.Errorf("Color = %d, want %d", got.Color, tc.route.Color)
			}
			if got.RouterMAC != tc.route.RouterMAC {
				t.Errorf("RouterMAC = %q, want %q", got.RouterMAC, tc.route.RouterMAC)
			}
		})
	}
}

func TestSubscriberEVPNIPPrefix_UsesL3ServiceTLVAndRT5Label(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	// EVPN RT5 uses the full 24-bit MPLS Label field (RFC 9252 §3.2.1, §6.5);
	// 16 transposed bits occupy the high-order 16 bits of the 24-bit field.
	label := uint32(0x0042) << 8
	nlri, err := gobgppkt.NewEVPNIPPrefixRoute(
		rd,
		gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: make([]byte, 9)},
		0, 24, netip.MustParseAddr("10.20.0.0"), netip.IPv4Unspecified(), label,
	)
	if err != nil {
		t.Fatalf("NewEVPNIPPrefixRoute: %v", err)
	}
	subStruct := gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 48)
	customSub := &gobgppkt.PrefixSIDUnknownTLV{
		TLV:   gobgppkt.TLV{Type: gobgppkt.TLVType(200), Length: 2},
		Value: []byte{0xde, 0xad},
	}
	info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.SRBehavior(0x8010), subStruct, customSub)
	svc := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, info)
	psid := gobgppkt.NewPathAttributePrefixSID(svc)

	ev, ok := pathToRouteEvent(&apiutil.Path{
		Family: gobgppkt.RF_EVPN,
		Nlri:   nlri,
		Attrs:  []gobgppkt.PathAttributeInterface{psid},
	})
	if !ok || ev.EVPN == nil {
		t.Fatalf("pathToRouteEvent failed: ok=%v", ok)
	}
	if ev.EVPN.L3SRv6SID != "fd00:1:1:42::" {
		t.Errorf("L3SRv6SID = %q, want fd00:1:1:42:: (transposed from rt5.Label)", ev.EVPN.L3SRv6SID)
	}
	if ev.EndpointBehavior != 0x8010 {
		t.Errorf("ev.EndpointBehavior = %#x, want 0x8010", ev.EndpointBehavior)
	}
	if len(ev.PrefixSIDSubSubTLVs) != 1 || ev.PrefixSIDSubSubTLVs[0].Type != 200 {
		t.Errorf("ev.PrefixSIDSubSubTLVs = %+v, want custom sub-sub-TLV type 200", ev.PrefixSIDSubSubTLVs)
	}
}

func TestEncodeEVPNIPPrefix_RejectsInvalidInputs(t *testing.T) {
	base := bgp.EVPNRoute{
		Type:      bgp.EVPNRouteTypeIPPrefix,
		RD:        "65000:1",
		Prefix:    "10.0.0.0/24",
		L3SRv6SID: "fd00:1::1",
		NextHop:   "2001:db8::1",
	}
	cases := []struct {
		name   string
		mutate func(*bgp.EVPNRoute)
	}{
		{"neither SID nor GW", func(r *bgp.EVPNRoute) { r.L3SRv6SID = ""; r.GWIPAddr = "" }},
		{"unspecified IPv4 GW without SID", func(r *bgp.EVPNRoute) { r.L3SRv6SID = ""; r.GWIPAddr = "0.0.0.0" }},
		{"unspecified IPv6 GW without SID", func(r *bgp.EVPNRoute) { r.Prefix = "2001:db8:1::/48"; r.L3SRv6SID = ""; r.GWIPAddr = "::" }},
		{"GW IP family mismatch", func(r *bgp.EVPNRoute) { r.GWIPAddr = "2001:db8::1" }},
		{"bad RouterMAC", func(r *bgp.EVPNRoute) { r.RouterMAC = "not-a-mac" }},
		{"ESI and GW IP", func(r *bgp.EVPNRoute) { r.ESI = [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}; r.GWIPAddr = "192.0.2.9" }},
		{"ESI and GW IP without SID", func(r *bgp.EVPNRoute) {
			r.ESI = [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
			r.GWIPAddr = "192.0.2.9"
			r.L3SRv6SID = ""
		}},
		{"bad prefix", func(r *bgp.EVPNRoute) { r.Prefix = "not-a-cidr" }},
		{"IPv4-mapped prefix", func(r *bgp.EVPNRoute) { r.Prefix = "::ffff:10.0.0.0/120" }},
		{"IPv4-mapped prefix that masks to ::/0", func(r *bgp.EVPNRoute) { r.Prefix = "::ffff:10.0.0.1/0" }},
		{"IPv4 next hop", func(r *bgp.EVPNRoute) { r.NextHop = "192.0.2.1" }},
		{"loopback SID", func(r *bgp.EVPNRoute) { r.L3SRv6SID = "::1" }},
		{"link-local SID", func(r *bgp.EVPNRoute) { r.L3SRv6SID = "fe80::1" }},
		{"multicast SID", func(r *bgp.EVPNRoute) { r.L3SRv6SID = "ff02::1" }},
		{"SID structure exceeds 128 bits", func(r *bgp.EVPNRoute) {
			r.L3SIDStructure = bgp.SIDStructure{LocatorBlockLen: 64, LocatorNodeLen: 32, FunctionLen: 32, ArgumentLen: 8}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.mutate(&r)
			if _, _, err := encodeEVPNIPPrefixPath(r); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestDecodeEVPNMacIP_DecodesL3ServiceTLVWithLabel2(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := &gobgppkt.EVPNNLRI{
		RouteType: gobgppkt.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT,
		RouteTypeData: &gobgppkt.EVPNMacIPAdvertisementRoute{
			RD:               rd,
			MacAddressLength: 48,
			MacAddress:       []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			IPAddressLength:  32,
			IPAddress:        netip.MustParseAddr("10.0.0.1"),
			// EVPN RT2 MPLS Label1 / Label2 are 24-bit fields (RFC 9252 §6.2).
			Labels: []uint32{uint32(0x00d2) << 8, uint32(0x00d4) << 8},
		},
	}
	sub := gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 48)
	l2Info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT2U, sub)
	l3Info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT4, sub)
	psid := gobgppkt.NewPathAttributePrefixSID(
		gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, l2Info),
		gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, l3Info),
	)
	r := decodeEVPNRoute(&apiutil.Path{
		Family: gobgppkt.RF_EVPN,
		Nlri:   nlri,
		Attrs:  []gobgppkt.PathAttributeInterface{psid},
	})
	if r == nil {
		t.Fatal("decodeEVPNRoute returned nil")
	}
	if r.SRv6SID != "fd00:1:1:d2::" {
		t.Errorf("SRv6SID = %q, want fd00:1:1:d2::", r.SRv6SID)
	}
	if r.L3SRv6SID != "fd00:1:1:d4::" {
		t.Errorf("L3SRv6SID = %q, want fd00:1:1:d4:: (transposed from Labels[1])", r.L3SRv6SID)
	}
	if r.L3EndpointBehavior != uint16(gobgppkt.END_DT4) {
		t.Errorf("L3EndpointBehavior = %d, want %d", r.L3EndpointBehavior, gobgppkt.END_DT4)
	}
}

func TestDecodeEVPNIPPrefix_TransposedLabelIs24Bits(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	esi := gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: make([]byte, 9)}
	makePath := func(label uint32, fl, tl, to uint8) *apiutil.Path {
		nlri, err := gobgppkt.NewEVPNIPPrefixRoute(rd, esi, 0, 24, netip.MustParseAddr("10.30.0.0"), netip.IPv4Unspecified(), label)
		if err != nil {
			t.Fatalf("NewEVPNIPPrefixRoute: %v", err)
		}
		info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT4,
			gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, fl, 0, tl, to))
		return &apiutil.Path{
			Family: gobgppkt.RF_EVPN,
			Nlri:   wireEVPNNLRI(t, nlri),
			Attrs:  []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, info))},
		}
	}
	if got := decodeEVPNRoute(makePath(0xabcdef, 24, 24, 48)).L3SRv6SID; got != "fd00:1:1:abcd:ef00::" {
		t.Errorf("TL=24: L3SRv6SID = %q, want fd00:1:1:abcd:ef00::", got)
	}
	if got := decodeEVPNRoute(makePath(0xabcdef, 32, 25, 48)).L3SRv6SID; got != "" {
		t.Errorf("TL=25 exceeds 24-bit EVPN label: L3SRv6SID = %q, want empty", got)
	}
	if got := decodeEVPNRoute(makePath(0xe00100, 16, 16, 32)).L3SRv6SID; got != "" {
		t.Errorf("TO=32 inside /48 locator: L3SRv6SID = %q, want empty", got)
	}
}

func TestDecodeEVPNMacIP_L3TranspositionRequiresLabel2(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri := &gobgppkt.EVPNNLRI{
		RouteType: gobgppkt.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT,
		RouteTypeData: &gobgppkt.EVPNMacIPAdvertisementRoute{
			RD:               rd,
			MacAddressLength: 48,
			MacAddress:       []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			IPAddressLength:  32,
			IPAddress:        netip.MustParseAddr("10.0.0.1"),
			Labels:           []uint32{uint32(0x00d2) << 8}, // Label1 only; no Label2
		},
	}
	l2Info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT2U,
		gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 48))

	t.Run("transposed L3 SID without Label2 is invalid", func(t *testing.T) {
		l3Info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1::"), gobgppkt.END_DT4,
			gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 48))
		psid := gobgppkt.NewPathAttributePrefixSID(
			gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, l2Info),
			gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, l3Info),
		)
		r := decodeEVPNRoute(&apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: []gobgppkt.PathAttributeInterface{psid}})
		if r.SRv6SID != "fd00:1:1:d2::" {
			t.Errorf("SRv6SID = %q, want fd00:1:1:d2::", r.SRv6SID)
		}
		if r.L3SRv6SID != "" {
			t.Errorf("L3SRv6SID = %q, want empty (must not fold Label1 into transposed L3 SID)", r.L3SRv6SID)
		}
	})

	t.Run("non-transposed L3 SID without Label2 still decodes", func(t *testing.T) {
		l3Info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1:d4::"), gobgppkt.END_DT4,
			gobgppkt.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 0, 0))
		psid := gobgppkt.NewPathAttributePrefixSID(
			gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, l2Info),
			gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, l3Info),
		)
		r := decodeEVPNRoute(&apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: []gobgppkt.PathAttributeInterface{psid}})
		if r.L3SRv6SID != "fd00:1:1:d4::" {
			t.Errorf("L3SRv6SID = %q, want fd00:1:1:d4::", r.L3SRv6SID)
		}
	})
}

func TestEVPNIPPrefix_ProducerOwnershipIsolation(t *testing.T) {
	ctx := context.Background()
	s := NewSession(zap.NewNop())
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = s.Stop(ctx) }()

	exp := s.AsProducer(ProducerExport)
	op := s.AsEVPNProducer(ProducerOperator)

	canon, ok := op.(interface{ CanonicalRD(string) (string, error) })
	if !ok {
		t.Fatal("AsEVPNProducer must expose CanonicalRD for BgpRouteServer persistence normalization")
	}
	if got, err := canon.CanonicalRD("065000:0001"); err != nil || got != "65000:1" {
		t.Fatalf("CanonicalRD(065000:0001) = (%q, %v), want (\"65000:1\", nil)", got, err)
	}

	route := bgp.EVPNRoute{
		Type:      bgp.EVPNRouteTypeIPPrefix,
		RD:        "65000:100",
		RTs:       []string{"65000:100"},
		Prefix:    "10.50.0.0/24",
		L3SRv6SID: "fd00:1:1:10::",
		NextHop:   "2001:db8::1",
	}
	key := bgp.EVPNIPPrefixKey{RD: route.RD, EthernetTag: route.EthernetTag, Prefix: route.Prefix}

	if err := exp.PushEVPNIPPrefix(ctx, route); err != nil {
		t.Fatalf("exporter PushEVPNIPPrefix: %v", err)
	}
	// Operator cannot overwrite exporter's RT5 route.
	if err := op.PushEVPNIPPrefix(ctx, route); err == nil {
		t.Fatal("expected producer ownership conflict when operator pushes exporter's RT5 route")
	}
	// Operator withdraw leaves exporter's RT5 route intact, and says so.
	if err := op.WithdrawEVPNIPPrefix(ctx, key); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		t.Fatalf("operator WithdrawEVPNIPPrefix of the exporter's route = %v, want ErrAdvertisedByAnotherProducer", err)
	}
	rk, err := evpnIPPrefixKey(key.RD, key.EthernetTag, key.Prefix)
	if err != nil {
		t.Fatalf("evpnIPPrefixKey: %v", err)
	}
	s.advMu.Lock()
	holder := s.producers[rk]
	_, stillAdv := s.advertised[rk]
	s.advMu.Unlock()
	if !stillAdv || holder != ProducerExport {
		t.Fatalf("after operator withdraw: advertised=%v holder=%q, want true/%q", stillAdv, holder, ProducerExport)
	}
	// Exporter withdraw succeeds and frees ownership for operator.
	if err := exp.WithdrawEVPNIPPrefix(ctx, key); err != nil {
		t.Fatalf("exporter WithdrawEVPNIPPrefix: %v", err)
	}
	if err := op.PushEVPNIPPrefix(ctx, route); err != nil {
		t.Fatalf("operator PushEVPNIPPrefix after exporter withdraw: %v", err)
	}
}

// RFC 9136 Sec. 3.2: a received RT5 whose ESI and GW IP Address are both
// non-zero is treated as a withdraw. One with only one of them, or a
// withdraw, is decoded as it comes.
func TestPathToRouteEvent_RT5WithESIAndGWIsAWithdraw(t *testing.T) {
	esi := gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}}
	zeroESI := gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: make([]byte, 9)}
	cases := []struct {
		name         string
		esi          gobgppkt.EthernetSegmentIdentifier
		gw           netip.Addr
		withdrawal   bool
		wantWithdraw bool
	}{
		{"ESI and GW IP", esi, netip.MustParseAddr("192.0.2.9"), false, true},
		{"ESI and GW IP, withdrawn", esi, netip.MustParseAddr("192.0.2.9"), true, true},
		{"ESI only", esi, netip.IPv4Unspecified(), false, false},
		{"GW IP only", zeroESI, netip.MustParseAddr("192.0.2.9"), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nlri, err := gobgppkt.NewEVPNIPPrefixRoute(gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 1),
				tc.esi, 0, 24, netip.MustParseAddr("10.30.0.0"), tc.gw, 0)
			if err != nil {
				t.Fatalf("NewEVPNIPPrefixRoute: %v", err)
			}
			p := &apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Withdrawal: tc.withdrawal}
			ev, ok := pathToRouteEvent(p)
			if !ok || ev.EVPN == nil {
				t.Fatalf("pathToRouteEvent: ok=%v ev=%+v", ok, ev)
			}
			if ev.IsWithdraw != tc.wantWithdraw {
				t.Errorf("IsWithdraw = %v, want %v", ev.IsWithdraw, tc.wantWithdraw)
			}
			if p.Withdrawal != tc.withdrawal {
				t.Errorf("the received path was changed: Withdrawal = %v", p.Withdrawal)
			}
			if ev.EVPN.Prefix != "10.30.0.0/24" || ev.EVPN.RD != "65000:1" {
				t.Errorf("route key = {%s %s}, want {65000:1 10.30.0.0/24}", ev.EVPN.RD, ev.EVPN.Prefix)
			}
		})
	}
}

// A withdraw key under a mapped prefix is refused rather than masked:
// ::ffff:10.0.0.1/0 would otherwise take back a real ::/0.
func TestEVPNIPPrefixKey_RefusesMappedPrefix(t *testing.T) {
	for _, pfx := range []string{"::ffff:10.0.0.1/0", "::ffff:10.0.0.0/120"} {
		if rk, err := evpnIPPrefixKey("65000:100", 0, pfx); err == nil {
			t.Errorf("evpnIPPrefixKey(%s) = %+v, want an error", pfx, rk)
		}
	}
	if _, err := evpnIPPrefixKey("65000:100", 0, "::/0"); err != nil {
		t.Errorf("evpnIPPrefixKey(::/0): %v", err)
	}
}
