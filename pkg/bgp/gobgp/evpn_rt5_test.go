package gobgp

import (
	"context"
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
	label := uint32(0x0042) << 4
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
		{"bad prefix", func(r *bgp.EVPNRoute) { r.Prefix = "not-a-cidr" }},
		{"IPv4 next hop", func(r *bgp.EVPNRoute) { r.NextHop = "192.0.2.1" }},
		{"loopback SID", func(r *bgp.EVPNRoute) { r.L3SRv6SID = "::1" }},
		{"link-local SID", func(r *bgp.EVPNRoute) { r.L3SRv6SID = "fe80::1" }},
		{"multicast SID", func(r *bgp.EVPNRoute) { r.L3SRv6SID = "ff02::1" }},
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
			Labels:           []uint32{uint32(0x00d2) << 4, uint32(0x00d4) << 4},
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
	// Operator withdraw leaves exporter's RT5 route intact.
	if err := op.WithdrawEVPNIPPrefix(ctx, key); err != nil {
		t.Fatalf("operator WithdrawEVPNIPPrefix: %v", err)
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
