package gobgp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func roundTripBGPMessage(t *testing.T, msg *gobgppkt.BGPMessage, opts ...*gobgppkt.MarshallingOption) (*gobgppkt.BGPMessage, []byte) {
	t.Helper()
	wire, err := msg.Serialize(opts...)
	if err != nil {
		t.Fatalf("BGPMessage.Serialize: %v", err)
	}
	if len(wire) < gobgppkt.BGP_HEADER_LENGTH {
		t.Fatalf("wire PDU too short: %d bytes", len(wire))
	}
	var hdr gobgppkt.BGPHeader
	if err := hdr.DecodeFromBytes(wire[:gobgppkt.BGP_HEADER_LENGTH]); err != nil {
		t.Fatalf("BGPHeader.DecodeFromBytes: %v", err)
	}
	parsed, err := gobgppkt.ParseBGPBody(&hdr, wire[gobgppkt.BGP_HEADER_LENGTH:], opts...)
	if err != nil {
		t.Fatalf("ParseBGPBody: %v", err)
	}
	return parsed, wire
}

func updateFromPath(t *testing.T, p *apiutil.Path) (*gobgppkt.BGPUpdate, []byte) {
	t.Helper()
	attrs := make([]gobgppkt.PathAttributeInterface, 0, len(p.Attrs)+2)
	hasOrigin := false
	hasASPath := false
	hasMPReach := false
	for _, a := range p.Attrs {
		switch a.(type) {
		case *gobgppkt.PathAttributeOrigin:
			hasOrigin = true
		case *gobgppkt.PathAttributeAsPath:
			hasASPath = true
		case *gobgppkt.PathAttributeMpReachNLRI:
			hasMPReach = true
		}
		attrs = append(attrs, a)
	}
	if !hasOrigin {
		attrs = append([]gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(gobgppkt.BGP_ORIGIN_ATTR_TYPE_IGP)}, attrs...)
	}
	if !hasASPath {
		attrs = append(attrs, gobgppkt.NewPathAttributeAsPath([]gobgppkt.AsPathParamInterface{
			gobgppkt.NewAs4PathParam(gobgppkt.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65100}),
		}))
	}
	if !hasMPReach && p.Nlri != nil {
		nh := netip.MustParseAddr("2001:db8::1")
		mp, err := gobgppkt.NewPathAttributeMpReachNLRI(p.Family, []gobgppkt.PathNLRI{{NLRI: p.Nlri}}, nh)
		if err != nil {
			t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
		}
		attrs = append(attrs, mp)
	}
	msg := gobgppkt.NewBGPUpdateMessage(nil, attrs, nil)
	parsed, wire := roundTripBGPMessage(t, msg)
	upd, ok := parsed.Body.(*gobgppkt.BGPUpdate)
	if !ok {
		t.Fatalf("parsed body type = %T, want *gobgppkt.BGPUpdate", parsed.Body)
	}
	return upd, wire
}

func pathFromUpdate(t *testing.T, upd *gobgppkt.BGPUpdate, fam gobgppkt.Family) *apiutil.Path {
	t.Helper()
	for _, a := range upd.PathAttributes {
		mp, ok := a.(*gobgppkt.PathAttributeMpReachNLRI)
		if !ok {
			continue
		}
		if len(mp.Value) == 0 {
			t.Fatalf("MP_REACH_NLRI carries no NLRI")
		}
		return &apiutil.Path{
			Family: fam,
			Nlri:   mp.Value[0].NLRI,
			Attrs:  upd.PathAttributes,
		}
	}
	t.Fatalf("BGPUpdate missing MP_REACH_NLRI")
	return nil
}

func findFreeLoopbackPort(t *testing.T) int32 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := int32(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

// TestNOSInterop_AristaEOS_DualTLV_EVPN_RT2 verifies real-wire BGP UPDATE
// compatibility with Arista EOS 4.32+ and FRR 10.2.x for EVPN RT2 MAC+IP
// Dual-TLV (L2 + L3 SRv6 Service TLVs), Router MAC extended community, and
// F4816 non-transposed & transposed SIDs.
func TestNOSInterop_AristaEOS_DualTLV_EVPN_RT2(t *testing.T) {
	f4816 := bgp.SIDStructure{
		LocatorBlockLen: 48,
		LocatorNodeLen:  16,
		FunctionLen:     16,
		ArgumentLen:     0,
	}

	t.Run("outbound_dual_tlv_f4816_wire_pdu", func(t *testing.T) {
		route := bgp.EVPNRoute{
			Type:           bgp.EVPNRouteTypeMACIP,
			RD:             "65100:100",
			RTs:            []string{"65000:100"},
			L3RTs:          []string{"65000:1000"},
			EthernetTag:    0,
			MAC:            "00:1c:73:aa:bb:10",
			IPAddr:         "10.10.0.10",
			SRv6SID:        "fd00:100:1:1:d2::",
			SIDStructure:   f4816,
			L3SRv6SID:      "fd00:100:1:1:d4::",
			L3SIDStructure: f4816,
			RouterMAC:      "00:00:5e:00:01:01",
			Color:          100,
			NextHop:        "2001:db8:ff::1",
		}
		path, err := encodeEVPNMacPath(route)
		if err != nil {
			t.Fatalf("encodeEVPNMacPath: %v", err)
		}

		// Assert outbound RouterMacExtended (0x06:0x03) wire bytes.
		wantRouterMACWire := []byte{0x06, 0x03, 0x00, 0x00, 0x5e, 0x00, 0x01, 0x01}
		foundRouterMAC := false
		for _, a := range path.Attrs {
			ec, ok := a.(*gobgppkt.PathAttributeExtendedCommunities)
			if !ok {
				continue
			}
			for _, c := range ec.Value {
				if rm, ok := c.(*gobgppkt.RouterMacExtended); ok {
					raw, err := rm.Serialize()
					if err != nil {
						t.Fatalf("RouterMacExtended.Serialize: %v", err)
					}
					if !bytes.Equal(raw, wantRouterMACWire) {
						t.Fatalf("RouterMacExtended wire = %x, want %x", raw, wantRouterMACWire)
					}
					foundRouterMAC = true
				}
			}
		}
		if !foundRouterMAC {
			t.Fatal("outbound Dual-TLV RT2 missing RouterMacExtended (0x06:0x03)")
		}

		// Assert outbound Dual-TLV RT2 carries [0, 0] labels and both L2+L3 TLVs.
		evpnNLRI := path.Nlri.(*gobgppkt.EVPNNLRI)
		macRT := evpnNLRI.RouteTypeData.(*gobgppkt.EVPNMacIPAdvertisementRoute)
		if !slices.Equal(macRT.Labels, []uint32{0, 0}) {
			t.Fatalf("outbound Dual-TLV RT2 labels = %v, want [0, 0]", macRT.Labels)
		}

		// Serialize into a complete BGP UPDATE PDU and parse back via ParseBGPBody.
		upd, _ := updateFromPath(t, path)
		decodedPath := pathFromUpdate(t, upd, gobgppkt.RF_EVPN)

		// Verify parsed Prefix-SID attribute carries both L2 and L3 Service TLVs with F4816.
		var sawL2, sawL3 bool
		for _, a := range decodedPath.Attrs {
			psid, ok := a.(*gobgppkt.PathAttributePrefixSID)
			if !ok {
				continue
			}
			for _, tlv := range psid.TLVs {
				svc, ok := tlv.(*gobgppkt.SRv6ServiceTLV)
				if !ok {
					continue
				}
				switch svc.Type {
				case gobgppkt.TLVTypeSRv6L2Service:
					sawL2 = true
				case gobgppkt.TLVTypeSRv6L3Service:
					sawL3 = true
				}
			}
		}
		if !sawL2 || !sawL3 {
			t.Fatalf("wire PrefixSID TLV presence: L2=%v L3=%v, want both true", sawL2, sawL3)
		}

		got := decodeEVPNRoute(decodedPath)
		if got == nil {
			t.Fatal("decodeEVPNRoute returned nil")
		}
		if got.SRv6SID != route.SRv6SID || got.L3SRv6SID != route.L3SRv6SID {
			t.Fatalf("SIDs = (L2=%q, L3=%q), want (%q, %q)", got.SRv6SID, got.L3SRv6SID, route.SRv6SID, route.L3SRv6SID)
		}
		if got.SIDStructure != f4816 || got.L3SIDStructure != f4816 {
			t.Fatalf("SIDStructures = (L2=%+v, L3=%+v), want F4816", got.SIDStructure, got.L3SIDStructure)
		}
		if got.RemoteSrc != "fd00:100:1:1::" {
			t.Fatalf("RemoteSrc = %q, want fd00:100:1:1::", got.RemoteSrc)
		}
		if got.RouterMAC != route.RouterMAC || got.Color != route.Color {
			t.Fatalf("RouterMAC=%q Color=%d, want %q / %d", got.RouterMAC, got.Color, route.RouterMAC, route.Color)
		}
		if !slices.Equal(got.RTs, []string{"65000:100", "65000:1000"}) {
			t.Fatalf("RTs = %v, want [65000:100 65000:1000]", got.RTs)
		}
	})

	t.Run("inbound_arista_eos_nontransposed_and_transposed_f4816", func(t *testing.T) {
		rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65100, 100)
		rtL2, _ := gobgppkt.ParseExtendedCommunity(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "65000:100")
		rtL3, _ := gobgppkt.ParseExtendedCommunity(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "65000:1000")
		rmac, _ := net.ParseMAC("00:1c:73:00:00:01")
		hostMAC, _ := net.ParseMAC("00:1c:73:22:33:44")

		cases := []struct {
			name          string
			wireL2SID     string
			wireL3SID     string
			labels        []uint32
			tl            uint8
			to            uint8
			wantL2SID     string
			wantL3SID     string
			wantRemoteSrc string
		}{
			{
				name:          "Arista_EOS_F4816_non_transposed",
				wireL2SID:     "fd00:100:1:2:d2::",
				wireL3SID:     "fd00:100:1:2:d4::",
				labels:        []uint32{0, 0},
				tl:            0,
				to:            0,
				wantL2SID:     "fd00:100:1:2:d2::",
				wantL3SID:     "fd00:100:1:2:d4::",
				wantRemoteSrc: "fd00:100:1:2::",
			},
			{
				name:      "FRR_EOS_F4816_transposed_TL16_TO64",
				wireL2SID: "fd00:100:1:2::",
				wireL3SID: "fd00:100:1:2::",
				// RFC 9252 §6.2: 16 transposed function bits sit in the high-order
				// 16 bits of the 24-bit EVPN MPLS Label field (20-bit label << 4).
				labels:        []uint32{uint32(0x00d2) << 8, uint32(0x00d4) << 8},
				tl:            16,
				to:            64,
				wantL2SID:     "fd00:100:1:2:d2::",
				wantL3SID:     "fd00:100:1:2:d4::",
				wantRemoteSrc: "fd00:100:1:2::",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st := gobgppkt.NewSRv6SIDStructureSubSubTLV(48, 16, 16, 0, tc.tl, tc.to)
				l2Info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr(tc.wireL2SID), gobgppkt.END_DT2U, st)
				l3Info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr(tc.wireL3SID), gobgppkt.END_DT4, st)
				psid := gobgppkt.NewPathAttributePrefixSID(
					gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, l2Info),
					gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, l3Info),
				)
				nlri := gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT, &gobgppkt.EVPNMacIPAdvertisementRoute{
					RD:               rd,
					ETag:             0,
					MacAddressLength: 48,
					MacAddress:       hostMAC,
					IPAddressLength:  32,
					IPAddress:        netip.MustParseAddr("10.10.0.20"),
					Labels:           tc.labels,
				})
				mp, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr("2001:db8:ff::2"))
				if err != nil {
					t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
				}
				upd, _ := updateFromPath(t, &apiutil.Path{
					Family: gobgppkt.RF_EVPN,
					Nlri:   nlri,
					Attrs: []gobgppkt.PathAttributeInterface{
						gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{
							rtL2, rtL3, &gobgppkt.RouterMacExtended{Mac: rmac},
						}),
						psid,
						mp,
					},
				})
				wirePath := pathFromUpdate(t, upd, gobgppkt.RF_EVPN)
				rt := wirePath.Nlri.(*gobgppkt.EVPNNLRI).RouteTypeData.(*gobgppkt.EVPNMacIPAdvertisementRoute)
				got := decodeEVPNMacIP(wirePath, rt)
				if got.SRv6SID != tc.wantL2SID {
					t.Errorf("SRv6SID = %q, want %q", got.SRv6SID, tc.wantL2SID)
				}
				if got.L3SRv6SID != tc.wantL3SID {
					t.Errorf("L3SRv6SID = %q, want %q", got.L3SRv6SID, tc.wantL3SID)
				}
				if got.RemoteSrc != tc.wantRemoteSrc {
					t.Errorf("RemoteSrc = %q, want %q", got.RemoteSrc, tc.wantRemoteSrc)
				}
				if got.RouterMAC != "00:1c:73:00:00:01" {
					t.Errorf("RouterMAC = %q, want 00:1c:73:00:00:01", got.RouterMAC)
				}
				if got.SIDStructure.Classification(got.EndpointBehavior) != bgp.SIDClassNextCSID {
					t.Errorf("L2 classification = %v, want next-csid", got.SIDStructure.Classification(got.EndpointBehavior))
				}
			})
		}
	})
}

// TestNOSInterop_EVPN_RT5_AristaEOS_FRR verifies wire-level BGP UPDATE encoding
// and decoding of EVPN Type 5 IP Prefix routes (IPv4 /24 & IPv6 /48, F4816
// NEXT-C-SID, REPLACE-C-SID, and GW-IP overlay with EOS-formatted RT2).
func TestNOSInterop_EVPN_RT5_AristaEOS_FRR(t *testing.T) {
	f4816 := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}

	t.Run("ipv4_f4816_and_ipv6_replace_csid_wire_pdu", func(t *testing.T) {
		cases := []struct {
			name      string
			route     bgp.EVPNRoute
			wantClass bgp.SIDClass
			wantBeh   uint16
		}{
			{
				name: "IPv4_RT5_F4816_InterfaceLess",
				route: bgp.EVPNRoute{
					Type:           bgp.EVPNRouteTypeIPPrefix,
					RD:             "65100:500",
					RTs:            []string{"65000:1000"},
					Prefix:         "10.50.0.0/24",
					L3SRv6SID:      "fd00:100:1:1:d4::",
					L3SIDStructure: f4816,
					RouterMAC:      "00:1c:73:00:00:01",
					Color:          100,
					NextHop:        "2001:db8:ff::1",
				},
				wantClass: bgp.SIDClassNextCSID,
				wantBeh:   uint16(gobgppkt.END_DT4),
			},
			{
				name: "IPv6_RT5_ReplaceCSID_InterfaceLess",
				route: bgp.EVPNRoute{
					Type:               bgp.EVPNRouteTypeIPPrefix,
					RD:                 "65100:500",
					RTs:                []string{"65000:1000"},
					Prefix:             "2001:db8:50::/48",
					L3SRv6SID:          "fd00:900:1:2:d6::",
					L3SIDStructure:     f4816,
					L3EndpointBehavior: bgp.BehaviorEndDT6ReplaceCSID,
					RouterMAC:          "00:1c:73:00:00:01",
					NextHop:            "2001:db8:ff::1",
				},
				wantClass: bgp.SIDClassReplaceCSID,
				wantBeh:   bgp.BehaviorEndDT6ReplaceCSID,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path, _, err := encodeEVPNIPPrefixPath(tc.route)
				if err != nil {
					t.Fatalf("encodeEVPNIPPrefixPath: %v", err)
				}
				upd, _ := updateFromPath(t, path)
				wirePath := pathFromUpdate(t, upd, gobgppkt.RF_EVPN)
				ev, ok := pathToRouteEvent(wirePath)
				if !ok || ev.EVPN == nil {
					t.Fatalf("pathToRouteEvent failed: ok=%v", ok)
				}
				got := ev.EVPN
				if got.Prefix != tc.route.Prefix || got.L3SRv6SID != tc.route.L3SRv6SID {
					t.Fatalf("Prefix/SID = (%q, %q), want (%q, %q)", got.Prefix, got.L3SRv6SID, tc.route.Prefix, tc.route.L3SRv6SID)
				}
				if got.L3EndpointBehavior != tc.wantBeh || ev.EndpointBehavior != tc.wantBeh {
					t.Fatalf("Behavior = (%#04x, %#04x), want %#04x", got.L3EndpointBehavior, ev.EndpointBehavior, tc.wantBeh)
				}
				if cls := got.L3SIDStructure.Classification(got.L3EndpointBehavior); cls != tc.wantClass {
					t.Fatalf("Classification = %v, want %v", cls, tc.wantClass)
				}
				if got.RouterMAC != tc.route.RouterMAC || got.Color != tc.route.Color {
					t.Fatalf("RouterMAC/Color = (%q, %d), want (%q, %d)", got.RouterMAC, got.Color, tc.route.RouterMAC, tc.route.Color)
				}
			})
		}
	})

	t.Run("gw_ip_overlay_with_eos_rt2_router_mac_wire_pdu", func(t *testing.T) {
		rt5Path, _, err := encodeEVPNIPPrefixPath(bgp.EVPNRoute{
			Type:      bgp.EVPNRouteTypeIPPrefix,
			RD:        "65100:501",
			RTs:       []string{"65000:1000"},
			Prefix:    "10.80.0.0/24",
			GWIPAddr:  "10.10.0.20",
			RouterMAC: "00:1c:73:00:00:02",
			NextHop:   "2001:db8:ff::2",
		})
		if err != nil {
			t.Fatalf("encodeEVPNIPPrefixPath(GW-IP): %v", err)
		}
		rt2Path, err := encodeEVPNMacPath(bgp.EVPNRoute{
			Type:           bgp.EVPNRouteTypeMACIP,
			RD:             "65100:100",
			RTs:            []string{"65000:100"},
			L3RTs:          []string{"65000:1000"},
			MAC:            "00:1c:73:aa:bb:20",
			IPAddr:         "10.10.0.20",
			SRv6SID:        "fd00:100:1:2:d2::",
			SIDStructure:   f4816,
			L3SRv6SID:      "fd00:100:1:2:d4::",
			L3SIDStructure: f4816,
			RouterMAC:      "00:1c:73:00:00:02",
			NextHop:        "2001:db8:ff::2",
		})
		if err != nil {
			t.Fatalf("encodeEVPNMacPath: %v", err)
		}

		upd5, _ := updateFromPath(t, rt5Path)
		upd2, _ := updateFromPath(t, rt2Path)
		ev5, ok5 := pathToRouteEvent(pathFromUpdate(t, upd5, gobgppkt.RF_EVPN))
		ev2, ok2 := pathToRouteEvent(pathFromUpdate(t, upd2, gobgppkt.RF_EVPN))
		if !ok5 || !ok2 || ev5.EVPN == nil || ev2.EVPN == nil {
			t.Fatalf("decode failed: ok5=%v ok2=%v", ok5, ok2)
		}
		if ev5.EVPN.GWIPAddr != "10.10.0.20" || ev5.EVPN.L3SRv6SID != "" {
			t.Fatalf("RT5 GW-IP = (%q, sid=%q), want (10.10.0.20, \"\")", ev5.EVPN.GWIPAddr, ev5.EVPN.L3SRv6SID)
		}
		if ev2.EVPN.IPAddr != ev5.EVPN.GWIPAddr || ev2.EVPN.RouterMAC != "00:1c:73:00:00:02" || ev2.EVPN.L3SRv6SID != "fd00:100:1:2:d4::" {
			t.Fatalf("EOS RT2 overlay target mismatch: %+v", ev2.EVPN)
		}
	})
}

// TestNOSInterop_LLGR_RFC8950_ReplaceCSID_WireAndTCP verifies RFC 9494 LLGR
// Capability Code 71 + well-known communities, RFC 8950 32-byte IPv6 global +
// link-local next-hop decoding for IPv4 NLRI, and RFC 9800 REPLACE-C-SID
// SegmentTypeB (0x10 B-flag) wire PDUs plus live 2-speaker TCP exchange.
func TestNOSInterop_LLGR_RFC8950_ReplaceCSID_WireAndTCP(t *testing.T) {
	t.Run("bgp_open_llgr_cap71_wire_pdu", func(t *testing.T) {
		tuples := []*gobgppkt.CapLongLivedGracefulRestartTuple{
			gobgppkt.NewCapLongLivedGracefulRestartTuple(gobgppkt.RF_EVPN, true, 3600),
			gobgppkt.NewCapLongLivedGracefulRestartTuple(gobgppkt.RF_IPv4_VPN, true, 1800),
			gobgppkt.NewCapLongLivedGracefulRestartTuple(gobgppkt.RF_SR_POLICY_IPv6, false, 900),
		}
		cap71 := gobgppkt.NewCapLongLivedGracefulRestart(tuples)
		capRaw, err := cap71.Serialize()
		if err != nil {
			t.Fatalf("CapLongLivedGracefulRestart.Serialize: %v", err)
		}
		// Wire format: code(1)=71, len(1)=21, 3 x 7-octet tuple (AFI:2, SAFI:1, Flags:1, StaleTime:3).
		if len(capRaw) != 2+3*7 || capRaw[0] != 71 || capRaw[1] != 21 {
			t.Fatalf("Cap71 wire header = %x (len=%d), want code=71 len=21", capRaw, len(capRaw))
		}
		// Tuple 0: EVPN (AFI=25, SAFI=70), F-bit=0x80, StaleTime=3600 (0x000e10).
		t0 := capRaw[2:9]
		if binary.BigEndian.Uint16(t0[0:2]) != 25 || t0[2] != 70 || t0[3] != 0x80 ||
			(uint32(t0[4])<<16|uint32(t0[5])<<8|uint32(t0[6])) != 3600 {
			t.Fatalf("Cap71 tuple[0] wire = %x, want AFI=25 SAFI=70 Flags=0x80 Time=3600", t0)
		}
		// Tuple 2: SR Policy IPv6 (AFI=2, SAFI=73), F-bit=0x00, StaleTime=900.
		t2 := capRaw[16:23]
		if binary.BigEndian.Uint16(t2[0:2]) != 2 || t2[2] != 73 || t2[3] != 0x00 ||
			(uint32(t2[4])<<16|uint32(t2[5])<<8|uint32(t2[6])) != 900 {
			t.Fatalf("Cap71 tuple[2] wire = %x, want AFI=2 SAFI=73 Flags=0x00 Time=900", t2)
		}

		openMsg, err := gobgppkt.NewBGPOpenMessage(65100, 90, netip.MustParseAddr("10.255.0.1"), []gobgppkt.OptionParameterInterface{
			gobgppkt.NewOptionParameterCapability([]gobgppkt.ParameterCapabilityInterface{cap71}),
		})
		if err != nil {
			t.Fatalf("NewBGPOpenMessage: %v", err)
		}
		parsed, _ := roundTripBGPMessage(t, openMsg)
		openBody := parsed.Body.(*gobgppkt.BGPOpen)
		var decodedCap *gobgppkt.CapLongLivedGracefulRestart
		for _, opt := range openBody.OptParams {
			capParam, ok := opt.(*gobgppkt.OptionParameterCapability)
			if !ok {
				continue
			}
			for _, c := range capParam.Capability {
				if ll, ok := c.(*gobgppkt.CapLongLivedGracefulRestart); ok {
					decodedCap = ll
				}
			}
		}
		if decodedCap == nil || len(decodedCap.Tuples) != 3 {
			t.Fatalf("parsed OPEN missing Cap71 tuples: %+v", decodedCap)
		}
		if decodedCap.Tuples[0].Flags != 0x80 || decodedCap.Tuples[0].RestartTime != 3600 ||
			decodedCap.Tuples[2].Flags != 0x00 || decodedCap.Tuples[2].RestartTime != 900 {
			t.Fatalf("decoded Cap71 tuples mismatch: %+v", decodedCap.Tuples)
		}
	})

	t.Run("llgr_well_known_communities_wire_pdu", func(t *testing.T) {
		pfx, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8:99::/48"))
		if err != nil {
			t.Fatalf("NewIPAddrPrefix: %v", err)
		}
		mp, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv6_UC, []gobgppkt.PathNLRI{{NLRI: pfx}}, netip.MustParseAddr("2001:db8:1::2"))
		if err != nil {
			t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
		}
		upd, _ := updateFromPath(t, &apiutil.Path{
			Family: gobgppkt.RF_IPv6_UC,
			Nlri:   pfx,
			Attrs: []gobgppkt.PathAttributeInterface{
				gobgppkt.NewPathAttributeCommunities([]uint32{CommunityLLGRStale, CommunityNoLLGR}),
				mp,
			},
		})
		ev, ok := pathToRouteEvent(pathFromUpdate(t, upd, gobgppkt.RF_IPv6_UC))
		if !ok || !ev.LLGRStale || !ev.NoLLGR {
			t.Fatalf("LLGR communities decode = (ok=%v, stale=%v, noLLGR=%v), want (true, true, true)", ok, ev.LLGRStale, ev.NoLLGR)
		}
	})

	t.Run("rfc8950_ipv4_nlri_32byte_ipv6_global_and_linklocal_nexthop", func(t *testing.T) {
		v4Pfx, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix("198.51.100.0/24"))
		if err != nil {
			t.Fatalf("NewIPAddrPrefix: %v", err)
		}

		// Case A: global + link-local 32-byte MP_REACH_NLRI next-hop.
		mpGlobalLL, err := gobgppkt.NewPathAttributeMpReachNLRI(
			gobgppkt.RF_IPv4_UC,
			[]gobgppkt.PathNLRI{{NLRI: v4Pfx}},
			netip.MustParseAddr("2001:db8:1::2"),
			netip.MustParseAddr("fe80::2"),
		)
		if err != nil {
			t.Fatalf("NewPathAttributeMpReachNLRI(global+ll): %v", err)
		}
		rawAttr, err := mpGlobalLL.Serialize()
		if err != nil {
			t.Fatalf("MpReachNLRI.Serialize: %v", err)
		}
		// Attr header(3: flags, type, 1-byte len) + AFI(2) + SAFI(1) + NHLen(1) = offset 6.
		if len(rawAttr) < 7 || rawAttr[6] != 32 {
			t.Fatalf("RFC 8950 MP_REACH_NLRI next-hop length byte = %d, want 32 (raw=%x)", rawAttr[6], rawAttr)
		}
		updA, _ := updateFromPath(t, &apiutil.Path{Family: gobgppkt.RF_IPv4_UC, Nlri: v4Pfx, Attrs: []gobgppkt.PathAttributeInterface{mpGlobalLL}})
		pathA := pathFromUpdate(t, updA, gobgppkt.RF_IPv4_UC)
		pathA.PeerAddress = netip.MustParseAddr("fe80::2%eth1")
		if got := decodeUnicastNextHop(pathA); got != "2001:db8:1::2" {
			t.Fatalf("RFC 8950 global+ll decoded next-hop = %q, want 2001:db8:1::2", got)
		}

		// Case B: unspecified global + fe80::2 (FRR/EOS unnumbered link-local fallback with zone).
		mpUnnum, err := gobgppkt.NewPathAttributeMpReachNLRI(
			gobgppkt.RF_IPv4_UC,
			[]gobgppkt.PathNLRI{{NLRI: v4Pfx}},
			netip.IPv6Unspecified(),
			netip.MustParseAddr("fe80::2"),
		)
		if err != nil {
			t.Fatalf("NewPathAttributeMpReachNLRI(unnumbered): %v", err)
		}
		updB, _ := updateFromPath(t, &apiutil.Path{Family: gobgppkt.RF_IPv4_UC, Nlri: v4Pfx, Attrs: []gobgppkt.PathAttributeInterface{mpUnnum}})
		pathB := pathFromUpdate(t, updB, gobgppkt.RF_IPv4_UC)
		pathB.PeerAddress = netip.MustParseAddr("fe80::2%eth1")
		if got := decodeUnicastNextHop(pathB); got != "fe80::2%eth1" {
			t.Fatalf("RFC 8950 unnumbered link-local next-hop = %q, want fe80::2%%eth1", got)
		}
	})

	t.Run("safi73_replace_csid_wire_pdu_and_2speaker_tcp", func(t *testing.T) {
		pol := bgp.SRPolicy{
			Color:            100,
			Endpoint:         netip.MustParseAddr("2001:db8:ff::3"),
			AdvertiseNextHop: netip.MustParseAddr("2001:db8:ff::1"),
			Candidates: []bgp.CandidatePath{{
				Origin:        bgp.OriginLocal,
				Distinguisher: 1,
				Preference:    200,
				SegmentList:   []netip.Addr{netip.MustParseAddr("fd00:900:1:2::")},
				SegmentMeta: []bgp.SRPolicySegmentMeta{{
					EndpointBehavior: bgp.BehaviorEndReplaceCSID,
					Structure:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
				}},
			}},
		}
		path, err := encodeSRPolicyPath(pol)
		if err != nil {
			t.Fatalf("encodeSRPolicyPath: %v", err)
		}
		upd, _ := updateFromPath(t, path)
		wirePath := pathFromUpdate(t, upd, gobgppkt.RF_SR_POLICY_IPv6)

		// Verify SegmentTypeB carries 0x10 B-flag on the parsed wire PDU.
		var sawBFlag bool
		for _, st := range srPolicyTunnelSubTLVs(wirePath.Attrs) {
			sl, ok := st.(*gobgppkt.TunnelEncapSubTLVSRSegmentList)
			if !ok {
				continue
			}
			for _, seg := range sl.Segments {
				if tb, ok := seg.(*gobgppkt.SegmentTypeB); ok && (tb.Flags&0x10) != 0 && tb.SRv6EBS != nil {
					sawBFlag = true
				}
			}
		}
		if !sawBFlag {
			t.Fatal("wire SAFI 73 SegmentTypeB missing 0x10 B-flag + SRv6EBS")
		}

		// Live 2-speaker TCP exchange (EVPN RT2 Dual-TLV + RT5 + SAFI 73 REPLACE-C-SID + LLGR).
		ctx := context.Background()
		portA := findFreeLoopbackPort(t)
		portB := findFreeLoopbackPort(t)
		fams := []bgp.Family{bgp.FamilyEVPN, bgp.FamilySRPolicyIPv6}
		gr := &bgp.GracefulRestart{
			RestartTimeSec:          60,
			Families:                fams,
			LongLivedEnabled:        true,
			LongLivedRestartTimeSec: 1800,
			LongLivedFamilies:       fams,
		}

		spA := NewSession(zap.NewNop())
		if err := spA.Start(ctx, bgp.GlobalConfig{LocalASN: 65100, RouterID: "10.255.0.1", ListenPort: portA}); err != nil {
			t.Fatalf("spA Start: %v", err)
		}
		t.Cleanup(func() { _ = spA.Stop(ctx) })

		spB := NewSession(zap.NewNop())
		if err := spB.Start(ctx, bgp.GlobalConfig{LocalASN: 65100, RouterID: "10.255.0.2", ListenPort: portB}); err != nil {
			t.Fatalf("spB Start: %v", err)
		}
		t.Cleanup(func() { _ = spB.Stop(ctx) })

		if err := spA.AddPeer(ctx, bgp.PeerConfig{
			Neighbor: "127.0.0.2", LocalAddress: "127.0.0.1", RemotePort: uint16(portB),
			PeerASN: 65100, Passive: true, HoldTimeSec: 30, KeepaliveSec: 10,
			Families: fams, GracefulRestart: gr,
		}); err != nil {
			t.Fatalf("spA AddPeer: %v", err)
		}
		if err := spB.AddPeer(ctx, bgp.PeerConfig{
			Neighbor: "127.0.0.1", LocalAddress: "127.0.0.2", RemotePort: uint16(portA),
			PeerASN: 65100, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
			Families: fams, GracefulRestart: gr,
		}); err != nil {
			t.Fatalf("spB AddPeer: %v", err)
		}

		deadline := time.Now().Add(10 * time.Second)
		for {
			peers, err := spB.Peers(ctx)
			if err == nil && len(peers) == 1 && peers[0].SessionState == "established" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for 2-speaker TCP session ESTABLISHED; peers=%+v", peers)
			}
			time.Sleep(25 * time.Millisecond)
		}

		// Advertise Dual-TLV RT2, RT5, and REPLACE-C-SID SR Policy from spA -> spB.
		f4816 := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}
		if err := spA.PushEVPNMac(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65100:100",
			RTs: []string{"65000:100"}, L3RTs: []string{"65000:1000"},
			MAC: "00:1c:73:11:22:33", IPAddr: "10.10.0.10",
			SRv6SID: "fd00:100:1:1:d2::", SIDStructure: f4816,
			L3SRv6SID: "fd00:100:1:1:d4::", L3SIDStructure: f4816,
			RouterMAC: "00:00:5e:00:01:01", NextHop: "2001:db8:ff::1",
		}); err != nil {
			t.Fatalf("PushEVPNMac: %v", err)
		}
		if err := spA.PushEVPNIPPrefix(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65100:500", RTs: []string{"65000:1000"},
			Prefix: "10.50.0.0/24", L3SRv6SID: "fd00:100:1:1:d4::", L3SIDStructure: f4816,
			RouterMAC: "00:00:5e:00:01:01", NextHop: "2001:db8:ff::1",
		}); err != nil {
			t.Fatalf("PushEVPNIPPrefix: %v", err)
		}
		if err := spA.PushPolicy(ctx, pol); err != nil {
			t.Fatalf("PushPolicy: %v", err)
		}

		waitDeadline := time.Now().Add(10 * time.Second)
		for {
			var gotRT2, gotRT5, gotSRPol bool
			_ = spB.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
				if ev.EVPN == nil {
					return
				}
				switch ev.EVPN.Type {
				case bgp.EVPNRouteTypeMACIP:
					if ev.EVPN.L3SRv6SID == "fd00:100:1:1:d4::" && ev.EVPN.RouterMAC == "00:00:5e:00:01:01" {
						gotRT2 = true
					}
				case bgp.EVPNRouteTypeIPPrefix:
					if ev.EVPN.Prefix == "10.50.0.0/24" && ev.EVPN.L3SRv6SID == "fd00:100:1:1:d4::" {
						gotRT5 = true
					}
				}
			})
			_ = spB.ListRoutes(bgp.FamilySRPolicyIPv6, func(ev bgp.RouteEvent) {
				if ev.SRPolicy != nil && ev.SRPolicy.Color == 100 && len(ev.SRPolicy.Candidates) == 1 &&
					len(ev.SRPolicy.Candidates[0].SegmentMeta) == 1 &&
					ev.SRPolicy.Candidates[0].SegmentMeta[0].EndpointBehavior == bgp.BehaviorEndReplaceCSID {
					gotSRPol = true
				}
			})
			if gotRT2 && gotRT5 && gotSRPol {
				break
			}
			if time.Now().After(waitDeadline) {
				t.Fatalf("timed out waiting for live TCP routes on spB: rt2=%v rt5=%v srpol=%v", gotRT2, gotRT5, gotSRPol)
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
}

// TestNOSInterop_PeerStatuses_ImportPolicyRejectedCounts proves that
// Session.PeerStatuses accurately reflects inbound Route Policy rejections in
// FamilyCounts (Received > Accepted) for VPNv4 routes, backing the
// vinbero_bgp_peer_prefixes_policy_rejected Prometheus gauge.
func TestNOSInterop_PeerStatuses_ImportPolicyRejectedCounts(t *testing.T) {
	ctx := context.Background()
	portA := findFreeLoopbackPort(t)
	portB := findFreeLoopbackPort(t)
	fams := []bgp.Family{bgp.FamilyVPNv4}

	spA := NewSession(zap.NewNop())
	if err := spA.Start(ctx, bgp.GlobalConfig{LocalASN: 65100, RouterID: "10.255.0.11", ListenPort: portA}); err != nil {
		t.Fatalf("spA Start: %v", err)
	}
	t.Cleanup(func() { _ = spA.Stop(ctx) })

	spB := NewSession(zap.NewNop())
	if err := spB.Start(ctx, bgp.GlobalConfig{LocalASN: 65100, RouterID: "10.255.0.12", ListenPort: portB}); err != nil {
		t.Fatalf("spB Start: %v", err)
	}
	t.Cleanup(func() { _ = spB.Stop(ctx) })

	if err := spB.PutDefinedSet(ctx, bgp.DefinedSet{
		Type: bgp.DefinedSetPrefix,
		Name: "deny_sentinel",
		Prefixes: []bgp.PrefixMatch{{
			CIDR: "10.254.254.0/24", MaskLengthMin: 24, MaskLengthMax: 24,
		}},
	}); err != nil {
		t.Fatalf("PutDefinedSet: %v", err)
	}
	if err := spB.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "reject_sentinel",
		Statements: []bgp.PolicyStatement{{
			Name:       "10",
			Conditions: bgp.PolicyConditions{PrefixSet: &bgp.MatchSetRef{Name: "deny_sentinel", Option: bgp.MatchSetAny}},
			Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionReject},
		}},
	}); err != nil {
		t.Fatalf("PutPolicy: %v", err)
	}
	if err := spB.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        bgp.PolicyTargetGlobal,
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"reject_sentinel"},
		DefaultAction: bgp.RouteDispositionAccept,
	}, false); err != nil {
		t.Fatalf("SetPolicyAssignment: %v", err)
	}

	if err := spA.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.2", LocalAddress: "127.0.0.1", RemotePort: uint16(portB),
		PeerASN: 65100, Passive: true, HoldTimeSec: 30, KeepaliveSec: 10, Families: fams,
	}); err != nil {
		t.Fatalf("spA AddPeer: %v", err)
	}
	if err := spB.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", LocalAddress: "127.0.0.2", RemotePort: uint16(portA),
		PeerASN: 65100, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, Families: fams,
	}); err != nil {
		t.Fatalf("spB AddPeer: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		peers, err := spB.Peers(ctx)
		if err == nil && len(peers) == 1 && peers[0].SessionState == "established" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("session did not establish: %+v", peers)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Advertise 1 allowed VPNv4 prefix + 1 policy-rejected sentinel VPNv4 prefix.
	for _, pfx := range []string{"10.30.0.0/24", "10.254.254.0/24"} {
		if err := spA.Advertise(ctx, bgp.VPNRoute{
			Family:  bgp.FamilyVPNv4,
			Prefix:  pfx,
			RD:      "65100:300",
			RTs:     []string{"65000:1000"},
			SRv6SID: "fd00:200:0:1::",
			NextHop: "2001:db8:3::1",
		}); err != nil {
			t.Fatalf("Advertise(%s): %v", pfx, err)
		}
	}

	// Also advertise a route from spB -> spA so PeerStatuses (EnableAdvertised=true)
	// reports Advertised > 0 while PeerPrefixStatuses (EnableAdvertised=false)
	// skips the Adj-RIB-Out walk and leaves Advertised == 0.
	if err := spB.Advertise(ctx, bgp.VPNRoute{
		Family:  bgp.FamilyVPNv4,
		Prefix:  "10.40.0.0/24",
		RD:      "65100:400",
		RTs:     []string{"65000:1000"},
		SRv6SID: "fd00:200:0:2::",
		NextHop: "2001:db8:3::2",
	}); err != nil {
		t.Fatalf("spB Advertise: %v", err)
	}

	waitDeadline := time.Now().Add(10 * time.Second)
	for {
		statuses, err := spB.PeerPrefixStatuses(ctx)
		if err == nil && len(statuses) == 1 {
			for _, fc := range statuses[0].FamilyCounts {
				if fc.Family == bgp.FamilyVPNv4 && fc.Received == 2 && fc.Accepted == 1 {
					if fc.Advertised != 0 {
						t.Fatalf("PeerPrefixStatuses returned Advertised=%d, want 0 (EnableAdvertised must be false)", fc.Advertised)
					}
					goto verifyCached
				}
			}
		}
		if time.Now().After(waitDeadline) {
			statuses, _ := spB.PeerPrefixStatuses(ctx)
			t.Fatalf("PeerPrefixStatuses did not report VPNv4 Received=2 Accepted=1: %+v", statuses)
		}
		time.Sleep(25 * time.Millisecond)
	}

verifyCached:
	// Verify full PeerStatuses (EnableAdvertised=true) reports Advertised == 1
	// and the same post-policy Accepted == 1, while repeated PeerPrefixStatuses
	// scrapes stay consistent and leave Advertised == 0.
	fullDeadline := time.Now().Add(5 * time.Second)
	for {
		fullStatuses, err := spB.PeerStatuses(ctx)
		if err == nil && len(fullStatuses) == 1 {
			for _, fc := range fullStatuses[0].FamilyCounts {
				if fc.Family == bgp.FamilyVPNv4 && fc.Received == 2 && fc.Accepted == 1 && fc.Advertised == 1 {
					goto verifyDeletePolicy
				}
			}
		}
		if time.Now().After(fullDeadline) {
			fullStatuses, _ := spB.PeerStatuses(ctx)
			t.Fatalf("PeerStatuses did not report Received=2 Accepted=1 Advertised=1: %+v", fullStatuses)
		}
		time.Sleep(25 * time.Millisecond)
	}

verifyDeletePolicy:
	// Removing the import policy assignment with softReset must restore Accepted == 2.
	if err := spB.DeletePolicyAssignment(ctx, bgp.PolicyTargetGlobal, bgp.PolicyDirectionImport, true); err != nil {
		t.Fatalf("DeletePolicyAssignment: %v", err)
	}
	statuses, err := spB.PeerPrefixStatuses(ctx)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("post-delete PeerPrefixStatuses: %v, %+v", err, statuses)
	}
	for _, fc := range statuses[0].FamilyCounts {
		if fc.Family == bgp.FamilyVPNv4 && (fc.Received != 2 || fc.Accepted != 2) {
			t.Fatalf("post-delete VPNv4 counts = (%d, %d), want (2, 2)", fc.Received, fc.Accepted)
		}
	}
	// Re-adding the import policy with softReset must immediately drop Accepted back to 1
	// via WatchPostUpdate withdrawal tracking without any ListPath Adj-RIB-In scan.
	if err := spB.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        bgp.PolicyTargetGlobal,
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"reject_sentinel"},
		DefaultAction: bgp.RouteDispositionAccept,
	}, true); err != nil {
		t.Fatalf("re-SetPolicyAssignment: %v", err)
	}
	reRejectDeadline := time.Now().Add(5 * time.Second)
	for {
		statuses, err := spB.PeerPrefixStatuses(ctx)
		if err == nil && len(statuses) == 1 {
			for _, fc := range statuses[0].FamilyCounts {
				if fc.Family == bgp.FamilyVPNv4 && fc.Received == 2 && fc.Accepted == 1 {
					return
				}
			}
		}
		if time.Now().After(reRejectDeadline) {
			statuses, _ := spB.PeerPrefixStatuses(ctx)
			t.Fatalf("post-re-reject PeerPrefixStatuses did not drop Accepted to 1: %+v", statuses)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
