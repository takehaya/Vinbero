package gobgp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

const (
	// RFC 9800 Section 12.1 Table 1 L2 service endpoint behaviors.
	behaviorEndDT2UNextCSID    uint16 = 0x005B
	behaviorEndDT2MNextCSID    uint16 = 0x005C
	behaviorEndDT2UReplaceCSID uint16 = 0x0079
	behaviorEndDT2MReplaceCSID uint16 = 0x007A
)

func TestEVPNUSID_EncodeDecodeRoundTrip(t *testing.T) {
	esi := [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}

	formats := []struct {
		name          string
		sid           string
		structure     bgp.SIDStructure
		wantRemoteSrc string
		wantClass     bgp.SIDClass
	}{
		{
			name:          "Classic-40-24-16",
			sid:           "fd00:1111:2222:3333:d2::",
			structure:     bgp.SIDStructure{LocatorBlockLen: 40, LocatorNodeLen: 24, FunctionLen: 16},
			wantRemoteSrc: "fd00:1111:2222:3333::",
			wantClass:     bgp.SIDClassClassic,
		},
		{
			name:          "F3216",
			sid:           "fd00:aaaa:b001:d2::",
			structure:     bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
			wantRemoteSrc: "fd00:aaaa:b001::",
			wantClass:     bgp.SIDClassNextCSID,
		},
		{
			name:          "F4816",
			sid:           "fd00:aaaa:bbbb:c001:d2::",
			structure:     bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
			wantRemoteSrc: "fd00:aaaa:bbbb:c001::",
			wantClass:     bgp.SIDClassNextCSID,
		},
		{
			name:          "F3232",
			sid:           "fd00:aaaa:b001:c001:0:d2::",
			structure:     bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32},
			wantRemoteSrc: "fd00:aaaa:b001:c001::",
			wantClass:     bgp.SIDClassNextCSID,
		},
	}

	routeKinds := []struct {
		name       string
		defaultBeh uint16
		nextBeh    uint16
		replaceBeh uint16
		makeRoute  func(sid string, st bgp.SIDStructure, beh uint16) bgp.EVPNRoute
		encode     func(bgp.EVPNRoute) (*apiutil.Path, error)
	}{
		{
			name:       "per-EVI RT1",
			defaultBeh: uint16(gobgppkt.END_DT2U),
			nextBeh:    behaviorEndDT2UNextCSID,
			replaceBeh: behaviorEndDT2UReplaceCSID,
			makeRoute: func(sid string, st bgp.SIDStructure, beh uint16) bgp.EVPNRoute {
				return bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:100", RTs: []string{"65000:100"},
					ESI: esi, EthernetTag: 100, SRv6SID: sid, SIDStructure: st,
					EndpointBehavior: beh, NextHop: "2001:db8::1",
				}
			},
			encode: encodeEVPNEthernetADPath,
		},
		{
			name:       "RT2",
			defaultBeh: uint16(gobgppkt.END_DT2U),
			nextBeh:    behaviorEndDT2UNextCSID,
			replaceBeh: behaviorEndDT2UReplaceCSID,
			makeRoute: func(sid string, st bgp.SIDStructure, beh uint16) bgp.EVPNRoute {
				return bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
					MAC: "02:aa:bb:cc:dd:01", SRv6SID: sid, SIDStructure: st,
					EndpointBehavior: beh, NextHop: "2001:db8::1",
				}
			},
			encode: encodeEVPNMacPath,
		},
		{
			name:       "RT3",
			defaultBeh: uint16(gobgppkt.END_DT2M),
			nextBeh:    behaviorEndDT2MNextCSID,
			replaceBeh: behaviorEndDT2MReplaceCSID,
			makeRoute: func(sid string, st bgp.SIDStructure, beh uint16) bgp.EVPNRoute {
				return bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:100", RTs: []string{"65000:100"},
					SRv6SID: sid, SIDStructure: st, EndpointBehavior: beh, NextHop: "2001:db8::1",
				}
			},
			encode: encodeEVPNMulticastPath,
		},
	}

	for _, f := range formats {
		for _, rk := range routeKinds {
			t.Run(f.name+"/"+rk.name, func(t *testing.T) {
				// Default behavior (0 -> END_DT2U / END_DT2M).
				p, err := rk.encode(rk.makeRoute(f.sid, f.structure, 0))
				if err != nil {
					t.Fatalf("encode default: %v", err)
				}
				got := decodeEVPNRoute(p)
				if got == nil {
					t.Fatal("decodeEVPNRoute returned nil")
				}
				if got.SRv6SID != f.sid || got.SIDStructure != f.structure {
					t.Errorf("SID/structure = %q/%+v, want %q/%+v", got.SRv6SID, got.SIDStructure, f.sid, f.structure)
				}
				if got.EndpointBehavior != rk.defaultBeh {
					t.Errorf("EndpointBehavior = %#04x, want %#04x", got.EndpointBehavior, rk.defaultBeh)
				}
				if got.RemoteSrc != f.wantRemoteSrc {
					t.Errorf("RemoteSrc = %q, want %q", got.RemoteSrc, f.wantRemoteSrc)
				}
				if cls := got.SIDStructure.Classification(got.EndpointBehavior); cls != f.wantClass {
					t.Errorf("Classification = %v, want %v", cls, f.wantClass)
				}

				// Explicit NEXT-C-SID codepoint round-trips and keeps classification.
				pNext, err := rk.encode(rk.makeRoute(f.sid, f.structure, rk.nextBeh))
				if err != nil {
					t.Fatalf("encode next-csid: %v", err)
				}
				gotNext := decodeEVPNRoute(pNext)
				if gotNext == nil || gotNext.EndpointBehavior != rk.nextBeh {
					t.Fatalf("decoded next-csid behavior = %+v, want %#04x", gotNext, rk.nextBeh)
				}
				if cls := gotNext.SIDStructure.Classification(gotNext.EndpointBehavior); cls != f.wantClass {
					t.Errorf("next-csid Classification = %v, want %v", cls, f.wantClass)
				}

				// RFC 9800 REPLACE-C-SID codepoint must NEVER classify as NEXT-C-SID,
				// even when the SID Structure is 32/16/16/0, 48/16/16/0, or 32/32/32/0.
				pRepl, err := rk.encode(rk.makeRoute(f.sid, f.structure, rk.replaceBeh))
				if err != nil {
					t.Fatalf("encode replace-csid: %v", err)
				}
				gotRepl := decodeEVPNRoute(pRepl)
				if gotRepl == nil || gotRepl.EndpointBehavior != rk.replaceBeh {
					t.Fatalf("decoded replace-csid behavior = %+v, want %#04x", gotRepl, rk.replaceBeh)
				}
				if cls := gotRepl.SIDStructure.Classification(gotRepl.EndpointBehavior); cls != bgp.SIDClassReplaceCSID {
					t.Errorf("REPLACE-C-SID (%#04x) misclassified as %v, want %v",
						rk.replaceBeh, cls, bgp.SIDClassReplaceCSID)
				}
			})
		}
	}
}

func TestEVPNUSID_TranspositionDecode(t *testing.T) {
	cases := []struct {
		name          string
		wireSID       string
		label         uint32 // 24-bit EVPN label field
		structure     bgp.SIDStructure
		wantSID       string
		wantRemoteSrc string
	}{
		{
			name:    "F3216-TL16-TO48",
			wireSID: "fd00:aaaa:b001::",
			label:   0x0d20 << 8,
			structure: bgp.SIDStructure{
				LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16,
				TranspositionLen: 16, TranspositionOffset: 48,
			},
			wantSID:       "fd00:aaaa:b001:d20::",
			wantRemoteSrc: "fd00:aaaa:b001::",
		},
		{
			name:    "F4816-TL16-TO64",
			wireSID: "fd00:aaaa:bbbb:c001::",
			label:   0x0d21 << 8,
			structure: bgp.SIDStructure{
				LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16,
				TranspositionLen: 16, TranspositionOffset: 64,
			},
			wantSID:       "fd00:aaaa:bbbb:c001:d21::",
			wantRemoteSrc: "fd00:aaaa:bbbb:c001::",
		},
		{
			name:    "F3232-TL24-TO72",
			wireSID: "fd00:aaaa:b001:c001::",
			label:   0x010203,
			structure: bgp.SIDStructure{
				LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32,
				TranspositionLen: 24, TranspositionOffset: 72,
			},
			wantSID:       "fd00:aaaa:b001:c001:1:203::",
			wantRemoteSrc: "fd00:aaaa:b001:c001::",
		},
	}

	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	rt, _ := gobgppkt.ParseExtendedCommunity(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "65000:100")
	esi := gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}}
	hw, _ := net.ParseMAC("02:aa:bb:cc:dd:02")
	tid, _ := gobgppkt.NewIngressReplTunnelID(netip.MustParseAddr("2001:db8::1"))

	for _, tc := range cases {
		mkPrefixSID := func(beh gobgppkt.SRBehavior) *gobgppkt.PathAttributePrefixSID {
			st := gobgppkt.NewSRv6SIDStructureSubSubTLV(
				tc.structure.LocatorBlockLen, tc.structure.LocatorNodeLen,
				tc.structure.FunctionLen, tc.structure.ArgumentLen,
				tc.structure.TranspositionLen, tc.structure.TranspositionOffset,
			)
			info := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr(tc.wireSID), beh, st)
			return gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, info))
		}

		paths := map[string]struct {
			path    *apiutil.Path
			wantBeh uint16
		}{
			"per-EVI RT1": {
				wantBeh: uint16(gobgppkt.END_DT2U),
				path: &apiutil.Path{
					Family: gobgppkt.RF_EVPN,
					Nlri:   gobgppkt.NewEVPNEthernetAutoDiscoveryRoute(rd, esi, 100, tc.label),
					Attrs: []gobgppkt.PathAttributeInterface{
						gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
						mkPrefixSID(gobgppkt.END_DT2U),
					},
				},
			},
			"RT2": {
				wantBeh: uint16(gobgppkt.END_DT2U),
				path: &apiutil.Path{
					Family: gobgppkt.RF_EVPN,
					Nlri: gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT, &gobgppkt.EVPNMacIPAdvertisementRoute{
						RD: rd, ETag: 0, MacAddressLength: 48, MacAddress: hw, Labels: []uint32{tc.label},
					}),
					Attrs: []gobgppkt.PathAttributeInterface{
						gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
						mkPrefixSID(gobgppkt.END_DT2U),
					},
				},
			},
			"RT3": {
				wantBeh: uint16(gobgppkt.END_DT2M),
				path: &apiutil.Path{
					Family: gobgppkt.RF_EVPN,
					Nlri: gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_INCLUSIVE_MULTICAST_ETHERNET_TAG, &gobgppkt.EVPNMulticastEthernetTagRoute{
						RD: rd, ETag: 0, IPAddressLength: 128, IPAddress: netip.MustParseAddr("2001:db8::1"),
					}),
					Attrs: []gobgppkt.PathAttributeInterface{
						gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
						gobgppkt.NewPathAttributePmsiTunnel(gobgppkt.PMSI_TUNNEL_TYPE_INGRESS_REPL, false, tc.label, tid),
						mkPrefixSID(gobgppkt.END_DT2M),
					},
				},
			},
		}

		for kind, item := range paths {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				ev, ok := pathToRouteEvent(item.path)
				if !ok || ev.EVPN == nil {
					t.Fatal("pathToRouteEvent failed")
				}
				r := ev.EVPN
				if r.SRv6SID != tc.wantSID {
					t.Errorf("SRv6SID = %q, want %q", r.SRv6SID, tc.wantSID)
				}
				if r.SIDStructure != tc.structure {
					t.Errorf("SIDStructure = %+v, want %+v", r.SIDStructure, tc.structure)
				}
				if r.EndpointBehavior != item.wantBeh || ev.EndpointBehavior != item.wantBeh {
					t.Errorf("EndpointBehavior route=%#04x event=%#04x, want %#04x",
						r.EndpointBehavior, ev.EndpointBehavior, item.wantBeh)
				}
				if r.RemoteSrc != tc.wantRemoteSrc {
					t.Errorf("RemoteSrc = %q, want %q", r.RemoteSrc, tc.wantRemoteSrc)
				}
				if cls := r.SIDStructure.Classification(r.EndpointBehavior); cls != bgp.SIDClassNextCSID {
					t.Errorf("Classification = %v, want %v", cls, bgp.SIDClassNextCSID)
				}
			})
		}
	}
}

func TestEVPNUSID_RemoteSrcMasking(t *testing.T) {
	// Without SID Structure, remoteSrcOf falls back to /48. With a /64 uSID
	// structure (F4816 or F3232), remoteSrcOf masks to /64 so the receiver
	// matches the remote PE's outer IPv6 source address.
	cases := []struct {
		name string
		sid  string
		st   bgp.SIDStructure
		want string
	}{
		{"F3216 /48", "fd00:aaaa:b001:d2::", bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}, "fd00:aaaa:b001::"},
		{"F4816 /64", "fd00:aaaa:bbbb:c001:d2::", bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}, "fd00:aaaa:bbbb:c001::"},
		{"F4816 missing structure falls back to /48", "fd00:aaaa:bbbb:c001:d2::", bgp.SIDStructure{}, "fd00:aaaa:bbbb::"},
		{"F3232 /64", "fd00:aaaa:b001:c001:0:d2::", bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32}, "fd00:aaaa:b001:c001::"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := remoteSrcOf(netip.MustParseAddr(tc.sid), tc.st, defaultLocatorPrefixLen); got != tc.want {
				t.Errorf("remoteSrcOf = %q, want %q", got, tc.want)
			}
		})
	}
}
