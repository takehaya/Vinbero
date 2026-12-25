package gobgp

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestDualTLVRT2_EncodeDecodeRoundTrip(t *testing.T) {
	cases := []struct {
		name         string
		route        bgp.EVPNRoute
		wantIP       string
		wantRTs      []string
		wantL3Beh    uint16
		wantLabels   int
		wantRouterMC string
		wantColor    uint32
	}{
		{
			name: "IPv4 Dual-TLV classic SIDStructure with RouterMAC Color and deduplicated RTs",
			route: bgp.EVPNRoute{
				Type:        bgp.EVPNRouteTypeMACIP,
				RD:          "65000:100",
				RTs:         []string{"65000:100", "65000:200"},
				L3RTs:       []string{"065000:0200", "65000:300"},
				EthernetTag: 0,
				MAC:         "AA:BB:CC:00:00:01",
				IPAddr:      "::ffff:10.10.0.10",
				SRv6SID:     "fd00:1:1:d2::",
				SIDStructure: bgp.SIDStructure{
					LocatorBlockLen: 32,
					LocatorNodeLen:  16,
					FunctionLen:     16,
				},
				L3SRv6SID: "fd00:1:1:d4::",
				L3SIDStructure: bgp.SIDStructure{
					LocatorBlockLen: 32,
					LocatorNodeLen:  16,
					FunctionLen:     16,
				},
				RouterMAC: "02:aa:bb:cc:dd:ee",
				Color:     100,
				NextHop:   "2001:db8::1",
			},
			wantIP:       "10.10.0.10",
			wantRTs:      []string{"65000:100", "65000:200", "65000:300"},
			wantL3Beh:    uint16(gobgppkt.END_DT4),
			wantLabels:   2,
			wantRouterMC: "02:aa:bb:cc:dd:ee",
			wantColor:    100,
		},
		{
			name: "IPv6 Dual-TLV uSID F3216 with End.DT46 override",
			route: bgp.EVPNRoute{
				Type:        bgp.EVPNRouteTypeMACIP,
				RD:          "65000:100",
				RTs:         []string{"65000:100"},
				L3RTs:       []string{"65000:200"},
				EthernetTag: 10,
				MAC:         "02:11:22:33:44:55",
				IPAddr:      "2001:0db8:0010::0010",
				SRv6SID:     "fc00:0:1:d200::",
				SIDStructure: bgp.SIDStructure{
					LocatorBlockLen: 32,
					LocatorNodeLen:  16,
					FunctionLen:     16,
				},
				L3SRv6SID: "fc00:0:1:d460::",
				L3SIDStructure: bgp.SIDStructure{
					LocatorBlockLen: 32,
					LocatorNodeLen:  16,
					FunctionLen:     16,
				},
				L3EndpointBehavior: uint16(gobgppkt.END_DT46),
				RouterMAC:          "02:00:00:00:01:00",
				Color:              200,
				NextHop:            "2001:db8::1",
			},
			wantIP:       "2001:db8:10::10",
			wantRTs:      []string{"65000:100", "65000:200"},
			wantL3Beh:    uint16(gobgppkt.END_DT46),
			wantLabels:   2,
			wantRouterMC: "02:00:00:00:01:00",
			wantColor:    200,
		},
		{
			name: "IPv6 Dual-TLV default End.DT6 behavior",
			route: bgp.EVPNRoute{
				Type:        bgp.EVPNRouteTypeMACIP,
				RD:          "65000:100",
				RTs:         []string{"65000:100"},
				L3RTs:       []string{"65000:200"},
				EthernetTag: 0,
				MAC:         "02:11:22:33:44:56",
				IPAddr:      "2001:db8:20::20",
				SRv6SID:     "fd00:1:1:d2::",
				L3SRv6SID:   "fd00:1:1:d6::",
				NextHop:     "2001:db8::1",
			},
			wantIP:     "2001:db8:20::20",
			wantRTs:    []string{"65000:100", "65000:200"},
			wantL3Beh:  uint16(gobgppkt.END_DT6),
			wantLabels: 2,
		},
		{
			name: "MAC+IP without L3SRv6SID keeps single label and L2 TLV only",
			route: bgp.EVPNRoute{
				Type:        bgp.EVPNRouteTypeMACIP,
				RD:          "65000:100",
				RTs:         []string{"65000:100"},
				EthernetTag: 0,
				MAC:         "02:11:22:33:44:57",
				IPAddr:      "10.10.0.11",
				SRv6SID:     "fd00:1:1:d2::",
				NextHop:     "2001:db8::1",
			},
			wantIP:     "10.10.0.11",
			wantRTs:    []string{"65000:100"},
			wantL3Beh:  0,
			wantLabels: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, err := encodeEVPNMacPath(tc.route)
			if err != nil {
				t.Fatalf("encodeEVPNMacPath: %v", err)
			}

			// Verify wire serialization and deserialization of NLRI and every attribute.
			nlri := path.Nlri.(*gobgppkt.EVPNNLRI)
			macNLRI := nlri.RouteTypeData.(*gobgppkt.EVPNMacIPAdvertisementRoute)
			if len(macNLRI.Labels) != tc.wantLabels {
				t.Fatalf("NLRI labels len = %d, want %d", len(macNLRI.Labels), tc.wantLabels)
			}
			wireNLRI := wireEVPNNLRI(t, nlri)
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

			wirePath := *path
			wirePath.Nlri = wireNLRI
			got := decodeEVPNRoute(&wirePath)
			if got == nil {
				t.Fatal("decodeEVPNRoute returned nil")
			}
			if got.IPAddr != tc.wantIP {
				t.Errorf("IPAddr = %q, want %q", got.IPAddr, tc.wantIP)
			}
			if !slices.Equal(got.RTs, tc.wantRTs) {
				t.Errorf("RTs = %v, want %v", got.RTs, tc.wantRTs)
			}
			if got.SRv6SID != tc.route.SRv6SID {
				t.Errorf("SRv6SID = %q, want %q", got.SRv6SID, tc.route.SRv6SID)
			}
			if got.SIDStructure != tc.route.SIDStructure {
				t.Errorf("SIDStructure = %+v, want %+v", got.SIDStructure, tc.route.SIDStructure)
			}
			if got.L3SRv6SID != tc.route.L3SRv6SID {
				t.Errorf("L3SRv6SID = %q, want %q", got.L3SRv6SID, tc.route.L3SRv6SID)
			}
			if got.L3SIDStructure != tc.route.L3SIDStructure {
				t.Errorf("L3SIDStructure = %+v, want %+v", got.L3SIDStructure, tc.route.L3SIDStructure)
			}
			if got.L3EndpointBehavior != tc.wantL3Beh {
				t.Errorf("L3EndpointBehavior = %d, want %d", got.L3EndpointBehavior, tc.wantL3Beh)
			}
			if got.RouterMAC != tc.wantRouterMC {
				t.Errorf("RouterMAC = %q, want %q", got.RouterMAC, tc.wantRouterMC)
			}
			if got.Color != tc.wantColor {
				t.Errorf("Color = %d, want %d", got.Color, tc.wantColor)
			}
		})
	}
}

func TestDualTLVRT2_RejectsInvalidInputs(t *testing.T) {
	base := bgp.EVPNRoute{
		Type:      bgp.EVPNRouteTypeMACIP,
		RD:        "65000:100",
		RTs:       []string{"65000:100"},
		MAC:       "02:00:00:00:00:01",
		IPAddr:    "10.10.0.10",
		SRv6SID:   "fd00:1:1:d2::",
		L3SRv6SID: "fd00:1:1:d4::",
		NextHop:   "2001:db8::1",
	}
	cases := map[string]func(*bgp.EVPNRoute){
		"L3 SID without IPAddr":   func(r *bgp.EVPNRoute) { r.IPAddr = "" },
		"unspecified IPv4 IPAddr": func(r *bgp.EVPNRoute) { r.IPAddr = "0.0.0.0" },
		"unspecified IPv6 IPAddr": func(r *bgp.EVPNRoute) { r.IPAddr = "::" },
		"unspecified mapped IPv4": func(r *bgp.EVPNRoute) { r.IPAddr = "::ffff:0.0.0.0" },
		"malformed IPAddr":        func(r *bgp.EVPNRoute) { r.IPAddr = "not-an-ip" },
		"IPv4 L3SRv6SID":          func(r *bgp.EVPNRoute) { r.L3SRv6SID = "10.0.0.1" },
		"loopback L3SRv6SID":      func(r *bgp.EVPNRoute) { r.L3SRv6SID = "::1" },
		"link-local L3SRv6SID":    func(r *bgp.EVPNRoute) { r.L3SRv6SID = "fe80::1" },
		"multicast L3SRv6SID":     func(r *bgp.EVPNRoute) { r.L3SRv6SID = "ff02::1" },
		"multicast RouterMAC":     func(r *bgp.EVPNRoute) { r.RouterMAC = "01:00:5e:00:00:01" },
		"zero RouterMAC":          func(r *bgp.EVPNRoute) { r.RouterMAC = "00:00:00:00:00:00" },
		"bad RouterMAC":           func(r *bgp.EVPNRoute) { r.RouterMAC = "invalid" },
		"bad L3RT":                func(r *bgp.EVPNRoute) { r.L3RTs = []string{"bad-rt"} },
		"L3 SIDStructure exceeds 128b": func(r *bgp.EVPNRoute) {
			r.L3SIDStructure = bgp.SIDStructure{LocatorBlockLen: 64, LocatorNodeLen: 32, FunctionLen: 32, ArgumentLen: 8}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			r := base
			mut(&r)
			if _, err := encodeEVPNMacPath(r); err == nil {
				t.Errorf("%s: expected error, got nil", name)
			}
		})
	}
}

// TestDualTLVRT2_TwoSpeakerTCPAndSeparateWithdraw proves wire interoperability
// over a real TCP BGP session between two speakers, including simultaneous
// MAC-only, MAC+IPv4, and MAC+IPv6 routes for the SAME MAC and independent
// withdrawal of each without clobbering sibling path UUIDs.
func TestDualTLVRT2_TwoSpeakerTCPAndSeparateWithdraw(t *testing.T) {
	ctx := context.Background()
	const (
		asn = 65100
		mac = "02:aa:bb:cc:dd:01"
	)
	pe1Port, pe2Port, rrPort := freePort(t), freePort(t), freePort(t)

	pe1 := NewSession(zap.NewNop())
	if err := pe1.Start(ctx, bgp.GlobalConfig{LocalASN: asn, RouterID: "10.1.0.1", ListenPort: pe1Port}); err != nil {
		t.Fatalf("PE1 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe1.Stop(ctx) })
	if err := pe1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.3", PeerASN: asn, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE1 AddPeer: %v", err)
	}

	pe2 := NewSession(zap.NewNop())
	if err := pe2.Start(ctx, bgp.GlobalConfig{LocalASN: asn, RouterID: "10.1.0.2", ListenPort: pe2Port}); err != nil {
		t.Fatalf("PE2 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe2.Stop(ctx) })
	if err := pe2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.3", PeerASN: asn, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE2 AddPeer: %v", err)
	}

	rr := gobgpsrv.NewBgpServer()
	go rr.Serve()
	t.Cleanup(func() { rr.Stop() })
	if err := rr.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: asn, RouterId: "127.0.0.3", ListenPort: rrPort},
	}); err != nil {
		t.Fatalf("RR StartBgp: %v", err)
	}
	evpnFam := []*gobgpapi.AfiSafi{{Config: &gobgpapi.AfiSafiConfig{
		Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_L2VPN, Safi: gobgpapi.Family_SAFI_EVPN},
	}}}
	for _, peer := range []struct {
		addr string
		port uint32
	}{{"127.0.0.1", uint32(pe1Port)}, {"127.0.0.2", uint32(pe2Port)}} {
		if err := rr.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
			Conf: &gobgpapi.PeerConf{NeighborAddress: peer.addr, PeerAsn: asn},
			Transport: &gobgpapi.Transport{
				RemoteAddress: peer.addr, RemotePort: peer.port, LocalAddress: "127.0.0.3",
			},
			RouteReflector: &gobgpapi.RouteReflector{
				RouteReflectorClient:    true,
				RouteReflectorClusterId: "127.0.0.3",
			},
			Timers:   &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1}},
			AfiSafis: evpnFam,
		}}); err != nil {
			t.Fatalf("RR AddPeer(%s): %v", peer.addr, err)
		}
	}

	waitEstablished := func(s *Session) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			peers, err := s.Peers(ctx)
			if err == nil && len(peers) > 0 && peers[0].SessionState == "established" {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("timed out waiting for BGP session ESTABLISHED")
	}
	waitEstablished(pe1)
	waitEstablished(pe2)

	// Push MAC-only, MAC+IPv4 Dual-TLV, and MAC+IPv6 Dual-TLV on the SAME MAC!
	macOnly := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65100:100", RTs: []string{"65100:100"},
		MAC: mac, SRv6SID: "fd00:1:1:d2::", NextHop: "2001:db8::1",
	}
	macV4 := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65100:100",
		RTs: []string{"65100:100"}, L3RTs: []string{"65100:200"},
		MAC: "02:AA:BB:CC:DD:01", IPAddr: "10.10.0.10",
		SRv6SID:        "fd00:1:1:d2::",
		SIDStructure:   bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
		L3SRv6SID:      "fd00:1:1:d4::",
		L3SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
		RouterMAC:      "02:00:00:00:01:00", Color: 100, NextHop: "2001:db8::1",
	}
	macV6 := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65100:100",
		RTs: []string{"65100:100"}, L3RTs: []string{"65100:200"},
		MAC: mac, IPAddr: "2001:0db8:10::0010",
		SRv6SID:        "fd00:1:1:d2::",
		SIDStructure:   bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
		L3SRv6SID:      "fd00:1:1:d6::",
		L3SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
		RouterMAC:      "02:00:00:00:01:00", Color: 200, NextHop: "2001:db8::1",
	}
	for _, r := range []bgp.EVPNRoute{macOnly, macV4, macV6} {
		if err := pe1.PushEVPNMac(ctx, r); err != nil {
			t.Fatalf("PushEVPNMac(ip=%q): %v", r.IPAddr, err)
		}
	}

	collectPE2 := func() map[string]*bgp.EVPNRoute {
		got := make(map[string]*bgp.EVPNRoute)
		_ = pe2.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if ev.EVPN != nil && ev.EVPN.Type == bgp.EVPNRouteTypeMACIP {
				cp := *ev.EVPN
				got[cp.IPAddr] = &cp
			}
		})
		return got
	}
	waitRoutes := func(desc string, pred func(map[string]*bgp.EVPNRoute) bool) map[string]*bgp.EVPNRoute {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if got := collectPE2(); pred(got) {
				return got
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s; last=%+v", desc, collectPE2())
		return nil
	}

	got := waitRoutes("all 3 RT2 routes on PE2", func(m map[string]*bgp.EVPNRoute) bool {
		return m[""] != nil && m["10.10.0.10"] != nil && m["2001:db8:10::10"] != nil
	})
	v4 := got["10.10.0.10"]
	if v4.L3SRv6SID != "fd00:1:1:d4::" || v4.RouterMAC != "02:00:00:00:01:00" || v4.Color != 100 ||
		!slices.Equal(v4.RTs, []string{"65100:100", "65100:200"}) {
		t.Fatalf("PE2 MAC+IPv4 route mismatch: %+v", v4)
	}
	v6 := got["2001:db8:10::10"]
	if v6.L3SRv6SID != "fd00:1:1:d6::" || v6.RouterMAC != "02:00:00:00:01:00" || v6.Color != 200 ||
		!slices.Equal(v6.RTs, []string{"65100:100", "65100:200"}) {
		t.Fatalf("PE2 MAC+IPv6 route mismatch: %+v", v6)
	}

	// Withdraw ONLY MAC+IPv4 (using non-canonical uppercase MAC + IPv4-mapped IPv6).
	if err := pe1.WithdrawEVPNMac(ctx, bgp.EVPNMACKey{
		RD: "65100:100", MAC: "02:AA:BB:CC:DD:01", IPAddr: "::ffff:10.10.0.10",
	}); err != nil {
		t.Fatalf("WithdrawEVPNMac(IPv4): %v", err)
	}
	waitRoutes("MAC+IPv4 withdrawn while MAC-only and MAC+IPv6 survive", func(m map[string]*bgp.EVPNRoute) bool {
		return m["10.10.0.10"] == nil && m[""] != nil && m["2001:db8:10::10"] != nil
	})

	// Withdraw ONLY MAC+IPv6.
	if err := pe1.WithdrawEVPNMac(ctx, bgp.EVPNMACKey{
		RD: "65100:100", MAC: mac, IPAddr: "2001:db8:10::10",
	}); err != nil {
		t.Fatalf("WithdrawEVPNMac(IPv6): %v", err)
	}
	waitRoutes("MAC+IPv6 withdrawn while MAC-only survives", func(m map[string]*bgp.EVPNRoute) bool {
		return m["10.10.0.10"] == nil && m["2001:db8:10::10"] == nil && m[""] != nil
	})

	// Withdraw MAC-only.
	if err := pe1.WithdrawEVPNMac(ctx, bgp.EVPNMACKey{
		RD: "65100:100", MAC: mac,
	}); err != nil {
		t.Fatalf("WithdrawEVPNMac(MAC-only): %v", err)
	}
	waitRoutes("all RT2 withdrawn", func(m map[string]*bgp.EVPNRoute) bool {
		return len(m) == 0
	})
	_ = netip.Addr{}
}
