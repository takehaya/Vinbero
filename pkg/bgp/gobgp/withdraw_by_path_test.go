package gobgp

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// withdrawNeighbor is a plain gobgp speaker at 127.0.0.2 peered over iBGP
// with a session listening on 127.0.0.1:port, for the families given.
func withdrawNeighbor(t *testing.T, port uint32, families []*gobgpapi.Family) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	nb := gobgpsrv.NewBgpServer()
	go nb.Serve()
	t.Cleanup(func() { nb.Stop() })
	if err := nb.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65000, RouterId: "10.255.0.62", ListenPort: -1},
	}); err != nil {
		t.Fatalf("neighbor StartBgp: %v", err)
	}
	afiSafis := make([]*gobgpapi.AfiSafi, 0, len(families))
	for _, f := range families {
		afiSafis = append(afiSafis, &gobgpapi.AfiSafi{Config: &gobgpapi.AfiSafiConfig{Family: f}})
	}
	if err := nb.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf:      &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65000},
		Transport: &gobgpapi.Transport{RemoteAddress: "127.0.0.1", RemotePort: port, LocalAddress: "127.0.0.2"},
		Timers:    &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1}},
		AfiSafis:  afiSafis,
	}}); err != nil {
		t.Fatalf("neighbor AddPeer: %v", err)
	}
	return nb
}

// startWithdrawSpeaker starts a session on 127.0.0.1:port with the neighbor
// at 127.0.0.2 configured for families, and waits for it to be established.
func startWithdrawSpeaker(t *testing.T, port int32, families []bgp.Family) *Session {
	t.Helper()
	ctx := context.Background()
	s := NewSession(zap.NewNop())
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.61", ListenPort: port}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop(ctx) })
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.2", PeerASN: 65000, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: families,
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	return s
}

func waitEstablishedWithNeighbor(t *testing.T, s *Session) {
	t.Helper()
	waitUntil(t, "the session to the neighbor", func() bool {
		peers, err := s.Peers(context.Background())
		return err == nil && len(peers) == 1 && peers[0].SessionState == "established"
	})
}

// globalPathCount counts the paths of family f in the global RIB of srv.
func globalPathCount(t *testing.T, srv *gobgpsrv.BgpServer, f gobgppkt.Family) int {
	t.Helper()
	n := 0
	if err := srv.ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: f},
		func(_ gobgppkt.NLRI, paths []*apiutil.Path) { n += len(paths) }); err != nil {
		t.Fatalf("ListPath %s: %v", f, err)
	}
	return n
}

// Every family the session advertises is withdrawn by its NLRI: the
// withdrawal reaches a neighbor, which no longer holds the route, and the
// session no longer tracks it.
func TestWithdrawRemovesTheRouteAtANeighborInEveryFamily(t *testing.T) {
	port := freePort(t)
	opaque := bgp.Family("test_opaque_withdraw_neighbor")
	spec := opaqueTestSpec(opaque)
	registerOpaqueTestFamily(t, spec)
	opaqueRF := gobgppkt.NewFamily(spec.AFI, spec.SAFI)

	type family struct {
		vinbero bgp.Family
		rf      gobgppkt.Family
		api     *gobgpapi.Family
		routes  int
	}
	families := []family{
		{bgp.FamilyVPNv4, gobgppkt.RF_IPv4_VPN, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}, 1},
		{bgp.FamilyVPNv6, gobgppkt.RF_IPv6_VPN, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_MPLS_VPN}, 1},
		{bgp.FamilyIPv6Unicast, gobgppkt.RF_IPv6_UC, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_UNICAST}, 1},
		{bgp.FamilyEVPN, gobgppkt.RF_EVPN, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_L2VPN, Safi: gobgpapi.Family_SAFI_EVPN}, 5},
		{bgp.FamilyMUPIPv4, gobgppkt.RF_MUP_IPv4, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MUP}, 4},
		{bgp.FamilyMUPIPv6, gobgppkt.RF_MUP_IPv6, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_MUP}, 1},
		{bgp.FamilySRPolicyIPv6, gobgppkt.RF_SR_POLICY_IPv6, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_SR_POLICY}, 1},
		{opaque, opaqueRF, &gobgpapi.Family{Afi: gobgpapi.Family_Afi(spec.AFI), Safi: gobgpapi.Family_Safi(spec.SAFI)}, 1},
	}
	vfams := make([]bgp.Family, 0, len(families))
	apis := make([]*gobgpapi.Family, 0, len(families))
	for _, f := range families {
		vfams = append(vfams, f.vinbero)
		apis = append(apis, f.api)
	}
	s := startWithdrawSpeaker(t, port, vfams)
	nb := withdrawNeighbor(t, uint32(port), apis)
	waitEstablishedWithNeighbor(t, s)
	ctx := context.Background()

	esi := [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	vpn4 := bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100", RTs: []string{"65000:100"}, SRv6SID: "fd00:1:1:a::", NextHop: "2001:db8::1"}
	vpn6 := bgp.VPNRoute{Family: bgp.FamilyVPNv6, Prefix: "2001:db8:10::/48", RD: "65000:100", RTs: []string{"65000:100"}, SRv6SID: "fd00:1:1:b::", NextHop: "2001:db8::1"}
	uni := bgp.UnicastRoute{Prefix: "2001:db8:dead::/64", NextHop: "2001:db8::1"}
	rt1 := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:100", RTs: []string{"65000:100"}, ESI: esi, SRv6SID: "fd00:2:2:d2::", NextHop: "2001:db8::1"}
	rt2 := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"}, MAC: "02:00:00:00:00:01", SRv6SID: "fd00:2:2:d2::", NextHop: "2001:db8::1"}
	rt3 := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:100", RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:24::", NextHop: "2001:db8::1"}
	rt4 := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:1", ESI: esi, ESImportRT: "aa:bb:cc:dd:ee:ff", NextHop: "2001:db8::1"}
	rt5 := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:100", RTs: []string{"65000:100"}, Prefix: "10.50.0.0/24", L3SRv6SID: "fd00:1:1:10::", NextHop: "2001:db8::1"}
	isd := bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, RD: "65000:100", Prefix: "192.0.2.0/24", SRv6SID: "fd00:2:2:b00::", NextHop: "2001:db8::1"}
	dsd := bgp.MUPRoute{Type: bgp.MUPRouteTypeDSD, RD: "65000:100", Address: "192.0.2.1", SRv6SID: "fd00:3:3:c::", NextHop: "2001:db8::1"}
	t1st := bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32", TEID: 0x12345678, TEIDLen: 32, QFI: 9, Endpoint: "203.0.113.5", SRv6SID: "fd00:2:2:b::", NextHop: "2001:db8::1"}
	t2st := bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", Endpoint: "192.0.2.1", TEID: 0xAB000000, TEIDLen: 8, SRv6SID: "fd00:6:6:c::", NextHop: "2001:db8::1"}
	t1st6 := bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "2001:db8:a::1/128", TEID: 0x12345678, TEIDLen: 32, QFI: 5, Endpoint: "2001:db8:b::1", SRv6SID: "fd00:6:6:b::", NextHop: "2001:db8::1"}
	pol := advSRPolicy(100, 1, 200, "2001:db8::2", "2001:db8::1", "fd00:200:0:1::")
	nlri := opaqueTestNLRI(t)
	opq := bgp.OpaqueRoute{Family: opaque, NLRI: nlri, RD: "65000:100", NextHop: "2001:db8::1"}

	for name, push := range map[string]func() error{
		"VPNv4":         func() error { return s.Advertise(ctx, vpn4) },
		"VPNv6":         func() error { return s.Advertise(ctx, vpn6) },
		"IPv6 unicast":  func() error { return s.AdvertiseUnicast(ctx, uni) },
		"RT1":           func() error { return s.PushEVPNEthernetAD(ctx, rt1) },
		"RT2":           func() error { return s.PushEVPNMac(ctx, rt2) },
		"RT3":           func() error { return s.PushEVPNInclusiveMulticast(ctx, rt3) },
		"RT4":           func() error { return s.PushEVPNEthernetSegment(ctx, rt4) },
		"RT5":           func() error { return s.PushEVPNIPPrefix(ctx, rt5) },
		"MUP ISD":       func() error { return s.PushMUPISD(ctx, isd) },
		"MUP DSD":       func() error { return s.PushMUPDSD(ctx, dsd) },
		"MUP T1ST":      func() error { return s.PushMUPT1ST(ctx, t1st) },
		"MUP T2ST":      func() error { return s.PushMUPT2ST(ctx, t2st) },
		"MUP T1ST IPv6": func() error { return s.PushMUPT1ST(ctx, t1st6) },
		"SR Policy":     func() error { return s.PushPolicy(ctx, pol) },
		"opaque":        func() error { return s.AdvertiseOpaque(ctx, opq) },
	} {
		if err := push(); err != nil {
			t.Fatalf("advertise %s: %v", name, err)
		}
	}
	for _, f := range families {
		waitUntil(t, "the neighbor to hold the "+string(f.vinbero)+" routes", func() bool {
			return globalPathCount(t, nb, f.rf) == f.routes
		})
	}

	for name, withdraw := range map[string]func() error{
		"VPNv4":        func() error { return s.Withdraw(ctx, vpn4.Key()) },
		"VPNv6":        func() error { return s.Withdraw(ctx, vpn6.Key()) },
		"IPv6 unicast": func() error { return s.Withdraw(ctx, bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: uni.Prefix}) },
		"RT1": func() error {
			return s.WithdrawEVPNEthernetAD(ctx, bgp.EVPNADKey{RD: rt1.RD, ESI: rt1.ESI, EthernetTag: rt1.EthernetTag})
		},
		"RT2": func() error { return s.WithdrawEVPNMac(ctx, bgp.EVPNMACKey{RD: rt2.RD, MAC: rt2.MAC}) },
		"RT3": func() error { return s.WithdrawEVPNInclusiveMulticast(ctx, bgp.EVPNMcastKey{RD: rt3.RD}) },
		"RT4": func() error { return s.WithdrawEVPNEthernetSegment(ctx, bgp.EVPNESKey{RD: rt4.RD, ESI: rt4.ESI}) },
		"RT5": func() error {
			return s.WithdrawEVPNIPPrefix(ctx, bgp.EVPNIPPrefixKey{RD: rt5.RD, Prefix: rt5.Prefix})
		},
		"MUP ISD": func() error { return s.WithdrawMUPISD(ctx, bgp.MUPISDKey{RD: isd.RD, Prefix: isd.Prefix}) },
		"MUP DSD": func() error { return s.WithdrawMUPDSD(ctx, bgp.MUPDSDKey{RD: dsd.RD, Address: dsd.Address}) },
		"MUP T1ST": func() error {
			return s.WithdrawMUPT1ST(ctx, bgp.MUPT1STKey{RD: t1st.RD, Prefix: t1st.Prefix, TEID: t1st.TEID})
		},
		"MUP T2ST": func() error {
			return s.WithdrawMUPT2ST(ctx, bgp.MUPT2STKey{RD: t2st.RD, Endpoint: t2st.Endpoint, TEID: t2st.TEID, TEIDLen: t2st.TEIDLen})
		},
		"MUP T1ST IPv6": func() error {
			return s.WithdrawMUPT1ST(ctx, bgp.MUPT1STKey{RD: t1st6.RD, Prefix: t1st6.Prefix, TEID: t1st6.TEID})
		},
		"SR Policy": func() error {
			return s.WithdrawPolicy(ctx, bgp.SRPolicyKey{Color: 100, Endpoint: netip.MustParseAddr("2001:db8::2"), Distinguisher: 1})
		},
		"opaque": func() error {
			return s.Withdraw(ctx, bgp.RouteKey{Family: opaque, RD: "65000:100", OpaqueKey: hex.EncodeToString(nlri[:8])})
		},
	} {
		if err := withdraw(); err != nil {
			t.Fatalf("withdraw %s: %v", name, err)
		}
	}
	for _, f := range families {
		waitUntil(t, "the neighbor to drop the "+string(f.vinbero)+" routes", func() bool {
			return globalPathCount(t, nb, f.rf) == 0
		})
		if n := globalPathCount(t, s.bgpServer(), f.rf); n != 0 {
			t.Errorf("the session still holds %d %s paths", n, f.vinbero)
		}
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	if len(s.advertised) != 0 || len(s.producers) != 0 || len(s.withdrawals) != 0 || len(s.paths) != 0 {
		t.Errorf("still tracked after every withdrawal: %d records, %d claims, %d withdrawals, %d paths", len(s.advertised), len(s.producers), len(s.withdrawals), len(s.paths))
	}
}

// gobgp keys a MUP Type 1 ST route by RD and prefix, and the session tracks
// it by its TEID too. When the UE behind a prefix moves to another TEID, the
// second advertisement replaces the first path; withdrawing the first TEID
// afterwards must not remove the route of the second.
func TestWithdrawMUPT1STOfAReplacedTEIDKeepsTheRoute(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	ctx := context.Background()
	first := bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32", TEID: 100, TEIDLen: 32, QFI: 9,
		Endpoint: "203.0.113.5", SRv6SID: "fd00:2:2:b::", NextHop: "2001:db8::1"}
	second := first
	second.TEID = 200
	second.Endpoint = "203.0.113.6"
	for _, r := range []bgp.MUPRoute{first, second} {
		if err := s.PushMUPT1ST(ctx, r); err != nil {
			t.Fatalf("PushMUPT1ST TEID %d: %v", r.TEID, err)
		}
	}
	if n := localPathCount(t, s, bgp.FamilyMUPIPv4); n != 1 {
		t.Fatalf("%d MUP paths, want the second TEID's only", n)
	}
	if err := s.WithdrawMUPT1ST(ctx, bgp.MUPT1STKey{RD: first.RD, Prefix: first.Prefix, TEID: first.TEID}); err != nil {
		t.Fatalf("withdraw the replaced TEID: %v", err)
	}
	if n := localPathCount(t, s, bgp.FamilyMUPIPv4); n != 1 {
		t.Fatalf("withdrawing the replaced TEID left %d MUP paths, want 1", n)
	}
	if err := s.WithdrawMUPT1ST(ctx, bgp.MUPT1STKey{RD: second.RD, Prefix: second.Prefix, TEID: second.TEID}); err != nil {
		t.Fatalf("withdraw the current TEID: %v", err)
	}
	if n := localPathCount(t, s, bgp.FamilyMUPIPv4); n != 0 {
		t.Fatalf("%d MUP paths after both withdrawals, want none", n)
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	if len(s.advertised) != 0 || len(s.producers) != 0 || len(s.withdrawals) != 0 || len(s.paths) != 0 {
		t.Errorf("still tracked: %d records, %d claims, %d withdrawals, %d paths", len(s.advertised), len(s.producers), len(s.withdrawals), len(s.paths))
	}
}

// A producer cannot take over another producer's path under a key of its
// own either.
func TestAdvertiseRefusesAnotherProducersPathUnderAnotherKey(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	srv := s.bgpServer()
	r := bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32", TEID: 100, TEIDLen: 32, QFI: 9,
		Endpoint: "203.0.113.5", SRv6SID: "fd00:2:2:b::", NextHop: "2001:db8::1"}
	push := func(r bgp.MUPRoute, producer string) error {
		path, err := encodeMUPT1STPath(r)
		if err != nil {
			t.Fatal(err)
		}
		return s.addAndTrackAs(srv, path, mupT1STAdvKey(r.RD, r.Prefix, r.TEID), producer)
	}
	if err := push(r, "first"); err != nil {
		t.Fatalf("first producer: %v", err)
	}
	r.TEID = 200
	if err := push(r, "second"); err == nil {
		t.Fatal("a second producer took over the path under another key")
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	if len(s.advertised) != 1 || len(s.producers) != 1 || s.producers[mupT1STAdvKey("65000:100", "10.0.0.1/32", 100)] != "first" {
		t.Errorf("the refused advertisement changed the ledger: %v", s.producers)
	}
}

// The EVPN views withdraw several RT2s or RT5s of their producer in one
// call, leave another producer's alone, and report a key they cannot read.
func TestEVPNProducerWithdrawsMACsAndPrefixesInOneCall(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	ctx := context.Background()
	exp := s.AsEVPNProducer(ProducerExport)
	op := s.AsEVPNProducer(ProducerOperator)
	mac := func(i int) bgp.EVPNRoute {
		return bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
			MAC: fmt.Sprintf("02:00:00:00:00:%02x", i), SRv6SID: "fd00:2:2:d2::", NextHop: "2001:db8::1"}
	}
	for i := 1; i <= 3; i++ {
		if err := exp.PushEVPNMac(ctx, mac(i)); err != nil {
			t.Fatalf("PushEVPNMac %d: %v", i, err)
		}
	}
	if err := op.PushEVPNMac(ctx, mac(4)); err != nil {
		t.Fatalf("operator PushEVPNMac: %v", err)
	}
	for _, p := range []string{"10.50.0.0/24", "10.51.0.0/24"} {
		r := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:100", RTs: []string{"65000:100"},
			Prefix: p, L3SRv6SID: "fd00:1:1:10::", NextHop: "2001:db8::1"}
		if err := exp.PushEVPNIPPrefix(ctx, r); err != nil {
			t.Fatalf("PushEVPNIPPrefix %s: %v", p, err)
		}
	}

	macs := make([]bgp.EVPNMACKey, 0, 4)
	for i := 1; i <= 4; i++ {
		macs = append(macs, bgp.EVPNMACKey{RD: "65000:100", MAC: mac(i).MAC})
	}
	for i, err := range exp.(bgp.EVPNMACBatchWithdrawer).WithdrawEVPNMacs(ctx, macs) {
		if err != nil {
			t.Errorf("WithdrawEVPNMacs %s: %v", macs[i].MAC, err)
		}
	}
	prefixes := []bgp.EVPNIPPrefixKey{
		{RD: "65000:100", Prefix: "10.50.0.0/24"},
		{RD: "65000:100", Prefix: "not-a-prefix"},
		{RD: "65000:100", Prefix: "10.51.0.0/24"},
	}
	errs := exp.(bgp.EVPNIPPrefixBatchWithdrawer).WithdrawEVPNIPPrefixes(ctx, prefixes)
	if len(errs) != 3 || errs[0] != nil || errs[1] == nil || errs[2] != nil {
		t.Errorf("WithdrawEVPNIPPrefixes errors %v, want only the unreadable key's", errs)
	}

	if n := localPathCount(t, s, bgp.FamilyEVPN); n != 1 {
		t.Errorf("%d EVPN paths left, want the operator's RT2 only", n)
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	if len(s.advertised) != 1 || len(s.withdrawals) != 1 || len(s.paths) != 1 {
		t.Errorf("tracked %d records, %d withdrawals, %d paths; want the operator's one", len(s.advertised), len(s.withdrawals), len(s.paths))
	}
}
