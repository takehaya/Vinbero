package gobgp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// localEVPNNLRIs lists the NLRIs of the EVPN paths srv originated itself.
func localEVPNNLRIs(t *testing.T, srv *gobgpsrv.BgpServer) map[string]struct{} {
	t.Helper()
	out := make(map[string]struct{})
	err := srv.ListPath(apiutil.ListPathRequest{
		TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL,
		Family:    gobgppkt.RF_EVPN,
	}, func(nlri gobgppkt.NLRI, paths []*apiutil.Path) {
		for _, p := range paths {
			if !p.PeerAddress.IsValid() {
				out[nlri.String()] = struct{}{}
			}
		}
	})
	if err != nil {
		t.Fatalf("ListPath: %v", err)
	}
	return out
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// peerWithRemoteEVPN starts s and a plain gobgp speaker that peers with it
// over loopback in the EVPN family, and returns the remote speaker.
func peerWithRemoteEVPN(t *testing.T, s *Session) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	mobilityRemotePort, mobilityLocalPort := freePort(t), freePort(t)
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: mobilityLocalPort}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop(ctx) })
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65001, HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	remote := gobgpsrv.NewBgpServer()
	go remote.Serve()
	t.Cleanup(remote.Stop)
	if err := remote.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65001, RouterId: "10.0.0.1", ListenPort: mobilityRemotePort},
	}); err != nil {
		t.Fatalf("remote StartBgp: %v", err)
	}
	if err := remote.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &gobgpapi.Transport{
			RemoteAddress: "127.0.0.1", RemotePort: uint32(mobilityLocalPort), LocalAddress: "127.0.0.1",
		},
		AfiSafis: []*gobgpapi.AfiSafi{{Config: &gobgpapi.AfiSafiConfig{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_L2VPN, Safi: gobgpapi.Family_SAFI_EVPN},
		}}},
	}}); err != nil {
		t.Fatalf("remote AddPeer: %v", err)
	}
	waitUntil(t, "the EVPN session to come up", func() bool {
		peers, err := s.Peers(ctx)
		return err == nil && len(peers) == 1 && peers[0].SessionState == "established"
	})
	return remote
}

// TestWithdrawEVPNMacAfterGoBGPWithdrewIt covers an RT2 gobgp withdraws
// itself: a remote PE advertises the MAC with another ESI and a higher MAC
// Mobility sequence number (RFC 7432 section 15), and gobgp withdraws the
// local RT2 for it. The session's withdraw of that RT2 must succeed and
// forget it, so the MAC can be advertised again later.
func TestWithdrawEVPNMacAfterGoBGPWithdrewIt(t *testing.T) {
	s := newTestSession(t)
	remote := peerWithRemoteEVPN(t, s)
	srv := s.bgpServer()
	ctx := context.Background()

	local := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
		MAC: "02:00:00:00:00:10", SRv6SID: "fd00:2::10", NextHop: "2001:db8::2",
	}
	key := bgp.EVPNMACKey{RD: local.RD, MAC: local.MAC}
	exporter := s.AsEVPNProducer(ProducerExport)
	if err := exporter.PushEVPNMac(ctx, local); err != nil {
		t.Fatalf("PushEVPNMac: %v", err)
	}
	ourNLRI := "[type:macadv][rd:65000:100][etag:0][mac:02:00:00:00:00:10]"
	if _, ok := localEVPNNLRIs(t, srv)[ourNLRI]; !ok {
		t.Fatalf("local RT2 %s not in the RIB", ourNLRI)
	}

	// The remote PE took the MAC over behind a multi-homed segment.
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 200)
	nlri := gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT, &gobgppkt.EVPNMacIPAdvertisementRoute{
		RD:               rd,
		ESI:              gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: []byte{0, 0, 0, 0, 0, 0, 0, 0, 7}},
		MacAddressLength: 48,
		MacAddress:       net.HardwareAddr{0x02, 0, 0, 0, 0, 0x10},
		Labels:           []uint32{0},
	})
	ecs := gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{
		gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, true),
		gobgppkt.NewMacMobilityExtended(5, false),
	})
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_EVPN,
		[]gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: gobgppkt.RF_EVPN, Nlri: nlri,
		Attrs: []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0), ecs, mpReach},
	}}}); err != nil {
		t.Fatalf("remote AddPath: %v", err)
	}
	waitUntil(t, "gobgp to withdraw the local RT2 for the remote one", func() bool {
		_, ok := localEVPNNLRIs(t, srv)[ourNLRI]
		return !ok
	})

	// The exporter still owns the key, though GoBGP removed its path.
	err = s.AsEVPNProducer(ProducerOperator).WithdrawEVPNMac(ctx, key)
	if !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) || !strings.Contains(err.Error(), ProducerExport) ||
		!strings.Contains(err.Error(), ProducerOperator+" cannot withdraw") || strings.Contains(err.Error(), "advertis") {
		t.Fatalf("operator withdraw after MAC mobility = %v, want only the ownership conflict", err)
	}
	if err := exporter.WithdrawEVPNMac(ctx, key); err != nil {
		t.Fatalf("WithdrawEVPNMac of an RT2 gobgp withdrew: %v", err)
	}
	rk, _ := s.canonicalRouteKey(evpnAdvKey(key.RD, 0, key.MAC, ""))
	s.advMu.Lock()
	_, tracked := s.advertised[rk]
	s.advMu.Unlock()
	if tracked {
		t.Fatal("the session still tracks the RT2 after its withdraw succeeded")
	}

	// The host is back and took the MAC over again: the RT2 goes out with a
	// higher sequence number, and a withdraw removes it.
	local.MobilitySeq = 6
	if err := s.PushEVPNMac(ctx, local); err != nil {
		t.Fatalf("PushEVPNMac again: %v", err)
	}
	if _, ok := localEVPNNLRIs(t, srv)[ourNLRI]; !ok {
		t.Fatal("RT2 advertised again is not in the RIB")
	}
	if err := s.WithdrawEVPNMac(ctx, key); err != nil {
		t.Fatalf("WithdrawEVPNMac: %v", err)
	}
	if _, ok := localEVPNNLRIs(t, srv)[ourNLRI]; ok {
		t.Fatal("RT2 still in the RIB after its withdraw")
	}
}

// TestEVPNRT3AndRT4ReplacedOnNewNextHop covers an RT3 and an RT4 pushed
// again under the same key with another next hop, which is the originating
// router of their NLRI: the new route replaces the old one, and the
// withdraw leaves neither in the RIB.
func TestEVPNRT3AndRT4ReplacedOnNewNextHop(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	srv := s.bgpServer()
	ctx := context.Background()
	esi := [10]byte{0x03, 0x02, 0, 0, 0, 0, 0x01, 0, 0, 0x01}

	imet := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:100", RTs: []string{"65000:100"},
		SRv6SID: "fd00:2::20", NextHop: "2001:db8::1",
	}
	es := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:100", ESI: esi,
		ESImportRT: "02:00:00:00:01:00", NextHop: "2001:db8::1",
	}
	for _, nh := range []string{"2001:db8::1", "2001:db8::2"} {
		imet.NextHop, es.NextHop = nh, nh
		if err := s.PushEVPNInclusiveMulticast(ctx, imet); err != nil {
			t.Fatalf("PushEVPNInclusiveMulticast(%s): %v", nh, err)
		}
		if err := s.PushEVPNEthernetSegment(ctx, es); err != nil {
			t.Fatalf("PushEVPNEthernetSegment(%s): %v", nh, err)
		}
	}
	got := localEVPNNLRIs(t, srv)
	if len(got) != 2 {
		t.Fatalf("local EVPN paths after the second push = %v, want only the RT3 and RT4 from 2001:db8::2", got)
	}
	for nlri := range got {
		if !strings.Contains(nlri, "[ip:2001:db8::2]") {
			t.Fatalf("local EVPN path %s is not from the new next hop", nlri)
		}
	}
	if err := s.WithdrawEVPNInclusiveMulticast(ctx, bgp.EVPNMcastKey{RD: imet.RD}); err != nil {
		t.Fatalf("WithdrawEVPNInclusiveMulticast: %v", err)
	}
	if err := s.WithdrawEVPNEthernetSegment(ctx, bgp.EVPNESKey{RD: es.RD, ESI: esi}); err != nil {
		t.Fatalf("WithdrawEVPNEthernetSegment: %v", err)
	}
	if got := localEVPNNLRIs(t, srv); len(got) != 0 {
		t.Fatalf("local EVPN paths after the withdraws = %v, want none", got)
	}
}

// TestEVPNProducersKeepTheirRoutes covers the EVPN exporter and the
// operator's RPCs, which advertise RT1 to RT4 through views of one session
// under their own producer names: neither can replace or withdraw a route
// the other advertises, and each withdraws its own.
func TestEVPNProducersKeepTheirRoutes(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	srv := s.bgpServer()
	ctx := context.Background()
	exporter := s.AsEVPNProducer(ProducerExport)
	operator := s.AsEVPNProducer(ProducerOperator)
	esi := [10]byte{0x03, 0x02, 0, 0, 0, 0, 0x01, 0, 0, 0x01}

	mac := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
		MAC: "02:00:00:00:00:10", SRv6SID: "fd00:2::10", NextHop: "2001:db8::2",
	}
	imet := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:100", RTs: []string{"65000:100"},
		SRv6SID: "fd00:2::20", NextHop: "2001:db8::2",
	}
	es := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:100", ESI: esi,
		ESImportRT: "02:00:00:00:01:00", NextHop: "2001:db8::2",
	}
	ad := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:100", RTs: []string{"65000:100"},
		ESI: esi, EthernetTag: bgp.EVPNMaxEthernetTag, NextHop: "2001:db8::2",
	}
	push := []func(bgp.EVPNController) error{
		func(c bgp.EVPNController) error { return c.PushEVPNMac(ctx, mac) },
		func(c bgp.EVPNController) error { return c.PushEVPNInclusiveMulticast(ctx, imet) },
		func(c bgp.EVPNController) error { return c.PushEVPNEthernetSegment(ctx, es) },
		func(c bgp.EVPNController) error { return c.PushEVPNEthernetAD(ctx, ad) },
	}
	withdraw := []func(bgp.EVPNController) error{
		func(c bgp.EVPNController) error {
			return c.WithdrawEVPNMac(ctx, bgp.EVPNMACKey{RD: mac.RD, MAC: mac.MAC})
		},
		func(c bgp.EVPNController) error {
			return c.WithdrawEVPNInclusiveMulticast(ctx, bgp.EVPNMcastKey{RD: imet.RD})
		},
		func(c bgp.EVPNController) error {
			return c.WithdrawEVPNEthernetSegment(ctx, bgp.EVPNESKey{RD: es.RD, ESI: esi})
		},
		func(c bgp.EVPNController) error {
			return c.WithdrawEVPNEthernetAD(ctx, bgp.EVPNADKey{RD: ad.RD, ESI: esi, EthernetTag: ad.EthernetTag})
		},
	}
	for i := range push {
		if err := push[i](exporter); err != nil {
			t.Fatalf("exporter push %d: %v", i, err)
		}
	}
	for i := range push {
		if err := push[i](operator); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
			t.Fatalf("operator push %d over the exporter's route = %v, want ErrAdvertisedByAnotherProducer", i, err)
		}
		if err := withdraw[i](operator); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
			t.Fatalf("operator withdraw %d of the exporter's route = %v, want ErrAdvertisedByAnotherProducer", i, err)
		}
	}
	if got := localEVPNNLRIs(t, srv); len(got) != 4 {
		t.Fatalf("local EVPN paths after the operator's withdraws = %v, want the exporter's four", got)
	}
	for i := range withdraw {
		if err := withdraw[i](exporter); err != nil {
			t.Fatalf("exporter withdraw %d: %v", i, err)
		}
	}
	if got := localEVPNNLRIs(t, srv); len(got) != 0 {
		t.Fatalf("local EVPN paths after the exporter's withdraws = %v, want none", got)
	}

	// The other way round: the operator's routes are the operator's.
	for i := range push {
		if err := push[i](operator); err != nil {
			t.Fatalf("operator push %d: %v", i, err)
		}
		if err := push[i](exporter); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
			t.Fatalf("exporter push %d over the operator's route = %v, want ErrAdvertisedByAnotherProducer", i, err)
		}
		if err := withdraw[i](exporter); err != nil {
			t.Fatalf("exporter withdraw %d: %v", i, err)
		}
	}
	if got := localEVPNNLRIs(t, srv); len(got) != 4 {
		t.Fatalf("local EVPN paths after the exporter's withdraws = %v, want the operator's four", got)
	}
}
