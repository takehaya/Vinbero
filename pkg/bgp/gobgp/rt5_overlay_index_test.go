package gobgp_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

const (
	rt5OverlayPE1ListenPort = 10221 // remote PE (RT5 source, plain gobgp)
	rt5OverlayPE2ListenPort = 10222 // Vinbero PE
)

const rt5ESIAndGWWarning = "EVPN RT5 carries both a non-zero ESI and a GW IP address; treating it as a withdraw (RFC 9136 Sec. 3.2)"

// A peer replaces a GW-IP RT5 with one of the same NLRI that names both an
// ESI and a GW IP Address. RFC 9136 Sec. 3.2 says to treat that as a
// withdraw: the subscriber gets a withdraw of the prefix, the session logs
// one warning, and the rib snapshot leaves the route out.
func TestSubscribe_RT5WithESIAndGWIsAWithdraw(t *testing.T) {
	ctx := context.Background()
	core, logs := observer.New(zapcore.WarnLevel)
	pe2 := gobgp.NewSession(zap.New(core))
	if err := pe2.Start(ctx, bgp.GlobalConfig{
		LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: rt5OverlayPE2ListenPort,
	}); err != nil {
		t.Fatalf("PE2 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe2.Stop(ctx) })
	if err := pe2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65001, HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE2 AddPeer: %v", err)
	}
	var mu sync.Mutex
	var events []bgp.RouteEvent
	cancel, err := pe2.Subscribe(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if ev.EVPN == nil || ev.EVPN.Prefix != "10.30.0.0/24" {
			return
		}
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	t.Cleanup(cancel)

	pe1 := gobgpsrv.NewBgpServer()
	go pe1.Serve()
	t.Cleanup(func() { pe1.Stop() })
	if err := pe1.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65001, RouterId: "10.0.0.1", ListenPort: rt5OverlayPE1ListenPort},
	}); err != nil {
		t.Fatalf("PE1 StartBgp: %v", err)
	}
	if err := pe1.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &gobgpapi.Transport{
			RemoteAddress: "127.0.0.1", RemotePort: rt5OverlayPE2ListenPort, LocalAddress: "127.0.0.1",
		},
		AfiSafis: []*gobgpapi.AfiSafi{{Config: &gobgpapi.AfiSafiConfig{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_L2VPN, Safi: gobgpapi.Family_SAFI_EVPN},
		}}},
	}}); err != nil {
		t.Fatalf("PE1 AddPeer: %v", err)
	}
	waitSessionEstablished(t, pe2, pe1)

	addRT5 := func(esi gobgppkt.EthernetSegmentIdentifier) {
		t.Helper()
		nlri, err := gobgppkt.NewEVPNIPPrefixRoute(gobgppkt.NewRouteDistinguisherTwoOctetAS(65001, 1),
			esi, 0, 24, netip.MustParseAddr("10.30.0.0"), netip.MustParseAddr("192.0.2.9"), 0)
		if err != nil {
			t.Fatalf("NewEVPNIPPrefixRoute: %v", err)
		}
		rt := gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65001, 1, true)
		mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(
			gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr("2001:db8::1"))
		if err != nil {
			t.Fatalf("build MP_REACH_NLRI: %v", err)
		}
		if _, err := pe1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
			Family: gobgppkt.RF_EVPN, Nlri: nlri,
			Attrs: []gobgppkt.PathAttributeInterface{
				gobgppkt.NewPathAttributeOrigin(0),
				gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
				mpReach,
			},
		}}}); err != nil {
			t.Fatalf("PE1 AddPath: %v", err)
		}
	}
	nthEvent := func(n int) bgp.RouteEvent {
		t.Helper()
		var ev bgp.RouteEvent
		waitFor(t, "RT5 event", 30*time.Second, func() bool {
			mu.Lock()
			defer mu.Unlock()
			if len(events) < n {
				return false
			}
			ev = events[n-1]
			return true
		})
		return ev
	}

	addRT5(gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: make([]byte, 9)})
	first := nthEvent(1)
	if first.IsWithdraw || first.EVPN.GWIPAddr != "192.0.2.9" {
		t.Fatalf("GW-IP RT5: withdraw=%v gw=%q, want an advertise through 192.0.2.9", first.IsWithdraw, first.EVPN.GWIPAddr)
	}

	addRT5(gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}})
	ev := nthEvent(2)
	if !ev.IsWithdraw {
		t.Fatalf("RT5 with ESI and GW IP: got an advertise %+v, want a withdraw", ev.EVPN)
	}
	if ev.EVPN.RD != "65001:1" || ev.EVPN.EthernetTag != 0 || ev.Source.Peer != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("withdraw names RD %q tag %d peer %s, want 65001:1, 0, 127.0.0.1", ev.EVPN.RD, ev.EVPN.EthernetTag, ev.Source.Peer)
	}
	// The demux takes the path back by this key.
	if ev.BGPPath == nil || first.BGPPath == nil || len(ev.BGPPath.RouteKey) == 0 ||
		string(ev.BGPPath.RouteKey) != string(first.BGPPath.RouteKey) {
		t.Errorf("withdraw route key %+v, want the advertised one %+v", ev.BGPPath, first.BGPPath)
	}
	if n := logs.FilterMessage(rt5ESIAndGWWarning).Len(); n != 1 {
		t.Errorf("warnings for the route = %d, want 1", n)
	}

	var listed int
	if err := pe2.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if ev.EVPN != nil && ev.EVPN.Prefix == "10.30.0.0/24" {
			listed++
		}
	}); err != nil {
		t.Fatalf("ListRoutes: %v", err)
	}
	if listed != 0 {
		t.Errorf("rib snapshot lists the RT5 with ESI and GW IP %d times, want 0", listed)
	}
	if n := logs.FilterMessage(rt5ESIAndGWWarning).Len(); n != 1 {
		t.Errorf("warnings after the snapshot = %d, want still 1", n)
	}
}
