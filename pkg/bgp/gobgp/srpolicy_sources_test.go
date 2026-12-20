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

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

// srPolicySourcesPort is the port of the receiving session.
const srPolicySourcesPort = 10195

// Two peers announce one SR Policy NLRI over real sessions. Each path arrives
// as its own event with its own source and originator, and when one peer goes
// away only its path is withdrawn: the other is not delivered again.
func TestSubscribe_SRPolicyPathsOfTwoPeers(t *testing.T) {
	ctx := context.Background()
	receiver := gobgp.NewSession(zap.NewNop())
	if err := receiver.Start(ctx, bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.9", ListenPort: srPolicySourcesPort}); err != nil {
		t.Fatalf("receiver Start: %v", err)
	}
	t.Cleanup(func() { _ = receiver.Stop(ctx) })

	var mu sync.Mutex
	var events []bgp.RouteEvent
	received := func(peer string, withdraw bool) []bgp.RouteEvent {
		mu.Lock()
		defer mu.Unlock()
		var out []bgp.RouteEvent
		for _, ev := range events {
			if ev.Source.Peer == netip.MustParseAddr(peer) && ev.IsWithdraw == withdraw {
				out = append(out, ev)
			}
		}
		return out
	}
	subscribeE2E(t, receiver, func(ev bgp.RouteEvent) {
		if ev.SRPolicy == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		events = append(events, ev)
	})

	peers := []struct {
		addr, routerID string
		srv            *gobgpsrv.BgpServer
	}{{addr: "127.0.0.2", routerID: "10.0.0.2"}, {addr: "127.0.0.3", routerID: "10.0.0.3"}}
	for i := range peers {
		p := &peers[i]
		if err := receiver.AddPeer(ctx, bgp.PeerConfig{
			Neighbor: p.addr, PeerASN: 65001, HoldTimeSec: 90, KeepaliveSec: 30,
			Families: []bgp.Family{bgp.FamilySRPolicyIPv6},
		}); err != nil {
			t.Fatalf("receiver AddPeer %s: %v", p.addr, err)
		}
		p.srv = startSRPolicyPeer(t, p.addr, p.routerID)
	}
	for _, p := range peers {
		waitFor(t, "the SR Policy of "+p.addr, 30*time.Second, func() bool { return len(received(p.addr, false)) > 0 })
		ev := received(p.addr, false)[0]
		want := bgp.Originator{ASN: 65001, Node: netip.MustParseAddr(p.routerID)}
		if got := ev.SRPolicy.Candidates[0].Originator; got != want {
			t.Errorf("originator of %s = %+v, want %+v", p.addr, got, want)
		}
	}

	before := len(received(peers[1].addr, false))
	if err := peers[0].srv.StopBgp(ctx, &gobgpapi.StopBgpRequest{}); err != nil {
		t.Fatalf("StopBgp: %v", err)
	}
	waitFor(t, "the withdraw of "+peers[0].addr, 30*time.Second, func() bool { return len(received(peers[0].addr, true)) > 0 })
	if n := len(received(peers[1].addr, true)); n != 0 {
		t.Errorf("the loss of one peer withdrew the other's path %d times", n)
	}
	if n := len(received(peers[1].addr, false)); n != before {
		t.Errorf("the surviving path was delivered again: %d events, had %d", n, before)
	}
}

// startSRPolicyPeer runs a plain gobgp on addr that announces one SR Policy
// to the receiving session.
func startSRPolicyPeer(t *testing.T, addr, routerID string) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	srv := gobgpsrv.NewBgpServer()
	go srv.Serve()
	t.Cleanup(func() { srv.Stop() })
	if err := srv.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65001, RouterId: routerID, ListenPort: -1},
	}); err != nil {
		t.Fatalf("StartBgp %s: %v", addr, err)
	}
	nlri, err := gobgppkt.NewSRPolicy(gobgppkt.RF_SR_POLICY_IPv6, gobgppkt.SRPolicyIPv6NLRILen, 1, 100,
		netip.MustParseAddr("2001:db8::2").AsSlice())
	if err != nil {
		t.Fatal(err)
	}
	reach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_SR_POLICY_IPv6,
		[]gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: gobgppkt.RF_SR_POLICY_IPv6, Nlri: nlri,
		Attrs: []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0), reach},
	}}}); err != nil {
		t.Fatalf("AddPath %s: %v", addr, err)
	}
	if err := srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &gobgpapi.Transport{
			RemoteAddress: "127.0.0.1", RemotePort: srPolicySourcesPort, LocalAddress: addr,
		},
		AfiSafis: []*gobgpapi.AfiSafi{{Config: &gobgpapi.AfiSafiConfig{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_SR_POLICY},
		}}},
	}}); err != nil {
		t.Fatalf("AddPeer %s: %v", addr, err)
	}
	return srv
}
