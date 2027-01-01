package gobgp_test

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/bgptest"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/cplane"
)

// A route read from the RIB, as a plugin's replay reads it, is the route the
// live stream delivered, but for the best flag, which only the RIB knows. The
// host relies on it: a live event dropped from a plugin's queue is no loss
// when it equals what a replay handed the plugin.
func TestListedRouteEqualsTheLiveOne(t *testing.T) {
	ctx := context.Background()

	start := func(asn uint32, id string, peer bgp.PeerConfig) (*gobgp.Session, int32) {
		t.Helper()
		s := gobgp.NewSession(zap.NewNop())
		var port int32
		if peer.Passive {
			port = bgptest.Start(t, ctx, s, asn, id)
		} else if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: asn, RouterID: id, ListenPort: -1}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Stop(ctx) })
		peer.Neighbor, peer.HoldTimeSec, peer.KeepaliveSec = "127.0.0.1", 90, 30
		peer.Families = []bgp.Family{bgp.FamilyVPNv4}
		if err := s.AddPeer(ctx, peer); err != nil {
			t.Fatal(err)
		}
		return s, port
	}
	receiver, receiverPort := start(65002, "10.0.0.2", bgp.PeerConfig{PeerASN: 65001, Passive: true})
	live := make(chan bgp.RouteEvent, 16)
	cancel, err := receiver.Subscribe(bgp.FamilyVPNv4, func(ev bgp.RouteEvent) { live <- ev })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	sender, _ := start(65001, "10.0.0.1", bgp.PeerConfig{PeerASN: 65002, RemotePort: uint16(receiverPort)})

	var source bgp.PathSource
	// The second round replaces the path of the first.
	for _, sid := range []string{"fd00:1:1:d4::", "fd00:1:2:d4::"} {
		if err := sender.Advertise(ctx, bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:1", RTs: []string{"65000:1"},
			SRv6SID: sid, NextHop: "2001:db8::1",
		}); err != nil {
			t.Fatal(err)
		}
		var got *v1.PluginRoute
		for got == nil {
			select {
			case ev := <-live:
				if ev.VPN != nil && ev.VPN.SRv6SID == sid {
					source = ev.Source
					got = cplane.EncodeRouteEvent(ev)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the route did not arrive")
			}
		}
		if got.BgpPath.Metadata.Best != nil {
			t.Fatal("the live route carries a best flag")
		}
		var listed []*v1.PluginRoute
		if err := receiver.ListRoutes(bgp.FamilyVPNv4, func(ev bgp.RouteEvent) {
			listed = append(listed, cplane.EncodeRouteEvent(ev))
		}); err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || listed[0].BgpPath.Metadata.Best == nil {
			t.Fatalf("listed: %v", listed)
		}
		listed[0].BgpPath.Metadata.Best = nil
		if !proto.Equal(got, listed[0]) {
			t.Fatalf("live\n%s\nlisted\n%s", prototext.Format(got), prototext.Format(listed[0]))
		}
	}

	if err := sender.ListRoutes(bgp.FamilyVPNv4, func(ev bgp.RouteEvent) {
		t.Errorf("listed a locally originated route: %v", ev)
	}); err != nil {
		t.Fatal(err)
	}
	key := bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:1"}.Key()
	if err := sender.Withdraw(ctx, key); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(20 * time.Second)
	for {
		select {
		case ev := <-live:
			if ev.EndOfRIB {
				continue
			}
			if !ev.IsWithdraw || ev.Source != source {
				t.Fatalf("expected withdrawal for %v, got %+v", source, ev)
			}
			if err := receiver.ListRoutes(bgp.FamilyVPNv4, func(ev bgp.RouteEvent) {
				t.Errorf("listed a withdrawn route: %v", ev)
			}); err != nil {
				t.Fatal(err)
			}
			return
		case <-deadline:
			t.Fatal("the withdrawal did not arrive")
		}
	}
}
