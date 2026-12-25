package gobgp_test

import (
	"context"
	"net/netip"
	"slices"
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

// Loopback ports of the SR Policy route target tests. A gobgp listener on a
// non-standard port needs no privilege.
const (
	srpRTSenderPort   = 10301
	srpRTReceiverPort = 10302
)

// srpRTSender starts a Session that advertises SR Policies to a plain gobgp
// receiver over iBGP on loopback, and returns both once the session is up.
func srpRTSender(t *testing.T) (*gobgp.Session, *gobgpsrv.BgpServer) {
	t.Helper()
	ctx := context.Background()

	rcv := gobgpsrv.NewBgpServer()
	go rcv.Serve()
	t.Cleanup(rcv.Stop)
	if err := rcv.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65000, RouterId: "192.0.2.2", ListenPort: srpRTReceiverPort},
	}); err != nil {
		t.Fatalf("receiver StartBgp: %v", err)
	}
	if err := rcv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf:      &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65000},
		Transport: &gobgpapi.Transport{RemoteAddress: "127.0.0.1", RemotePort: srpRTSenderPort, LocalAddress: "127.0.0.1"},
		AfiSafis: []*gobgpapi.AfiSafi{{Config: &gobgpapi.AfiSafiConfig{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_SR_POLICY},
		}}},
	}}); err != nil {
		t.Fatalf("receiver AddPeer: %v", err)
	}

	snd := gobgp.NewSession(zap.NewNop())
	if err := snd.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "192.0.2.1", ListenPort: srpRTSenderPort}); err != nil {
		t.Fatalf("sender Start: %v", err)
	}
	t.Cleanup(func() { _ = snd.Stop(ctx) })
	if err := snd.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", RemotePort: srpRTReceiverPort, PeerASN: 65000,
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: []bgp.Family{bgp.FamilySRPolicyIPv6},
	}); err != nil {
		t.Fatalf("sender AddPeer: %v", err)
	}
	waitSessionEstablished(t, snd, rcv)
	return snd, rcv
}

// receivedSRPolicyAttrs waits for the receiver to hold an SR Policy path
// with distinguisher dist and returns its attributes.
func receivedSRPolicyAttrs(t *testing.T, rcv *gobgpsrv.BgpServer, dist uint32) []gobgppkt.PathAttributeInterface {
	t.Helper()
	var mu sync.Mutex
	var attrs []gobgppkt.PathAttributeInterface
	waitFor(t, "SR Policy path at the receiver", 15*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		attrs = nil
		_ = rcv.ListPath(apiutil.ListPathRequest{
			TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL,
			Family:    gobgppkt.RF_SR_POLICY_IPv6,
		}, func(nlri gobgppkt.NLRI, paths []*apiutil.Path) {
			n, ok := nlri.(*gobgppkt.SRPolicyNLRI)
			if !ok || n.Distinguisher != dist || len(paths) == 0 {
				return
			}
			attrs = paths[0].Attrs
		})
		return attrs != nil
	})
	return attrs
}

func srPolicyCommunities(attrs []gobgppkt.PathAttributeInterface) ([]uint32, []netip.Addr) {
	var comms []uint32
	var rts []netip.Addr
	for _, a := range attrs {
		switch v := a.(type) {
		case *gobgppkt.PathAttributeCommunities:
			comms = append(comms, v.Value...)
		case *gobgppkt.PathAttributeExtendedCommunities:
			for _, ec := range v.Value {
				ip4, ok := ec.(*gobgppkt.IPv4AddressSpecificExtended)
				if ok && ip4.SubType == gobgppkt.EC_SUBTYPE_ROUTE_TARGET {
					rts = append(rts, ip4.IPv4)
				}
			}
		}
	}
	return comms, rts
}

func srpRTPolicy(dist uint32, rts ...string) bgp.SRPolicy {
	cp := bgp.CandidatePath{
		Origin: bgp.OriginLocal, Distinguisher: dist, Preference: 100,
		SegmentList: []netip.Addr{netip.MustParseAddr("fd00:200:0:1::")},
	}
	for _, rt := range rts {
		cp.RouteTargets = append(cp.RouteTargets, netip.MustParseAddr(rt))
	}
	return bgp.SRPolicy{
		Color: 100, Endpoint: netip.MustParseAddr("2001:db8::2"),
		AdvertiseNextHop: netip.MustParseAddr("2001:db8::1"),
		Candidates:       []bgp.CandidatePath{cp},
	}
}

// RFC 9830 Section 4.2.1 has a receiver treat an SR Policy update with
// neither NO_ADVERTISE nor an IPv4-address Route Target as malformed. An
// advertised policy without route targets reaches the peer with NO_ADVERTISE
// (gobgp does not hold back its own NO_ADVERTISE paths), and one with route
// targets carries them instead.
func TestSession_SRPolicyCarriesNoAdvertiseOrRouteTargets(t *testing.T) {
	snd, rcv := srpRTSender(t)
	ctx := context.Background()

	if err := snd.PushPolicy(ctx, srpRTPolicy(1)); err != nil {
		t.Fatalf("PushPolicy without route targets: %v", err)
	}
	comms, rts := srPolicyCommunities(receivedSRPolicyAttrs(t, rcv, 1))
	if !slices.Contains(comms, uint32(gobgppkt.COMMUNITY_NO_ADVERTISE)) || len(rts) != 0 {
		t.Errorf("without route targets: communities %#x, route targets %v; want NO_ADVERTISE and none", comms, rts)
	}

	if err := snd.PushPolicy(ctx, srpRTPolicy(2, "192.0.2.12", "192.0.2.11")); err != nil {
		t.Fatalf("PushPolicy with route targets: %v", err)
	}
	comms, rts = srPolicyCommunities(receivedSRPolicyAttrs(t, rcv, 2))
	slices.SortFunc(rts, netip.Addr.Compare)
	want := []netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")}
	if slices.Contains(comms, uint32(gobgppkt.COMMUNITY_NO_ADVERTISE)) || !slices.Equal(rts, want) {
		t.Errorf("with route targets: communities %#x, route targets %v; want no NO_ADVERTISE and %v", comms, rts, want)
	}
}
