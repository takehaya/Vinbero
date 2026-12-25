package gobgp_test

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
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

// grPorts are the loopback ports of one graceful restart test: a restarted
// speaker listens on the same port again.
type grPorts struct {
	helper    int32 // the neighbor: plain gobgp, acting as helper
	restarter int32 // the Vinbero speaker under test
}

func newGRPorts(t *testing.T) grPorts {
	return grPorts{helper: gobgp.FreePort(t), restarter: gobgp.FreePort(t)}
}

var vpnv4Family = &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}

// startHelper runs a plain gobgp that dials the Vinbero speaker on
// ports.restarter, with graceful restart for VPNv4 when gr is set. Its
// ConnectRetry is short so it reconnects quickly after the speaker restarts.
func startHelper(t *testing.T, ports grPorts, gr bool) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	s := gobgpsrv.NewBgpServer()
	go s.Serve()
	t.Cleanup(s.Stop)
	if err := s.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65001, RouterId: "10.0.0.1", ListenPort: ports.helper},
	}); err != nil {
		t.Fatalf("helper StartBgp: %v", err)
	}
	afi := &gobgpapi.AfiSafi{Config: &gobgpapi.AfiSafiConfig{Family: vpnv4Family, Enabled: true}}
	peer := &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &gobgpapi.Transport{
			RemoteAddress: "127.0.0.1", RemotePort: uint32(ports.restarter), LocalAddress: "127.0.0.1",
		},
		Timers:   &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1, HoldTime: 30, KeepaliveInterval: 10}},
		AfiSafis: []*gobgpapi.AfiSafi{afi},
	}
	if gr {
		peer.GracefulRestart = &gobgpapi.GracefulRestart{Enabled: true, RestartTime: 120}
		afi.MpGracefulRestart = &gobgpapi.MpGracefulRestart{Config: &gobgpapi.MpGracefulRestartConfig{Enabled: true}}
	}
	if err := s.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer}); err != nil {
		t.Fatalf("helper AddPeer: %v", err)
	}
	return s
}

// startSpeaker starts a Vinbero speaker without its neighbor, so a test can
// subscribe first, as the daemon does.
func startSpeaker(t *testing.T, ports grPorts) *gobgp.Session {
	t.Helper()
	s := gobgp.NewSession(zap.NewNop())
	if err := s.Start(context.Background(), bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: ports.restarter}); err != nil {
		t.Fatalf("speaker Start: %v", err)
	}
	return s
}

func addHelperPeer(t *testing.T, s *gobgp.Session, gr *bgp.GracefulRestart) {
	t.Helper()
	if err := s.AddPeer(context.Background(), bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65001, HoldTimeSec: 30, KeepaliveSec: 10,
		Families: []bgp.Family{bgp.FamilyVPNv4}, Passive: true, GracefulRestart: gr,
	}); err != nil {
		t.Fatalf("speaker AddPeer: %v", err)
	}
}

func speakerRoute(prefix string) bgp.VPNRoute {
	return bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: prefix, RD: "65002:1", RTs: []string{"65000:1"},
		SRv6SID: "fd00:2:2:10::", NextHop: "2001:db8::2",
	}
}

// helperPaths returns the VPNv4 paths the helper holds, by NLRI ("<rd>:<prefix>"),
// and whether each is stale.
func helperPaths(t *testing.T, h *gobgpsrv.BgpServer) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	err := h.ListPath(apiutil.ListPathRequest{
		TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: gobgppkt.RF_IPv4_VPN,
	}, func(nlri gobgppkt.NLRI, paths []*apiutil.Path) {
		for _, p := range paths {
			out[nlri.String()] = p.Stale
		}
	})
	if err != nil {
		t.Fatalf("helper ListPath: %v", err)
	}
	return out
}

func helperHas(t *testing.T, h *gobgpsrv.BgpServer, prefix string) (present, stale bool) {
	t.Helper()
	for nlri, st := range helperPaths(t, h) {
		if strings.HasSuffix(nlri, ":"+prefix) {
			return true, st
		}
	}
	return false, false
}

func waitHelperEstablished(t *testing.T, h *gobgpsrv.BgpServer) {
	t.Helper()
	waitFor(t, "helper session established", 30*time.Second, func() bool {
		up := false
		_ = h.ListPeer(context.Background(), &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
			up = p.GetState().GetSessionState() == gobgpapi.PeerState_SESSION_STATE_ESTABLISHED
		})
		return up
	})
}

func stopSpeaker(t *testing.T, s *gobgp.Session) {
	t.Helper()
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("speaker Stop: %v", err)
	}
}

// Without graceful restart, stopping the speaker ends the session with a
// NOTIFICATION, and the neighbor removes the speaker's routes at once, as it
// always has.
func TestStopWithoutGracefulRestartWithdraws(t *testing.T) {
	ports := newGRPorts(t)
	sp := startSpeaker(t, ports)
	h := startHelper(t, ports, true)
	addHelperPeer(t, sp, nil)
	waitHelperEstablished(t, h)
	if err := sp.Advertise(context.Background(), speakerRoute("10.1.0.0/24")); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	waitFor(t, "helper learns the route", 10*time.Second, func() bool {
		ok, _ := helperHas(t, h, "10.1.0.0/24")
		return ok
	})
	stopSpeaker(t, sp)
	waitFor(t, "helper removes the route", 10*time.Second, func() bool {
		ok, _ := helperHas(t, h, "10.1.0.0/24")
		return !ok
	})
}

// With graceful restart, stopping the speaker closes the session without a
// NOTIFICATION: the neighbor keeps its routes, stale, while it is down. The
// restarted speaker (Restart State and Forwarding State bits set) advertises
// one of them again; the neighbor keeps that one throughout and removes the
// other once the restarted speaker's End-of-RIB arrives.
func TestGracefulRestartKeepsRoutesAcrossRestart(t *testing.T) {
	ctx := context.Background()
	gr := &bgp.GracefulRestart{RestartTimeSec: 120, Families: []bgp.Family{bgp.FamilyVPNv4}}
	ports := newGRPorts(t)
	sp := startSpeaker(t, ports)
	h := startHelper(t, ports, true)
	addHelperPeer(t, sp, gr)
	waitHelperEstablished(t, h)
	for _, p := range []string{"10.1.0.0/24", "10.2.0.0/24"} {
		if err := sp.Advertise(ctx, speakerRoute(p)); err != nil {
			t.Fatalf("Advertise: %v", err)
		}
	}
	waitFor(t, "helper learns both routes", 10*time.Second, func() bool {
		return len(helperPaths(t, h)) == 2
	})

	stopSpeaker(t, sp)
	waitFor(t, "helper marks the routes stale", 10*time.Second, func() bool {
		_, stale := helperHas(t, h, "10.1.0.0/24")
		return stale
	})
	time.Sleep(500 * time.Millisecond)
	if paths := helperPaths(t, h); len(paths) != 2 {
		t.Fatalf("helper holds %v while the speaker is down, want both routes stale", paths)
	}

	restarted := startSpeaker(t, ports)
	t.Cleanup(func() { _ = restarted.Stop(ctx) })
	if err := restarted.Advertise(ctx, speakerRoute("10.1.0.0/24")); err != nil {
		t.Fatalf("Advertise after restart: %v", err)
	}
	g := *gr
	g.Restarting = true
	addHelperPeer(t, restarted, &g)
	deadline := time.Now().Add(30 * time.Second)
	for {
		present, stale := helperHas(t, h, "10.1.0.0/24")
		if !present {
			t.Fatal("the helper dropped the route the restarted speaker advertises again")
		}
		if other, _ := helperHas(t, h, "10.2.0.0/24"); !stale && !other {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("helper did not settle: %v", helperPaths(t, h))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// eventLog records what a subscription delivered, in order.
type eventLog struct {
	mu  sync.Mutex
	got []string
}

func (l *eventLog) handle(ev bgp.RouteEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case ev.EndOfRIB:
		l.got = append(l.got, "eor "+string(ev.Family)+" "+ev.Source.Peer.String())
	case ev.VPN != nil:
		l.got = append(l.got, "route "+ev.VPN.Prefix)
	}
}

func (l *eventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.got...)
}

// A subscriber that subscribes before the neighbor is added sees every route
// the neighbor had before the session came up exactly once, live, and then
// the neighbor's End-of-RIB marker.
func TestSubscribeDeliversEndOfRIBAfterRoutes(t *testing.T) {
	ctx := context.Background()
	ports := newGRPorts(t)
	h := startHelper(t, ports, true)
	const routes = 20
	for i := range routes {
		addHelperRoute(t, h, fmt.Sprintf("10.9.%d.0/24", i))
	}
	sp := startSpeaker(t, ports)
	t.Cleanup(func() { _ = sp.Stop(ctx) })
	var log eventLog
	cancel, err := sp.Subscribe("", log.handle)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	t.Cleanup(cancel)
	addHelperPeer(t, sp, &bgp.GracefulRestart{RestartTimeSec: 120, Families: []bgp.Family{bgp.FamilyVPNv4}})
	waitFor(t, "End-of-RIB delivered", 30*time.Second, func() bool {
		got := log.snapshot()
		return len(got) > 0 && got[len(got)-1] == "eor vpnv4 127.0.0.1"
	})
	got := log.snapshot()
	if len(got) != routes+1 {
		t.Fatalf("delivered %d events, want %d routes then the marker: %v", len(got), routes, got)
	}
	seen := map[string]int{}
	for _, e := range got[:routes] {
		seen[e]++
	}
	for i := range routes {
		if n := seen[fmt.Sprintf("route 10.9.%d.0/24", i)]; n != 1 {
			t.Errorf("route 10.9.%d.0/24 delivered %d times, want once before the marker", i, n)
		}
	}
}

// addHelperRoute makes the helper originate one VPNv4 route.
func addHelperRoute(t *testing.T, h *gobgpsrv.BgpServer, prefix string) {
	t.Helper()
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri, err := gobgppkt.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix(prefix), *gobgppkt.NewMPLSLabelStack(0), rd)
	if err != nil {
		t.Fatalf("build NLRI: %v", err)
	}
	sid := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1:a::"), gobgppkt.SRBehavior(gobgppkt.END_DT4))
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv4_VPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatalf("build MP_REACH_NLRI: %v", err)
	}
	rt := gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, true)
	if _, err := h.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: gobgppkt.RF_IPv4_VPN,
		Nlri:   nlri,
		Attrs: []gobgppkt.PathAttributeInterface{
			gobgppkt.NewPathAttributeOrigin(0),
			gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
			gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, sid)),
			mpReach,
		},
	}}}); err != nil {
		t.Fatalf("helper AddPath: %v", err)
	}
}
