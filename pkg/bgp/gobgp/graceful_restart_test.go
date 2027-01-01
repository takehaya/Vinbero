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
	"github.com/takehaya/vinbero/pkg/bgp/bgptest"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

// Restarting on a different port would strand the helper on its old
// target. On a bind conflict, let the subtest clean up both ends before
// trying the same restart with a fresh port.
func withRestartPort(t *testing.T, run func(*testing.T, int32) error) {
	t.Helper()
	bgptest.Listen(t, 0, func(port int32) error {
		var err error
		if !t.Run("restart", func(t *testing.T) { err = run(t, port) }) {
			t.FailNow()
		}
		return err
	})
}

var vpnv4Family = &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}

// startHelper runs a plain gobgp that dials the Vinbero speaker on
// port, with graceful restart for VPNv4 when gr is set. Its
// ConnectRetry is short so it reconnects quickly after the speaker restarts.
func startHelper(t *testing.T, port int32, gr bool) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	s := gobgpsrv.NewBgpServer()
	go s.Serve()
	t.Cleanup(s.Stop)
	if err := s.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65001, RouterId: "10.0.0.1", ListenPort: -1},
	}); err != nil {
		t.Fatalf("helper StartBgp: %v", err)
	}
	afi := &gobgpapi.AfiSafi{Config: &gobgpapi.AfiSafiConfig{Family: vpnv4Family, Enabled: true}}
	peer := &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &gobgpapi.Transport{
			RemoteAddress: "127.0.0.1", RemotePort: uint32(port), LocalAddress: "127.0.0.1",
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
func startSpeaker(t *testing.T) (*gobgp.Session, int32) {
	t.Helper()
	s := gobgp.NewSession(zap.NewNop())
	port := bgptest.Start(t, context.Background(), s, 65002, "10.0.0.2")
	return s, port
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
	sp, port := startSpeaker(t)
	t.Cleanup(func() { _ = sp.Stop(context.Background()) })
	h := startHelper(t, port, true)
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
	withRestartPort(t, checkGracefulRestart)
}

func checkGracefulRestart(t *testing.T, port int32) error {
	ctx := context.Background()
	gr := &bgp.GracefulRestart{RestartTimeSec: 120, Families: []bgp.Family{bgp.FamilyVPNv4}}
	sp := gobgp.NewSession(zap.NewNop())
	if err := sp.Start(ctx, bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: port}); err != nil {
		return err
	}
	t.Cleanup(func() { _ = sp.Stop(ctx) })
	h := startHelper(t, port, true)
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

	restarted := gobgp.NewSession(zap.NewNop())
	if err := restarted.Start(ctx, bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: port}); err != nil {
		return err
	}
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
	return nil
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
	sp, port := startSpeaker(t)
	t.Cleanup(func() { _ = sp.Stop(ctx) })
	h := startHelper(t, port, true)
	const routes = 20
	for i := range routes {
		addHelperRoute(t, h, fmt.Sprintf("10.9.%d.0/24", i))
	}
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

// addHelperRange adds the helper to s through a peer group and a dynamic
// neighbor range, as vinberod does for bgp.dynamic_neighbors. The group has
// graceful restart gr.
func addHelperRange(t *testing.T, s *gobgp.Session, gr *bgp.GracefulRestart) {
	t.Helper()
	ctx := context.Background()
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name: "leafs", PeerASN: 65001, HoldTimeSec: 30, KeepaliveSec: 10,
		Families: []bgp.Family{bgp.FamilyVPNv4}, GracefulRestart: gr,
	}); err != nil {
		t.Fatalf("speaker PutPeerGroup: %v", err)
	}
	if err := s.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix: "127.0.0.0/24", PeerGroup: "leafs", AllowOpenImport: true,
	}); err != nil {
		t.Fatalf("speaker AddDynamicNeighbor: %v", err)
	}
}

// addAwaitedPeer adds a passive neighbor that never connects, like a
// neighbor that is down. A restarted speaker waits for its End-of-RIB.
func addAwaitedPeer(t *testing.T, s *gobgp.Session, gr *bgp.GracefulRestart) {
	t.Helper()
	if err := s.AddPeer(context.Background(), bgp.PeerConfig{
		Neighbor: "127.0.0.77", PeerASN: 65077, HoldTimeSec: 30, KeepaliveSec: 10,
		Families: []bgp.Family{bgp.FamilyVPNv4}, Passive: true, GracefulRestart: gr,
	}); err != nil {
		t.Fatalf("speaker AddPeer 127.0.0.77: %v", err)
	}
}

// helperSeesGRFlags returns the Restart State bit and the Forwarding State
// bit of VPNv4 in the OPEN the helper received from the speaker, once the
// session is established.
func helperSeesGRFlags(t *testing.T, h *gobgpsrv.BgpServer) (restart, forwarding, established bool) {
	t.Helper()
	_ = h.ListPeer(context.Background(), &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		if p.GetState().GetSessionState() != gobgpapi.PeerState_SESSION_STATE_ESTABLISHED {
			return
		}
		caps, err := apiutil.UnmarshalCapabilities(p.GetState().GetRemoteCap())
		if err != nil {
			t.Fatalf("unmarshal remote capabilities: %v", err)
		}
		for _, c := range caps {
			if g, ok := c.(*gobgppkt.CapGracefulRestart); ok {
				established = true
				restart = g.Flags&0x08 != 0
				for _, tu := range g.Tuples {
					forwarding = tu.Flags&0x80 != 0
				}
			}
		}
	})
	return restart, forwarding, established
}

// A neighbor of a dynamic neighbor range gets the Restart State and
// Forwarding State bits after a graceful restart, like a static neighbor, and
// keeps this node's routes while the restarted speaker waits for another
// neighbor that is down. Without the bits the helper would delete them at
// the OPEN (RFC 4724 Section 4.2) and get them back only at the end of the
// deferral.
func TestGracefulRestartKeepsRoutesOverDynamicNeighbor(t *testing.T) {
	withRestartPort(t, checkDynamicRestart)
}

func checkDynamicRestart(t *testing.T, port int32) error {
	ctx := context.Background()
	gr := &bgp.GracefulRestart{RestartTimeSec: 6, Families: []bgp.Family{bgp.FamilyVPNv4}}
	sp := gobgp.NewSession(zap.NewNop())
	if err := sp.Start(ctx, bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: port}); err != nil {
		return err
	}
	t.Cleanup(func() { _ = sp.Stop(ctx) })
	h := startHelper(t, port, true)
	addHelperRange(t, sp, gr.Clone())
	waitHelperEstablished(t, h)
	if err := sp.Advertise(ctx, speakerRoute("10.1.0.0/24")); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	waitFor(t, "helper learns the route", 10*time.Second, func() bool {
		ok, _ := helperHas(t, h, "10.1.0.0/24")
		return ok
	})
	stopSpeaker(t, sp)
	waitFor(t, "helper marks the route stale", 10*time.Second, func() bool {
		_, stale := helperHas(t, h, "10.1.0.0/24")
		return stale
	})

	restarted := gobgp.NewSession(zap.NewNop())
	if err := restarted.Start(ctx, bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: port}); err != nil {
		return err
	}
	t.Cleanup(func() { _ = restarted.Stop(ctx) })
	if err := restarted.Advertise(ctx, speakerRoute("10.1.0.0/24")); err != nil {
		t.Fatalf("Advertise after restart: %v", err)
	}
	g := gr.Clone()
	g.Restarting = true
	addAwaitedPeer(t, restarted, g.Clone())
	addHelperRange(t, restarted, g.Clone())
	checked := false
	deadline := time.Now().Add(30 * time.Second)
	for {
		present, stale := helperHas(t, h, "10.1.0.0/24")
		if !present {
			t.Fatal("the helper dropped the route the restarted speaker advertises again")
		}
		if r, f, up := helperSeesGRFlags(t, h); up && !checked {
			checked = true
			if !r || !f {
				t.Fatalf("OPEN of the restarted speaker to the range neighbor: Restart State bit %v, Forwarding State bit %v, want both", r, f)
			}
		}
		if checked && !stale {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("helper did not settle: %v", helperPaths(t, h))
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

// A neighbor added late with the restart flag of the boot configuration (an
// unnumbered neighbor whose link comes up late) does not defer the routes of
// the established sessions: the restart is over, or the routes already went
// to a session. A withdrawal made meanwhile reaches the established neighbor;
// a deferral would have held it back, and the advertisement at its end
// carries only the best paths.
func TestGracefulRestartLateNeighborKeepsWithdrawals(t *testing.T) {
	for _, tt := range []struct {
		name string
		// rangeGR is the graceful restart of the range neighbor's group.
		rangeGR bool
	}{
		{"restart over", true},
		{"routes already sent", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			gr := &bgp.GracefulRestart{RestartTimeSec: 60, Families: []bgp.Family{bgp.FamilyVPNv4}, Restarting: true}
			sp, port := startSpeaker(t)
			t.Cleanup(func() { _ = sp.Stop(ctx) })
			h := startHelper(t, port, true)
			if err := sp.Advertise(ctx, speakerRoute("10.1.0.0/24")); err != nil {
				t.Fatalf("Advertise: %v", err)
			}
			var groupGR *bgp.GracefulRestart
			if tt.rangeGR {
				groupGR = gr.Clone()
			}
			addHelperRange(t, sp, groupGR)
			waitFor(t, "helper learns the route", 30*time.Second, func() bool {
				ok, _ := helperHas(t, h, "10.1.0.0/24")
				return ok
			})

			addAwaitedPeer(t, sp, gr.Clone())
			if err := sp.Withdraw(ctx, bgp.RouteKey{Family: bgp.FamilyVPNv4, RD: "65002:1", Prefix: "10.1.0.0/24"}); err != nil {
				t.Fatalf("Withdraw: %v", err)
			}
			if err := sp.Advertise(ctx, speakerRoute("10.2.0.0/24")); err != nil {
				t.Fatalf("Advertise 2: %v", err)
			}
			waitFor(t, "helper learns the second route and loses the first", 5*time.Second, func() bool {
				second, _ := helperHas(t, h, "10.2.0.0/24")
				first, _ := helperHas(t, h, "10.1.0.0/24")
				return second && !first
			})
		})
	}
}

// A restarted speaker does not wait for a neighbor with admin_down: it opens
// no session and sends no End-of-RIB, so waiting for it would hold this
// node's routes back from every other neighbor for the deferral.
func TestGracefulRestartDoesNotWaitForShutDownNeighbor(t *testing.T) {
	ctx := context.Background()
	gr := &bgp.GracefulRestart{RestartTimeSec: 60, Families: []bgp.Family{bgp.FamilyVPNv4}, Restarting: true}
	sp, port := startSpeaker(t)
	t.Cleanup(func() { _ = sp.Stop(ctx) })
	h := startHelper(t, port, true)
	if err := sp.Advertise(ctx, speakerRoute("10.1.0.0/24")); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	if err := sp.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.77", PeerASN: 65077, HoldTimeSec: 30, KeepaliveSec: 10,
		Families: []bgp.Family{bgp.FamilyVPNv4}, Passive: true, AdminDown: true, GracefulRestart: gr.Clone(),
	}); err != nil {
		t.Fatalf("speaker AddPeer 127.0.0.77: %v", err)
	}
	addHelperPeer(t, sp, gr.Clone())
	waitFor(t, "helper learns the route before the deferral ends", 10*time.Second, func() bool {
		ok, _ := helperHas(t, h, "10.1.0.0/24")
		return ok
	})
}
