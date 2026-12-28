package apply_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// TestEVPNRT5_TwoSpeakerAndRestart exercises EVPN RT5 end-to-end over real TCP
// GoBGP speakers:
//  1. PE1 advertises IPv4 /24 (Color 100 + RouterMAC) and IPv6 /48 EVPN RT5 via
//     BgpRouteServer persisted to state.json.
//  2. PE2 drops RT5 fail-closed before a pure-L3 VRF binding exists, then
//     dynamically binds a pure-L3 VRF (Bridge == nil) via VrfBgpServer and
//     rescues both prefixes via EVPN loc-rib replay without nesting evpnMu/vpnMu.
//  3. PE1 advertises VPNv4 for the SAME IPv4 /24 prefix -> 2-path ECMP on PE2
//     -> withdrawing VPNv4 leaves the RT5 path intact.
//  4. Restarting PE1 from state.json and calling BgpRouteServer.Restore
//     re-advertises both RT5 prefixes to a live peer over TCP.
func TestEVPNRT5_TwoSpeakerAndRestart(t *testing.T) {
	ctx := context.Background()
	const (
		asn         = 65001
		pe1NH       = "2001:db8::1"
		rt5V4Prefix = "10.50.0.0/24"
		rt5V6Prefix = "2001:db8:50::/48"
		rt5V4SID    = "fd00:1:1:40::"
		rt5V6SID    = "fd00:1:1:60::"
		vpnV4SID    = "fd00:1:1:41::"
		tenantRT    = "65000:200"
	)
	pe1Port, pe2Port, rrPort := apply.FreePort(t), apply.FreePort(t), apply.FreePort(t)
	pe1RestartPt, rrRestartPt, pe3Port := apply.FreePort(t), apply.FreePort(t), apply.FreePort(t)

	// PE2: Vinbero receiver wired with FakeDataPlane, Applier, Demux, VrfBgpServer.
	dp := apply.NewFakeDataPlane()
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:2:2::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add LOC2: %v", err)
	}
	vrfMgr := vrfbgp.NewManager()
	if err := vrfMgr.Bind(vrfbgp.Binding{
		VRFName: "vrf-other",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:999", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("bind vrf-other: %v", err)
	}
	applier := apply.NewApplier(dp, locs, vrfMgr, apply.NewFakeFib(), "LOC2", asn, zap.NewNop(), apply.WithImportStats())
	applier.ApplyLocalSRPolicy(bgp.SRPolicy{
		Color:    100,
		Endpoint: netip.MustParseAddr(pe1NH),
		Candidates: []bgp.CandidatePath{{
			Origin:      bgp.OriginLocal,
			Preference:  100,
			SegmentList: []netip.Addr{netip.MustParseAddr("fd00:99::1")},
		}},
	}, false)

	pe2 := gobgp.NewSession(zap.NewNop())
	if err := pe2.Start(ctx, bgp.GlobalConfig{
		LocalASN: asn, RouterID: "10.0.0.2", ListenPort: pe2Port,
	}); err != nil {
		t.Fatalf("PE2 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe2.Stop(ctx) })

	routeDemux := demux.New(pe2, pe2, zap.NewNop())
	if _, err := routeDemux.RegisterBuiltin("applier", nil, applier.Apply); err != nil {
		t.Fatalf("RegisterBuiltin: %v", err)
	}
	if err := routeDemux.Start(); err != nil {
		t.Fatalf("routeDemux.Start: %v", err)
	}
	t.Cleanup(routeDemux.Stop)

	vrfMgr.SetImportFilterHook(func(changes []vrfbgp.ImportFilterChange) {
		for _, c := range changes {
			if c.Family == bgp.FamilyEVPN {
				if err := routeDemux.ReplayBuiltin("applier", []bgp.Family{bgp.FamilyEVPN}); err != nil {
					t.Errorf("ReplayBuiltin EVPN: %v", err)
				}
				return
			}
		}
	})
	vrfBgpSrv := server.NewVrfBgpServer(vrfMgr, nil, nil, nil, nil)

	if err := pe2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.3", PeerASN: asn, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN, bgp.FamilyVPNv4, bgp.FamilyVPNv6},
	}); err != nil {
		t.Fatalf("PE2 AddPeer: %v", err)
	}

	// PE1: Vinbero advertiser wired with BgpRouteServer + state.json persistence.
	statePath := filepath.Join(t.TempDir(), "state.json")
	resMgr1, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	pe1 := gobgp.NewSession(zap.NewNop())
	if err := pe1.Start(ctx, bgp.GlobalConfig{
		LocalASN: asn, RouterID: "10.0.0.1", ListenPort: pe1Port,
	}); err != nil {
		t.Fatalf("PE1 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe1.Stop(ctx) })
	if err := pe1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.3", PeerASN: asn, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN, bgp.FamilyVPNv4, bgp.FamilyVPNv6},
	}); err != nil {
		t.Fatalf("PE1 AddPeer: %v", err)
	}

	// iBGP Route Reflector (127.0.0.3) connects PE1 (127.0.0.1:pe1Port) and PE2 (127.0.0.2:pe2Port).
	rr := startIBGPRR(t, asn, rrPort, "127.0.0.3", []rrClient{
		{addr: "127.0.0.1", port: uint32(pe1Port)},
		{addr: "127.0.0.2", port: uint32(pe2Port)},
	})
	_ = rr
	waitPeerEstablished(t, pe1)
	waitPeerEstablished(t, pe2)

	routeSrv1 := server.NewBgpRouteServer(pe1.AsProducer(gobgp.ProducerOperator), pe1, pe1.AsEVPNProducer(gobgp.ProducerOperator), pe1, nil, nil)
	routeSrv1.SetStore(resMgr1)

	// 1. PE1 advertises IPv4 /24 (Color 100 + RouterMAC) and IPv6 /48 EVPN RT5.
	advResp, err := routeSrv1.BgpAdvertiseEvpnPrefix(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnPrefixRequest{
		Prefixes: []*v1.BgpEvpnPrefix{
			{
				Rd: "65001:200", RouteTargets: []string{tenantRT}, Prefix: rt5V4Prefix,
				Sid: rt5V4SID, NextHop: pe1NH, Color: 100, RouterMac: "02:aa:bb:cc:dd:ee",
			},
			{
				Rd: "65001:200", RouteTargets: []string{tenantRT}, Prefix: rt5V6Prefix,
				Sid: rt5V6SID, NextHop: pe1NH,
			},
		},
	}))
	if err != nil || len(advResp.Msg.Errors) != 0 || len(advResp.Msg.Advertised) != 2 {
		t.Fatalf("BgpAdvertiseEvpnPrefix: resp=%+v err=%v", advResp, err)
	}

	waitCond(t, 10*time.Second, "PE2 loc-rib holds 2 EVPN RT5 routes", func() bool {
		count := 0
		_ = pe2.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if ev.EVPN != nil && ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix {
				count++
			}
		})
		return count == 2
	})

	// Fail-closed: before vrf-l3 binds, neither prefix is installed on PE2.
	var v4Count, v6Count int
	applier.Locked(func() {
		v4Count = dp.HeadendV4Count()
		v6Count = dp.HeadendV6Count()
	})
	if v4Count != 0 || v6Count != 0 {
		t.Fatalf("expected 0 headends before VrfBgpBind, got v4=%d v6=%d", v4Count, v6Count)
	}

	// 2. Dynamically bind a pure-L3 VRF (Bridge == nil) via VrfBgpServer.
	bindResp, err := vrfBgpSrv.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "vrf-l3",
			Families: map[string]*v1.VrfBgpFamily{
				"evpn":  {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: tenantRT, Direction: "import"}}},
				"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: tenantRT, Direction: "import"}}},
			},
		}},
	}))
	if err != nil || len(bindResp.Msg.Errors) != 0 {
		t.Fatalf("VrfBgpBind: resp=%+v err=%v", bindResp, err)
	}
	l3VRFID, ok := vrfMgr.VRF().IDForName("vrf-l3")
	if !ok || l3VRFID == 0 {
		t.Fatalf("expected non-zero vrf_id for pure-L3 vrf-l3, got id=%d ok=%v", l3VRFID, ok)
	}

	var v4OK, v6OK bool
	var v4PolicyID uint32
	applier.Locked(func() {
		if tr, ok := dp.HeadendV4(l3VRFID, rt5V4Prefix); ok && tr != nil {
			v4OK = true
			v4PolicyID = tr.PolicyId
		}
		if tr, ok := dp.HeadendV6(l3VRFID, rt5V6Prefix); ok && tr != nil {
			v6OK = true
		}
	})
	if !v4OK || !v6OK {
		t.Fatalf("dynamic pure-L3 VrfBgpBind replay did not install RT5 triggers: v4=%v v6=%v", v4OK, v6OK)
	}
	if v4PolicyID == 0 {
		t.Errorf("colored EVPN RT5 trigger PolicyId = 0, want non-zero SR Policy steering")
	}

	// 3. PE1 advertises VPNv4 for the SAME prefix -> 2-path ECMP.
	if _, err := routeSrv1.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{
		Routes: []*v1.BgpVpnRoute{{
			Family: "vpnv4", Prefix: rt5V4Prefix, Rd: "65001:200",
			RouteTargets: []string{tenantRT}, Srv6Sid: vpnV4SID, NextHop: pe1NH,
		}},
	})); err != nil {
		t.Fatalf("BgpAdvertiseVpn: %v", err)
	}
	waitCond(t, 10*time.Second, "2-path ECMP (RT5 + VPNv4)", func() bool {
		ok := false
		applier.Locked(func() {
			if tr, found := dp.HeadendV4(l3VRFID, rt5V4Prefix); found && tr != nil {
				ok = len(dp.EcmpGroup(tr.GroupId)) == 2
			}
		})
		return ok
	})

	// 4. Withdraw ONLY VPNv4 -> RT5 path survives intact.
	if _, err := routeSrv1.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{
		Keys: []*v1.BgpRouteKey{{Family: "vpnv4", Prefix: rt5V4Prefix, Rd: "65001:200"}},
	})); err != nil {
		t.Fatalf("BgpWithdraw VPNv4: %v", err)
	}
	waitCond(t, 10*time.Second, "1-path RT5 survivor after VPNv4 withdraw", func() bool {
		ok := false
		applier.Locked(func() {
			tr, found := dp.HeadendV4(l3VRFID, rt5V4Prefix)
			if !found || tr == nil {
				return
			}
			g := dp.EcmpGroup(tr.GroupId)
			ok = len(g) == 1 && netip.AddrFrom16(g[0].Entry.DstAddr) == netip.MustParseAddr(rt5V4SID)
		})
		return ok
	})

	checkImports := func(want uint64) {
		waitCond(t, 10*time.Second, "EVPN peer and applier path counts", func() bool {
			peers, err := pe2.Peers(ctx)
			if err != nil || len(peers) != 1 || applier.ImportStats().RT5 != int(want) {
				return false
			}
			for _, f := range peers[0].Families {
				if f.Family == bgp.FamilyEVPN {
					return f.Received == want && f.RestartPhase == "idle"
				}
			}
			return false
		})
	}
	checkImports(2)
	// 5. Restart persistence: reload state.json into fresh ResourceManager + PE1
	// session + BgpRouteServer and verify Restore re-advertises both RT5 prefixes.
	_ = pe1.Stop(ctx)
	checkImports(0)
	resMgr2, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload ResourceManager: %v", err)
	}
	saved := resMgr2.RuntimeBgpRoutes()
	if saved == nil || len(saved.EvpnPrefix) != 2 {
		t.Fatalf("persisted EvpnPrefix = %+v, want 2 routes", saved)
	}
	pe1Restarted := gobgp.NewSession(zap.NewNop())
	if err := pe1Restarted.Start(ctx, bgp.GlobalConfig{
		LocalASN: asn, RouterID: "10.0.0.1", ListenPort: pe1RestartPt,
	}); err != nil {
		t.Fatalf("restarted PE1 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe1Restarted.Stop(ctx) })
	routeSrv2 := server.NewBgpRouteServer(pe1Restarted.AsProducer(gobgp.ProducerOperator), pe1Restarted, pe1Restarted.AsEVPNProducer(gobgp.ProducerOperator), pe1Restarted, nil, nil)
	routeSrv2.SetStore(resMgr2)
	if err := routeSrv2.Restore(ctx, saved); err != nil {
		t.Fatalf("BgpRouteServer.Restore: %v", err)
	}

	if err := pe1Restarted.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.4", PeerASN: asn, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("pe1Restarted AddPeer: %v", err)
	}
	pe3 := gobgp.NewSession(zap.NewNop())
	if err := pe3.Start(ctx, bgp.GlobalConfig{
		LocalASN: asn, RouterID: "10.0.0.5", ListenPort: pe3Port,
	}); err != nil {
		t.Fatalf("PE3 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe3.Stop(ctx) })
	if err := pe3.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.4", PeerASN: asn, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE3 AddPeer: %v", err)
	}
	_ = startIBGPRR(t, asn, rrRestartPt, "127.0.0.4", []rrClient{
		{addr: "127.0.0.1", port: uint32(pe1RestartPt)},
		{addr: "127.0.0.5", port: uint32(pe3Port)},
	})
	waitPeerEstablished(t, pe1Restarted)
	waitPeerEstablished(t, pe3)

	waitCond(t, 10*time.Second, "PE3 receives both restored RT5 routes", func() bool {
		got := map[string]bool{}
		_ = pe3.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if ev.EVPN != nil && ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix {
				got[ev.EVPN.Prefix] = true
			}
		})
		return got[rt5V4Prefix] && got[rt5V6Prefix]
	})
}

type rrClient struct {
	addr string
	port uint32
}

func startIBGPRR(t *testing.T, asn uint32, listenPort int32, localAddr string, clients []rrClient) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	rr := gobgpsrv.NewBgpServer()
	go rr.Serve()
	t.Cleanup(func() { rr.Stop() })
	if err := rr.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{
			Asn: asn, RouterId: localAddr, ListenPort: listenPort,
		},
	}); err != nil {
		t.Fatalf("RR StartBgp: %v", err)
	}
	fams := []*gobgpapi.AfiSafi{
		{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_L2VPN, Safi: gobgpapi.Family_SAFI_EVPN}}},
		{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}}},
		{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_MPLS_VPN}}},
	}
	for _, c := range clients {
		if err := rr.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
			Conf: &gobgpapi.PeerConf{NeighborAddress: c.addr, PeerAsn: asn},
			Transport: &gobgpapi.Transport{
				RemoteAddress: c.addr, RemotePort: c.port, LocalAddress: localAddr,
			},
			RouteReflector: &gobgpapi.RouteReflector{
				RouteReflectorClient:    true,
				RouteReflectorClusterId: localAddr,
			},
			Timers:   &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1}},
			AfiSafis: fams,
		}}); err != nil {
			t.Fatalf("RR AddPeer(%s:%d): %v", c.addr, c.port, err)
		}
	}
	return rr
}

func waitPeerEstablished(t *testing.T, s *gobgp.Session) {
	t.Helper()
	waitCond(t, 10*time.Second, "BGP session ESTABLISHED", func() bool {
		peers, err := s.Peers(context.Background())
		return err == nil && len(peers) > 0 && peers[0].SessionState == "established"
	})
}

func waitCond(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
