package cplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// bgpPortStartAttempts bounds how many ports startBGPWithFreePort tries. The
// reservation and gobgp's bind are two separate steps, and only the retry
// covers the window between them; a port taken on every one of this many
// reservations is not a race but a broken test host.
const bgpPortStartAttempts = 10

// reserveBGPListenPort returns a TCP port free on every local address, the
// scope gobgp binds a BGP listener in (0.0.0.0 and ::). The port is free only
// until the reserved listener closes: any other binder can take it before
// gobgp does, which is what startBGPWithFreePort retries.
func reserveBGPListenPort(t *testing.T) int32 {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("reserve BGP listen port: %v", err)
	}
	port := int32(ln.Addr().(*net.TCPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatalf("release reserved port %d: %v", port, err)
	}
	return port
}

// startBGPWithFreePort starts a gobgp Session with cfg on a reserved port.
// firstPort, when non-zero, is tried before reserving anything so a test can
// hand over a port it holds itself. When Start fails only because the port was
// taken in the window between reservation and bind, the helper reserves
// another port and starts a new Session, up to bgpPortStartAttempts attempts;
// any other error fails the test at once. It returns the started session, which
// is stopped when the test ends, and the port it listens on, which a peer has to
// be configured with only after this returns.
func startBGPWithFreePort(t *testing.T, ctx context.Context, cfg bgp.GlobalConfig, firstPort int32) (*gobgp.Session, int32) {
	t.Helper()
	port := firstPort
	if port == 0 {
		port = reserveBGPListenPort(t)
	}
	var startErr error
	for attempt := 0; attempt < bgpPortStartAttempts; attempt++ {
		sess := gobgp.NewSession(zap.NewNop())
		cfg.ListenPort = port
		if err := sess.Start(ctx, cfg); err != nil {
			if !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("start BGP session on port %d: %v", port, err)
			}
			startErr = err
			port = reserveBGPListenPort(t)
			continue
		}
		t.Cleanup(func() { _ = sess.Stop(ctx) })
		return sess, port
	}
	t.Fatalf("start BGP session: port still in use after %d attempts: %v", bgpPortStartAttempts, startErr)
	return nil, 0
}

// TestBGPStartRetriesPortTakenBeforeBind holds a port, hands it to
// startBGPWithFreePort as the one to try first, and checks that the session
// ends up on another port. Reaching the assertion means Start failed with an
// error errors.Is matches against syscall.EADDRINUSE; any other error fails the
// test inside the helper.
func TestBGPStartRetriesPortTakenBeforeBind(t *testing.T) {
	ctx := context.Background()
	held, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("hold port: %v", err)
	}
	defer func() { _ = held.Close() }()
	heldPort := int32(held.Addr().(*net.TCPAddr).Port)

	sess, port := startBGPWithFreePort(t, ctx, bgp.GlobalConfig{
		LocalASN: 65000, RouterID: "10.0.0.9",
	}, heldPort)
	if sess == nil {
		t.Fatal("startBGPWithFreePort returned no session")
	}
	if port == heldPort {
		t.Fatalf("session listens on held port %d, want a port reserved after the retry", port)
	}
}

func waitUntil(t *testing.T, desc string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, desc)
}

// TestL2MetadataTraversesUnmodifiedRouteReflector proves end-to-end across
// real TCP BGP sessions (PE-A <-> unmodified GoBGP RR <-> PE-B) that a plugin
// combining L0 (custom behavior 0x8001), L1 (parameterized /64 LocalSID +
// SID Structure 32/16/16/32 + headend 32-bit argument embedding), and L2
// (scope-authorized Prefix-SID Sub-Sub-TLV 252 + RFC 8092 Large Community
// 65000:100:200) traverses an unmodified iBGP Route Reflector intact and
// converges cleanly on both advertisement and withdrawal.
func TestL2MetadataTraversesUnmodifiedRouteReflector(t *testing.T) {
	ctx := context.Background()

	// --- PE-A BGP session (passive on loopback, peered with RR 127.0.0.1) ---
	sessA, portA := startBGPWithFreePort(t, ctx, bgp.GlobalConfig{
		LocalASN: 65000, RouterID: "10.0.0.1",
	}, 0)
	if err := sessA.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65000, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyVPNv4},
	}); err != nil {
		t.Fatalf("PE-A AddPeer: %v", err)
	}

	// --- PE-B BGP session (passive on loopback, peered with RR 127.0.0.1) ---
	sessB, portB := startBGPWithFreePort(t, ctx, bgp.GlobalConfig{
		LocalASN: 65000, RouterID: "10.0.0.2",
	}, 0)
	if err := sessB.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65000, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyVPNv4},
	}); err != nil {
		t.Fatalf("PE-B AddPeer: %v", err)
	}

	// --- Unmodified GoBGP Route Reflector (zero plugin awareness) ---
	rr := gobgpsrv.NewBgpServer()
	go rr.Serve()
	t.Cleanup(func() { rr.Stop() })
	if err := rr.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65000, RouterId: "10.255.0.254", ListenPort: -1},
	}); err != nil {
		t.Fatalf("RR StartBgp: %v", err)
	}
	addRRClient := func(addr string, port int32) {
		t.Helper()
		if err := rr.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
			Conf: &gobgpapi.PeerConf{NeighborAddress: addr, PeerAsn: 65000},
			Transport: &gobgpapi.Transport{
				RemoteAddress: addr, RemotePort: uint32(port), LocalAddress: "127.0.0.1",
			},
			RouteReflector: &gobgpapi.RouteReflector{
				RouteReflectorClient:    true,
				RouteReflectorClusterId: "10.255.0.254",
			},
			AfiSafis: []*gobgpapi.AfiSafi{{Config: &gobgpapi.AfiSafiConfig{
				Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN},
			}}},
		}}); err != nil {
			t.Fatalf("RR AddPeer(%s:%d): %v", addr, port, err)
		}
	}
	addRRClient("127.0.0.2", portA)
	addRRClient("127.0.0.3", portB)

	waitUntil(t, "both RR client sessions ESTABLISHED", 20*time.Second, func() bool {
		established := 0
		err := rr.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
			if p.GetState().GetSessionState() == gobgpapi.PeerState_SESSION_STATE_ESTABLISHED {
				established++
			}
		})
		return err == nil && established == 2
	})

	// --- PE-B Demux + Observer + WASM customcontroller Manager ---
	claimsB := demux.NewClaimRegistry(nil)
	dmxB := demux.New(sessB, sessB, zap.NewNop())
	dmxB.SetClaimRegistry(claimsB)
	if err := dmxB.Start(); err != nil {
		t.Fatalf("PE-B demux start: %v", err)
	}
	t.Cleanup(func() { dmxB.Stop() })

	var (
		obsMu      sync.Mutex
		observedEv *bgp.RouteEvent
	)
	cancelObs, err := dmxB.Register("rr-observer", []bgp.Family{bgp.FamilyVPNv4}, func(ev bgp.RouteEvent) {
		if ev.IsWithdraw || ev.VPN == nil || ev.VPN.Prefix != "10.99.0.0/24" {
			return
		}
		cp := ev
		obsMu.Lock()
		observedEv = &cp
		obsMu.Unlock()
	})
	if err != nil {
		t.Fatalf("register observer: %v", err)
	}
	t.Cleanup(cancelObs)

	headendB := newFakeHeadendOps()
	mgrB, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source:      dmxB,
		Claims:      claimsB,
		Headend:     headendB,
		EncapSource: testEncapSource,
		LocatorInfo: testLocators(),
		VRFBindings: testBindings(),
	}))
	if err != nil {
		t.Fatalf("manager B: %v", err)
	}
	defer mgrB.Close(ctx)

	capsB, err := wasm.ParseCapabilities([]string{"headend"})
	if err != nil {
		t.Fatal(err)
	}
	scopeB, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	cfgB, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"routing": map[string]any{
			"headend_prefixes":       []string{"10.0.0.0/8"},
			"headend_argument_len":   32,
			"headend_argument":       uint64(0x12345678),
			"match_sub_sub_tlv_type": 252,
			"match_large_community":  "65000:100:200",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrB.Register(ctx, exampleRegistration(Registration{
		Name:         "pe-b-rr",
		Module:       examplePlugin(t),
		Config:       cfgB,
		Behaviors:    []uint16{0x8001},
		Capabilities: capsB,
		Scope:        scopeB,
	})); err != nil {
		t.Fatalf("register PE-B: %v", err)
	}

	// --- PE-A WASM customcontroller Manager connected to real sessA ---
	locMgrA := argumentTestLocators(t)
	sidOpsA := newFakeSIDOps()
	mgrA, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source:       newFakeSource(),
		Claims:       newFakeClaims(),
		Headend:      newFakeHeadendOps(),
		Advertiser:   sessA,
		Locators:     locMgrA,
		SIDFunctions: sidOpsA,
		EncapSource:  testEncapSource,
		LocatorInfo:  locMgrA,
		VRFBindings:  testBindings(),
	}))
	if err != nil {
		t.Fatalf("manager A: %v", err)
	}
	defer mgrA.Close(ctx)

	capsA, err := wasm.ParseCapabilities([]string{"headend", "advertise", "local_sid"})
	if err != nil {
		t.Fatal(err)
	}
	scopeA, err := ParseScope(ScopeSpec{
		Locators:             []string{"main"},
		VRFs:                 []string{testVRF},
		EndpointSlots:        []uint32{33},
		HeadendPrefixes:      []string{"10.0.0.0/8"},
		PrefixSIDSubSubTLVs:  []uint32{252},
		LargeCommunityAdmins: []uint32{65000},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgA, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"routing": map[string]any{
			"prefix":       "10.99.0.0/24",
			"next_hop":     "2001:db8::1",
			"argument_len": 32,
			"prefix_sid_sub_sub_tlvs": []map[string]any{
				{"type": 252, "value_hex": "deadbeef"},
			},
			"large_communities": []string{"65000:100:200"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrA.Register(ctx, exampleRegistration(Registration{
		Name:         "pe-a-rr",
		Module:       examplePlugin(t),
		Config:       cfgA,
		Behaviors:    []uint16{0x8001},
		Capabilities: capsA,
		Scope:        scopeA,
	})); err != nil {
		t.Fatalf("register PE-A: %v", err)
	}

	// 1. Verify the reflected route arrives on PE-B from RR (127.0.0.1) with
	// L0 (0x8001), L1 (SID Structure 32/16/16/32), and L2 (Sub-Sub-TLV 252 +
	// Large Community 65000:100:200) completely intact.
	waitUntil(t, "PE-B observes reflected L0+L1+L2 route from unmodified RR", 15*time.Second, func() bool {
		obsMu.Lock()
		defer obsMu.Unlock()
		return observedEv != nil
	})
	obsMu.Lock()
	ev := *observedEv
	obsMu.Unlock()

	if ev.Source.Peer != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("reflected peer = %v, want RR 127.0.0.1", ev.Source.Peer)
	}
	if ev.EndpointBehavior != 0x8001 {
		t.Fatalf("reflected EndpointBehavior = 0x%x, want 0x8001", ev.EndpointBehavior)
	}
	wantSt := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	if ev.VPN == nil || ev.VPN.SIDStructure != wantSt {
		t.Fatalf("reflected SIDStructure = %+v, want %+v", ev.VPN, wantSt)
	}
	if len(ev.PrefixSIDSubSubTLVs) != 1 || ev.PrefixSIDSubSubTLVs[0].Type != 252 ||
		!bytes.Equal(ev.PrefixSIDSubSubTLVs[0].Value, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("reflected PrefixSIDSubSubTLVs = %+v, want type=252 value=deadbeef", ev.PrefixSIDSubSubTLVs)
	}
	wantLCs := []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}}
	if !reflect.DeepEqual(ev.LargeCommunities, wantLCs) {
		t.Fatalf("reflected LargeCommunities = %+v, want %+v", ev.LargeCommunities, wantLCs)
	}

	// 2. Verify PE-B's WASM plugin matched both L2 predicates and programmed
	// headend_v4_map with the L1 32-bit argument embedded in the SID.
	waitUntil(t, "PE-B WASM plugin installs headend for 10.99.0.0/24", 15*time.Second, func() bool {
		_, ok := headendB.getV4("10.99.0.0/24")
		return ok
	})
	entry, ok := headendB.getV4("10.99.0.0/24")
	if !ok {
		t.Fatal("missing headend entry on PE-B")
	}
	wantSeg := netip.MustParseAddr("fd00:1:1:1:1234:5678::")
	if got := netip.AddrFrom16(entry.Segments[0]); got != wantSeg {
		t.Fatalf("PE-B headend segment = %s, want %s", got, wantSeg)
	}

	// 3. Unregister PE-A's plugin and verify withdrawal traverses RR and clears PE-B.
	if err := mgrA.Unregister(ctx, "pe-a-rr"); err != nil {
		t.Fatalf("unregister PE-A: %v", err)
	}
	waitUntil(t, "PE-B withdraws 10.99.0.0/24 after PE-A unregister", 15*time.Second, func() bool {
		_, ok := headendB.getV4("10.99.0.0/24")
		return !ok
	})
}
