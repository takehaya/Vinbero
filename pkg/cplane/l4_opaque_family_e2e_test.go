package cplane

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

var (
	opaqueWasmOnce sync.Once
	opaqueWasmBin  []byte
	opaqueWasmErr  error
)

func buildOpaquePluginWasm(t *testing.T) []byte {
	t.Helper()
	opaqueWasmOnce.Do(func() {
		tmp, err := os.MkdirTemp("", "vinbero-opaque-wasm-*")
		if err != nil {
			opaqueWasmErr = err
			return
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		outPath := filepath.Join(tmp, "opaque.wasm")
		cmd := exec.Command("go", "build", "-buildmode=c-shared", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", outPath, "./testdata/cplane-opaque-safi")
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
		if output, err := cmd.CombinedOutput(); err != nil {
			opaqueWasmErr = &exec.Error{Name: "go build wasip1/wasm: " + string(output), Err: err}
			return
		}
		opaqueWasmBin, opaqueWasmErr = os.ReadFile(outPath)
	})
	if opaqueWasmErr != nil {
		t.Fatalf("build opaque plugin wasm: %v", opaqueWasmErr)
	}
	return opaqueWasmBin
}

// TestL4OpaqueFamilyWasmRouteReflectorE2E proves end-to-end across 3 real TCP
// BGP speakers (PE-A <-> GoBGP RR <-> PE-B) running compiled WASM plugins:
//  1. Coexistence: standard vpnv4 (1/128) and custom MUP-class slice_session_v4
//     (1/220) negotiate and exchange routes simultaneously on the same sessions.
//  2. L4 + L1 synthesis: PE-A WASM plugin allocates a /64 LocalSID (AL=32) and
//     originates slice_session_v4 for 10.200.1.0/24 [QFI=5, Arg=0x11112222];
//     PE-B WASM plugin synthesizes fd00:1:1:1:1111:2222:: in headend_v4_map.
//  3. Composite RouteKey in-place replacement: PE-A updates non-key session
//     fields [QFI=9, Arg=0x33334444] for the same (RD, 10.200.1.0/24); GoBGP
//     RIB keeps destination count == 1 (no phantom duplicate) and PE-B updates
//     headend_v4_map to fd00:1:1:1:3333:4444::.
//  4. Withdrawal: PE-A withdraws -> MP_UNREACH_NLRI (1/220) clears PE-B's
//     headend_v4_map and RIB.
func TestL4OpaqueFamilyWasmRouteReflectorE2E(t *testing.T) {
	ctx := context.Background()
	spec := registerTestSliceSessionFamily(t)
	wasmBytes := buildOpaquePluginWasm(t)

	portA := reserveFreeLoopbackPort(t)
	portB := reserveFreeLoopbackPort(t)

	// --- PE-A BGP session (vpnv4 + slice_session_v4) ---
	sessA := gobgp.NewSession(zap.NewNop())
	if err := sessA.Start(ctx, bgp.GlobalConfig{
		LocalASN: 65000, RouterID: "10.0.0.1", ListenPort: portA,
		OpaqueFamilies: []bgp.OpaqueFamilySpec{spec},
	}); err != nil {
		t.Fatalf("PE-A Start: %v", err)
	}
	t.Cleanup(func() { _ = sessA.Stop(ctx) })
	if err := sessA.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65000, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyVPNv4, spec.Name},
	}); err != nil {
		t.Fatalf("PE-A AddPeer: %v", err)
	}

	// --- PE-B BGP session (vpnv4 + slice_session_v4) ---
	sessB := gobgp.NewSession(zap.NewNop())
	if err := sessB.Start(ctx, bgp.GlobalConfig{
		LocalASN: 65000, RouterID: "10.0.0.2", ListenPort: portB,
		OpaqueFamilies: []bgp.OpaqueFamilySpec{spec},
	}); err != nil {
		t.Fatalf("PE-B Start: %v", err)
	}
	t.Cleanup(func() { _ = sessB.Stop(ctx) })
	if err := sessB.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65000, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30, Families: []bgp.Family{bgp.FamilyVPNv4, spec.Name},
	}); err != nil {
		t.Fatalf("PE-B AddPeer: %v", err)
	}

	// --- Route Reflector (configured with vpnv4 + opaque framing for 1/220) ---
	rr := gobgpsrv.NewBgpServer()
	go rr.Serve()
	t.Cleanup(func() { rr.Stop() })
	if err := rr.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65000, RouterId: "10.255.0.254", ListenPort: -1},
	}); err != nil {
		t.Fatalf("RR StartBgp: %v", err)
	}
	rrAfiSafis := []*gobgpapi.AfiSafi{
		{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}, Enabled: true}},
		{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_Afi(spec.AFI), Safi: gobgpapi.Family_Safi(spec.SAFI)}, Enabled: true}},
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
			AfiSafis: rrAfiSafis,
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

	// --- PE-B Demux + vpnv4 observer + WASM Receiver Manager ---
	claimsB := demux.NewClaimRegistry(nil)
	dmxB := demux.New(sessB, sessB, zap.NewNop())
	dmxB.SetClaimRegistry(claimsB)
	if err := dmxB.Start(); err != nil {
		t.Fatalf("PE-B demux start: %v", err)
	}
	t.Cleanup(func() { dmxB.Stop() })

	var (
		vpnMu       sync.Mutex
		sawVPNRoute bool
	)
	cancelObs, err := dmxB.Register("vpn-coexistence-observer", []bgp.Family{bgp.FamilyVPNv4}, func(ev bgp.RouteEvent) {
		if !ev.IsWithdraw && ev.VPN != nil && ev.VPN.Prefix == "10.10.0.0/24" {
			vpnMu.Lock()
			sawVPNRoute = true
			vpnMu.Unlock()
		}
	})
	if err != nil {
		t.Fatalf("register vpn observer: %v", err)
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
		Logger:      zap.NewNop(),
	}))
	if err != nil {
		t.Fatalf("PE-B NewManager: %v", err)
	}
	defer mgrB.Close(ctx)

	recvCaps, err := wasm.ParseCapabilities([]string{"headend"})
	if err != nil {
		t.Fatalf("recv caps: %v", err)
	}
	recvScope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.200.0.0/16"}})
	if err != nil {
		t.Fatalf("recv scope: %v", err)
	}
	recvCfg, _ := json.Marshal(map[string]any{
		"family":   string(spec.Name),
		"behavior": 0xFF50,
	})
	if err := mgrB.Register(ctx, exampleRegistration(Registration{
		Name:         "l4-recv",
		Module:       wasmBytes,
		Config:       recvCfg,
		Families:     []bgp.Family{spec.Name},
		Behaviors:    []uint16{0xFF50},
		Capabilities: recvCaps,
		Scope:        recvScope,
	})); err != nil {
		t.Fatalf("PE-B Register WASM plugin: %v", err)
	}

	// --- 1. Coexistence check: originate a standard vpnv4 route from PE-A ---
	if err := sessA.Advertise(ctx, bgp.VPNRoute{
		Family:  bgp.FamilyVPNv4,
		RD:      "65000:10",
		Prefix:  "10.10.0.0/24",
		RTs:     []string{"65000:10"},
		SRv6SID: "fd00:1:1::10",
		NextHop: "fd00:1::1",
	}); err != nil {
		t.Fatalf("PE-A Advertise vpnv4: %v", err)
	}
	waitUntil(t, "PE-B receives standard vpnv4 coexistence route", 10*time.Second, func() bool {
		vpnMu.Lock()
		defer vpnMu.Unlock()
		return sawVPNRoute
	})

	// --- PE-A WASM Sender Manager ---
	locA := argumentTestLocators(t)
	vrfA := vrfbgp.NewManager()
	if err := vrfA.Bind(vrfbgp.Binding{
		VRFName: "vpn-a",
		RD:      "65000:100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			spec.Name: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("PE-A vrfbgp bind: %v", err)
	}

	sidOpsA := newFakeSIDOps()
	mgrA, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source:       newFakeSource(),
		Claims:       newFakeClaims(),
		Headend:      newFakeHeadendOps(),
		Advertiser:   sessA,
		Locators:     locA,
		SIDFunctions: sidOpsA,
		EncapSource:  testEncapSource,
		LocatorInfo:  locA,
		VRFBindings:  vrfA,
		Logger:       zap.NewNop(),
	}))
	if err != nil {
		t.Fatalf("PE-A NewManager: %v", err)
	}
	defer mgrA.Close(ctx)

	sendCaps, err := wasm.ParseCapabilities([]string{"advertise", "local_sid"})
	if err != nil {
		t.Fatalf("send caps: %v", err)
	}
	sendScope, err := ParseScope(ScopeSpec{
		Locators:       []string{"main"},
		VRFs:           []string{"vpn-a"},
		EndpointSlots:  []uint32{33},
		OpaqueFamilies: []string{string(spec.Name)},
	})
	if err != nil {
		t.Fatalf("send scope: %v", err)
	}

	registerSender := func(sessions []map[string]any) {
		t.Helper()
		cfgBytes, err := json.Marshal(map[string]any{
			"family":        string(spec.Name),
			"behavior":      0xFF50,
			"locator":       "main",
			"vrf":           "vpn-a",
			"endpoint_slot": 33,
			"argument_len":  32,
			"next_hop":      "fd00:1::1",
			"sessions":      sessions,
		})
		if err != nil {
			t.Fatalf("marshal sender config: %v", err)
		}
		if err := mgrA.Register(ctx, exampleRegistration(Registration{
			Name:         "l4-send",
			Module:       wasmBytes,
			Config:       cfgBytes,
			Behaviors:    []uint16{0xFF50},
			Capabilities: sendCaps,
			Scope:        sendScope,
		})); err != nil {
			t.Fatalf("PE-A Register WASM sender: %v", err)
		}
	}

	headendSegment := func(prefix string) (netip.Addr, bool) {
		entry, ok := headendB.getV4(prefix)
		if !ok || entry.NumSegments != 1 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16(entry.Segments[0]), true
	}

	countRRDest := func() int {
		n := 0
		_ = rr.ListPath(apiutil.ListPathRequest{
			TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL,
			Family:    gp.NewFamily(spec.AFI, spec.SAFI),
		}, func(_ gp.NLRI, paths []*apiutil.Path) {
			if len(paths) > 0 {
				n++
			}
		})
		return n
	}

	// --- 2. Originate initial slice_session_v4 [QFI=5, Arg=0x11112222] ---
	registerSender([]map[string]any{{
		"prefix":      "10.200.1.0/24",
		"qfi":         5,
		"session_arg": uint32(0x11112222),
	}})

	waitUntil(t, "PE-B installs headend_v4 fd00:1:1:1:1111:2222::", 10*time.Second, func() bool {
		seg, ok := headendSegment("10.200.1.0/24")
		return ok && seg == netip.MustParseAddr("fd00:1:1:1:1111:2222::")
	})
	if got := countRRDest(); got != 1 {
		t.Fatalf("RR opaque destination count after initial advertise = %d, want 1", got)
	}

	// --- 3. Update non-key session parameters [QFI=9, Arg=0x33334444] ---
	// Composite RouteKey must replace the single RIB destination in-place (no duplicate).
	registerSender([]map[string]any{{
		"prefix":      "10.200.1.0/24",
		"qfi":         9,
		"session_arg": uint32(0x33334444),
	}})

	waitUntil(t, "PE-B updates headend_v4 in-place to fd00:1:1:1:3333:4444::", 10*time.Second, func() bool {
		seg, ok := headendSegment("10.200.1.0/24")
		return ok && seg == netip.MustParseAddr("fd00:1:1:1:3333:4444::")
	})
	if got := countRRDest(); got != 1 {
		t.Fatalf("RR opaque destination count after non-key update = %d, want 1 (in-place replacement)", got)
	}

	// --- 4. Withdraw -> PE-B clears headend_v4 and RR RIB becomes empty ---
	if err := mgrA.Unregister(ctx, "l4-send"); err != nil {
		t.Fatalf("PE-A Unregister: %v", err)
	}
	waitUntil(t, "PE-B withdraws 10.200.1.0/24 from headend_v4", 10*time.Second, func() bool {
		_, ok := headendSegment("10.200.1.0/24")
		return !ok
	})
	waitUntil(t, "RR opaque RIB becomes empty after withdrawal", 10*time.Second, func() bool {
		return countRRDest() == 0
	})
}
