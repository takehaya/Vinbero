package gobgp_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// memFIB records kernel unicast FIB routes in memory so the live test verifies
// unicast GR retention/sweep without modifying host routing tables.
type memFIB struct {
	mu     sync.Mutex
	routes map[netip.Prefix]fib.Route
}

func newMemFIB() *memFIB {
	return &memFIB{routes: make(map[netip.Prefix]fib.Route)}
}

func (f *memFIB) Add(r fib.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[r.Prefix.Masked()] = r
	return nil
}

func (f *memFIB) Delete(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.routes, p.Masked())
	return nil
}

func (f *memFIB) List() ([]fib.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fib.Route, 0, len(f.routes))
	for _, r := range f.routes {
		out = append(out, r)
	}
	return out, nil
}

func (f *memFIB) has(prefix string) bool {
	p := netip.MustParsePrefix(prefix).Masked()
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.routes[p]
	return ok
}

type liveGRResolver struct {
	vrfIfindex    map[string]uint32
	vrfTable      map[string]uint32
	bridgeIfindex map[uint16]uint32
}

func (r liveGRResolver) Resolve(name string) (uint32, uint32, error) {
	idx, ok := r.vrfIfindex[name]
	if !ok {
		return 0, 0, fmt.Errorf("vrf %q not found", name)
	}
	return idx, r.vrfTable[name], nil
}

func (r liveGRResolver) ResolveBridge(bdID uint16) (uint32, bool) {
	idx, ok := r.bridgeIfindex[bdID]
	return idx, ok
}

type liveSIDRecordStore struct {
	mu   sync.Mutex
	recs []export.ServiceSIDRecord
}

func (s *liveSIDRecordStore) ServiceSIDRecords() []export.ServiceSIDRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.recs)
}

func (s *liveSIDRecordStore) SaveServiceSIDRecords(recs []export.ServiceSIDRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = slices.Clone(recs)
	return nil
}

func newLiveGRVRFManager(t *testing.T, vrfIfindex, sviIfindex uint32) (*vrfbgp.Manager, uint32) {
	t.Helper()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetDevice("tenant-a", vrf.Device{TableID: 100, Ifindex: vrfIfindex}); err != nil {
		t.Fatalf("SetDevice: %v", err)
	}
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: sviIfindex}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00",
		AnycastIPv4: "10.10.0.1/24", AnycastIPv6: "2001:db8:10::1/64",
		ArpNdSuppression: true,
	}); err != nil {
		t.Fatalf("SetIRB: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-100", RD: "65002:100", DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: "65000:100", Direction: vrfbgp.DirectionBoth},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind evi-100: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "tenant-a", RD: "65002:200", DefaultLocator: "LOC1",
		Redistribute: []string{"connected"},
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionBoth}}},
			bgp.FamilyVPNv6: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionBoth}}},
			bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("Bind tenant-a: %v", err)
	}
	l3ID, ok := vm.VRF().IDForName("tenant-a")
	if !ok || l3ID == 0 {
		t.Fatalf("tenant-a VRF ID missing")
	}
	return vm, l3ID
}

func newLiveGRLocatorManager(t *testing.T) *locator.Manager {
	t.Helper()
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:2:2::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xFFFE,
	}); err != nil {
		t.Fatalf("locator Add: %v", err)
	}
	return locs
}

func startLiveHelperSession(
	t *testing.T,
	localAddr string,
	localASN uint32,
	routerID string,
	listenPort int32,
	peerAddr string,
	peerPort uint16,
	peerASN uint32,
	fams []bgp.Family,
	gr *bgp.GracefulRestart,
) *gobgp.Session {
	t.Helper()
	ctx := context.Background()
	s := gobgp.NewSession(zap.NewNop())
	if err := s.Start(ctx, bgp.GlobalConfig{
		LocalASN: localASN, RouterID: routerID, ListenPort: listenPort,
	}); err != nil {
		t.Fatalf("helper Start(%s): %v", localAddr, err)
	}
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: peerAddr, LocalAddress: localAddr, RemotePort: peerPort,
		PeerASN: peerASN, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: fams, GracefulRestart: gr,
	}); err != nil {
		_ = s.Stop(ctx)
		t.Fatalf("helper AddPeer(%s): %v", peerAddr, err)
	}
	return s
}

func findBdPeerIndexBySID(t *testing.T, m *bpf.MapOperations, bdID uint16, r bpf.BdPeerRange, sid string) (uint16, bool) {
	t.Helper()
	want := netip.MustParseAddr(sid).As16()
	peers, err := m.ListBdPeers()
	if err != nil {
		t.Fatalf("ListBdPeers: %v", err)
	}
	for k, e := range peers {
		if k.BdId == bdID && r.Contains(k.Index) && e.Segments[0] == want {
			return k.Index, true
		}
	}
	return 0, false
}

func findBdPeerIndexByESI(t *testing.T, m *bpf.MapOperations, bdID uint16, esi [bpf.ESILen]byte) (uint16, bool) {
	t.Helper()
	exts, err := m.ListBdPeerL2Ext()
	if err != nil {
		t.Fatalf("ListBdPeerL2Ext: %v", err)
	}
	for k, ext := range exts {
		if k.BdId == bdID && bpf.EsPeerRange.Contains(k.Index) && ext.Esi == esi {
			return k.Index, true
		}
	}
	return 0, false
}

func findActiveSidByAction(t *testing.T, m *bpf.MapOperations, action uint8) (netip.Addr, bool) {
	t.Helper()
	entries, err := m.ListSidFunctions()
	if err != nil {
		t.Fatalf("ListSidFunctions: %v", err)
	}
	for pfx, e := range entries {
		if e.Action == action {
			p, err := netip.ParsePrefix(pfx)
			if err == nil && p.Bits() == 128 {
				return p.Addr(), true
			}
		}
	}
	return netip.Addr{}, false
}

// TestLiveFullFamilyGRAndLLGR exercises real pinned bpffs + multi-speaker
// GoBGP TCP end-to-end across all built-in families (EVPN RT1/RT2/RT3/RT5 +
// Dual-TLV IRB, Colored VPNv4 + SR Policy, MUP T1ST/T2ST, IPv4/IPv6 Unicast)
// for both full-family Graceful Restart retention/sweep and RFC 9494 LLGR
// stale de-preference, NO_LLGR immediate withdraw, reconnect refresh, and LLGR
// expiry. Needs root + /sys/fs/bpf.
func TestLiveFullFamilyGRAndLLGR(t *testing.T) {
	t.Run("FullFamilyGracefulRestart_PinnedBPFFS", testLivePart1FullFamilyGR)
	t.Run("RFC9494_LLGR_TCPDropStaleDePreferenceAndExpiry", testLivePart2LLGR)
}

func testLivePart1FullFamilyGR(t *testing.T) {
	ctx := context.Background()
	liveGRSpeakerPort := gobgp.FreePort(t)
	liveGRHelperPortA, liveGRHelperPortB := gobgp.FreePort(t), gobgp.FreePort(t)
	pinDir := fmt.Sprintf("/sys/fs/bpf/vinbero_test_gr_%d_%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	pinCfg := &config.Config{}
	pinCfg.Setting.PinMaps = config.PinMapsConfig{Enabled: true, Path: pinDir}

	objs1, err := bpf.ReadCollection(nil, pinCfg)
	if err != nil {
		t.Skipf("pinned BPF collection load failed (needs root + /sys/fs/bpf): %v", err)
	}
	objs1Closed := false
	t.Cleanup(func() {
		if !objs1Closed {
			_ = objs1.Close()
		}
	})
	if !bpf.PinnedStateExists(pinCfg) {
		_ = objs1.Close()
		t.Fatal("PinnedStateExists = false after pinned ReadCollection")
	}
	m1 := bpf.NewMapOperations(objs1)

	statePath := filepath.Join(t.TempDir(), "state.json")
	resMgr1, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		_ = objs1.Close()
		t.Fatalf("NewResourceManager: %v", err)
	}
	// Create a real VRF + bridge SVI in an isolated netns (without moving the
	// GoBGP TCP speakers out of the host netns) plus an operator manual
	// NUD_PERMANENT entry (without NTF_EXT_LEARNED) to verify real kernel SVI
	// neighbor retention, in-place adoption, and post-EoR sweep across GR.
	sviNS, vrfIfindex, sviIfindex := createIsolatedGRSVI(t, "10.10.0.250", "02:fe:fe:fe:fe:fa")
	sviNeighOps := &nsIRBNeighOps{target: sviNS, inner: apply.NewNetlinkIRBNeighOps()}

	sidStore := &liveSIDRecordStore{}
	resolver := liveGRResolver{
		vrfIfindex:    map[string]uint32{"tenant-a": vrfIfindex},
		vrfTable:      map[string]uint32{"tenant-a": 100},
		bridgeIfindex: map[uint16]uint32{100: sviIfindex},
	}
	sharedFIB := newMemFIB()

	const (
		localASN  = 65002
		helperASN = 65001
	)
	allFams := slices.Clone(apply.GracefulRestartFamilies)
	grBoot1 := &bgp.GracefulRestart{
		RestartTimeSec:          120,
		Families:                allFams,
		LongLivedEnabled:        true,
		LongLivedRestartTimeSec: 3600,
		LongLivedFamilies:       allFams,
	}

	// Start Helper speaker A (127.0.0.2, AS 65001) for EVPN/VPNv4/VPNv6/SRPolicy/MUP/IPv6Unicast
	// and Helper speaker B (127.0.0.3, AS 65003) for IPv4Unicast.
	helper := startLiveHelperSession(t, "127.0.0.2", helperASN, "10.0.1.1", liveGRHelperPortA,
		"127.0.0.1", uint16(liveGRSpeakerPort), localASN, allFams, grBoot1)
	t.Cleanup(func() { _ = helper.Stop(ctx) })

	helperV4 := startRawIPv4UnicastHelper(t, "127.0.0.3", 65003, "10.0.1.3", liveGRHelperPortB,
		"127.0.0.1", uint32(liveGRSpeakerPort), localASN, 120, 3600)
	t.Cleanup(helperV4.Stop)

	// Helper advertises 2 routes per family (1 kept across restart, 1 withdrawn during restart).
	esiKept := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x00, 0x01}
	esiGone := [bpf.ESILen]byte{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x02}
	epPolicy := netip.MustParseAddr("2001:db8::9")

	// EVPN RT3 (flood [0..31])
	mustPushEVPNMcast := func(rd, origin, sid string) {
		if err := helper.PushEVPNInclusiveMulticast(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: rd, IPAddr: origin,
			RTs: []string{"65000:100"}, SRv6SID: sid, NextHop: "2001:db8::9",
		}); err != nil {
			t.Fatalf("PushEVPNInclusiveMulticast(%s): %v", rd, err)
		}
	}
	mustPushEVPNMcast("65001:10", "192.0.2.10", "fd00:9:9:10::")
	mustPushEVPNMcast("65001:11", "192.0.2.11", "fd00:9:9:11::")

	// EVPN RT1 (per-ES + per-EVI aliasing [32..63])
	mustPushRT1 := func(rd string, esi [bpf.ESILen]byte, sid string) {
		if err := helper.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: rd, EthernetTag: bgp.EVPNMaxEthernetTag,
			ESI: esi, RTs: []string{"65000:100"}, NextHop: "2001:db8::9",
		}); err != nil {
			t.Fatalf("PushEVPNEthernetAD per-ES(%s): %v", rd, err)
		}
		if err := helper.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: rd, EthernetTag: 0,
			ESI: esi, RTs: []string{"65000:100"}, SRv6SID: sid, NextHop: "2001:db8::9",
		}); err != nil {
			t.Fatalf("PushEVPNEthernetAD per-EVI(%s): %v", rd, err)
		}
	}
	mustPushRT1("65001:20", esiKept, "fd00:9:9:20::")
	mustPushRT1("65001:21", esiGone, "fd00:9:9:21::")

	// EVPN RT2 (unicast [64..127] + Dual-TLV IRB)
	mustPushRT2 := func(rd, mac, ip, l2SID, l3SID string) {
		if err := helper.PushEVPNMac(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: rd, MAC: mac, IPAddr: ip,
			RTs: []string{"65000:100", "65000:200"}, SRv6SID: l2SID, L3SRv6SID: l3SID,
			NextHop: "2001:db8::9",
		}); err != nil {
			t.Fatalf("PushEVPNMac(%s): %v", mac, err)
		}
	}
	mustPushRT2("65001:30", "02:00:00:00:00:30", "10.10.0.30", "fd00:9:9:30::", "fd00:9:9:3a::")
	mustPushRT2("65001:31", "02:00:00:00:00:31", "10.10.0.31", "fd00:9:9:31::", "fd00:9:9:3b::")

	// EVPN RT5
	for _, r := range []struct{ rd, pfx, sid string }{
		{"65001:40", "10.50.1.0/24", "fd00:9:9:40::"},
		{"65001:41", "10.50.2.0/24", "fd00:9:9:41::"},
	} {
		if err := helper.PushEVPNIPPrefix(ctx, bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: r.rd, Prefix: r.pfx,
			RTs: []string{"65000:200"}, L3SRv6SID: r.sid, NextHop: "2001:db8::9",
		}); err != nil {
			t.Fatalf("PushEVPNIPPrefix(%s): %v", r.pfx, err)
		}
	}

	// Colored SR Policy + Colored VPNv4
	for _, p := range []struct {
		color uint32
		seg   string
		pfx   string
		rd    string
		sid   string
	}{
		{100, "fc00:1::1", "10.60.1.0/24", "65001:60", "fd00:9:9:60::"},
		{200, "fc00:2::1", "10.60.2.0/24", "65001:61", "fd00:9:9:61::"},
	} {
		if err := helper.PushPolicy(ctx, bgp.SRPolicy{
			Color: p.color, Endpoint: epPolicy, AdvertiseNextHop: epPolicy,
			Candidates: []bgp.CandidatePath{{
				Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 100,
				SegmentList: []netip.Addr{netip.MustParseAddr(p.seg)},
			}},
		}); err != nil {
			t.Fatalf("PushPolicy(%d): %v", p.color, err)
		}
		if err := helper.Advertise(ctx, bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: p.pfx, RD: p.rd,
			RTs: []string{"65000:200"}, SRv6SID: p.sid, Color: p.color, NextHop: epPolicy.String(),
		}); err != nil {
			t.Fatalf("Advertise(%s): %v", p.pfx, err)
		}
	}

	// MUP T1ST downlink + T2ST uplink
	for _, r := range []bgp.MUPRoute{
		{Type: bgp.MUPRouteTypeT1ST, RD: "65001:70", Prefix: "10.70.0.1/32", Endpoint: "203.0.113.71", TEID: 0x71, QFI: 9, SRv6SID: "fd00:9:9:70::", NextHop: "2001:db8::9"},
		{Type: bgp.MUPRouteTypeT1ST, RD: "65001:70", Prefix: "10.70.0.2/32", Endpoint: "203.0.113.72", TEID: 0x72, QFI: 9, SRv6SID: "fd00:9:9:70::", NextHop: "2001:db8::9"},
	} {
		if err := helper.PushMUPT1ST(ctx, r); err != nil {
			t.Fatalf("PushMUPT1ST(%s): %v", r.Prefix, err)
		}
	}
	for _, r := range []bgp.MUPRoute{
		{Type: bgp.MUPRouteTypeT2ST, RD: "65001:70", Endpoint: "192.0.2.71", TEID: 0x71, TEIDLen: 32, SRv6SID: "fd00:9:9:71::", NextHop: "2001:db8::9"},
		{Type: bgp.MUPRouteTypeT2ST, RD: "65001:70", Endpoint: "192.0.2.72", TEID: 0x72, TEIDLen: 32, SRv6SID: "fd00:9:9:72::", NextHop: "2001:db8::9"},
	} {
		if err := helper.PushMUPT2ST(ctx, r); err != nil {
			t.Fatalf("PushMUPT2ST(%s): %v", r.Endpoint, err)
		}
	}

	// IPv4 + IPv6 Unicast
	v4KeptPath := addRawIPv4UnicastPath(t, helperV4, "198.51.100.1/32", "127.0.0.3")
	_ = v4KeptPath
	v4GonePath := addRawIPv4UnicastPath(t, helperV4, "198.51.100.2/32", "127.0.0.3")
	for _, u := range []bgp.UnicastRoute{
		{Prefix: "2001:db8:71::/64", NextHop: "2001:db8::9"},
		{Prefix: "2001:db8:72::/64", NextHop: "2001:db8::9"},
	} {
		if err := helper.AdvertiseUnicast(ctx, u); err != nil {
			t.Fatalf("AdvertiseUnicast(%s): %v", u.Prefix, err)
		}
	}

	// Boot 1: start Vinbero speaker, applier, L3 + EVPN exporters.
	vm1, l3VRFID := newLiveGRVRFManager(t, vrfIfindex, sviIfindex)
	locs1 := newLiveGRLocatorManager(t)
	sp1 := gobgp.NewSession(zap.NewNop())
	if err := sp1.Start(ctx, bgp.GlobalConfig{LocalASN: localASN, RouterID: "10.0.1.2", ListenPort: liveGRSpeakerPort}); err != nil {
		t.Fatalf("sp1 Start: %v", err)
	}
	sp1Stopped := false
	t.Cleanup(func() {
		if !sp1Stopped {
			_ = sp1.Stop(ctx)
		}
	})
	applier1 := apply.NewApplier(m1, locs1, vm1, sharedFIB, "LOC1", localASN, zap.NewNop(),
		apply.WithGracefulRestart(), apply.WithSRPolicyIDStore(resMgr1), apply.WithIRBNeighOps(sviNeighOps))
	recs1 := export.NewServiceSIDRecords(sidStore, zap.NewNop())
	l3Exp1 := export.New(sp1.AsProducer(gobgp.ProducerExport), m1, locs1, vm1, resolver, "2001:db8::2", export.UnderlayConfig{}, zap.NewNop())
	l3Exp1.SetServiceSIDRecords(recs1)
	if _, err := l3Exp1.EnableVRF(mustGetBinding(t, vm1, "tenant-a")); err != nil {
		t.Fatalf("l3Exp1 EnableVRF: %v", err)
	}
	evpnExp1 := export.NewEVPNExporter(sp1, m1, locs1, "2001:db8::2", zap.NewNop())
	evpnExp1.SetServiceSIDRecords(recs1)
	if err := evpnExp1.EnableBD(mustGetBinding(t, vm1, "evi-100"), 100, sviIfindex); err != nil {
		t.Fatalf("evpnExp1 EnableBD: %v", err)
	}

	d1 := demux.New(sp1, sp1, zap.NewNop())
	if _, err := d1.RegisterBuiltin("applier", nil, applier1.Apply); err != nil {
		t.Fatalf("d1 RegisterBuiltin: %v", err)
	}
	if err := d1.Start(); err != nil {
		t.Fatalf("d1 Start: %v", err)
	}
	for _, pc := range []bgp.PeerConfig{
		{Neighbor: "127.0.0.2", LocalAddress: "127.0.0.1", PeerASN: helperASN, HoldTimeSec: 30, KeepaliveSec: 10, Families: allFams, Passive: true, GracefulRestart: grBoot1},
		{Neighbor: "127.0.0.3", LocalAddress: "127.0.0.1", PeerASN: 65003, HoldTimeSec: 30, KeepaliveSec: 10, Families: []bgp.Family{bgp.FamilyIPv4Unicast}, Passive: true, GracefulRestart: grBoot1},
	} {
		if err := sp1.AddPeer(ctx, pc); err != nil {
			t.Fatalf("sp1 AddPeer(%s): %v", pc.Neighbor, err)
		}
	}

	// Wait for all Boot 1 families to converge into real BPF maps + FIB!
	waitFor(t, "boot 1 full-family convergence", 30*time.Second, func() bool {
		_, f1 := findBdPeerIndexBySID(t, m1, 100, bpf.FloodPeerRange, "fd00:9:9:10::")
		_, f2 := findBdPeerIndexBySID(t, m1, 100, bpf.FloodPeerRange, "fd00:9:9:11::")
		_, es1 := findBdPeerIndexByESI(t, m1, 100, esiKept)
		_, es2 := findBdPeerIndexByESI(t, m1, 100, esiGone)
		_, u1 := findBdPeerIndexBySID(t, m1, 100, bpf.UnicastPeerRange, "fd00:9:9:30::")
		_, u2 := findBdPeerIndexBySID(t, m1, 100, bpf.UnicastPeerRange, "fd00:9:9:31::")
		hVPN1, err1 := m1.GetHeadendV4In(l3VRFID, "10.60.1.0/24")
		hVPN2, err2 := m1.GetHeadendV4In(l3VRFID, "10.60.2.0/24")
		_, errIRB1 := m1.GetHeadendV4In(l3VRFID, "10.10.0.30/32")
		_, errRT5 := m1.GetHeadendV4In(l3VRFID, "10.50.1.0/24")
		_, errT1 := m1.GetHeadendV4In(0, "10.70.0.1/32")
		_, errT2 := m1.GetHeadendV4In(0, "10.70.0.2/32")
		uplinks, _ := m1.ListMupUplinkV4Owners()
		polIDs, _ := m1.ListSRPolicyIDs()
		sviNeighs, _ := sviNeighOps.ListPermanentLearnedNeigh(int(sviIfindex))
		return f1 && f2 && es1 && es2 && u1 && u2 &&
			err1 == nil && hVPN1.PolicyId != 0 && err2 == nil && hVPN2.PolicyId != 0 &&
			errIRB1 == nil && errRT5 == nil && errT1 == nil && errT2 == nil &&
			len(uplinks) == 2 && len(polIDs) == 2 &&
			sviNeighs[netip.MustParseAddr("10.10.0.30")].String() == "02:00:00:00:00:30" &&
			sviNeighs[netip.MustParseAddr("10.10.0.31")].String() == "02:00:00:00:00:31" &&
			sharedFIB.has("198.51.100.1/32") && sharedFIB.has("198.51.100.2/32") &&
			sharedFIB.has("2001:db8:71::/64") && sharedFIB.has("2001:db8:72::/64")
	})

	// Capture pre-restart indices, policy_id, and local service SIDs directly from real BPF maps.
	floodIdxBefore, _ := findBdPeerIndexBySID(t, m1, 100, bpf.FloodPeerRange, "fd00:9:9:10::")
	esIdxBefore, _ := findBdPeerIndexByESI(t, m1, 100, esiKept)
	uniIdxBefore, _ := findBdPeerIndexBySID(t, m1, 100, bpf.UnicastPeerRange, "fd00:9:9:30::")
	vpn1Before, _ := m1.GetHeadendV4In(l3VRFID, "10.60.1.0/24")
	vpn2Before, _ := m1.GetHeadendV4In(l3VRFID, "10.60.2.0/24")
	srPolicyIDBefore := vpn1Before.PolicyId
	srPolicyGoneID := vpn2Before.PolicyId
	dt2uAction := uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2)
	dt2mAction := uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M)
	dt4Action := uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)
	dt2uBefore, okDT2U := findActiveSidByAction(t, m1, dt2uAction)
	dt2mBefore, okDT2M := findActiveSidByAction(t, m1, dt2mAction)
	dt4Before, okDT4 := findActiveSidByAction(t, m1, dt4Action)
	if !okDT2U || !okDT2M || !okDT4 {
		t.Fatalf("missing boot 1 local SIDs: dt2u=%v dt2m=%v dt4=%v", okDT2U, okDT2M, okDT4)
	}

	// Graceful Shutdown of Boot 1: Detach exporters, flush SR Policy IDs, Stop speaker (AllowGracefulRestart), close map FDs.
	evpnExp1.Detach()
	l3Exp1.Detach()
	d1.Stop()
	applier1.Close()
	sp1Stopped = true
	if err := sp1.Stop(ctx); err != nil {
		t.Fatalf("sp1 Stop: %v", err)
	}
	objs1Closed = true
	if err := objs1.Close(); err != nil {
		t.Fatalf("objs1 Close: %v", err)
	}

	// While Vinbero is restarting, Helper withdraws 1 route per family!
	_ = helper.WithdrawEVPNInclusiveMulticast(ctx, bgp.EVPNMcastKey{RD: "65001:11", EthernetTag: 0})
	_ = helper.WithdrawEVPNEthernetAD(ctx, bgp.EVPNADKey{RD: "65001:21", ESI: esiGone, EthernetTag: bgp.EVPNMaxEthernetTag})
	_ = helper.WithdrawEVPNEthernetAD(ctx, bgp.EVPNADKey{RD: "65001:21", ESI: esiGone, EthernetTag: 0})
	_ = helper.WithdrawEVPNMac(ctx, bgp.EVPNMACKey{RD: "65001:31", EthernetTag: 0, MAC: "02:00:00:00:00:31", IPAddr: "10.10.0.31"})
	_ = helper.WithdrawEVPNIPPrefix(ctx, bgp.EVPNIPPrefixKey{RD: "65001:41", EthernetTag: 0, Prefix: "10.50.2.0/24"})
	_ = helper.Withdraw(ctx, bgp.RouteKey{Family: bgp.FamilyVPNv4, Prefix: "10.60.2.0/24", RD: "65001:61"})
	_ = helper.WithdrawPolicy(ctx, bgp.SRPolicyKey{Color: 200, Endpoint: epPolicy, Distinguisher: 1})
	_ = helper.WithdrawMUPT1ST(ctx, bgp.MUPT1STKey{RD: "65001:70", Prefix: "10.70.0.2/32"})
	_ = helper.WithdrawMUPT2ST(ctx, bgp.MUPT2STKey{RD: "65001:70", Endpoint: "192.0.2.72", TEID: 0x72, TEIDLen: 32})
	_ = helperV4.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{v4GonePath}})
	_ = helper.Withdraw(ctx, bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: "2001:db8:72::/64"})

	// Boot 2: reopen real pinned BPF maps & persisted ResourceManager state!
	objs2, err := bpf.ReadCollection(nil, pinCfg)
	if err != nil {
		t.Fatalf("boot 2 ReadCollection (pinned): %v", err)
	}
	t.Cleanup(func() { _ = objs2.Close() })
	m2 := bpf.NewMapOperations(objs2)
	resMgr2, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("boot 2 NewResourceManager: %v", err)
	}
	vm2, _ := newLiveGRVRFManager(t, vrfIfindex, sviIfindex)
	locs2 := newLiveGRLocatorManager(t)
	recs2 := export.NewServiceSIDRecords(sidStore, zap.NewNop())
	retainedSIDs := export.RetainSIDsWithBridges(m2, locs2, recs2, resolver, resolver, zap.NewNop())

	sp2 := gobgp.NewSession(zap.NewNop())
	if err := sp2.Start(ctx, bgp.GlobalConfig{LocalASN: localASN, RouterID: "10.0.1.2", ListenPort: liveGRSpeakerPort}); err != nil {
		t.Fatalf("sp2 Start: %v", err)
	}
	t.Cleanup(func() { _ = sp2.Stop(ctx) })

	applier2 := apply.NewApplier(m2, locs2, vm2, sharedFIB, "LOC1", localASN, zap.NewNop(),
		apply.WithGracefulRestart(), apply.WithSRPolicyIDStore(resMgr2), apply.WithIRBNeighOps(sviNeighOps))
	t.Cleanup(applier2.Close)

	// Verify kernel SVI NUD_PERMANENT | NTF_EXT_LEARNED neighbors survived graceful
	// shutdown and Boot 2 startup before peers reconnect.
	preSweepSVI, err := sviNeighOps.ListPermanentLearnedNeigh(int(sviIfindex))
	if err != nil || len(preSweepSVI) != 2 {
		t.Fatalf("pre-sweep SVI permanent learned neighbors = (%v, %v), want 2 retained entries", preSweepSVI, err)
	}

	// Re-enable L3 + EVPN exporters BEFORE adding BGP peers so retained SIDs are adopted!
	l3Exp2 := export.New(sp2.AsProducer(gobgp.ProducerExport), m2, locs2, vm2, resolver, "2001:db8::2", export.UnderlayConfig{}, zap.NewNop())
	l3Exp2.SetRetainedSIDs(retainedSIDs)
	l3Exp2.SetServiceSIDRecords(recs2)
	if _, err := l3Exp2.EnableVRF(mustGetBinding(t, vm2, "tenant-a")); err != nil {
		t.Fatalf("l3Exp2 EnableVRF: %v", err)
	}
	evpnExp2 := export.NewEVPNExporter(sp2, m2, locs2, "2001:db8::2", zap.NewNop())
	evpnExp2.SetRetainedSIDs(retainedSIDs)
	evpnExp2.SetServiceSIDRecords(recs2)
	if err := evpnExp2.EnableBD(mustGetBinding(t, vm2, "evi-100"), 100, sviIfindex); err != nil {
		t.Fatalf("evpnExp2 EnableBD: %v", err)
	}

	// Verify local service SIDs (End.DT2U, End.DT2M, End.DT4) stayed unchanged across restart!
	dt2uAfter, _ := findActiveSidByAction(t, m2, dt2uAction)
	dt2mAfter, _ := findActiveSidByAction(t, m2, dt2mAction)
	dt4After, _ := findActiveSidByAction(t, m2, dt4Action)
	if dt2uAfter != dt2uBefore || dt2mAfter != dt2mBefore || dt4After != dt4Before {
		t.Fatalf("service SIDs changed across restart: DT2U %s->%s, DT2M %s->%s, DT4 %s->%s",
			dt2uBefore, dt2uAfter, dt2mBefore, dt2mAfter, dt4Before, dt4After)
	}

	d2 := demux.New(sp2, sp2, zap.NewNop())
	if _, err := d2.RegisterBuiltin("applier", nil, applier2.Apply); err != nil {
		t.Fatalf("d2 RegisterBuiltin: %v", err)
	}
	sweptCh := make(chan apply.RetainedSweep, 1)
	rs := apply.NewRestartSync(
		[]apply.RestartPeer{
			{Peer: netip.MustParseAddr("127.0.0.2"), Families: allFams},
			{Peer: netip.MustParseAddr("127.0.0.3"), Families: []bgp.Family{bgp.FamilyIPv4Unicast}},
		},
		30*time.Second,
		func(string, time.Duration) {
			res, err := applier2.SweepRetained()
			if err != nil {
				t.Errorf("SweepRetained: %v", err)
			}
			_ = retainedSIDs.Sweep()
			sweptCh <- res
		},
		zap.NewNop(),
	)
	t.Cleanup(rs.Stop)
	d2.SetEndOfRIBHandler(rs.EndOfRIB)
	if err := d2.Start(); err != nil {
		t.Fatalf("d2 Start: %v", err)
	}
	t.Cleanup(d2.Stop)

	grBoot2 := grBoot1.Clone()
	grBoot2.Restarting = true
	for _, pc := range []bgp.PeerConfig{
		{Neighbor: "127.0.0.2", LocalAddress: "127.0.0.1", PeerASN: helperASN, HoldTimeSec: 30, KeepaliveSec: 10, Families: allFams, Passive: true, GracefulRestart: grBoot2},
		{Neighbor: "127.0.0.3", LocalAddress: "127.0.0.1", PeerASN: 65003, HoldTimeSec: 30, KeepaliveSec: 10, Families: []bgp.Family{bgp.FamilyIPv4Unicast}, Passive: true, GracefulRestart: grBoot2},
	} {
		if err := sp2.AddPeer(ctx, pc); err != nil {
			t.Fatalf("sp2 AddPeer(%s): %v", pc.Neighbor, err)
		}
	}
	rs.Arm()

	select {
	case res := <-sweptCh:
		if res.Failed != 0 {
			t.Fatalf("SweepRetained had failures: %+v", res)
		}
		if res.SVINeighbors != 1 {
			t.Fatalf("SweepRetained SVINeighbors = %d, want 1 (withdrawn 10.10.0.31)", res.SVINeighbors)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for full-family EoR sweep after restart")
	}

	// Verify kernel SVI neighbors after EVPN EoR sweep: kept 10.10.0.30 intact,
	// withdrawn 10.10.0.31 swept, operator manual NUD_PERMANENT 10.10.0.250 untouched!
	postSweepSVI, err := sviNeighOps.ListPermanentLearnedNeigh(int(sviIfindex))
	if err != nil {
		t.Fatalf("post-sweep ListPermanentLearnedNeigh: %v", err)
	}
	if postSweepSVI[netip.MustParseAddr("10.10.0.30")].String() != "02:00:00:00:00:30" {
		t.Fatalf("adopted SVI neighbor 10.10.0.30 = %v, want 02:00:00:00:00:30", postSweepSVI)
	}
	if _, exists := postSweepSVI[netip.MustParseAddr("10.10.0.31")]; exists {
		t.Fatalf("withdrawn SVI neighbor 10.10.0.31 survived EoR sweep: %v", postSweepSVI)
	}
	assertManualPermanentNeighPresent(t, sviNeighOps, int(sviIfindex), "10.10.0.250")

	// Verify 3-range bd_peer indices are UNCHANGED across restart and withdrawn peers swept!
	floodIdxAfter, ok := findBdPeerIndexBySID(t, m2, 100, bpf.FloodPeerRange, "fd00:9:9:10::")
	if !ok || floodIdxAfter != floodIdxBefore {
		t.Fatalf("flood [0..31] index = (%d, %v), want unchanged %d", floodIdxAfter, ok, floodIdxBefore)
	}
	if _, gone := findBdPeerIndexBySID(t, m2, 100, bpf.FloodPeerRange, "fd00:9:9:11::"); gone {
		t.Error("withdrawn flood peer survived EoR sweep")
	}

	esIdxAfter, ok := findBdPeerIndexByESI(t, m2, 100, esiKept)
	if !ok || esIdxAfter != esIdxBefore {
		t.Fatalf("ES [32..63] index = (%d, %v), want unchanged %d", esIdxAfter, ok, esIdxBefore)
	}
	if _, gone := findBdPeerIndexByESI(t, m2, 100, esiGone); gone {
		t.Error("withdrawn ES peer survived EoR sweep")
	}

	uniIdxAfter, ok := findBdPeerIndexBySID(t, m2, 100, bpf.UnicastPeerRange, "fd00:9:9:30::")
	if !ok || uniIdxAfter != uniIdxBefore {
		t.Fatalf("unicast [64..127] index = (%d, %v), want unchanged %d", uniIdxAfter, ok, uniIdxBefore)
	}
	if _, gone := findBdPeerIndexBySID(t, m2, 100, bpf.UnicastPeerRange, "fd00:9:9:31::"); gone {
		t.Error("withdrawn unicast peer survived EoR sweep")
	}
	fdbs, err := m2.ListFdb()
	if err != nil {
		t.Fatalf("ListFdb: %v", err)
	}
	var keptFdbKey, goneFdbKey bpf.FdbKey
	keptFdbKey.BdId = 100
	goneFdbKey.BdId = 100
	copy(keptFdbKey.Mac[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 0x30})
	copy(goneFdbKey.Mac[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 0x31})
	if fe := fdbs[keptFdbKey]; fe == nil || fe.PeerIndex != uniIdxBefore {
		t.Fatalf("kept FDB entry = %+v, want PeerIndex %d", fe, uniIdxBefore)
	}
	if fdbs[goneFdbKey] != nil {
		t.Error("withdrawn MAC FDB survived EoR sweep")
	}

	// Verify IRB /32 and RT5 kept vs withdrawn.
	if _, err := m2.GetHeadendV4In(l3VRFID, "10.10.0.30/32"); err != nil {
		t.Errorf("kept IRB host route missing: %v", err)
	}
	if _, err := m2.GetHeadendV4In(l3VRFID, "10.10.0.31/32"); err == nil {
		t.Error("withdrawn IRB host route survived sweep")
	}
	if _, err := m2.GetHeadendV4In(l3VRFID, "10.50.1.0/24"); err != nil {
		t.Errorf("kept RT5 route missing: %v", err)
	}
	if _, err := m2.GetHeadendV4In(l3VRFID, "10.50.2.0/24"); err == nil {
		t.Error("withdrawn RT5 route survived sweep")
	}

	// Verify SR Policy policy_id UNCHANGED across restart and withdrawn policy swept!
	vpn1After, err := m2.GetHeadendV4In(l3VRFID, "10.60.1.0/24")
	if err != nil || vpn1After.PolicyId != srPolicyIDBefore {
		t.Fatalf("kept colored VPNv4 = (%+v, %v), want unchanged PolicyId %d", vpn1After, err, srPolicyIDBefore)
	}
	if _, err := m2.GetHeadendV4In(l3VRFID, "10.60.2.0/24"); err == nil {
		t.Error("withdrawn colored VPNv4 survived sweep")
	}
	polIDsAfter, err := m2.ListSRPolicyIDs()
	if err != nil {
		t.Fatalf("ListSRPolicyIDs: %v", err)
	}
	if !slices.Contains(polIDsAfter, srPolicyIDBefore) || slices.Contains(polIDsAfter, srPolicyGoneID) {
		t.Fatalf("sr_policy_map IDs after sweep = %v, want %d kept and %d swept", polIDsAfter, srPolicyIDBefore, srPolicyGoneID)
	}

	// Verify MUP T1ST & T2ST kept vs withdrawn.
	if _, err := m2.GetHeadendV4In(0, "10.70.0.1/32"); err != nil {
		t.Errorf("kept MUP T1ST missing: %v", err)
	}
	if _, err := m2.GetHeadendV4In(0, "10.70.0.2/32"); err == nil {
		t.Error("withdrawn MUP T1ST survived sweep")
	}
	uplinksAfter, err := m2.ListMupUplinkV4Owners()
	if err != nil || len(uplinksAfter) != 1 {
		t.Fatalf("MUP uplinks after sweep = %v (err %v), want 1 kept", uplinksAfter, err)
	}

	// Verify Unicast IPv4/IPv6 kept vs withdrawn.
	if !sharedFIB.has("198.51.100.1/32") || sharedFIB.has("198.51.100.2/32") ||
		!sharedFIB.has("2001:db8:71::/64") || sharedFIB.has("2001:db8:72::/64") {
		t.Fatalf("unicast FIB mismatch after sweep: %+v", sharedFIB.routes)
	}
}

func mustGetBinding(t *testing.T, vm *vrfbgp.Manager, vrfName string) vrfbgp.Binding {
	t.Helper()
	b, ok := vm.Get(vrfName)
	if !ok {
		t.Fatalf("binding %q not found", vrfName)
	}
	return b
}

func startRawIPv4UnicastHelper(
	t *testing.T,
	localAddr string,
	localASN uint32,
	routerID string,
	listenPort int32,
	peerAddr string,
	peerPort uint32,
	peerASN uint32,
	grSec, llgrSec uint32,
) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	s := gobgpsrv.NewBgpServer()
	go s.Serve()
	if err := s.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: localASN, RouterId: routerID, ListenPort: listenPort},
	}); err != nil {
		s.Stop()
		t.Fatalf("raw v4 helper StartBgp(%s): %v", localAddr, err)
	}
	v4Fam := &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST}
	afi := &gobgpapi.AfiSafi{
		Config:            &gobgpapi.AfiSafiConfig{Family: v4Fam, Enabled: true},
		MpGracefulRestart: &gobgpapi.MpGracefulRestart{Config: &gobgpapi.MpGracefulRestartConfig{Enabled: true}},
		LongLivedGracefulRestart: &gobgpapi.LongLivedGracefulRestart{
			Config: &gobgpapi.LongLivedGracefulRestartConfig{Enabled: true, RestartTime: llgrSec},
		},
	}
	peer := &gobgpapi.Peer{
		Conf:      &gobgpapi.PeerConf{NeighborAddress: peerAddr, PeerAsn: peerASN},
		Transport: &gobgpapi.Transport{LocalAddress: localAddr, RemoteAddress: peerAddr, RemotePort: peerPort},
		Timers:    &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1, HoldTime: 30, KeepaliveInterval: 10}},
		GracefulRestart: &gobgpapi.GracefulRestart{
			Enabled: true, RestartTime: grSec, DeferralTime: grSec, LonglivedEnabled: true,
		},
		AfiSafis: []*gobgpapi.AfiSafi{afi},
	}
	if err := s.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer}); err != nil {
		s.Stop()
		t.Fatalf("raw v4 helper AddPeer(%s): %v", peerAddr, err)
	}
	return s
}

func addRawIPv4UnicastPath(t *testing.T, s *gobgpsrv.BgpServer, prefix, nextHop string) *apiutil.Path {
	t.Helper()
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	if err != nil {
		t.Fatalf("NewIPAddrPrefix(%s): %v", prefix, err)
	}
	nh, err := gobgppkt.NewPathAttributeNextHop(netip.MustParseAddr(nextHop))
	if err != nil {
		t.Fatalf("NewPathAttributeNextHop(%s): %v", nextHop, err)
	}
	p := &apiutil.Path{
		Family: gobgppkt.RF_IPv4_UC,
		Nlri:   nlri,
		Attrs: []gobgppkt.PathAttributeInterface{
			gobgppkt.NewPathAttributeOrigin(0),
			nh,
		},
	}
	if _, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{p}}); err != nil {
		t.Fatalf("AddPath IPv4(%s): %v", prefix, err)
	}
	return p
}

func startRawLLGRHelper(
	t *testing.T,
	localAddr string,
	localASN uint32,
	routerID string,
	listenPort int32,
	peerAddr string,
	peerPort uint32,
	peerASN uint32,
	grSec, llgrSec uint32,
	restarting bool,
) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	s := gobgpsrv.NewBgpServer()
	go s.Serve()
	if err := s.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: localASN, RouterId: routerID, ListenPort: listenPort},
	}); err != nil {
		s.Stop()
		t.Fatalf("raw helper StartBgp(%s): %v", localAddr, err)
	}
	afi := &gobgpapi.AfiSafi{
		Config:            &gobgpapi.AfiSafiConfig{Family: vpnv4Family, Enabled: true},
		MpGracefulRestart: &gobgpapi.MpGracefulRestart{Config: &gobgpapi.MpGracefulRestartConfig{Enabled: true}},
	}
	gr := &gobgpapi.GracefulRestart{
		Enabled:         true,
		RestartTime:     grSec,
		DeferralTime:    grSec,
		LocalRestarting: restarting,
	}
	if llgrSec > 0 {
		gr.LonglivedEnabled = true
		afi.LongLivedGracefulRestart = &gobgpapi.LongLivedGracefulRestart{
			Config: &gobgpapi.LongLivedGracefulRestartConfig{Enabled: true, RestartTime: llgrSec},
		}
	}
	peer := &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{NeighborAddress: peerAddr, PeerAsn: peerASN},
		Transport: &gobgpapi.Transport{
			LocalAddress: localAddr, RemoteAddress: peerAddr, RemotePort: peerPort,
		},
		Timers:          &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1, HoldTime: 30, KeepaliveInterval: 10}},
		GracefulRestart: gr,
		AfiSafis:        []*gobgpapi.AfiSafi{afi},
	}
	if err := s.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer}); err != nil {
		s.Stop()
		t.Fatalf("raw helper AddPeer(%s): %v", peerAddr, err)
	}
	return s
}

func addRawVPNv4Path(t *testing.T, s *gobgpsrv.BgpServer, rdASN uint16, rdVal uint32, prefix, sidStr, nextHop string, comms []uint32) {
	t.Helper()
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(rdASN, rdVal)
	nlri, err := gobgppkt.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix(prefix), *gobgppkt.NewMPLSLabelStack(0), rd)
	if err != nil {
		t.Fatalf("build NLRI: %v", err)
	}
	sid := gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr(sidStr), gobgppkt.SRBehavior(gobgppkt.END_DT4))
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv4_VPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr(nextHop))
	if err != nil {
		t.Fatalf("build MP_REACH_NLRI: %v", err)
	}
	rt := gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65000, 200, true)
	attrs := []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributeOrigin(0),
		gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
		gobgppkt.NewPathAttributePrefixSID(gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, sid)),
		mpReach,
	}
	if len(comms) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeCommunities(comms))
	}
	if _, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: gobgppkt.RF_IPv4_VPN,
		Nlri:   nlri,
		Attrs:  attrs,
	}}}); err != nil {
		t.Fatalf("AddPath(%s): %v", prefix, err)
	}
}

func ecmpMemberSIDs(t *testing.T, m *bpf.MapOperations, groupID uint32) []string {
	t.Helper()
	_, entries, err := m.GetEcmpGroup(groupID)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e != nil {
			out = append(out, netip.AddrFrom16(e.Segments[0]).String())
		}
	}
	slices.Sort(out)
	return out
}

func testLivePart2LLGR(t *testing.T) {
	ctx := context.Background()
	liveLLGRSpeakerPort := gobgp.FreePort(t)
	liveLLGRHelperPortA, liveLLGRHelperPortB := gobgp.FreePort(t), gobgp.FreePort(t)
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs root): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := bpf.NewMapOperations(objs)

	const localASN = 65002
	locs := newLiveGRLocatorManager(t)
	applier := apply.NewApplier(m, locs, vrfbgp.NewManager(), newMemFIB(), "LOC1", localASN, zap.NewNop(), apply.WithImportStats())
	t.Cleanup(applier.Close)

	sp := gobgp.NewSession(zap.NewNop())
	if err := sp.Start(ctx, bgp.GlobalConfig{LocalASN: localASN, RouterID: "10.0.2.2", ListenPort: liveLLGRSpeakerPort}); err != nil {
		t.Fatalf("sp Start: %v", err)
	}
	t.Cleanup(func() { _ = sp.Stop(ctx) })

	d := demux.New(sp, sp, zap.NewNop())
	if _, err := d.RegisterBuiltin("applier", nil, applier.Apply); err != nil {
		t.Fatalf("RegisterBuiltin: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("demux Start: %v", err)
	}
	t.Cleanup(d.Stop)

	grLLGR := &bgp.GracefulRestart{
		RestartTimeSec:          2,
		Families:                []bgp.Family{bgp.FamilyVPNv4},
		LongLivedEnabled:        true,
		LongLivedRestartTimeSec: 15,
		LongLivedFamilies:       []bgp.Family{bgp.FamilyVPNv4},
	}
	for _, p := range []bgp.PeerConfig{
		{Neighbor: "127.0.0.2", LocalAddress: "127.0.0.1", PeerASN: 65001, HoldTimeSec: 30, KeepaliveSec: 10, Families: []bgp.Family{bgp.FamilyVPNv4}, Passive: true, GracefulRestart: grLLGR},
		{Neighbor: "127.0.0.3", LocalAddress: "127.0.0.1", PeerASN: 65003, HoldTimeSec: 30, KeepaliveSec: 10, Families: []bgp.Family{bgp.FamilyVPNv4}, Passive: true, GracefulRestart: grLLGR},
	} {
		if err := sp.AddPeer(ctx, p); err != nil {
			t.Fatalf("sp AddPeer(%s): %v", p.Neighbor, err)
		}
	}

	// Peer A (will drop TCP without NOTIFICATION; GR=2s, LLGR=15s) and healthy Peer B.
	helperA := startRawLLGRHelper(t, "127.0.0.2", 65001, "10.0.2.1", liveLLGRHelperPortA,
		"127.0.0.1", uint32(liveLLGRSpeakerPort), localASN, 2, 15, false)
	helperB := startRawLLGRHelper(t, "127.0.0.3", 65003, "10.0.2.3", liveLLGRHelperPortB,
		"127.0.0.1", uint32(liveLLGRSpeakerPort), localASN, 30, 30, false)
	t.Cleanup(helperB.Stop)

	// Advertise NO_LLGR route, sole-path route, and shared ECMP route from Peer A + Peer B.
	addRawVPNv4Path(t, helperA, 65001, 1, "10.90.1.0/24", "fd00:a:a:1::", "2001:db8::a", []uint32{gobgp.CommunityNoLLGR})
	addRawVPNv4Path(t, helperA, 65001, 2, "10.90.2.0/24", "fd00:a:a:2::", "2001:db8::a", nil)
	addRawVPNv4Path(t, helperA, 65001, 3, "10.90.3.0/24", "fd00:a:a:3::", "2001:db8::a", nil)
	addRawVPNv4Path(t, helperB, 65003, 3, "10.90.3.0/24", "fd00:b:b:3::", "2001:db8::b", nil)

	waitFor(t, "initial 2-peer VPNv4 + ECMP installation", 20*time.Second, func() bool {
		_, err1 := m.GetHeadendV4("10.90.1.0/24")
		_, err2 := m.GetHeadendV4("10.90.2.0/24")
		h3, err3 := m.GetHeadendV4("10.90.3.0/24")
		return err1 == nil && err2 == nil && err3 == nil &&
			slices.Equal(ecmpMemberSIDs(t, m, h3.GroupId), []string{"fd00:a:a:3::", "fd00:b:b:3::"})
	})

	// ListPeer counts paths retained in Adj-RIB-In during restart.
	phase := func(want string, received uint64) bool {
		peers, err := sp.Peers(ctx)
		if err != nil {
			return false
		}
		for _, p := range peers {
			if p.Neighbor != "127.0.0.2" {
				continue
			}
			for _, f := range p.Families {
				if f.Family == bgp.FamilyVPNv4 {
					return f.RestartPhase == want && f.Received == received
				}
			}
		}
		return false
	}
	// Drop Peer A TCP without NOTIFICATION -> after 2s GR timer, GoBGP enters LLGR:
	// - 10.90.1.0/24 (NO_LLGR) withdraws immediately
	// - 10.90.2.0/24 (sole path, LLGR_STALE) stays active
	// - 10.90.3.0/24 excludes LLGR_STALE Peer A and forwards ONLY via healthy Peer B!
	_ = helperA.StopBgp(ctx, &gobgpapi.StopBgpRequest{AllowGracefulRestart: true})
	helperA.Stop()
	waitFor(t, "GR helper active", 5*time.Second, func() bool { return phase("stale", 3) })

	waitFor(t, "LLGR stale de-preference and NO_LLGR withdrawal", 15*time.Second, func() bool {
		_, err1 := m.GetHeadendV4("10.90.1.0/24")
		_, err2 := m.GetHeadendV4("10.90.2.0/24")
		h3, err3 := m.GetHeadendV4("10.90.3.0/24")
		return phase("llgr_stale", 2) && applier.ImportStats().StaleVPNv4 == 2 && err1 != nil && err2 == nil && err3 == nil &&
			slices.Equal(ecmpMemberSIDs(t, m, h3.GroupId), []string{"fd00:b:b:3::"})
	})

	// Reconnect Peer A with short GR=1s, LLGR=2s and re-advertise 10.90.2.0/24 + 10.90.3.0/24:
	// ECMP group must restore BOTH members once Peer A sends EoR!
	helperA2 := startRawLLGRHelper(t, "127.0.0.2", 65001, "10.0.2.1", liveLLGRHelperPortA,
		"127.0.0.1", uint32(liveLLGRSpeakerPort), localASN, 1, 2, true)
	addRawVPNv4Path(t, helperA2, 65001, 2, "10.90.2.0/24", "fd00:a:a:2::", "2001:db8::a", nil)
	addRawVPNv4Path(t, helperA2, 65001, 3, "10.90.3.0/24", "fd00:a:a:3::", "2001:db8::a", nil)

	waitFor(t, "Peer A reconnect refreshes ECMP group", 20*time.Second, func() bool {
		h3, err3 := m.GetHeadendV4("10.90.3.0/24")
		return err3 == nil && slices.Equal(ecmpMemberSIDs(t, m, h3.GroupId), []string{"fd00:a:a:3::", "fd00:b:b:3::"})
	})

	// Drop Peer A again (GR=1s + LLGR=2s): verify sole LLGR_STALE path 10.90.2.0/24 sweeps on LLGR expiry!
	_ = helperA2.StopBgp(ctx, &gobgpapi.StopBgpRequest{AllowGracefulRestart: true})
	helperA2.Stop()

	waitFor(t, "LLGR expiry sweeps sole stale route", 15*time.Second, func() bool {
		_, err2 := m.GetHeadendV4("10.90.2.0/24")
		h3, err3 := m.GetHeadendV4("10.90.3.0/24")
		return phase("idle", 0) && applier.ImportStats().StaleVPNv4 == 0 && err2 != nil && err3 == nil && slices.Equal(ecmpMemberSIDs(t, m, h3.GroupId), []string{"fd00:b:b:3::"})
	})
}

func createIsolatedGRSVI(t *testing.T, manualIPStr, manualMACStr string) (netns.NsHandle, uint32, uint32) {
	t.Helper()
	type result struct {
		ns     netns.NsHandle
		vrfIdx uint32
		sviIdx uint32
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		origNS, err := netns.Get()
		if err != nil {
			ch <- result{err: fmt.Errorf("netns.Get: %w", err)}
			return
		}
		defer func() {
			_ = netns.Set(origNS)
			_ = origNS.Close()
		}()
		testNS, err := netns.New()
		if err != nil {
			ch <- result{err: fmt.Errorf("netns.New: %w", err)}
			return
		}
		v := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}
		if err := netlink.LinkAdd(v); err != nil {
			_ = testNS.Close()
			ch <- result{err: fmt.Errorf("LinkAdd tenant-a: %w", err)}
			return
		}
		if err := netlink.LinkSetUp(v); err != nil {
			_ = testNS.Close()
			ch <- result{err: fmt.Errorf("LinkSetUp tenant-a: %w", err)}
			return
		}
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br100"}}
		if err := netlink.LinkAdd(br); err != nil {
			_ = testNS.Close()
			ch <- result{err: fmt.Errorf("LinkAdd br100: %w", err)}
			return
		}
		if err := netlink.LinkSetMaster(br, v); err != nil {
			_ = testNS.Close()
			ch <- result{err: fmt.Errorf("LinkSetMaster br100: %w", err)}
			return
		}
		if err := netlink.LinkSetHardwareAddr(br, net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}); err != nil {
			_ = testNS.Close()
			ch <- result{err: fmt.Errorf("LinkSetHardwareAddr br100: %w", err)}
			return
		}
		if err := netlink.LinkSetUp(br); err != nil {
			_ = testNS.Close()
			ch <- result{err: fmt.Errorf("LinkSetUp br100: %w", err)}
			return
		}
		for _, cidr := range []string{"10.10.0.1/24", "2001:db8:10::1/64"} {
			a, err := netlink.ParseAddr(cidr)
			if err != nil {
				_ = testNS.Close()
				ch <- result{err: fmt.Errorf("ParseAddr(%s): %w", cidr, err)}
				return
			}
			if a.IP.To4() == nil {
				a.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(br, a); err != nil {
				_ = testNS.Close()
				ch <- result{err: fmt.Errorf("AddrAdd(%s): %w", cidr, err)}
				return
			}
		}
		vl, _ := netlink.LinkByName("tenant-a")
		bl, _ := netlink.LinkByName("br100")
		manualMAC, _ := net.ParseMAC(manualMACStr)
		if err := netlink.NeighAdd(&netlink.Neigh{
			LinkIndex:    bl.Attrs().Index,
			Family:       unix.AF_INET,
			State:        netlink.NUD_PERMANENT,
			IP:           net.ParseIP(manualIPStr).To4(),
			HardwareAddr: manualMAC,
		}); err != nil {
			_ = testNS.Close()
			ch <- result{err: fmt.Errorf("NeighAdd manual permanent: %w", err)}
			return
		}
		ch <- result{
			ns:     testNS,
			vrfIdx: uint32(vl.Attrs().Index),
			sviIdx: uint32(bl.Attrs().Index),
		}
	}()
	r := <-ch
	if r.err != nil {
		t.Fatalf("createIsolatedGRSVI: %v", r.err)
	}
	t.Cleanup(func() { _ = r.ns.Close() })
	return r.ns, r.vrfIdx, r.sviIdx
}

func assertManualPermanentNeighPresent(t *testing.T, ops *nsIRBNeighOps, sviIfindex int, ipStr string) {
	t.Helper()
	wantIP := net.ParseIP(ipStr).To4()
	found := false
	err := ops.runInNS(func() error {
		neighs, err := netlink.NeighList(sviIfindex, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		for _, n := range neighs {
			if n.IP.Equal(wantIP) && (n.State&netlink.NUD_PERMANENT) != 0 && (n.Flags&netlink.NTF_EXT_LEARNED) == 0 {
				found = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("NeighList manual permanent check: %v", err)
	}
	if !found {
		t.Fatalf("operator manual NUD_PERMANENT neighbor %s (without NTF_EXT_LEARNED) was removed", ipStr)
	}
}
