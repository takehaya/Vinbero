package gobgp_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

const (
	evpnIRBBDID = uint16(150)
	evpnIRBL2RT = "65000:150"
	evpnIRBL3RT = "65000:250"
)

type l3mdevKeeperRecorder struct {
	need   []string
	optOut []string
	tables map[string][]uint32
}

func (r *l3mdevKeeperRecorder) KeepL3mdevRule(need, optOut []string, tables map[string][]uint32) {
	r.need = slices.Clone(need)
	r.optOut = slices.Clone(optOut)
	r.tables = tables
}

func setupPE1IRBKernelNetns(t *testing.T) (sviIdx int) {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("netns.Get: %v", err)
	}
	created, err := netns.New()
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatalf("netns.New: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = orig.Close()
		_ = created.Close()
		runtime.UnlockOSThread()
	})

	vrfDev := &netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"},
		Table:     1150,
	}
	if err := netlink.LinkAdd(vrfDev); err != nil {
		t.Fatalf("LinkAdd vrf tenant-a: %v", err)
	}
	if err := netlink.LinkSetUp(vrfDev); err != nil {
		t.Fatalf("LinkSetUp vrf tenant-a: %v", err)
	}
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-irb150"}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatalf("LinkAdd bridge br-irb150: %v", err)
	}
	if err := netlink.LinkSetMaster(br, vrfDev); err != nil {
		t.Fatalf("LinkSetMaster bridge->vrf: %v", err)
	}
	anycastMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x50}
	if err := netlink.LinkSetHardwareAddr(br, anycastMAC); err != nil {
		t.Fatalf("LinkSetHardwareAddr: %v", err)
	}
	if err := netlink.LinkSetUp(br); err != nil {
		t.Fatalf("LinkSetUp bridge: %v", err)
	}
	for _, cidr := range []string{"10.150.0.1/24", "2001:db8:150::1/64"} {
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatalf("ParseAddr(%s): %v", cidr, err)
		}
		if err := netlink.AddrAdd(br, addr); err != nil {
			t.Fatalf("AddrAdd(%s): %v", cidr, err)
		}
	}
	brLink, err := netlink.LinkByName("br-irb150")
	if err != nil {
		t.Fatalf("LinkByName br-irb150: %v", err)
	}
	return brLink.Attrs().Index
}

// TestLiveEVPNIRB_TwoPE exercises the complete Symmetric EVPN IRB control-plane
// loop end-to-end across two live GoBGP speakers, a real kernel SVI inside an
// isolated netns, and real eBPF maps:
//   - IRB-only tenant L3 VRF keeps l3mdev rule alive with zero direct L3 ACs
//   - NeighWatcher observes kernel ARP/ND (IPv4 + IPv6 on the same MAC) and
//     ignores NUD_PERMANENT (loop guard)
//   - Exporter.EnsureIRBL3SIDs (irbOnly) + EVPNExporter originate Dual-TLV RT2
//     over a real TCP BGP session
//   - PE2 Applier installs /32 in headend_v4_map, /128 in headend_v6_map, and
//     remote MAC in fdb_map + bd_peer_map (skipping bridge-only L2 EVI)
//   - Independent IPv4 withdraw preserves IPv6 coexistence; full teardown leaves
//     0 leaked entries across all BPF maps.
func TestLiveEVPNIRB_TwoPE(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for BPF maps and network namespace")
	}
	ctx := context.Background()

	// Load independent real BPF map collections for PE1 (originator) and PE2 (receiver).
	objsPE1, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("PE1 ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objsPE1.Close() })
	mapOpsPE1 := bpf.NewMapOperations(objsPE1)

	objsPE2, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("PE2 ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objsPE2.Close() })
	mapOpsPE2 := bpf.NewMapOperations(objsPE2)

	// Start both GoBGP speakers in the host netns BEFORE switching the test
	// thread into the isolated kernel netns so TCP 127.0.0.1 peers reliably.
	evpnIRBPE1ListenPort, evpnIRBPE2ListenPort := gobgp.FreePort(t), gobgp.FreePort(t)
	pe1 := gobgp.NewSession(zap.NewNop())
	if err := pe1.Start(ctx, bgp.GlobalConfig{
		LocalASN: 65001, RouterID: "10.0.150.1", ListenPort: evpnIRBPE1ListenPort,
	}); err != nil {
		t.Fatalf("PE1 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe1.Stop(ctx) })

	pe2 := gobgp.NewSession(zap.NewNop())
	if err := pe2.Start(ctx, bgp.GlobalConfig{
		LocalASN: 65002, RouterID: "10.0.150.2", ListenPort: evpnIRBPE2ListenPort,
	}); err != nil {
		t.Fatalf("PE2 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe2.Stop(ctx) })

	// Configure PE2 receive pipeline: locator + tenant-a L3 VRF + evi-150 bridge + Applier.
	locPE2 := locator.NewManager()
	if err := locPE2.Add(&locator.Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:2:2::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("PE2 locator Add: %v", err)
	}
	vmPE2 := vrfbgp.NewManager()
	if _, err := vmPE2.VRF().Ensure("tenant-a"); err != nil {
		t.Fatalf("PE2 Ensure tenant-a: %v", err)
	}
	tenantPE2, err := vmPE2.VRF().SetDevice("tenant-a", vrf.Device{TableID: 1250})
	if err != nil {
		t.Fatalf("PE2 SetDevice tenant-a: %v", err)
	}
	eviPE2, err := vmPE2.VRF().SetBridge("evi-150", vrf.Bridge{Name: "br150", BdID: evpnIRBBDID, Ifindex: 7})
	if err != nil {
		t.Fatalf("PE2 SetBridge evi-150: %v", err)
	}
	if err := vmPE2.Bind(vrfbgp.Binding{
		VRFName: "tenant-a",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: evpnIRBL3RT, Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("PE2 Bind tenant-a: %v", err)
	}
	if err := vmPE2.Bind(vrfbgp.Binding{
		VRFName: "evi-150",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: evpnIRBL2RT, Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("PE2 Bind evi-150: %v", err)
	}
	applierPE2 := apply.NewApplier(mapOpsPE2, locPE2, vmPE2, noFIB{}, "LOC2", 65002, zap.NewNop())
	subscribeE2E(t, pe2, applierPE2.Apply)

	if err := pe2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65001, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE2 AddPeer: %v", err)
	}
	if err := pe1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65002, RemotePort: uint16(evpnIRBPE2ListenPort),
		HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE1 AddPeer: %v", err)
	}
	waitFor(t, "PE1<->PE2 EVPN BGP session established", 15*time.Second, func() bool {
		ps, err := pe2.Peers(ctx)
		return err == nil && len(ps) == 1 && ps[0].SessionState == "established"
	})

	// Switch the locked test thread into an isolated kernel netns for PE1's
	// tenant-a VRF device, SVI bridge br-irb150, and NeighWatcher.
	sviIdx := setupPE1IRBKernelNetns(t)

	// Verify IRB-only tenant L3 VRF keeps l3mdev rule alive with ZERO direct L3 ACs.
	locPE1 := locator.NewManager()
	if err := locPE1.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("PE1 locator Add: %v", err)
	}
	vmPE1 := vrfbgp.NewManager()
	keeper := &l3mdevKeeperRecorder{}
	vmPE1.VRF().SetL3mdevRuleKeeper(keeper)
	if _, err := vmPE1.VRF().Ensure("tenant-a"); err != nil {
		t.Fatalf("PE1 Ensure tenant-a: %v", err)
	}
	if _, err := vmPE1.VRF().SetDevice("tenant-a", vrf.Device{TableID: 1150}); err != nil {
		t.Fatalf("PE1 SetDevice tenant-a: %v", err)
	}
	if _, err := vmPE1.VRF().SetBridge("evi-150", vrf.Bridge{Name: "br-irb150", BdID: evpnIRBBDID, Ifindex: uint32(sviIdx)}); err != nil {
		t.Fatalf("PE1 SetBridge evi-150: %v", err)
	}
	if _, err := vmPE1.VRF().SetIRB("evi-150", vrf.IRB{
		L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:50",
		AnycastIPv4: "10.150.0.1/24", AnycastIPv6: "2001:db8:150::1/64",
	}); err != nil {
		t.Fatalf("PE1 SetIRB: %v", err)
	}
	if err := vmPE1.VRF().Reconcile(func(string) (uint32, error) { return 0, nil }, mapOpsPE1); err != nil {
		t.Fatalf("PE1 VRF Reconcile: %v", err)
	}
	if !slices.Equal(keeper.need, []string{"tenant-a"}) ||
		!slices.Contains(keeper.tables["tenant-a"], 1150) ||
		!slices.Contains(keeper.tables["br-irb150"], 1150) {
		t.Fatalf("IRB-only tenant L3 VRF keepL3mdevRule mismatch: need=%v optOut=%v tables=%+v",
			keeper.need, keeper.optOut, keeper.tables)
	}

	// Bind IRB-only tenant-a (empty Redistribute) and evi-150 on PE1.
	if err := vmPE1.Bind(vrfbgp.Binding{
		VRFName:        "tenant-a",
		RD:             "65000:250",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: evpnIRBL3RT, Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("PE1 Bind tenant-a: %v", err)
	}
	eviBindPE1 := vrfbgp.Binding{
		VRFName:        "evi-150",
		RD:             "65000:150",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: evpnIRBL2RT, Direction: vrfbgp.DirectionBoth}}},
		},
	}
	if err := vmPE1.Bind(eviBindPE1); err != nil {
		t.Fatalf("PE1 Bind evi-150: %v", err)
	}

	// Start PE1 Exporter (IRB-only L3 SIDs), EVPNExporter, and NeighWatcher.
	expPE1 := export.New(pe1.AsProducer(gobgp.ProducerExport), mapOpsPE1, locPE1, vmPE1, export.NetlinkVRFResolver{}, "2001:db8:ff::1", export.UnderlayConfig{}, zap.NewNop())
	l3Info, err := expPE1.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !l3Info.Ready {
		t.Fatalf("PE1 EnsureIRBL3SIDs: err=%v info=%+v", err, l3Info)
	}
	evpnExpPE1 := export.NewEVPNExporter(pe1, mapOpsPE1, locPE1, "2001:db8:ff::1", zap.NewNop())
	if err := evpnExpPE1.EnableBD(eviBindPE1, evpnIRBBDID, uint32(sviIdx)); err != nil {
		t.Fatalf("PE1 EnableBD: %v", err)
	}
	evpnExpPE1.SetBDIRB(evpnIRBBDID, &export.BDIRBExportConfig{
		L3VRFName: "tenant-a",
		RouterMAC: "02:00:00:00:01:50",
		L3Info:    l3Info,
	})

	nw := netlinkwatch.NewNeighWatcher(zap.NewNop())
	nw.SetNeighSink(evpnExpPE1)
	nw.RegisterSVI(sviIdx, evpnIRBBDID,
		[]netip.Addr{netip.MustParseAddr("10.150.0.1"), netip.MustParseAddr("2001:db8:150::1")},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x50},
	)
	if err := nw.Start(ctx); err != nil {
		t.Fatalf("NeighWatcher Start: %v", err)
	}

	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x01, 0x10}
	permMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x01, 0x99}

	// 1. Add NUD_PERMANENT neighbor (must be ignored by loop guard).
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP("10.150.0.99"), HardwareAddr: permMAC,
	}); err != nil {
		t.Fatalf("NeighAdd permanent: %v", err)
	}
	// 2. Add dynamic dual-stack IPv4 + IPv6 neighbors on the same host MAC.
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("10.150.0.10"), HardwareAddr: hostMAC,
	}); err != nil {
		t.Fatalf("NeighAdd IPv4: %v", err)
	}
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("2001:db8:150::10"), HardwareAddr: hostMAC,
	}); err != nil {
		t.Fatalf("NeighAdd IPv6: %v", err)
	}

	wantV4SID := l3Info.V4SID.As16()
	wantV6SID := l3Info.V6SID.As16()
	waitFor(t, "PE2 installs /32 headend_v4_map entry in tenant-a", 15*time.Second, func() bool {
		he, err := mapOpsPE2.GetHeadendV4Exact(tenantPE2.ID, "10.150.0.10/32")
		return err == nil && he.Segments[0] == wantV4SID
	})
	waitFor(t, "PE2 installs /128 headend_v6_map entry in tenant-a", 15*time.Second, func() bool {
		he, err := mapOpsPE2.GetHeadendV6Exact(tenantPE2.ID, "2001:db8:150::10/128")
		return err == nil && he.Segments[0] == wantV6SID
	})
	waitFor(t, "PE2 installs remote MAC in fdb_map", 15*time.Second, func() bool {
		fdb, err := mapOpsPE2.GetFdb(evpnIRBBDID, hostMAC)
		return err == nil && fdb.IsRemote == 1 && fdb.BdId == evpnIRBBDID
	})

	// Bridge-only EVI must NOT receive the L3 host route, and NUD_PERMANENT must NOT leak.
	if _, err := mapOpsPE2.GetHeadendV4Exact(eviPE2.ID, "10.150.0.10/32"); err == nil {
		t.Errorf("bridge-only EVI %d wrongly received /32 host route", eviPE2.ID)
	}
	if _, err := mapOpsPE2.GetHeadendV4Exact(tenantPE2.ID, "10.150.0.99/32"); err == nil {
		t.Errorf("NUD_PERMANENT neighbor 10.150.0.99 leaked into PE2 headend_v4_map")
	}

	// 3. Delete IPv4 neighbor ONLY: /32 withdraws while /128 and fdb_map stay intact.
	if err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET, IP: net.ParseIP("10.150.0.10"),
	}); err != nil {
		t.Fatalf("NeighDel IPv4: %v", err)
	}
	waitFor(t, "PE2 withdraws /32 headend_v4_map entry", 15*time.Second, func() bool {
		_, err := mapOpsPE2.GetHeadendV4Exact(tenantPE2.ID, "10.150.0.10/32")
		return err != nil
	})
	if he6, err := mapOpsPE2.GetHeadendV6Exact(tenantPE2.ID, "2001:db8:150::10/128"); err != nil || he6.Segments[0] != wantV6SID {
		t.Fatalf("IPv6 /128 must survive IPv4 withdraw: err=%v he=%+v", err, he6)
	}
	if fdb, err := mapOpsPE2.GetFdb(evpnIRBBDID, hostMAC); err != nil || fdb.IsRemote != 1 {
		t.Fatalf("fdb_map entry must survive while IPv6 Dual-TLV RT2 backs MAC: err=%v fdb=%+v", err, fdb)
	}

	// 4. Delete IPv6 neighbor -> both /128 and fdb_map withdraw cleanly.
	if err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET6, IP: net.ParseIP("2001:db8:150::10"),
	}); err != nil {
		t.Fatalf("NeighDel IPv6: %v", err)
	}
	waitFor(t, "PE2 withdraws /128 headend_v6_map entry", 15*time.Second, func() bool {
		_, err := mapOpsPE2.GetHeadendV6Exact(tenantPE2.ID, "2001:db8:150::10/128")
		return err != nil
	})
	waitFor(t, "PE2 withdraws fdb_map entry", 15*time.Second, func() bool {
		_, err := mapOpsPE2.GetFdb(evpnIRBBDID, hostMAC)
		return err != nil
	})

	// 5. Full PE1 teardown in LIFO order: detach sink -> stop watcher -> Close EVPNExporter -> Stop Exporter.
	nw.SetNeighSink(nil)
	nw.Stop()
	evpnExpPE1.Close()
	expPE1.Stop()

	// Verify 0 leaked entries in PE1 sid_function_map and PE2 headend/fdb/bd_peer maps.
	if sids, err := mapOpsPE1.ListSidFunctions(); err != nil || len(sids) != 0 {
		t.Errorf("PE1 sid_function_map leaked entries after teardown: err=%v sids=%+v", err, sids)
	}
	waitFor(t, "PE2 bd_peer_map empty after PE1 RT3/RT2 teardown", 15*time.Second, func() bool {
		peers, err := mapOpsPE2.ListBdPeers()
		return err == nil && len(peers) == 0
	})
	if v4s, err := mapOpsPE2.ListHeadendV4IDs(); err != nil || len(v4s) != 0 {
		t.Errorf("PE2 headend_v4_map leaked entries: err=%v entries=%+v", err, v4s)
	}
	if v6s, err := mapOpsPE2.ListHeadendV6IDs(); err != nil || len(v6s) != 0 {
		t.Errorf("PE2 headend_v6_map leaked entries: err=%v entries=%+v", err, v6s)
	}
	if fdbs, err := mapOpsPE2.ListFdb(); err != nil || len(fdbs) != 0 {
		t.Errorf("PE2 fdb_map leaked entries: err=%v entries=%+v", err, fdbs)
	}
}

type nsIRBNeighOps struct {
	target netns.NsHandle
	inner  apply.IRBNeighOps
}

func (n *nsIRBNeighOps) runInNS(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		return err
	}
	defer func() {
		_ = netns.Set(orig)
		_ = orig.Close()
	}()
	if err := netns.Set(n.target); err != nil {
		return err
	}
	return fn()
}

func (n *nsIRBNeighOps) SetPermanentNeigh(sviIfindex int, ip netip.Addr, mac net.HardwareAddr) error {
	return n.runInNS(func() error { return n.inner.SetPermanentNeigh(sviIfindex, ip, mac) })
}

func (n *nsIRBNeighOps) DelPermanentNeigh(sviIfindex int, ip netip.Addr) error {
	return n.runInNS(func() error { return n.inner.DelPermanentNeigh(sviIfindex, ip) })
}

func (n *nsIRBNeighOps) ListPermanentLearnedNeigh(sviIfindex int) (map[netip.Addr]net.HardwareAddr, error) {
	var out map[netip.Addr]net.HardwareAddr
	err := n.runInNS(func() error {
		var lerr error
		out, lerr = n.inner.ListPermanentLearnedNeigh(sviIfindex)
		return lerr
	})
	return out, err
}

type neighEventSpy struct {
	ch chan string
}

func (s *neighEventSpy) OnLocalNeigh(bdID uint16, mac net.HardwareAddr, ip netip.Addr, added bool) {
	select {
	case s.ch <- ip.String() + "/" + mac.String():
	default:
	}
}

// TestLiveEVPNIRB_AsymmetricTwoPE exercises Asymmetric EVPN IRB end-to-end
// across two real GoBGP TCP speakers, real kernel SVIs in an isolated netns,
// real BPF maps, and the production netlinkIRBNeighOps:
//   - PE1 originates L2-only RT2 MAC+IP (no L3 SID, no L3 BGP binding)
//   - PE2 installs NUD_PERMANENT | NTF_EXT_LEARNED on its real kernel SVI + fdb_map
//   - PE2's NeighWatcher NEVER loops back installed NUD_PERMANENT entries
//   - Host MAC move updates the kernel SVI permanent neighbor in place
//   - Withdraw and ClearIRBNeighborsForBD (VrfIrbDetach) leave 0 leaked learned
//     neighbors and 0 leaked BPF entries while preserving operator manual permanent entries.
func TestLiveEVPNIRB_AsymmetricTwoPE(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for BPF maps and network namespace")
	}
	ctx := context.Background()

	pe1Port, pe2Port := gobgp.FreePort(t), gobgp.FreePort(t)
	const (
		bdID = uint16(160)
		l2RT = "65000:160"
	)

	objsPE1, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("PE1 ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objsPE1.Close() })
	mapOpsPE1 := bpf.NewMapOperations(objsPE1)

	objsPE2, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("PE2 ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objsPE2.Close() })
	mapOpsPE2 := bpf.NewMapOperations(objsPE2)

	// Start both GoBGP speakers in host netns before entering the isolated netns.
	pe1 := gobgp.NewSession(zap.NewNop())
	if err := pe1.Start(ctx, bgp.GlobalConfig{
		LocalASN: 65011, RouterID: "10.0.160.1", ListenPort: pe1Port,
	}); err != nil {
		t.Fatalf("PE1 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe1.Stop(ctx) })

	pe2 := gobgp.NewSession(zap.NewNop())
	if err := pe2.Start(ctx, bgp.GlobalConfig{
		LocalASN: 65012, RouterID: "10.0.160.2", ListenPort: pe2Port,
	}); err != nil {
		t.Fatalf("PE2 Start: %v", err)
	}
	t.Cleanup(func() { _ = pe2.Stop(ctx) })

	// Enter isolated kernel netns and build real VRF + SVI bridges for PE1 and PE2.
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("netns.Get: %v", err)
	}
	testNS, err := netns.New()
	if err != nil {
		_ = origNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("netns.New: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(origNS)
		_ = origNS.Close()
		_ = testNS.Close()
		runtime.UnlockOSThread()
	})

	createSVI := func(vrfName string, table uint32, brName string) (vrfIdx, brIdx int) {
		t.Helper()
		v := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: vrfName}, Table: table}
		if err := netlink.LinkAdd(v); err != nil {
			t.Fatalf("LinkAdd %s: %v", vrfName, err)
		}
		if err := netlink.LinkSetUp(v); err != nil {
			t.Fatalf("LinkSetUp %s: %v", vrfName, err)
		}
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: brName}}
		if err := netlink.LinkAdd(br); err != nil {
			t.Fatalf("LinkAdd %s: %v", brName, err)
		}
		if err := netlink.LinkSetMaster(br, v); err != nil {
			t.Fatalf("LinkSetMaster %s: %v", brName, err)
		}
		if err := netlink.LinkSetHardwareAddr(br, net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x60}); err != nil {
			t.Fatalf("LinkSetHardwareAddr %s: %v", brName, err)
		}
		if err := netlink.LinkSetUp(br); err != nil {
			t.Fatalf("LinkSetUp %s: %v", brName, err)
		}
		for _, cidr := range []string{"10.160.0.1/24", "2001:db8:160::1/64"} {
			a, err := netlink.ParseAddr(cidr)
			if err != nil {
				t.Fatalf("ParseAddr(%s): %v", cidr, err)
			}
			if a.IP.To4() == nil {
				a.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(br, a); err != nil {
				t.Fatalf("AddrAdd(%s, %s): %v", brName, cidr, err)
			}
		}
		vl, _ := netlink.LinkByName(vrfName)
		bl, _ := netlink.LinkByName(brName)
		return vl.Attrs().Index, bl.Attrs().Index
	}
	_, pe1SVI := createSVI("vrf-pe1", 1161, "br-asym-pe1")
	pe2VRFIdx, pe2SVI := createSVI("vrf-pe2", 1162, "br-asym-pe2")

	// Install an operator manual NUD_PERMANENT entry (WITHOUT NTF_EXT_LEARNED)
	// on PE2's SVI to prove ClearIRBNeighborsForBD never touches manual entries.
	manualIP := net.ParseIP("10.160.0.250").To4()
	manualMAC := net.HardwareAddr{0x02, 0xfe, 0xfe, 0xfe, 0xfe, 0x01}
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: pe2SVI, Family: unix.AF_INET, State: netlink.NUD_PERMANENT,
		IP: manualIP, HardwareAddr: manualMAC,
	}); err != nil {
		t.Fatalf("NeighAdd manual permanent on PE2: %v", err)
	}

	// Configure PE2 (Asymmetric IRB receiver with NO L3 BGP binding).
	locPE2 := locator.NewManager()
	if err := locPE2.Add(&locator.Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:2:2::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("PE2 locator Add: %v", err)
	}
	vmPE2 := vrfbgp.NewManager()
	if _, err := vmPE2.VRF().SetDevice("vrf-pe2", vrf.Device{TableID: 1162, Ifindex: uint32(pe2VRFIdx)}); err != nil {
		t.Fatalf("PE2 SetDevice: %v", err)
	}
	if _, err := vmPE2.VRF().SetBridge("evi-160", vrf.Bridge{Name: "br-asym-pe2", BdID: bdID, Ifindex: uint32(pe2SVI)}); err != nil {
		t.Fatalf("PE2 SetBridge: %v", err)
	}
	if _, err := vmPE2.VRF().SetIRB("evi-160", vrf.IRB{
		L3VRF: "vrf-pe2", AnycastMAC: "02:00:00:00:01:60",
		AnycastIPv4: "10.160.0.1/24", AnycastIPv6: "2001:db8:160::1/64",
		Mode: vrf.IRBModeAsymmetric,
	}); err != nil {
		t.Fatalf("PE2 SetIRB: %v", err)
	}
	if err := vmPE2.VRF().Reconcile(func(string) (uint32, error) { return 0, nil }, mapOpsPE2); err != nil {
		t.Fatalf("PE2 VRF Reconcile: %v", err)
	}
	if svis, err := mapOpsPE2.ListSviToBd(); err != nil || svis[uint32(pe2SVI)].BdId != bdID {
		t.Fatalf("PE2 svi_to_bd_map = %+v (err=%v), want %d -> %d", svis, err, pe2SVI, bdID)
	}
	if err := vmPE2.Bind(vrfbgp.Binding{
		VRFName: "evi-160",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: l2RT, Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("PE2 Bind evi-160: %v", err)
	}

	pe2NeighOps := &nsIRBNeighOps{target: testNS, inner: apply.NewNetlinkIRBNeighOps()}
	applierPE2 := apply.NewApplier(mapOpsPE2, locPE2, vmPE2, noFIB{}, "LOC2", 65012, zap.NewNop(),
		apply.WithIRBNeighOps(pe2NeighOps))
	subscribeE2E(t, pe2, applierPE2.Apply)

	// Start NeighWatcher on PE2's SVI to prove NUD_PERMANENT | NTF_EXT_LEARNED
	// neighbors installed by applierPE2 NEVER loop back to NeighSink.
	pe2LoopSpy := &neighEventSpy{ch: make(chan string, 16)}
	nwPE2 := netlinkwatch.NewNeighWatcher(zap.NewNop())
	nwPE2.SetNeighSink(pe2LoopSpy)
	nwPE2.RegisterSVI(pe2SVI, bdID,
		[]netip.Addr{netip.MustParseAddr("10.160.0.1"), netip.MustParseAddr("2001:db8:160::1")},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x60})
	if err := nwPE2.Start(ctx); err != nil {
		t.Fatalf("PE2 NeighWatcher Start: %v", err)
	}
	t.Cleanup(func() {
		nwPE2.SetNeighSink(nil)
		nwPE2.Stop()
	})

	// Peer PE1 <-> PE2 over TCP in host netns (netns.Set temporarily to origNS for AddPeer if needed,
	// though GoBGP runs on its own host-netns goroutines).
	if err := pe2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65011, Passive: true,
		HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE2 AddPeer: %v", err)
	}
	if err := pe1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65012, RemotePort: uint16(pe2Port),
		HoldTimeSec: 90, KeepaliveSec: 30,
		Families: []bgp.Family{bgp.FamilyEVPN},
	}); err != nil {
		t.Fatalf("PE1 AddPeer: %v", err)
	}
	waitFor(t, "PE1<->PE2 Asymmetric EVPN session established", 15*time.Second, func() bool {
		ps, err := pe2.Peers(ctx)
		return err == nil && len(ps) == 1 && ps[0].SessionState == "established"
	})

	// Configure PE1 Asymmetric IRB originator (L2-only RT2 MAC+IP, NO L3 SIDs!).
	locPE1 := locator.NewManager()
	if err := locPE1.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("PE1 locator Add: %v", err)
	}
	eviBindPE1 := vrfbgp.Binding{
		VRFName:        "evi-160",
		RD:             "65011:160",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: l2RT, Direction: vrfbgp.DirectionBoth}}},
		},
	}
	evpnExpPE1 := export.NewEVPNExporter(pe1, mapOpsPE1, locPE1, "2001:db8:ff::1", zap.NewNop())
	if err := evpnExpPE1.EnableBD(eviBindPE1, bdID, uint32(pe1SVI)); err != nil {
		t.Fatalf("PE1 EnableBD: %v", err)
	}
	evpnExpPE1.SetBDIRB(bdID, &export.BDIRBExportConfig{
		L3VRFName:  "vrf-pe1",
		RouterMAC:  "02:00:00:00:01:60",
		Asymmetric: true,
	})

	nwPE1 := netlinkwatch.NewNeighWatcher(zap.NewNop())
	nwPE1.SetNeighSink(evpnExpPE1)
	nwPE1.RegisterSVI(pe1SVI, bdID,
		[]netip.Addr{netip.MustParseAddr("10.160.0.1"), netip.MustParseAddr("2001:db8:160::1")},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x60})
	if err := nwPE1.Start(ctx); err != nil {
		t.Fatalf("PE1 NeighWatcher Start: %v", err)
	}

	hostMAC1 := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x16, 0x01}
	hostMAC2 := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x16, 0x02}

	// 1. Add dynamic dual-stack host on PE1 SVI -> originates L2-only RT2 MAC+IP (no L3 SID).
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: pe1SVI, Family: unix.AF_INET, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("10.160.0.10"), HardwareAddr: hostMAC1,
	}); err != nil {
		t.Fatalf("PE1 NeighAdd IPv4: %v", err)
	}
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: pe1SVI, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("2001:db8:160::10"), HardwareAddr: hostMAC1,
	}); err != nil {
		t.Fatalf("PE1 NeighAdd IPv6: %v", err)
	}

	// Verify PE2 installs NUD_PERMANENT | NTF_EXT_LEARNED on its kernel SVI + fdb_map.
	waitFor(t, "PE2 installs IPv4+IPv6 NUD_PERMANENT|NTF_EXT_LEARNED on SVI", 15*time.Second, func() bool {
		m, err := apply.NewNetlinkIRBNeighOps().ListPermanentLearnedNeigh(pe2SVI)
		if err != nil {
			return false
		}
		m4 := m[netip.MustParseAddr("10.160.0.10")]
		m6 := m[netip.MustParseAddr("2001:db8:160::10")]
		return m4.String() == hostMAC1.String() && m6.String() == hostMAC1.String()
	})
	waitFor(t, "PE2 installs remote MAC in fdb_map", 15*time.Second, func() bool {
		fdb, err := mapOpsPE2.GetFdb(bdID, hostMAC1)
		return err == nil && fdb.IsRemote == 1
	})
	if v4s, err := mapOpsPE2.ListHeadendV4IDs(); err != nil || len(v4s) != 0 {
		t.Fatalf("L2-only Asymmetric RT2 must install zero headend_v4_map entries: err=%v v4=%+v", err, v4s)
	}
	if v6s, err := mapOpsPE2.ListHeadendV6IDs(); err != nil || len(v6s) != 0 {
		t.Fatalf("L2-only Asymmetric RT2 must install zero headend_v6_map entries: err=%v v6=%+v", err, v6s)
	}
	// Verify PE2 NeighWatcher did NOT loop back NUD_PERMANENT | NTF_EXT_LEARNED entries.
	select {
	case ev := <-pe2LoopSpy.ch:
		t.Fatalf("PE2 NeighWatcher looped back remote NUD_PERMANENT neighbor: %s", ev)
	case <-time.After(150 * time.Millisecond):
	}

	// 2. Host MAC move on PE1 (10.160.0.10 moves from hostMAC1 -> hostMAC2) updates PE2 kernel SVI in place.
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex: pe1SVI, Family: unix.AF_INET, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("10.160.0.10"), HardwareAddr: hostMAC2,
	}); err != nil {
		t.Fatalf("PE1 NeighSet MAC move: %v", err)
	}
	waitFor(t, "PE2 updates SVI permanent neighbor MAC on MAC move", 15*time.Second, func() bool {
		m, err := apply.NewNetlinkIRBNeighOps().ListPermanentLearnedNeigh(pe2SVI)
		if err != nil {
			return false
		}
		return m[netip.MustParseAddr("10.160.0.10")].String() == hostMAC2.String()
	})

	// 3. Delete IPv4 on PE1 -> PE2 deletes 10.160.0.10 from kernel SVI while IPv6 stays.
	if err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex: pe1SVI, Family: unix.AF_INET, IP: net.ParseIP("10.160.0.10"),
	}); err != nil {
		t.Fatalf("PE1 NeighDel IPv4: %v", err)
	}
	waitFor(t, "PE2 deletes withdrawn IPv4 from SVI permanent neighbors", 15*time.Second, func() bool {
		m, err := apply.NewNetlinkIRBNeighOps().ListPermanentLearnedNeigh(pe2SVI)
		if err != nil {
			return false
		}
		_, hasV4 := m[netip.MustParseAddr("10.160.0.10")]
		_, hasV6 := m[netip.MustParseAddr("2001:db8:160::10")]
		return !hasV4 && hasV6
	})

	// 4. Simulate VrfIrbDetach on PE2 -> clears remaining learned permanent neighbor
	// while preserving operator manual NUD_PERMANENT (10.160.0.250).
	vmPE2.VRF().RemoveIRB("evi-160")
	if err := vmPE2.VRF().Reconcile(func(string) (uint32, error) { return 0, nil }, mapOpsPE2); err != nil {
		t.Fatalf("PE2 Reconcile after detach: %v", err)
	}
	applierPE2.ClearIRBNeighborsForBD(bdID, pe2SVI)
	if m, err := apply.NewNetlinkIRBNeighOps().ListPermanentLearnedNeigh(pe2SVI); err != nil || len(m) != 0 {
		t.Fatalf("PE2 SVI still has learned permanent neighbors after detach: err=%v m=%+v", err, m)
	}
	if svis, err := mapOpsPE2.ListSviToBd(); err != nil || len(svis) != 0 {
		t.Fatalf("PE2 svi_to_bd_map not empty after detach: err=%v svis=%+v", err, svis)
	}
	// Verify operator manual NUD_PERMANENT entry (10.160.0.250) was untouched!
	allPE2Neighs, err := netlink.NeighList(pe2SVI, netlink.FAMILY_V4)
	if err != nil {
		t.Fatalf("NeighList PE2 SVI: %v", err)
	}
	foundManual := false
	for _, n := range allPE2Neighs {
		if n.IP.Equal(manualIP) && (n.State&netlink.NUD_PERMANENT) != 0 && (n.Flags&netlink.NTF_EXT_LEARNED) == 0 {
			foundManual = true
		}
	}
	if !foundManual {
		t.Fatalf("operator manual NUD_PERMANENT entry 10.160.0.250 was wrongly removed: %+v", allPE2Neighs)
	}

	// 5. Full PE1 teardown -> 0 leaked BPF entries across both PEs.
	nwPE1.SetNeighSink(nil)
	nwPE1.Stop()
	evpnExpPE1.Close()

	if sids, err := mapOpsPE1.ListSidFunctions(); err != nil || len(sids) != 0 {
		t.Errorf("PE1 sid_function_map leaked entries: err=%v sids=%+v", err, sids)
	}
	waitFor(t, "PE2 bd_peer_map and fdb_map empty after PE1 teardown", 15*time.Second, func() bool {
		peers, err1 := mapOpsPE2.ListBdPeers()
		fdbs, err2 := mapOpsPE2.ListFdb()
		return err1 == nil && err2 == nil && len(peers) == 0 && len(fdbs) == 0
	})
}
