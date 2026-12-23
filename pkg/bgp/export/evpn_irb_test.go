package export

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type syncSidOps struct {
	mu      sync.Mutex
	created []sidCreate
	deleted []string
}

func (f *syncSidOps) CreateSidFunctionAs(triggerPrefix string, entry *bpf.SidFunctionEntry, _ *bpf.SidAuxEntry, _ bpf.OwnerTag, id sidhold.Identity) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, sidCreate{prefix: triggerPrefix, action: entry.Action, id: id})
	return nil
}

func (f *syncSidOps) DeleteSidFunction(triggerPrefix string, _ bpf.OwnerTag) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, triggerPrefix)
	return nil
}

type syncEVPNAdv struct {
	mu        sync.Mutex
	pushed    []bgp.EVPNRoute
	withdrawn []bgp.EVPNMACKey
	mcast     []bgp.EVPNRoute
}

func (f *syncEVPNAdv) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushed = append(f.pushed, r)
	return nil
}

func (f *syncEVPNAdv) WithdrawEVPNMac(_ context.Context, key bgp.EVPNMACKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.withdrawn = append(f.withdrawn, key)
	return nil
}

func (f *syncEVPNAdv) PushEVPNInclusiveMulticast(_ context.Context, r bgp.EVPNRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mcast = append(f.mcast, r)
	return nil
}

func (f *syncEVPNAdv) WithdrawEVPNInclusiveMulticast(_ context.Context, _ bgp.EVPNMcastKey) error {
	return nil
}

func (f *syncEVPNAdv) PushEVPNEthernetSegment(_ context.Context, _ bgp.EVPNRoute) error { return nil }
func (f *syncEVPNAdv) WithdrawEVPNEthernetSegment(_ context.Context, _ bgp.EVPNESKey) error {
	return nil
}

func newTestIRBExporter(t *testing.T) (*Exporter, *vrfbgp.Manager, *locator.Manager, *fakeSidOps) {
	t.Helper()
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name:              "LOC1",
		Prefix:            netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}); err != nil {
		t.Fatalf("add locator: %v", err)
	}
	vm := vrfbgp.NewManager()
	sid := &fakeSidOps{}
	e := New(&fakeAdvertiser{}, sid, locs, vm, fakeResolver{ifindex: 12, table: 100}, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	return e, vm, locs, sid
}

func TestExporter_EnsureIRBL3SIDs_LifecycleAndPromotion(t *testing.T) {
	e, vm, _, sid := newTestIRBExporter(t)

	// 1. Unbound L3 VRF -> Ready=false, no SIDs minted.
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil {
		t.Fatalf("EnsureIRBL3SIDs(unbound): %v", err)
	}
	if info.Ready || len(sid.created) != 0 {
		t.Fatalf("unbound VRF: info=%+v created=%d, want Ready=false and 0 SIDs", info, len(sid.created))
	}

	// 2. Import-only binding -> Ready=false, no SIDs minted.
	if err := vm.Bind(vrfbgp.Binding{
		VRFName:        "tenant-a",
		RD:             "65000:200",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind(import-only): %v", err)
	}
	info, err = e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || info.Ready || len(sid.created) != 0 {
		t.Fatalf("import-only VRF: err=%v info=%+v created=%d", err, info, len(sid.created))
	}

	// 3. IRB-only tenant L3 VRF (empty Redistribute) with VPNv4/VPNv6 export RT fallback
	//    mints End.DT4 + End.DT6 with irbOnly=true, without touching byTable or ExportStats.
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "tenant-a",
		RD:      "65000:200",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:201", Direction: vrfbgp.DirectionExport}}},
			bgp.FamilyVPNv6: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:201", Direction: vrfbgp.DirectionExport}, {RT: "65000:202", Direction: vrfbgp.DirectionExport}}},
		},
	}); err != nil {
		t.Fatalf("Bind(vpn fallback): %v", err)
	}
	info, err = e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil {
		t.Fatalf("EnsureIRBL3SIDs(irb-only): %v", err)
	}
	if !info.Ready || !info.V4SID.IsValid() || !info.V6SID.IsValid() {
		t.Fatalf("expected Ready with DT4+DT6 SIDs, got %+v", info)
	}
	if !slices.Equal(info.L3ExportRTs, []string{"65000:201", "65000:202"}) {
		t.Errorf("L3ExportRTs = %v, want [65000:201 65000:202]", info.L3ExportRTs)
	}
	if info.Structure != (bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}) {
		t.Errorf("Structure = %+v, want 32/16/16", info.Structure)
	}
	if len(sid.created) != 2 {
		t.Fatalf("created SIDs = %d, want 2", len(sid.created))
	}
	if len(e.byTable) != 0 {
		t.Errorf("irbOnly VRF must not register in byTable, got %d entries", len(e.byTable))
	}
	if stats, _ := e.ExportStats(); len(stats) != 0 {
		t.Errorf("ExportStats must skip irbOnly VRFs, got %+v", stats)
	}
	if active := e.ActiveServiceSIDs(); len(active) != 2 {
		t.Errorf("ActiveServiceSIDs = %v, want 2 IRB-only SIDs", active)
	}

	// 4. Updating RTs with empty Redistribute via AddVRF preserves the minted SIDs.
	updatedEmpty := vrfbgp.Binding{
		VRFName:        "tenant-a",
		RD:             "65000:200",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	if err := vm.Bind(updatedEmpty); err != nil {
		t.Fatalf("Bind(evpn rt): %v", err)
	}
	stampedEmpty, _ := vm.Get("tenant-a")
	if err := e.AddVRF(stampedEmpty); err != nil {
		t.Fatalf("AddVRF(empty redistribute): %v", err)
	}
	info2, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil {
		t.Fatalf("EnsureIRBL3SIDs(after RT update): %v", err)
	}
	if info2.V4SID != info.V4SID || info2.V6SID != info.V6SID {
		t.Errorf("SIDs flapped on RT update: old=(%v,%v) new=(%v,%v)", info.V4SID, info.V6SID, info2.V4SID, info2.V6SID)
	}
	if !slices.Equal(info2.L3ExportRTs, []string{"65000:200"}) {
		t.Errorf("L3ExportRTs = %v, want [65000:200] (FamilyEVPN takes precedence)", info2.L3ExportRTs)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 {
		t.Errorf("expected zero SID churn, created=%d deleted=%d", len(sid.created), len(sid.deleted))
	}

	// 5. Promoting irbOnly -> full auto-advertise via AddVRF with Redistribute
	//    must reuse the existing DT4/DT6 SIDs without double-minting.
	promoted := stampedEmpty
	promoted.Redistribute = []string{"connected"}
	if err := vm.Bind(promoted); err != nil {
		t.Fatalf("Bind(promoted): %v", err)
	}
	stampedPromoted, _ := vm.Get("tenant-a")
	if err := e.AddVRF(stampedPromoted); err != nil {
		t.Fatalf("AddVRF(promote): %v", err)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 {
		t.Fatalf("promotion must not re-mint or delete SIDs: created=%d deleted=%d", len(sid.created), len(sid.deleted))
	}
	if len(e.byTable) != 1 {
		t.Errorf("promoted VRF must register in byTable, got %d", len(e.byTable))
	}
	if stats, _ := e.ExportStats(); len(stats) != 1 {
		t.Errorf("promoted VRF must appear in ExportStats, got %+v", stats)
	}

	// 6. ReleaseIRBL3SIDs must NOT tear down a promoted (non-irbOnly) VRF.
	e.ReleaseIRBL3SIDs("tenant-a")
	if len(sid.deleted) != 0 {
		t.Errorf("ReleaseIRBL3SIDs deleted SIDs of an active redistributed VRF: %v", sid.deleted)
	}

	// 7. Reusing already-enabled VRF returns its existing SIDs.
	info3, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !info3.Ready || info3.V4SID != info.V4SID || info3.V6SID != info.V6SID {
		t.Fatalf("EnsureIRBL3SIDs(reused promoted): err=%v info=%+v", err, info3)
	}
}

func TestExporter_ReleaseIRBL3SIDsAndStopDetach(t *testing.T) {
	// ReleaseIRBL3SIDs cleans up irbOnly SIDs.
	e, vm, _, sid := newTestIRBExporter(t)
	if err := vm.Bind(vrfbgp.Binding{
		VRFName:        "tenant-a",
		RD:             "65000:200",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionExport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if info, err := e.EnsureIRBL3SIDs("tenant-a", ""); err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: err=%v info=%+v", err, info)
	}
	e.ReleaseIRBL3SIDs("tenant-a")
	if len(sid.deleted) != 2 {
		t.Fatalf("ReleaseIRBL3SIDs deleted %d SIDs, want 2", len(sid.deleted))
	}

	// Stop cleans up irbOnly SIDs; Detach retains them.
	if info, err := e.EnsureIRBL3SIDs("tenant-a", ""); err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs(re-mint): err=%v info=%+v", err, info)
	}
	e.Detach()
	if len(sid.deleted) != 2 {
		t.Errorf("Detach must retain irbOnly SIDs, got deleted=%d", len(sid.deleted))
	}

	e2, vm2, _, sid2 := newTestIRBExporter(t)
	if err := vm2.Bind(vrfbgp.Binding{
		VRFName:        "tenant-b",
		RD:             "65000:201",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:201", Direction: vrfbgp.DirectionExport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if info, err := e2.EnsureIRBL3SIDs("tenant-b", ""); err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: err=%v info=%+v", err, info)
	}
	e2.Stop()
	if len(sid2.deleted) != 2 {
		t.Errorf("Stop must release irbOnly SIDs, got deleted=%d", len(sid2.deleted))
	}
}

func TestEVPNExporter_IRB_DualTLVOriginateWithdrawAndCap(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)

	// Configure IRB BEFORE EnableBD to verify ordering independence.
	l3V4 := netip.MustParseAddr("fd00:1:1:100::")
	l3V6 := netip.MustParseAddr("fd00:1:1:101::")
	l3Struct := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	e.SetBDIRB(100, &BDIRBExportConfig{
		L3VRFName: "tenant-a",
		RouterMAC: "02:00:00:00:01:00",
		L3Info: L3IRBExportInfo{
			V4SID:       l3V4,
			V6SID:       l3V6,
			Structure:   l3Struct,
			L3ExportRTs: []string{"65000:200"},
			Ready:       true,
		},
	})

	b := evpnTestBinding()
	b.MaxPrefixes = 3
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	dt2u, _ := sidForAction(sid.created, endpointActionDT2U)

	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01}
	ip4 := netip.MustParseAddr("10.10.0.10")
	ip6 := netip.MustParseAddr("2001:db8:10::10")

	// Slot 1: MAC-only RT2, Slot 2: MAC+IPv4 Dual-TLV, Slot 3: MAC+IPv6 Dual-TLV.
	e.OnLocalMAC(100, mac, true)
	e.OnLocalNeigh(100, mac, ip4, true)
	e.OnLocalNeigh(100, mac, ip6, true)

	if len(adv.pushed) != 3 {
		t.Fatalf("pushed = %d, want 3 (1 MAC-only + 2 Dual-TLV)", len(adv.pushed))
	}
	rV4 := adv.pushed[1]
	if rV4.IPAddr != "10.10.0.10" || rV4.SRv6SID+"/128" != dt2u || rV4.L3SRv6SID != l3V4.String() ||
		rV4.RouterMAC != "02:00:00:00:01:00" || !slices.Equal(rV4.L3RTs, []string{"65000:200"}) ||
		rV4.L3SIDStructure != l3Struct {
		t.Errorf("IPv4 Dual-TLV RT2 mismatch: %+v", rV4)
	}
	rV6 := adv.pushed[2]
	if rV6.IPAddr != "2001:db8:10::10" || rV6.L3SRv6SID != l3V6.String() {
		t.Errorf("IPv6 Dual-TLV RT2 mismatch: %+v", rV6)
	}

	// Slot 4 exceeds MaxPrefixes=3 -> held in waitingHosts until a slot frees.
	ip4Extra := netip.MustParseAddr("10.10.0.11")
	e.OnLocalNeigh(100, mac, ip4Extra, true)
	if len(adv.pushed) != 3 {
		t.Fatalf("cap violated: pushed = %d, want 3", len(adv.pushed))
	}

	// Removing ip4 frees a slot -> ip4Extra refills automatically!
	e.OnLocalNeigh(100, mac, ip4, false)
	if len(adv.withdrawn) != 1 || adv.withdrawn[0].IPAddr != "10.10.0.10" || adv.withdrawn[0].MAC != mac.String() {
		t.Fatalf("withdrawn = %+v, want ip4 withdraw", adv.withdrawn)
	}
	if len(adv.pushed) != 4 || adv.pushed[3].IPAddr != "10.10.0.11" {
		t.Fatalf("refill did not advertise waiting host: pushed=%+v", adv.pushed)
	}

	// Updating L3 RTs via SetBDIRB re-advertises active hosts with new RTs.
	e.SetBDIRB(100, &BDIRBExportConfig{
		L3VRFName: "tenant-a",
		RouterMAC: "02:00:00:00:01:00",
		L3Info: L3IRBExportInfo{
			DT46SID:     netip.MustParseAddr("fd00:1:1:146::"),
			Structure:   l3Struct,
			L3ExportRTs: []string{"65000:299"},
			Ready:       true,
		},
	})
	if len(adv.pushed) != 6 {
		t.Fatalf("expected 2 re-advertisements after SetBDIRB change, got total pushed=%d", len(adv.pushed))
	}
	if adv.pushed[4].L3SRv6SID != "fd00:1:1:146::" || adv.pushed[4].L3EndpointBehavior != srv6BehaviorEndDT46 ||
		!slices.Equal(adv.pushed[4].L3RTs, []string{"65000:299"}) {
		t.Errorf("DT46 re-advertisement mismatch: %+v", adv.pushed[4])
	}

	// ClearBDIRB withdraws all active Dual-TLV host RT2s without touching MAC-only RT2.
	e.ClearBDIRB(100)
	if len(adv.withdrawn) != 3 {
		t.Fatalf("ClearBDIRB should withdraw 2 active hosts (total 3), got %+v", adv.withdrawn)
	}
	for _, k := range adv.withdrawn[1:] {
		if k.IPAddr == "" {
			t.Errorf("ClearBDIRB must not withdraw MAC-only RT2: %+v", k)
		}
	}

	// DisableBD withdraws remaining MAC-only RT2; Close withdraws everything cleanly.
	e.DisableBD(100)
	if len(adv.withdrawn) != 4 || adv.withdrawn[3].IPAddr != "" {
		t.Fatalf("DisableBD should withdraw MAC-only RT2, got %+v", adv.withdrawn)
	}
}

func TestEVPNExporter_AndExporter_ConcurrentLockOrderNoDeadlock(t *testing.T) {
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add locator: %v", err)
	}
	vm := vrfbgp.NewManager()
	l3Bind := vrfbgp.Binding{
		VRFName:        "tenant-a",
		RD:             "65000:200",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	if err := vm.Bind(l3Bind); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	sid := &syncSidOps{}
	exp := New(&fakeAdvertiser{}, sid, locs, vm, fakeResolver{ifindex: 12, table: 100}, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	evpnExp := NewEVPNExporter(&syncEVPNAdv{}, sid, locs, "2001:db8:ff::1", zap.NewNop())
	if err := evpnExp.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}

	const iters = 40
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range iters {
			info, err := exp.EnsureIRBL3SIDs("tenant-a", "LOC1")
			if err != nil {
				t.Errorf("EnsureIRBL3SIDs(%d): %v", i, err)
				return
			}
			// Must be called OUTSIDE Exporter locks (Lock Ordering DAG).
			evpnExp.SetBDIRB(100, &BDIRBExportConfig{
				L3VRFName: "tenant-a",
				RouterMAC: "02:00:00:00:01:00",
				L3Info:    info,
			})
		}
	}()
	go func() {
		defer wg.Done()
		mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01}
		for i := range iters {
			ip := netip.AddrFrom4([4]byte{10, 10, 0, byte(10 + i%8)})
			evpnExp.OnLocalNeigh(100, mac, ip, i%2 == 0)
			evpnExp.OnLocalMAC(100, mac, true)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range iters {
			b := l3Bind
			if i%2 == 1 {
				b.Families = map[bgp.Family]vrfbgp.FamilyPolicy{
					bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionBoth}, {RT: "65000:205", Direction: vrfbgp.DirectionExport}}},
				}
			}
			_ = vm.Bind(b)
			_ = exp.AddVRF(b)
		}
	}()
	wg.Wait()
	evpnExp.Close()
	exp.Stop()
}

func TestEVPNExporter_IRB_ClearDropsStaleLocalHostsAcrossDetachReattach(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	cfg := &BDIRBExportConfig{
		L3VRFName: "tenant-a",
		RouterMAC: "02:00:00:00:01:00",
		L3Info: L3IRBExportInfo{
			V4SID:       netip.MustParseAddr("fd00:1:1:100::"),
			L3ExportRTs: []string{"65000:200"},
			Ready:       true,
		},
	}
	e.SetBDIRB(100, cfg)

	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x05}
	ip := netip.MustParseAddr("10.0.0.5")
	e.OnLocalNeigh(100, mac, ip, true)
	if len(adv.pushed) != 1 {
		t.Fatalf("initial pushed = %d, want 1", len(adv.pushed))
	}

	// Ready=false (SVI stays registered while L3 VRF is temporarily unready) keeps localHosts.
	unready := cloneBDIRBConfig(cfg)
	unready.L3Info.Ready = false
	e.SetBDIRB(100, unready)
	if len(adv.withdrawn) != 1 {
		t.Fatalf("Ready=false withdrawn = %d, want 1", len(adv.withdrawn))
	}
	e.SetBDIRB(100, cfg)
	if len(adv.pushed) != 2 {
		t.Fatalf("Ready=true after temporary unready should re-advertise live host: pushed=%d", len(adv.pushed))
	}

	// ClearBDIRB (IRB detach) must forget localHosts so a host that disappeared
	// while detached is NOT re-advertised upon re-attach.
	e.ClearBDIRB(100)
	if len(adv.withdrawn) != 2 {
		t.Fatalf("ClearBDIRB withdrawn = %d, want 2", len(adv.withdrawn))
	}
	e.SetBDIRB(100, cfg)
	if len(adv.pushed) != 2 {
		t.Fatalf("re-attach after ClearBDIRB re-advertised stale localHost: pushed=%+v", adv.pushed)
	}
}

func TestExporter_PromoteIRBOnlyRollbackPreservesDT46State(t *testing.T) {
	t.Run("keeps existing DT46 SID when promotion fails RegisterTable", func(t *testing.T) {
		e, vm, _, sid := newTestIRBExporter(t)
		b := vrfbgp.Binding{
			VRFName:        "tenant-dt46",
			RD:             "65000:210",
			DefaultLocator: "LOC1",
			EVPNRT5:        vrfbgp.EVPNRT5Config{UseDT46: true},
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:210", Direction: vrfbgp.DirectionExport}}},
			},
		}
		if err := vm.Bind(b); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		info, err := e.EnsureIRBL3SIDs("tenant-dt46", "LOC1")
		if err != nil || !info.Ready || !info.DT46SID.IsValid() {
			t.Fatalf("EnsureIRBL3SIDs: err=%v info=%+v", err, info)
		}
		// Promote with UseDT46=false and an invalid redistribute protocol so RegisterTable fails.
		promoted, _ := vm.Get("tenant-dt46")
		promoted.EVPNRT5 = vrfbgp.EVPNRT5Config{}
		promoted.Redistribute = []string{"not-a-valid-protocol"}
		if err := e.AddVRF(promoted); err == nil {
			t.Fatal("expected AddVRF promotion to fail on invalid redistribute protocol")
		}
		if len(sid.deleted) != 0 {
			t.Fatalf("failed promotion must not delete existing DT46 SID: deleted=%v", sid.deleted)
		}
		after, err := e.EnsureIRBL3SIDs("tenant-dt46", "LOC1")
		if err != nil || after.DT46SID != info.DT46SID {
			t.Fatalf("existing DT46 SID lost after failed promotion: err=%v got=%v want=%v", err, after.DT46SID, info.DT46SID)
		}
	})

	t.Run("removes newly minted DT46 SID when promotion fails RegisterTable", func(t *testing.T) {
		e, vm, _, sid := newTestIRBExporter(t)
		b := vrfbgp.Binding{
			VRFName:        "tenant-mint",
			RD:             "65000:211",
			DefaultLocator: "LOC1",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:211", Direction: vrfbgp.DirectionExport}}},
			},
		}
		if err := vm.Bind(b); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		info, err := e.EnsureIRBL3SIDs("tenant-mint", "LOC1")
		if err != nil || !info.Ready || info.DT46SID.IsValid() {
			t.Fatalf("EnsureIRBL3SIDs: err=%v info=%+v", err, info)
		}
		// Promote requesting a NEW DT46 SID with an invalid redistribute protocol.
		promoted, _ := vm.Get("tenant-mint")
		promoted.EVPNRT5 = vrfbgp.EVPNRT5Config{Enabled: true, UseDT46: true}
		promoted.Redistribute = []string{"not-a-valid-protocol"}
		if err := e.AddVRF(promoted); err == nil {
			t.Fatal("expected AddVRF promotion to fail on invalid redistribute protocol")
		}
		if len(sid.deleted) != 1 {
			t.Fatalf("failed promotion must roll back newly minted DT46 SID: deleted=%v", sid.deleted)
		}
		after, err := e.EnsureIRBL3SIDs("tenant-mint", "LOC1")
		if err != nil || after.DT46SID.IsValid() {
			t.Fatalf("newly minted DT46 SID leaked into state after rollback: err=%v info=%+v", err, after)
		}
	})
}

func TestExporter_EnsureIRBL3SIDs_TwoEVIsDifferentFallbackLocatorsNoThrash(t *testing.T) {
	e, vm, locs, sid := newTestIRBExporter(t)
	if err := locs.Add(&locator.Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:1:2::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add LOC2: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "tenant-shared",
		RD:      "65000:220",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:220", Direction: vrfbgp.DirectionExport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	// EVI1 mints using fallback LOC1; EVI2 with fallback LOC2 must reuse LOC1's SIDs
	// without tearing them down or thrashing.
	info1, err := e.EnsureIRBL3SIDs("tenant-shared", "LOC1")
	if err != nil || !info1.Ready {
		t.Fatalf("EnsureIRBL3SIDs(LOC1): err=%v info=%+v", err, info1)
	}
	info2, err := e.EnsureIRBL3SIDs("tenant-shared", "LOC2")
	if err != nil || !info2.Ready {
		t.Fatalf("EnsureIRBL3SIDs(LOC2): err=%v info=%+v", err, info2)
	}
	if info2.V4SID != info1.V4SID || info2.V6SID != info1.V6SID {
		t.Fatalf("two EVIs thrashed shared IRB L3 SIDs: info1=%+v info2=%+v", info1, info2)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 {
		t.Fatalf("expected zero churn between EVIs, created=%d deleted=%d", len(sid.created), len(sid.deleted))
	}

	// If LOC1 is deleted, the next sync re-mints cleanly onto LOC2.
	if err := locs.Delete("LOC1", true); err != nil {
		t.Fatalf("Delete LOC1: %v", err)
	}
	info3, err := e.EnsureIRBL3SIDs("tenant-shared", "LOC2")
	if err != nil || !info3.Ready || info3.V4SID == info1.V4SID {
		t.Fatalf("expected re-mint onto LOC2 after LOC1 delete: err=%v info3=%+v", err, info3)
	}
}

func TestEVPNExporter_IRB_ReplaceCSIDBehaviors(t *testing.T) {
	locs := replaceCSIDLocatorManager(t, "LOC-REP")
	vm := vrfbgp.NewManager()
	sid := &fakeSidOps{}
	l3Exp := New(&fakeAdvertiser{}, sid, locs, vm, fakeResolver{ifindex: 12, table: 100}, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())

	if err := vm.Bind(vrfbgp.Binding{
		VRFName:        "tenant-rep",
		RD:             "65000:300",
		DefaultLocator: "LOC-REP",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:300", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("Bind tenant-rep: %v", err)
	}
	info, err := l3Exp.EnsureIRBL3SIDs("tenant-rep", "LOC-REP")
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: err=%v info=%+v", err, info)
	}
	if info.LocBehavior != locator.BehaviorReplaceCSID {
		t.Fatalf("info.LocBehavior = %v, want BehaviorReplaceCSID", info.LocBehavior)
	}

	adv := &fakeEVPNAdv{}
	evpnExp := NewEVPNExporter(adv, &fakeSidOps{}, locs, "2001:db8:ff::1", zap.NewNop())
	if err := evpnExp.EnableBD(vrfbgp.Binding{
		VRFName:        "bd-rep",
		RD:             "65000:301",
		ExportRTs:      []string{"65000:301"},
		DefaultLocator: "LOC-REP",
	}, 100, 42); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	evpnExp.SetBDIRB(100, &BDIRBExportConfig{
		L3VRFName: "tenant-rep",
		RouterMAC: "02:00:00:00:01:00",
		L3Info:    info,
	})

	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x10}
	evpnExp.OnLocalNeigh(100, mac, netip.MustParseAddr("10.10.0.10"), true)
	evpnExp.OnLocalNeigh(100, mac, netip.MustParseAddr("2001:db8:10::10"), true)
	if len(adv.pushed) != 2 {
		t.Fatalf("pushed = %d, want 2", len(adv.pushed))
	}
	if adv.pushed[0].EndpointBehavior != bgp.BehaviorEndDT2UReplaceCSID ||
		adv.pushed[0].L3EndpointBehavior != bgp.BehaviorEndDT4ReplaceCSID {
		t.Errorf("IPv4 Dual-TLV behaviors = (L2=%#04x, L3=%#04x), want (%#04x, %#04x)",
			adv.pushed[0].EndpointBehavior, adv.pushed[0].L3EndpointBehavior,
			bgp.BehaviorEndDT2UReplaceCSID, bgp.BehaviorEndDT4ReplaceCSID)
	}
	if adv.pushed[1].EndpointBehavior != bgp.BehaviorEndDT2UReplaceCSID ||
		adv.pushed[1].L3EndpointBehavior != bgp.BehaviorEndDT6ReplaceCSID {
		t.Errorf("IPv6 Dual-TLV behaviors = (L2=%#04x, L3=%#04x), want (%#04x, %#04x)",
			adv.pushed[1].EndpointBehavior, adv.pushed[1].L3EndpointBehavior,
			bgp.BehaviorEndDT2UReplaceCSID, bgp.BehaviorEndDT6ReplaceCSID)
	}

	// Switching L3 VRF to UseDT46 emits End.DT46 with REPLACE-C-SID.
	if err := vm.Bind(vrfbgp.Binding{
		VRFName:        "tenant-rep",
		RD:             "65000:300",
		DefaultLocator: "LOC-REP",
		EVPNRT5:        vrfbgp.EVPNRT5Config{UseDT46: true},
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:300", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("Bind tenant-rep DT46: %v", err)
	}
	infoDT46, err := l3Exp.EnsureIRBL3SIDs("tenant-rep", "LOC-REP")
	if err != nil || !infoDT46.DT46SID.IsValid() {
		t.Fatalf("EnsureIRBL3SIDs(DT46): err=%v info=%+v", err, infoDT46)
	}
	evpnExp.SetBDIRB(100, &BDIRBExportConfig{
		L3VRFName: "tenant-rep",
		RouterMAC: "02:00:00:00:01:00",
		L3Info:    infoDT46,
	})
	if len(adv.pushed) != 4 {
		t.Fatalf("pushed after DT46 switch = %d, want 4", len(adv.pushed))
	}
	for _, r := range adv.pushed[2:] {
		if r.EndpointBehavior != bgp.BehaviorEndDT2UReplaceCSID || r.L3EndpointBehavior != bgp.BehaviorEndDT46ReplaceCSID {
			t.Errorf("DT46 Dual-TLV behaviors = (L2=%#04x, L3=%#04x), want (%#04x, %#04x)",
				r.EndpointBehavior, r.L3EndpointBehavior,
				bgp.BehaviorEndDT2UReplaceCSID, bgp.BehaviorEndDT46ReplaceCSID)
		}
	}

	// Changing only LocBehavior (replace_csid -> classic) triggers re-advertise with classic DT46.
	classicInfo := infoDT46
	classicInfo.LocBehavior = locator.BehaviorClassic
	evpnExp.SetBDIRB(100, &BDIRBExportConfig{
		L3VRFName: "tenant-rep",
		RouterMAC: "02:00:00:00:01:00",
		L3Info:    classicInfo,
	})
	if len(adv.pushed) != 6 {
		t.Fatalf("pushed after LocBehavior change = %d, want 6", len(adv.pushed))
	}
	for _, r := range adv.pushed[4:] {
		if r.L3EndpointBehavior != srv6BehaviorEndDT46 {
			t.Errorf("classic DT46 L3EndpointBehavior = %#04x, want %#04x", r.L3EndpointBehavior, srv6BehaviorEndDT46)
		}
	}
}

func TestEVPNExporter_AsymmetricL2OnlyRT2MACIP(t *testing.T) {
	_, _, locs, sid := newTestIRBExporter(t)
	adv := &syncEVPNAdv{}
	evpnExp := NewEVPNExporter(adv, sid, locs, "2001:db8:ff::1", zap.NewNop())

	b := vrfbgp.Binding{
		VRFName:        "evi-100",
		RD:             "65000:100",
		DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	if err := evpnExp.EnableBD(b, 100, 50); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	// Asymmetric mode originates L2-only RT2 MAC+IP even with L3Info.Ready == false.
	evpnExp.SetBDIRB(100, &BDIRBExportConfig{
		L3VRFName:  "tenant-a",
		RouterMAC:  "02:00:00:00:01:00",
		Asymmetric: true,
	})
	mac := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10}
	evpnExp.OnLocalNeigh(100, mac, netip.MustParseAddr("10.10.0.10"), true)
	evpnExp.OnLocalNeigh(100, mac, netip.MustParseAddr("2001:db8:10::10"), true)

	if len(adv.pushed) != 2 {
		t.Fatalf("pushed = %d, want 2 L2-only RT2 MAC+IP routes", len(adv.pushed))
	}
	for _, r := range adv.pushed {
		if r.SRv6SID == "" || r.IPAddr == "" || r.MAC != mac.String() {
			t.Errorf("incomplete L2-only RT2 MAC+IP: %+v", r)
		}
		if r.L3SRv6SID != "" || len(r.L3RTs) != 0 || r.RouterMAC != "" {
			t.Errorf("asymmetric RT2 MAC+IP must carry no L3 SID/RT/RouterMAC: %+v", r)
		}
	}

	evpnExp.OnLocalNeigh(100, mac, netip.MustParseAddr("10.10.0.10"), false)
	if len(adv.withdrawn) != 1 || adv.withdrawn[0].IPAddr != "10.10.0.10" {
		t.Fatalf("withdrawn = %+v, want 10.10.0.10", adv.withdrawn)
	}
	evpnExp.ClearBDIRB(100)
	if len(adv.withdrawn) != 2 {
		t.Fatalf("withdrawn after ClearBDIRB = %d, want 2", len(adv.withdrawn))
	}
}
