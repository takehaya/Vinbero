package export

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func addClassicLocator(t testing.TB, mgr *locator.Manager, name, prefix string) {
	t.Helper()
	if err := mgr.Add(&locator.Locator{
		Name:              name,
		Prefix:            netip.MustParsePrefix(prefix),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}); err != nil {
		t.Fatalf("add locator %s: %v", name, err)
	}
}

func makeL3Binding(name, rd, loc string) vrfbgp.Binding {
	return vrfbgp.Binding{
		VRFName:        name,
		VRFID:          1,
		VRFSaved:       true,
		RD:             rd,
		DefaultLocator: loc,
		Redistribute:   []string{"connected"},
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: rd, Direction: vrfbgp.DirectionExport}}},
			bgp.FamilyVPNv6: {RouteTargets: []vrfbgp.RouteTarget{{RT: rd, Direction: vrfbgp.DirectionExport}}},
		},
	}
}

func makeEVPNBinding(name, rd, loc string) vrfbgp.Binding {
	return vrfbgp.Binding{
		VRFName:        name,
		VRFID:          2,
		VRFSaved:       true,
		RD:             rd,
		DefaultLocator: loc,
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: rd, Direction: vrfbgp.DirectionExport}}},
		},
	}
}

func TestNormalRestartPreservesL3ServiceSIDs(t *testing.T) {
	store := &memSIDStore{}

	locs1 := locator.NewManager()
	addClassicLocator(t, locs1, "LOC1", "fd00:1:1::/48")
	sidOps1 := &fakeSidOps{}
	recs1 := NewServiceSIDRecords(store, zap.NewNop())
	res1 := &multiVRFResolver{vrfs: map[string]resolvedVRF{
		"vrf-b": {ifindex: 10, table: 100},
	}}
	exp1 := New(&fakeAdvertiser{}, sidOps1, locs1, vrfbgp.NewManager(), res1, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	exp1.SetServiceSIDRecords(recs1)
	if _, err := exp1.EnableVRF(makeL3Binding("vrf-b", "65000:2", "LOC1")); err != nil {
		t.Fatalf("run1 EnableVRF: %v", err)
	}
	vrfBDT4, _ := sidForAction(sidOps1.created, endpointActionDT4)
	vrfBDT6, _ := sidForAction(sidOps1.created, endpointActionDT6)

	exp1.Close()
	if len(store.recs) != 2 {
		t.Fatalf("Close() dropped service SID records: got %v", store.recs)
	}

	locs2 := locator.NewManager()
	addClassicLocator(t, locs2, "LOC1", "fd00:1:1::/48")
	sidOps2 := &fakeSidOps{}
	recs2 := NewServiceSIDRecords(store, zap.NewNop())
	recs2.ReserveTargets(locs2, []ServiceSIDTarget{
		{VRF: "vrf-a", Action: endpointActionDT4, LocatorName: "LOC1"},
		{VRF: "vrf-a", Action: endpointActionDT6, LocatorName: "LOC1"},
		{VRF: "vrf-b", Action: endpointActionDT4, LocatorName: "LOC1"},
		{VRF: "vrf-b", Action: endpointActionDT6, LocatorName: "LOC1"},
	})
	res2 := &multiVRFResolver{vrfs: map[string]resolvedVRF{
		"vrf-a": {ifindex: 11, table: 101},
		"vrf-b": {ifindex: 12, table: 102},
	}}
	exp2 := New(&fakeAdvertiser{}, sidOps2, locs2, vrfbgp.NewManager(), res2, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	exp2.SetServiceSIDRecords(recs2)

	if _, err := exp2.EnableVRF(makeL3Binding("vrf-a", "65000:1", "LOC1")); err != nil {
		t.Fatalf("run2 EnableVRF(vrf-a): %v", err)
	}
	if _, err := exp2.EnableVRF(makeL3Binding("vrf-b", "65000:2", "LOC1")); err != nil {
		t.Fatalf("run2 EnableVRF(vrf-b): %v", err)
	}
	vrfASIDs := []string{sidOps2.created[0].prefix, sidOps2.created[1].prefix}
	vrfBSIDs := []string{sidOps2.created[2].prefix, sidOps2.created[3].prefix}
	if slices.Contains(vrfASIDs, vrfBDT4) || slices.Contains(vrfASIDs, vrfBDT6) {
		t.Fatalf("new vrf-a stole vrf-b's saved SIDs: vrf-a=%v vrf-b-saved=%s,%s", vrfASIDs, vrfBDT4, vrfBDT6)
	}
	if !slices.Contains(vrfBSIDs, vrfBDT4) || !slices.Contains(vrfBSIDs, vrfBDT6) {
		t.Fatalf("vrf-b did not reuse saved SIDs: got %v want %s and %s", vrfBSIDs, vrfBDT4, vrfBDT6)
	}
}

func TestNormalRestartPreservesEVPNServiceSIDs(t *testing.T) {
	store := &memSIDStore{}

	locs1 := locator.NewManager()
	addClassicLocator(t, locs1, "LOC1", "fd00:1:1::/48")
	sidOps1 := &fakeSidOps{}
	recs1 := NewServiceSIDRecords(store, zap.NewNop())
	evpn1 := NewEVPNExporter(&fakeEVPNAdv{}, sidOps1, locs1, "2001:db8:ff::1", zap.NewNop())
	evpn1.SetServiceSIDRecords(recs1)
	if err := evpn1.EnableBD(makeEVPNBinding("evi100", "65000:100", "LOC1"), 100, 10); err != nil {
		t.Fatalf("run1 EnableBD: %v", err)
	}
	savedDT2U, _ := sidForAction(sidOps1.created, endpointActionDT2U)
	savedDT2M, _ := sidForAction(sidOps1.created, endpointActionDT2M)

	evpn1.Close()
	if len(store.recs) != 2 {
		t.Fatalf("EVPN Close() dropped records: got %v", store.recs)
	}

	locs2 := locator.NewManager()
	addClassicLocator(t, locs2, "LOC1", "fd00:1:1::/48")
	sidOps2 := &fakeSidOps{}
	recs2 := NewServiceSIDRecords(store, zap.NewNop())
	recs2.ReserveTargets(locs2, []ServiceSIDTarget{
		{VRF: "evi50", BdID: 50, Action: endpointActionDT2U, LocatorName: "LOC1"},
		{VRF: "evi50", BdID: 50, Action: endpointActionDT2M, LocatorName: "LOC1"},
		{VRF: "evi100", BdID: 100, Action: endpointActionDT2U, LocatorName: "LOC1"},
		{VRF: "evi100", BdID: 100, Action: endpointActionDT2M, LocatorName: "LOC1"},
	})
	evpn2 := NewEVPNExporter(&fakeEVPNAdv{}, sidOps2, locs2, "2001:db8:ff::1", zap.NewNop())
	evpn2.SetServiceSIDRecords(recs2)
	if err := evpn2.EnableBD(makeEVPNBinding("evi50", "65000:50", "LOC1"), 50, 9); err != nil {
		t.Fatalf("run2 EnableBD(50): %v", err)
	}
	if err := evpn2.EnableBD(makeEVPNBinding("evi100", "65000:100", "LOC1"), 100, 10); err != nil {
		t.Fatalf("run2 EnableBD(100): %v", err)
	}
	got100 := evpn2.SIDsForBD(100)
	if !slices.Contains(got100, savedDT2U) || !slices.Contains(got100, savedDT2M) {
		t.Fatalf("BD 100 SIDs = %v, want %s and %s", got100, savedDT2U, savedDT2M)
	}

	evpn2.DisableBD(100)
	for _, r := range store.recs {
		if r.BdID == 100 {
			t.Errorf("DisableBD did not drop BD 100 record: %+v", r)
		}
	}
}

func TestRetainSIDsPreservesEVPNRecords(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "vrf1", Action: endpointActionDT4},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "vrf1", Action: endpointActionDT6},
		{SID: netip.MustParseAddr("fd00:1:1:14::"), VRF: "evi100", BdID: 100, Action: endpointActionDT2U},
		{SID: netip.MustParseAddr("fd00:1:1:15::"), VRF: "evi100", BdID: 100, Action: endpointActionDT2M},
	}}
	recs := NewServiceSIDRecords(store, zap.NewNop())
	_ = RetainSIDs(inv, e.locators, recs, mapResolver{"vrf1": 10}, zap.NewNop())

	evpnCount := 0
	for _, r := range store.recs {
		if r.BdID == 100 {
			evpnCount++
		}
	}
	if evpnCount != 2 {
		t.Fatalf("RetainSIDs wiped EVPN records: got %+v", store.recs)
	}
}

func TestLocatorChangeFallsBackToFreshSID(t *testing.T) {
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "vrf1", Action: endpointActionDT4},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "vrf1", Action: endpointActionDT6},
	}}
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	addClassicLocator(t, locs, "LOC2", "fd00:2:2::/48")
	sidOps := &fakeSidOps{}
	recs := NewServiceSIDRecords(store, zap.NewNop())
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{"vrf1": {ifindex: 10, table: 100}}}
	exp := New(&fakeAdvertiser{}, sidOps, locs, vrfbgp.NewManager(), res, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	exp.SetServiceSIDRecords(recs)

	if _, err := exp.EnableVRF(makeL3Binding("vrf1", "65000:1", "LOC2")); err != nil {
		t.Fatalf("EnableVRF on LOC2: %v", err)
	}
	if len(store.recs) != 2 {
		t.Fatalf("want 2 updated records for LOC2, got %+v", store.recs)
	}
	for _, r := range store.recs {
		if !netip.MustParsePrefix("fd00:2:2::/48").Contains(r.SID) {
			t.Errorf("record %+v was not updated to LOC2", r)
		}
	}
}

func TestReleaseUnclaimedAndPruneInactive(t *testing.T) {
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "active", Action: endpointActionDT4},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "gone", Action: endpointActionDT4},
	}}
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	recs := NewServiceSIDRecords(store, zap.NewNop())
	recs.ReserveTargets(locs, []ServiceSIDTarget{
		{VRF: "active", Action: endpointActionDT4, LocatorName: "LOC1"},
		{VRF: "gone", Action: endpointActionDT4, LocatorName: "LOC1"},
	})
	recs.ReleaseUnclaimed(locs)
	fn := uint32(0x11)
	if _, _, err := locs.AllocateSID("LOC1", &fn); err != nil {
		t.Fatalf("unclaimed function 0x11 leaked: %v", err)
	}
	recs.PruneInactive(map[netip.Addr]struct{}{netip.MustParseAddr("fd00:1:1:10::"): {}})
	if len(store.recs) != 1 || store.recs[0].VRF != "active" {
		t.Fatalf("records after prune = %+v, want only active", store.recs)
	}
}

func TestSweepStaleL2LeavesL3ForGracefulRestart(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	dt2 := netip.MustParseAddr("fd00:1:1:14::")
	dt2m := netip.MustParseAddr("fd00:1:1:15::")
	inv.entries[dt2.String()+"/128"] = &bpf.SidFunctionEntry{Action: endpointActionDT2U}
	inv.entries[dt2m.String()+"/128"] = &bpf.SidFunctionEntry{Action: endpointActionDT2M}
	inv.owners[dt2.String()+"/128"] = bpf.OwnerBuiltin
	inv.owners[dt2m.String()+"/128"] = bpf.OwnerBuiltin

	installed := MarkInstalledSIDs(inv, e.locators, zap.NewNop())
	pendingBefore := installed.Pending()
	if pendingBefore <= 2 {
		t.Fatalf("expected >2 stale entries (L3 + L2), got %d", pendingBefore)
	}
	if removed := installed.SweepStaleL2(); removed != 2 {
		t.Fatalf("SweepStaleL2 removed %d, want 2", removed)
	}
	if !slices.Contains(inv.deleted, dt2.String()+"/128") || !slices.Contains(inv.deleted, dt2m.String()+"/128") || len(inv.deleted) != 2 {
		t.Fatalf("SweepStaleL2 deleted %v, want only %s and %s", inv.deleted, dt2, dt2m)
	}
	if pending := installed.Pending(); pending != pendingBefore-2 {
		t.Fatalf("SweepStaleL2 left %d pending, want %d L3 entries", pending, pendingBefore-2)
	}
	fn14 := uint32(0x14)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn14); err != nil {
		t.Fatalf("swept DT2U function 0x14 still occupied: %v", err)
	}
}

func TestRebindPreservesServiceSIDs(t *testing.T) {
	store := &memSIDStore{}
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	recs := NewServiceSIDRecords(store, zap.NewNop())

	sidOps := &fakeSidOps{}
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{"vrf1": {ifindex: 10, table: 100}}}
	exp := New(&fakeAdvertiser{}, sidOps, locs, vrfbgp.NewManager(), res, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	exp.SetServiceSIDRecords(recs)
	b1 := makeL3Binding("vrf1", "65000:1", "LOC1")
	if _, err := exp.EnableVRF(b1); err != nil {
		t.Fatalf("initial EnableVRF: %v", err)
	}
	origDT4, _ := sidForAction(sidOps.created, endpointActionDT4)
	origDT6, _ := sidForAction(sidOps.created, endpointActionDT6)

	b2 := makeL3Binding("vrf1", "65000:2", "LOC1")
	if err := exp.AddVRF(b2); err != nil {
		t.Fatalf("rebind AddVRF: %v", err)
	}
	active := exp.ActiveServiceSIDs()
	wantDT4 := netip.MustParsePrefix(origDT4).Addr()
	wantDT6 := netip.MustParsePrefix(origDT6).Addr()
	if !slices.Contains(active, wantDT4) || !slices.Contains(active, wantDT6) {
		t.Fatalf("AddVRF rebind minted new SIDs: got %v want %s and %s", active, wantDT4, wantDT6)
	}

	evpnOps := &fakeSidOps{}
	evpn := NewEVPNExporter(&fakeEVPNAdv{}, evpnOps, locs, "2001:db8:ff::1", zap.NewNop())
	evpn.SetServiceSIDRecords(recs)
	if err := evpn.EnableBD(makeEVPNBinding("evi100", "65000:100", "LOC1"), 100, 10); err != nil {
		t.Fatalf("initial EnableBD: %v", err)
	}
	origEVPN := evpn.SIDsForBD(100)
	if err := evpn.EnableBD(makeEVPNBinding("evi100", "65000:101", "LOC1"), 100, 10); err != nil {
		t.Fatalf("rebind EnableBD: %v", err)
	}
	gotEVPN := evpn.SIDsForBD(100)
	for _, s := range origEVPN {
		if !slices.Contains(gotEVPN, s) {
			t.Fatalf("EnableBD rebind minted new SIDs: got %v want %v", gotEVPN, origEVPN)
		}
	}
}

func TestUnwindPreservesServiceSIDRecords(t *testing.T) {
	store := &memSIDStore{}
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	recs := NewServiceSIDRecords(store, zap.NewNop())
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{"vrf1": {ifindex: 10, table: 100}}}
	exp := New(&fakeAdvertiser{}, &fakeSidOps{}, locs, vrfbgp.NewManager(), res, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	exp.SetServiceSIDRecords(recs)
	if _, err := exp.EnableVRF(makeL3Binding("vrf1", "65000:1", "LOC1")); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	exp.unwind([]string{"vrf1"})
	if len(store.recs) != 2 {
		t.Fatalf("unwind dropped persisted records: got %+v", store.recs)
	}
}

func TestRetainSIDsPreservesL3RecordsAbsentFromMap(t *testing.T) {
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	savedDT4 := netip.MustParseAddr("fd00:1:1:10::")
	savedDT6 := netip.MustParseAddr("fd00:1:1:11::")
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: savedDT4, VRF: "vrf-b", Action: endpointActionDT4},
		{SID: savedDT6, VRF: "vrf-b", Action: endpointActionDT6},
	}}
	recs := NewServiceSIDRecords(store, zap.NewNop())

	// Pinned maps exist but contain no earlier L3 SIDs (e.g. normal stop with
	// pin_maps: true followed by enabling graceful_restart: true).
	emptyInv := &inventorySidOps{
		fakeSidOps: &fakeSidOps{},
		entries:    map[string]*bpf.SidFunctionEntry{},
		owners:     map[string]bpf.OwnerTag{},
		aux:        map[uint32]*bpf.SidAuxEntry{},
	}
	_ = RetainSIDs(emptyInv, locs, recs, mapResolver{"vrf-b": 10}, zap.NewNop())
	if len(store.recs) != 2 {
		t.Fatalf("RetainSIDs wiped L3 records absent from map: got %+v", store.recs)
	}

	recs.ReserveTargets(locs, []ServiceSIDTarget{
		{VRF: "vrf-a", Action: endpointActionDT4, LocatorName: "LOC1"},
		{VRF: "vrf-a", Action: endpointActionDT6, LocatorName: "LOC1"},
		{VRF: "vrf-b", Action: endpointActionDT4, LocatorName: "LOC1"},
		{VRF: "vrf-b", Action: endpointActionDT6, LocatorName: "LOC1"},
	})
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{
		"vrf-a": {ifindex: 11, table: 101},
		"vrf-b": {ifindex: 10, table: 100},
	}}
	sidOps := &fakeSidOps{}
	exp := New(&fakeAdvertiser{}, sidOps, locs, vrfbgp.NewManager(), res, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	exp.SetServiceSIDRecords(recs)
	if _, err := exp.EnableVRF(makeL3Binding("vrf-a", "65000:1", "LOC1")); err != nil {
		t.Fatalf("EnableVRF(vrf-a): %v", err)
	}
	if _, err := exp.EnableVRF(makeL3Binding("vrf-b", "65000:2", "LOC1")); err != nil {
		t.Fatalf("EnableVRF(vrf-b): %v", err)
	}
	vrfBSIDs := []string{sidOps.created[2].prefix, sidOps.created[3].prefix}
	if !slices.Contains(vrfBSIDs, savedDT4.String()+"/128") || !slices.Contains(vrfBSIDs, savedDT6.String()+"/128") {
		t.Fatalf("vrf-b did not reuse saved SIDs: got %v want %s and %s", vrfBSIDs, savedDT4, savedDT6)
	}
}

func TestRetainSIDsClaimOrphanSweptAndReleased(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)

	// Start with an empty locator manager so earlier-run SIDs become orphans.
	locs := locator.NewManager()
	r := RetainSIDs(inv, locs, NewServiceSIDRecords(&memSIDStore{}, zap.NewNop()), mapResolver{}, zap.NewNop())
	if len(r.orphans) == 0 {
		t.Fatal("expected orphaned earlier-run SIDs when locator is absent")
	}

	// Locator is registered before Sweep and binds the pre-existing orphan SID.
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	orphanSID := netip.MustParseAddr("fd00:1:1:10::")
	fn := uint32(0x10)
	if _, _, err := locs.AllocateSID("LOC1", &fn); err != nil {
		t.Fatalf("bind orphan SID: %v", err)
	}
	r.ClaimOrphan(orphanSID)

	if removed := r.Sweep(); removed == 0 {
		t.Fatal("Sweep removed 0 SIDs; claimed orphan was not swept")
	}
	if !slices.Contains(inv.deleted, orphanSID.String()+"/128") {
		t.Fatalf("claimed orphan %s was not deleted by Sweep (deleted=%v)", orphanSID, inv.deleted)
	}
	if _, _, err := locs.AllocateSID("LOC1", &fn); err != nil {
		t.Fatalf("claimed orphan function 0x10 not released after Sweep: %v", err)
	}
}

func TestRetainSIDsClaimOrphanKeepsBindingWhenSiblingUsesFunctionRange(t *testing.T) {
	orphanSID := netip.MustParseAddr("fd00:4:4:e010::")
	siblingPrefix := "fd00:4:4:e010:2::/128"
	inv := &inventorySidOps{
		fakeSidOps: &fakeSidOps{},
		entries: map[string]*bpf.SidFunctionEntry{
			orphanSID.String() + "/128": {Action: endpointActionDT4, AuxIndex: 1},
			siblingPrefix:               {Action: 1, AuxIndex: 2},
		},
		owners: map[string]bpf.OwnerTag{
			orphanSID.String() + "/128": bpf.OwnerBuiltin,
			siblingPrefix:               bpf.OwnerRPC,
		},
		aux: map[uint32]*bpf.SidAuxEntry{
			1: {},
		},
	}

	locs := locator.NewManager()
	r := RetainSIDs(inv, locs, NewServiceSIDRecords(&memSIDStore{}, zap.NewNop()), mapResolver{}, zap.NewNop())

	if err := locs.Add(&locator.Locator{
		Name: "USID1", Prefix: netip.MustParsePrefix("fd00:4:4::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		Behavior: locator.BehaviorUSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("Add(USID1): %v", err)
	}
	fn := uint32(0xe010)
	if _, _, err := locs.AllocateSID("USID1", &fn); err != nil {
		t.Fatalf("bind uSID fn 0xe010: %v", err)
	}
	r.ClaimOrphan(orphanSID)

	if removed := r.Sweep(); removed != 1 {
		t.Fatalf("Sweep removed %d, want 1", removed)
	}
	if !slices.Contains(inv.deleted, orphanSID.String()+"/128") {
		t.Fatalf("orphan %s not deleted by Sweep (deleted=%v)", orphanSID, inv.deleted)
	}
	// Sibling uA at fd00:4:4:e010:2::/128 still occupies function range 0xe010.
	if _, _, err := locs.AllocateSID("USID1", &fn); err == nil {
		t.Fatalf("expected fn 0xe010 to remain bound while sibling %s exists", siblingPrefix)
	}
}

func TestSweepStaleL2ReleasesParentOccupiedSlotForSavedEVPNReuse(t *testing.T) {
	savedSID := netip.MustParseAddr("fd00:1:1:10::")
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "PARENT48", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20,
	}); err != nil {
		t.Fatalf("Add(PARENT48): %v", err)
	}
	if err := locs.Add(&locator.Locator{
		Name: "CHILD56", Prefix: netip.MustParsePrefix("fd00:1:1::/56"),
		BlockLen: 32, NodeLen: 24, FunctionLen: 8, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20,
	}); err != nil {
		t.Fatalf("Add(CHILD56): %v", err)
	}

	// Simulate crash with pin_maps: true leaving a stale EVPN End.DT2 SID in the map.
	inv := &inventorySidOps{
		fakeSidOps: &fakeSidOps{},
		entries: map[string]*bpf.SidFunctionEntry{
			savedSID.String() + "/128": {Action: endpointActionDT2U, AuxIndex: 7},
		},
		owners: map[string]bpf.OwnerTag{
			savedSID.String() + "/128": bpf.OwnerBuiltin,
		},
		aux: map[uint32]*bpf.SidAuxEntry{},
	}

	// MarkInstalledSIDs binds CHILD56 and calls Occupy on PARENT48.
	installed := MarkInstalledSIDs(inv, locs, zap.NewNop())
	if removed := installed.SweepStaleL2(); removed != 1 {
		t.Fatalf("SweepStaleL2 removed %d, want 1", removed)
	}

	// ReserveTargets for BD on PARENT48 must succeed with the exact saved SID.
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: savedSID, VRF: "vrf-l2", BdID: 100, Action: endpointActionDT2U},
	}}
	recs := NewServiceSIDRecords(store, zap.NewNop())
	recs.ReserveTargets(locs, []ServiceSIDTarget{
		{VRF: "vrf-l2", BdID: 100, Action: endpointActionDT2U, LocatorName: "PARENT48"},
	})
	got, ok := recs.takeReserved(serviceSIDKey{bdID: 100, action: endpointActionDT2U}, "PARENT48")
	if !ok || got != savedSID {
		t.Fatalf("PARENT48 failed to reserve saved EVPN SID after SweepStaleL2: ok=%v got=%v want=%v", ok, got, savedSID)
	}
}

func TestReserveTargetsChildLocatorDoesNotBreakParentAutoAlloc(t *testing.T) {
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "PARENT48", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20,
	}); err != nil {
		t.Fatalf("Add(PARENT48): %v", err)
	}
	if err := locs.Add(&locator.Locator{
		Name: "CHILD56", Prefix: netip.MustParsePrefix("fd00:1:1::/56"),
		BlockLen: 32, NodeLen: 24, FunctionLen: 8, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20,
	}); err != nil {
		t.Fatalf("Add(CHILD56): %v", err)
	}

	savedDT4 := netip.MustParseAddr("fd00:1:1:10::")
	savedDT6 := netip.MustParseAddr("fd00:1:1:11::")
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: savedDT4, VRF: "vrf-child", Action: endpointActionDT4},
		{SID: savedDT6, VRF: "vrf-child", Action: endpointActionDT6},
	}}
	recs := NewServiceSIDRecords(store, zap.NewNop())
	recs.ReserveTargets(locs, []ServiceSIDTarget{
		{VRF: "vrf-child", Action: endpointActionDT4, LocatorName: "CHILD56"},
		{VRF: "vrf-child", Action: endpointActionDT6, LocatorName: "CHILD56"},
	})

	sidOps := &fakeSidOps{}
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{
		"vrf-parent": {ifindex: 10, table: 100},
		"vrf-child":  {ifindex: 20, table: 200},
	}}
	exp := New(&fakeAdvertiser{}, sidOps, locs, vrfbgp.NewManager(), res, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	exp.SetServiceSIDRecords(recs)

	// New VRF on PARENT48 must skip CHILD56's reserved 0x10 and 0x11 instead of failing on ErrBindingExists.
	if _, err := exp.EnableVRF(makeL3Binding("vrf-parent", "65000:1", "PARENT48")); err != nil {
		t.Fatalf("EnableVRF(vrf-parent) failed against child reservation: %v", err)
	}
	if _, err := exp.EnableVRF(makeL3Binding("vrf-child", "65000:2", "CHILD56")); err != nil {
		t.Fatalf("EnableVRF(vrf-child): %v", err)
	}
	childSIDs := []string{sidOps.created[2].prefix, sidOps.created[3].prefix}
	if !slices.Contains(childSIDs, savedDT4.String()+"/128") || !slices.Contains(childSIDs, savedDT6.String()+"/128") {
		t.Fatalf("vrf-child did not reuse saved SIDs: got %v want %s and %s", childSIDs, savedDT4, savedDT6)
	}
}

type resolvedVRF struct {
	ifindex uint32
	table   uint32
}

type multiVRFResolver struct {
	vrfs map[string]resolvedVRF
}

func (m *multiVRFResolver) Resolve(name string) (uint32, uint32, error) {
	v, ok := m.vrfs[name]
	if !ok {
		return 0, 0, fmt.Errorf("unknown vrf %s", name)
	}
	return v.ifindex, v.table, nil
}

func BenchmarkReserveAndEnable256VRFs(b *testing.B) {
	const count = 256
	initial := make([]ServiceSIDRecord, 0, count*2)
	targets := make([]ServiceSIDTarget, 0, count*2)
	bindings := make([]vrfbgp.Binding, 0, count)
	vrfs := make(map[string]resolvedVRF, count)

	baseLoc := &locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}
	for i := range count {
		name := fmt.Sprintf("vrf-%03d", i)
		rd := fmt.Sprintf("65000:%d", i+1)
		dt4, _ := baseLoc.BuildSID(uint32(0x10 + i*2))
		dt6, _ := baseLoc.BuildSID(uint32(0x10 + i*2 + 1))
		initial = append(initial,
			ServiceSIDRecord{SID: dt4, VRF: name, Action: endpointActionDT4},
			ServiceSIDRecord{SID: dt6, VRF: name, Action: endpointActionDT6},
		)
		targets = append(targets,
			ServiceSIDTarget{VRF: name, Action: endpointActionDT4, LocatorName: "LOC1"},
			ServiceSIDTarget{VRF: name, Action: endpointActionDT6, LocatorName: "LOC1"},
		)
		bindings = append(bindings, makeL3Binding(name, rd, "LOC1"))
		vrfs[name] = resolvedVRF{ifindex: uint32(100 + i), table: uint32(1000 + i)}
	}
	resolver := &multiVRFResolver{vrfs: vrfs}

	b.ResetTimer()
	for range b.N {
		store := &memSIDStore{recs: slices.Clone(initial)}
		locs := locator.NewManager()
		addClassicLocator(b, locs, "LOC1", "fd00:1:1::/48")
		recs := NewServiceSIDRecords(store, zap.NewNop())
		recs.ReserveTargets(locs, targets)
		exp := New(&fakeAdvertiser{}, &fakeSidOps{}, locs, vrfbgp.NewManager(), resolver, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
		exp.SetServiceSIDRecords(recs)
		for _, binding := range bindings {
			if _, err := exp.EnableVRF(binding); err != nil {
				b.Fatalf("EnableVRF(%s): %v", binding.VRFName, err)
			}
		}
		recs.ReleaseUnclaimed(locs)
	}
}
