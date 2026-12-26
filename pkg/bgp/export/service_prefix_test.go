package export

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

const repSID = "fd00:aabb:ccdd:1111:10::"

func savedService(sid string, action uint8) *ServiceSIDRecords {
	return NewServiceSIDRecords(&memSIDStore{recs: []ServiceSIDRecord{
		{VRF: "vrf1", SID: netip.MustParseAddr(sid), Action: action},
	}}, zap.NewNop())
}

func TestReplaceServiceUpgrade(t *testing.T) {
	ops := holdOpsForExport(t)
	id := sidhold.VRF(bindingVRF(testBinding()), endpointActionDT4)
	for _, tc := range []struct {
		name                  string
		host, cover, gr, held bool
	}{
		{"saved only", false, false, false, false},
		{"normal restart", true, false, false, false},
		{"graceful restart", true, false, true, false},
		{"interrupted", true, true, true, false},
		{"already migrated", false, true, true, false},
		{"held host", true, false, false, true},
		{"interrupted held host", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for key, want := range map[string]bool{repSID + "/128": tc.host, repSID + "/80": tc.cover} {
				if want {
					if err := ops.CreateSidFunctionAs(key, &bpf.SidFunctionEntry{Action: endpointActionDT4}, bpf.NewSidAuxL3Vrf(10), bpf.OwnerBuiltin, id); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.held {
				if err := ops.DeleteSidFunction(repSID+"/128", bpf.OwnerBuiltin); err != nil {
					t.Fatal(err)
				}
			}
			locs := replaceCSIDLocatorManager(t, "LOC1")
			recs := savedService(repSID, endpointActionDT4)
			retain := RetainRecordedReplaceSIDs
			if tc.gr {
				retain = RetainSIDs
			}
			r := retain(ops, locs, recs, mapResolver{"vrf1": 10}, zap.NewNop())
			if n := MarkInstalledSIDs(ops, locs, zap.NewNop()).SweepStale(); n != 0 {
				t.Fatalf("swept %d", n)
			}
			e := newHoldExporter(ops, locs)
			e.SetRetainedSIDs(r)
			e.SetServiceSIDRecords(recs)
			sid, err := e.installEndpointSID(bindingVRF(testBinding()), "LOC1", 10, endpointActionDT4)
			if err != nil || sid.String() != repSID {
				t.Fatalf("adopt: %v %v", sid, err)
			}
			if _, exists, err := ops.GetSidFunctionExact(repSID + "/128"); err != nil || exists {
				t.Fatalf("old host still installed or held: %v %v", exists, err)
			}
			for _, addr := range []string{repSID, repSID + "3"} {
				got, err := ops.GetSidFunction(addr)
				if err != nil || got.Action != endpointActionDT4 {
					t.Fatalf("%s: %v %v", addr, got, err)
				}
			}
			// Rollback gives a retained SID back before the sweep. The
			// sweep must now recognize the new prefix and its new aux.
			e.removeEndpointSID(sid, keepPersistedRecords)
			r.Sweep()
			if _, ok := locs.BindingOf(sid); ok {
				t.Fatal("function still bound")
			}
			holds, err := ops.ListSidHolds()
			if err != nil || len(holds) != 1 || holds[0].Prefix != repSID+"/80" {
				t.Fatalf("holds %v, %v", holds, err)
			}
			if _, err = ops.ReleaseAllSidHolds(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReplaceServiceAllocationAndLPM(t *testing.T) {
	ops := holdOpsForExport(t)
	locs := replaceCSIDLocatorManager(t, "LOC1")
	e := newHoldExporter(ops, locs)
	existing := repSID + "1/128"
	if err := ops.CreateSidFunctionAs(existing, &bpf.SidFunctionEntry{Action: endpointActionDT6}, bpf.NewSidAuxL3Vrf(20), bpf.OwnerRPC, sidhold.Operator("op")); err != nil {
		t.Fatal(err)
	}
	sid, err := e.installEndpointSID(refA, "LOC1", 10, endpointActionDT4)
	if err != nil || sid.String() == repSID {
		t.Fatalf("allocated over operator: %v %v", sid, err)
	}
	child := sid.String() + "2"
	if err := ops.CreateSidFunctionAs(child+"/128", &bpf.SidFunctionEntry{Action: endpointActionDT6}, bpf.NewSidAuxL3Vrf(30), bpf.OwnerRPC, sidhold.Operator("op2")); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]uint8{repSID + "1": endpointActionDT6, child: endpointActionDT6, sid.String() + "3": endpointActionDT4} {
		got, err := ops.GetSidFunction(addr)
		if err != nil || got.Action != want {
			t.Fatalf("lookup %s: %v %v", addr, got, err)
		}
	}
}

func TestReplaceServiceFallbackPerSID(t *testing.T) {
	for _, adopt := range []bool{false, true} {
		ops := &inventorySidOps{fakeSidOps: &fakeSidOps{failOnCall: 1}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
		if adopt {
			ops.add(repSID+"/128", endpointActionDT4, 10, bpf.OwnerBuiltin)
		}
		locs := replaceCSIDLocatorManager(t, "LOC1")
		recs := savedService(repSID, endpointActionDT4)
		e := New(&fakeAdvertiser{}, ops, locs, vrfbgp.NewManager(), fakeResolver{ifindex: 10, table: testTable}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
		e.SetRetainedSIDs(RetainSIDs(ops, locs, recs, mapResolver{"vrf1": 10}, zap.NewNop()))
		e.SetServiceSIDRecords(recs)
		if _, err := e.EnableVRF(testBinding()); err != nil {
			t.Fatal(err)
		}
		st := e.vrfs["vrf1"]
		if st.v4SID.String() != repSID || e.keys.key(st.v4SID).prefix.Bits() != 128 || e.keys.key(st.v6SID).prefix.Bits() != 80 {
			t.Fatalf("incorrect keys %v", e.keys)
		}
		for prefix, al := range map[string]uint8{"10.0.0.0/24": 0, "2001:db8::/64": 48} {
			p := netip.MustParsePrefix(prefix)
			vpn := e.buildVPNRoute(st, p)
			rt5, _ := e.buildEVPNRT5Route(st, p)
			if vpn.SIDStructure.ArgumentLen != al || rt5.L3SIDStructure.ArgumentLen != al {
				t.Fatalf("adopt=%v %s: %+v %+v", adopt, p, vpn, rt5)
			}
		}
	}
}

type orderedServiceAdv struct {
	*fakeAdvertiser
	ops *fakeSidOps
	t   *testing.T
}

func (a orderedServiceAdv) Advertise(ctx context.Context, r bgp.VPNRoute) error {
	p, ok := sidForAction(a.ops.created, endpointActionDT4)
	if !ok || p != r.SRv6SID+"/80" || r.SIDStructure.ArgumentLen != 48 {
		a.t.Fatalf("advertised before install: %s %+v", p, r)
	}
	return a.fakeAdvertiser.Advertise(ctx, r)
}

func (a orderedServiceAdv) Withdraw(ctx context.Context, k bgp.RouteKey) error {
	if len(a.ops.deleted) != 0 {
		a.t.Fatal("removed before withdraw")
	}
	return a.fakeAdvertiser.Withdraw(ctx, k)
}

func TestReplaceServiceOrder(t *testing.T) {
	ops := &fakeSidOps{}
	adv := orderedServiceAdv{&fakeAdvertiser{}, ops, t}
	e := New(adv, ops, replaceCSIDLocatorManager(t, "LOC1"), vrfbgp.NewManager(), fakeResolver{ifindex: 10, table: testTable}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatal(err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.DisableVRF("vrf1")
	if len(adv.withdrawn) != 1 || !slices.Contains(ops.deleted, repSID+"/80") {
		t.Fatalf("withdrawn=%v deleted=%v", adv.withdrawn, ops.deleted)
	}
}

func TestReplaceServiceL2Restart(t *testing.T) {
	ops := &inventorySidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	locs := replaceCSIDLocatorManager(t, "LOC1")
	recs := NewServiceSIDRecords(&memSIDStore{}, zap.NewNop())
	want := []string{}
	for i, action := range []uint8{endpointActionDT2U, endpointActionDT2M} {
		sid := []string{repSID, "fd00:aabb:ccdd:1111:11::"}[i]
		ops.addL2(sid+"/128", action, 100, 50, bpf.OwnerBuiltin)
		recs.putBD(netip.MustParseAddr(sid), "evi100", 100, action)
		want = append(want, sid+"/80")
	}
	r := RetainSIDsWithBridges(ops, locs, recs, nil, mapBridgeResolver{100: 50}, zap.NewNop())
	e := NewEVPNExporter(&fakeEVPNAdv{}, ops, locs, "2001:db8::1", zap.NewNop())
	e.SetRetainedSIDs(r)
	if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.SIDsForBD(100), want) || len(ops.deleted) != 2 {
		t.Fatalf("keys %v deleted %v", e.SIDsForBD(100), ops.deleted)
	}
	r.Sweep()
	e.DisableBD(100)
	if !slices.Equal(ops.deleted[2:], want) {
		t.Fatalf("deleted %v", ops.deleted)
	}
}

func TestServiceSIDLayouts(t *testing.T) {
	for _, tc := range []struct {
		behavior locator.Behavior
		bits     int
		al       uint8
		code     uint16
	}{
		{locator.BehaviorClassic, 128, 0, 0},
		{locator.BehaviorUSID, 128, 0, 0},
		{locator.BehaviorReplaceCSID, 64, 64, bgp.BehaviorEndDT4ReplaceCSID},
	} {
		t.Run(tc.behavior.String(), func(t *testing.T) {
			m := locator.NewManager()
			l := locator.Locator{Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, Behavior: tc.behavior, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
			if tc.behavior == locator.BehaviorClassic {
				l.ArgumentLen = 64
			}
			if err := m.Add(&l); err != nil {
				t.Fatal(err)
			}
			ops := &fakeSidOps{}
			adv := &fakeAdvertiser{}
			e := New(adv, ops, m, vrfbgp.NewManager(), fakeResolver{ifindex: 10, table: testTable}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
			if _, err := e.EnableVRF(testBinding()); err != nil {
				t.Fatal(err)
			}
			e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
			got := adv.advertised[0]
			want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: tc.al}
			if got.SIDStructure != want || got.EndpointBehavior != tc.code || got.SRv6SID != first.String() || ops.created[0].prefix != netip.PrefixFrom(first, tc.bits).String() || ops.created[0].action != endpointActionDT4 {
				t.Fatalf("route %+v, keys %+v", got, ops.created)
			}
		})
	}
}

func TestReplaceServiceRetainsHostAboveOperatorPrefix(t *testing.T) {
	ops := holdOpsForExport(t)
	id := sidhold.VRF(bindingVRF(testBinding()), endpointActionDT4)
	if err := ops.CreateSidFunctionAs(repSID+"/128", &bpf.SidFunctionEntry{Action: endpointActionDT4}, bpf.NewSidAuxL3Vrf(10), bpf.OwnerBuiltin, id); err != nil {
		t.Fatal(err)
	}
	if err := ops.CreateSidFunctionAs(repSID+"/96", &bpf.SidFunctionEntry{Action: endpointActionDT6}, bpf.NewSidAuxL3Vrf(20), bpf.OwnerRPC, sidhold.Operator("op")); err != nil {
		t.Fatal(err)
	}
	locs := replaceCSIDLocatorManager(t, "LOC1")
	recs := savedService(repSID, endpointActionDT4)
	e := newHoldExporter(ops, locs)
	e.SetRetainedSIDs(RetainSIDs(ops, locs, recs, mapResolver{"vrf1": 10}, zap.NewNop()))
	e.SetServiceSIDRecords(recs)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatal(err)
	}
	r := e.buildVPNRoute(e.vrfs["vrf1"], netip.MustParsePrefix("10.0.0.0/24"))
	got, err := ops.GetSidFunction(repSID)
	if err != nil || got.Action != endpointActionDT4 || r.SIDStructure.ArgumentLen != 0 || r.SRv6SID != repSID {
		t.Fatalf("argument zero reaches %v (%v), route %+v", got, err, r)
	}
	if got, err = ops.GetSidFunction(repSID + "1"); err != nil || got.Action != endpointActionDT6 {
		t.Fatalf("operator entry %v %v", got, err)
	}
}

type failedHostRemoval struct{ *bpf.MapOperations }

func (failedHostRemoval) RemoveCoveredServiceSID(string, sidhold.Identity) error {
	return errors.New("cannot retire old host")
}

func TestReplaceServiceFailedHoldRemoval(t *testing.T) {
	ops := holdOpsForExport(t)
	id := sidhold.VRF(bindingVRF(testBinding()), endpointActionDT4)
	holdFor(t, ops, netip.MustParseAddr(repSID), endpointActionDT4, id)
	locs := replaceCSIDLocatorManager(t, "LOC1")
	e := newHoldExporter(ops, locs)
	e.sidOps = failedHostRemoval{ops}
	e.SetServiceSIDRecords(savedService(repSID, endpointActionDT4))
	sid, err := e.installEndpointSID(bindingVRF(testBinding()), "LOC1", 10, endpointActionDT4)
	if err != nil || sid.String() != repSID {
		t.Fatalf("install %v %v", sid, err)
	}
	got, err := ops.GetSidFunction(repSID)
	loc, _ := locs.Get("LOC1")
	if err != nil || got.Action != endpointActionDT4 || e.keys.structure(sid, bgp.ServiceSIDStructure(loc)).ArgumentLen != 0 {
		t.Fatalf("failed fallback: %v %v %v", got, err, e.keys)
	}
	e.removeEndpointSID(sid, keepPersistedRecords)
	if entries, err := ops.ListSidFunctions(); err != nil || len(entries) != 0 {
		t.Fatalf("left %v %v", entries, err)
	}
}

func TestReplaceServiceRejectsRecreatedVRF(t *testing.T) {
	ops := holdOpsForExport(t)
	b := testBinding()
	id := sidhold.VRF(bindingVRF(b), endpointActionDT4)
	if err := ops.CreateSidFunctionAs(repSID+"/128", &bpf.SidFunctionEntry{Action: endpointActionDT4}, bpf.NewSidAuxL3Vrf(10), bpf.OwnerBuiltin, id); err != nil {
		t.Fatal(err)
	}
	locs := replaceCSIDLocatorManager(t, "LOC1")
	recs := savedService(repSID, endpointActionDT4)
	r := RetainRecordedReplaceSIDs(ops, locs, recs, mapResolver{"vrf1": 10}, zap.NewNop())
	e := newHoldExporter(ops, locs)
	e.SetRetainedSIDs(r)
	e.SetServiceSIDRecords(recs)
	b.VRFID++
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatal(err)
	}
	if st := e.vrfs["vrf1"]; st.v4SID.String() == repSID || st.v6SID.String() == repSID {
		t.Fatalf("a recreated VRF took back %s", repSID)
	}
	if r.Sweep() != 1 {
		t.Fatal("old identity was not swept")
	}
	holds, err := ops.ListSidHolds()
	if err != nil || len(holds) != 1 || holds[0].Identity != id {
		t.Fatalf("old hold: %+v %v", holds, err)
	}
}

func TestReplaceServiceRestartWithShadowedIndex(t *testing.T) {
	ops := holdOpsForExport(t)
	id := sidhold.VRF(bindingVRF(testBinding()), endpointActionDT4)
	if err := ops.CreateSidFunctionAs(repSID+"/80", &bpf.SidFunctionEntry{Action: endpointActionDT4}, bpf.NewSidAuxL3Vrf(10), bpf.OwnerBuiltin, id); err != nil {
		t.Fatal(err)
	}
	for _, index := range []string{"2", ""} {
		if err := ops.CreateSidFunctionAs(repSID+index+"/128", &bpf.SidFunctionEntry{Action: endpointActionDT4}, bpf.NewSidAuxL3Vrf(20), bpf.OwnerRPC, sidhold.Operator("op")); err != nil {
			t.Fatal(err)
		}
		locs := replaceCSIDLocatorManager(t, "LOC1")
		recs := savedService(repSID, endpointActionDT4)
		r := RetainSIDs(ops, locs, recs, mapResolver{"vrf1": 10}, zap.NewNop())
		e := newHoldExporter(ops, locs)
		e.SetRetainedSIDs(r)
		e.SetServiceSIDRecords(recs)
		sid, err := e.installEndpointSID(bindingVRF(testBinding()), "LOC1", 10, endpointActionDT4)
		if err != nil {
			t.Fatal(err)
		}
		if index == "" {
			if sid.String() == repSID {
				t.Error("reused a SID with argument zero shadowed")
			}
			continue
		}
		loc, _ := locs.Get("LOC1")
		if sid.String() != repSID || e.keys.structure(sid, bgp.ServiceSIDStructure(loc)).ArgumentLen != 0 || e.keys.key(sid).prefix.Bits() != 80 {
			t.Fatalf("unsafe advertisement or wrong teardown key: %+v", e.keys)
		}
	}
}

func TestReplaceServiceOrdinaryRestartFullPool(t *testing.T) {
	locs := locator.NewManager()
	loc := locator.Locator{Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"), BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x11}
	if err := locs.Add(&loc); err != nil {
		t.Fatal(err)
	}
	ops := &inventorySidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	recs := NewServiceSIDRecords(&memSIDStore{}, zap.NewNop())
	for i, action := range []uint8{endpointActionDT4, endpointActionDT6} {
		sid, err := loc.BuildSID(uint32(0x10 + i))
		if err != nil {
			t.Fatal(err)
		}
		ops.add(hostKey(sid).String(), action, 10, bpf.OwnerBuiltin)
		recs.put(sid, "old", action)
	}
	r := RetainRecordedReplaceSIDs(ops, locs, recs, mapResolver{"old": 10}, zap.NewNop())
	MarkInstalledSIDs(ops, locs, zap.NewNop()).SweepStale()
	bindings := vrfbgp.NewManager()
	if err := bindings.Bind(testBinding()); err != nil {
		t.Fatal(err)
	}
	targets := []ServiceSIDTarget{{VRF: "vrf1", Action: endpointActionDT4, LocatorName: "LOC1"}, {VRF: "vrf1", Action: endpointActionDT6, LocatorName: "LOC1"}}
	r.SweepInactive(targets, bindings)
	// The boot exporter still needs saved addresses. PruneInactive decides
	// which records to discard only after all services have started.
	if len(recs.recs) != 2 {
		t.Fatalf("sweep discarded saved allocations: %v", recs.recs)
	}
	recs.ReserveTargets(locs, targets)
	e := New(&fakeAdvertiser{}, ops, locs, bindings, fakeResolver{ifindex: 20, table: testTable}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
	e.SetRetainedSIDs(r)
	e.SetServiceSIDRecords(recs)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatal(err)
	}
	if len(ops.deleted) != 2 {
		t.Fatalf("old SIDs left: %v", ops.entries)
	}
}

// Each saved function is above the first free one. Losing a record would
// silently renumber the service even though its owner has not changed.
func TestReplaceServiceOrdinaryRestartReusesSavedSIDs(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ifindex    uint32
		missingAux bool
	}{
		{"recreated VRF device", 20, false},
		{"orphan", 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			locs := replaceCSIDLocatorManager(t, "LOC1")
			ops := &inventorySidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
			recs := NewServiceSIDRecords(&memSIDStore{}, zap.NewNop())
			want := map[uint8]string{endpointActionDT4: "fd00:aabb:ccdd:1111:12::", endpointActionDT6: "fd00:aabb:ccdd:1111:13::"}
			var targets []ServiceSIDTarget
			for action, sid := range want {
				ops.add(sid+"/128", action, 10, bpf.OwnerBuiltin)
				recs.put(netip.MustParseAddr(sid), "vrf1", action)
				targets = append(targets, ServiceSIDTarget{VRF: "vrf1", Action: action, LocatorName: "LOC1"})
			}
			if tc.missingAux {
				clear(ops.aux)
			}
			r := RetainRecordedReplaceSIDs(ops, locs, recs, mapResolver{"vrf1": tc.ifindex}, zap.NewNop())
			MarkInstalledSIDs(ops, locs, zap.NewNop()).SweepStale()
			bindings := vrfbgp.NewManager()
			if err := bindings.Bind(testBinding()); err != nil {
				t.Fatal(err)
			}
			r.SweepInactive(targets, bindings)
			recs.ReserveTargets(locs, targets)
			e := New(&fakeAdvertiser{}, ops, locs, bindings, fakeResolver{ifindex: tc.ifindex, table: testTable}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
			e.SetRetainedSIDs(r)
			e.SetServiceSIDRecords(recs)
			if _, err := e.EnableVRF(testBinding()); err != nil {
				t.Fatal(err)
			}
			for action, sid := range want {
				if got, _ := sidForAction(ops.created, action); got != sid+"/80" {
					t.Errorf("action %d installed %s, want %s/80", action, got, sid)
				}
			}
		})
	}
}

type restartDevices struct {
	mapResolver
	mapBridgeResolver
}

func TestReplaceServiceOrdinaryRestartRecreatedBridge(t *testing.T) {
	locs := replaceCSIDLocatorManager(t, "LOC1")
	ops := &inventorySidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	recs := NewServiceSIDRecords(&memSIDStore{}, zap.NewNop())
	want := []string{"fd00:aabb:ccdd:1111:12::/80", "fd00:aabb:ccdd:1111:13::/80"}
	for i, action := range []uint8{endpointActionDT2U, endpointActionDT2M} {
		ops.addL2(want[i], action, 100, 50, bpf.OwnerBuiltin)
		recs.putBD(netip.MustParsePrefix(want[i]).Addr(), "evi100", 100, action)
	}
	r := RetainRecordedReplaceSIDs(ops, locs, recs, restartDevices{mapBridgeResolver: mapBridgeResolver{100: 60}}, zap.NewNop())
	e := NewEVPNExporter(&fakeEVPNAdv{}, ops, locs, "2001:db8::1", zap.NewNop())
	e.SetRetainedSIDs(r)
	e.SetServiceSIDRecords(recs)
	if err := e.EnableBD(evpnTestBinding(), 100, 60); err != nil {
		t.Fatal(err)
	}
	if got := e.SIDsForBD(100); !slices.Equal(got, want) {
		t.Fatalf("recreated bridge got %v, want %v", got, want)
	}
}

func TestReplaceServiceIndexWarning(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	ops := holdOpsWithLogger(t, zap.New(core))
	locs := replaceCSIDLocatorManager(t, "LOC1")
	e := newHoldExporter(ops, locs)
	sid, err := e.installEndpointSID(refA, "LOC1", 10, endpointActionDT4)
	if err != nil {
		t.Fatal(err)
	}
	create := func(suffix string) {
		t.Helper()
		if err := ops.CreateSidFunctionAs(sid.String()+suffix, &bpf.SidFunctionEntry{Action: endpointActionDT6}, bpf.NewSidAuxL3Vrf(30), bpf.OwnerRPC, sidhold.Operator("op")); err != nil {
			t.Fatal(err)
		}
	}
	create("4/128") // outside the four indices of a 32-bit CSID
	create("2/127") // shadows two indices, one warning
	create("2/127") // upsert
	got := logs.TakeAll()
	if len(got) != 1 || got[0].ContextMap()["service_sid"] != sid.String() || got[0].ContextMap()["vrf"] != refA.Name || got[0].ContextMap()["index"] != uint8(2) {
		t.Fatalf("operator warnings: %+v", got)
	}
	if hit, err := ops.GetSidFunction(sid.String() + "3"); err != nil || hit.Action != endpointActionDT6 {
		t.Fatalf("operator entry did not win: %v %v", hit, err)
	}
	if err := ops.ForceDeleteSidFunction(sid.String() + "/80"); err != nil {
		t.Fatal(err)
	}
	if err := ops.ReleaseSidHold(sid.String() + "/80"); err != nil {
		t.Fatal(err)
	}
	create("1/128")
	if logs.Len() != 0 {
		t.Fatalf("warnings after removal: %+v", logs.All())
	}
}

func TestReplaceServiceIndexWarningAfterBridgeRestart(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	ops := holdOpsWithLogger(t, zap.New(core))
	locs := locator.NewManager()
	loc := locator.Locator{Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1234:5600::/40"), BlockLen: 32, NodeLen: 8, FunctionLen: 8, Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20}
	if err := locs.Add(&loc); err != nil {
		t.Fatal(err)
	}
	sid, err := loc.BuildSID(0x12)
	if err != nil {
		t.Fatal(err)
	}
	ref := bindingVRF(evpnTestBinding())
	id := sidhold.EVPN(ref, 100, endpointActionDT2U)
	if err := ops.CreateSidFunctionAs(sid.String()+"/48", &bpf.SidFunctionEntry{Action: endpointActionDT2U}, bpf.NewSidAuxL2(100, 50), bpf.OwnerBuiltin, id); err != nil {
		t.Fatal(err)
	}
	recs := NewServiceSIDRecords(&memSIDStore{}, zap.NewNop())
	recs.putBD(sid, ref.Name, 100, endpointActionDT2U)
	r := RetainSIDsWithBridges(ops, locs, recs, nil, mapBridgeResolver{100: 50}, zap.NewNop())
	e := NewEVPNExporter(&fakeEVPNAdv{}, ops, locs, "2001:db8::1", zap.NewNop())
	e.SetRetainedSIDs(r)
	if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil {
		t.Fatal(err)
	}
	owner := bpf.OwnerPluginBundle("test")
	if err := ops.CreateSidFunctionAs(sid.String()+"7/128", &bpf.SidFunctionEntry{Action: 32}, nil, owner, sidhold.Plugin(string(owner), "other", sidhold.VRFRef{}, 0)); err != nil {
		t.Fatal(err)
	}
	got := logs.All()
	if len(got) != 1 || got[0].ContextMap()["service_sid"] != sid.String() || got[0].ContextMap()["bd_id"] != uint16(100) || got[0].ContextMap()["index"] != uint8(7) {
		t.Fatalf("plugin warnings: %+v", got)
	}
}

// A missing aux leaves the prefix without a retained layout. Until the
// sweep, an operator route can still see the prefix in sid_function_map.
func TestOrphanServiceSweepNotifiesRoutes(t *testing.T) {
	ops := &inventorySidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	ops.add(repSID+"/80", endpointActionDT4, 10, bpf.OwnerBuiltin)
	aux := ops.aux
	ops.aux = nil
	recs := savedService(repSID, endpointActionDT4)
	r := RetainSIDs(ops, replaceCSIDLocatorManager(t, "LOC1"), recs, mapResolver{"vrf1": 10}, zap.NewNop())
	ops.aux = aux
	var changed []netip.Addr
	recs.SetServiceChangeHook(func(sid netip.Addr) { changed = append(changed, sid) })
	if n := r.Sweep(); n != 1 || !slices.Equal(changed, []netip.Addr{netip.MustParseAddr(repSID)}) {
		t.Fatalf("removed %d, service changes %v", n, changed)
	}
}

func TestOrphanHostSweepNotifiesRoutes(t *testing.T) {
	ops := &inventorySidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	ops.add(repSID+"/128", endpointActionDT46, 10, bpf.OwnerBuiltin)
	recs := savedService(repSID, endpointActionDT46)
	locs := locator.NewManager()
	r := RetainSIDs(ops, locs, recs, mapResolver{"vrf1": 10}, zap.NewNop())
	loc, ok := replaceCSIDLocatorManager(t, "LOC1").Get("LOC1")
	if !ok {
		t.Fatal("missing test locator")
	}
	if err := locs.Add(&loc); err != nil {
		t.Fatal(err)
	}
	sid := netip.MustParseAddr(repSID)
	r.ClaimOrphan(sid)
	// A DSD now derives its endpoint behavior from the host entry.
	var changed []netip.Addr
	recs.SetServiceChangeHook(func(addr netip.Addr) { changed = append(changed, addr) })
	if n := r.Sweep(); n != 1 || !slices.Equal(changed, []netip.Addr{sid}) {
		t.Fatalf("removed %d, service changes %v", n, changed)
	}
}

type failedHostRestore struct{ failedHostRemoval }

func (failedHostRestore) CreateSidFunctionAs(string, *bpf.SidFunctionEntry, *bpf.SidAuxEntry, bpf.OwnerTag, sidhold.Identity) error {
	return errors.New("cannot restore host")
}

// An operator advertisement can observe the prefix between its creation
// and host retirement. Even an install rolled back here must notify it.
func TestReplaceServiceFailedHostRestoreNotifiesRoutes(t *testing.T) {
	ops := holdOpsForExport(t)
	locs := replaceCSIDLocatorManager(t, "LOC1")
	e := newHoldExporter(ops, locs)
	e.sidOps = failedHostRestore{failedHostRemoval{ops}}
	recs := savedService(repSID, endpointActionDT4)
	e.SetServiceSIDRecords(recs)
	var changed []netip.Addr
	recs.SetServiceChangeHook(func(sid netip.Addr) { changed = append(changed, sid) })
	if _, err := e.installEndpointSID(bindingVRF(testBinding()), "LOC1", 10, endpointActionDT4); err == nil {
		t.Fatal("expected host restore failure")
	}
	if entries, err := ops.ListSidFunctions(); err != nil || len(entries) != 0 {
		t.Fatalf("after rollback: %v %v", entries, err)
	}
	if !slices.Equal(changed, []netip.Addr{netip.MustParseAddr(repSID)}) {
		t.Fatalf("service changes %v after rollback", changed)
	}
}

// Once the retained allocation is gone, operator routes derive their
// structure from the longest matching locator.
func TestRetainedSweepRefreshAfterRelease(t *testing.T) {
	ops := &inventorySidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	ops.add(repSID+"/80", endpointActionDT4, 10, bpf.OwnerBuiltin)
	recs := savedService(repSID, endpointActionDT4)
	locs := replaceCSIDLocatorManager(t, "LOC1")
	r := RetainSIDs(ops, locs, recs, mapResolver{"vrf1": 10}, zap.NewNop())
	addNestedServiceLocator(t, locs)
	sid := netip.MustParseAddr(repSID)
	if loc, _ := locs.LocatorOfSID(sid); loc.Name != "LOC1" {
		t.Fatalf("retained SID bound to %q", loc.Name)
	}
	var seen string
	recs.SetServiceChangeHook(func(addr netip.Addr) {
		loc, _ := locs.LocatorOfSID(addr)
		seen = loc.Name
	})
	if n := r.Sweep(); n != 1 || seen != "nested" {
		t.Fatalf("removed %d, route refresh saw locator %q", n, seen)
	}
}

func addNestedServiceLocator(t *testing.T, locs *locator.Manager) {
	t.Helper()
	if err := locs.Add(&locator.Locator{
		Name: "nested", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/72"),
		BlockLen: 56, NodeLen: 16, FunctionLen: 16, ArgumentLen: 40,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatal(err)
	}
}

// Even without a successful SID write, an operator route can observe
// the outer locator while its function is reserved.
func TestReplaceServiceReservationRelease(t *testing.T) {
	for _, reason := range []string{"unclaimed", "unusable", "failed install"} {
		t.Run(reason, func(t *testing.T) {
			locs := replaceCSIDLocatorManager(t, "LOC1")
			addNestedServiceLocator(t, locs)
			recs := savedService(repSID, endpointActionDT4)
			recs.ReserveTargets(locs, []ServiceSIDTarget{{VRF: "vrf1", Action: endpointActionDT4, LocatorName: "LOC1"}})
			sid := netip.MustParseAddr(repSID)
			if loc, _ := locs.LocatorOfSID(sid); loc.Name != "LOC1" {
				t.Fatalf("reservation uses %q", loc.Name)
			}
			var seen string
			recs.SetServiceChangeHook(func(addr netip.Addr) {
				loc, _ := locs.LocatorOfSID(addr)
				seen = loc.Name
			})
			switch reason {
			case "unclaimed":
				recs.ReleaseUnclaimed(locs)
			case "unusable":
				key := serviceSIDKey{vrf: "vrf1", action: endpointActionDT4}
				_, _, err := allocatePreferredOrNewUsable(locs, recs, key, "LOC1", func(p netip.Prefix) error {
					if p.Addr() == sid {
						return errors.New("saved SID is busy")
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			case "failed install":
				e := New(&fakeAdvertiser{}, &failedServiceWrite{}, locs, vrfbgp.NewManager(), fakeResolver{}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
				e.SetServiceSIDRecords(recs)
				if _, err := e.installEndpointSID(bindingVRF(testBinding()), "LOC1", 10, endpointActionDT4); err == nil {
					t.Fatal("expected failed service install")
				}
			}
			if seen != "nested" {
				t.Fatalf("route refresh saw locator %q", seen)
			}
		})
	}
}

type failedServiceWrite struct{ fakeSidOps }

func (*failedServiceWrite) CreateSidFunctionAs(string, *bpf.SidFunctionEntry, *bpf.SidAuxEntry, bpf.OwnerTag, sidhold.Identity) error {
	return errors.New("service write failed")
}
