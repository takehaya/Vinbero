package main

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// The records go through the state file and back for both L3 and EVPN
// behaviors; records that do not parse or lack their identity are skipped.
func TestServiceSIDStateStore(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s := serviceSIDStateStore{res: res, logger: zap.NewNop()}
	want := []export.ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "vrf-a", Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "vrf-a", Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6)},
		{SID: netip.MustParseAddr("fd00:1:1:14::"), VRF: "vrf-a", Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46)},
		{SID: netip.MustParseAddr("fd00:1:1:12::"), VRF: "evi100", BdID: 100, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2)},
		{SID: netip.MustParseAddr("fd00:1:1:13::"), VRF: "evi100", BdID: 100, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M)},
	}
	if err := s.SaveServiceSIDRecords(want); err != nil {
		t.Fatal(err)
	}
	got := s.ServiceSIDRecords()
	if len(got) != len(want) {
		t.Fatalf("records len = %d, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if err := res.SaveServiceSIDs([]netresource.ManagedServiceSID{
		{SID: "not-a-sid", VRF: "vrf-a", Behavior: behaviorEndDT4},
		{SID: "fd00:1:1:12::", VRF: "vrf-a", Behavior: "End.Unknown"},
		{SID: "fd00:1:1:13::", VRF: "", Behavior: behaviorEndDT6},
		{SID: "fd00:1:1:15::", VRF: "evi100", BdID: 0, Behavior: behaviorEndDT2},
		{SID: "fd00:1:1:14::", VRF: "vrf-b", Behavior: behaviorEndDT6},
		{SID: "fd00:1:1:16::", VRF: "evi200", BdID: 200, Behavior: behaviorEndDT2M},
	}); err != nil {
		t.Fatal(err)
	}
	got = s.ServiceSIDRecords()
	if len(got) != 2 || got[0].VRF != "vrf-b" || got[1].BdID != 200 {
		t.Errorf("records = %+v, want vrf-b and bd_id 200", got)
	}
}

func TestOrdinaryRestartSavedReplaceSIDs(t *testing.T) {
	lg := zap.NewNop()
	ops := earlierASNMaps(t)
	if err := ops.OpenSidIdentities("", lg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ops.CloseSidIdentities() })
	ops.SetSidHoldTime(time.Minute)
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), lg)
	if err != nil {
		t.Fatal(err)
	}
	store := serviceSIDStateStore{res: res, logger: lg}
	cfg := &config.Config{}
	cfg.BGP.Global.AutoAdvertise = true
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"), BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20}); err != nil {
		t.Fatal(err)
	}
	bindings := vrfbgp.NewManager()
	bindings.VRF().SetStore(vrfStateStore{res: res})
	b := vrfbgp.Binding{VRFName: "blue", RD: "65000:100", ExportRTs: []string{"65000:100"}, Redistribute: []string{"connected"}, DefaultLocator: "LOC1"}
	v, err := bindings.VRF().Ensure(b.VRFName)
	if err != nil {
		t.Fatal(err)
	}
	bindings.VRF().TrySave()
	ref := sidhold.VRFRef{Name: b.VRFName, ID: v.ID, Saved: bindings.VRF().Saved(v.ID)}
	want := []export.ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:aabb:ccdd:1111:12::"), VRF: b.VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)},
		{SID: netip.MustParseAddr("fd00:aabb:ccdd:1111:13::"), VRF: b.VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6)},
	}
	gone := export.ServiceSIDRecord{SID: netip.MustParseAddr("fd00:aabb:ccdd:1111:14::"), VRF: "removed", Action: want[0].Action}
	if err := store.SaveServiceSIDRecords(append(want, gone)); err != nil {
		t.Fatal(err)
	}
	for i, rec := range want {
		prefix := rec.SID.String() + []string{"/128", "/80"}[i]
		if err := ops.CreateSidFunctionAs(prefix, &bpf.SidFunctionEntry{Action: rec.Action}, bpf.NewSidAuxL3Vrf(10), bpf.OwnerBuiltin, sidhold.VRF(ref, rec.Action)); err != nil {
			t.Fatal(err)
		}
	}

	// Follow vinberod's non-GR boot with the same VRF on a new device.
	device := oneVRF{ifindex: 20, table: 100}
	records := export.NewServiceSIDRecords(store, lg)
	retained := export.RetainRecordedReplaceSIDs(ops, locs, records, device, lg)
	_, retry := markInstalledSIDs(ops, locs, true, false, lg)
	if retry != nil {
		retry.Stop()
		t.Fatal("stale SIDs pending")
	}
	if err := bindings.Bind(b); err != nil {
		t.Fatal(err)
	}
	e := export.New(&routeLog{}, ops, locs, bindings, device, "2001:db8::1", export.UnderlayConfig{}, lg)
	e.SetRetainedSIDs(retained)
	e.SetServiceSIDRecords(records)
	reserveSavedServiceSIDs(cfg, bindings, locs, records, retained)
	b, _ = bindings.Get(b.VRFName)
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatal(err)
	}
	retained.Sweep()
	finishBootServiceSIDs(&bgpComponents{exporter: e, retainedSIDs: retained, serviceSIDRecords: records}, locs)
	if got := store.ServiceSIDRecords(); !slices.Equal(got, want) {
		t.Fatalf("saved %v, want %v", got, want)
	}
	for _, rec := range want {
		entry, err := ops.GetSidFunction(rec.SID.String())
		if err != nil || entry.Action != rec.Action {
			t.Fatalf("%s entry %v, error %v", rec.SID, entry, err)
		}
		aux, err := ops.GetSidAux(uint32(entry.AuxIndex))
		if err != nil || bpf.SidAuxL3VrfData(aux) != device.ifindex {
			t.Fatalf("%s did not follow the new device: %v", rec.SID, err)
		}
	}
}
