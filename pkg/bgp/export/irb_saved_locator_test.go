package export

import (
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// An IRB-only L3 VRF without default_locator takes the locator of the SIDs
// the earlier run saved for it, not the one of the bridge domain synced
// first: its SIDs stay across a restart whatever the order of the bridge
// domains.
func TestIRBOnlyL3VRFTakesTheLocatorOfItsSavedSIDs(t *testing.T) {
	e, vm, locs, _ := newTestIRBExporter(t)
	if err := locs.Add(&locator.Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:2:2::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add LOC2: %v", err)
	}
	saved4, saved6 := netip.MustParseAddr("fd00:2:2:20::"), netip.MustParseAddr("fd00:2:2:21::")
	e.SetServiceSIDRecords(NewServiceSIDRecords(&memSIDStore{recs: []ServiceSIDRecord{
		{SID: saved4, VRF: "tenant-a", Action: endpointActionDT4},
		{SID: saved6, VRF: "tenant-a", Action: endpointActionDT6},
	}}, zap.NewNop()))
	b := vrfFullBinding()
	b.VRFName = "tenant-a"
	b.DefaultLocator = ""
	b.Redistribute = nil
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	// The bridge domain synced first names LOC1.
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: %+v %v", info, err)
	}
	if info.V4SID != saved4 || info.V6SID != saved6 {
		t.Errorf("IRB L3 SIDs %s / %s, want the saved %s / %s of LOC2", info.V4SID, info.V6SID, saved4, saved6)
	}
	if got := e.vrfs["tenant-a"].binding.DefaultLocator; got != "LOC2" {
		t.Errorf("locator %q, want LOC2", got)
	}
}

// Without a saved SID the first bridge domain's locator is taken, as before.
func TestIRBOnlyL3VRFWithoutSavedSIDsTakesTheFallbackLocator(t *testing.T) {
	e, vm, _, _ := newTestIRBExporter(t)
	e.SetServiceSIDRecords(NewServiceSIDRecords(&memSIDStore{}, zap.NewNop()))
	b := vrfbgp.Binding{VRFName: "tenant-a", RD: "65000:1", ExportRTs: []string{"65000:1"}}
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !info.Ready || e.vrfs["tenant-a"].binding.DefaultLocator != "LOC1" {
		t.Fatalf("EnsureIRBL3SIDs: %+v %v", info, err)
	}
}

// IRB-only SIDs made again because their locator moved come from that
// locator as it is now, not from the fallback of the bridge domain synced
// first.
func TestIRBOnlyL3VRFKeepsItsLocatorWhenItMoved(t *testing.T) {
	e, vm, locs, _ := newTestIRBExporter(t)
	if err := locs.Add(&locator.Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:2:2::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add LOC2: %v", err)
	}
	e.SetServiceSIDRecords(NewServiceSIDRecords(&memSIDStore{}, zap.NewNop()))
	if err := vm.Bind(vrfbgp.Binding{VRFName: "tenant-a", RD: "65000:1", ExportRTs: []string{"65000:1"}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if _, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1"); err != nil {
		t.Fatalf("EnsureIRBL3SIDs: %v", err)
	}
	moved := registerLOC1Again(t, locs, "fd00:3:3::/48")
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC2") // another bridge domain is synced first
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs after the move: %+v %v", info, err)
	}
	if got := e.vrfs["tenant-a"].binding.DefaultLocator; got != "LOC1" || !moved.Contains(info.V4SID) {
		t.Errorf("minted %s from %q, want a SID of the moved LOC1 (%s)", info.V4SID, got, moved)
	}
}

// An RT update of an IRB-only L3 VRF whose locator moved keeps the VRF on
// that locator: the IRB sync after the bind mints its SIDs from it, not
// from the bridge domain synced first.
func TestIRBOnlyRTUpdateAfterLocatorMovedKeepsTheLocator(t *testing.T) {
	e, vm, locs, _ := newTestIRBExporter(t)
	if err := locs.Add(&locator.Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:2:2::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add LOC2: %v", err)
	}
	e.SetServiceSIDRecords(NewServiceSIDRecords(&memSIDStore{}, zap.NewNop()))
	b := vrfbgp.Binding{VRFName: "tenant-a", RD: "65000:1", ExportRTs: []string{"65000:1"}}
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if _, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1"); err != nil {
		t.Fatalf("EnsureIRBL3SIDs: %v", err)
	}
	moved := registerLOC1Again(t, locs, "fd00:3:3::/48")
	b.ExportRTs = []string{"65000:7"}
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind (new RT): %v", err)
	}
	updated, _ := vm.Get("tenant-a")
	if err := e.AddVRF(updated); err != nil {
		t.Fatalf("AddVRF (new RT): %v", err)
	}
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC2") // the IRB sync after the bind
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs after the update: %+v %v", info, err)
	}
	if got := e.vrfs["tenant-a"].binding.DefaultLocator; got != "LOC1" || !moved.Contains(info.V4SID) {
		t.Errorf("minted %s from %q, want a SID of the moved LOC1 (%s)", info.V4SID, got, moved)
	}
}

// A saved SID whose own locator is gone does not send the VRF to a locator
// that only covers its address.
func TestSavedL3LocatorSkipsACoveringLocator(t *testing.T) {
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "COVER", Prefix: netip.MustParsePrefix("fd00::/16"), BlockLen: 8, NodeLen: 8, FunctionLen: 16,
		ArgumentLen: 96, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add COVER: %v", err)
	}
	recs := NewServiceSIDRecords(&memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "tenant-a", Action: endpointActionDT4},
	}}, zap.NewNop())
	if got := recs.SavedL3Locator(locs, "tenant-a"); got != "" {
		t.Errorf("SavedL3Locator = %q, want none", got)
	}
}
