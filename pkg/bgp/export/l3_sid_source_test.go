package export

import (
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/locator"
)

// registerLOC1Again force-deletes LOC1 and registers it again with prefix
// and the layout of the test locator.
func registerLOC1Again(t *testing.T, locs *locator.Manager, prefix string) netip.Prefix {
	t.Helper()
	if err := locs.Delete("LOC1", true); err != nil {
		t.Fatalf("force delete: %v", err)
	}
	p := netip.MustParsePrefix(prefix)
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: p, BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add locator again: %v", err)
	}
	return p
}

// claimAgain allocates sids in LOC1 again, as AddLocatorAndClaim does for
// the installed SIDs of a locator registered again with the same layout.
func claimAgain(t *testing.T, locs *locator.Manager, sids ...netip.Addr) {
	t.Helper()
	loc, _ := locs.Get("LOC1")
	for _, sid := range sids {
		fn, ok := canonicalFunction(&loc, sid)
		if !ok {
			t.Fatalf("%s is not a SID of LOC1", sid)
		}
		if _, _, err := locs.AllocateSID("LOC1", &fn); err != nil {
			t.Fatalf("claim %s: %v", sid, err)
		}
	}
}

// After the binding's locator is deleted with force and registered again
// under its name with another prefix, the same bind mints the VRF's SIDs
// again from the locator as it is now, deletes the old ones, and a new
// prefix is advertised with a SID of that locator.
func TestSameBindAfterLocatorMovedMintsL3SIDsAgain(t *testing.T) {
	e, adv, sid := newTestExporter(t)
	b := vrfFullBinding()
	if err := e.AddVRF(b); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	old4, old6 := e.vrfs["vrf1"].v4SID, e.vrfs["vrf1"].v6SID
	moved := registerLOC1Again(t, e.locators, "fd00:2:2::/48")

	if err := e.AddVRF(b); err != nil {
		t.Fatalf("AddVRF (the same binding): %v", err)
	}
	if len(sid.created) != 4 {
		t.Fatalf("%d SIDs created, want 4 (minted again from the moved locator)", len(sid.created))
	}
	if len(sid.deleted) != 2 || sid.deleted[0] != old4.String()+"/128" || sid.deleted[1] != old6.String()+"/128" {
		t.Errorf("deleted %v, want the old End.DT4 %s and End.DT6 %s", sid.deleted, old4, old6)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.1.0/24"), true)
	rs := adv.advertisedRoutes()
	if len(rs) == 0 {
		t.Fatal("nothing advertised")
	}
	if got := netip.MustParseAddr(rs[len(rs)-1].SRv6SID); !moved.Contains(got) {
		t.Errorf("10.0.1.0/24 advertised with %s, not a SID of LOC1 (%s)", got, moved)
	}
}

// A locator registered again with the same prefix and layout, which takes
// the installed SIDs back, leaves the same bind a no-op.
func TestSameBindAfterLocatorRegisteredAgainAsItWasKeepsL3SIDs(t *testing.T) {
	e, _, sid := newTestExporter(t)
	b := vrfFullBinding()
	if err := e.AddVRF(b); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	st := e.vrfs["vrf1"]
	registerLOC1Again(t, e.locators, "fd00:1:1::/48")
	claimAgain(t, e.locators, st.v4SID, st.v6SID)

	if err := e.AddVRF(b); err != nil {
		t.Fatalf("AddVRF (the same binding): %v", err)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 {
		t.Errorf("created %d, deleted %v; want the 2 SIDs kept", len(sid.created), sid.deleted)
	}
}

// An IRB-only L3 VRF whose locator moved gets SIDs of the locator as it is
// now at the next IRB sync, not the SIDs of the old prefix.
func TestIRBOnlyL3SIDsAfterLocatorMovedAreMintedAgain(t *testing.T) {
	e, vm, locs, sid := newTestIRBExporter(t)
	b := vrfFullBinding()
	b.VRFName = "tenant-a"
	b.Redistribute = nil
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: %+v %v", info, err)
	}
	moved := registerLOC1Again(t, locs, "fd00:2:2::/48")
	again, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !again.Ready {
		t.Fatalf("EnsureIRBL3SIDs after the move: %+v %v", again, err)
	}
	if !moved.Contains(again.V4SID) || !moved.Contains(again.V6SID) {
		t.Errorf("IRB L3 SIDs %s / %s, want SIDs of LOC1 (%s)", again.V4SID, again.V6SID, moved)
	}
	if len(sid.deleted) != 2 {
		t.Errorf("deleted %v, want the 2 old SIDs", sid.deleted)
	}
}

// The records of the SIDs the moved locator no longer holds are dropped
// before the new SIDs are minted: a locator that covers the old prefix is
// not taken for the one the saved SIDs name.
func TestIRBOnlyL3SIDsAfterLocatorMovedForgetTheOldRecords(t *testing.T) {
	e, vm, locs, _ := newTestIRBExporter(t)
	e.SetServiceSIDRecords(NewServiceSIDRecords(&memSIDStore{}, zap.NewNop()))
	if err := locs.Add(&locator.Locator{
		Name: "COVER", Prefix: netip.MustParsePrefix("fd00::/16"), BlockLen: 8, NodeLen: 8, FunctionLen: 16,
		ArgumentLen: 96, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add COVER: %v", err)
	}
	b := vrfFullBinding()
	b.VRFName = "tenant-a"
	b.DefaultLocator = ""
	b.Redistribute = nil
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1"); err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: %+v %v", info, err)
	}
	moved := registerLOC1Again(t, locs, "fd01:2:2::/48")
	again, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !again.Ready {
		t.Fatalf("EnsureIRBL3SIDs after the move: %+v %v", again, err)
	}
	if got := e.vrfs["tenant-a"].binding.DefaultLocator; got != "LOC1" || !moved.Contains(again.V4SID) {
		t.Errorf("minted %s from %q, want a SID of LOC1 (%s)", again.V4SID, got, moved)
	}
}
