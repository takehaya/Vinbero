package export

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// bindTenant binds b under tenant-a in vm and returns it as the manager
// holds it.
func bindTenant(t *testing.T, vm *vrfbgp.Manager, b vrfbgp.Binding) vrfbgp.Binding {
	t.Helper()
	b.VRFName = "tenant-a"
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	got, _ := vm.Get("tenant-a")
	return got
}

// Taking redistribute off an L3 VRF whose SIDs the symmetric IRB of a bridge
// domain uses withdraws its VPN routes and keeps its End.DT4 / End.DT6 SIDs:
// the MAC+IP RT2s go on naming installed SIDs, and the IRB sync after the
// bind finds the same ones.
func TestRedistributeRemovedKeepsTheIRBL3SIDs(t *testing.T) {
	e, vm, _, sid := newTestIRBExporter(t)
	adv := e.advertiser.(*fakeAdvertiser)
	full := bindTenant(t, vm, vrfFullBinding())
	if err := e.AddVRF(full); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	e.OnRoute(100, netip.MustParsePrefix("10.0.0.0/24"), true)
	if len(adv.advertisedRoutes()) != 1 {
		t.Fatalf("advertised %d routes, want 1", len(adv.advertisedRoutes()))
	}
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: %+v %v", info, err)
	}

	demoted := full
	demoted.Redistribute = nil
	demoted = bindTenant(t, vm, demoted)
	if err := e.AddVRF(demoted); err != nil {
		t.Fatalf("AddVRF (no redistribute): %v", err)
	}
	if len(sid.deleted) != 0 {
		t.Errorf("deleted %v while the RT2s name them", sid.deleted)
	}
	if n := len(adv.withdrawnKeys()); n != 1 {
		t.Errorf("withdrew %d routes, want the 1 VPN route", n)
	}
	if st := e.vrfs["tenant-a"]; st == nil || !st.irbOnly || len(e.byTable) != 0 {
		t.Errorf("state %+v, byTable %d; want an IRB-only VRF that is not watched", st, len(e.byTable))
	}
	e.OnRoute(100, netip.MustParsePrefix("10.0.1.0/24"), true)
	if n := len(adv.advertisedRoutes()); n != 1 {
		t.Errorf("advertised %d routes after redistribute went, want still 1", n)
	}
	again, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || again.V4SID != info.V4SID || again.V6SID != info.V6SID {
		t.Errorf("L3 SIDs after the IRB sync %v / %v (%v), were %v / %v", again.V4SID, again.V6SID, err, info.V4SID, info.V6SID)
	}
	if len(sid.created) != 2 {
		t.Errorf("%d SIDs created, want the 2 first ones only", len(sid.created))
	}

	// Redistribute back on: promoted with the same SIDs.
	if err := e.AddVRF(full); err != nil {
		t.Fatalf("AddVRF (redistribute again): %v", err)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 || e.vrfs["tenant-a"].irbOnly {
		t.Errorf("promotion: created %d, deleted %v, irbOnly %v", len(sid.created), sid.deleted, e.vrfs["tenant-a"].irbOnly)
	}
}

// The undo of a promotion that is refused later in the bind (the state file
// cannot be written) hands the exporter the IRB-only binding again: the
// SIDs stay.
func TestUndoOfAPromotionKeepsTheIRBL3SIDs(t *testing.T) {
	e, vm, _, sid := newTestIRBExporter(t)
	irbOnly := vrfFullBinding()
	irbOnly.Redistribute = nil
	irbOnly = bindTenant(t, vm, irbOnly)
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: %+v %v", info, err)
	}
	full := irbOnly
	full.Redistribute = []string{"connected"}
	if err := e.AddVRF(full); err != nil {
		t.Fatalf("AddVRF (promote): %v", err)
	}
	if err := e.AddVRF(irbOnly); err != nil {
		t.Fatalf("AddVRF (undo): %v", err)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 || !e.vrfs["tenant-a"].irbOnly {
		t.Errorf("created %d, deleted %v, state %+v; want the IRB-only VRF with its 2 SIDs", len(sid.created), sid.deleted, e.vrfs["tenant-a"])
	}
}

// An L3 VRF that no bridge domain's IRB uses (never, or not any more) is
// disabled when redistribute goes: its SIDs are deleted, as no route names
// them.
func TestRedistributeRemovedWithoutIRBDeletesTheSIDs(t *testing.T) {
	for _, released := range []bool{false, true} {
		e, vm, _, sid := newTestIRBExporter(t)
		full := bindTenant(t, vm, vrfFullBinding())
		if err := e.AddVRF(full); err != nil {
			t.Fatalf("AddVRF: %v", err)
		}
		if released {
			if _, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1"); err != nil {
				t.Fatalf("EnsureIRBL3SIDs: %v", err)
			}
			e.ReleaseIRBL3SIDs("tenant-a")
		}
		demoted := full
		demoted.Redistribute = nil
		if err := e.AddVRF(bindTenant(t, vm, demoted)); err != nil {
			t.Fatalf("AddVRF (no redistribute): %v", err)
		}
		if _, ok := e.vrfs["tenant-a"]; ok || len(sid.deleted) != 2 {
			t.Errorf("released=%v: state kept %v, deleted %v; want the VRF disabled and its 2 SIDs deleted", released, ok, sid.deleted)
		}
	}
}

// A binding that also turns use_dt46 on makes the IRB-only VRF hold an
// End.DT46 SID, as one minted for IRB would; End.DT4 / End.DT6 stay.
func TestRedistributeRemovedWithDT46AddsTheDT46SID(t *testing.T) {
	e, vm, _, sid := newTestIRBExporter(t)
	full := bindTenant(t, vm, vrfFullBinding())
	if err := e.AddVRF(full); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	info, _ := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	demoted := full
	demoted.Redistribute = nil
	demoted.EVPNRT5.UseDT46 = true
	if err := e.AddVRF(bindTenant(t, vm, demoted)); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	st := e.vrfs["tenant-a"]
	if st == nil || !st.irbOnly || !st.dt46SID.IsValid() || st.v4SID != info.V4SID || len(sid.deleted) != 0 {
		t.Errorf("state %+v, deleted %v; want an IRB-only VRF with its End.DT4/DT6 and a new End.DT46", st, sid.deleted)
	}
}

// A re-bind that enables the VRF again (here a new RD) keeps the note that
// IRB uses its SIDs: taking redistribute off afterwards still keeps them.
func TestIRBUseSurvivesAReEnable(t *testing.T) {
	e, vm, _, sid := newTestIRBExporter(t)
	full := bindTenant(t, vm, vrfFullBinding())
	if err := e.AddVRF(full); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	info, err := e.EnsureIRBL3SIDs("tenant-a", "LOC1")
	if err != nil || !info.Ready {
		t.Fatalf("EnsureIRBL3SIDs: %+v %v", info, err)
	}
	full.RD = "65000:999"
	full = bindTenant(t, vm, full)
	if err := e.AddVRF(full); err != nil {
		t.Fatalf("AddVRF (new RD): %v", err)
	}
	deleted := len(sid.deleted)
	demoted := full
	demoted.Redistribute = nil
	if err := e.AddVRF(bindTenant(t, vm, demoted)); err != nil {
		t.Fatalf("AddVRF (no redistribute): %v", err)
	}
	if st := e.vrfs["tenant-a"]; st == nil || !st.irbOnly || len(sid.deleted) != deleted {
		t.Errorf("state %+v, deleted %v; want an IRB-only VRF that kept its SIDs", st, sid.deleted[deleted:])
	}
}
