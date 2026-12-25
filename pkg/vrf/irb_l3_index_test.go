package vrf

import "testing"

// IsSymmetricIRBL3 follows every change of an IRB facet: a symmetric facet
// counts for its L3 VRF, an asymmetric one does not, a facet set again moves
// its count, and a removed facet or a deleted VRF takes it away.
func TestIsSymmetricIRBL3FollowsIRBFacets(t *testing.T) {
	m := NewManager()
	for _, name := range []string{"l3a", "l3b"} {
		if _, err := m.SetDevice(name, Device{TableID: 100}); err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range []string{"evi1", "evi2"} {
		if _, err := m.SetBridge(name, Bridge{Name: "br" + name, BdID: uint16(10 + i)}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, wantA, wantB bool) {
		t.Helper()
		if a, b := m.IsSymmetricIRBL3("l3a"), m.IsSymmetricIRBL3("l3b"); a != wantA || b != wantB {
			t.Errorf("%s: l3a %v, l3b %v; want %v, %v", step, a, b, wantA, wantB)
		}
	}
	set := func(evi, l3, mode string) {
		t.Helper()
		if _, err := m.SetIRB(evi, IRB{L3VRF: l3, AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24", Mode: mode}); err != nil {
			t.Fatal(err)
		}
	}
	check("no facet", false, false)
	set("evi1", "l3a", "")
	set("evi2", "l3a", "")
	check("two symmetric facets into l3a", true, false)
	set("evi1", "l3b", "")
	check("evi1 moved to l3b", true, true)
	m.RemoveIRB("evi2")
	check("evi2 removed", false, true)
	set("evi1", "l3b", IRBModeAsymmetric)
	check("evi1 asymmetric", false, false)
	set("evi1", "l3b", IRBModeSymmetric)
	m.Delete("evi1")
	check("evi1 deleted", false, false)
}

// ShapeGen moves with every change IsBridgeOnly or IsSymmetricIRBL3 can see,
// and not with an AC added to a VRF that already has one.
func TestShapeGenFollowsFacetsAndFirstAC(t *testing.T) {
	m := NewManager()
	step := func(name string, wantChange bool, f func()) {
		t.Helper()
		before := m.ShapeGen()
		f()
		if changed := m.ShapeGen() != before; changed != wantChange {
			t.Errorf("%s: ShapeGen changed %v, want %v", name, changed, wantChange)
		}
	}
	step("bridge", true, func() { _, _ = m.SetBridge("evi", Bridge{Name: "br1", BdID: 1}) })
	step("first AC", true, func() { _, _ = m.AddAC("evi", AC{Interface: "eth1"}) })
	step("second AC", false, func() { _, _ = m.AddAC("evi", AC{Interface: "eth2"}) })
	step("one of two ACs removed", false, func() { m.RemoveAC("evi", AC{Interface: "eth2"}) })
	step("last AC removed", true, func() { m.RemoveAC("evi", AC{Interface: "eth1"}) })
	step("device", true, func() { _, _ = m.SetDevice("evi", Device{TableID: 1}) })
	step("bridge removed", true, func() { m.RemoveBridge("evi") })
	step("deleted", true, func() { m.Delete("evi") })
}
