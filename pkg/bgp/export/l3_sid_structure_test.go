package export

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/locator"
)

// Until the same bind mints the SIDs again, a prefix that appears after the
// locator was registered again with another layout is advertised with the
// SID Structure of the locator its SID was cut from, not the new one's.
func TestRouteAfterLocatorMovedKeepsTheStructureOfItsSID(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if err := e.AddVRF(vrfFullBinding()); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	old := e.vrfs["vrf1"].v4SID
	if err := e.locators.Delete("LOC1", true); err != nil {
		t.Fatalf("force delete: %v", err)
	}
	if err := e.locators.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:2:2:2::/64"), BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add locator again: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.1.0/24"), true)
	rs := adv.advertisedRoutes()
	if len(rs) == 0 {
		t.Fatal("nothing advertised")
	}
	r := rs[len(rs)-1]
	if r.SRv6SID != old.String() || r.SIDStructure.LocatorBlockLen != 32 || r.SIDStructure.LocatorNodeLen != 16 {
		t.Errorf("advertised %s with %+v, want %s with the structure 32/16/16 it was cut with", r.SRv6SID, r.SIDStructure, old)
	}
}
