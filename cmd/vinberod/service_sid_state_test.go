package main

import (
	"net/netip"
	"path/filepath"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/netresource"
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
