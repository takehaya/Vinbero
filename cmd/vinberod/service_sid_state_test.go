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

// The records go through the state file and back, with the vrf_id when one
// is recorded; one that does not parse is skipped, so no VRF takes its SID
// back.
func TestServiceSIDStateStore(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s := serviceSIDStateStore{res: res, logger: zap.NewNop()}
	want := []export.ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "vrf-a", VRFID: 3, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "vrf-a", Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6)},
	}
	if err := s.SaveServiceSIDRecords(want); err != nil {
		t.Fatal(err)
	}
	got := s.ServiceSIDRecords()
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("records = %+v, want %+v", got, want)
	}
	if err := res.SaveServiceSIDs([]netresource.ManagedServiceSID{
		{SID: "not-a-sid", VRF: "vrf-a", Behavior: behaviorEndDT4},
		{SID: "fd00:1:1:12::", VRF: "vrf-a", Behavior: "End.DT46"},
		{SID: "fd00:1:1:13::", VRF: "", Behavior: behaviorEndDT6},
		{SID: "fd00:1:1:14::", VRF: "vrf-b", Behavior: behaviorEndDT6},
	}); err != nil {
		t.Fatal(err)
	}
	got = s.ServiceSIDRecords()
	if len(got) != 1 || got[0].VRF != "vrf-b" {
		t.Errorf("records = %+v, want only vrf-b's", got)
	}
}
