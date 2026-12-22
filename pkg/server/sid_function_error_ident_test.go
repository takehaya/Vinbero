package server

import (
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A locator_ref create that fails after its address was allocated is named
// by its locator in the error, not by the address it gave back (which the
// next create of the batch may already hold).
func TestCreateErrorNamesTheLocatorRef(t *testing.T) {
	s := NewSidFunctionServer(nil, nil, classicLocatorManager(t), zap.NewNop())
	sf := &v1.SidFunction{
		Action:     v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
		VrfName:    "no-such-vrf-device",
		LocatorRef: &v1.LocatorRef{Name: "loc1"},
	}
	resp, err := s.createSidFunctions([]*v1.SidFunction{sf})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Errors) != 1 {
		t.Fatalf("errors = %v, want one", resp.Errors)
	}
	if got := resp.Errors[0].TriggerPrefix; got != "locator:loc1" {
		t.Errorf("error identifier = %q, want locator:loc1", got)
	}
}
