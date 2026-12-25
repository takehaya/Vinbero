package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// resolveAlso answers the names in extra and falls back to fakeResolver,
// as the kernel does once a device was re-created under its name.
func resolveAlso(extra map[string]uint32, fail map[string]error) func(string) (uint32, error) {
	return func(name string) (uint32, error) {
		if err, ok := fail[name]; ok {
			return 0, err
		}
		if ifindex, ok := extra[name]; ok {
			return ifindex, nil
		}
		return fakeResolver(name)
	}
}

// A VRF device re-created outside Vinbero keeps its old ifindex in the
// record until the next adopt, while a SID made since references the new
// one. The delete removes the device by name, so it must check the new
// ifindex too, and refuse when the name cannot be looked up.
func TestVrfServer_DeleteChecksTheDeviceTheNameHoldsNow(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	if _, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "blue", TableId: 100}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	created, _ := s.mgr.Get("blue")
	if created.Device == nil || created.Device.Ifindex != 100 {
		t.Fatalf("created = %+v, want the device at ifindex 100", created)
	}
	del := func() *v1.VrfDeleteResponse {
		t.Helper()
		resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"blue"}}))
		if err != nil {
			t.Fatalf("VrfDelete: %v", err)
		}
		return resp.Msg
	}

	// blue was re-created as 777 and a SID was made on it.
	s.resolve = resolveAlso(map[string]uint32{"blue": 777}, nil)
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:1::/64": 777}}
	if m := del(); len(m.Errors) != 1 || !strings.Contains(m.Errors[0].Reason, "fd00:1::/64") {
		t.Fatalf("delete with a SID on the device the name holds: got %+v, want a refusal naming the SID", m)
	}
	// A plugin grant on it refuses as well.
	s.sids = &fakeSidTable{grantRefs: map[uint32]uint32{7: 777}}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with a grant on the device the name holds: got %+v, want a refusal", m)
	}
	// The recorded ifindex is still checked.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:2::/64": 100}}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with a SID on the recorded ifindex: got %+v, want a refusal", m)
	}
	// A lookup that fails other than "no such interface" refuses.
	s.sids = &fakeSidTable{}
	s.resolve = resolveAlso(nil, map[string]error{"blue": fmt.Errorf("netlink: resource busy")})
	if m := del(); len(m.Errors) != 1 || !strings.Contains(m.Errors[0].Reason, "resource busy") {
		t.Fatalf("delete with a failed lookup: got %+v, want a refusal", m)
	}
	if len(dev.deleted) != 0 {
		t.Fatalf("a refused delete removed devices %v", dev.deleted)
	}
	// No device of the name: the recorded ifindex alone is checked.
	s.resolve = fakeResolver
	if m := del(); len(m.DeletedNames) != 1 {
		t.Fatalf("clear delete: got %+v", m)
	}
}

// The same for the bridge facet: the detach deletes the bridge by name, so
// an End.DT2 SID on the bridge the name holds now refuses it, and the FDB
// watcher lets go of both ifindexes.
func TestVrfServer_BridgeDetachChecksTheBridgeTheNameHoldsNow(t *testing.T) {
	s, _, _, _, events := newTestVrfServerBridge(nil)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	detach := func() error {
		_, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"}))
		return err
	}

	// br100 (42) was re-created as 77 and an End.DT2 SID was made on it.
	s.resolve = resolveAlso(map[string]uint32{"br100": 77}, nil)
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:2::/64": 77}, l2: true}
	if err := detach(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("detach with a SID on the bridge the name holds: %v, want FailedPrecondition", err)
	}
	s.sids = &fakeSidTable{}
	s.resolve = resolveAlso(nil, map[string]error{"br100": fmt.Errorf("netlink: resource busy")})
	if err := detach(); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("detach with a failed lookup: %v, want Internal", err)
	}
	if slices.Contains(*events, "delete:br100") {
		t.Fatal("a refused detach deleted the bridge")
	}

	s.resolve = resolveAlso(map[string]uint32{"br100": 77}, nil)
	if err := detach(); err != nil {
		t.Fatalf("detach: %v", err)
	}
	for _, want := range []string{"unregister:42", "unregister:77"} {
		if !slices.Contains(*events, want) {
			t.Errorf("events = %v, want %s", *events, want)
		}
	}
	if v, _ := s.mgr.Get("evi-100"); v.Bridge != nil {
		t.Error("facet still present after detach")
	}
}
