package vrf

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type fakeProg struct {
	mapping     map[bpf.IngressACKey]uint32
	enabled     bool
	defaultDeny bool
	denyAction  uint8
	irbGateways map[bpf.BdIrbGwKey]bpf.BdIrbGwVal
	irbEnabled  bool
	// err fails SetIngressVrf, policyErr SetIngressPolicy, irbErr SetIrbGateways, irbPolicyErr SetIrbPolicy.
	err          error
	policyErr    error
	irbErr       error
	irbPolicyErr error
	onIngress    func() // runs during SetIngressVrf, after the map has changed
}

func (f *fakeProg) SetIngressVrf(m map[bpf.IngressACKey]uint32) error {
	if f.err != nil {
		return f.err
	}
	f.mapping = m
	if f.onIngress != nil {
		f.onIngress()
	}
	return nil
}
func (f *fakeProg) SetIngressPolicy(enabled, defaultDeny bool, denyAction uint8) error {
	if f.policyErr != nil {
		return f.policyErr
	}
	f.enabled, f.defaultDeny, f.denyAction = enabled, defaultDeny, denyAction
	return nil
}
func (f *fakeProg) SetIrbGateways(gws map[bpf.BdIrbGwKey]bpf.BdIrbGwVal) error {
	if f.irbErr != nil {
		return f.irbErr
	}
	f.irbGateways = gws
	return nil
}
func (f *fakeProg) SetIrbPolicy(enabled bool) error {
	if f.irbPolicyErr != nil {
		return f.irbPolicyErr
	}
	f.irbEnabled = enabled
	return nil
}

func resolver(names map[string]uint32) func(string) (uint32, error) {
	return func(n string) (uint32, error) {
		if idx, ok := names[n]; ok {
			return idx, nil
		}
		return 0, fmt.Errorf("no such interface %q", n)
	}
}

// Ensure allocates a stable id per name; distinct names get distinct ids; the
// global VRF is id 0 (not a stored VRF).
func TestManager_EnsureAndID(t *testing.T) {
	m := NewManager()
	a := mustEnsure(t, m, "a")
	b := mustEnsure(t, m, "b")
	if a.ID == GlobalVRFID || b.ID == GlobalVRFID || a.ID == b.ID {
		t.Fatalf("ids a=%d b=%d, want distinct non-zero", a.ID, b.ID)
	}
	if a2 := mustEnsure(t, m, "a"); a2.ID != a.ID {
		t.Errorf("Ensure(a) id = %d, want stable %d", a2.ID, a.ID)
	}
	if id, ok := m.IDForName("a"); !ok || id != a.ID {
		t.Errorf("IDForName(a) = %d,%t want %d,true", id, ok, a.ID)
	}
	if _, ok := m.IDForName("ghost"); ok {
		t.Errorf("IDForName(ghost) ok = true, want false (global VRF)")
	}
	if v, ok := m.ByID(a.ID); !ok || v.Name != "a" {
		t.Errorf("ByID(%d) = %+v,%t want a", a.ID, v, ok)
	}
}

// A deleted VRF's id is not handed out again.
func TestManager_DeleteDoesNotReuseID(t *testing.T) {
	m := NewManager()
	a := mustEnsure(t, m, "a")
	m.Delete("a")
	if _, ok := m.IDForName("a"); ok {
		t.Error("IDForName(a) after delete: want absent")
	}
	if c := mustEnsure(t, m, "c"); c.ID <= a.ID {
		t.Errorf("id after delete = %d, want above %d", c.ID, a.ID)
	}
	// Recreating the same name is a new VRF too.
	if again := mustEnsure(t, m, "a"); again.ID == a.ID {
		t.Errorf("recreated VRF reused id %d", a.ID)
	}
}

func TestManager_AC(t *testing.T) {
	m := NewManager()
	if added, err := m.AddAC("v", AC{"eth1", 100}); err != nil || !added {
		t.Fatalf("AddAC = (added %v, %v), want (true, nil)", added, err)
	}
	if added, err := m.AddAC("v", AC{"eth1", 100}); err != nil || added { // idempotent
		t.Fatalf("AddAC idempotent = (added %v, %v), want (false, nil)", added, err)
	}
	if added, _ := m.AddAC("v", AC{"eth2", 0}); !added {
		t.Fatalf("AddAC new ac: added = false, want true")
	}
	got := m.List()
	if len(got) != 1 || len(got[0].ACs) != 2 {
		t.Fatalf("List = %+v, want 1 vrf with 2 acs", got)
	}
	if got[0].ACs[0] != (AC{"eth1", 100}) || got[0].ACs[1] != (AC{"eth2", 0}) {
		t.Errorf("ACs = %+v, want sorted", got[0].ACs)
	}
	if removed := m.RemoveAC("v", AC{"eth1", 100}); !removed {
		t.Errorf("RemoveAC present ac: removed = false, want true")
	}
	if removed := m.RemoveAC("v", AC{"eth1", 100}); removed { // idempotent
		t.Errorf("RemoveAC absent ac: removed = true, want false")
	}
	if got := m.List(); len(got[0].ACs) != 1 || got[0].ACs[0] != (AC{"eth2", 0}) {
		t.Errorf("after RemoveAC ACs = %+v, want [eth2.0]", got[0].ACs)
	}
}

func TestManager_ACValidation(t *testing.T) {
	m := NewManager()
	if _, err := m.AddAC("", AC{"eth1", 0}); err == nil {
		t.Error("empty name: want error")
	}
	if _, err := m.AddAC("v", AC{"", 0}); err == nil {
		t.Error("empty interface: want error")
	}
	if _, err := m.AddAC("v", AC{"eth1", 4096}); err == nil {
		t.Error("vlan 4096: want error")
	}
}

// An AC belongs to exactly one VRF: re-adding it to the same VRF is idempotent,
// but adding it to a different VRF is rejected (so Reconcile can never build a
// colliding {ifindex, vlan} key).
func TestManager_AC_NoCrossVRFDuplicate(t *testing.T) {
	m := NewManager()
	if _, err := m.AddAC("a", AC{"eth1", 100}); err != nil {
		t.Fatalf("AddAC a: %v", err)
	}
	if added, err := m.AddAC("a", AC{"eth1", 100}); err != nil || added {
		t.Errorf("re-add to same VRF should be idempotent no-op, got (added %v, %v)", added, err)
	}
	if _, err := m.AddAC("b", AC{"eth1", 100}); err == nil {
		t.Error("adding an AC owned by another VRF: want error")
	}
	// b must not have been mutated by the rejected add.
	if _, ok := m.IDForName("b"); ok {
		// Ensure-on-reject would be surprising; b should not exist yet.
		if got := len(m.List()); got != 1 {
			t.Errorf("rejected cross-VRF AC created a VRF; List len = %d, want 1", got)
		}
	}
}

// Ensure and ByID return ACs that do not alias the manager's internal slice,
// so a caller mutating the returned ACs cannot corrupt stored state.
func TestManager_ReturnedACsAreCopies(t *testing.T) {
	m := NewManager()
	_, _ = m.AddAC("v", AC{"eth1", 100})

	got := mustEnsure(t, m, "v")
	if len(got.ACs) != 1 {
		t.Fatalf("Ensure ACs = %+v, want one", got.ACs)
	}
	got.ACs[0] = AC{"hacked", 4095} // mutate the returned slice

	id, _ := m.IDForName("v")
	byID, _ := m.ByID(id)
	if len(byID.ACs) != 1 || byID.ACs[0] != (AC{"eth1", 100}) {
		t.Errorf("internal ACs were corrupted via the returned slice: %+v", byID.ACs)
	}
	// Mutating ByID's result must likewise not leak back.
	byID.ACs[0] = AC{"hacked2", 4094}
	if again, _ := m.ByID(id); again.ACs[0] != (AC{"eth1", 100}) {
		t.Errorf("ByID result aliases internal state: %+v", again.ACs)
	}
}

// fakeDeviceOps records device create/delete calls; create returns a fixed
// ifindex per name (or an injected error).
type fakeDeviceOps struct {
	ifindexes map[string]uint32
	createErr error
	// unsaved makes a create succeed in the kernel and fail to persist.
	unsaved   bool
	deleteErr error
	created   []string
	deleted   []string
	// noUnreachable is the noUnreachableDefault each create passed, by name.
	noUnreachable map[string]bool
	// members is the record RecordedMembers reports, by device.
	members map[string][]string
}

func (f *fakeDeviceOps) RecordedMembers() (vrfs, bridges map[string][]string) {
	return cloneMembers(f.members), nil
}

// recordMembers adds members to a fake's record of device, as the mechanics
// layer merges a request into it.
func recordMembers(rec *map[string][]string, device string, members ...string) {
	if *rec == nil {
		*rec = map[string][]string{}
	}
	for _, mb := range members {
		if !slices.Contains((*rec)[device], mb) {
			(*rec)[device] = append((*rec)[device], mb)
		}
	}
}

func cloneMembers(rec map[string][]string) map[string][]string {
	out := make(map[string][]string, len(rec))
	for device, members := range rec {
		out[device] = slices.Clone(members)
	}
	return out
}

func (f *fakeDeviceOps) CreateVrf(name string, tableID uint32, members []string, l3mdev *bool, noUnreachable bool) (uint32, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.created = append(f.created, name)
	if f.noUnreachable == nil {
		f.noUnreachable = map[string]bool{}
	}
	f.noUnreachable[name] = noUnreachable
	recordMembers(&f.members, name, members...)
	if f.unsaved {
		return f.ifindexes[name], errors.New("persist state: no space left on device")
	}
	return f.ifindexes[name], nil
}

func (f *fakeDeviceOps) DeleteVrf(name string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, name)
	return nil
}

// CreateDevice drives ops, allocates the identity, and attaches the facet
// with the returned ifindex; the reserved global name and a zero table are
// rejected before any netlink call.
func TestManager_CreateDevice(t *testing.T) {
	m := NewManager()
	ops := &fakeDeviceOps{ifindexes: map[string]uint32{"vrf-a": 42}}
	v, err := m.CreateDevice("vrf-a", Device{TableID: 100, Members: []string{"eth1"}, EnableL3mdevRule: true}, ops)
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if v.ID == GlobalVRFID {
		t.Errorf("device VRF got the global id 0")
	}
	if v.Device == nil || v.Device.Ifindex != 42 || v.Device.TableID != 100 {
		t.Errorf("Device = %+v, want ifindex 42 / table 100", v.Device)
	}
	if len(ops.created) != 1 || ops.created[0] != "vrf-a" {
		t.Errorf("ops.created = %v, want [vrf-a]", ops.created)
	}

	if _, err := m.CreateDevice(GlobalVRFName, Device{TableID: 100}, ops); err == nil {
		t.Error("global device: want error")
	}
	if _, err := m.CreateDevice("vrf-b", Device{}, ops); err == nil {
		t.Error("table_id 0: want error")
	}
	if len(ops.created) != 1 {
		t.Errorf("rejected creates still hit ops: %v", ops.created)
	}
}

// The facets list what the mechanics layer recorded: a create or attach
// without members keeps those the device already had, and a member the record
// lost is gone from the facet too.
func TestManager_FacetsListRecordedMembers(t *testing.T) {
	m := NewManager()
	dev := &fakeDeviceOps{ifindexes: map[string]uint32{"vrf-a": 42}, members: map[string][]string{"vrf-a": {"eth1"}}}
	v, err := m.CreateDevice("vrf-a", Device{TableID: 100, Members: []string{"eth2"}}, dev)
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if got := v.Device.Members; !slices.Equal(got, []string{"eth1", "eth2"}) {
		t.Errorf("device members = %v, want the record's [eth1 eth2]", got)
	}

	br := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}, members: map[string][]string{"br100": {"eth3", "eth4"}}}
	if v, err = m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100}, br); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	if got := v.Bridge.Members; !slices.Equal(got, []string{"eth3", "eth4"}) {
		t.Errorf("bridge members = %v, want the record's [eth3 eth4]", got)
	}
	br.members["br100"] = []string{"eth4"}
	if v, err = m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100}, br); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	if got := v.Bridge.Members; !slices.Equal(got, []string{"eth4"}) {
		t.Errorf("bridge members = %v, want [eth4]: the record lost eth3", got)
	}
}

// movingOps is a mechanics layer for both facets whose calls change the
// record to what after holds, as a port moving between devices does.
type movingOps struct {
	*fakeDeviceOps
	*fakeBridgeOps
	vrfs, bridges map[string][]string
}

func (o *movingOps) RecordedMembers() (vrfs, bridges map[string][]string) {
	return cloneMembers(o.vrfs), cloneMembers(o.bridges)
}

// A port that moves into one device leaves the facet of the one it was in,
// for every call that can move it, and also when the call could not save its
// record.
func TestManager_MovedPortLeavesOldFacet(t *testing.T) {
	m := NewManager()
	ops := &movingOps{
		fakeDeviceOps: &fakeDeviceOps{ifindexes: map[string]uint32{"vrf-a": 42}},
		fakeBridgeOps: &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}},
	}
	check := func(when string, device, bridge []string) {
		t.Helper()
		if v, _ := m.Get("vrf-a"); !slices.Equal(v.Device.Members, device) {
			t.Errorf("%s: device members = %v, want %v", when, v.Device.Members, device)
		}
		if v, _ := m.Get("evi-100"); v.Bridge != nil && !slices.Equal(v.Bridge.Members, bridge) {
			t.Errorf("%s: bridge members = %v, want %v", when, v.Bridge.Members, bridge)
		}
	}
	create := func() error {
		_, err := m.CreateDevice("vrf-a", Device{TableID: 100}, ops)
		return err
	}
	attach := func() error {
		_, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100}, ops)
		return err
	}
	set := func(device, bridge []string) {
		ops.vrfs, ops.bridges = map[string][]string{"vrf-a": device}, map[string][]string{"br100": bridge}
	}

	set([]string{"eth1", "eth2"}, nil)
	if err := create(); err != nil {
		t.Fatal(err)
	}
	set([]string{"eth2"}, []string{"eth1"})
	if err := attach(); err != nil {
		t.Fatal(err)
	}
	check("attach", []string{"eth2"}, []string{"eth1"})
	set([]string{"eth2", "eth1"}, nil)
	if err := create(); err != nil {
		t.Fatal(err)
	}
	check("create", []string{"eth2", "eth1"}, nil)
	set([]string{"eth1"}, []string{"eth2"})
	if _, err := m.AddBridgeMember("evi-100", "eth2", ops); err != nil {
		t.Fatal(err)
	}
	check("member add", []string{"eth1"}, []string{"eth2"})

	set(nil, []string{"eth2", "eth1"})
	ops.fakeBridgeOps.persistErr = errors.New("persist state: no space left on device")
	if err := attach(); err == nil {
		t.Fatal("a failing attach: want an error")
	}
	check("unsaved attach", nil, []string{"eth2", "eth1"})
}

// The unreachable-default opt-out reaches the mechanics layer and stays on
// the facet; leaving it unset asks for the routes.
func TestManager_CreateDevice_NoUnreachableDefault(t *testing.T) {
	m := NewManager()
	ops := &fakeDeviceOps{ifindexes: map[string]uint32{"vrf-a": 42, "vrf-b": 43}}
	v, err := m.CreateDevice("vrf-a", Device{TableID: 100, NoUnreachableDefault: true}, ops)
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if !ops.noUnreachable["vrf-a"] || v.Device == nil || !v.Device.NoUnreachableDefault {
		t.Errorf("opt-out: ops saw %v, facet %+v; want true on both", ops.noUnreachable["vrf-a"], v.Device)
	}
	if _, err := m.CreateDevice("vrf-b", Device{TableID: 200}, ops); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if got, ok := ops.noUnreachable["vrf-b"]; !ok || got {
		t.Errorf("default: ops saw noUnreachableDefault=%v (called %v), want false", got, ok)
	}
}

// An ops failure leaves the manager untouched: no identity, no facet.
func TestManager_CreateDevice_OpsErrorLeavesNoIdentity(t *testing.T) {
	m := NewManager()
	ops := &fakeDeviceOps{createErr: fmt.Errorf("netlink boom")}
	if _, err := m.CreateDevice("vrf-a", Device{TableID: 100}, ops); err == nil {
		t.Fatal("want error from ops")
	}
	if _, ok := m.IDForName("vrf-a"); ok {
		t.Error("failed CreateDevice allocated an identity")
	}
}

// A create whose device is in place but whose record was not saved returns
// the VRF with its facet together with the error.
func TestManager_CreateDevice_UnsavedReturnsTheVRF(t *testing.T) {
	m := NewManager()
	ops := &fakeDeviceOps{ifindexes: map[string]uint32{"vrf-a": 42}, unsaved: true}
	v, err := m.CreateDevice("vrf-a", Device{TableID: 100, Members: []string{"eth1"}}, ops)
	if err == nil {
		t.Fatal("want the persist error")
	}
	if v.Name != "vrf-a" || v.ID == 0 || v.Device == nil || v.Device.Ifindex != 42 || !slices.Equal(v.Device.Members, []string{"eth1"}) {
		t.Errorf("CreateDevice = %+v, want vrf-a with its facet (ifindex 42, [eth1])", v)
	}
}

// SetDevice attaches the facet without netlink (boot seeding); an existing
// ingress-only VRF keeps its id, and the facet appears in Get/List clones
// without aliasing the stored Members.
func TestManager_SetDevice(t *testing.T) {
	m := NewManager()
	_, _ = m.AddAC("vrf-a", AC{"eth1", 100})
	idBefore, _ := m.IDForName("vrf-a")

	members := []string{"eth2"}
	v, err := m.SetDevice("vrf-a", Device{TableID: 200, Members: members, Ifindex: 7})
	if err != nil {
		t.Fatalf("SetDevice: %v", err)
	}
	if v.ID != idBefore {
		t.Errorf("SetDevice changed the id: %d -> %d", idBefore, v.ID)
	}
	if _, err := m.SetDevice(GlobalVRFName, Device{TableID: 1}); err == nil {
		t.Error("global SetDevice: want error")
	}

	// Mutating the caller's slice or the returned clone must not leak in.
	members[0] = "hacked"
	v.Device.Members = append(v.Device.Members, "hacked2")
	got, _ := m.Get("vrf-a")
	if got.Device == nil || len(got.Device.Members) != 1 || got.Device.Members[0] != "eth2" {
		t.Errorf("stored Device.Members corrupted: %+v", got.Device)
	}
	// Deviceless VRFs stay nil in List; the device VRF carries the facet.
	_, _ = m.AddAC("vrf-b", AC{"eth3", 0})
	for _, lv := range m.List() {
		switch lv.Name {
		case "vrf-a":
			if lv.Device == nil || lv.Device.TableID != 200 {
				t.Errorf("List vrf-a Device = %+v, want table 200", lv.Device)
			}
		case "vrf-b":
			if lv.Device != nil {
				t.Errorf("List vrf-b Device = %+v, want nil (deviceless)", lv.Device)
			}
		}
	}
}

// Delete drops the whole object including the facet, and the id stays retired.
func TestManager_Delete_DropsDeviceFacet(t *testing.T) {
	m := NewManager()
	ops := &fakeDeviceOps{ifindexes: map[string]uint32{"vrf-a": 9}}
	v, err := m.CreateDevice("vrf-a", Device{TableID: 100}, ops)
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	m.Delete("vrf-a")
	if _, ok := m.Get("vrf-a"); ok {
		t.Error("Get after Delete: want absent")
	}
	if next := mustEnsure(t, m, "vrf-b"); next.ID == v.ID {
		t.Errorf("id %d reused after Delete", v.ID)
	}
}

// The reserved global VRF name maps ACs to vrf_id 0 (the underlay): under
// default-deny those ACs get an explicit {ifindex, vlan} -> 0 entry so they
// pass, while a tenant VRF keeps a non-zero id. The id 0 is never handed out.
func TestManager_GlobalVRFAC(t *testing.T) {
	m := NewManager()
	if added, err := m.AddAC(GlobalVRFName, AC{"eth3", 0}); err != nil || !added {
		t.Fatalf("AddAC global = (added %v, %v), want (true, nil)", added, err)
	}
	if id, ok := m.IDForName(GlobalVRFName); !ok || id != GlobalVRFID {
		t.Fatalf("IDForName(global) = (%d, %v), want (0, true)", id, ok)
	}
	// A tenant VRF still gets a non-zero id, distinct from the global VRF.
	if _, err := m.AddAC("tenant", AC{"eth1", 100}); err != nil {
		t.Fatalf("AddAC tenant: %v", err)
	}
	if id, _ := m.IDForName("tenant"); id == GlobalVRFID {
		t.Errorf("tenant VRF got the global id 0")
	}
	// Reconcile programs the global AC as an explicit -> 0 entry.
	fp := &fakeProg{}
	if err := m.Reconcile(resolver(map[string]uint32{"eth3": 13, "eth1": 11}), fp); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if v, ok := fp.mapping[bpf.IngressACKey{Ifindex: 13, VlanId: 0}]; !ok || v != GlobalVRFID {
		t.Errorf("global AC eth3 -> (%d, %v), want explicit 0 entry", v, ok)
	}
	// The global id must not go to a tenant after a delete.
	m.Delete(GlobalVRFName)
	if next := mustEnsure(t, m, "tenant2"); next.ID == GlobalVRFID {
		t.Errorf("global id 0 was handed to tenant2")
	}
}

// Reconcile is fatal on a duplicate {ifindex, vlan}: AddAC blocks the same
// {interface, vlan} across VRFs, but two distinct interface names resolving to
// one ifindex still must not silently flap classification.
func TestManager_Reconcile_DuplicateIfindexIsFatal(t *testing.T) {
	m := NewManager()
	_, _ = m.AddAC("a", AC{"eth1", 100})
	_, _ = m.AddAC("b", AC{"eth2", 100})
	// eth1 and eth2 both resolve to ifindex 11 -> {11, 100} claimed twice.
	res := resolver(map[string]uint32{"eth1": 11, "eth2": 11})
	if err := m.Reconcile(res, &fakeProg{}); err == nil {
		t.Error("duplicate ifindex/vlan across VRFs: want a fatal Reconcile error")
	}
}

func TestManager_Reconcile(t *testing.T) {
	m := NewManager()
	_, _ = m.AddAC("a", AC{"eth1", 100})
	_, _ = m.AddAC("b", AC{"eth2", 0})
	idA, _ := m.IDForName("a")
	idB, _ := m.IDForName("b")
	res := resolver(map[string]uint32{"eth1": 11, "eth2": 12})

	fp := &fakeProg{}
	if err := m.Reconcile(res, fp); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if fp.mapping[bpf.IngressACKey{Ifindex: 11, VlanId: 100}] != idA {
		t.Errorf("eth1.100 -> %d, want %d", fp.mapping[bpf.IngressACKey{Ifindex: 11, VlanId: 100}], idA)
	}
	if fp.mapping[bpf.IngressACKey{Ifindex: 12, VlanId: 0}] != idB {
		t.Errorf("eth2.0 -> %d, want %d", fp.mapping[bpf.IngressACKey{Ifindex: 12, VlanId: 0}], idB)
	}
	if !fp.enabled || fp.defaultDeny {
		t.Errorf("policy enabled=%t deny=%t, want true/false", fp.enabled, fp.defaultDeny)
	}
}

// A runtime AC whose interface is gone is skipped so it cannot block other
// ACs; a config-declared AC that has never resolved stays fatal, as does a
// resolve failure that says nothing about the interface.
func TestManager_Reconcile_SkipsVanishedRuntimeAC(t *testing.T) {
	gone := func(names map[string]uint32) func(string) (uint32, error) {
		return func(n string) (uint32, error) {
			if idx, ok := names[n]; ok {
				return idx, nil
			}
			return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n)
		}
	}
	m := NewManager()
	_, _ = m.AddAC("a", AC{"vb0", 0})
	m.MarkRuntimeAC("a", AC{"vb0", 0}, false)
	_, _ = m.AddAC("a", AC{"vb1", 0})
	m.MarkRuntimeAC("a", AC{"vb1", 0}, false)
	fp := &fakeProg{}
	if err := m.Reconcile(gone(map[string]uint32{"vb1": 21}), fp); err != nil {
		t.Fatalf("Reconcile with a vanished runtime AC: %v", err)
	}
	if len(fp.mapping) != 1 || fp.mapping[bpf.IngressACKey{Ifindex: 21}] == 0 {
		t.Errorf("mapping = %v, want only vb1", fp.mapping)
	}
	if err := m.Reconcile(func(string) (uint32, error) { return 0, errors.New("ENOBUFS") }, &fakeProg{}); err == nil {
		t.Error("a resolve failure other than a missing interface must stay fatal")
	}

	_, _ = m.AddAC("a", AC{"cfg0", 0})
	if err := m.Reconcile(gone(map[string]uint32{"vb0": 20, "vb1": 21}), &fakeProg{}); err == nil {
		t.Error("a config-declared AC that never resolved must stay fatal")
	}

	m.RemoveAC("a", AC{"vb0", 0})
	if m.IsRuntimeAC("a", AC{"vb0", 0}) {
		t.Error("RemoveAC kept the runtime mark")
	}
}

// A config-declared AC whose interface is deleted after a reconcile programmed
// it is skipped, with one warning, so it does not fail the changes of the
// other ACs; it takes effect again once the interface is back.
func TestManager_Reconcile_SkipsVanishedConfigAC(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1.100": 31, "eth2": 32}}
	core, logs := observer.New(zap.WarnLevel)
	m := NewManager()
	m.SetLogger(zap.New(core))
	m.ifindexExists = k.exists
	cfg, other := AC{"eth1.100", 0}, AC{"eth2", 0}
	for name, ac := range map[string]AC{"a": cfg, "b": other} {
		if _, err := m.AddAC(name, ac); err != nil {
			t.Fatal(err)
		}
	}
	idA, _ := m.IDForName("a")
	idB, _ := m.IDForName("b")
	reconcile := func(when string, want map[bpf.IngressACKey]uint32) {
		t.Helper()
		fp := &fakeProg{}
		if err := m.Reconcile(k.resolve, fp); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if !maps.Equal(fp.mapping, want) || !fp.enabled {
			t.Errorf("%s: mapping = %v, enabled %t, want %v, true", when, fp.mapping, fp.enabled, want)
		}
	}
	both := map[bpf.IngressACKey]uint32{{Ifindex: 31}: idA, {Ifindex: 32}: idB}
	reconcile("start", both)

	delete(k.links, "eth1.100")
	reconcile("deleted", map[bpf.IngressACKey]uint32{{Ifindex: 32}: idB})
	// The kernel may give the old ifindex to another interface: the AC's is
	// gone all the same.
	k.links["eth9"] = 31
	reconcile("still deleted", map[bpf.IngressACKey]uint32{{Ifindex: 32}: idB})
	if n := logs.FilterMessageSnippet("Skipping AC of the config").Len(); n != 1 {
		t.Errorf("%d warnings for one disappearance, want 1: %v", n, logs.All())
	}
	if v, _ := m.Get("a"); !slices.Equal(v.ACs, []AC{cfg}) || m.IsRuntimeAC("a", cfg) {
		t.Errorf("ACs = %v, runtime %t, want the config AC kept as one of the config", v.ACs, m.IsRuntimeAC("a", cfg))
	}

	k.links["eth1.100"] = 33
	reconcile("back", map[bpf.IngressACKey]uint32{{Ifindex: 33}: idA, {Ifindex: 32}: idB})

	// Once removed, the AC has no past: adding it again needs the interface.
	delete(k.links, "eth1.100")
	m.RemoveAC("a", cfg)
	reconcile("removed", map[bpf.IngressACKey]uint32{{Ifindex: 32}: idB})
	if _, err := m.AddAC("a", cfg); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); !errors.Is(err, ErrInterfaceGone) {
		t.Errorf("re-added without its interface: %v, want ErrInterfaceGone", err)
	}
}

// A config-declared AC whose interface still exists under another name, or
// may, is not skipped: the port keeps receiving packets, which without its
// entry would be classified into the global VRF.
func TestManager_Reconcile_RenamedConfigACIsFatal(t *testing.T) {
	busy := errors.New("EMFILE")
	for name, tc := range map[string]struct {
		exists func(uint32) (bool, error)
		want   string
	}{
		"renamed": {func(idx uint32) (bool, error) { return idx == 31, nil }, "ifindex 31, which it had, still exists under another name"},
		"unknown": {func(uint32) (bool, error) { return false, busy }, busy.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			k := &kernelNames{links: map[string]uint32{"eth1": 31}}
			m := NewManager()
			m.ifindexExists = tc.exists
			if _, err := m.AddAC("a", AC{"eth1", 0}); err != nil {
				t.Fatal(err)
			}
			if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
				t.Fatal(err)
			}
			k.links = map[string]uint32{"lan1": 31}
			fp := &fakeProg{}
			if err := m.Reconcile(k.resolve, fp); !errors.Is(err, ErrInterfaceGone) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Reconcile = %v, want ErrInterfaceGone with %q", err, tc.want)
			}
			if fp.mapping != nil {
				t.Errorf("the data plane was rewritten to %v", fp.mapping)
			}
		})
	}
}

// A runtime AC whose interface is renamed keeps its port in the VRF, with
// one warning, and its record, also with remove_with_interface: without its
// entry the port's packets would be classified into the global VRF. Once
// the interface is deleted the AC is skipped (or removed) as before. An
// ifindex whose existence cannot be checked is kept too.
func TestManager_Reconcile_RenamedRuntimeACKeepsItsPort(t *testing.T) {
	for _, withIf := range []bool{false, true} {
		t.Run(fmt.Sprintf("remove_with_interface=%t", withIf), func(t *testing.T) {
			k := &kernelNames{links: map[string]uint32{"eth1": 31}}
			core, logs := observer.New(zap.WarnLevel)
			m := NewManager()
			m.SetLogger(zap.New(core))
			m.ifindexExists = k.exists
			ac := AC{"eth1", 0}
			if _, err := m.AddAC("a", ac); err != nil {
				t.Fatal(err)
			}
			m.MarkRuntimeAC("a", ac, withIf)
			idA, _ := m.IDForName("a")
			kept := map[bpf.IngressACKey]uint32{{Ifindex: 31}: idA}
			reconcile := func(when string, want map[bpf.IngressACKey]uint32) {
				t.Helper()
				fp := &fakeProg{}
				if err := m.Reconcile(k.resolve, fp); err != nil {
					t.Fatalf("%s: %v", when, err)
				}
				if !maps.Equal(fp.mapping, want) {
					t.Errorf("%s: mapping = %v, want %v", when, fp.mapping, want)
				}
			}
			reconcile("start", kept)

			k.links = map[string]uint32{"lan1": 31}
			reconcile("renamed", kept)
			reconcile("still renamed", kept)
			if v, _ := m.Get("a"); !slices.Equal(v.ACs, []AC{ac}) || !m.IsRuntimeAC("a", ac) {
				t.Errorf("ACs = %v, want the runtime AC kept", v.ACs)
			}
			if n := logs.FilterMessageSnippet("has another name now").Len(); n != 1 {
				t.Errorf("%d warnings for one rename, want 1: %v", n, logs.All())
			}

			m.ifindexExists = func(uint32) (bool, error) { return false, errors.New("EMFILE") }
			reconcile("cannot check", kept)
			m.ifindexExists = k.exists

			k.links = map[string]uint32{}
			reconcile("deleted", map[bpf.IngressACKey]uint32{})
			v, _ := m.Get("a")
			if kept := slices.Contains(v.ACs, ac); kept == withIf {
				t.Errorf("after the deletion: ACs = %v, want the AC kept only without remove_with_interface", v.ACs)
			}
		})
	}
}

// A removal that fails after the map was written is rolled back by adding the
// AC again: it is still one whose interface was there once, so it is skipped
// and does not fail every reconcile from then on.
func TestManager_Reconcile_FailedPolicyWriteKeepsVanishedConfigAC(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 31, "eth2": 32}}
	m := NewManager()
	m.ifindexExists = k.exists
	cfg := AC{"eth1", 0}
	for name, ac := range map[string]AC{"a": cfg, "b": {"eth2", 0}} {
		if _, err := m.AddAC(name, ac); err != nil {
			t.Fatal(err)
		}
	}
	reconcile := func(when string) {
		t.Helper()
		if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
			t.Errorf("%s: %v", when, err)
		}
	}
	reconcile("start")
	delete(k.links, "eth1")
	reconcile("deleted")

	failing := &fakeProg{policyErr: errors.New("map write")}
	m.RemoveAC("a", cfg)
	if err := m.Reconcile(k.resolve, failing); err == nil {
		t.Fatal("Reconcile succeeded without the policy write")
	}
	if _, err := m.AddAC("a", cfg); err != nil {
		t.Fatal(err)
	}
	reconcile("rolled back")

	// The other way round: an AC that such a reconcile added is not taken
	// for an earlier one when it is added again.
	k.links["eth3"] = 33
	fresh := AC{"eth3", 0}
	if _, err := m.AddAC("b", fresh); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, failing); err == nil {
		t.Fatal("Reconcile succeeded without the policy write")
	}
	delete(k.links, "eth3")
	if err := m.Reconcile(k.resolve, &fakeProg{}); !errors.Is(err, ErrInterfaceGone) {
		t.Errorf("Reconcile with a new AC without an interface = %v, want ErrInterfaceGone", err)
	}
}

// A reconcile that moves an AC to its recreated interface and then fails on
// the policy has changed the map: the AC's interface is the new one, so its
// rename is seen as one.
func TestManager_Reconcile_FailedPolicyWriteKeepsTheNewIfindex(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 31}}
	m := NewManager()
	m.ifindexExists = k.exists
	if _, err := m.AddAC("a", AC{"eth1", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	k.links = map[string]uint32{"eth1": 32}
	if err := m.Reconcile(k.resolve, &fakeProg{policyErr: errors.New("map write")}); err == nil {
		t.Fatal("Reconcile succeeded without the policy write")
	}
	k.links = map[string]uint32{"lan1": 32}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err == nil || !strings.Contains(err.Error(), "ifindex 32, which it had, still exists") {
		t.Errorf("Reconcile after the rename = %v, want ifindex 32 found under another name", err)
	}
}

// A deleted VRF takes the record of its ACs along: the AC of a new VRF of the
// same name needs its interface.
func TestManager_DeleteForgetsProgrammedACs(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 31}}
	m := NewManager()
	m.ifindexExists = k.exists
	add := func() {
		t.Helper()
		if _, err := m.AddAC("a", AC{"eth1", 0}); err != nil {
			t.Fatal(err)
		}
	}
	add()
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	delete(k.links, "eth1")
	m.RemoveAC("a", AC{"eth1", 0})
	m.Delete("a")
	add()
	if err := m.Reconcile(k.resolve, &fakeProg{}); !errors.Is(err, ErrInterfaceGone) {
		t.Errorf("Reconcile with the new VRF's AC = %v, want ErrInterfaceGone", err)
	}
}

// Ports renamed while a reconcile runs: an ifindex found for one AC is not
// taken for the next AC of the same name without asking again, so the
// reconcile fails as it would have with the new names from the start.
func TestManager_Reconcile_RenamedMidway(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"p": 31, "q": 32}}
	m := NewManager()
	m.ifindexExists = k.exists
	m.CacheResolved(k.confirm)
	for name, ac := range map[string]AC{"a": {"p", 100}, "b": {"q", 0}, "c": {"p", 200}} {
		if _, err := m.AddAC(name, ac); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	m.CacheResolved(func(idx uint32, n string) bool {
		if n == "q" {
			k.links = map[string]uint32{"q": 31, "r": 32}
		}
		return k.confirm(idx, n)
	})
	fp := &fakeProg{}
	if err := m.Reconcile(k.resolve, fp); err == nil {
		t.Errorf("Reconcile programmed %v over ports renamed meanwhile", fp.mapping)
	}
}

// An interface that comes or goes between the lookups of two of its VLAN ACs
// of the config is programmed as it is in the end for both, whether they were
// programmed or skipped before, and nothing is warned about that is not newly
// skipped; one that keeps changing fails the reconcile.
func TestManager_Reconcile_InterfaceChangedMidway(t *testing.T) {
	for name, tc := range map[string]struct {
		// answers are the ifindexes of the lookups in turn, 0 for none; the
		// last one stays, or with wantErr they start over.
		answers []uint32
		// want is the ifindex both ACs get, 0 for none.
		want    uint32
		wantErr bool
	}{
		"came":     {answers: []uint32{0, 41}, want: 41},
		"went":     {answers: []uint32{41, 0}},
		"replaced": {answers: []uint32{0, 0, 41, 42}, want: 42},
		"settles":  {answers: []uint32{41, 0, 0, 41, 0, 0}},
		"unstable": {answers: []uint32{41, 0, 0, 41}, wantErr: true},
	} {
		for before, skipped := range map[string]bool{"programmed": false, "skipped": true} {
			t.Run(name+"/"+before, func(t *testing.T) {
				core, logs := observer.New(zap.WarnLevel)
				m := NewManager()
				m.SetLogger(zap.New(core))
				m.ifindexExists = func(uint32) (bool, error) { return false, nil }
				for vrfName, ac := range map[string]AC{"a": {"p", 100}, "c": {"p", 200}} {
					if _, err := m.AddAC(vrfName, ac); err != nil {
						t.Fatal(err)
					}
				}
				k := &kernelNames{links: map[string]uint32{"p": 31}}
				if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
					t.Fatal(err)
				}
				if skipped {
					delete(k.links, "p")
					if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
						t.Fatal(err)
					}
					logs.TakeAll()
				}
				answers := tc.answers
				fp := &fakeProg{}
				err := m.Reconcile(func(n string) (uint32, error) {
					idx := answers[0]
					if tc.wantErr {
						answers = append(answers[1:len(answers):len(answers)], idx)
					} else if len(answers) > 1 {
						answers = answers[1:]
					}
					if idx == 0 {
						return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n)
					}
					return idx, nil
				}, fp)
				if tc.wantErr {
					if err == nil || !strings.Contains(err.Error(), "keep changing") || fp.mapping != nil || logs.Len() != 0 {
						t.Errorf("Reconcile = %v, programmed %v, warned %v, want an error only", err, fp.mapping, logs.All())
					}
					return
				}
				want, warnings := map[bpf.IngressACKey]uint32{}, 2
				if tc.want != 0 {
					idA, _ := m.IDForName("a")
					idC, _ := m.IDForName("c")
					want[bpf.IngressACKey{Ifindex: tc.want, VlanId: 100}] = idA
					want[bpf.IngressACKey{Ifindex: tc.want, VlanId: 200}] = idC
					warnings = 0
				}
				if skipped {
					warnings = 0
				}
				if err != nil || fp.mapping == nil || !maps.Equal(fp.mapping, want) {
					t.Errorf("Reconcile = %v, programmed %v, want %v", err, fp.mapping, want)
				}
				if logs.Len() != warnings {
					t.Errorf("warnings = %v, want %d", logs.All(), warnings)
				}
			})
		}
	}
}

// Runtime ACs whose interfaces go one after another while a reconcile runs
// do not fail it. While an AC of the config is skipped, it waits for two runs
// without one.
func TestManager_Reconcile_RuntimeACsGoOneByOne(t *testing.T) {
	t.Run("alone", func(t *testing.T) { testRuntimeACsGo(t, false) })
	t.Run("with a skipped config AC", func(t *testing.T) { testRuntimeACsGo(t, true) })
}

func testRuntimeACsGo(t *testing.T, configSkipped bool) {
	k := &kernelNames{links: map[string]uint32{"cfg0": 31}}
	m := NewManager()
	m.ifindexExists = k.exists
	if configSkipped {
		if _, err := m.AddAC("cfg", AC{"cfg0", 0}); err != nil {
			t.Fatal(err)
		}
	}
	goes := 20
	if configSkipped {
		goes = 9 // a tenth run gives what the ninth gave
	}
	var names []string
	for i := range goes {
		name := fmt.Sprintf("vb%d", i)
		names = append(names, name)
		k.links[name] = uint32(100 + i)
		if _, err := m.AddAC("a", AC{name, 0}); err != nil {
			t.Fatal(err)
		}
		m.MarkRuntimeAC("a", AC{name, 0}, true)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	delete(k.links, "cfg0")
	delete(k.links, names[0])
	gone := 0
	if err := m.Reconcile(func(n string) (uint32, error) {
		if n == names[0] && gone+1 < len(names) {
			gone++
			defer delete(k.links, names[gone])
		}
		return k.resolve(n)
	}, &fakeProg{}); err != nil {
		t.Errorf("Reconcile while pods go: %v", err)
	}
	if v, _ := m.Get("a"); configSkipped && len(v.ACs) != 0 {
		t.Errorf("ACs = %v, want none: the runs that count saw every pod gone", v.ACs)
	}
}

// A runtime port that goes, or goes and comes back, during the second run of
// a reconcile that skips an AC of the config has all of its ACs in the map or
// none, and an AC the API adds on it needs it to be there in the end.
func TestManager_Reconcile_RuntimePortChangesInTheSecondRun(t *testing.T) {
	for name, tc := range map[string]struct {
		// answers are the ifindexes of p's lookups in turn, 0 for none; the
		// last one stays.
		answers []uint32
		fresh   bool
		want    int
	}{
		"recreated":       {answers: []uint32{3, 3, 0, 3}, want: 2},
		"gone":            {answers: []uint32{3, 3, 3, 0}, want: 0},
		"gone, new on it": {answers: []uint32{3, 3, 3, 0}, fresh: true, want: -1},
	} {
		t.Run(name, func(t *testing.T) {
			k := &kernelNames{links: map[string]uint32{"cfg0": 31, "p": 3}}
			m := NewManager()
			m.ifindexExists = k.exists
			old, other := AC{"p", 100}, AC{"p", 0}
			for _, e := range []struct {
				vrf string
				ac  AC
			}{{"cfg", AC{"cfg0", 0}}, {"z", old}} {
				if _, err := m.AddAC(e.vrf, e.ac); err != nil {
					t.Fatal(err)
				}
			}
			add := func() {
				t.Helper()
				if _, err := m.AddAC("a", other); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.fresh {
				add()
			}
			if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
				t.Fatal(err)
			}
			m.MarkRuntimeAC("z", old, false)
			if tc.fresh {
				add()
			} else {
				m.MarkRuntimeAC("a", other, false)
			}
			delete(k.links, "cfg0")
			answers := tc.answers
			fp := &fakeProg{}
			err := m.Reconcile(func(n string) (uint32, error) {
				if n == "p" {
					delete(k.links, "p")
					if answers[0] != 0 {
						k.links["p"] = answers[0]
					}
					if len(answers) > 1 {
						answers = answers[1:]
					}
				}
				return k.resolve(n)
			}, fp)
			if tc.want < 0 {
				if !errors.Is(err, ErrInterfaceGone) || !strings.Contains(err.Error(), `resolve "p"`) {
					t.Errorf("Reconcile = %v, programmed %v, want ErrInterfaceGone for p", err, fp.mapping)
				}
				return
			}
			if err != nil || len(fp.mapping) != tc.want {
				t.Errorf("Reconcile = %v, programmed %v, want %d ACs", err, fp.mapping, tc.want)
			}
		})
	}
}

// A name that moves to a live port after it was found gone is not skipped:
// the port it moved to is in the map, or the two names of one port fail the
// reconcile.
func TestManager_Reconcile_NameMovesAfterItWasGone(t *testing.T) {
	t.Run("programmed", func(t *testing.T) { testNameMoves(t, false) })
	t.Run("skipped", func(t *testing.T) { testNameMoves(t, true) })
}

// testNameMoves starts from p programmed, or already skipped.
func testNameMoves(t *testing.T, skipped bool) {
	for name, tc := range map[string]struct {
		vrfOfQ string
		// moved are the names once p was looked up.
		moved map[string]uint32
		want  []uint32
	}{
		"q renamed to p, another to q": {vrfOfQ: "a", moved: map[string]uint32{"p": 32, "q": 33}, want: []uint32{32, 33}},
		"q gets the altname p":         {vrfOfQ: "b", moved: map[string]uint32{"p": 32, "q": 32}},
	} {
		t.Run(name, func(t *testing.T) {
			k := &kernelNames{links: map[string]uint32{"p": 31, "q": 32}}
			m := NewManager()
			m.ifindexExists = k.exists
			for _, e := range []struct {
				vrf string
				ac  AC
			}{{"a", AC{"p", 0}}, {tc.vrfOfQ, AC{"q", 0}}} {
				if _, err := m.AddAC(e.vrf, e.ac); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
				t.Fatal(err)
			}
			delete(k.links, "p")
			if skipped {
				if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
					t.Fatal(err)
				}
			}
			fp := &fakeProg{}
			err := m.Reconcile(func(n string) (uint32, error) {
				idx, err := k.resolve(n)
				if n == "p" {
					k.links = tc.moved
				}
				return idx, err
			}, fp)
			if tc.want == nil {
				if err == nil || !strings.Contains(err.Error(), "already claimed") {
					t.Errorf("Reconcile = %v, programmed %v, want one port in two VRFs refused", err, fp.mapping)
				}
				return
			}
			if err != nil || len(fp.mapping) != len(tc.want) {
				t.Fatalf("Reconcile = %v, programmed %v, want ifindexes %v", err, fp.mapping, tc.want)
			}
			for _, idx := range tc.want {
				if _, ok := fp.mapping[bpf.IngressACKey{Ifindex: idx}]; !ok {
					t.Errorf("programmed %v, want ifindexes %v", fp.mapping, tc.want)
				}
			}
		})
	}
}

// The port checks follow the map, not the names: a port renamed to the name
// of another VRF's skipped AC is covered by its own AC, and one whose AC a
// removal took out of the map is not, also when that removal was rolled back
// in memory.
func TestPortChecksFollowTheMap(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"p": 31, "q": 32}}
	m := NewManager()
	m.ifindexExists = k.exists
	m.SetTablesClosed(true)
	for name, ac := range map[string]AC{"b": {"p", 0}, "a": {"q", 0}} {
		if _, err := m.AddAC(name, ac); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.SetDevice("a", Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	delete(k.links, "p")
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	k.links = map[string]uint32{"p": 32}
	links := Links{
		5:  {Name: "a", IsVrf: true, VrfTable: 100},
		32: {Name: "p", Master: 5, XDP: true},
	}
	if got := m.MembersWithoutAC(links, ""); len(got) != 0 {
		t.Errorf("members = %v, want none: ifindex 32 is in the map", got)
	}

	m.RemoveAC("a", AC{"q", 0})
	m.RemoveAC("b", AC{"p", 0})
	if err := m.Reconcile(k.resolve, &fakeProg{policyErr: errors.New("map write")}); err == nil {
		t.Fatal("Reconcile succeeded without the policy write")
	}
	if _, err := m.AddAC("a", AC{"q", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); !errors.Is(err, ErrInterfaceGone) {
		t.Fatalf("Reconcile with q renamed = %v, want ErrInterfaceGone", err)
	}
	links[32] = LinkInfo{Name: "q", Master: 5, XDP: true} // renamed back since
	if got := m.SIDPortsWithoutAC(links); len(got) != 1 {
		t.Errorf("ports = %v, want the one no longer in the map", got)
	}
	if got := m.MembersWithoutAC(links, ""); len(got) != 1 {
		t.Errorf("members = %v, want the one no longer in the map", got)
	}
}

// A reconcile that fails to write the map leaves the AC on the port it had:
// the one recreated under its name is not covered.
func TestSIDPortsWithoutAC_AfterAFailedMapWrite(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 31}}
	m := NewManager()
	m.ifindexExists = k.exists
	m.CacheResolved(k.confirm)
	if _, err := m.AddAC("a", AC{"eth1", 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetDevice("a", Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	delete(k.links, "eth1")
	failed := errors.New("map write")
	if err := m.Reconcile(k.resolve, &fakeProg{err: failed}); !errors.Is(err, failed) {
		t.Fatalf("Reconcile = %v, want the failed map write", err)
	}
	if _, kept := m.ingressMapping()[bpf.IngressACKey{Ifindex: 31}]; !kept {
		t.Error("the mapping of before the failed write was dropped")
	}
	got := m.SIDPortsWithoutAC(Links{
		5:  {Name: "a", IsVrf: true, VrfTable: 100},
		32: {Name: "eth1", Master: 5, XDP: true},
	})
	if len(got) != 1 || got[0].Interface != "eth1" {
		t.Errorf("ports = %v, want eth1", got)
	}
}

// A VLAN member recreated under its trunk's name is reported until a
// reconcile programs its skipped AC.
func TestMembersWithoutAC_SkippedACDoesNotCover(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"trunk": 31}}
	m := NewManager()
	m.ifindexExists = k.exists
	m.SetTablesClosed(true)
	want := AC{"trunk", 100}
	if _, err := m.AddAC("a", want); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetDevice("a", Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	reconcile := func() {
		t.Helper()
		if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
			t.Fatal(err)
		}
	}
	reconcile()
	delete(k.links, "trunk")
	reconcile()
	k.links["trunk"] = 32
	links := Links{
		5:  {Name: "a", IsVrf: true, VrfTable: 100},
		32: {Name: "trunk", XDP: true},
		33: {Name: "trunk.100", Master: 5, VLANOf: 32, VLANID: 100},
	}
	if got := m.MembersWithoutAC(links, ""); len(got) != 1 || got[0].AC != want {
		t.Errorf("members before the reconcile = %v, want %v", got, want)
	}
	reconcile()
	if got := m.MembersWithoutAC(links, ""); len(got) != 0 {
		t.Errorf("members after the reconcile = %v, want none", got)
	}
}

// A port recreated under the name of a skipped AC is reported as one without
// an AC until a reconcile programs it, for an AC of the config and of the API.
func TestSIDPortsWithoutAC_SkippedACDoesNotCover(t *testing.T) {
	for name, runtime := range map[string]bool{"config": false, "runtime": true} {
		t.Run(name, func(t *testing.T) {
			k := &kernelNames{links: map[string]uint32{"eth1": 31}}
			m := NewManager()
			m.ifindexExists = k.exists
			m.CacheResolved(k.confirm)
			ac := AC{"eth1", 0}
			if _, err := m.AddAC("a", ac); err != nil {
				t.Fatal(err)
			}
			if _, err := m.SetDevice("a", Device{TableID: 100}); err != nil {
				t.Fatal(err)
			}
			reconcile := func() {
				t.Helper()
				if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
					t.Fatal(err)
				}
			}
			reconcile()
			if runtime {
				m.MarkRuntimeAC("a", ac, false)
			}
			delete(k.links, "eth1")
			reconcile()
			k.links["eth1"] = 32
			links := Links{
				5:  {Name: "a", IsVrf: true, VrfTable: 100},
				32: {Name: "eth1", Master: 5, XDP: true},
			}
			if got := m.SIDPortsWithoutAC(links); len(got) != 1 || got[0].Interface != "eth1" {
				t.Errorf("ports before the reconcile = %v, want eth1", got)
			}
			reconcile()
			if got := m.SIDPortsWithoutAC(links); len(got) != 0 {
				t.Errorf("ports after the reconcile = %v, want none", got)
			}
		})
	}
}

// An AC that went with its interface is a new one when it is added again: it
// needs its interface.
func TestManager_Reconcile_ACGoneWithInterfaceIsForgotten(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"vb0": 31}}
	m := NewManager()
	m.ifindexExists = k.exists
	ac := AC{"vb0", 0}
	if _, err := m.AddAC("a", ac); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	m.MarkRuntimeAC("a", ac, true)
	delete(k.links, "vb0")
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Get("a"); len(v.ACs) != 0 {
		t.Fatalf("ACs = %v, want none", v.ACs)
	}
	if _, err := m.AddAC("a", ac); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); !errors.Is(err, ErrInterfaceGone) {
		t.Errorf("added again without its interface: %v, want ErrInterfaceGone", err)
	}
}

func TestManager_Reconcile_UnresolvableIsFatal(t *testing.T) {
	m := NewManager()
	_, _ = m.AddAC("a", AC{"ghost", 0})
	if err := m.Reconcile(resolver(map[string]uint32{}), &fakeProg{}); err == nil {
		t.Error("unresolvable interface: want error")
	}
}

// A VRF with an id but no AC (e.g. ensured by a binding) does not enable the
// front door on its own; default-deny does.
func TestManager_EnabledRules(t *testing.T) {
	m := NewManager()
	mustEnsure(t, m, "mup1") // id, no AC
	fp := &fakeProg{}
	if err := m.Reconcile(resolver(nil), fp); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if fp.enabled {
		t.Error("id-only VRF must not enable the front door")
	}
	m.SetPolicy(Policy{DefaultDeny: true, DenyAction: DenyActionPass})
	if err := m.Reconcile(resolver(nil), fp); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !fp.enabled || !fp.defaultDeny || fp.denyAction != DenyActionPass {
		t.Errorf("policy enabled=%t deny=%t action=%d, want true/true/pass", fp.enabled, fp.defaultDeny, fp.denyAction)
	}
}

// fakeBridgeOps records bridge create/delete calls; create returns a fixed
// ifindex per name and captures the ownerVRF handed to the mechanics layer.
type fakeBridgeOps struct {
	ifindexes map[string]uint32
	createErr error
	created   []string
	owners    map[string]string
	deleted   []string
	memberErr error
	memberOps []string
	// members is the record RecordedMembers reports, by bridge.
	members map[string][]string
	// persistErr makes CreateBridge make and record the bridge but fail
	// to save the record.
	persistErr error
}

func (f *fakeBridgeOps) RecordedMembers() (vrfs, bridges map[string][]string) {
	return nil, cloneMembers(f.members)
}

func (f *fakeBridgeOps) CreateBridge(name string, bdID uint16, members []string, ownerVRF string) (uint32, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.created = append(f.created, name)
	if f.owners == nil {
		f.owners = map[string]string{}
	}
	f.owners[name] = ownerVRF
	recordMembers(&f.members, name, members...)
	return f.ifindexes[name], f.persistErr
}

func (f *fakeBridgeOps) DeleteBridge(name string) error {
	f.deleted = append(f.deleted, name)
	return nil
}

func (f *fakeBridgeOps) AddBridgeMember(bridge, member string) error {
	if f.memberErr != nil {
		return f.memberErr
	}
	f.memberOps = append(f.memberOps, "add:"+bridge+":"+member)
	recordMembers(&f.members, bridge, member)
	return nil
}

func (f *fakeBridgeOps) RemoveBridgeMember(bridge, member string) error {
	if f.memberErr != nil {
		return f.memberErr
	}
	f.memberOps = append(f.memberOps, "remove:"+bridge+":"+member)
	if members, ok := f.members[bridge]; ok {
		f.members[bridge] = slices.DeleteFunc(members, func(n string) bool { return n == member })
	}
	return nil
}

// Member add / remove go through ops on the attached bridge and keep the
// facet's member list in step; a failing op leaves the facet unchanged.
func TestManager_BridgeMembers(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth2"}}, ops); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	v, err := m.AddBridgeMember("evi-100", "veth1", ops)
	if err != nil {
		t.Fatalf("AddBridgeMember: %v", err)
	}
	if got := v.Bridge.Members; !slices.Equal(got, []string{"eth2", "veth1"}) {
		t.Errorf("members after add = %v", got)
	}
	// Adding again is idempotent: no duplicate in the facet.
	if v, _ = m.AddBridgeMember("evi-100", "veth1", ops); len(v.Bridge.Members) != 2 {
		t.Errorf("re-add duplicated the member: %v", v.Bridge.Members)
	}
	if v, err = m.RemoveBridgeMember("evi-100", "eth2", ops); err != nil || !slices.Equal(v.Bridge.Members, []string{"veth1"}) {
		t.Errorf("remove = %v / %v", v.Bridge, err)
	}
	want := []string{"add:br100:veth1", "add:br100:veth1", "remove:br100:eth2"}
	if !slices.Equal(ops.memberOps, want) {
		t.Errorf("ops = %v, want %v", ops.memberOps, want)
	}

	// An idempotent re-attach keeps the members added since.
	if v, err = m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth9"}}, ops); err != nil ||
		!slices.Equal(v.Bridge.Members, []string{"veth1", "eth9"}) {
		t.Errorf("re-attach = %v / %v, want members [veth1 eth9]", v.Bridge, err)
	}
	if v, err = m.RemoveBridgeMember("evi-100", "eth9", ops); err != nil || !slices.Equal(v.Bridge.Members, []string{"veth1"}) {
		t.Errorf("remove = %v / %v", v.Bridge, err)
	}

	ops.memberErr = errors.New("boom")
	if _, err := m.AddBridgeMember("evi-100", "veth2", ops); err == nil {
		t.Error("failing op: want error")
	}
	if got, _ := m.Get("evi-100"); !slices.Equal(got.Bridge.Members, []string{"veth1"}) {
		t.Errorf("failing op changed the facet: %v", got.Bridge.Members)
	}

	ops.memberErr = nil
	for _, bad := range []struct{ vrf, member string }{
		{"missing", "veth3"}, // unknown VRF
		{"evi-100", ""},      // empty member
		{"evi-100", "br100"}, // the bridge itself
	} {
		if _, err := m.AddBridgeMember(bad.vrf, bad.member, ops); err == nil {
			t.Errorf("AddBridgeMember(%q, %q): want error", bad.vrf, bad.member)
		}
	}
	mustEnsure(t, m, "no-bridge")
	if _, err := m.AddBridgeMember("no-bridge", "veth3", ops); err == nil {
		t.Error("VRF without a bridge facet: want error")
	}
}

// When DeleteBridge removes the mechanics record in memory before its state
// save fails, the VRF still carries the bridge facet. A subsequent member
// remove succeeds with no record for syncMembers to read, and must still drop
// the member from the facet so callers and VrfShow see the removal.
func TestManager_RemoveBridgeMemberWithoutRecord(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth1", "eth2"}}, ops); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	delete(ops.members, "br100")

	v, err := m.RemoveBridgeMember("evi-100", "eth1", ops)
	if err != nil {
		t.Fatalf("RemoveBridgeMember(eth1): %v", err)
	}
	if !slices.Equal(v.Bridge.Members, []string{"eth2"}) {
		t.Errorf("response members = %v, want [eth2]", v.Bridge.Members)
	}
	if got, _ := m.Get("evi-100"); !slices.Equal(got.Bridge.Members, []string{"eth2"}) {
		t.Errorf("stored members = %v, want [eth2]", got.Bridge.Members)
	}

	v, err = m.RemoveBridgeMember("evi-100", "eth2", ops)
	if err != nil {
		t.Fatalf("RemoveBridgeMember(eth2): %v", err)
	}
	if len(v.Bridge.Members) != 0 {
		t.Errorf("response members after removing last = %v, want empty", v.Bridge.Members)
	}
	if got, _ := m.Get("evi-100"); len(got.Bridge.Members) != 0 {
		t.Errorf("stored members after removing last = %v, want empty", got.Bridge.Members)
	}
}

// A port the config declares under one name of an interface is refused for
// removal under another name of it too: the kernel resolves the altname, and
// the port would be enslaved again at the next start.
func TestManager_RemoveBridgeMemberByAltName(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth1"}}, ops); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	if err := m.SetConfigBridgeMembers("evi-100", "br100", []string{"alt1"}); err != nil {
		t.Fatalf("SetConfigBridgeMembers: %v", err)
	}
	byName := linkByName
	t.Cleanup(func() { linkByName = byName })
	linkByName = func(string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth1", AltNames: []string{"alt1"}, Index: 5}}, nil
	}
	if _, err := m.RemoveBridgeMember("evi-100", "eth1", ops); !errors.Is(err, ErrConfigMember) {
		t.Errorf("removing a config member under its altname = %v, want ErrConfigMember", err)
	}
	if v, _ := m.Get("evi-100"); !slices.Contains(v.Bridge.Members, "eth1") {
		t.Error("a refused removal changed the facet")
	}
}

// A port the config declares is refused for removal under another name of
// the same interface, and a lookup that fails for any reason but a missing
// port fails the removal instead of letting it through.
func TestManager_RemoveBridgeMemberChecksTheConfigByThePortsLookup(t *testing.T) {
	inScratchNetns(t, func() {
		r, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
		if err != nil {
			t.Fatalf("NewResourceManager: %v", err)
		}
		port := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "p704"}}
		if err := netlink.LinkAdd(port); err != nil {
			t.Fatalf("make the port: %v", err)
		}
		if err := netlink.LinkAddAltName(port, "alt704"); err != nil {
			t.Fatalf("add the altname: %v", err)
		}
		m := NewManager()
		if _, err := m.AttachBridge("blue", Bridge{Name: "br704", BdID: 99, Members: []string{"alt704"}}, r); err != nil {
			t.Fatalf("AttachBridge: %v", err)
		}
		if err := m.SetConfigBridgeMembers("blue", "br704", []string{"alt704"}); err != nil {
			t.Fatalf("SetConfigBridgeMembers: %v", err)
		}
		before, err := netlink.LinkByName("p704")
		if err != nil {
			t.Fatalf("look the port up: %v", err)
		}
		if before.Attrs().MasterIndex == 0 {
			t.Fatal("the port is not a bridge member")
		}
		byName := linkByName
		t.Cleanup(func() { linkByName = byName })
		linkByName = func(string) (netlink.Link, error) {
			return nil, errors.New("injected netlink read failure")
		}
		if _, err := m.RemoveBridgeMember("blue", "p704", r); err == nil {
			t.Error("a failed port lookup let the removal through")
		}
		after, err := netlink.LinkByName("p704")
		if err != nil {
			t.Fatalf("look the port up after the removal: %v", err)
		}
		if after.Attrs().MasterIndex == 0 {
			t.Error("removed a port the config declares")
		}
	})
}

// AttachBridge drives ops with the owning VRF name, attaches the facet with
// the returned ifindex, and rejects the invalid shapes before any netlink.
func TestManager_AttachBridge(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}}
	v, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth2"}}, ops)
	if err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	if v.Bridge == nil || v.Bridge.Ifindex != 7 || v.Bridge.BdID != 100 {
		t.Errorf("Bridge = %+v, want ifindex 7 / bd 100", v.Bridge)
	}
	if ops.owners["br100"] != "evi-100" {
		t.Errorf("ops owner = %q, want evi-100", ops.owners["br100"])
	}

	for _, bad := range []struct {
		vrf string
		b   Bridge
	}{
		{GlobalVRFName, Bridge{Name: "br1", BdID: 1}}, // reserved global
		{"", Bridge{Name: "br1", BdID: 1}},            // empty vrf
		{"x", Bridge{BdID: 1}},                        // empty device name
		{"x", Bridge{Name: "br1"}},                    // bd_id 0
	} {
		if _, err := m.AttachBridge(bad.vrf, bad.b, ops); err == nil {
			t.Errorf("AttachBridge(%q, %+v): want error", bad.vrf, bad.b)
		}
	}
	if len(ops.created) != 1 {
		t.Errorf("rejected attaches still hit ops: %v", ops.created)
	}
}

// The facet is unique on three axes: one bridge per VRF, one VRF per bridge
// name, one VRF per bd_id.
func TestManager_AttachBridge_Uniqueness(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7, "br200": 8}}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100}, ops); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	// Same VRF, different bridge name: refuse (detach first).
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br200", BdID: 200}, ops); err == nil {
		t.Error("second bridge on one VRF: want error")
	}
	// Different VRF, same bridge name: refuse.
	if _, err := m.AttachBridge("evi-200", Bridge{Name: "br100", BdID: 200}, ops); err == nil {
		t.Error("bridge name owned by another VRF: want error")
	}
	// Different VRF, same bd_id: refuse.
	if _, err := m.AttachBridge("evi-200", Bridge{Name: "br200", BdID: 100}, ops); err == nil {
		t.Error("bd_id owned by another VRF: want error")
	}
	// Same VRF, same bridge, different bd_id: refuse (the EVPN exporter keys
	// per-BD state by the bd; changing it under an attached facet would
	// strand the old bd's advertisements).
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 300}, ops); err == nil {
		t.Error("bd change under an attached facet: want error")
	}
	// Same VRF, same bridge re-attach: converges (adopt-idempotent).
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100}, ops); err != nil {
		t.Errorf("idempotent re-attach: %v", err)
	}
}

// An ops failure leaves no identity and no facet.
func TestManager_AttachBridge_OpsErrorLeavesNoIdentity(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{createErr: fmt.Errorf("netlink boom")}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100}, ops); err == nil {
		t.Fatal("want error from ops")
	}
	if _, ok := m.IDForName("evi-100"); ok {
		t.Error("failed AttachBridge allocated an identity")
	}
}

// SetBridge / RemoveBridge state semantics; clones do not alias the stored
// Members.
func TestManager_BridgeFacetState(t *testing.T) {
	m := NewManager()
	members := []string{"eth2"}
	v, err := m.SetBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: members, Ifindex: 9})
	if err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	// Mutations of the input slice and the returned clone must not leak in.
	members[0] = "hacked"
	v.Bridge.Members = append(v.Bridge.Members, "hacked2")
	got, _ := m.Get("evi-100")
	if got.Bridge == nil || len(got.Bridge.Members) != 1 || got.Bridge.Members[0] != "eth2" {
		t.Errorf("stored Bridge.Members corrupted: %+v", got.Bridge)
	}
	if got.Bridge.BdID != 100 || got.Bridge.Ifindex != 9 {
		t.Errorf("stored Bridge identity wrong: %+v", got.Bridge)
	}

	if removed := m.RemoveBridge("evi-100"); !removed {
		t.Error("RemoveBridge: removed = false, want true")
	}
	if removed := m.RemoveBridge("evi-100"); removed {
		t.Error("RemoveBridge idempotent: removed = true, want false")
	}
	if got, _ := m.Get("evi-100"); got.Bridge != nil {
		t.Error("facet still present after RemoveBridge")
	}
	// The identity survives a facet removal (deleting a VRF is explicit).
	if _, ok := m.IDForName("evi-100"); !ok {
		t.Error("identity gone after RemoveBridge")
	}
}

func mustEnsure(t *testing.T, m *Manager, name string) VRF {
	t.Helper()
	v, err := m.Ensure(name)
	if err != nil {
		t.Fatalf("Ensure(%q): %v", name, err)
	}
	return v
}

type fakeL3mdevKeeper struct {
	calls          int
	need, optedOut []string
	tables         map[string][]uint32
}

func (k *fakeL3mdevKeeper) KeepL3mdevRule(need, optedOut []string, tables map[string][]uint32) {
	k.calls++
	k.need, k.optedOut, k.tables = need, optedOut, tables
}

// Reconcile hands the l3mdev rule keeper the VRFs with a kernel device: those
// with an AC in the ingress map, split by enable_l3mdev_rule: false, and
// those that set it to true. A VRF without a device, or without an AC (or
// with only a gone one) and not set to true, is left out. The tables map
// the ACs and devices of the VRFs with an AC.
func TestManager_ReconcileKeepsTheL3mdevRule(t *testing.T) {
	m := NewManager()
	k := &fakeL3mdevKeeper{}
	m.SetL3mdevRuleKeeper(k)
	devices := map[string]Device{
		"dflt":   {TableID: 100},
		"on":     {TableID: 101, EnableL3mdevRule: true},
		"off":    {TableID: 102, L3mdevRuleOptOut: true},
		"noac":   {TableID: 103},
		"onnoac": {TableID: 105, EnableL3mdevRule: true},
		"goneac": {TableID: 104},
	}
	for name, d := range devices {
		mustEnsure(t, m, name)
		if _, err := m.SetDevice(name, d); err != nil {
			t.Fatal(err)
		}
	}
	mustEnsure(t, m, "nodev")
	for name, ifname := range map[string]string{"dflt": "eth1", "on": "eth2", "off": "eth3", "nodev": "eth4"} {
		if _, err := m.AddAC(name, AC{Interface: ifname}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.AddAC("goneac", AC{Interface: "gone0"}); err != nil {
		t.Fatal(err)
	}
	m.MarkRuntimeAC("goneac", AC{Interface: "gone0"}, false)
	known := resolver(map[string]uint32{"eth1": 11, "eth2": 12, "eth3": 13, "eth4": 14})
	res := func(n string) (uint32, error) {
		if n == "gone0" {
			return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n)
		}
		return known(n)
	}
	if err := m.Reconcile(res, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	if k.calls != 1 {
		t.Fatalf("keeper called %d times, want 1", k.calls)
	}
	wantTables := map[string][]uint32{"dflt": {100}, "eth1": {100}, "on": {101}, "eth2": {101}, "off": {102}, "eth3": {102}}
	if !slices.Equal(k.need, []string{"dflt", "on", "onnoac"}) || !slices.Equal(k.optedOut, []string{"off"}) ||
		!maps.EqualFunc(k.tables, wantTables, slices.Equal[[]uint32]) {
		t.Errorf("keeper got need %v, opted out %v, tables %v; want [dflt on onnoac], [off], %v",
			k.need, k.optedOut, k.tables, wantTables)
	}
}

// A create that leaves enable_l3mdev_rule unset keeps the setting the device
// has, as the device's state record does.
func TestManager_CreateDeviceKeepsTheL3mdevRuleSetting(t *testing.T) {
	m := NewManager()
	ops := &fakeDeviceOps{}
	if _, err := m.CreateDevice("a", Device{TableID: 100, L3mdevRuleOptOut: true}, ops); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateDevice("a", Device{TableID: 100}, ops); err != nil {
		t.Fatal(err)
	}
	v, _ := m.Get("a")
	if r := v.Device.L3mdevRule(); r == nil || *r {
		t.Errorf("enable_l3mdev_rule after an unset create = %v, want false", r)
	}
	if _, err := m.CreateDevice("a", Device{TableID: 100, EnableL3mdevRule: true}, ops); err != nil {
		t.Fatal(err)
	}
	v, _ = m.Get("a")
	if r := v.Device.L3mdevRule(); r == nil || !*r {
		t.Errorf("enable_l3mdev_rule after a create with true = %v, want true", r)
	}
}

// An interface with VLAN ACs in two VRFs carries both tables, so a rule on
// that interface to either table is not taken for the other VRF's own.
func TestManager_L3mdevRuleTablesOfASharedInterface(t *testing.T) {
	m := NewManager()
	k := &fakeL3mdevKeeper{}
	m.SetL3mdevRuleKeeper(k)
	for name, table := range map[string]uint32{"a": 100, "b": 200} {
		mustEnsure(t, m, name)
		if _, err := m.SetDevice(name, Device{TableID: table}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.AddAC("a", AC{Interface: "eth0", VLAN: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddAC("b", AC{Interface: "eth0", VLAN: 200}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(resolver(map[string]uint32{"eth0": 10}), &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	if got := k.tables["eth0"]; len(got) != 2 || !slices.Contains(got, 100) || !slices.Contains(got, 200) {
		t.Errorf("tables[eth0] = %v, want 100 and 200", got)
	}
}

// KeepL3mdevRule between reconciles counts a VRF whose ACs the last
// reconcile programmed and that has just got its kernel device.
func TestManager_KeepL3mdevRuleAfterADeviceIsAdded(t *testing.T) {
	m := NewManager()
	k := &fakeL3mdevKeeper{}
	m.SetL3mdevRuleKeeper(k)
	mustEnsure(t, m, "a")
	if _, err := m.AddAC("a", AC{Interface: "eth1"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(resolver(map[string]uint32{"eth1": 11}), &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	if len(k.need) != 0 {
		t.Fatalf("need before the device = %v, want none", k.need)
	}
	if _, err := m.CreateDevice("a", Device{TableID: 100}, &fakeDeviceOps{}); err != nil {
		t.Fatal(err)
	}
	m.KeepL3mdevRule()
	if !slices.Equal(k.need, []string{"a"}) || !slices.Equal(k.tables["eth1"], []uint32{100}) {
		t.Errorf("after the device: need %v, tables %v; want [a] and eth1 in 100", k.need, k.tables)
	}
}

// An IRB-only tenant L3 VRF (zero direct L3 ACs) counts as live while at least
// one bridge VRF references it via IRB, keeping the l3mdev ip rule active for
// default VRFs, flagging opted-out VRFs, and dropping out after IRB detach.
func TestManager_KeepL3mdevRuleForIRBOnlyL3VRFs(t *testing.T) {
	m := NewManager()
	k := &fakeL3mdevKeeper{}
	m.SetL3mdevRuleKeeper(k)

	for name, dev := range map[string]Device{
		"tenant-dflt":   {TableID: 100},
		"tenant-optout": {TableID: 101, L3mdevRuleOptOut: true},
		"tenant-idle":   {TableID: 102},
	} {
		mustEnsure(t, m, name)
		if _, err := m.SetDevice(name, dev); err != nil {
			t.Fatalf("SetDevice(%s): %v", name, err)
		}
	}
	for name, br := range map[string]Bridge{
		"evi-100": {Name: "br100", BdID: 100, Ifindex: 50},
		"evi-101": {Name: "br101", BdID: 101, Ifindex: 51},
		"evi-200": {Name: "br200", BdID: 200, Ifindex: 52},
	} {
		mustEnsure(t, m, name)
		if _, err := m.SetBridge(name, br); err != nil {
			t.Fatalf("SetBridge(%s): %v", name, err)
		}
	}
	if _, err := m.SetIRB("evi-100", IRB{
		L3VRF: "tenant-dflt", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24",
	}); err != nil {
		t.Fatalf("SetIRB(evi-100): %v", err)
	}
	if _, err := m.SetIRB("evi-101", IRB{
		L3VRF: "tenant-dflt", AnycastMAC: "02:00:00:00:01:01", AnycastIPv6: "2001:db8:10::1/64",
	}); err != nil {
		t.Fatalf("SetIRB(evi-101): %v", err)
	}
	if _, err := m.SetIRB("evi-200", IRB{
		L3VRF: "tenant-optout", AnycastMAC: "02:00:00:00:02:00", AnycastIPv4: "10.20.0.1/24",
	}); err != nil {
		t.Fatalf("SetIRB(evi-200): %v", err)
	}

	if err := m.Reconcile(resolver(map[string]uint32{}), &fakeProg{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantTables := map[string][]uint32{
		"tenant-dflt":   {100},
		"br100":         {100},
		"br101":         {100},
		"tenant-optout": {101},
		"br200":         {101},
	}
	if !slices.Equal(k.need, []string{"tenant-dflt"}) ||
		!slices.Equal(k.optedOut, []string{"tenant-optout"}) ||
		!maps.EqualFunc(k.tables, wantTables, slices.Equal[[]uint32]) {
		t.Fatalf("attached IRB: need=%v optedOut=%v tables=%v; want [tenant-dflt], [tenant-optout], %v",
			k.need, k.optedOut, k.tables, wantTables)
	}

	// Detach one of tenant-dflt's two EVIs -> tenant-dflt stays live with br101.
	m.RemoveIRB("evi-100")
	if err := m.Reconcile(resolver(map[string]uint32{}), &fakeProg{}); err != nil {
		t.Fatalf("Reconcile after partial detach: %v", err)
	}
	if !slices.Equal(k.need, []string{"tenant-dflt"}) || k.tables["br100"] != nil || !slices.Equal(k.tables["br101"], []uint32{100}) {
		t.Fatalf("partial detach: need=%v tables=%v", k.need, k.tables)
	}

	// Detach remaining IRBs -> both IRB-only L3 VRFs drop out cleanly.
	m.RemoveIRB("evi-101")
	m.RemoveIRB("evi-200")
	if err := m.Reconcile(resolver(map[string]uint32{}), &fakeProg{}); err != nil {
		t.Fatalf("Reconcile after full detach: %v", err)
	}
	if len(k.need) != 0 || len(k.optedOut) != 0 || len(k.tables) != 0 {
		t.Fatalf("after full detach: need=%v optedOut=%v tables=%v; want all empty", k.need, k.optedOut, k.tables)
	}
}

// A bridge that is in place and recorded but whose record could not be
// saved gets its facet, and the VRF comes back with the error: without the
// facet a detach answered "no bridge facet" and the VRF delete let a VRF go
// that the bridge's record brought back on the next start.
func TestAttachBridge_UnsavedRecordAttachesTheFacet(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 42}, persistErr: errors.New("disk full")}
	v, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth1"}}, ops)
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("AttachBridge = %v, want the save error", err)
	}
	if v.Bridge == nil || v.Bridge.Ifindex != 42 || !slices.Equal(v.Bridge.Members, []string{"eth1"}) {
		t.Fatalf("returned VRF = %+v, want the facet at ifindex 42 with its members", v)
	}
	if got, ok := m.Get("evi-100"); !ok || got.Bridge == nil || got.Bridge.Ifindex != 42 {
		t.Fatalf("stored VRF = %+v, want the facet", got)
	}
	// A bridge that was not made attaches nothing.
	ops.createErr = errors.New("netlink boom")
	if v, err := m.AttachBridge("evi-200", Bridge{Name: "br200", BdID: 200}, ops); err == nil || v.Bridge != nil {
		t.Fatalf("failed create = %+v, %v; want no facet and the error", v, err)
	}
	if _, ok := m.Get("evi-200"); ok {
		t.Fatal("a failed create left a VRF")
	}
}

// The table observer hears of a device facet attached, moved to another
// table and gone with its VRF, and SetTableObserver returns the tables
// there are already.
func TestTableObserver(t *testing.T) {
	m := NewManager()
	if _, err := m.SetDevice("before", Device{TableID: 100}); err != nil {
		t.Fatal(err)
	}
	shared, err := m.SetDevice("shared", Device{TableID: 100})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	now := m.SetTableObserver(func(table, vrfID uint32, present bool) {
		got = append(got, fmt.Sprintf("%d %d %v", table, vrfID, present))
	})
	before, _ := m.Get("before")
	if len(now) != 1 || len(now[100]) != 2 || !slices.Contains(now[100], before.ID) || !slices.Contains(now[100], shared.ID) {
		t.Fatalf("SetTableObserver = %v, want table 100 of %d", now, before.ID)
	}
	v, err := m.SetDevice("tenant", Device{TableID: 200})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetDevice("tenant", Device{TableID: 201}); err != nil {
		t.Fatal(err)
	}
	m.Delete("tenant")
	m.Delete("before")
	want := []string{
		fmt.Sprintf("200 %d true", v.ID),
		fmt.Sprintf("200 %d false", v.ID),
		fmt.Sprintf("201 %d true", v.ID),
		fmt.Sprintf("201 %d false", v.ID),
		fmt.Sprintf("100 %d false", before.ID),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("observed %v, want %v", got, want)
	}
}

// The bd index stays in step with the bridge facets, so IRBInfoForBD finds a
// bd without walking every VRF: a detached bridge and a deleted VRF leave
// nothing pointing at them.
func TestManager_BdIndex(t *testing.T) {
	m := NewManager()
	if _, err := m.SetBridge("evi-200", Bridge{Name: "br200", BdID: 200, Ifindex: 88}); err != nil {
		t.Fatal(err)
	}
	if got, ok := m.byBd[200]; !ok || got != "evi-200" {
		t.Fatalf("byBd[200] = %q, %v; want evi-200", got, ok)
	}
	m.RemoveBridge("evi-200")
	if _, ok := m.byBd[200]; ok {
		t.Errorf("after the detach: byBd = %v", m.byBd)
	}
	if _, err := m.SetBridge("evi-200", Bridge{Name: "br201", BdID: 201, Ifindex: 89}); err != nil {
		t.Fatal(err)
	}
	if m.byBd[201] != "evi-200" {
		t.Errorf("after the re-attach: byBd = %v", m.byBd)
	}
	m.Delete("evi-200")
	if _, ok := m.byBd[201]; ok {
		t.Errorf("after the VRF delete: byBd = %v", m.byBd)
	}
}
