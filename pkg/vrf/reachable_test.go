package vrf

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// ByID and RemoveAC name nothing: neither creates the object it was asked
// about.
func TestManager_UnknownNameReads(t *testing.T) {
	m := NewManager()
	if v, ok := m.ByID(42); ok || v.Name != "" {
		t.Errorf("ByID(42) = %+v, %v; want no VRF", v, ok)
	}
	if removed := m.RemoveAC("ghost", AC{"eth1", 0}); removed {
		t.Error("RemoveAC on an unknown VRF removed something")
	}
	if _, ok := m.Get("ghost"); ok {
		t.Error("RemoveAC created its VRF")
	}
}

// The remove-with-interface list comes back as a copy, like the ACs, so a
// caller cannot corrupt the stored facet through Get or Ensure.
func TestManager_CloneCopiesRemoveWithInterface(t *testing.T) {
	m := NewManager()
	pod := AC{"vb0", 0}
	if _, err := m.AddAC("tenant", pod); err != nil {
		t.Fatalf("AddAC: %v", err)
	}
	m.MarkRuntimeAC("tenant", pod, true)

	got, ok := m.Get("tenant")
	if !ok || !slices.Equal(got.RemoveWithInterface, []AC{pod}) {
		t.Fatalf("Get RemoveWithInterface = %v, want [%v]", got.RemoveWithInterface, pod)
	}
	got.RemoveWithInterface[0] = AC{"hacked", 0}
	if again, _ := m.Get("tenant"); !slices.Equal(again.RemoveWithInterface, []AC{pod}) {
		t.Errorf("Get result aliases the stored list: %v", again.RemoveWithInterface)
	}
	ensured := mustEnsure(t, m, "tenant")
	ensured.RemoveWithInterface[0] = AC{"hacked2", 0}
	if again, _ := m.Get("tenant"); !slices.Equal(again.RemoveWithInterface, []AC{pod}) {
		t.Errorf("Ensure result aliases the stored list: %v", again.RemoveWithInterface)
	}
}

// StartDelete of a name no VRF has is not an error, does not run its check,
// and leaves an abort that does nothing.
func TestManager_StartDeleteUnknownVRF(t *testing.T) {
	m := NewManager()
	checked := false
	abort, err := m.StartDelete("ghost", func(uint32) error {
		checked = true
		return errors.New("in use")
	})
	if err != nil {
		t.Fatalf("StartDelete(ghost) = %v, want nil", err)
	}
	if abort == nil {
		t.Fatal("StartDelete(ghost) returned no abort")
	}
	if checked {
		t.Error("the check ran for a VRF that does not exist")
	}
	abort()
	if id, err := m.LookupID("ghost"); id != 0 || !errors.Is(err, ErrUnknownVRF) {
		t.Errorf("LookupID(ghost) = %d, %v; want 0, ErrUnknownVRF", id, err)
	}
}

// Reserving the global id changes nothing: ids still start at 1.
func TestManager_ReserveIDsThroughGlobal(t *testing.T) {
	m := NewManager()
	if err := m.ReserveIDsThrough(GlobalVRFID); err != nil {
		t.Fatalf("ReserveIDsThrough(0) = %v", err)
	}
	if id := mustEnsure(t, m, "a").ID; id != 1 {
		t.Errorf("first id = %d, want 1", id)
	}
}

// MarkRuntimeAC for a name no VRF has creates neither the VRF nor a facet.
func TestManager_MarkRuntimeACUnknownVRF(t *testing.T) {
	m := NewManager()
	ac := AC{"vb0", 0}
	m.MarkRuntimeAC("ghost", ac, true)
	if _, ok := m.Get("ghost"); ok {
		t.Error("MarkRuntimeAC created its VRF")
	}
	if m.RemovesWithInterface("ghost", ac) {
		t.Error("MarkRuntimeAC recorded a facet for a VRF that does not exist")
	}
	if len(m.List()) != 0 {
		t.Errorf("List = %+v, want empty", m.List())
	}
}

// TrySave reports a failed write through the logger and leaves the state for
// the next save; once the store recovers the write goes through.
func TestManager_TrySave(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	store := &fakeStore{err: errors.New("disk full")}
	m := NewManager()
	m.SetLogger(zap.New(core))
	m.TrySave() // no store: nothing to write
	if n := logs.Len(); n != 0 {
		t.Fatalf("TrySave without a store warned %d times, want 0", n)
	}
	m.SetStore(store)
	mustEnsure(t, m, "a")
	m.TrySave()
	if n := logs.Len(); n != 1 {
		t.Fatalf("warnings after a failed TrySave = %d, want 1", n)
	}
	if len(store.saved) != 0 {
		t.Fatalf("the failed store recorded %d states", len(store.saved))
	}
	store.err = nil
	m.TrySave()
	if n := logs.Len(); n != 1 {
		t.Errorf("warnings after the store recovered = %d, want still 1", n)
	}
	if len(store.saved) != 1 {
		t.Errorf("saves after the store recovered = %d, want 1", len(store.saved))
	}
}

// FinishRestore does its work on the first call only; a second call neither
// drops nor re-marks anything.
func TestManager_FinishRestoreRunsOnce(t *testing.T) {
	m := NewManager()
	mustEnsure(t, m, "cfg")
	if dropped := m.FinishRestore([]string{"cfg"}, nil); len(dropped) != 0 {
		t.Fatalf("first FinishRestore dropped %v", dropped)
	}
	if !m.RestoreDone() {
		t.Error("RestoreDone after the first FinishRestore = false")
	}
	if dropped := m.FinishRestore(nil, nil); dropped != nil {
		t.Errorf("second FinishRestore dropped %v, want nil", dropped)
	}
	if _, ok := m.Get("cfg"); !ok {
		t.Error("the second FinishRestore dropped a VRF the first one kept")
	}
}

// Releasing one runtime AC leaves the other runtime ACs of the VRF alone, and
// a release for an AC nobody marked reports nothing.
func TestManager_ReleaseRuntimeACLeavesOtherACs(t *testing.T) {
	m := NewManager()
	keep, drop := AC{"veth1", 0}, AC{"veth2", 100}
	for _, ac := range []AC{keep, drop} {
		if _, err := m.AddAC("tenant", ac); err != nil {
			t.Fatalf("AddAC: %v", err)
		}
		m.MarkRuntimeAC("tenant", ac, true)
	}
	if owner, ok := m.ReleaseRuntimeAC(drop); !ok || owner != "tenant" {
		t.Fatalf("ReleaseRuntimeAC = %q, %v; want tenant, true", owner, ok)
	}
	if owner, ok := m.ReleaseRuntimeAC(AC{"other", 0}); ok || owner != "" {
		t.Errorf("ReleaseRuntimeAC(other) = %q, %v; want no owner", owner, ok)
	}
	if m.IsRuntimeAC("tenant", drop) || !m.IsRuntimeAC("tenant", keep) {
		t.Error("the release changed the wrong runtime marks")
	}
	v, _ := m.Get("tenant")
	if !slices.Equal(v.ACs, []AC{keep}) || !slices.Equal(v.RemoveWithInterface, []AC{keep}) {
		t.Errorf("after the release ACs = %v, with interface %v; want only %v", v.ACs, v.RemoveWithInterface, keep)
	}
}

// List sorts ACs by interface and then by VLAN within one interface.
func TestManager_ListSortsACsByInterfaceThenVLAN(t *testing.T) {
	m := NewManager()
	for _, ac := range []AC{{"eth1", 200}, {"eth0", 5}, {"eth1", 100}} {
		if _, err := m.AddAC("v", ac); err != nil {
			t.Fatalf("AddAC: %v", err)
		}
	}
	want := []AC{{"eth0", 5}, {"eth1", 100}, {"eth1", 200}}
	got := m.List()
	if len(got) != 1 || !slices.Equal(got[0].ACs, want) {
		t.Errorf("List ACs = %+v, want %v", got, want)
	}
}

// An empty name cannot address a kernel device, so neither SetDevice nor
// CreateDevice accepts it, and CreateDevice does not reach the mechanics
// layer.
func TestManager_DeviceNameRequired(t *testing.T) {
	m := NewManager()
	if _, err := m.SetDevice("", Device{TableID: 100}); err == nil {
		t.Error("SetDevice(\"\"): want error")
	}
	ops := &fakeDeviceOps{ifindexes: map[string]uint32{"": 1}}
	if _, err := m.CreateDevice("", Device{TableID: 100}, ops); err == nil {
		t.Error("CreateDevice(\"\"): want error")
	}
	if len(ops.created) != 0 {
		t.Errorf("a create without a name reached ops: %v", ops.created)
	}
	if len(m.List()) != 0 {
		t.Errorf("List = %+v, want empty", m.List())
	}
}

// SetDevice creates the VRF when absent, so it fails like the allocator when
// no id is left.
func TestManager_SetDeviceRefusesWithoutID(t *testing.T) {
	m := NewManager()
	if err := m.ReserveIDsThrough(MaxNextID - 1); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetDevice("new", Device{TableID: 100}); !errors.Is(err, ErrIDsExhausted) {
		t.Errorf("SetDevice past the end = %v, want ErrIDsExhausted", err)
	}
	if _, ok := m.Get("new"); ok {
		t.Error("a VRF without an id exists")
	}
}

// SetBridge validates the facet, then enforces the three uniqueness axes
// before touching the state; an exhausted allocator refuses a new VRF.
func TestManager_SetBridgeValidationAndConflicts(t *testing.T) {
	m := NewManager()
	if _, err := m.SetBridge("evi", Bridge{BdID: 1}); err == nil {
		t.Error("bridge without a device name: want error")
	}
	if _, err := m.SetBridge("evi", Bridge{Name: "br1"}); err == nil {
		t.Error("bd_id 0: want error")
	}
	if _, err := m.SetBridge("evi-100", Bridge{Name: "br100", BdID: 100}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if _, err := m.SetBridge("evi-200", Bridge{Name: "br100", BdID: 200}); err == nil {
		t.Error("bridge name shared by two VRFs: want error")
	}
	if _, err := m.SetBridge("evi-200", Bridge{Name: "br200", BdID: 100}); err == nil {
		t.Error("bd_id shared by two VRFs: want error")
	}
	if _, err := m.SetBridge("evi-100", Bridge{Name: "br100", BdID: 300}); err == nil {
		t.Error("bd change under the attached bridge: want error")
	}
	v, err := m.SetBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth1"}})
	if err != nil || v.Bridge == nil || !slices.Equal(v.Bridge.Members, []string{"eth1"}) {
		t.Errorf("same-shape re-attach = %+v / %v", v.Bridge, err)
	}

	x := NewManager()
	if err := x.ReserveIDsThrough(MaxNextID - 1); err != nil {
		t.Fatal(err)
	}
	if _, err := x.SetBridge("new", Bridge{Name: "br9", BdID: 9}); !errors.Is(err, ErrIDsExhausted) {
		t.Errorf("SetBridge past the end = %v, want ErrIDsExhausted", err)
	}
}

// The config's claim on a bridge member survives into the facet as a copy,
// refuses the member's removal, and is replaced by the next apply.
func TestManager_SetConfigBridgeMembers(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth1"}}, ops); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	for name, tc := range map[string]struct{ vrf, bridge string }{
		"unknown vrf":    {"ghost", "br100"},
		"unknown bridge": {"evi-100", "br9"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := m.SetConfigBridgeMembers(tc.vrf, tc.bridge, []string{"eth1"}); err == nil {
				t.Errorf("SetConfigBridgeMembers(%q, %q): want error", tc.vrf, tc.bridge)
			}
		})
	}
	members := []string{"eth1", "eth2"}
	if err := m.SetConfigBridgeMembers("evi-100", "br100", members); err != nil {
		t.Fatalf("SetConfigBridgeMembers: %v", err)
	}
	members[0] = "hacked"
	if v, _ := m.Get("evi-100"); !slices.Equal(v.Bridge.ConfigMembers, []string{"eth1", "eth2"}) {
		t.Errorf("stored ConfigMembers = %v, want the applied copy", v.Bridge.ConfigMembers)
	}
	if _, err := m.RemoveBridgeMember("evi-100", "eth1", ops); !errors.Is(err, ErrConfigMember) {
		t.Errorf("removing a config member = %v, want ErrConfigMember", err)
	} else if !strings.Contains(err.Error(), "vinbero vrf bridge-member-remove") {
		t.Errorf("removing a config member = %v, want the command that removes it after the restart", err)
	}
	if v, _ := m.Get("evi-100"); !slices.Contains(v.Bridge.Members, "eth1") {
		t.Error("a refused removal changed the facet")
	}
	if err := m.SetConfigBridgeMembers("evi-100", "br100", nil); err != nil {
		t.Fatalf("SetConfigBridgeMembers(nil): %v", err)
	}
	if _, err := m.RemoveBridgeMember("evi-100", "eth1", ops); err != nil {
		t.Errorf("removal after the config released the member: %v", err)
	}
}

// A failing remove op leaves the facet as it was.
func TestManager_RemoveBridgeMemberOpsError(t *testing.T) {
	m := NewManager()
	ops := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100, Members: []string{"eth1"}}, ops); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	ops.memberErr = errors.New("netlink boom")
	if _, err := m.RemoveBridgeMember("evi-100", "eth1", ops); err == nil {
		t.Error("a failing op did not fail the removal")
	}
	if v, _ := m.Get("evi-100"); !slices.Contains(v.Bridge.Members, "eth1") {
		t.Error("a failing op changed the facet")
	}
}

// dropFacetOnAddOps removes the bridge facet while the member op runs, as a
// concurrent detach would.
type dropFacetOnAddOps struct {
	*fakeBridgeOps
	m   *Manager
	vrf string
}

func (o dropFacetOnAddOps) AddBridgeMember(string, string) error {
	o.m.RemoveBridge(o.vrf)
	return nil
}

// A member change whose facet disappeared during the op reports the loss
// rather than succeeding against nothing.
func TestManager_BridgeMemberLostFacet(t *testing.T) {
	m := NewManager()
	base := &fakeBridgeOps{ifindexes: map[string]uint32{"br100": 7}}
	if _, err := m.AttachBridge("evi-100", Bridge{Name: "br100", BdID: 100}, base); err != nil {
		t.Fatalf("AttachBridge: %v", err)
	}
	if _, err := m.AddBridgeMember("evi-100", "veth1", dropFacetOnAddOps{base, m, "evi-100"}); err == nil {
		t.Error("a member change against a lost facet succeeded")
	}
	if _, ok := m.Get("evi-100"); !ok {
		t.Error("the identity went with the facet")
	}
}

// The policy is a plain stored value.
func TestManager_PolicyRoundTrip(t *testing.T) {
	m := NewManager()
	if got := m.Policy(); got != (Policy{}) {
		t.Errorf("NewManager policy = %+v, want zero", got)
	}
	want := Policy{DefaultDeny: true, DenyAction: DenyActionPass}
	m.SetPolicy(want)
	if got := m.Policy(); got != want {
		t.Errorf("Policy = %+v, want %+v", got, want)
	}
}

// Reconcile removes an AC gone with its interface even when the state save
// then fails, and reports the failure through the logger rather than as its
// own error: the data plane no longer has the AC.
func TestManager_ReconcileWarnsWhenTheRemovalIsNotSaved(t *testing.T) {
	store := &fakeStore{err: errors.New("disk full")}
	core, logs := observer.New(zap.WarnLevel)
	m := NewManager()
	m.SetStore(store)
	m.SetLogger(zap.New(core))
	ac := AC{"vb0", 0}
	if _, err := m.AddAC("tenant", ac); err != nil {
		t.Fatalf("AddAC: %v", err)
	}
	m.MarkRuntimeAC("tenant", ac, true)
	if err := m.Reconcile(goneResolver(nil), &fakeProg{}); err != nil {
		t.Fatalf("Reconcile reported the save failure: %v", err)
	}
	if v, _ := m.Get("tenant"); slices.Contains(v.ACs, ac) {
		t.Error("the AC went with its interface but is still held")
	}
	if n := len(logs.FilterMessageSnippet("VRF state not saved").All()); n != 1 {
		t.Errorf("warnings about the unsaved removal = %d, want 1", n)
	}
}

// policyErrorProg writes the AC map and fails the policy write.
type policyErrorProg struct {
	mapping map[bpf.IngressACKey]uint32
	err     error
}

func (p *policyErrorProg) SetIngressVrf(m map[bpf.IngressACKey]uint32) error {
	p.mapping = m
	return nil
}

func (p *policyErrorProg) SetIngressPolicy(bool, bool, uint8) error { return p.err }

func (p *policyErrorProg) SetIrbGateways(map[bpf.BdIrbGwKey]bpf.BdIrbGwVal) error { return nil }
func (p *policyErrorProg) SetIrbPolicy(bool) error                                { return nil }

// A failed policy write fails the reconcile after the AC map was written.
func TestManager_ReconcilePolicyWriteFailure(t *testing.T) {
	m := NewManager()
	if _, err := m.AddAC("a", AC{"eth1", 100}); err != nil {
		t.Fatalf("AddAC: %v", err)
	}
	p := &policyErrorProg{err: errors.New("map update failed")}
	if err := m.Reconcile(resolver(map[string]uint32{"eth1": 11}), p); err == nil {
		t.Fatal("a failed policy write is not reported")
	}
	if _, ok := p.mapping[bpf.IngressACKey{Ifindex: 11, VlanId: 100}]; !ok {
		t.Error("the AC map was not written before the policy write")
	}
}

// An AC whose mark changed after the snapshot (a later add decided it stays
// with its interface) is left alone by that reconcile.
func TestManager_ReconcileKeepsACKeptByALaterAdd(t *testing.T) {
	m := NewManager()
	ac := AC{"vb0", 0}
	if _, err := m.AddAC("tenant", ac); err != nil {
		t.Fatalf("AddAC: %v", err)
	}
	m.MarkRuntimeAC("tenant", ac, true)
	res := func(string) (uint32, error) {
		// The owner adds the AC again without the mark while the resolve runs.
		m.MarkRuntimeAC("tenant", ac, false)
		return 0, fmt.Errorf("%w: vb0", ErrInterfaceGone)
	}
	if err := m.Reconcile(res, &fakeProg{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	v, ok := m.Get("tenant")
	if !ok || !slices.Contains(v.ACs, ac) {
		t.Error("the AC went although the later add kept it")
	}
	if m.RemovesWithInterface("tenant", ac) {
		t.Error("the mark was not cleared")
	}
	if !m.IsRuntimeAC("tenant", ac) {
		t.Error("the runtime mark went with the skipped removal")
	}
}

// Without a held-open lister no table is held open; a lister that lists
// nothing reports the same.
func TestManager_TableHeldOpenWithoutALister(t *testing.T) {
	m := NewManager()
	if got := m.TableHeldOpen(600); got != "" {
		t.Errorf("TableHeldOpen(600) without a lister = %q", got)
	}
	m.SetTablesHeldOpen(func() map[uint32]string { return nil })
	if got := m.TableHeldOpen(600); got != "" {
		t.Errorf("TableHeldOpen(600) with an empty lister = %q", got)
	}
}

// Opening the tables turns every closedness report off, and closing them
// turns it back on.
func TestManager_TablesClosed(t *testing.T) {
	m := NewManager()
	if !m.TablesClosed() {
		t.Error("a new manager reports open tables, want closed")
	}
	m.SetTablesClosed(false)
	if m.TablesClosed() {
		t.Error("SetTablesClosed(false) left the tables closed")
	}
	m.SetTablesClosed(true)
	if !m.TablesClosed() {
		t.Error("SetTablesClosed(true) left the tables open")
	}
}

// A create does not close a table while the managed tables are open.
func TestManager_TableClosedAfterCreateWithOpenTables(t *testing.T) {
	m := NewManager()
	if _, err := m.SetDevice("vrf-x", Device{TableID: 600}); err != nil {
		t.Fatal(err)
	}
	if !m.TableClosedAfterCreate(600, true) {
		t.Fatal("table 600 is open before the tables are opened")
	}
	m.SetTablesClosed(false)
	if m.TableClosedAfterCreate(600, false) {
		t.Error("a create reports a closed table while the tables are open")
	}
}

// A port with no master, a master the snapshot does not have, a master that
// is not a VRF device, or a port missing from the snapshot names no VRF; a
// VRF device with no table is named but its table is not closed.
func TestManager_ClosedVRFOfPortNoMaster(t *testing.T) {
	m := NewManager()
	links := Links{
		1: {Name: "eth1"},
		2: {Name: "eth2", Master: 9}, // master missing from the snapshot
		3: {Name: "eth3", Master: 4}, // master is a bridge
		4: {Name: "br0"},
		5: {Name: "eth5", Master: 6}, // VRF device with no table
		6: {Name: "vrf-raw", IsVrf: true},
	}
	for _, idx := range []uint32{1, 2, 3, 99} {
		if name, ok := m.ClosedVRFOfPort(links, idx); ok || name != "" {
			t.Errorf("ClosedVRFOfPort(%d) = %q, %v; want no VRF", idx, name, ok)
		}
	}
	if name, ok := m.ClosedVRFOfPort(links, 5); ok || name != "vrf-raw" {
		t.Errorf("ClosedVRFOfPort(eth5) = %q, %v; want vrf-raw with an open table", name, ok)
	}
}

// One warning per L2 circuit on a closed VRF's port, naming the VRF and the
// port; a port in an opted-out VRF or in none is not reported.
func TestWarnL2CircuitsOnClosedVRFs(t *testing.T) {
	m, links := membersFixture(t)
	core, logs := observer.New(zap.WarnLevel)
	m.WarnL2CircuitsOnClosedVRFs(links, []uint32{2, 9, 11, 2}, zap.New(core))
	got := logs.FilterMessageSnippet("L2 headend circuit on a port of a VRF").All()
	if len(got) != 1 || got[0].ContextMap()["vrf"] != "vrf-a" || got[0].ContextMap()["interface"] != "eth2" {
		t.Errorf("warnings = %v, want only eth2 in vrf-a", logs.All())
	}
}

// The saved snapshot orders VRFs by name and each VRF's runtime ACs by
// {interface, VLAN}, whatever order they were created and added in, so equal
// states encode the same way.
func TestSave_SnapshotOrdersVRFsAndACs(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	for _, name := range []string{"c", "a", "d", "b"} {
		mustEnsure(t, m, name)
	}
	created := map[string]uint32{}
	for _, name := range []string{"c", "a", "d", "b"} {
		id, _ := m.IDForName(name)
		created[name] = id
	}
	for _, ac := range []AC{{"eth1", 200}, {"eth0", 5}, {"eth1", 100}} {
		if _, err := m.AddAC("c", ac); err != nil {
			t.Fatalf("AddAC: %v", err)
		}
		m.MarkRuntimeAC("c", ac, ac.VLAN != 100)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	st := store.last(t)
	var names []string
	for _, p := range st.VRFs {
		names = append(names, p.Name)
		if p.ID != created[p.Name] {
			t.Errorf("%s saved with id %d, want %d", p.Name, p.ID, created[p.Name])
		}
		if p.Name != "c" && len(p.RuntimeACs) != 0 {
			t.Errorf("%s saved runtime ACs %v, want none", p.Name, p.RuntimeACs)
		}
	}
	if want := []string{"a", "b", "c", "d"}; !slices.Equal(names, want) {
		t.Errorf("saved VRF order = %v, want %v", names, want)
	}
	for _, p := range st.VRFs {
		if p.Name != "c" {
			continue
		}
		if want := []AC{{"eth0", 5}, {"eth1", 100}, {"eth1", 200}}; !slices.Equal(p.RuntimeACs, want) {
			t.Errorf("saved runtime ACs = %v, want %v", p.RuntimeACs, want)
		}
		if want := []AC{{"eth0", 5}, {"eth1", 200}}; !slices.Equal(p.RemoveWithInterface, want) {
			t.Errorf("saved remove-with-interface ACs = %v, want %v", p.RemoveWithInterface, want)
		}
	}
}

// FinishRestore records which VRFs the config created, a change only the
// outcome of the next save shows: the state is dirty again after it, and
// clean once saved.
func TestSave_FinishRestoreMarksTheStateDirty(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	mustEnsure(t, m, "cfg")
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if len(store.saved) != 1 {
		t.Fatalf("saves = %d, want 1", len(store.saved))
	}
	if dropped := m.FinishRestore([]string{"cfg"}, nil); len(dropped) != 0 {
		t.Fatalf("FinishRestore dropped %v", dropped)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save after FinishRestore: %v", err)
	}
	if len(store.saved) != 2 {
		t.Fatalf("saves after FinishRestore = %d, want 2 (the new config origin must reach the file)", len(store.saved))
	}
	if st := store.last(t); len(st.VRFs) != 1 || !st.VRFs[0].Config {
		t.Errorf("saved after FinishRestore = %+v, want cfg with Config", st)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if len(store.saved) != 2 {
		t.Errorf("a save without a change wrote again (saves = %d)", len(store.saved))
	}
}

// ReleaseRuntimeAC takes an AC away from the saved state, so the state is
// dirty afterward and the next save drops it from the file.
func TestSave_ReleaseRuntimeACMarksTheStateDirty(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	ac := AC{"veth1", 0}
	if _, err := m.AddAC("tenant", ac); err != nil {
		t.Fatalf("AddAC: %v", err)
	}
	m.MarkRuntimeAC("tenant", ac, false)
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if len(store.saved) != 1 {
		t.Fatalf("saves = %d, want 1", len(store.saved))
	}
	if owner, ok := m.ReleaseRuntimeAC(ac); !ok || owner != "tenant" {
		t.Fatalf("ReleaseRuntimeAC = %q, %v", owner, ok)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save after ReleaseRuntimeAC: %v", err)
	}
	if len(store.saved) != 2 {
		t.Fatalf("saves after ReleaseRuntimeAC = %d, want 2 (the released AC must leave the file)", len(store.saved))
	}
	if st := store.last(t); len(st.VRFs) != 1 || len(st.VRFs[0].RuntimeACs) != 0 {
		t.Errorf("saved after ReleaseRuntimeAC = %+v, want tenant with no runtime ACs", st.VRFs)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if len(store.saved) != 2 {
		t.Errorf("a save without a change wrote again (saves = %d)", len(store.saved))
	}
}

// Every attached bridge's name and bd_id is taken: an attach that reuses one
// is refused although the map also holds VRFs with no bridge. The attempt is
// repeated so the result cannot depend on the map's iteration order.
func TestManager_BridgeConflictForEveryAttachedPair(t *testing.T) {
	m := NewManager()
	plain := []string{"plain-1", "plain-2", "plain-3", "plain-4", "plain-5"}
	for _, name := range plain {
		mustEnsure(t, m, name)
	}
	bridges := []Bridge{
		{Name: "br-a", BdID: 100},
		{Name: "br-b", BdID: 200},
		{Name: "br-c", BdID: 300},
	}
	for i, b := range bridges {
		if _, err := m.SetBridge(fmt.Sprintf("evi-%d", i), b); err != nil {
			t.Fatalf("SetBridge(evi-%d): %v", i, err)
		}
	}
	for round := 0; round < 20; round++ {
		for i, b := range bridges {
			if _, err := m.SetBridge(fmt.Sprintf("cand-name-%d", i), Bridge{Name: b.Name, BdID: uint16(1000 + i)}); err == nil {
				t.Fatalf("round %d: bridge name %q was attached a second time", round, b.Name)
			}
			if _, err := m.SetBridge(fmt.Sprintf("cand-bd-%d", i), Bridge{Name: fmt.Sprintf("cand-br-%d", i), BdID: b.BdID}); err == nil {
				t.Fatalf("round %d: bd_id %d was attached a second time", round, b.BdID)
			}
		}
	}
	if got, want := len(m.List()), len(plain)+len(bridges); got != want {
		t.Errorf("List has %d VRFs, want %d: a refused attach created one", got, want)
	}
	// Re-attaching a facet with its own name and bd stays legal.
	for i, b := range bridges {
		if _, err := m.SetBridge(fmt.Sprintf("evi-%d", i), b); err != nil {
			t.Errorf("re-attach of evi-%d: %v", i, err)
		}
	}
}

// Removing one AC clears only that AC's remove-with-interface mark; the
// other marked ACs keep theirs, and an AC added again starts unmarked.
func TestManager_RemoveACClearsOnlyItsOwnMark(t *testing.T) {
	m := NewManager()
	gone, kept := AC{"vb0", 0}, AC{"vb1", 0}
	for _, ac := range []AC{gone, kept} {
		if _, err := m.AddAC("tenant", ac); err != nil {
			t.Fatalf("AddAC: %v", err)
		}
		m.MarkRuntimeAC("tenant", ac, true)
	}
	if removed := m.RemoveAC("tenant", gone); !removed {
		t.Fatal("RemoveAC removed nothing")
	}
	if m.RemovesWithInterface("tenant", gone) {
		t.Error("the removed AC kept its remove-with-interface mark")
	}
	if !m.RemovesWithInterface("tenant", kept) {
		t.Error("removing one AC cleared another AC's mark")
	}
	if v, _ := m.Get("tenant"); !slices.Equal(v.ACs, []AC{kept}) || !slices.Equal(v.RemoveWithInterface, []AC{kept}) {
		t.Errorf("after the removal ACs = %v, with interface %v; want only %v", v.ACs, v.RemoveWithInterface, kept)
	}
	if added, err := m.AddAC("tenant", gone); err != nil || !added {
		t.Fatalf("AddAC again = %v, %v", added, err)
	}
	if m.RemovesWithInterface("tenant", gone) {
		t.Error("an AC added again inherited the old mark")
	}
}
