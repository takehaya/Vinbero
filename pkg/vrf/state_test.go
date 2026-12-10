package vrf

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type fakeStore struct {
	saved []State
	err   error
}

func (f *fakeStore) SaveVRFState(s State) error {
	if f.err != nil {
		return f.err
	}
	f.saved = append(f.saved, s)
	return nil
}

// StageVRFState and Synced make the fake a vrf.StateStore whose writes are
// done (or fail) when they are recorded.
func (f *fakeStore) StageVRFState(s State) func() error {
	err := f.SaveVRFState(s)
	return func() error { return err }
}

func (f *fakeStore) Synced() func() error { return func() error { return nil } }

func (f *fakeStore) last(t *testing.T) State {
	t.Helper()
	if len(f.saved) == 0 {
		t.Fatal("nothing saved")
	}
	return f.saved[len(f.saved)-1]
}

// restart runs what a daemon restart does to the manager: a fresh one, loaded
// from what the old one saved.
func restart(t *testing.T, s State) *Manager {
	t.Helper()
	m := NewManager()
	if err := m.Restore(s); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	return m
}

func addRuntimeAC(t *testing.T, m *Manager, name string, ac AC) {
	t.Helper()
	if _, err := m.AddAC(name, ac); err != nil {
		t.Fatalf("AddAC: %v", err)
	}
	m.MarkRuntimeAC(name, ac, false)
}

// Ids survive a restart whatever order the next run touches the VRFs in, and
// an id retired by a delete stays retired across the restart.
func TestState_IDsAreStableAndMonotonicAcrossRestart(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	a := mustEnsure(t, m, "a")
	b := mustEnsure(t, m, "b")
	c := mustEnsure(t, m, "c")
	m.Delete("c")
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	m2 := restart(t, store.last(t))
	// The other order, which would swap the ids if they were allocated anew.
	if got := mustEnsure(t, m2, "b"); got.ID != b.ID {
		t.Errorf("b after restart = %d, want %d", got.ID, b.ID)
	}
	if got := mustEnsure(t, m2, "a"); got.ID != a.ID {
		t.Errorf("a after restart = %d, want %d", got.ID, a.ID)
	}
	if d := mustEnsure(t, m2, "d"); d.ID <= c.ID {
		t.Errorf("new VRF after restart got %d, want above the retired %d", d.ID, c.ID)
	}
}

// A runtime AC comes back and is still treated as one: vanished means skipped.
func TestState_RuntimeACsSurviveRestart(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	addRuntimeAC(t, m, "tenant", AC{"veth1", 0})
	addRuntimeAC(t, m, "tenant", AC{"veth2", 100})
	if _, err := m.AddAC("tenant", AC{"eth1", 0}); err != nil { // config-declared
		t.Fatalf("AddAC: %v", err)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	st := store.last(t)
	want := []AC{{"veth1", 0}, {"veth2", 100}}
	if len(st.VRFs) != 1 || !reflect.DeepEqual(st.VRFs[0].RuntimeACs, want) {
		t.Fatalf("saved = %+v, want only the runtime ACs %v", st, want)
	}

	m2 := restart(t, st)
	v, ok := m2.Get("tenant")
	if !ok || !reflect.DeepEqual(v.ACs, want) {
		t.Fatalf("restored = %+v, want ACs %v", v, want)
	}
	if !m2.IsRuntimeAC("tenant", AC{"veth1", 0}) {
		t.Error("restored AC is not marked runtime")
	}
	fp := &fakeProg{}
	res := func(n string) (uint32, error) {
		if n == "veth2" {
			return 22, nil
		}
		return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n)
	}
	if err := m2.Reconcile(res, fp); err != nil {
		t.Fatalf("Reconcile with a vanished restored AC: %v", err)
	}
	if got := fp.mapping[bpf.IngressACKey{Ifindex: 22, VlanId: 100}]; got != v.ID || len(fp.mapping) != 1 {
		t.Errorf("mapping = %v, want only veth2 -> %d", fp.mapping, v.ID)
	}
	if !fp.enabled {
		t.Error("front door not enabled by restored ACs")
	}
	// It stays recorded until its owner removes it.
	if got, _ := m2.Get("tenant"); len(got.ACs) != 2 {
		t.Errorf("vanished AC dropped: %+v", got.ACs)
	}
}

// A config-declared AC whose interface does not resolve stays fatal, also when
// the state file had recorded it as a runtime AC.
func TestState_ConfigTakesOverRuntimeAC(t *testing.T) {
	ac := AC{"veth1", 0}
	m := restart(t, State{NextID: 3, VRFs: []PersistedVRF{
		{Name: "old", ID: 1, RuntimeACs: []AC{ac}},
		{Name: "new", ID: 2},
	}})
	owner, released := m.ReleaseRuntimeAC(ac)
	if !released || owner != "old" {
		t.Fatalf("ReleaseRuntimeAC = %q, %v", owner, released)
	}
	if _, err := m.AddAC("new", ac); err != nil {
		t.Fatalf("AddAC after the release: %v", err)
	}
	if m.IsRuntimeAC("new", ac) {
		t.Error("taken-over AC is still runtime")
	}
	gone := func(n string) (uint32, error) { return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n) }
	if err := m.Reconcile(gone, &fakeProg{}); err == nil {
		t.Error("unresolved config-declared AC did not fail Reconcile")
	}
	if _, released := m.ReleaseRuntimeAC(AC{"other", 0}); released {
		t.Error("released an AC nobody holds")
	}
}

// A runtime record can name a VRF the manager no longer has: MarkRuntimeAC
// records the AC before it looks the VRF up, and Delete drops only the records
// of the ACs the VRF holds. Releasing such a record drops it without touching
// any VRF and reports no owner, because no VRF holds the AC; the other VRFs'
// ACs and records stay as they were.
func TestState_ReleaseRuntimeACWhoseVRFIsGone(t *testing.T) {
	pod := AC{"vb0", 0}
	other := AC{"vb1", 0}
	for name, tc := range map[string]struct {
		setup        func(m *Manager)
		wantOwner    string
		wantReleased bool
	}{
		"record names a VRF that is gone": {
			setup: func(m *Manager) {
				addRuntimeAC(t, m, "tenant", other)
				m.MarkRuntimeAC("ghost", pod, true)
			},
			wantOwner:    "",
			wantReleased: false,
		},
		"record names a live VRF holding the AC": {
			setup: func(m *Manager) {
				addRuntimeAC(t, m, "tenant", other)
				addRuntimeAC(t, m, "tenant", pod)
				m.MarkRuntimeAC("tenant", pod, true)
			},
			wantOwner:    "tenant",
			wantReleased: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := NewManager()
			tc.setup(m)
			owner, released := m.ReleaseRuntimeAC(pod)
			if owner != tc.wantOwner || released != tc.wantReleased {
				t.Fatalf("ReleaseRuntimeAC = %q, %v; want %q, %v", owner, released, tc.wantOwner, tc.wantReleased)
			}
			if m.IsRuntimeAC("ghost", pod) || m.IsRuntimeAC("tenant", pod) {
				t.Error("the released AC kept its runtime record")
			}
			if m.RemovesWithInterface("ghost", pod) || m.RemovesWithInterface("tenant", pod) {
				t.Error("the released AC kept its remove-with-interface record")
			}
			// The release must not touch another AC of the same VRF.
			v, ok := m.Get("tenant")
			if !ok || !reflect.DeepEqual(v.ACs, []AC{other}) {
				t.Errorf("tenant ACs = %v (exists %v), want %v", v.ACs, ok, []AC{other})
			}
			if !m.IsRuntimeAC("tenant", other) {
				t.Error("the release dropped another AC's runtime record")
			}
			// The record is gone, so a second release does not meet it again.
			if _, released := m.ReleaseRuntimeAC(pod); released {
				t.Error("a second release reported the AC again")
			}
		})
	}
}

func TestState_RestoreRefusesContradictions(t *testing.T) {
	for name, tc := range map[string]struct {
		st   State
		want string
	}{
		"no name":        {State{VRFs: []PersistedVRF{{ID: 1}}}, "without a name"},
		"tenant with 0":  {State{VRFs: []PersistedVRF{{Name: "a"}}}, "belongs to"},
		"global with 1":  {State{VRFs: []PersistedVRF{{Name: GlobalVRFName, ID: 1}}}, "belongs to"},
		"duplicate name": {State{VRFs: []PersistedVRF{{Name: "a", ID: 1}, {Name: "a", ID: 2}}}, "twice"},
		"duplicate id":   {State{VRFs: []PersistedVRF{{Name: "a", ID: 1}, {Name: "b", ID: 1}}}, "also held"},
		"shared ac": {State{VRFs: []PersistedVRF{
			{Name: "a", ID: 1, RuntimeACs: []AC{{"v", 0}}},
			{Name: "b", ID: 2, RuntimeACs: []AC{{"v", 0}}},
		}}, "also held"},
		"bad vlan": {State{VRFs: []PersistedVRF{{Name: "a", ID: 1, RuntimeACs: []AC{{"v", 4096}}}}}, "invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			m := NewManager()
			err := m.Restore(tc.st)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Restore = %v, want an error about %q", err, tc.want)
			}
			if len(m.List()) != 0 {
				t.Errorf("partial restore left %+v", m.List())
			}
		})
	}
	m := NewManager()
	mustEnsure(t, m, "a")
	if err := m.Restore(State{}); err == nil {
		t.Error("Restore on a used manager succeeded")
	}
}

// A saved id at or above the watermark would be handed out again, so the
// state is refused; that covers an id with no successor (MaxUint32) too.
func TestState_RestoreRefusesAnIDAtOrAboveTheWatermark(t *testing.T) {
	for name, st := range map[string]State{
		"watermark below an id": {NextID: 2, VRFs: []PersistedVRF{{Name: "a", ID: 7}}},
		"watermark at an id":    {NextID: 7, VRFs: []PersistedVRF{{Name: "a", ID: 7}}},
		"no watermark":          {VRFs: []PersistedVRF{{Name: "a", ID: 1}}},
		"last uint32":           {NextID: 2, VRFs: []PersistedVRF{{Name: "a", ID: 1}, {Name: "b", ID: math.MaxUint32}}},
	} {
		t.Run(name, func(t *testing.T) {
			m := NewManager()
			if err := m.Restore(st); err == nil || !strings.Contains(err.Error(), "next_vrf_id") {
				t.Fatalf("Restore = %v, want a next_vrf_id error", err)
			}
			if len(m.List()) != 0 {
				t.Errorf("partial restore left %+v", m.List())
			}
		})
	}
	m := restart(t, State{NextID: 8, VRFs: []PersistedVRF{{Name: "a", ID: 7}}})
	if id := mustEnsure(t, m, "b").ID; id != 8 {
		t.Errorf("next id = %d, want 8", id)
	}
	// A file from before ids were recorded starts the allocator at 1.
	if id := mustEnsure(t, restart(t, State{}), "b").ID; id != 1 {
		t.Errorf("next id on an empty state = %d, want 1", id)
	}
}

// A VRF the boot-time load created comes back only while the config declares
// it or something still holds it. One created over the API stays until it is
// deleted. A dropped VRF's id is not handed out again.
func TestState_FinishRestoreDropsConfigVRFsNothingHolds(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	mustEnsure(t, m, "cfg-kept")
	mustEnsure(t, m, "cfg-gone")
	addRuntimeAC(t, m, "cfg-with-ac", AC{"veth1", 0})
	if _, err := m.SetBridge("legacy-br", Bridge{Name: "legacy-br", BdID: 10}); err != nil {
		t.Fatal(err)
	}
	if dropped := m.FinishRestore([]string{"cfg-kept", "cfg-gone", "cfg-with-ac"}, nil); len(dropped) != 0 {
		t.Fatalf("first boot dropped %v", dropped)
	}
	api := mustEnsure(t, m, "api") // after the boot-time load
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	st := store.last(t)
	for _, p := range st.VRFs {
		if p.Config != (p.Name != "api") {
			t.Errorf("%s saved with Config=%v", p.Name, p.Config)
		}
	}

	// Next boot: the config dropped every entry, and the bridge record moved
	// to its real VRF.
	m2 := restart(t, st)
	if _, err := m2.SetBridge("tenant", Bridge{Name: "legacy-br", BdID: 10}); err != nil {
		t.Fatal(err)
	}
	dropped := m2.FinishRestore(nil, nil)
	if want := []string{"cfg-gone", "cfg-kept", "legacy-br"}; !reflect.DeepEqual(dropped, want) {
		t.Errorf("dropped = %v, want %v", dropped, want)
	}
	for _, name := range []string{"cfg-with-ac", "api", "tenant"} {
		if _, ok := m2.Get(name); !ok {
			t.Errorf("%s not kept", name)
		}
	}
	if id := mustEnsure(t, m2, "new").ID; id <= api.ID {
		t.Errorf("new VRF got %d, want above every earlier id (last %d)", id, api.ID)
	}
	if !m2.RestoreDone() {
		t.Error("RestoreDone after FinishRestore = false")
	}
}

// A config VRF the config dropped stays while a saved binding still names it,
// and is not turned into one the next boot can drop.
func TestState_FinishRestoreKeepsHeldVRFs(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	mustEnsure(t, m, "cfg-bound")
	mustEnsure(t, m, "cfg-gone")
	m.FinishRestore([]string{"cfg-bound", "cfg-gone"}, nil)
	api := mustEnsure(t, m, "api-bound")
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	m2 := restart(t, store.last(t))
	dropped := m2.FinishRestore(nil, []string{"cfg-bound", "api-bound"})
	if want := []string{"cfg-gone"}; !reflect.DeepEqual(dropped, want) {
		t.Errorf("dropped = %v, want %v", dropped, want)
	}
	if v, ok := m2.Get("api-bound"); !ok || v.ID != api.ID {
		t.Errorf("api-bound = %+v, %v; want id %d", v, ok, api.ID)
	}
	m2.SetStore(store)
	if err := m2.Save(); err != nil {
		t.Fatal(err)
	}
	for _, p := range store.last(t).VRFs {
		if want := p.Name == "cfg-bound"; p.Config != want {
			t.Errorf("%s saved with Config=%v, want %v", p.Name, p.Config, want)
		}
	}
}

// A delete whose save failed is reported as unsaved until a save succeeds.
func TestState_UnsavedDeleteUntilTheNextSave(t *testing.T) {
	store := &fakeStore{err: errors.New("disk full")}
	m := NewManager()
	m.SetStore(store)
	mustEnsure(t, m, "a")
	m.Delete("a")
	if err := m.Save(); err == nil {
		t.Fatal("Save hid the store's error")
	}
	if !m.UnsavedDelete("a") || m.UnsavedDelete("b") {
		t.Fatalf("UnsavedDelete(a)=%v (b)=%v", m.UnsavedDelete("a"), m.UnsavedDelete("b"))
	}
	store.err = nil
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if m.UnsavedDelete("a") {
		t.Error("still unsaved after a successful save")
	}
	if len(store.last(t).VRFs) != 0 {
		t.Errorf("saved %+v, want the VRF gone", store.last(t))
	}
	// Recreating the name ends the pending delete as well.
	m.Delete("b")
	mustEnsure(t, m, "b")
	if m.UnsavedDelete("b") {
		t.Error("recreated VRF still counts as deleted")
	}
}

// A restored AC whose interface is gone is warned about once, not on every
// reconcile, and again when it disappears a second time.
func TestState_GoneRuntimeACWarnsOnce(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	m := restart(t, State{NextID: 2, VRFs: []PersistedVRF{{Name: "a", ID: 1, RuntimeACs: []AC{{"veth1", 0}}}}})
	m.SetLogger(zap.New(core))
	present := false
	res := func(n string) (uint32, error) {
		if present {
			return 5, nil
		}
		return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n)
	}
	for range 3 {
		if err := m.Reconcile(res, &fakeProg{}); err != nil {
			t.Fatal(err)
		}
	}
	if n := logs.Len(); n != 1 {
		t.Fatalf("warnings after three reconciles = %d, want 1", n)
	}
	present = true
	if err := m.Reconcile(res, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	present = false
	if err := m.Reconcile(res, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	if n := logs.Len(); n != 2 {
		t.Errorf("warnings after the interface came and went = %d, want 2", n)
	}
}

func TestSave_OnlyWhenChangedAndRetriesAfterFailure(t *testing.T) {
	store := &fakeStore{err: errors.New("disk full")}
	m := NewManager()
	if err := m.Save(); err != nil {
		t.Fatalf("Save without a store: %v", err)
	}
	m.SetStore(store)
	mustEnsure(t, m, "a")
	if err := m.Save(); err == nil {
		t.Fatal("Save hid the store's error")
	}
	store.err = nil
	if err := m.Save(); err != nil {
		t.Fatalf("Save after the disk recovered: %v", err)
	}
	if len(store.saved) != 1 {
		t.Fatalf("saves = %d, want 1 retry", len(store.saved))
	}
	mustEnsure(t, m, "a") // already exists: nothing new to write
	if err := m.Save(); err != nil || len(store.saved) != 1 {
		t.Errorf("unchanged Save wrote again: %v, %d", err, len(store.saved))
	}
	// A restored manager has nothing to write until something changes.
	m2 := restart(t, store.last(t))
	m2.SetStore(store)
	if err := m2.Save(); err != nil || len(store.saved) != 1 {
		t.Errorf("Save right after Restore wrote: %v, %d", err, len(store.saved))
	}
}

// The allocator stops at MaxNextID instead of wrapping onto the global id 0,
// the state it leaves loads again, and a watermark above it is refused.
func TestState_IDSpaceExhaustion(t *testing.T) {
	store := &fakeStore{}
	m := restart(t, State{NextID: MaxNextID - 1, VRFs: []PersistedVRF{{Name: "a", ID: 1}}})
	m.SetStore(store)
	if last := mustEnsure(t, m, "last"); last.ID != MaxNextID-1 {
		t.Fatalf("last id = %d, want %d", last.ID, MaxNextID-1)
	}
	if _, err := m.Ensure("over"); !errors.Is(err, ErrIDsExhausted) {
		t.Fatalf("Ensure past the end = %v, want ErrIDsExhausted", err)
	}
	if _, err := m.AddAC("over", AC{"veth1", 0}); !errors.Is(err, ErrIDsExhausted) {
		t.Errorf("AddAC past the end = %v", err)
	}
	ops := &fakeDeviceOps{ifindexes: map[string]uint32{"over": 9}}
	if _, err := m.CreateDevice("over", Device{TableID: 100}, ops); !errors.Is(err, ErrIDsExhausted) {
		t.Errorf("CreateDevice past the end = %v", err)
	}
	if len(ops.created) != 0 {
		t.Errorf("a device was created for a VRF that cannot get an id: %v", ops.created)
	}
	if _, ok := m.Get("over"); ok {
		t.Error("a VRF without an id exists")
	}
	if g := mustEnsure(t, m, GlobalVRFName); g.ID != GlobalVRFID {
		t.Errorf("global = %d", g.ID)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if st := store.last(t); st.NextID != MaxNextID {
		t.Fatalf("saved watermark = %d, want %d", st.NextID, MaxNextID)
	}
	restart(t, store.last(t))

	err := NewManager().Restore(State{NextID: math.MaxUint32, VRFs: []PersistedVRF{{Name: "a", ID: 1}}})
	if err == nil || !strings.Contains(err.Error(), "next_vrf_id") {
		t.Errorf("Restore with watermark MaxUint32 = %v, want refused", err)
	}
}

// goneResolver resolves the names given and reports every other interface
// gone, as vrf.ResolveByName does.
func goneResolver(names map[string]uint32) func(string) (uint32, error) {
	return func(n string) (uint32, error) {
		if idx, ok := names[n]; ok {
			return idx, nil
		}
		return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n)
	}
}

// An AC that goes with its interface is removed, and the removal saved, by
// the first Reconcile that finds the interface gone: the one of a restart
// for a pod deleted while the daemon was down, or the next AC change while it
// runs. The other runtime ACs stay, skipped.
func TestState_ACRemovedWithItsInterface(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	pod := AC{"vb0", 0}
	addRuntimeAC(t, m, "tenant", pod)
	m.MarkRuntimeAC("tenant", pod, true)
	addRuntimeAC(t, m, "tenant", AC{"tap0", 0})
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	st := store.last(t)
	if !reflect.DeepEqual(st.VRFs[0].RemoveWithInterface, []AC{pod}) {
		t.Fatalf("saved remove_with_interface = %v, want [%v]", st.VRFs[0].RemoveWithInterface, pod)
	}

	m2 := restart(t, st)
	m2.SetStore(store)
	if !m2.RemovesWithInterface("tenant", pod) {
		t.Fatal("restored AC lost its remove-with-interface mark")
	}
	fp := &fakeProg{}
	if err := m2.Reconcile(goneResolver(map[string]uint32{"tap0": 7}), fp); err != nil {
		t.Fatalf("Reconcile with the pod veth gone: %v", err)
	}
	v, _ := m2.Get("tenant")
	if !reflect.DeepEqual(v.ACs, []AC{{"tap0", 0}}) || len(v.RemoveWithInterface) != 0 {
		t.Errorf("after Reconcile ACs = %v (with interface %v), want only tap0", v.ACs, v.RemoveWithInterface)
	}
	if m2.IsRuntimeAC("tenant", pod) {
		t.Error("the removed AC kept its runtime mark")
	}
	if len(fp.mapping) != 1 || fp.mapping[bpf.IngressACKey{Ifindex: 7}] != v.ID {
		t.Errorf("mapping = %v, want only tap0", fp.mapping)
	}
	saved := store.last(t).VRFs[0]
	if !reflect.DeepEqual(saved.RuntimeACs, []AC{{"tap0", 0}}) || len(saved.RemoveWithInterface) != 0 {
		t.Errorf("saved after the removal = %+v, want only tap0", saved)
	}

	// tap0 is gone too, but it does not go with its interface.
	if err := m2.Reconcile(goneResolver(nil), &fakeProg{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if v, _ := m2.Get("tenant"); !reflect.DeepEqual(v.ACs, []AC{{"tap0", 0}}) {
		t.Errorf("ACs = %v, want tap0 kept", v.ACs)
	}
}

// The AC goes only once the data plane no longer has it: a failed map write
// keeps it, in memory and in the state file, for the next Reconcile. The
// front door goes off with the last AC.
func TestState_ACWithInterfaceKeptOnMapWriteFailure(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	pod := AC{"vb0", 0}
	addRuntimeAC(t, m, "tenant", pod)
	m.MarkRuntimeAC("tenant", pod, true)
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	saves := len(store.saved)
	fp := &fakeProg{err: errors.New("map update failed")}
	if err := m.Reconcile(goneResolver(nil), fp); err == nil {
		t.Fatal("Reconcile hid the map write failure")
	}
	if !m.RemovesWithInterface("tenant", pod) || len(store.saved) != saves {
		t.Fatal("the AC went although the data plane still has it")
	}
	fp.err = nil
	fp.enabled = true
	if err := m.Reconcile(goneResolver(nil), fp); err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Get("tenant"); len(v.ACs) != 0 || fp.enabled {
		t.Errorf("after the write ACs = %v, front door enabled %v; want none and off", v.ACs, fp.enabled)
	}
}

// The AC goes only when the interface is reported gone: a lookup that fails
// otherwise says nothing about it, and Reconcile fails as before.
func TestState_ACWithInterfaceKeptOnLookupFailure(t *testing.T) {
	m := NewManager()
	pod := AC{"vb0", 0}
	addRuntimeAC(t, m, "tenant", pod)
	m.MarkRuntimeAC("tenant", pod, true)
	if err := m.Reconcile(func(string) (uint32, error) { return 0, errors.New("ENOBUFS") }, &fakeProg{}); err == nil {
		t.Fatal("a lookup failure must stay fatal")
	}
	if !m.RemovesWithInterface("tenant", pod) {
		t.Error("the AC went on a lookup failure")
	}
}

// The mark follows the last add, and goes with the AC: a removal, a release
// to the config, and a new add without it all clear it.
func TestState_RemoveWithInterfaceMarkFollowsTheAC(t *testing.T) {
	m := NewManager()
	pod := AC{"vb0", 0}
	addRuntimeAC(t, m, "tenant", pod)
	m.MarkRuntimeAC("tenant", pod, true)
	m.MarkRuntimeAC("tenant", pod, false)
	if m.RemovesWithInterface("tenant", pod) {
		t.Error("an add without the mark kept it")
	}
	m.MarkRuntimeAC("tenant", pod, true)
	m.RemoveAC("tenant", pod)
	addRuntimeAC(t, m, "tenant", pod)
	if m.RemovesWithInterface("tenant", pod) {
		t.Error("RemoveAC kept the mark for the next add")
	}
	m.MarkRuntimeAC("tenant", pod, true)
	if _, ok := m.ReleaseRuntimeAC(pod); !ok {
		t.Fatal("ReleaseRuntimeAC did not find the AC")
	}
	if m.RemovesWithInterface("tenant", pod) {
		t.Error("an AC the config took over kept the mark")
	}
	// A mark for an AC the VRF does not hold is not recorded.
	m.MarkRuntimeAC("tenant", AC{"vb9", 0}, true)
	if m.RemovesWithInterface("tenant", AC{"vb9", 0}) {
		t.Error("marked an AC the VRF does not hold")
	}
}

func TestState_RestoreRefusesMarkOutsideRuntimeACs(t *testing.T) {
	m := NewManager()
	err := m.Restore(State{NextID: 2, VRFs: []PersistedVRF{{
		Name: "a", ID: 1, RuntimeACs: []AC{{"vb0", 0}}, RemoveWithInterface: []AC{{"vb1", 0}},
	}}})
	if err == nil || !strings.Contains(err.Error(), "not one of its runtime ACs") {
		t.Errorf("Restore = %v, want the mark outside the runtime ACs refused", err)
	}
}

// A save clears only the deletes its state held: a VRF recreated and deleted
// again while the write of the first delete was on its way stays unsaved, and
// a save that changes nothing clears the deletes the state on disk holds.
func TestState_UnsavedDeleteClearedOnlyByASaveThatHeldIt(t *testing.T) {
	store := &fakeStore{}
	m := NewManager()
	m.SetStore(store)
	mustEnsure(t, m, "a")
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	m.Delete("a")
	first := m.SaveLater() // recorded, its wait not yet done
	mustEnsure(t, m, "a")
	m.Delete("a")
	if err := first(); err != nil {
		t.Fatal(err)
	}
	if !m.UnsavedDelete("a") {
		t.Error("the second delete counts as saved, but no state that holds it was recorded")
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if m.UnsavedDelete("a") {
		t.Error("still unsaved after a save that held it")
	}
}

// Saved holds for an id once a state holding it is on disk: never without a
// store, not after a failed write, and for the ids a restored state held.
func TestSavedIsWhatIsOnDisk(t *testing.T) {
	m := NewManager()
	a, err := m.Ensure("a")
	if err != nil {
		t.Fatal(err)
	}
	if !m.Saved(GlobalVRFID) || m.Saved(a.ID) {
		t.Fatalf("without a store: Saved(global) %v, Saved(%d) %v", m.Saved(GlobalVRFID), a.ID, m.Saved(a.ID))
	}
	st := &fakeStore{err: errors.New("disk full")}
	m.SetStore(st)
	if err := m.Save(); err == nil || m.Saved(a.ID) {
		t.Fatalf("failed write: err %v, Saved(%d) %v", err, a.ID, m.Saved(a.ID))
	}
	st.err = nil
	if err := m.Save(); err != nil || !m.Saved(a.ID) {
		t.Fatalf("write: err %v, Saved(%d) %v", err, a.ID, m.Saved(a.ID))
	}
	b, err := m.Ensure("b")
	if err != nil {
		t.Fatal(err)
	}
	if m.Saved(b.ID) || !m.Saved(a.ID) {
		t.Errorf("after a new VRF: Saved(%d) %v, Saved(%d) %v", b.ID, m.Saved(b.ID), a.ID, m.Saved(a.ID))
	}

	r := NewManager()
	r.SetStore(&fakeStore{})
	if err := r.Restore(State{VRFs: []PersistedVRF{{Name: "c", ID: 4}}, NextID: 5}); err != nil {
		t.Fatal(err)
	}
	if !r.Saved(4) || r.Saved(5) {
		t.Errorf("restored next_vrf_id 5: Saved(4) %v, Saved(5) %v", r.Saved(4), r.Saved(5))
	}
}
