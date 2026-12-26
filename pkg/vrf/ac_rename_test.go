package vrf

import (
	"maps"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// The runtime ACs of a renamed interface take its new name, on every VLAN,
// with their marks and their port, and the saved state names them so; an AC
// of the config keeps its name. Two interfaces that swap names keep their
// VRFs.
func TestManager_RenameRuntimeACs(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 31, "eth2": 32, "eth3": 33}}
	m := NewManager()
	m.ifindexExists = k.exists
	store := &fakeStore{}
	m.SetStore(store)
	runtime := map[string][]AC{"a": {{"eth1", 0}, {"eth1", 100}}, "b": {{"eth2", 0}}}
	for vrfName, acs := range runtime {
		for _, ac := range acs {
			if _, err := m.AddAC(vrfName, ac); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := m.AddAC("c", AC{"eth3", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	for vrfName, acs := range runtime {
		for _, ac := range acs {
			m.MarkRuntimeAC(vrfName, ac, ac.VLAN == 100)
		}
	}
	idA, _ := m.IDForName("a")
	idB, _ := m.IDForName("b")
	idC, _ := m.IDForName("c")

	k.links = map[string]uint32{"eth2": 31, "eth1": 32, "cust3": 33}
	if err := m.RenameRuntimeACsLater(map[string]InterfaceRename{"eth1": {"eth2", 31}, "eth2": {"eth1", 32}, "eth3": {"cust3", 33}})(); err != nil {
		t.Fatal(err)
	}
	a, _ := m.Get("a")
	b, _ := m.Get("b")
	c, _ := m.Get("c")
	if !slices.Equal(a.ACs, []AC{{"eth2", 0}, {"eth2", 100}}) || !slices.Equal(b.ACs, []AC{{"eth1", 0}}) || !slices.Equal(c.ACs, []AC{{"eth3", 0}}) {
		t.Errorf("ACs a=%v b=%v c=%v, want a's and b's renamed and the config's kept", a.ACs, b.ACs, c.ACs)
	}
	if !m.IsRuntimeAC("a", AC{"eth2", 100}) || !m.RemovesWithInterface("a", AC{"eth2", 100}) || m.IsRuntimeAC("a", AC{"eth1", 0}) {
		t.Error("the marks did not move with the ACs")
	}
	last := store.saved[len(store.saved)-1]
	want := map[string][]AC{"a": {{"eth2", 0}, {"eth2", 100}}, "b": {{"eth1", 0}}, "c": nil}
	for _, p := range last.VRFs {
		if !slices.Equal(p.RuntimeACs, want[p.Name]) {
			t.Errorf("saved runtime ACs of %s = %v, want %v", p.Name, p.RuntimeACs, want[p.Name])
		}
	}

	// The config AC, which kept its name, fails the reconcile as before;
	// without it, every port stays in its VRF.
	m.RemoveAC("c", AC{"eth3", 0})
	fp := &fakeProg{}
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	wantMap := map[bpf.IngressACKey]uint32{{Ifindex: 31}: idA, {Ifindex: 31, VlanId: 100}: idA, {Ifindex: 32}: idB}
	if !maps.Equal(fp.mapping, wantMap) {
		t.Errorf("mapping = %v, want %v (c is %d)", fp.mapping, wantMap, idC)
	}
}

// An AC is not renamed onto the name another AC has on its VLAN, also
// when that AC stays only because the AC in its own way stays; each gets a
// warning that says what happens to its port.
func TestManager_RenameRuntimeACsNotOntoATakenName(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	m := NewManager()
	m.SetLogger(zap.New(core))
	for _, x := range []struct {
		vrf string
		ac  AC
	}{{"a", AC{"eth1", 0}}, {"a", AC{"eth1", 7}}, {"a", AC{"lan1", 7}}, {"a", AC{"eth2", 5}}, {"a", AC{"eth3", 0}}, {"a", AC{"cust", 0}},
		{"b", AC{"eth2", 0}}, {"c", AC{"lan2", 0}}} {
		if _, err := m.AddAC(x.vrf, x.ac); err != nil {
			t.Fatal(err)
		}
		m.MarkRuntimeAC(x.vrf, x.ac, false)
	}
	// b's eth2 -> lan2 has c's lan2 in its way; a's eth1 -> eth2 then has
	// b's eth2 in its way; a's eth3 -> cust has a's cust in its way. eth1.7
	// -> eth2.7 and eth2.5 -> lan2.5 are free, and lan1.7 -> eth1.7 moves
	// with eth1.7.
	if err := m.RenameRuntimeACsLater(map[string]InterfaceRename{"eth2": {"lan2", 0}, "eth1": {"eth2", 0}, "lan1": {"eth1", 0}, "eth3": {"cust", 0}})(); err != nil {
		t.Fatal(err)
	}
	a, _ := m.Get("a")
	b, _ := m.Get("b")
	wantA := []AC{{"eth1", 0}, {"eth2", 7}, {"eth1", 7}, {"lan2", 5}, {"eth3", 0}, {"cust", 0}}
	if !slices.Equal(a.ACs, wantA) || !slices.Equal(b.ACs, []AC{{"eth2", 0}}) {
		t.Errorf("ACs a=%v b=%v, want a=%v b=[{eth2 0}]", a.ACs, b.ACs, wantA)
	}
	if n := logs.FilterMessageSnippet("an AC of another VRF already names").Len(); n != 2 {
		t.Errorf("%d warnings about another VRF's AC, want 2 (b's eth2, a's eth1): %v", n, logs.All())
	}
	if n := logs.FilterMessageSnippet("another AC of the VRF already names").Len(); n != 1 {
		t.Errorf("%d warnings about an AC of the same VRF, want 1 (a's eth3): %v", n, logs.All())
	}
}

// Two interfaces of one VRF that swap names, and a chain whose first AC
// comes before its target, rename each AC once: no AC is duplicated, and
// each keeps its port and its mark.
func TestManager_RenameRuntimeACsSwapInOneVRF(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 31, "eth2": 32, "lan1": 33, "lan2": 34}}
	m := NewManager()
	m.ifindexExists = k.exists
	store := &fakeStore{}
	m.SetStore(store)
	acs := []AC{{"eth1", 0}, {"eth2", 0}, {"lan1", 7}, {"lan2", 7}}
	for _, ac := range acs {
		if _, err := m.AddAC("a", ac); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	for _, ac := range acs {
		m.MarkRuntimeAC("a", ac, ac.Interface == "eth1")
	}
	k.links = map[string]uint32{"eth2": 31, "eth1": 32, "lan2": 33, "lan3": 34}
	if err := m.RenameRuntimeACsLater(map[string]InterfaceRename{"eth1": {"eth2", 31}, "eth2": {"eth1", 32}, "lan1": {"lan2", 33}, "lan2": {"lan3", 34}})(); err != nil {
		t.Fatal(err)
	}
	a, _ := m.Get("a")
	want := []AC{{"eth2", 0}, {"eth1", 0}, {"lan2", 7}, {"lan3", 7}}
	if !slices.Equal(a.ACs, want) || !slices.Equal(a.RemoveWithInterface, []AC{{"eth2", 0}}) {
		t.Fatalf("ACs = %v, remove_with_interface %v; want %v, [{eth2 0}]", a.ACs, a.RemoveWithInterface, want)
	}
	for _, ac := range want {
		if !m.IsRuntimeAC("a", ac) {
			t.Errorf("%v lost its runtime mark", ac)
		}
	}
	id, _ := m.IDForName("a")
	fp := &fakeProg{}
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	wantMap := map[bpf.IngressACKey]uint32{{Ifindex: 31}: id, {Ifindex: 32}: id, {Ifindex: 33, VlanId: 7}: id, {Ifindex: 34, VlanId: 7}: id}
	if !maps.Equal(fp.mapping, wantMap) {
		t.Errorf("mapping = %v, want %v", fp.mapping, wantMap)
	}
	m2 := NewManager()
	if err := m2.Restore(store.saved[len(store.saved)-1]); err != nil {
		t.Errorf("the saved state does not restore: %v", err)
	}
}

// An AC that a reconcile put on a new interface of the old name, before
// vinberod followed the rename of the one it had, stays with the new one.
func TestManager_RenameRuntimeACsOnlyOnTheRenamedIfindex(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 5}}
	m := NewManager()
	m.ifindexExists = k.exists
	ac := AC{"eth1", 0}
	if _, err := m.AddAC("a", ac); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	m.MarkRuntimeAC("a", ac, false)
	k.links = map[string]uint32{"cust1": 5, "eth1": 9}
	if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
		t.Fatal(err)
	}
	if err := m.RenameRuntimeACsLater(map[string]InterfaceRename{"eth1": {"cust1", 5}})(); err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Get("a"); !slices.Equal(v.ACs, []AC{ac}) {
		t.Errorf("ACs = %v, want eth1 kept on the new interface", v.ACs)
	}
}

// Two renames onto one name (not one moment's) move neither AC.
func TestManager_RenameRuntimeACsNotTwoOntoOneName(t *testing.T) {
	m := NewManager()
	for vrfName, ac := range map[string]AC{"a": {"vetha", 0}, "b": {"vethb", 0}} {
		if _, err := m.AddAC(vrfName, ac); err != nil {
			t.Fatal(err)
		}
		m.MarkRuntimeAC(vrfName, ac, false)
	}
	if err := m.RenameRuntimeACsLater(map[string]InterfaceRename{"vetha": {"n", 0}, "vethb": {"n", 0}})(); err != nil {
		t.Fatal(err)
	}
	a, _ := m.Get("a")
	b, _ := m.Get("b")
	if !slices.Equal(a.ACs, []AC{{"vetha", 0}}) || !slices.Equal(b.ACs, []AC{{"vethb", 0}}) {
		t.Errorf("ACs a=%v b=%v, want both kept", a.ACs, b.ACs)
	}
}
