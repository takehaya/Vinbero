package vrf

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// boundPort is a Manager whose tenant has the runtime AC tap0 on ifindex 10,
// in the data plane, and whose index of bindings is built.
func boundPort(t *testing.T) (*Manager, *kernelNames, *fakeProg) {
	t.Helper()
	k := &kernelNames{links: map[string]uint32{"tap0": 10}}
	m, prog := NewManager(), &fakeProg{}
	m.ifindexExists = k.exists
	ac := AC{"tap0", 0}
	if _, err := m.AddAC("tenant", ac); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	m.MarkRuntimeAC("tenant", ac, true)
	if stale, err := m.CheckDevice(10, LinkInfo{Name: "tap0"}); stale || err != nil {
		t.Fatalf("tap0 before the change: stale %t, %v", stale, err)
	}
	return m, k, prog
}

// CheckDevice answers by the ACs there are, also before the reconcile that
// follows a change of them.
func TestCheckDeviceSeesACChanges(t *testing.T) {
	ac := AC{"tap0", 0}
	for _, tc := range []struct {
		name   string
		change func(*Manager)
		port   string // ifindex 10 by now
		stale  bool
	}{
		{"none", func(*Manager) {}, "tap0", false},
		{"AC added", func(m *Manager) { _, _ = m.AddAC("tenant", AC{"tap0", 7}) }, "tap0", true},
		{"AC removed", func(m *Manager) { m.RemoveAC("tenant", ac) }, "tap0", true},
		{"VRF deleted", func(m *Manager) { m.Delete("tenant") }, "another port", true},
		{"AC taken over by the config", func(m *Manager) { m.ReleaseRuntimeAC(ac) }, "tap0", true},
		{"AC gone with its interface", func(m *Manager) { m.dropGoneACs([]runtimeACKey{{"tenant", ac}}) }, "tap0", true},
		{"AC renamed", func(m *Manager) { m.RenameRuntimeACsLater(map[string]InterfaceRename{"tap0": {"tap9", 10}}) }, "tap9", false},
		{"policy unchanged", func(m *Manager) { m.SetPolicy(m.Policy()) }, "tap0", false},
		{"policy changed", func(m *Manager) { m.SetPolicy(Policy{DefaultDeny: true}) }, "tap0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _ := boundPort(t)
			tc.change(m)
			if stale, err := m.CheckDevice(10, LinkInfo{Name: tc.port}); stale != tc.stale || err != nil {
				t.Errorf("stale = %t (%v), want %t", stale, err, tc.stale)
			}
		})
	}
}

// Another VRF's AC claimed the port in a reconcile whose policy write failed,
// which keeps the earlier claim for the rollback. That claim must not take the
// port back once its own name is on another interface.
func TestFormerPortStaysWithItsNewVRF(t *testing.T) {
	m, k, prog := boundPort(t)
	m.SetPortCheck(func(uint32) (bool, error) { return true, nil })
	k.links["tap1"] = 20
	if _, err := m.AddAC("other", AC{"tap1", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	k.links = map[string]uint32{"tap1": 10}
	prog.policyErr = errors.New("policy write")
	if err := m.Reconcile(k.resolve, prog); err == nil {
		t.Fatal("the policy write did not fail")
	}
	prog.policyErr = nil
	k.links["tap0"] = 30
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	other, _ := m.IDForName("other")
	if got := prog.mapping[bpf.IngressACKey{Ifindex: 10}]; got != other {
		t.Errorf("tap1 is in VRF %d, want %d: %v", got, other, prog.mapping)
	}
}

// Two ports of one VRF swap names during the map write, after a reconcile
// resolved one of the names to a third port. The third port leaves the VRF.
func TestReconcileClearsPortWhoseNameWasSwappedAway(t *testing.T) {
	m, k, prog := boundPort(t)
	m.SetPortCheck(func(uint32) (bool, error) { return true, nil })
	k.links["tap1"] = 20
	if _, err := m.AddAC("tenant", AC{"tap1", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	m.MarkRuntimeAC("tenant", AC{"tap1", 0}, false)
	k.links = map[string]uint32{"tmp": 10, "tap1": 20, "tap0": 30}
	prog.onIngress = func() {
		prog.onIngress = nil
		k.links = map[string]uint32{"tap1": 10, "tap0": 20, "other": 30}
		m.RenameRuntimeACsLater(map[string]InterfaceRename{"tap0": {"tap1", 10}, "tap1": {"tap0", 20}})
	}
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	id, _ := m.IDForName("tenant")
	if want := map[bpf.IngressACKey]uint32{{Ifindex: 10}: id, {Ifindex: 20}: id}; !maps.Equal(prog.mapping, want) {
		t.Errorf("mapping = %v, want %v", prog.mapping, want)
	}
}

// As above, with another VRF's AC on the name one of the ports has in between:
// the map has that port in the other VRF when the name is gone from it.
func TestReconcileMovesPortBackFromAnotherVRF(t *testing.T) {
	for name, between := range map[string]map[string]uint32{
		"third port had the name": {"tmp": 10, "mid": 20, "tap0": 30},
		"two ports":               {"mid": 10, "tap1": 20, "free": 30},
	} {
		t.Run(name, func(t *testing.T) {
			m, k, prog := boundPort(t)
			m.SetPortCheck(func(uint32) (bool, error) { return true, nil })
			k.links = map[string]uint32{"tap0": 10, "tap1": 20, "free": 30}
			for tenant, ac := range map[string]AC{"tenant": {"tap1", 0}, "other": {"mid", 0}} {
				if _, err := m.AddAC(tenant, ac); err != nil {
					t.Fatal(err)
				}
				m.MarkRuntimeAC(tenant, ac, false)
			}
			if err := m.Reconcile(k.resolve, prog); err != nil {
				t.Fatal(err)
			}
			k.links = between
			prog.onIngress = func() {
				prog.onIngress = nil
				k.links = map[string]uint32{"tap1": 10, "tap0": 20, "free": 30}
				m.RenameRuntimeACsLater(map[string]InterfaceRename{"tap0": {"tap1", 10}, "tap1": {"tap0", 20}})
			}
			if err := m.Reconcile(k.resolve, prog); err != nil {
				t.Fatal(err)
			}
			id, _ := m.IDForName("tenant")
			if want := map[bpf.IngressACKey]uint32{{Ifindex: 10}: id, {Ifindex: 20}: id}; !maps.Equal(prog.mapping, want) {
				t.Errorf("mapping = %v, want %v", prog.mapping, want)
			}
		})
	}
}

// The port has yet another name when the run after the write resolves, which
// the watcher reports later. Its AC keeps the port and follows, and so does
// the AC that matched the interim name, on the port it had before.
func TestReconcileKeepsPortRenamedAgain(t *testing.T) {
	for _, withInterface := range []bool{false, true} {
		t.Run(fmt.Sprintf("remove_with_interface=%t", withInterface), func(t *testing.T) {
			m, k, prog := boundPort(t)
			m.SetPortCheck(func(uint32) (bool, error) { return true, nil })
			k.links = map[string]uint32{"tap0": 10, "mid": 20}
			m.MarkRuntimeAC("tenant", AC{"tap0", 0}, withInterface)
			for _, ac := range []AC{{"mid", 0}, {"mid", 5}} {
				if _, err := m.AddAC("other", ac); err != nil {
					t.Fatal(err)
				}
				m.MarkRuntimeAC("other", ac, withInterface)
			}
			if err := m.Reconcile(k.resolve, prog); err != nil {
				t.Fatal(err)
			}
			k.links = map[string]uint32{"mid": 10, "tap9": 20}
			prog.onIngress = func() {
				prog.onIngress = nil
				m.RenameRuntimeACsLater(map[string]InterfaceRename{"tap0": {"tap1", 10}})
				k.links = map[string]uint32{"tap2": 10, "tap9": 20}
			}
			if err := m.Reconcile(k.resolve, prog); err != nil {
				t.Fatal(err)
			}
			m.RenameRuntimeACsLater(map[string]InterfaceRename{"tap1": {"tap2", 10}, "mid": {"tap9", 20}})
			tenant, _ := m.IDForName("tenant")
			other, _ := m.IDForName("other")
			want := map[bpf.IngressACKey]uint32{{Ifindex: 10}: tenant, {Ifindex: 20}: other, {Ifindex: 20, VlanId: 5}: other}
			if !maps.Equal(prog.mapping, want) {
				t.Errorf("mapping = %v, want %v", prog.mapping, want)
			}
			for vrf, want := range map[string][]AC{"tenant": {{"tap2", 0}}, "other": {{"tap9", 0}, {"tap9", 5}}} {
				if acs := m.byName[vrf].ACs; !slices.Equal(acs, want) {
					t.Errorf("ACs of %s = %v, want %v", vrf, acs, want)
				}
			}
		})
	}
}

// A runtime AC of the global VRF follows a port that the reconcile left out as
// not attached: the map does not have it, which reads like vrf_id 0. Under
// default-deny the port needs its entry.
func TestReconcileMapsGlobalPortLeftOut(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"tap0": 10}}
	m, prog, attached := NewManager(), &fakeProg{}, true
	m.ifindexExists = k.exists
	m.SetPortCheck(func(uint32) (bool, error) { return attached, nil })
	if _, err := m.AddAC(GlobalVRFName, AC{"tap0", 0}); err != nil {
		t.Fatal(err)
	}
	m.MarkRuntimeAC(GlobalVRFName, AC{"tap0", 0}, false)
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	k.links, attached = map[string]uint32{"tap1": 10}, false
	prog.onIngress = func() {
		prog.onIngress, attached = nil, true
		m.RenameRuntimeACsLater(map[string]InterfaceRename{"tap0": {"tap1", 10}})
	}
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	if want := map[bpf.IngressACKey]uint32{{Ifindex: 10}: GlobalVRFID}; !maps.Equal(prog.mapping, want) {
		t.Errorf("mapping = %v, want %v", prog.mapping, want)
	}
}

// The lookup of a port's tenant follows every change, and the underlay is none.
func TestTenantsOf(t *testing.T) {
	m, _, _ := boundPort(t)
	want := func(name string, vlan uint16, tenants ...string) {
		t.Helper()
		if got := m.TenantsOf([]string{"altname", name}, 0, vlan); !slices.Equal(got, tenants) {
			t.Errorf("tenants of {%s, %d} = %q, want %q", name, vlan, got, tenants)
		}
	}
	want("tap0", 0, "tenant")
	want("tap0", 5)
	for vrf, ac := range map[string]AC{"other": {"tap0", 5}, GlobalVRFName: {"tap1", 0}} {
		if _, err := m.AddAC(vrf, ac); err != nil {
			t.Fatal(err)
		}
	}
	want("tap0", 5, "other")
	want("tap1", 0)
	m.RemoveAC("tenant", AC{"tap0", 0})
	want("tap0", 0)
}

// The map has a port by its ifindex, so XDP finds the VRF of an AC of the
// config also after the port was renamed. An AC on the new name adds its own.
func TestTenantsOfRenamedPort(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"tap0": 10, "tap1": 11, "up0": 12}}
	m, prog := NewManager(), &fakeProg{}
	m.ifindexExists = k.exists
	for ac, vrf := range map[AC]string{{"tap0", 0}: "tenant", {"tap1", 0}: "other", {"up0", 0}: GlobalVRFName} {
		if _, err := m.AddAC(vrf, ac); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		index int
		vlan  uint16
		want  []string
	}{
		{"new", 10, 0, []string{"tenant"}},
		{"tap0", 10, 0, []string{"tenant"}},
		{"tap1", 10, 0, []string{"tenant", "other"}},
		{"new", 10, 5, nil},
		{"new", 12, 0, nil},
		{"new", 13, 0, nil},
	} {
		if got := m.TenantsOf([]string{tc.name}, tc.index, tc.vlan); !slices.Equal(got, tc.want) {
			t.Errorf("tenants of {%s, %d, %d} = %q, want %q", tc.name, tc.index, tc.vlan, got, tc.want)
		}
	}
}

// An AC being added matched only the interim name of another VRF's port: the
// add fails, as for any interface that is not there, and the port stays.
func TestReconcileFailsNewACOfInterimName(t *testing.T) {
	m, k, prog := boundPort(t)
	m.SetPortCheck(func(uint32) (bool, error) { return true, nil })
	tenant, _ := m.IDForName("tenant")
	k.links = map[string]uint32{"mid": 10}
	prog.onIngress = func() {
		prog.onIngress = nil
		k.links = map[string]uint32{"tap1": 10}
		m.RenameRuntimeACsLater(map[string]InterfaceRename{"tap0": {"tap1", 10}})
	}
	if _, err := m.AddAC("other", AC{"mid", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, prog); !errors.Is(err, ErrInterfaceGone) {
		t.Errorf("reconcile with the new AC: %v", err)
	}
	m.RemoveAC("other", AC{"mid", 0}) // the rollback of VrfAcAdd
	if err := m.Reconcile(k.resolve, prog); err != nil {
		t.Fatal(err)
	}
	if want := map[bpf.IngressACKey]uint32{{Ifindex: 10}: tenant}; !maps.Equal(prog.mapping, want) {
		t.Errorf("mapping = %v, want %v", prog.mapping, want)
	}
}

// Names that change during every write end a reconcile with an error, not in
// an endless loop.
func TestReconcileGivesUpOnNamesThatKeepChanging(t *testing.T) {
	m, k, prog := boundPort(t)
	m.SetPortCheck(func(uint32) (bool, error) { return true, nil })
	from, to, writes := "tap0", "tap1", 0
	k.links = map[string]uint32{from: 20, to: 10}
	prog.onIngress = func() {
		if writes++; writes > resolveTries {
			return // the names settle, so a reconcile without a limit ends
		}
		m.RenameRuntimeACsLater(map[string]InterfaceRename{from: {to, 10}})
		from, to = to, from
		k.links = map[string]uint32{from: 20, to: 10}
	}
	if err := m.Reconcile(k.resolve, prog); !errors.Is(err, errKeepChanging) {
		t.Errorf("Reconcile = %v, want %v", err, errKeepChanging)
	}
	if writes != resolveTries {
		t.Errorf("%d writes, want %d", writes, resolveTries)
	}
	if stale, _ := m.CheckDevice(10, LinkInfo{Name: from}); !stale {
		t.Error("the ingress counts as complete")
	}
}
