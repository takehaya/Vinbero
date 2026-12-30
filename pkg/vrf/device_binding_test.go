package vrf

import (
	"errors"
	"maps"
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
