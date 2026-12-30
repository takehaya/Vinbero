package vrf

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// A runtime AC's interface is deleted, and another interface takes its
// ifindex before a reconcile sees the deletion (one moved in from another
// network namespace keeps its own). The ifindex exists, but the data plane
// is no longer on the AC's interface: the AC loses the port as when its
// interface is gone (removed, with remove_with_interface). While the data
// plane is on it, or this cannot be checked, the AC keeps it.
func TestManager_Reconcile_KeptACLeavesAnIfindexTakenByAnotherInterface(t *testing.T) {
	for _, withIf := range []bool{false, true} {
		t.Run(fmt.Sprintf("remove_with_interface=%t", withIf), func(t *testing.T) {
			k := &kernelNames{links: map[string]uint32{"eth1": 31}}
			m := NewManager()
			m.ifindexExists = k.exists
			held, checkErr := true, error(nil)
			m.SetPortCheck(func(idx uint32) (bool, error) { return held && idx == 31, checkErr })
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
			held, checkErr = false, errors.New("EMFILE")
			reconcile("cannot check", kept)

			// eth1 is deleted and vf0 takes ifindex 31.
			checkErr = nil
			k.links = map[string]uint32{"vf0": 31}
			reconcile("ifindex taken", map[bpf.IngressACKey]uint32{})
			v, _ := m.Get("a")
			if kept := slices.Contains(v.ACs, ac); kept == withIf {
				t.Errorf("ACs = %v, want the AC kept only without remove_with_interface", v.ACs)
			}
		})
	}
}

// A renamed config port still carrying XDP must keep its classification
// without blocking requests for other ports.
func TestReconcileWithRenamedConfigPort(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"p4": 31, "q1": 33}}
	m := NewManager()
	m.ifindexExists = k.exists
	m.SetPortCheck(func(idx uint32) (bool, error) { return idx == 31, nil })
	fp := &fakeProg{}
	if _, err := m.AddAC("a", AC{"p4", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	k.links = map[string]uint32{"p5": 31, "q1": 33}
	if _, err := m.AddAC("b", AC{"q1", 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	if fp.mapping[bpf.IngressACKey{Ifindex: 31}] == 0 || fp.mapping[bpf.IngressACKey{Ifindex: 33}] == 0 {
		t.Fatalf("lost a tenant: %v", fp.mapping)
	}
	// A failed claim on p5 must roll back even after p4 is reused.
	for _, former := range []bool{false, true} {
		want := maps.Clone(fp.mapping)
		if former {
			// The first failed claim also moves p4 to another port.
			// The next one starts with the former port already known.
			k.links["p4"] = 99
			want[bpf.IngressACKey{Ifindex: 99}] = want[bpf.IngressACKey{Ifindex: 31}]
		}
		for _, fail := range []*fakeProg{{policyErr: errors.New("policy")}, {irbErr: errors.New("IRB")}} {
			if _, err := m.AddAC("b", AC{"p5", 0}); err != nil {
				t.Fatal(err)
			}
			if err := m.Reconcile(k.resolve, fail); err == nil {
				t.Fatal("write succeeded")
			}
			m.RemoveAC("b", AC{"p5", 0})
			if err := m.Reconcile(k.resolve, fp); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(fp.mapping, want) {
				t.Errorf("after rollback: %v, want %v", fp.mapping, want)
			}
		}
	}
}

// A policy rollback keeps both pre-existing ACs. If one took the other
// port, removing the new owner later must not revive the old one.
func TestReconcileRollbackWithMovedOwner(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"p4": 10, "p5": 11}}
	m, fp := NewManagerWithIfindexCheck(k.exists), &fakeProg{}
	m.SetPortCheck(func(idx uint32) (bool, error) { return idx == 10, nil })
	for _, name := range []string{"p4", "p5"} {
		if _, err := m.AddAC("tenant", AC{name, 42}); err != nil {
			t.Fatal(err)
		}
	}
	m.MarkRuntimeAC("tenant", AC{"p5", 42}, false)
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	k.links = map[string]uint32{"p4": 12, "p5": 10}
	fail := &fakeProg{policyErr: errors.New("policy")}
	if err := m.Reconcile(k.resolve, fail); !errors.Is(err, fail.policyErr) {
		t.Fatalf("failed policy write: %v", err)
	}
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	m.RemoveAC("tenant", AC{"p5", 42})
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	id, _ := m.IDForName("tenant")
	if !maps.Equal(fp.mapping, map[bpf.IngressACKey]uint32{{Ifindex: 12, VlanId: 42}: id}) {
		t.Fatalf("old AC reclaimed p5 after rollback: %v", fp.mapping)
	}
}

func TestDeviceWithConflictingMemberNames(t *testing.T) {
	m := NewManager()
	for i, name := range []string{"p4", "p5"} {
		if _, err := m.SetDevice(name+"-vrf", Device{Ifindex: uint32(40 + i), TableID: uint32(100 + i), Members: []string{name}}); err != nil {
			t.Fatal(err)
		}
	}
	repair, err := m.CheckDevice(10, LinkInfo{Name: "p4", AltNames: []string{"p5"}})
	if !errors.Is(err, ErrIngressChanged) || repair.Master != "" {
		t.Fatalf("conflicting records picked master %s", repair.Master)
	}
}

// The old port may still be detached, or attached at startup before the
// watcher installs the port checker. In either case it still exists.
func TestReconcileDeviceAfterNameReuse(t *testing.T) {
	for _, boot := range []bool{false, true} {
		t.Run(fmt.Sprintf("boot=%t", boot), func(t *testing.T) {
			k := &kernelNames{links: map[string]uint32{"p4": 10}}
			m := NewManager()
			m.ifindexExists = k.exists
			if !boot {
				m.SetPortCheck(func(uint32) (bool, error) { return false, nil })
			}
			fp := &fakeProg{}
			if _, err := m.AddAC("a", AC{"p4", 0}); err != nil {
				t.Fatal(err)
			}
			if err := m.Reconcile(k.resolve, fp); err != nil {
				t.Fatal(err)
			}
			k.links = map[string]uint32{"p5": 10, "p4": 99}
			if err := m.ReconcileDevice(99, LinkInfo{Name: "p4"}, k.resolve, fp); err != nil {
				t.Fatal(err)
			}
			if fp.mapping[bpf.IngressACKey{Ifindex: 10}] == 0 || fp.mapping[bpf.IngressACKey{Ifindex: 99}] == 0 {
				t.Fatalf("lost a tenant: %v", fp.mapping)
			}
			if _, err := m.CheckDevice(10, LinkInfo{Name: "p5"}); !errors.Is(err, ErrIngressChanged) {
				t.Fatalf("detached rename followed by name reuse: %v", err)
			}
		})
	}
}

func TestReconcileFormerPortWithTwoNames(t *testing.T) {
	for _, phase := range []string{"together", "separate", "repair", "repair-alt-first", "rollback", "new-claim"} {
		for _, first := range []string{"p4", "alt4"} {
			t.Run(phase+"/"+first, func(t *testing.T) { testFormerPortWithTwoNames(t, phase, first) })
		}
	}
}

func testFormerPortWithTwoNames(t *testing.T, phase, first string) {
	k := &kernelNames{links: map[string]uint32{"p4": 10, "alt4": 10}}
	m, fp := NewManagerWithIfindexCheck(k.exists), &fakeProg{}
	m.SetPortCheck(func(idx uint32) (bool, error) { return idx == 10, nil })
	for _, name := range []string{"p4", "alt4"} {
		if _, err := m.AddAC("tenant", AC{name, 42}); err != nil {
			t.Fatal(err)
		}
	}
	m.MarkRuntimeAC("tenant", AC{"alt4", 42}, false)
	id, _ := m.IDForName("tenant")
	check := func(want uint32) {
		t.Helper()
		if err := m.Reconcile(k.resolve, fp); err != nil {
			t.Fatal(err)
		}
		if got := fp.mapping[bpf.IngressACKey{Ifindex: 10, VlanId: 42}]; got != want {
			t.Fatalf("former port in VRF %d, want %d, map %v", got, want, fp.mapping)
		}
	}
	check(id)
	// The names can move together or on separate reconciles.
	k.links = map[string]uint32{"p5": 10, "p4": 11, "alt4": 12}
	switch phase {
	case "together":
		check(id)
	case "new-claim":
		check(id)
		// An explicit claim supersedes both former names, even in
		// the same VRF. Removing it must not revive either of them.
		if _, err := m.AddAC("tenant", AC{"p5", 42}); err != nil {
			t.Fatal(err)
		}
		check(id)
		m.RemoveAC("tenant", AC{first, 42})
		m.RemoveAC("tenant", AC{"p5", 42})
		check(0)
		return
	case "separate", "rollback":
		k.links["alt4"] = 10
		check(id)
		k.links["alt4"] = 12
		if phase == "rollback" {
			// The ingress map already has the second move when the
			// policy write fails. The rollback resolves both names again.
			fail := &fakeProg{policyErr: errors.New("policy")}
			if err := m.Reconcile(k.resolve, fail); !errors.Is(err, fail.policyErr) {
				t.Fatalf("failed policy write: %v", err)
			}
		}
		check(id)
	case "repair", "repair-alt-first":
		names := []string{"p4", "alt4"}
		if phase == "repair-alt-first" {
			slices.Reverse(names)
		}
		for _, name := range names {
			if err := m.ReconcileDevice(k.links[name], LinkInfo{Name: name}, k.resolve, fp); err != nil {
				t.Fatal(err)
			}
			for _, index := range []uint32{10, k.links[name]} {
				if fp.mapping[bpf.IngressACKey{Ifindex: index, VlanId: 42}] != id {
					t.Fatalf("after repairing %s: lost ifindex %d in %v", name, index, fp.mapping)
				}
			}
		}
	}
	m.RemoveAC("tenant", AC{first, 42})
	check(id)
	last := "p4"
	if first == "p4" {
		// The surviving runtime AC follows a rename, even if
		// the watcher sees it during the former port check.
		last = "alt5"
		m.SetPortCheck(func(idx uint32) (bool, error) {
			if idx == 10 && k.links["alt4"] != 0 {
				delete(k.links, "alt4")
				k.links[last] = 12
				m.RenameRuntimeACsLater(map[string]InterfaceRename{"alt4": {Name: last, Ifindex: 12}})
			}
			return idx == 10, nil
		})
		check(id)
		check(id)
	}
	if !m.RemoveAC("tenant", AC{last, 42}) {
		t.Fatalf("missing surviving AC on %s", last)
	}
	check(0)
}

func TestReconcileDeviceKeepsExplicitGlobalVLAN(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"p4": 10, "p5": 11}}
	m, fp := NewManager(), &fakeProg{}
	m.ifindexExists = k.exists
	m.SetPolicy(Policy{DefaultDeny: true})
	if _, err := m.AddAC(GlobalVRFName, AC{"p4", 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddAC("tenant", AC{"p5", 42}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(k.resolve, fp); err != nil {
		t.Fatal(err)
	}
	k.links = map[string]uint32{"p5": 10, "p4": 99}
	for _, name := range []string{"p4", "p5"} {
		if err := m.ReconcileDevice(k.links[name], LinkInfo{Name: name}, k.resolve, fp); err != nil {
			t.Fatal(err)
		}
	}
	if id, ok := fp.mapping[bpf.IngressACKey{Ifindex: 10}]; !ok || id != 0 || fp.mapping[bpf.IngressACKey{Ifindex: 10, VlanId: 42}] == 0 {
		t.Fatalf("repair of VLAN 42 must preserve untagged global: %v", fp.mapping)
	}
}
