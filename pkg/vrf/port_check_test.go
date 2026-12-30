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
		if former {
			k.links["p4"] = 99
			if err := m.Reconcile(k.resolve, fp); err != nil {
				t.Fatal(err)
			}
		}
		want := maps.Clone(fp.mapping)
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
