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
