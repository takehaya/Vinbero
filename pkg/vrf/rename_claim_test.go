package vrf

import (
	"fmt"
	"maps"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A runtime AC kept on its renamed interface gives the port up to an AC of
// another VRF that names the interface by its new name, whichever VRF's
// name sorts first: the reconcile, and every later one, succeeds, and the
// kept AC is skipped (or removed with remove_with_interface) with one
// warning, as when its interface is gone.
func TestManager_Reconcile_ACResolvedByNameWinsOverRenamedOne(t *testing.T) {
	for _, tc := range []struct{ kept, claimer string }{{"a", "b"}, {"b", "a"}} {
		for _, withIf := range []bool{false, true} {
			t.Run(fmt.Sprintf("kept=%s/remove_with_interface=%t", tc.kept, withIf), func(t *testing.T) {
				k := &kernelNames{links: map[string]uint32{"eth1": 31, "eth9": 39}}
				core, logs := observer.New(zap.WarnLevel)
				m := NewManager()
				m.SetLogger(zap.New(core))
				m.ifindexExists = k.exists
				kept, waiting := AC{"eth1", 0}, AC{"cust1", 0}
				for vrfName, ac := range map[string]AC{tc.kept: kept, tc.claimer: waiting} {
					if _, err := m.AddAC(vrfName, ac); err != nil {
						t.Fatal(err)
					}
				}
				m.MarkRuntimeAC(tc.kept, kept, withIf)
				m.MarkRuntimeAC(tc.claimer, waiting, false)
				idKept, _ := m.IDForName(tc.kept)
				idClaimer, _ := m.IDForName(tc.claimer)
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
				reconcile("start", map[bpf.IngressACKey]uint32{{Ifindex: 31}: idKept})

				k.links = map[string]uint32{"cust1": 31, "eth9": 39}
				claimed := map[bpf.IngressACKey]uint32{{Ifindex: 31}: idClaimer}
				reconcile("renamed to the waiting AC's name", claimed)
				if _, err := m.AddAC("c", AC{"eth9", 0}); err != nil {
					t.Fatal(err)
				}
				idC, _ := m.IDForName("c")
				claimed[bpf.IngressACKey{Ifindex: 39}] = idC
				reconcile("an unrelated AC added", claimed)
				reconcile("again", claimed)

				if n := logs.FilterMessageSnippet("which an AC of another VRF names").Len(); n != 1 {
					t.Errorf("%d warnings about the claimed port, want 1: %v", n, logs.All())
				}
				if n := logs.FilterMessageSnippet("Skipping AC").FilterField(zap.String("interface", "eth1")).Len(); n != 0 {
					t.Errorf("%d more warnings about the skip, want none: %v", n, logs.All())
				}
				v, _ := m.Get(tc.kept)
				if has := len(v.ACs) == 1 && v.ACs[0] == kept; has == withIf {
					t.Errorf("ACs of %s = %v, want the AC kept only without remove_with_interface", tc.kept, v.ACs)
				}
				if !withIf && !m.SkippedAC(tc.kept, kept) {
					t.Error("the AC that lost its port is not reported as skipped")
				}
			})
		}
	}
}

// Two ports of different VRFs swap names through a third name. Every
// reconcile in the middle of the swap succeeds, and at the end each AC has
// the port of its name.
func TestManager_Reconcile_NameSwapAcrossVRFs(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"eth1": 31, "eth2": 32}}
	m := NewManager()
	m.ifindexExists = k.exists
	for vrfName, ac := range map[string]AC{"a": {"eth1", 0}, "b": {"eth2", 0}} {
		if _, err := m.AddAC(vrfName, ac); err != nil {
			t.Fatal(err)
		}
		m.MarkRuntimeAC(vrfName, ac, false)
	}
	idA, _ := m.IDForName("a")
	idB, _ := m.IDForName("b")
	for _, step := range []struct {
		links map[string]uint32
		want  map[bpf.IngressACKey]uint32
	}{
		{map[string]uint32{"eth1": 31, "eth2": 32}, map[bpf.IngressACKey]uint32{{Ifindex: 31}: idA, {Ifindex: 32}: idB}},
		{map[string]uint32{"tmp": 31, "eth2": 32}, map[bpf.IngressACKey]uint32{{Ifindex: 31}: idA, {Ifindex: 32}: idB}},
		{map[string]uint32{"tmp": 31, "eth1": 32}, map[bpf.IngressACKey]uint32{{Ifindex: 32}: idA}},
		{map[string]uint32{"eth2": 31, "eth1": 32}, map[bpf.IngressACKey]uint32{{Ifindex: 32}: idA, {Ifindex: 31}: idB}},
	} {
		k.links = step.links
		fp := &fakeProg{}
		if err := m.Reconcile(k.resolve, fp); err != nil {
			t.Fatalf("links %v: %v", step.links, err)
		}
		if !maps.Equal(fp.mapping, step.want) {
			t.Errorf("links %v: mapping = %v, want %v", step.links, fp.mapping, step.want)
		}
	}
}
