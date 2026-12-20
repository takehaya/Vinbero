package vrf

import (
	"fmt"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// kernelNames is a fake namespace: interface name -> ifindex. resolve asks
// it as an RTM_GETLINK would, and counts the names it was asked; confirm
// answers "is index i named n now" from the same state.
type kernelNames struct {
	links map[string]uint32
	asked []string
}

func (k *kernelNames) resolve(n string) (uint32, error) {
	k.asked = append(k.asked, n)
	if idx, ok := k.links[n]; ok {
		return idx, nil
	}
	return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, n)
}

func (k *kernelNames) confirm(idx uint32, n string) bool {
	got, ok := k.links[n]
	return ok && got == idx
}

func (k *kernelNames) exists(idx uint32) (bool, error) {
	for _, got := range k.links {
		if got == idx {
			return true, nil
		}
	}
	return false, nil
}

func (k *kernelNames) take() []string {
	asked := k.asked
	k.asked = nil
	slices.Sort(asked)
	return asked
}

// A reconcile asks the resolver only for an AC interface the previous
// reconcile did not map, or whose ifindex no longer carries its name; the
// others keep their confirmed ifindex. The mapping is what resolving every
// AC would give, after a veth is recreated under its name too.
func TestReconcileAsksOnlyForChangedACs(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"veth-a": 11, "veth-b": 12, "veth-c": 13}}
	m := NewManager()
	m.CacheResolved(k.confirm)
	for _, ac := range []AC{{"veth-a", 0}, {"veth-b", 0}} {
		if _, err := m.AddAC("tenant", ac); err != nil {
			t.Fatal(err)
		}
	}
	id, _ := m.IDForName("tenant")
	reconcile := func(want map[bpf.IngressACKey]uint32, asked ...string) {
		t.Helper()
		fp := &fakeProg{}
		if err := m.Reconcile(k.resolve, fp); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if got := k.take(); !slices.Equal(got, asked) {
			t.Errorf("resolver asked for %v, want %v", got, asked)
		}
		for key, v := range want {
			if fp.mapping[key] != v {
				t.Errorf("mapping %v = %d, want %d (all: %v)", key, fp.mapping[key], v, fp.mapping)
			}
		}
		if len(fp.mapping) != len(want) {
			t.Errorf("mapping = %v, want %v", fp.mapping, want)
		}
	}
	key := func(idx uint32) bpf.IngressACKey { return bpf.IngressACKey{Ifindex: idx} }

	reconcile(map[bpf.IngressACKey]uint32{key(11): id, key(12): id}, "veth-a", "veth-b")
	// Nothing changed: no AC is asked for again.
	reconcile(map[bpf.IngressACKey]uint32{key(11): id, key(12): id})
	// An AC added: only its interface is asked for.
	if _, err := m.AddAC("tenant", AC{"veth-c", 0}); err != nil {
		t.Fatal(err)
	}
	reconcile(map[bpf.IngressACKey]uint32{key(11): id, key(12): id, key(13): id}, "veth-c")
	// veth-a recreated under its name with a new index: the old index no
	// longer carries the name, so it is asked for and the new index mapped.
	k.links["veth-a"] = 21
	reconcile(map[bpf.IngressACKey]uint32{key(21): id, key(12): id, key(13): id}, "veth-a")
	// The old index taken by another interface: still not veth-a's.
	k.links["other"] = 21
	k.links["veth-a"] = 22
	reconcile(map[bpf.IngressACKey]uint32{key(22): id, key(12): id, key(13): id}, "veth-a")
	// An AC removed: the mapping forgets it, and adding it back asks again.
	m.RemoveAC("tenant", AC{"veth-b", 0})
	reconcile(map[bpf.IngressACKey]uint32{key(22): id, key(13): id})
	if _, err := m.AddAC("tenant", AC{"veth-b", 0}); err != nil {
		t.Fatal(err)
	}
	reconcile(map[bpf.IngressACKey]uint32{key(22): id, key(12): id, key(13): id}, "veth-b")
}

// Without CacheResolved, every reconcile asks for every AC, as before.
func TestReconcileWithoutCacheAsksForEveryAC(t *testing.T) {
	k := &kernelNames{links: map[string]uint32{"veth-a": 11}}
	m := NewManager()
	if _, err := m.AddAC("tenant", AC{"veth-a", 0}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := m.Reconcile(k.resolve, &fakeProg{}); err != nil {
			t.Fatal(err)
		}
		if got := k.take(); !slices.Equal(got, []string{"veth-a"}) {
			t.Errorf("resolver asked for %v, want [veth-a]", got)
		}
	}
}
