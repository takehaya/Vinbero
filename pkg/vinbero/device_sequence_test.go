package vinbero

import (
	"errors"
	"fmt"
	"math/rand"
	"testing"

	"github.com/cilium/ebpf/link"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// A rename preserves the port and its XDP link. Reusing an ifindex creates
// a new port even when the watcher missed the deletion of the old one.
type sequencePort struct {
	xdp     link.Link
	sources map[string]bool // ACs that classified this port while attached
	tenant  uint32
}

type sequenceLinks struct {
	*ingressLinks
	ports map[int]*sequencePort
}

func (o *sequenceLinks) attachXDP(index int, flags link.XDPAttachFlags) (link.Link, error) {
	l, err := o.ingressLinks.attachXDP(index, flags)
	if err == nil {
		o.ports[index].xdp = l
	}
	return l, err
}

func (o *sequenceLinks) xdpLinkOn(l link.Link, index int) (bool, error) {
	if p := o.ports[index]; p == nil || p.xdp != l {
		return false, nil
	}
	return o.ingressLinks.xdpLinkOn(l, index)
}

// Use the ACs visible to the operator, independent of the binding indexes
// the attach path uses. All ACs in these sequences are untagged.
func sequenceOwners(m *vrf.Manager) map[string]uint32 {
	owners := map[string]uint32{}
	for _, v := range m.List() {
		for _, ac := range v.ACs {
			owners[ac.Interface] = v.ID
		}
	}
	return owners
}

func (o *sequenceLinks) checkLive(t *testing.T, owners map[string]uint32, step int) {
	t.Helper()
	for name, idx := range o.ifindexes {
		p := o.ports[idx]
		if p.xdp == nil {
			continue
		}
		if on, _ := o.xdpLinkOn(p.xdp, idx); !on {
			*p = sequencePort{}
			continue
		}
		got := o.mapping[bpf.IngressACKey{Ifindex: uint32(idx)}]
		// A direct claim may take over a renamed port. Otherwise keep
		// the last live tenant while any of its ACs survive. Two ACs of
		// that tenant can cover the same port after a rename.
		for n := range p.sources {
			if owners[n] != p.tenant {
				delete(p.sources, n)
			}
		}
		if got != 0 && got == owners[name] {
			if p.tenant != got {
				p.sources = make(map[string]bool)
			}
			p.sources[name], p.tenant = true, got
		}
		if len(p.sources) == 0 {
			p.tenant = 0
		}
		if got != p.tenant {
			t.Fatalf("step %d: live port %s (%d) in VRF %d, want %d, ACs %v", step, name, idx, got, p.tenant, owners)
		}
	}
}

func TestDeviceIngressSequences(t *testing.T) {
	for _, mode := range []string{"reuse", "rename", "mixed"} {
		for seed := int64(1); seed <= 128; seed++ {
			t.Run(fmt.Sprintf("%s/%d", mode, seed), func(t *testing.T) {
				runIngressSequence(t, rand.New(rand.NewSource(seed)), mode)
			})
		}
	}
}

func runIngressSequence(t *testing.T, rng *rand.Rand, mode string) {
	v, m, base := newIngressDeviceWithState(t, "")
	delete(base.ifindexes, "p4")
	o := &sequenceLinks{base, make(map[int]*sequencePort)}
	v.devOps = o
	names := []string{"a", "b", "c", "d"}
	tenants := []string{"blue", "red"}
	// The watcher follows renames late, sometimes only while a reconcile
	// that already resolved the names is writing the map.
	watch := func() {
		o.onWrite = nil
		present, _ := o.links()
		v.pruneDevices(present, o)
	}
	reconcile := func() error {
		if mode != "reuse" && rng.Intn(3) == 0 {
			o.onWrite = watch
		}
		return m.Reconcile(o.resolve, o)
	}
	for step := range 40 {
		name := names[rng.Intn(len(names))]
		idx := o.ifindexes[name]
		ac := vrf.AC{Interface: name}
		op := rng.Intn(100)
		switch {
		case op < 15:
			if idx != 0 {
				continue
			}
			var free []int
			for i := 10; i < 16; i++ {
				if o.ports[i] == nil {
					free = append(free, i)
				}
			}
			idx = free[rng.Intn(len(free))]
			o.ifindexes[name] = idx
			o.ports[idx] = &sequencePort{}
		case op < 27:
			if idx == 0 {
				continue
			}
			delete(o.ports, idx)
			delete(o.ifindexes, name)
			if rng.Intn(3) > 0 {
				v.linkDeleted(idx)
			}
		case op < 37 && mode != "reuse":
			if idx == 0 {
				continue
			}
			to := names[rng.Intn(len(names))]
			if o.ifindexes[to] != 0 {
				continue
			}
			renameIface(o.fakeLinkOps, name, to)
		case op < 55:
			tenant := tenants[rng.Intn(len(tenants))]
			added, err := m.AddAC(tenant, ac)
			if err != nil {
				continue // Another tenant already owns the name.
			}
			kind := "runtime"
			if mode == "mixed" {
				kind = []string{"runtime", "remove_with_interface", "config"}[rng.Intn(3)]
			}
			if added && kind != "config" {
				m.MarkRuntimeAC(tenant, ac, kind == "remove_with_interface")
			}
			if err := reconcile(); err != nil {
				// A new config AC on a missing interface fails resolution.
				if !added || kind != "config" || idx != 0 {
					t.Fatalf("step %d: add %s %s: %v", step, tenant, name, err)
				}
				m.RemoveAC(tenant, ac)
				if err := reconcile(); err != nil {
					t.Fatalf("step %d: rollback: %v", step, err)
				}
			}
		case op < 65:
			if !m.RemoveAC(tenants[rng.Intn(len(tenants))], ac) {
				continue
			}
			if err := reconcile(); err != nil {
				t.Fatalf("step %d: remove %s: %v", step, name, err)
			}
		case op < 85:
			if idx == 0 {
				continue
			}
			before := len(o.got)
			_, err := v.AttachDevice(name, "")
			want := sequenceOwners(m)[name]
			if err != nil && (want != 0 || !errors.Is(err, vrf.ErrIngressChanged)) {
				t.Fatalf("step %d: attach %s (%d): %v", step, name, idx, err)
			}
			if len(o.got) > before && (err != nil || o.got[before] != want) {
				t.Fatalf("step %d: XDP attached %s (%d) in VRF %d, want %d, err %v", step, name, idx, o.got[before], want, err)
			}
		case op < 92:
			if idx == 0 {
				continue
			}
			if err := v.DetachDevice(name); err != nil && !errors.Is(err, ErrNotAttached) {
				t.Fatalf("step %d: detach %s: %v", step, name, err)
			}
		default:
			if err := reconcile(); err != nil {
				t.Fatalf("step %d: reconcile: %v", step, err)
			}
		}
		o.checkLive(t, sequenceOwners(m), step)
	}
}
