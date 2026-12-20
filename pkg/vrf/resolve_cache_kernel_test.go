package vrf

import (
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
)

// Against the kernel, with the production checks: a reconcile skips a
// config-declared AC whose VLAN interface was deleted, and fails for one that
// was renamed.
func TestVanishedConfigACKernel(t *testing.T) {
	inScratchNetns(t, func() {
		link := func(l netlink.Link) netlink.Link {
			t.Helper()
			if err := netlink.LinkAdd(l); err != nil {
				t.Fatalf("add %s: %v", l.Attrs().Name, err)
			}
			got, err := netlink.LinkByName(l.Attrs().Name)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		parent := link(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ac-p0"}})
		vlan := link(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "ac-p0.100", ParentIndex: parent.Attrs().Index}, VlanId: 100})
		idx := uint32(vlan.Attrs().Index)
		if ok, err := IfindexExists(idx); !ok || err != nil {
			t.Fatalf("IfindexExists(%d) = %t, %v for a live interface", idx, ok, err)
		}

		m := NewManager()
		m.CacheResolved(IfindexNamed)
		for _, ac := range []AC{{"ac-p0", 0}, {"ac-p0.100", 0}} {
			if _, err := m.AddAC("tenant", ac); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.Reconcile(ResolveByName, &fakeProg{}); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetName(vlan, "ac-r0"); err != nil {
			t.Fatal(err)
		}
		if err := m.Reconcile(ResolveByName, &fakeProg{}); err == nil {
			t.Error("Reconcile left out the AC of a renamed interface")
		}
		if err := netlink.LinkDel(vlan); err != nil {
			t.Fatal(err)
		}
		if ok, err := IfindexExists(idx); ok || err != nil {
			t.Errorf("IfindexExists(%d) = %t, %v after the delete", idx, ok, err)
		}
		fp := &fakeProg{}
		if err := m.Reconcile(ResolveByName, fp); err != nil {
			t.Fatalf("Reconcile after the delete: %v", err)
		}
		if _, ok := fp.mapping[bpf.IngressACKey{Ifindex: uint32(parent.Attrs().Index)}]; !ok || len(fp.mapping) != 1 {
			t.Errorf("mapping = %v, want only ac-p0", fp.mapping)
		}
	})
}

// Against the kernel: IfindexNamed confirms an index only while it carries
// the name, and a reconcile with the production resolver and check maps a
// dummy recreated under its name to its new index, asking the resolver only
// then.
func TestResolveCacheKernel(t *testing.T) {
	inScratchNetns(t, func() {
		add := func(name string) uint32 {
			t.Helper()
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
				t.Fatalf("add %s: %v", name, err)
			}
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			return uint32(l.Attrs().Index)
		}
		del := func(name string) {
			t.Helper()
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkDel(l); err != nil {
				t.Fatal(err)
			}
		}

		a := add("ac-a0")
		if !IfindexNamed(a, "ac-a0") {
			t.Errorf("IfindexNamed(%d, ac-a0) = false for the live dummy", a)
		}
		if IfindexNamed(a, "ac-b0") {
			t.Errorf("IfindexNamed(%d, ac-b0) = true for another name", a)
		}
		l, _ := netlink.LinkByName("ac-a0")
		if err := netlink.LinkSetName(l, "ac-r0"); err != nil {
			t.Fatal(err)
		}
		if IfindexNamed(a, "ac-a0") {
			t.Errorf("IfindexNamed(%d, ac-a0) = true after a rename", a)
		}
		del("ac-r0")
		if IfindexNamed(a, "ac-a0") {
			t.Errorf("IfindexNamed(%d, ac-a0) = true after the delete", a)
		}

		a = add("ac-a0")
		b := add("ac-b0")
		var asked []string
		resolve := func(n string) (uint32, error) { asked = append(asked, n); return ResolveByName(n) }
		m := NewManager()
		m.CacheResolved(IfindexNamed)
		for _, ac := range []AC{{"ac-a0", 0}, {"ac-b0", 0}} {
			if _, err := m.AddAC("tenant", ac); err != nil {
				t.Fatal(err)
			}
		}
		id, _ := m.IDForName("tenant")
		reconcile := func(wantA uint32, wantAsked ...string) {
			t.Helper()
			fp := &fakeProg{}
			if err := m.Reconcile(resolve, fp); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			slices.Sort(asked)
			if !slices.Equal(asked, wantAsked) {
				t.Errorf("resolver asked for %v, want %v", asked, wantAsked)
			}
			asked = nil
			want := map[bpf.IngressACKey]uint32{{Ifindex: wantA}: id, {Ifindex: b}: id}
			if len(fp.mapping) != len(want) || fp.mapping[bpf.IngressACKey{Ifindex: wantA}] != id || fp.mapping[bpf.IngressACKey{Ifindex: b}] != id {
				t.Errorf("mapping = %v, want %v", fp.mapping, want)
			}
		}
		reconcile(a, "ac-a0", "ac-b0")
		reconcile(a)
		del("ac-a0")
		a2 := add("ac-a0")
		if a2 == a {
			t.Fatalf("the recreated dummy got the old index %d", a)
		}
		reconcile(a2, "ac-a0")
	})
}
