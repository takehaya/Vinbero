package vinbero

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
)

// The data plane's set of devices native XDP cannot redirect to follows the
// kernel: a bridge is in it, a veth is while its peer has no XDP program,
// and a deleted device leaves it.
func TestWatchRedirectTargets_Kernel(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "krt0", "krt0p")
	addVeth(t, "krt1", "krt1p")
	v := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"), "krt0")
	t.Cleanup(func() { _ = v.Close() })
	if err := v.WatchRedirectTargets(); err != nil {
		t.Fatalf("WatchRedirectTargets: %v", err)
	}
	ifindex := func(name string) int {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("LinkByName %s: %v", name, err)
		}
		return l.Attrs().Index
	}
	inSet := func(ifindex int) bool {
		var bits uint64
		if err := v.obj.RedirectTcDevMap.Lookup(uint32(ifindex/64), &bits); err != nil {
			t.Fatal(err)
		}
		return bits>>(ifindex%64)&1 != 0
	}
	waitFor := func(what string, ifindex int, want bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if inSet(ifindex) == want {
				return
			}
		}
		t.Fatalf("%s: in the set %v, want %v", what, !want, want)
	}

	krt1 := ifindex("krt1")
	waitFor("veth whose peer has no XDP program", krt1, true)

	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "krtbr"}}); err != nil {
		t.Fatal(err)
	}
	br := ifindex("krtbr")
	waitFor("bridge made after the start", br, true)

	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.XDP, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2 /* XDP_PASS */), asm.Return()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	x, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: ifindex("krt1p"), Flags: link.XDPDriverMode})
	if err != nil {
		t.Fatalf("native XDP on krt1p: %v", err)
	}
	waitFor("veth whose peer has a native XDP program", krt1, false)
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor("veth whose peer's XDP program went", krt1, true)

	l, _ := netlink.LinkByName("krtbr")
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	waitFor("deleted bridge", br, false)
}

// A port attached in native XDP is in the data plane's set of native ports
// until it is detached; a port in generic XDP is not: its redirects are not
// handed to tc.
func TestNativeIngressBit_Kernel(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kni0", "kni0p")
	addVeth(t, "kni1", "kni1p")
	v := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = v.Close() })
	native := func(name string) bool {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		i := l.Attrs().Index
		var bits uint64
		if err := v.obj.RedirectNativeInMap.Lookup(uint32(i/64), &bits); err != nil {
			t.Fatal(err)
		}
		return bits>>(i%64)&1 != 0
	}
	if _, err := v.AttachDevice("kni0", "driver"); err != nil {
		t.Fatalf("attach kni0 in driver mode: %v", err)
	}
	if _, err := v.AttachDevice("kni1", "generic"); err != nil {
		t.Fatalf("attach kni1 in generic mode: %v", err)
	}
	if !native("kni0") || native("kni1") {
		t.Fatalf("native bits: kni0 %v (want true), kni1 %v (want false)", native("kni0"), native("kni1"))
	}
	if err := v.DetachDevice("kni0"); err != nil {
		t.Fatal(err)
	}
	if native("kni0") {
		t.Fatal("kni0 still in the native set after its detach")
	}
}
