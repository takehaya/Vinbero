package vinbero

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// The start makes the copy device, a veth whose peer is down, with the TC
// program and no XDP program, and names it to the data plane; the stop
// removes it.
func TestBumCopyDev_Kernel(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kcd0", "kcd0p")
	v := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"), "kcd0")
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = v.Close()
		}
	})

	xdp, tc := attachedPrograms(t, bumCopyDevName)
	if xdp || tc != 1 {
		t.Fatalf("copy device: xdp=%v tcx=%d, want no XDP and one TCX program", xdp, tc)
	}
	l, err := netlink.LinkByName(bumCopyDevName)
	if err != nil {
		t.Fatal(err)
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		t.Errorf("copy device is not up")
	}
	if l.Attrs().Alias != bumCopyDevAlias {
		t.Errorf("copy device alias %q, want %q", l.Attrs().Alias, bumCopyDevAlias)
	}
	peer, err := netlink.LinkByName(bumCopyPeerName)
	if err != nil {
		t.Fatal(err)
	}
	if peer.Attrs().Flags&net.FlagUp != 0 {
		t.Errorf("the copy device's peer is up")
	}
	var key, ifindex uint32
	if err := v.obj.TcBumCopyDevMap.Lookup(&key, &ifindex); err != nil {
		t.Fatal(err)
	}
	if int(ifindex) != l.Attrs().Index {
		t.Errorf("tc_bum_copy_dev_map = %d, want the copy device's ifindex %d", ifindex, l.Attrs().Index)
	}

	closed = true
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := netlink.LinkByName(bumCopyDevName); !errors.As(err, &netlink.LinkNotFoundError{}) {
		t.Errorf("copy device after the stop: %v, want it gone", err)
	}
}

// A copy device left behind with its peer up is reused with the peer down;
// one that another program also runs on is not used, and not deleted.
func TestBumCopyDev_KernelReuse(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kcd0", "kcd0p")
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: bumCopyDevName}, PeerName: bumCopyPeerName,
	}); err != nil {
		t.Fatal(err)
	}
	dev, err := netlink.LinkByName(bumCopyDevName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetAlias(dev, bumCopyDevAlias); err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.LinkByName(bumCopyPeerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(peer); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "state.json")
	v := newKernelVinbero(t, state, "kcd0")
	if peer, err = netlink.LinkByName(bumCopyPeerName); err != nil {
		t.Fatal(err)
	}
	if peer.Attrs().Flags&net.FlagUp != 0 {
		t.Errorf("the reused copy device's peer is up")
	}
	if v.bumDev == nil || v.bumNamed == 0 {
		t.Fatalf("left-behind copy device not reused: %+v, named %d", v.bumDev, v.bumNamed)
	}

	// Another daemon's program on the device.
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, -1 /* TCX_NEXT */), asm.Return()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	other, err := link.AttachTCX(link.TCXOptions{
		Program: prog, Attach: ebpf.AttachTCXIngress, Interface: v.bumDev.ifindex,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := netlink.LinkByName(bumCopyDevName); err != nil {
		t.Fatalf("copy device another program runs on deleted by the stop: %v", err)
	}
	v2 := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"), "kcd0")
	t.Cleanup(func() { _ = v2.Close() })
	if v2.bumDev != nil || v2.bumNamed != 0 {
		t.Fatalf("copy device another program runs on used: %+v, named %d", v2.bumDev, v2.bumNamed)
	}
	if _, tc := attachedPrograms(t, bumCopyDevName); tc != 1 {
		t.Fatalf("%d TCX programs on the copy device, want only the other one", tc)
	}
}

// The stop does not delete a copy device whose peer was moved to another
// namespace: deleting a veth deletes its peer too.
func TestBumCopyDev_KernelPeerMoved(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kcd0", "kcd0p")
	cur, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cur.Close() })
	other, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	if err := netns.Set(cur); err != nil {
		t.Fatal(err)
	}
	v := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"), "kcd0")
	peer, err := netlink.LinkByName(bumCopyPeerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(peer, int(other)); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := netlink.LinkByName(bumCopyDevName); err != nil {
		t.Fatalf("copy device whose peer is in another namespace deleted by the stop: %v", err)
	}
	h, err := netlink.NewHandleAt(other)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := h.LinkByName(bumCopyPeerName); err != nil {
		t.Fatalf("the peer in the other namespace: %v", err)
	}
}

// A lookup that fails right after the veth is made removes it again: left
// without its alias, every later start would refuse it and fall back to the
// source AC until an operator deleted it. Needs root.
func TestBumCopyDev_KernelLookupFailureRemovesTheVeth(t *testing.T) {
	withKernelNetns(t)
	orig := bumCopyLinkByName
	t.Cleanup(func() { bumCopyLinkByName = orig })
	calls := 0
	bumCopyLinkByName = func(name string) (netlink.Link, error) {
		if calls == 0 {
			calls++
			return nil, errors.New("injected lookup failure")
		}
		return netlink.LinkByName(name)
	}
	if _, err := addBumCopyDev(); err == nil {
		t.Fatal("addBumCopyDev succeeded with a failing lookup")
	}
	for _, name := range []string{bumCopyDevName, bumCopyPeerName} {
		if _, err := netlink.LinkByName(name); !errors.As(err, &netlink.LinkNotFoundError{}) {
			t.Errorf("%s left behind after the failed lookup: %v", name, err)
		}
	}
}
