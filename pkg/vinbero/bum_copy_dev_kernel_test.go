package vinbero

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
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
