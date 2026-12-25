package vinbero

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/vishvananda/netlink"
)

// renameLink renames an interface; the kernel refuses to rename one that
// is up, so it is set down for the rename and up again.
func renameLink(t *testing.T, from, to string) {
	t.Helper()
	l, err := netlink.LinkByName(from)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", from, err)
	}
	if err := netlink.LinkSetDown(l); err != nil {
		t.Fatalf("set %s down: %v", from, err)
	}
	if err := netlink.LinkSetName(l, to); err != nil {
		t.Fatalf("rename %s to %s: %v", from, to, err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatalf("set %s up: %v", to, err)
	}
}

// An attached veth that is renamed keeps XDP and TCX; the link watcher
// records the new name, and a restart attaches it under that name.
func TestWatchDevices_Kernel_Rename(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kdr0", "kdr0p")
	statePath := filepath.Join(t.TempDir(), "state.json")
	v := newKernelVinbero(t, statePath)
	if _, err := v.AttachDevice("kdr0", ""); err != nil {
		_ = v.Close()
		t.Fatalf("AttachDevice: %v", err)
	}
	if err := v.WatchDevices(); err != nil {
		_ = v.Close()
		t.Fatalf("WatchDevices: %v", err)
	}
	recorded := func(name string) bool {
		return slices.ContainsFunc(v.GetResourceManager().ListDevices(), func(d netresource.ManagedDevice) bool {
			return d.Name == name
		})
	}

	renameLink(t, "kdr0", "kdr0x")
	deadline := time.Now().Add(5 * time.Second)
	for !recorded("kdr0x") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !recorded("kdr0x") || recorded("kdr0") {
		_ = v.Close()
		t.Fatalf("state devices = %v, want kdr0x only", v.GetResourceManager().ListDevices())
	}
	if xdp, tc := attachedPrograms(t, "kdr0x"); !xdp || tc != 1 {
		_ = v.Close()
		t.Fatalf("the renamed veth: xdp=%v tcx=%d, want both attached", xdp, tc)
	}
	// Under the old name the device is not attached any more, and
	// detaching it changes nothing.
	if err := v.DetachDevice("kdr0"); err != nil {
		t.Errorf("DetachDevice(kdr0): %v", err)
	}
	if got := v.ListDevices(); len(got) != 1 || got[0].Name != "kdr0x" {
		t.Errorf("ListDevices = %+v, want kdr0x", got)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	v = newKernelVinbero(t, statePath)
	defer func() { _ = v.Close() }()
	if err := v.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices: %v", err)
	}
	if xdp, tc := attachedPrograms(t, "kdr0x"); !xdp || tc != 1 {
		t.Errorf("after the restart: xdp=%v tcx=%d, want both attached", xdp, tc)
	}
}
