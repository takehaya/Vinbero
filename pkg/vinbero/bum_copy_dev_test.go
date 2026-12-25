package vinbero

import (
	"errors"
	"net"
	"path/filepath"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// The copy device gets its TC program before any device, and without
// graceful restart its link and the device go when the daemon stops.
func TestBumCopyDev_AttachedFirstAndRemovedOnStop(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	ops.copyDev = 99
	v := newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if want := []string{"attach tc:99", "attach tc:10", "attach xdp:10"}; !slices.Equal(ops.calls, want) {
		t.Fatalf("calls %v, want %v", ops.calls, want)
	}
	if v.bumNamed != 99 {
		t.Fatalf("copy device named %d, want 99", v.bumNamed)
	}
	if err := v.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}
	if v.bumNamed != 0 {
		t.Fatalf("copy device still named %d after the stop", v.bumNamed)
	}
	if ops.live() != 0 || ops.removed != 1 {
		t.Errorf("after the stop: %d links open, copy device removed %d times; want 0 and 1", ops.live(), ops.removed)
	}
}

// A copy device that cannot be made does not stop the start.
func TestBumCopyDev_UnavailableDoesNotStopTheStart(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	v := newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if v.bumDev != nil {
		t.Fatalf("copy device recorded without one")
	}
	if err := v.closeAllDevices(); err != nil || ops.live() != 0 {
		t.Fatalf("closeAllDevices: %v, %d links open", err, ops.live())
	}

	// Nor does a TC program that cannot be attached to it; the device made
	// for it goes again.
	ops.copyDev, ops.copyCreated, ops.tcErr = 99, true, errors.New("no TCX")
	if err := v.AttachConfigDevices(); err == nil {
		t.Fatal("AttachConfigDevices attached eth0 without its TC program")
	}
	if v.bumDev != nil {
		t.Fatalf("copy device recorded without its TC program")
	}
	if ops.removed != 1 {
		t.Fatalf("copy device made for the failed attach removed %d times, want 1", ops.removed)
	}
}

// An interface that takes the copy device's ifindex is not the copy device.
func TestBumCopyDev_IfindexTakenOver(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	ops.copyDev = 99
	v := newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	other := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Index: 99, Name: "veth9", Flags: net.FlagUp, NetNsID: -1}}
	v.sweepBumCopyDev(&countingLinkLookup{byIndex: map[int]netlink.Link{99: other}})
	if v.bumDev != nil || v.bumNamed != 0 || ops.open["tc:99"] != 0 {
		t.Fatalf("copy device kept on another interface: %+v, named %d, %d links", v.bumDev, v.bumNamed, ops.open["tc:99"])
	}
}

// DeviceService does not put XDP on the copy device.
func TestBumCopyDev_NotAttachable(t *testing.T) {
	ops := newFakeLinkOps("eth0", bumCopyDevName)
	ops.copyDev = ops.ifindexes[bumCopyDevName]
	v := newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if _, err := v.AttachDevice(bumCopyDevName, "generic"); !errors.Is(err, ErrReservedDevice) {
		t.Fatalf("AttachDevice(%s): %v, want ErrReservedDevice", bumCopyDevName, err)
	}
	if n := ops.open["xdp:11"]; n != 0 {
		t.Fatalf("%d XDP links on the copy device", n)
	}

	// Nor on another vinberod's, which this one does not use.
	ops = newFakeLinkOps("eth0", bumCopyDevName)
	ops.copyMarked = true
	v = newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if _, err := v.AttachDevice(bumCopyDevName, "generic"); !errors.Is(err, ErrReservedDevice) {
		t.Fatalf("AttachDevice(%s) without a copy device of its own: %v, want ErrReservedDevice", bumCopyDevName, err)
	}
	ops.ifindexes["alt"] = ops.ifindexes[bumCopyDevName] // an altname
	if _, err := v.AttachDevice("alt", "generic"); !errors.Is(err, ErrReservedDevice) {
		t.Fatalf("AttachDevice by another name of the copy device: %v, want ErrReservedDevice", err)
	}

	// An interface of that name vinberod did not mark attaches as before,
	// from the config too.
	ops = newFakeLinkOps("eth0", bumCopyDevName)
	v = newTestVinbero(t, ops, "", "eth0", bumCopyDevName)
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices with an interface named %s: %v", bumCopyDevName, err)
	}
	if ops.open["xdp:11"] != 1 {
		t.Fatalf("interface named %s not attached", bumCopyDevName)
	}
}

// downLookup is a linkLookup that brings links down, as *netlink.Handle.
type downLookup struct {
	*countingLinkLookup
	downs int
}

func (d *downLookup) LinkSetDown(netlink.Link) error {
	d.downs++
	return nil
}

// A copy device deleted while the daemon runs is forgotten: its link
// closes, and the stop does not delete it again.
func TestBumCopyDev_DeletedAtRuntime(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	ops.copyDev = 99
	v := newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if v.bumCopyDevDeleted(10) {
		t.Fatal("eth0's deletion taken for the copy device's")
	}
	if !v.bumCopyDevDeleted(99) {
		t.Fatal("the copy device's deletion not recognised")
	}
	if v.bumDev != nil || ops.open["tc:99"] != 0 {
		t.Fatalf("copy device kept after its deletion: %+v, %d links", v.bumDev, ops.open["tc:99"])
	}
	if err := v.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}
	if ops.removed != 0 || ops.live() != 0 {
		t.Fatalf("after the stop: copy device removed %d times, %d links open", ops.removed, ops.live())
	}
}

// Under graceful restart the copy device's link stays pinned with the
// devices' links, the next process takes it over, keeps it through the
// sweep and replaces its program before the devices'.
func TestBumCopyDev_GracefulRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth0")
	ops.copyDev = 99
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}
	want := []string{"tc:10", "tc:99", "xdp:10"}
	if got := pins.attached(); !slices.Equal(got, want) || ops.removed != 0 {
		t.Fatalf("after the stop: attached %v (want %v), copy device removed %d times", got, want, ops.removed)
	}

	ops.calls = nil
	v2 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices: %v", err)
	}
	if len(ops.calls) != 0 {
		t.Fatalf("the restart attached or replaced %v before TakeOverPrograms", ops.calls)
	}
	// The earlier process's program on the copy device reads its own maps:
	// the device is named once this process's program runs on it.
	if v2.bumNamed != 0 {
		t.Fatalf("copy device named %d before its program was replaced", v2.bumNamed)
	}
	if got := pins.attached(); !slices.Equal(got, want) {
		t.Fatalf("after the restart: attached %v, want %v", got, want)
	}
	core, logs := observer.New(zap.InfoLevel)
	v2.logger = zap.New(core)
	// The earlier programs on the ACs clone into the copy device until
	// theirs are replaced: this process's program there must find the
	// device named when it starts, or it does not take their copies.
	var namedAtReplace uint32
	ops.onReplace = func(name string) {
		if name == "tc:99" {
			namedAtReplace = v2.bumNamed
		}
	}
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	// The log counts the devices, which operators and the graceful-restart
	// example read; the copy device is not one of them.
	done := logs.FilterMessageSnippet("programs now run on the devices taken over").All()
	if len(done) != 1 || done[0].ContextMap()["devices"] != int64(1) || done[0].ContextMap()["copy_device"] != true {
		t.Fatalf("takeover log %+v, want devices=1 and copy_device=true", done)
	}
	if len(ops.calls) == 0 || ops.calls[0] != "replace tc:99" {
		t.Fatalf("replaced %v, want the copy device's program first", ops.calls)
	}
	if v2.bumDev == nil || v2.bumDev.taken || v2.bumNamed != 99 {
		t.Fatalf("copy device after TakeOverPrograms: %+v, named %d", v2.bumDev, v2.bumNamed)
	}
	if namedAtReplace != 99 {
		t.Errorf("copy device named %d when its program was replaced, want 99", namedAtReplace)
	}
}

// A device whose TC program starts during a graceful restart, before
// TakeOverPrograms, takes the copy device over first: its copies need it.
func TestBumCopyDev_GracefulRestartNewDeviceTakesItOverFirst(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth0", "eth1")
	ops.copyDev = 99
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}

	ops.calls = nil
	v2 := newPinnedVinbero(t, ops, pins, statePath, "eth0", "eth1")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if want := []string{"replace tc:99", "attach tc:11", "attach xdp:11"}; !slices.Equal(ops.calls, want) {
		t.Fatalf("calls %v, want %v", ops.calls, want)
	}
	if v2.bumDev == nil || v2.bumDev.taken || v2.bumNamed != 99 {
		t.Fatalf("copy device after the new device's attach: %+v, named %d", v2.bumDev, v2.bumNamed)
	}
}

// A copy device that another program also runs on (a second vinberod in
// the namespace) is not used, nor one whose link graceful restart cannot
// pin.
func TestBumCopyDev_NotUsedSharedOrUnpinned(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	ops.copyDev, ops.copyOthers = 99, 1
	v := newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if v.bumDev != nil || v.bumNamed != 0 || ops.open["tc:99"] != 0 {
		t.Fatalf("shared copy device used: %+v, named %d, %d links", v.bumDev, v.bumNamed, ops.open["tc:99"])
	}
	if err := v.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}

	ops = newFakeLinkOps("eth0")
	ops.copyDev = 99
	pins := newFakePins(ops)
	pins.pinErr = map[string]error{pinTCX: errors.New("bpffs full")}
	v = newPinnedVinbero(t, ops, pins, filepath.Join(t.TempDir(), "state.json"), "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if v.bumDev != nil || v.bumNamed != 0 || ops.open["tc:99"] != 0 {
		t.Fatalf("unpinned copy device used: %+v, named %d, %d links", v.bumDev, v.bumNamed, ops.open["tc:99"])
	}
}

// A copy device brought down or given an XDP program takes no copies until
// it is usable again; a deletion the watch missed is caught by its sweep.
func TestBumCopyDev_ChangedAndSweptAtRuntime(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	ops.copyDev = 99
	v := newTestVinbero(t, ops, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	dev := func(flags net.Flags, xdp bool) netlink.Link {
		a := netlink.LinkAttrs{Index: 99, Name: bumCopyDevName, Alias: bumCopyDevAlias, Flags: flags, NetNsID: -1}
		if xdp {
			a.Xdp = &netlink.LinkXdp{Attached: true}
		}
		return &netlink.Veth{LinkAttrs: a}
	}
	for _, c := range []struct {
		what  string
		l     netlink.Link
		named uint32
	}{
		{"down", dev(0, false), 0},
		{"up", dev(net.FlagUp, false), 99},
		{"with XDP", dev(net.FlagUp, true), 0},
		{"without XDP", dev(net.FlagUp, false), 99},
	} {
		v.bumCopyDevChanged(c.l)
		if v.bumNamed != c.named {
			t.Fatalf("%s: copy device named %d, want %d", c.what, v.bumNamed, c.named)
		}
	}

	// Its peer brought up, under any name, is brought down again, by the
	// watch and by the sweep, through the watch's handle.
	peer := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Index: 98, Name: "renamed", ParentIndex: 99, Flags: net.FlagUp, NetNsID: -1}}
	up := dev(net.FlagUp, false)
	up.Attrs().ParentIndex = 98
	h := &downLookup{countingLinkLookup: &countingLinkLookup{byIndex: map[int]netlink.Link{99: up, 98: peer}}}
	v.bumCopyPeerChanged(h, peer)
	v.sweepBumCopyDev(h)
	if v.bumDev == nil || v.bumNamed != 99 {
		t.Fatalf("sweep: copy device %+v, named %d", v.bumDev, v.bumNamed)
	}
	if h.downs != 2 {
		t.Fatalf("peer brought down %d times, want 2", h.downs)
	}
	// A VLAN device on top of the copy device is not its peer.
	v.bumCopyPeerChanged(h, &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 97, ParentIndex: 99, Flags: net.FlagUp, NetNsID: -1}})
	if h.downs != 2 {
		t.Fatalf("a VLAN device on the copy device brought down")
	}

	// Its TCX link detached behind vinberod's back, as the sweep reads it.
	// The sweep reads the link under v.devMu, so a takeover cannot close
	// or replace it meanwhile.
	ops.linkLocked = func() bool {
		if v.devMu.TryLock() {
			v.devMu.Unlock()
			return false
		}
		return true
	}
	ops.copyDetached = true
	v.sweepBumCopyDev(h)
	if v.bumNamed != 0 {
		t.Fatalf("copy device without vinberod's TCX link still named %d", v.bumNamed)
	}
	ops.copyDetached = false
	v.sweepBumCopyDev(h)
	if v.bumNamed != 99 {
		t.Fatalf("copy device named %d with its TCX link back, want 99", v.bumNamed)
	}
	if ops.unlockedReads != 0 {
		t.Fatalf("the sweep read the TCX link %d times without v.devMu", ops.unlockedReads)
	}
	v.sweepBumCopyDev(&countingLinkLookup{})
	if v.bumDev != nil || v.bumNamed != 0 || ops.open["tc:99"] != 0 {
		t.Fatalf("sweep kept a deleted copy device: %+v, named %d, %d links", v.bumDev, v.bumNamed, ops.open["tc:99"])
	}
}

// A copy device link whose program cannot be replaced is detached and
// attached anew, so the copies do not run an earlier process's program.
func TestBumCopyDev_GracefulRestartReplaceFails(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth0")
	ops.copyDev = 99
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}

	ops.calls = nil
	v2 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	ops.replaceErr = errors.New("replace refused")
	_ = v2.TakeOverPrograms()
	// A failed replace is not in ops.calls.
	if want := "attach tc:99"; len(ops.calls) == 0 || ops.calls[0] != want {
		t.Fatalf("calls %v, want %v first", ops.calls, want)
	}
	if v2.bumDev == nil || v2.bumDev.taken || ops.open["tc:99"] != 1 {
		t.Fatalf("copy device after the failed replace: %+v, %d links", v2.bumDev, ops.open["tc:99"])
	}
}

// A copy device the restart does not use keeps the earlier link on it until
// TakeOverPrograms replaced the earlier programs that clone into it.
func TestBumCopyDev_GracefulRestartKeepsTheEarlierLinkUntilTakeOver(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth0")
	ops.ifindexes[bumCopyDevName] = 99
	ops.copyDev = 99
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}

	ops.copyOthers = 1 // another vinberod's program joined it meanwhile
	v2 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices: %v", err)
	}
	if v2.bumDev != nil {
		t.Fatalf("shared copy device used: %+v", v2.bumDev)
	}
	if got := pins.attached(); !slices.Contains(got, "tc:99") {
		t.Fatalf("earlier copy device link swept before TakeOverPrograms: %v", got)
	}
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	if got := pins.attached(); slices.Contains(got, "tc:99") {
		t.Fatalf("earlier copy device link kept after TakeOverPrograms: %v", got)
	}
}

// An interface named vinbero-bum that vinberod did not mark, dropped from
// the config, loses its pinned links in the restart's sweep like any other.
func TestBumCopyDev_GracefulRestartSweepsAnUnmarkedNamesake(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth0", bumCopyDevName)
	ops.copyDev = 99
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, statePath, "eth0", bumCopyDevName)
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}
	v2 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices: %v", err)
	}
	for _, p := range pins.attached() {
		if p == "tc:11" || p == "xdp:11" {
			t.Fatalf("pinned links of the unmarked %s kept: %v", bumCopyDevName, pins.attached())
		}
	}
}
