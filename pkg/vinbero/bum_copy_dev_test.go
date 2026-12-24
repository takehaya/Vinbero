package vinbero

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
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
	if err := v.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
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
	if got := pins.attached(); !slices.Equal(got, want) {
		t.Fatalf("after the restart: attached %v, want %v", got, want)
	}
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	if len(ops.calls) == 0 || ops.calls[0] != "replace tc:99" {
		t.Fatalf("replaced %v, want the copy device's program first", ops.calls)
	}
	if v2.bumDev == nil || v2.bumDev.taken {
		t.Fatalf("copy device after TakeOverPrograms: %+v", v2.bumDev)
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
