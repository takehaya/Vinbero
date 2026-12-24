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

	// Nor does a TC program that cannot be attached to it.
	ops.copyDev, ops.tcErr = 99, errors.New("no TCX")
	if err := v.AttachConfigDevices(); err == nil {
		t.Fatal("AttachConfigDevices attached eth0 without its TC program")
	}
	if v.bumDev != nil {
		t.Fatalf("copy device recorded without its TC program")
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
