package cni

import (
	"context"
	"errors"
	"slices"
	"testing"

	"connectrpc.com/connect"
)

const testBinding = `,"rd":"65000:100","rts":[{"family":"vpnv4","rt":"65000:100"}],"locator":"LOC1"`

// A VRF that ADD created for a binding vinberod refuses goes again, so the
// corrected configuration, perhaps with another tableId, starts clean. One
// that was there before, in vinberod or only in the kernel (vinberod adopts
// it), one another pod already uses, and one whose binding may have been made
// by a vinberod that did not answer, stay.
func TestRefusedBindingDeletesTheCreatedVRF(t *testing.T) {
	refused := errors.New("unknown locator")
	for _, tc := range []struct {
		name       string
		set        func(r *recorder, d *fakeDaemon)
		wantDelete bool
	}{
		{"created here", func(_ *recorder, d *fakeDaemon) { d.bindErr = refused }, true},
		{"known before", func(_ *recorder, d *fakeDaemon) { d.bindErr, d.known = refused, true }, false},
		{"a kernel VRF before", func(r *recorder, d *fakeDaemon) {
			d.bindErr, r.links = refused, map[string]bool{"tenant-a": true}
		}, false},
		{"used by another pod", func(r *recorder, d *fakeDaemon) { d.bindErr, r.vrfPorts = refused, true }, false},
		{"made again by somebody else", func(r *recorder, d *fakeDaemon) {
			d.bindErr, r.vrfErr, r.vrfErrAfter = refused, errors.New("made again outside Vinbero"), 1
		}, false},
		{"no answer", func(_ *recorder, d *fakeDaemon) {
			d.bindErr = connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
		}, false},
		{"not created", func(r *recorder, _ *fakeDaemon) { r.fail = "rpc vrf-create" }, false},
		{"later failure", func(r *recorder, _ *fakeDaemon) { r.fail = "rpc ac-add" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, _ := newTestPlugin(t, "10.100.1.5/24")
			tc.set(r, p.Daemon("").(*fakeDaemon))
			_ = captureStderr(t, func() {
				if _, err := p.Add(testArgs("c1", "tenant-a", 100, testBinding)); err == nil {
					t.Error("ADD succeeded")
				}
			})
			if got := slices.Contains(r.calls, "rpc vrf-delete tenant-a"); got != tc.wantDelete {
				t.Errorf("VRF deleted = %v, want %v: %v", got, tc.wantDelete, r.calls)
			}
		})
	}
}

// A VRF whose device is not what vinberod has is not bound: the binding
// would advertise the routes of the device's table.
func TestChangedVRFDeviceIsNotBound(t *testing.T) {
	for _, ready := range []bool{true, false} {
		p, r, _ := newTestPlugin(t, "10.100.1.5/24")
		p.Daemon("").(*fakeDaemon).ready = ready
		r.vrfErr = errors.New("made again outside Vinbero")
		if _, err := p.Add(testArgs("c1", "tenant-a", 100, testBinding)); !errors.Is(err, r.vrfErr) {
			t.Errorf("ready %v: ADD = %v, want %v", ready, err, r.vrfErr)
		}
		if callIndex(r.calls, "rpc vrf-bgp-bind") >= 0 || callIndex(r.calls, "enslave") >= 0 {
			t.Errorf("ready %v: calls %v, want neither a bind nor an enslave", ready, r.calls)
		}
	}
}
