package cni

import (
	"slices"
	"testing"
)

// A VRF that ADD created for a binding vinberod refuses goes again, so the
// corrected configuration, perhaps with another tableId, starts clean. One
// that was there before stays, and so does one whose binding may have been
// made by a vinberod that did not answer.
func TestRefusedBindingDeletesTheCreatedVRF(t *testing.T) {
	const binding = `,"rd":"65000:100","rts":[{"family":"vpnv4","rt":"65000:100"}],"locator":"LOC1"`
	for _, tc := range []struct {
		name       string
		known      bool
		fail       string
		wantDelete bool
	}{
		{"created here", false, "rpc vrf-bgp-bind", true},
		{"known before", true, "rpc vrf-bgp-bind", false},
		{"not created", false, "rpc vrf-create", false},
		{"later failure", false, "rpc ac-add", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, _ := newTestPlugin(t, "10.100.1.5/24")
			p.Daemon("").(*fakeDaemon).known = tc.known
			r.fail = tc.fail
			if _, err := p.Add(testArgs("c1", "tenant-a", 100, binding)); err == nil {
				t.Fatal("ADD succeeded")
			}
			if got := slices.Contains(r.calls, "rpc vrf-delete tenant-a"); got != tc.wantDelete {
				t.Errorf("VRF deleted = %v, want %v: %v", got, tc.wantDelete, r.calls)
			}
		})
	}
}
