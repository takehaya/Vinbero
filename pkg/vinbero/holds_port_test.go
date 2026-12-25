package vinbero

import (
	"path/filepath"
	"testing"
)

// HoldsPort answers for an ifindex vinberod's XDP is on: not for one
// without an attachment, nor for one whose XDP link the kernel took off
// (another interface has the ifindex of a deleted one), and for one whose
// detach is unconfirmed.
func TestHoldsPort(t *testing.T) {
	ops := newFakeLinkOps("veth1", "veth2")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", "generic"); err != nil {
		t.Fatal(err)
	}
	idx := uint32(ops.ifindexes["veth1"])
	other := uint32(ops.ifindexes["veth2"])
	for _, tc := range []struct {
		why     string
		ifindex uint32
		reused  bool
		want    bool
	}{
		{"attached", idx, false, true},
		{"not attached", other, false, false},
		{"ifindex of another interface now", idx, true, false},
	} {
		ops.reused = map[int]bool{int(idx): tc.reused}
		if got, err := v.HoldsPort(tc.ifindex); err != nil || got != tc.want {
			t.Errorf("%s: HoldsPort(%d) = %t, %v; want %t", tc.why, tc.ifindex, got, err, tc.want)
		}
	}
	// A detach whose link may still be on is taken as on.
	v.uncertainAttach = map[string]uint32{"veth2": other}
	if got, err := v.HoldsPort(other); err != nil || !got {
		t.Errorf("unconfirmed detach: HoldsPort(%d) = %t, %v; want true", other, got, err)
	}
}
