package bpf

import (
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
)

// The delete check counts each key of the VRF once. Its walk reads the
// maps without headendLifecycle and starts again from the first key when
// the key it stood on is deleted; the keys before it were counted twice.
func TestHeadendVRFRefsCountsEachKeyOnce(t *testing.T) {
	m := headendTestOps(t)
	const n = 200
	for i := range n {
		if err := m.CreateHeadendV4In(5, fmt.Sprintf("10.0.%d.0/24", i), &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
			t.Fatal(err)
		}
	}
	seen := 0
	headendVRFScanStep = func(walked *ebpf.Map, key any) {
		if walked != m.objs.HeadendV4Map {
			return
		}
		if seen++; seen == n/2 { // a concurrent removal of the key the walk is on
			if err := walked.Delete(key); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { headendVRFScanStep = nil })
	refs, err := m.HeadendVRFRefs(5)
	if err != nil {
		t.Fatal(err)
	}
	if got := refs.Entries[foreignOwner]; got != n {
		t.Errorf("counted %d entries of %s, want the %d the walk met", got, foreignOwner, n)
	}
}
