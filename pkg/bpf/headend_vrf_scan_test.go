package bpf

import (
	"fmt"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// The purge at the end of a VRF delete collects the VRF's keys without
// headendLifecycle and deletes them under it, so a writer of another VRF
// waits for the deletes, not for the walks of every VRF's keys.
func TestPurgeHeadendVRFsLetsWritersIn(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: the purge holds the lock for its walks")
	}
	m := headendTestOps(t)
	const n = 500
	for i := range n {
		for _, vrf := range []uint32{5, 6} {
			if err := m.CreateHeadendV4In(vrf, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
				t.Fatal(err)
			}
		}
	}
	steps, held := 0, 0
	headendVRFScanStep = func(*ebpf.Map, any) {
		steps++
		if !m.headendLifecycle.TryLock() {
			held++
			return
		}
		m.headendLifecycle.Unlock()
	}
	t.Cleanup(func() { headendVRFScanStep = nil })
	removed, err := m.PurgeHeadendVRFs(func(id uint32) bool { return id != 5 })
	if err != nil {
		t.Fatal(err)
	}
	if held != 0 {
		t.Errorf("the lock was held at %d of %d keys of the purge's walks", held, steps)
	}
	// An entry and its owner record are one key of each walk.
	if removed[5] != n || len(removed) != 1 {
		t.Errorf("removed %v, want %d of vrf 5 only", removed, n)
	}
	for vrf, want := range map[uint32]int{5: 0, 6: n} {
		refs, err := m.HeadendVRFRefs(vrf)
		if err != nil {
			t.Fatal(err)
		}
		if refs.Entries[foreignOwner] != want || len(refs.OwnerOnly) != 0 {
			t.Errorf("vrf %d after the purge: %+v, want %d entries", vrf, refs, want)
		}
	}
}

// The delete check counts each key of the VRF once. Its walk reads the
// maps without headendLifecycle and starts again from the first key when
// the key it stood on is deleted; the keys before it were counted twice.
func TestHeadendVRFRefsCountsEachKeyOnce(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: the count holds off the writers")
	}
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

// On a kernel whose NextKey is not exact, a walk that meets a key deleted
// under it may skip keys, so the checks of a VRF delete hold off the
// headend writers for their walks there; a check that skipped the VRF's
// last entry let the purge after it delete an entry of another producer.
func TestHeadendVRFChecksHoldTheLockWithoutExactNextKey(t *testing.T) {
	m := headendTestOps(t)
	for i := range 50 {
		if err := m.CreateHeadendV4In(5, fmt.Sprintf("10.0.%d.0/24", i), &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
			t.Fatal(err)
		}
	}
	exact := lpmNextKeyExact
	lpmNextKeyExact = func() bool { return false }
	t.Cleanup(func() { lpmNextKeyExact = exact })
	steps, free := 0, 0
	headendVRFScanStep = func(*ebpf.Map, any) {
		steps++
		if m.headendLifecycle.TryLock() {
			free++
			m.headendLifecycle.Unlock()
		}
	}
	t.Cleanup(func() { headendVRFScanStep = nil })
	if refs, err := m.HeadendVRFRefs(5); err != nil || refs.Entries[foreignOwner] != 50 {
		t.Fatalf("refs %+v %v, want 50 entries", refs, err)
	}
	if used, err := m.HeadendVRFInUse(5); err != nil || !used {
		t.Fatalf("in use %v %v, want true", used, err)
	}
	if steps == 0 || free != 0 {
		t.Errorf("the lock was free at %d of %d keys of the checks' walks", free, steps)
	}
}

// A writer that keeps deleting the key a walk stands on sends each NextKey
// back to the first key, so the walk would never end. It gives up after as
// many keys as the map holds, and the purge and the VRF checks walk again
// with the writers held off.
func TestHeadendVRFWalksEndUnderChurn(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: the walks hold the lock")
	}
	m := headendTestOps(t)
	const n = 20
	for i := range n {
		for _, vrf := range []uint32{5, 6} {
			if err := m.CreateHeadendV4In(vrf, fmt.Sprintf("10.0.%d.0/24", i), &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The writer moves the entry the walk stands on to the other half of
	// 10.0.0.0/15, whenever it can take the lock as the writers do.
	moves := 0
	headendVRFScanStep = func(walked *ebpf.Map, key any) {
		if walked != m.objs.HeadendV4Map || !m.headendLifecycle.TryLock() {
			return
		}
		defer m.headendLifecycle.Unlock()
		k := *key.(*HeadendV4Key)
		var e HeadendEntry
		if err := walked.Lookup(&k, &e); err != nil {
			return
		}
		if err := walked.Delete(&k); err != nil {
			t.Error(err)
			return
		}
		k.Addr[1] ^= 1
		if err := walked.Put(&k, &e); err != nil {
			t.Error(err)
		}
		moves++
	}
	t.Cleanup(func() { headendVRFScanStep = nil })
	// within runs f, which must end within 30 s after the churn made one
	// of its walks give up: more moves than the map holds keys.
	within := func(what string, f func() error) {
		t.Helper()
		before := moves
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s did not end after %d moves", what, moves)
		}
		if moves-before <= int(m.objs.HeadendV4Map.MaxEntries()) {
			t.Errorf("%s: %d moves; no walk met the churn it is to give up on", what, moves-before)
		}
	}
	var refs HeadendVRFRefs
	within("HeadendVRFRefs", func() (err error) { refs, err = m.HeadendVRFRefs(6); return err })
	total := 0
	for _, c := range refs.Entries {
		total += c
	}
	if total != n {
		t.Errorf("vrf 6 counted %d entries, want %d", total, n)
	}
	within("PurgeHeadendVRFs", func() error {
		_, err := m.PurgeHeadendVRFs(func(id uint32) bool { return id != 5 })
		return err
	})
	// vrf 5 has no key left: the check walks every key of vrf 6.
	var used bool
	within("HeadendVRFInUse", func() (err error) { used, err = m.HeadendVRFInUse(5); return err })
	if used {
		t.Error("vrf 5 is in use after the purge")
	}
}
