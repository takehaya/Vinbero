package bpf

import (
	"fmt"
	"testing"
	"time"
)

// sidScaleCovering is the uN SID that covers every SID sidScaleOps stores.
const sidScaleCovering = "fd00:9::/48"

// sidScaleOps is holdOps with room for n more SIDs, of which it stores n
// /128 SIDs under the uN SID sidScaleCovering, written to the map
// directly so that filling it does not depend on what is measured.
func sidScaleOps(t *testing.T, n int) *MapOperations {
	t.Helper()
	m := holdOps(t, 0, n+1024)
	mustCreateAs(t, m, sidScaleCovering, OwnerRPC, idA)
	for i := range n {
		if err := m.objs.SidFunctionMap.Put(mustKey(t, sidScalePrefix(i)), &SidFunctionEntry{Action: actionEndX}); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// sidScalePrefix is the i-th SID of sidScaleOps; a negative i is a SID
// under sidScaleCovering that is not stored.
func sidScalePrefix(i int) string {
	if i < 0 {
		return fmt.Sprintf("fd00:9:0:1::%x/128", -i)
	}
	return fmt.Sprintf("fd00:9::%x/128", i+1)
}

// sidWalk is how long one walk over the keys and entries of
// sid_function_map takes, as the exact checks used to make.
func sidWalk(t *testing.T, m *MapOperations) (int, time.Duration) {
	t.Helper()
	var count int
	took := fastestOf3(func() {
		var (
			key   LpmKeyV6
			entry SidFunctionEntry
		)
		count = 0
		iter := m.objs.SidFunctionMap.Iterate()
		for iter.Next(&key, &entry) {
			count++
		}
		if err := iter.Err(); err != nil {
			t.Fatal(err)
		}
	})
	return count, took
}

// An exact read of a SID checks its key in a few lookups. It used to walk
// the map whenever the lookup hit, which every SID under a uN SID does, so
// creating or deleting SIDs under one grew with the square of the map.
func TestSidExactReadDoesNotWalkTheMap(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: an exact read that hits walks the keys")
	}
	const n, reads = 4000, 200
	m := sidScaleOps(t, n)
	count, walk := sidWalk(t, m)
	took := fastestOf3(func() {
		for i := range reads {
			stored := sidScalePrefix(i * (n / reads))
			if e, ok, err := m.GetSidFunctionExact(stored); err != nil || !ok || e.Action != actionEndX {
				t.Fatalf("%s: %+v %v %v, want its own entry", stored, e, ok, err)
			}
			absent := sidScalePrefix(-i - 1)
			if e, ok, err := m.GetSidFunctionExact(absent); err != nil || ok {
				t.Fatalf("%s, covered by %s only: %+v %v %v, want none", absent, sidScaleCovering, e, ok, err)
			}
		}
	})
	t.Logf("%d exact reads %v, one walk of %d keys %v", 2*reads, took, count, walk)
	if took > 10*walk {
		t.Errorf("%d exact reads in a map of %d took %.1f walks", 2*reads, count, float64(took)/float64(walk))
	}
}

// A removal with a hold time frees the builtin aux of the SID once the
// held marker is written, in a few lookups. It used to count the aux
// references of every entry, a walk per removal on top of the exact read.
func TestSidHeldRemovalDoesNotWalkTheMap(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: an exact read that hits walks the keys")
	}
	const n, removals = 4000, 200
	m := sidScaleOps(t, n)
	m.sidHoldTime = holdTime
	nh := nexthopBytes(t, "fe80::1")
	prefix := func(i int) string { return fmt.Sprintf("fd00:9:0:2::%x/128", i+1) }
	idx := make([]uint32, removals)
	for i := range removals {
		if err := m.CreateSidFunctionAs(prefix(i), &SidFunctionEntry{Action: actionEndX}, NewSidAuxNexthop(nh), OwnerRPC, idA); err != nil {
			t.Fatal(err)
		}
		idx[i] = uint32(auxIndexOf(t, m, prefix(i)))
	}
	count, walk := sidWalk(t, m)
	start := time.Now()
	for i := range removals {
		if err := m.DeleteSidFunction(prefix(i), OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	took := time.Since(start)
	t.Logf("%d held removals %v, one walk of %d keys %v", removals, took, count, walk)
	for i := range removals {
		if e, ok, err := m.exactSidFunctionEntry(mustKey(t, prefix(i))); err != nil || !ok || e != heldSidEntry {
			t.Fatalf("%s: %+v %v %v, want the held marker", prefix(i), e, ok, err)
		}
		if owner := m.auxAlloc.OwnerOf(idx[i]); owner != "" {
			t.Fatalf("aux %d of %s still owned by %q after its removal", idx[i], prefix(i), owner)
		}
	}
	if took > 10*walk {
		t.Errorf("%d held removals in a map of %d took %.1f walks", removals, count, float64(took)/float64(walk))
	}
}
