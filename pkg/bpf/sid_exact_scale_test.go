package bpf

import (
	"errors"
	"fmt"
	"net/netip"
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

// The allocation check reads the keys that lie in the function range
// from an index of the map's keys, and the held keys that cover it by a
// lookup per prefix length. It used to walk the map, and every hold, once
// per address an allocator handed out.
func TestSidAddressUsableDoesNotWalkTheMap(t *testing.T) {
	const n, checks = 4000, 200
	m := sidScaleOps(t, n)
	count, walk := sidWalk(t, m)
	usable := func(fn string) error {
		return m.SidAddressUsable(netip.MustParsePrefix(fn), OwnerRPC, idB)
	}
	if err := usable("fd00:9::/64"); !errors.Is(err, ErrSIDHeld) {
		t.Fatalf("the range of %d stored SIDs: %v, want refused", n, err)
	}
	took := fastestOf3(func() {
		for i := range checks {
			if err := usable(fmt.Sprintf("fd00:9:0:%x::/64", 0x100+i)); err != nil {
				t.Fatalf("a free range under %s: %v", sidScaleCovering, err)
			}
		}
	})
	t.Logf("%d checks %v, one walk of %d keys %v", checks, took, count, walk)
	if took > 10*walk {
		t.Errorf("%d checks in a map of %d took %.1f walks", checks, count, float64(took)/float64(walk))
	}

	few := holdOps(t, holdTime, 0)
	many := holdOps(t, holdTime, 0)
	for i := range 100_000 {
		k := *mustKey(t, fmt.Sprintf("fd00:7:%x:%x::/64", i>>16, i&0xffff))
		if i < 1000 {
			few.sidHolds[k] = holdNow.Add(holdTime)
		}
		many.sidHolds[k] = holdNow.Add(holdTime)
	}
	// Enough checks that each run takes milliseconds, not microseconds.
	const holdChecks = 2000
	timeOf := func(m *MapOperations) time.Duration {
		return fastestOf3(func() {
			for i := range holdChecks {
				if err := m.SidAddressUsable(netip.MustParsePrefix(fmt.Sprintf("fd00:8:0:%x::/64", i)), OwnerRPC, idB); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	tFew, tMany := timeOf(few), timeOf(many)
	t.Logf("%d checks beside 1000 holds %v, beside 100000 holds %v", holdChecks, tFew, tMany)
	if tMany > 10*tFew {
		t.Errorf("%d checks took %v beside 100000 holds, %v beside 1000", holdChecks, tMany, tFew)
	}
}

// The index of the keys follows the writes made after it was built: an
// install, a hold, the end of a hold and a removal without one.
func TestSidAddressUsableFollowsWrites(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const fn, sid = "fd00:3:1:10::/64", "fd00:3:1:10::7/128"
	usable := func() error { return m.SidAddressUsable(netip.MustParsePrefix(fn), OwnerRPC, idB) }
	if err := usable(); err != nil {
		t.Fatalf("an empty map refuses: %v", err)
	}
	mustCreateAs(t, m, sid, OwnerRPC, idA)
	wantHeld(t, usable(), idA)
	if err := m.DeleteSidFunction(sid, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	err := usable()
	wantHeld(t, err, idA)
	var held *SIDHeldError
	if errors.As(err, &held) && held.Until.IsZero() {
		t.Errorf("a held key is refused as live: %v", err)
	}
	if err := m.ReleaseSidHold(sid); err != nil {
		t.Fatal(err)
	}
	if err := usable(); err != nil {
		t.Fatalf("after the hold ended: %v", err)
	}
	m.sidHoldTime = 0
	mustCreateAs(t, m, sid, OwnerRPC, idA)
	wantHeld(t, usable(), idA)
	if err := m.DeleteSidFunction(sid, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := usable(); err != nil {
		t.Fatalf("after a removal without a hold: %v", err)
	}
}

// A listing keeps only a walk no SID write came during. A walk reads each
// entry with a lookup after its key, and a SID removed between them was
// listed under its own key with the entry of the uN SID that covers it.
// The walk itself leaves sidLifecycle free.
func TestListSidFunctionsKeepsAWalkNoWriteCameDuring(t *testing.T) {
	m := holdOps(t, 0, 0)
	mustCreateAs(t, m, sidScaleCovering, OwnerRPC, idA)
	const narrow = "fd00:9::1/128"
	m.sidLifecycle.Lock()
	listed := make(chan error, 1)
	go func() {
		_, err := m.ListSidFunctions()
		listed <- err
	}()
	select {
	case err := <-listed:
		m.sidLifecycle.Unlock()
		t.Fatalf("the listing finished while a writer held sidLifecycle: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	m.sidLifecycle.Unlock()
	if err := <-listed; err != nil {
		t.Fatal(err)
	}

	for i := range 100 {
		mustCreateAs(t, m, fmt.Sprintf("fd00:9::%x/128", 0x100+i), OwnerRPC, idA)
	}
	steps, held := 0, 0
	sidListStep = func(LpmKeyV6) {
		steps++
		if !m.sidLifecycle.TryLock() {
			held++
			return
		}
		m.sidLifecycle.Unlock()
	}
	t.Cleanup(func() { sidListStep = nil })
	all, err := m.ListSidFunctions()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 101 || held != 0 {
		t.Errorf("listed %d SIDs, want 101; the lock was held at %d of %d keys of the walk", len(all), held, steps)
	}

	// The key the walk has just read is removed: that walk is not kept.
	var removed string
	sidListStep = func(key LpmKeyV6) {
		if removed == "" {
			removed = lpmKeyV6ToString(&key)
			if err := m.DeleteSidFunction(removed, OwnerRPC); err != nil {
				t.Error(err)
			}
		}
	}
	all, err = m.ListSidFunctions()
	sidListStep = nil
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := all[removed]; ok || len(all) != 100 {
		t.Errorf("listed %d SIDs after %s was removed during the walk, %s among them: %v", len(all), removed, removed, ok)
	}

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := m.CreateSidFunctionAs(narrow, &SidFunctionEntry{Action: actionEndX}, nil, OwnerRPC, idB); err != nil {
				done <- err
				return
			}
			if err := m.DeleteSidFunction(narrow, OwnerRPC); err != nil {
				done <- err
				return
			}
		}
	}()
	for range 2000 {
		all, err := m.ListSidFunctions()
		if err != nil {
			t.Error(err)
			break
		}
		if e, ok := all[narrow]; ok && e.Action != actionEndX {
			t.Errorf("%s listed with the entry %+v of %s", narrow, e, sidScaleCovering)
			break
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFreePluginAuxDoesNotWalkTheMap(t *testing.T) {
	const frees = 64
	m := sidScaleOps(t, 4000)
	tag := AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase)
	// Build the startup index before measuring steady-state frees.
	m.SetSIDReservations(nil, nil)
	count, walk := sidWalk(t, m)
	took := fastestOf3(func() {
		for range frees {
			idx, err := m.AllocPluginAux(tag)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.FreePluginAux(idx, tag); err != nil {
				t.Fatal(err)
			}
		}
	})
	if took > 10*walk {
		t.Errorf("%d frees in a map of %d took %.1f walks", frees, count, float64(took)/float64(walk))
	}
}
