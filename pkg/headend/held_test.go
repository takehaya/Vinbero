package headend

import (
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Applying outside a large held set touches only the non-held keys the apply
// names: zero map scans, zero owner reads on held keys, and held entries keep
// their restored values and leases until ReleaseHeld runs once.
func TestApplyOutsideHeldScalesWithDeclaredAndReleasesOnce(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	leases := r.Leases()

	const numHeld = 200
	initial := make([]Desired, 0, numHeld)
	for i := range numHeld {
		initial = append(initial, Desired{
			TriggerPrefix: fmt.Sprintf("10.10.%d.0/24", i),
			Entry:         entry(1),
		})
	}
	mustApply(t, r, ownerA, initial, -1)
	r.ForgetApplied(ownerA)

	held, err := r.LeaseHeld(ownerA, AFv4, initial)
	if err != nil {
		t.Fatal(err)
	}
	live := make(map[ID]bpf.HeadendEntry)
	dirtyLive := make(map[ID]bool)
	maps.takeWrites()
	maps.reads()

	// Empty declaration during the hold: zero map writes, all 200 held keys
	// and leases remain.
	waiting, res, dirty, err := r.ApplyOutsideHeld(ownerA, AFv4, held, live, dirtyLive, nil, 0, false, 250)
	if err != nil || dirty {
		t.Fatalf("err=%v dirty=%v", err, dirty)
	}
	if len(waiting) != 0 || res != (Result{}) {
		t.Fatalf("empty apply under hold: waiting=%d res=%+v", len(waiting), res)
	}
	wantWrites(t, maps)
	wantReads(t, maps, 1, 0) // one cached count of AFv6; zero scans of AFv4

	// Change one held key and add one key outside the held set: only the new key
	// is checked and written; the held key keeps its old value and waits, and
	// AFv6's count comes from the fresh record with zero scans.
	decl := []Desired{
		{TriggerPrefix: "10.10.0.0/24", Entry: entry(9)},
		{TriggerPrefix: "10.20.0.0/24", Entry: entry(5)},
	}
	waiting, res, dirty, err = r.ApplyOutsideHeld(ownerA, AFv4, held, live, dirtyLive, decl, 0, false, 250)
	if err != nil || dirty {
		t.Fatalf("err=%v dirty=%v", err, dirty)
	}
	if res != (Result{Created: 1, Unchanged: 1}) {
		t.Fatalf("apply under hold: res=%+v", res)
	}
	wantWrites(t, maps, "create v4 10.20.0.0/24")
	wantReads(t, maps, 0, 1)
	if got := maps.v4[ID{Prefix: "10.10.0.0/24"}]; got == nil || *got != *entry(1) {
		t.Fatalf("held key value changed during hold: %+v", got)
	}
	if w, ok := waiting[ID{Prefix: "10.10.0.0/24"}]; !ok || w != *entry(9) {
		t.Fatalf("waiting value not recorded: %+v (ok=%v)", w, ok)
	}
	if holder, ok := leases.HolderOf(AFv4.leaseKind(), "10.10.199.0/24"); !ok || holder != ownerA {
		t.Fatalf("omitted held key lost its lease during hold: holder=%q ok=%v", holder, ok)
	}

	// ReleaseHeld writes the waiting change, leaves unchanged keys untouched,
	// and prunes the 199 omitted held keys without scanning the map.
	releaseSet := []Desired{
		{TriggerPrefix: "10.10.0.0/24", Entry: entry(9)},
		{TriggerPrefix: "10.10.1.0/24", Entry: entry(1)},
		{TriggerPrefix: "10.20.0.0/24", Entry: entry(5)},
	}
	res, released, retryable, err := r.ReleaseHeld(ownerA, AFv4, held, live, false, releaseSet, 0, false, 250)
	if err != nil || !released || retryable {
		t.Fatalf("ReleaseHeld: released=%v retryable=%v err=%v", released, retryable, err)
	}
	if res != (Result{Updated: 1, Pruned: numHeld - 2, Unchanged: 2}) {
		t.Fatalf("ReleaseHeld res=%+v", res)
	}
	if got := maps.v4[ID{Prefix: "10.10.0.0/24"}]; got == nil || *got != *entry(9) {
		t.Fatalf("waiting value not written at release: %+v", got)
	}
	if _, still := maps.v4[ID{Prefix: "10.10.199.0/24"}]; still {
		t.Fatal("omitted held key remained in map after release")
	}
	if _, ok := leases.HolderOf(AFv4.leaseKind(), "10.10.199.0/24"); ok {
		t.Fatal("omitted held key kept its lease after release")
	}
}
