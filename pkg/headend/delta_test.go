package headend

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
)

func put4(prefix string, seg byte) Change {
	return Change{Family: AFv4, Desired: Desired{TriggerPrefix: prefix, Entry: entry(seg)}}
}

func drop4(prefix string) Change {
	return Change{Family: AFv4, Desired: Desired{TriggerPrefix: prefix}, Remove: true}
}

// fullOf is a full callback that returns v4 and no v6, and counts its calls.
func fullOf(v4 []Desired, calls *int) func() ([]Desired, []Desired) {
	return func() ([]Desired, []Desired) {
		*calls++
		return v4, nil
	}
}

// deltaStart applies set in full through ApplyDelta and returns its stamp.
func deltaStart(t *testing.T, r *Reconciler, owner bpf.OwnerTag, set []Desired) Stamp {
	t.Helper()
	var calls int
	_, stamp, err := r.ApplyDelta(owner, 0, nil, -1, fullOf(set, &calls))
	if err != nil || calls != 1 || stamp == 0 {
		t.Fatalf("first apply: stamp %d, full called %d times, err %v", stamp, calls, err)
	}
	return stamp
}

// After a full apply, a delta writes and removes only what it names, after
// checking the owner of each key it writes, and reads no owner map. Naming
// an entry with the value it already has, or removing one the owner does
// not hold, changes nothing.
func TestApplyDeltaWritesOnlyTheChanges(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	stamp := deltaStart(t, r, ownerA, declare(1, 2, 3, 4))
	maps.takeWrites()
	maps.reads()

	var calls int
	changes := []Change{put4("10.0.0.2/32", 9), drop4("10.0.0.4/32"), put4("10.0.0.5/32", 5), put4("10.0.0.1/32", 1), drop4("10.0.0.8/32")}
	res, next, err := r.ApplyDelta(ownerA, stamp, changes, 100, fullOf(nil, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Error("a delta against a fresh record asked for the full set")
	}
	if res != (Result{Created: 1, Updated: 1, Pruned: 1, Unchanged: 1}) {
		t.Errorf("delta = %+v", res)
	}
	wantWrites(t, maps, "delete v4 10.0.0.4/32", "create v4 10.0.0.2/32", "create v4 10.0.0.5/32")
	wantReads(t, maps, 0, 2)
	if next == 0 || next == stamp {
		t.Errorf("stamp after the delta = %d, was %d", next, stamp)
	}
	// The record followed: the same set through ApplySet is a no-op diff.
	if res := mustApply(t, r, ownerA, append(declare(1, 9, 3), Desired{TriggerPrefix: "10.0.0.5/32", Entry: entry(5)}), 100); res != (Result{Unchanged: 4}) {
		t.Errorf("record after the delta = %+v", res)
	}
}

// A delta that changes nothing returns the stamp it was given and reads
// nothing.
func TestApplyDeltaWithNothingToDo(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	stamp := deltaStart(t, r, ownerA, declare(1, 2))
	maps.takeWrites()
	maps.reads()
	var calls int
	for _, changes := range [][]Change{nil, {put4("10.0.0.1/32", 1)}} {
		res, next, err := r.ApplyDelta(ownerA, stamp, changes, -1, fullOf(nil, &calls))
		if err != nil || next != stamp || calls != 0 || res.Total() != 0 {
			t.Errorf("%v: result %+v stamp %d (was %d) full %d err %v", changes, res, next, stamp, calls, err)
		}
	}
	wantWrites(t, maps)
	wantReads(t, maps, 0, 0)
}

// The delta is applied only against the records the caller's last apply
// left. Any change to the owner's records since -- another set apply, a
// forget, a write or prune outside the set -- or a stamp of zero applies
// the full set instead, as ApplySets does: against the maps when the
// records were dropped or are older than the full-apply interval, as a
// diff against them otherwise. Either way the owner converges.
func TestApplyDeltaFallsBackToTheFullSet(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*Reconciler, *fakeClock, Stamp) Stamp
		readMaps bool
	}{
		{"zero stamp", func(*Reconciler, *fakeClock, Stamp) Stamp { return 0 }, false},
		{"set apply", func(r *Reconciler, _ *fakeClock, s Stamp) Stamp {
			_, _ = r.ApplySet(ownerA, AFv4, declare(1, 2, 3), -1)
			return s
		}, false},
		{"forget", func(r *Reconciler, _ *fakeClock, s Stamp) Stamp { r.ForgetApplied(ownerA); return s }, true},
		{"prune owner", func(r *Reconciler, _ *fakeClock, s Stamp) Stamp { _, _ = r.PruneOwner(ownerA, AFv4); return s }, true},
		{"write outside the set", func(r *Reconciler, _ *fakeClock, s Stamp) Stamp {
			_ = r.CreateHeadendV4("10.0.0.7/32", entry(7), ownerA)
			return s
		}, true},
		{"delete outside the set", func(r *Reconciler, _ *fakeClock, s Stamp) Stamp {
			_ = r.DeleteHeadendV4("10.0.0.1/32", ownerA)
			return s
		}, true},
		{"interval", func(_ *Reconciler, c *fakeClock, s Stamp) Stamp { c.advance(DefaultFullApplyInterval); return s }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			maps := newCountedMaps()
			r, clock := newRecordingReconciler(t, maps)
			stamp := tc.change(r, clock, deltaStart(t, r, ownerA, declare(1, 2)))
			maps.takeWrites()
			maps.reads()

			var calls int
			want := declare(1, 2)
			res, next, err := r.ApplyDelta(ownerA, stamp, nil, -1, fullOf(want, &calls))
			if err != nil || calls != 1 || next == 0 {
				t.Fatalf("result %+v stamp %d full %d err %v", res, next, calls, err)
			}
			if s, _ := maps.reads(); (s > 0) != tc.readMaps {
				t.Errorf("the full apply read the owner map %d times", s)
			}
			for i, seg := range []byte{1, 2} {
				prefix := fmt.Sprintf("10.0.0.%d/32", i+1)
				if e, owner, ok := maps.v4Entry(prefix); !ok || owner != ownerA || e.Segments[0][15] != seg {
					t.Errorf("%s = %v %q %t", prefix, e, owner, ok)
				}
			}
			for _, prefix := range []string{"10.0.0.3/32", "10.0.0.7/32"} {
				if _, _, ok := maps.v4Entry(prefix); ok {
					t.Errorf("%s survived the full apply", prefix)
				}
			}
			// The full apply left records the next delta can use.
			if _, again, err := r.ApplyDelta(ownerA, next, []Change{put4("10.0.0.2/32", 8)}, -1, fullOf(nil, &calls)); err != nil || calls != 1 || again == 0 {
				t.Errorf("delta after the full apply: stamp %d full %d err %v", again, calls, err)
			}
		})
	}
}

// A refusal -- a bad change, a quota, another owner's key or lease --
// happens before anything is written, keeps the records, and returns the
// stamp it was given, so the caller's next apply is still a delta.
func TestApplyDeltaRefusesBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changes []Change
		quota   int
		prepare func(*Reconciler, *countedMaps)
		want    error
	}{
		{name: "bad prefix", changes: []Change{put4("10.0.0.300/32", 1)}, quota: -1},
		{name: "wrong family", changes: []Change{put4("fd00::1/128", 1)}, quota: -1},
		{name: "nil entry", changes: []Change{{Family: AFv4, Desired: Desired{TriggerPrefix: "10.0.0.5/32"}}}, quota: -1},
		{name: "named twice", changes: []Change{put4("10.0.0.5/32", 1), drop4("10.0.0.5/32")}, quota: -1},
		{name: "invalid family", changes: []Change{{Family: 7, Desired: Desired{TriggerPrefix: "10.0.0.5/32", Entry: entry(1)}}}, quota: -1},
		{name: "quota", changes: []Change{put4("10.0.0.5/32", 5), drop4("10.0.0.9/32")}, quota: 2, want: &ownership.QuotaError{}},
		{name: "operator entry", changes: []Change{put4("10.0.0.5/32", 5), drop4("10.0.0.1/32")}, quota: -1,
			prepare: func(_ *Reconciler, m *countedMaps) { _ = m.CreateHeadendV4In(0, "10.0.0.5/32", entry(7), bpf.OwnerRPC) },
			want:    bpf.ErrEntryOwnerMismatch},
		{name: "lease", changes: []Change{put4("10.0.0.5/32", 5), drop4("10.0.0.1/32")}, quota: -1,
			prepare: func(r *Reconciler, _ *countedMaps) {
				_ = r.leases.Acquire(ownership.LeaseHeadendV4, "10.0.0.5/32", ownerB)
			},
			want: ownership.ErrLeaseHeld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			maps := newCountedMaps()
			r, _ := newRecordingReconciler(t, maps)
			stamp := deltaStart(t, r, ownerA, declare(1, 2))
			if tc.prepare != nil {
				tc.prepare(r, maps)
			}
			maps.takeWrites()

			var calls int
			_, next, err := r.ApplyDelta(ownerA, stamp, tc.changes, tc.quota, fullOf(nil, &calls))
			if err == nil {
				t.Fatal("the delta was accepted")
			}
			var quota *ownership.QuotaError
			if _, isQuota := tc.want.(*ownership.QuotaError); isQuota && !errors.As(err, &quota) {
				t.Errorf("err = %v, want a quota error", err)
			} else if tc.want != nil && !isQuota && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if next != stamp || calls != 0 || ChangedMaps(err) {
				t.Errorf("stamp %d (was %d), full %d, changed maps %t after a refusal", next, stamp, calls, ChangedMaps(err))
			}
			wantWrites(t, maps)
			// The caller's next delta is applied as one, reading no owner map.
			maps.reads()
			if _, again, err := r.ApplyDelta(ownerA, next, []Change{put4("10.0.0.6/32", 6)}, -1, fullOf(nil, &calls)); err != nil || calls != 0 || again == 0 {
				t.Fatalf("delta after the refusal: stamp %d, full %d, err %v", again, calls, err)
			}
			wantReads(t, maps, 0, 1)
			// The records were kept: the same set through ApplySet is a diff.
			if res := mustApply(t, r, ownerA, append(declare(1, 2), Desired{TriggerPrefix: "10.0.0.6/32", Entry: entry(6)}), -1); res != (Result{Unchanged: 3}) {
				t.Errorf("records after the refusal = %+v", res)
			}
			if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV4, "10.0.0.5/32"); held && holder == ownerA {
				t.Error("a refused delta kept a lease")
			}
		})
	}
}

// A full apply that the quota refuses before writing keeps the records and
// returns the stamp it was given: once the records are fresh again the
// caller's next apply is a delta. One that fails after it wrote drops the
// records and returns zero.
func TestApplyDeltaFullRefusalKeepsTheStamp(t *testing.T) {
	maps := newCountedMaps()
	r, clock := newRecordingReconciler(t, maps)
	stamp := deltaStart(t, r, ownerA, declare(1, 2))
	clock.advance(DefaultFullApplyInterval)

	var calls int
	_, next, err := r.ApplyDelta(ownerA, stamp, []Change{put4("10.0.0.3/32", 3)}, 2, fullOf(declare(1, 2, 3), &calls))
	if err == nil || calls != 1 {
		t.Fatalf("full apply over the quota: full %d err %v", calls, err)
	}
	if next != stamp || r.stamp(ownerA) != stamp || ChangedMaps(err) {
		t.Fatalf("stamp %d, records %d after a refused full apply, was %d (%v)", next, r.stamp(ownerA), stamp, err)
	}

	maps.failCreate[ID{Prefix: "10.0.0.3/32"}] = true
	_, next, err = r.ApplyDelta(ownerA, next, []Change{put4("10.0.0.3/32", 3)}, -1, fullOf(declare(1, 2, 3), &calls))
	if err == nil || calls != 2 {
		t.Fatalf("full apply with a failing write: full %d err %v", calls, err)
	}
	if next != 0 || !ChangedMaps(err) {
		t.Errorf("stamp %d after a full apply that failed while writing (%v)", next, err)
	}
	if r.record(ownerA, AFv4) != nil || r.record(ownerA, AFv6) != nil {
		t.Error("records kept after a full apply that failed while writing")
	}

	// A refusal against records another apply has since changed hands
	// back the caller's own stamp, not theirs: the caller's next apply is
	// full.
	maps.failCreate = map[ID]bool{}
	stamp = deltaStart(t, r, ownerA, declare(1, 2))
	if _, err := r.ApplySet(ownerA, AFv4, declare(1, 2, 4), -1); err != nil {
		t.Fatal(err)
	}
	_, next, err = r.ApplyDelta(ownerA, stamp, []Change{put4("10.0.0.3/32", 3)}, 2, fullOf(declare(1, 2, 3), &calls))
	if err == nil || next != stamp || next == r.stamp(ownerA) {
		t.Fatalf("refused full apply after another apply: stamp %d, records %d, was %d, err %v", next, r.stamp(ownerA), stamp, err)
	}
	before := calls
	if _, _, err := r.ApplyDelta(ownerA, next, []Change{put4("10.0.0.3/32", 3)}, -1, fullOf(declare(1, 2, 3), &calls)); err != nil || calls != before+1 {
		t.Fatalf("apply after the refusal: full %d times, err %v", calls-before, err)
	}

	// The same with no record at all: dropping the records leaves no
	// stamp to change, and the caller's stamp is still not handed back.
	maps.failCreate = map[ID]bool{}
	stamp = deltaStart(t, r, ownerA, declare(1, 2))
	r.ForgetApplied(ownerA)
	maps.failCreate[ID{Prefix: "10.0.0.3/32"}] = true
	_, next, err = r.ApplyDelta(ownerA, stamp, []Change{put4("10.0.0.3/32", 3)}, -1, fullOf(declare(1, 2, 3), &calls))
	if err == nil {
		t.Fatal("full apply with a failing write and no record succeeded")
	}
	if next != 0 || !ChangedMaps(err) {
		t.Errorf("stamp %d after a full apply with no record that failed while writing (%v)", next, err)
	}
}

// The quota counts the owner's total after the delta: removals make room
// for additions in the same delta.
func TestApplyDeltaQuotaCountsTheResult(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	if _, err := r.ApplySets(ownerA, declare(1, 2), []Desired{{TriggerPrefix: "fd00::1/128", Entry: entry(1)}}, 3); err != nil {
		t.Fatal(err)
	}
	var calls int
	_, stamp, err := r.ApplyDelta(ownerA, 0, nil, 3, func() ([]Desired, []Desired) {
		calls++
		return declare(1, 2), []Desired{{TriggerPrefix: "fd00::1/128", Entry: entry(1)}}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ApplyDelta(ownerA, stamp, []Change{put4("10.0.0.3/32", 3)}, 3, fullOf(nil, &calls)); err == nil {
		t.Fatal("a fourth entry under a quota of 3 was accepted")
	}
	if _, _, err := r.ApplyDelta(ownerA, stamp, []Change{put4("10.0.0.3/32", 3), drop4("10.0.0.1/32")}, 3, fullOf(nil, &calls)); err != nil {
		t.Fatalf("a swap within the quota: %v", err)
	}
}

// A map operation that fails partway leaves part of the delta applied.
// The records no longer say what the owner holds, so they are dropped, the
// leases of keys never written are released, and the next apply is full
// and converges.
func TestApplyDeltaFailureAfterChangeAppliesNextInFull(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(*countedMaps)
	}{
		{"write", func(m *countedMaps) { m.failCreate[ID{Prefix: "10.0.0.6/32"}] = true }},
		{"remove", func(m *countedMaps) { m.failDelete[ID{Prefix: "10.0.0.4/32"}] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			maps := newCountedMaps()
			r, _ := newRecordingReconciler(t, maps)
			stamp := deltaStart(t, r, ownerA, declare(1, 2, 3, 4))
			tc.fail(maps)

			var calls int
			changes := []Change{put4("10.0.0.2/32", 9), drop4("10.0.0.4/32"), put4("10.0.0.5/32", 5), put4("10.0.0.6/32", 6)}
			_, next, err := r.ApplyDelta(ownerA, stamp, changes, -1, fullOf(nil, &calls))
			if err == nil {
				t.Fatal("expected the injected failure")
			}
			if next != 0 || r.record(ownerA, AFv4) != nil || r.record(ownerA, AFv6) != nil || !ChangedMaps(err) {
				t.Fatalf("stamp %d, records kept or not reported (%v) after a failure that changed the maps", next, err)
			}
			if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV4, "10.0.0.6/32"); held {
				t.Errorf("unwritten 10.0.0.6/32 kept a lease for %q", holder)
			}
			if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV4, "10.0.0.1/32"); !held || holder != ownerA {
				t.Error("a failure released the lease of an installed entry")
			}
			maps.mu.Lock()
			maps.failCreate, maps.failDelete = map[ID]bool{}, map[ID]bool{}
			maps.mu.Unlock()

			want := append(declare(1, 9, 3), Desired{TriggerPrefix: "10.0.0.5/32", Entry: entry(5)}, Desired{TriggerPrefix: "10.0.0.6/32", Entry: entry(6)})
			if _, _, err := r.ApplyDelta(ownerA, next, changes, -1, fullOf(want, &calls)); err != nil || calls != 1 {
				t.Fatalf("retry: full %d err %v", calls, err)
			}
			for prefix, seg := range map[string]byte{"10.0.0.1/32": 1, "10.0.0.2/32": 9, "10.0.0.3/32": 3, "10.0.0.5/32": 5, "10.0.0.6/32": 6} {
				if e, _, ok := maps.v4Entry(prefix); !ok || e.Segments[0][15] != seg {
					t.Errorf("%s = %v %t, want segment %d", prefix, e, ok, seg)
				}
			}
			if _, _, ok := maps.v4Entry("10.0.0.4/32"); ok {
				t.Error("retry left the removed entry")
			}
		})
	}
}

// Stamps belong to one owner: another owner's applies do not move them,
// and a stamp handed to one owner never matches another's records.
func TestApplyDeltaStampsArePerOwner(t *testing.T) {
	maps := newCountedMaps()
	r, clock := newRecordingReconciler(t, maps)
	a := deltaStart(t, r, ownerA, declare(1, 2))
	clock.advance(time.Second)
	b := deltaStart(t, r, ownerB, []Desired{{TriggerPrefix: "10.0.1.1/32", Entry: entry(1)}})
	if a == b {
		t.Fatalf("two owners got the same stamp %d", a)
	}
	var calls int
	if _, _, err := r.ApplyDelta(ownerA, a, []Change{put4("10.0.0.3/32", 3)}, -1, fullOf(nil, &calls)); err != nil || calls != 0 {
		t.Errorf("owner A after B's apply: full %d err %v", calls, err)
	}
	if _, _, err := r.ApplyDelta(ownerB, a, nil, -1, fullOf([]Desired{{TriggerPrefix: "10.0.1.1/32", Entry: entry(1)}}, &calls)); err != nil || calls != 1 {
		t.Errorf("owner B with A's stamp: full %d err %v", calls, err)
	}
}

// lookupFailMaps fails every v4 owner lookup while fail is set, and runs
// onV6Lookup at each v6 owner lookup: what another owner does between the
// ownership check and the lease acquisition.
type lookupFailMaps struct {
	*countedMaps
	fail       bool
	onV6Lookup func()
}

func (m *lookupFailMaps) GetHeadendV4OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	if m.fail {
		return "", false, errors.New("simulated owner lookup failure")
	}
	return m.countedMaps.GetHeadendV4OwnerIn(v, p)
}

func (m *lookupFailMaps) GetHeadendV6OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	if m.onV6Lookup != nil {
		m.onV6Lookup()
	}
	return m.countedMaps.GetHeadendV6OwnerIn(v, p)
}

// A refusal found late in the checks -- an owner lookup that fails, or a
// lease another owner holds in the second family after the first family's
// leases were taken -- still writes nothing, releases every lease the
// delta took, and keeps the records.
func TestApplyDeltaLateRefusalReleasesItsLeases(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*Reconciler, *lookupFailMaps)
		want    error
	}{
		{"owner lookup", func(_ *Reconciler, m *lookupFailMaps) { m.fail = true }, nil},
		{"second family lease", func(r *Reconciler, m *lookupFailMaps) {
			// Another owner takes the v6 key after it was checked, so the
			// v6 lease fails once the v4 ones are taken.
			m.onV6Lookup = func() { _ = r.leases.Acquire(ownership.LeaseHeadendV6, "fd00::5/128", ownerB) }
		}, ownership.ErrLeaseHeld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			maps := &lookupFailMaps{countedMaps: newCountedMaps()}
			r, _ := newRecordingReconciler(t, maps)
			stamp := deltaStart(t, r, ownerA, declare(1, 2))
			tc.prepare(r, maps)
			maps.takeWrites()

			var calls int
			changes := []Change{put4("10.0.0.5/32", 5), {Family: AFv6, Desired: Desired{TriggerPrefix: "fd00::5/128", Entry: entry(5)}}}
			_, next, err := r.ApplyDelta(ownerA, stamp, changes, -1, fullOf(nil, &calls))
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if next != stamp || calls != 0 {
				t.Errorf("stamp %d (was %d), full %d after a refusal", next, stamp, calls)
			}
			wantWrites(t, maps.countedMaps)
			if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV4, "10.0.0.5/32"); held {
				t.Errorf("10.0.0.5/32 kept a lease for %q", holder)
			}
			if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV6, "fd00::5/128"); held && holder == ownerA {
				t.Error("fd00::5/128 kept a lease for the refused owner")
			}
			if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV4, "10.0.0.1/32"); !held || holder != ownerA {
				t.Error("a refusal released the lease of an installed entry")
			}
			maps.fail, maps.onV6Lookup = false, nil
			if res := mustApply(t, r, ownerA, declare(1, 2), -1); res != (Result{Unchanged: 2}) {
				t.Errorf("records after the refusal = %+v", res)
			}
		})
	}
}

func TestApplyDeltaRemovesAboveALoweredQuota(t *testing.T) {
	m := newCountedMaps()
	r, _ := newRecordingReconciler(t, m)
	var calls int
	_, stamp, err := r.ApplyDelta(ownerA, 0, nil, 3, fullOf(declare(1, 2, 3), &calls))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ApplyDelta(ownerA, stamp, []Change{drop4("10.0.0.3/32"), put4("10.0.0.1/32", 9)}, 1, fullOf(nil, &calls)); err == nil {
		t.Fatal("allowed a changed value over quota")
	}
	res, _, err := r.ApplyDelta(ownerA, stamp, []Change{drop4("10.0.0.3/32")}, 1, fullOf(nil, &calls))
	if err != nil || res.Pruned != 1 || calls != 1 {
		t.Fatalf("shrink: %+v, %v, %d full calls", res, err, calls)
	}
}

// A group fallback still has to replace the group as a unit. Only a
// replacement that removes entries and changes nothing else may shrink
// above a lowered limit.
func TestApplyDeltaFallbackRefusesMixedChangesAboveQuota(t *testing.T) {
	m := newCountedMaps()
	r, _ := newRecordingReconciler(t, m)
	mustApply(t, r, ownerA, declare(1, 2, 3), 3)
	r.ForgetApplied(ownerA)
	calls := 0
	if res, _, err := r.ApplyDelta(ownerA, 0, nil, 1, fullOf(declare(7, 2), &calls)); err == nil || res.Pruned != 0 || ChangedMaps(err) {
		t.Fatalf("refused group: %+v, %v", res, err)
	}
	if res, _, err := r.ApplyDelta(ownerA, 0, nil, 1, fullOf(declare(1, 2), &calls)); err != nil || res.Pruned != 1 || calls != 2 {
		t.Fatalf("removal: %+v, %v", res, err)
	}
}

// Gone names the keys the owner no longer holds: deleted, or taken by
// another owner since. A key the owner still holds is not gone.
func TestGoneNamesTheKeysTheOwnerNoLongerHolds(t *testing.T) {
	r, _ := newRecordingReconciler(t, newCountedMaps())
	deltaStart(t, r, ownerA, declare(1, 2, 3))
	if err := r.DeleteHeadendV4("10.0.0.2/32", ownerA); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteHeadendV4("10.0.0.3/32", ownerA); err != nil {
		t.Fatal(err)
	}
	if err := r.CreateHeadendV4("10.0.0.3/32", entry(9), ownerB); err != nil {
		t.Fatal(err)
	}
	ids := []ID{{Prefix: "10.0.0.1/32"}, {Prefix: "10.0.0.2/32"}, {Prefix: "10.0.0.3/32"}}
	gone, err := r.Gone(ownerA, AFv4, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 2 || gone[ids[0]] || !gone[ids[1]] || !gone[ids[2]] {
		t.Errorf("gone = %v, want 10.0.0.2/32 and 10.0.0.3/32", gone)
	}
}
