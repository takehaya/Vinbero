package headend

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
)

// countedMaps counts the reads a diff apply exists to avoid -- owner map
// scans and per-key owner lookups -- and fails chosen writes.
type countedMaps struct {
	*vrfMaps
	mu                     sync.Mutex
	scans, lookups         int
	failCreate, failDelete map[ID]bool
}

func newCountedMaps() *countedMaps {
	return &countedMaps{vrfMaps: newVRFMaps(), failCreate: map[ID]bool{}, failDelete: map[ID]bool{}}
}

func (c *countedMaps) bump(n *int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	*n++
}

// reads returns the scans and lookups since the last call.
func (c *countedMaps) reads() (scans, lookups int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	scans, lookups = c.scans, c.lookups
	c.scans, c.lookups = 0, 0
	return scans, lookups
}

func (c *countedMaps) failing(m map[ID]bool, v uint32, p string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return m[ID{VRF: v, Prefix: masked(p)}]
}

func (c *countedMaps) ListHeadendV4OwnerIDs() (map[ID]bpf.OwnerTag, error) {
	c.bump(&c.scans)
	return c.vrfMaps.ListHeadendV4OwnerIDs()
}
func (c *countedMaps) ListHeadendV6OwnerIDs() (map[ID]bpf.OwnerTag, error) {
	c.bump(&c.scans)
	return c.vrfMaps.ListHeadendV6OwnerIDs()
}
func (c *countedMaps) GetHeadendV4OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	c.bump(&c.lookups)
	return c.vrfMaps.GetHeadendV4OwnerIn(v, p)
}
func (c *countedMaps) GetHeadendV6OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	c.bump(&c.lookups)
	return c.vrfMaps.GetHeadendV6OwnerIn(v, p)
}
func (c *countedMaps) CreateHeadendV4In(v uint32, p string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if c.failing(c.failCreate, v, p) {
		return fmt.Errorf("simulated write failure for %s", p)
	}
	return c.vrfMaps.CreateHeadendV4In(v, p, e, o)
}
func (c *countedMaps) DeleteHeadendV4In(v uint32, p string, o bpf.OwnerTag) error {
	if c.failing(c.failDelete, v, p) {
		return fmt.Errorf("simulated delete failure for %s", p)
	}
	return c.vrfMaps.DeleteHeadendV4In(v, p, o)
}

// tamper changes the v4 map behind the reconciler's back.
func (c *countedMaps) tamper(fn func(main map[ID]*bpf.HeadendEntry, owners map[ID]bpf.OwnerTag)) {
	c.vrfMaps.mu.Lock()
	defer c.vrfMaps.mu.Unlock()
	fn(c.v4, c.o4)
}

func (c *countedMaps) v4Entry(prefix string) (bpf.HeadendEntry, bpf.OwnerTag, bool) {
	c.vrfMaps.mu.Lock()
	defer c.vrfMaps.mu.Unlock()
	id := ID{Prefix: prefix}
	e, ok := c.v4[id]
	if !ok {
		return bpf.HeadendEntry{}, "", false
	}
	return *e, c.o4[id], true
}

// fakeClock is the reconciler's time, moved by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = f.t.Add(d)
}

func newRecordingReconciler(t *testing.T, maps MapOps) (*Reconciler, *fakeClock) {
	t.Helper()
	r, err := NewReconciler(maps, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r.mu.Lock()
	r.now = clock.now
	r.mu.Unlock()
	return r, clock
}

// declare is a v4 set of /32s 10.0.0.<i>, each entry's segment taken from
// segs (one per prefix, so a changed segment is a changed entry).
func declare(segs ...byte) []Desired {
	out := make([]Desired, len(segs))
	for i, seg := range segs {
		out[i] = Desired{TriggerPrefix: fmt.Sprintf("10.0.0.%d/32", i+1), Entry: entry(seg)}
	}
	return out
}

func mustApply(t *testing.T, r *Reconciler, owner bpf.OwnerTag, set []Desired, quota int) Result {
	t.Helper()
	res, err := r.ApplySet(owner, AFv4, set, quota)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return res
}

func wantWrites(t *testing.T, maps *countedMaps, want ...string) {
	t.Helper()
	if got := maps.takeWrites(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
}

func wantReads(t *testing.T, maps *countedMaps, scans, lookups int) {
	t.Helper()
	if s, l := maps.reads(); s != scans || l != lookups {
		t.Errorf("reads = %d scans %d owner lookups, want %d and %d", s, l, scans, lookups)
	}
}

// The first apply reads and writes everything. After it, a re-declaration
// of the same set touches nothing, and one that changes, adds and drops an
// entry deletes the dropped one first and then writes only the two others,
// each after checking its owner -- without scanning the owner map.
func TestReconcilerAppliesOnlyTheDifference(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)

	res := mustApply(t, r, ownerA, declare(1, 2, 3, 4), 100)
	if res.Created != 4 || res.Unchanged != 0 {
		t.Errorf("first apply = %+v, want 4 created", res)
	}
	wantWrites(t, maps, "create v4 10.0.0.1/32", "create v4 10.0.0.2/32", "create v4 10.0.0.3/32", "create v4 10.0.0.4/32")
	wantReads(t, maps, 2, 4) // the v4 owners, and v6 counted for the quota

	res = mustApply(t, r, ownerA, declare(1, 2, 3, 4), 100)
	if res != (Result{Unchanged: 4}) {
		t.Errorf("same set = %+v, want 4 unchanged", res)
	}
	wantWrites(t, maps)
	wantReads(t, maps, 0, 0)

	next := append(declare(1, 9, 3), Desired{TriggerPrefix: "10.0.0.5/32", Entry: entry(5)})
	res = mustApply(t, r, ownerA, next, 100)
	if res != (Result{Created: 1, Updated: 1, Pruned: 1, Unchanged: 2}) {
		t.Errorf("changed set = %+v", res)
	}
	wantWrites(t, maps, "delete v4 10.0.0.4/32", "create v4 10.0.0.2/32", "create v4 10.0.0.5/32")
	wantReads(t, maps, 0, 2)
	if e, owner, ok := maps.v4Entry("10.0.0.2/32"); !ok || owner != ownerA || e.Segments[0][15] != 9 {
		t.Errorf("changed entry = %v %q %t", e, owner, ok)
	}
	if _, _, ok := maps.v4Entry("10.0.0.4/32"); ok {
		t.Error("dropped entry is still installed")
	}
}

// The quota still covers the whole declaration on a diff, counting the
// family it does not declare from the record, and a refusal leaves the
// maps and the record as they were.
func TestReconcilerDiffEnforcesTheQuota(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	if _, err := r.ApplySet(ownerA, AFv6, []Desired{{TriggerPrefix: "fd00::1/128", Entry: entry(1)}}, 4); err != nil {
		t.Fatal(err)
	}
	mustApply(t, r, ownerA, declare(1, 2, 3), 4)
	maps.takeWrites()
	maps.reads()

	_, err := r.ApplySet(ownerA, AFv4, declare(1, 2, 3, 4), 4)
	var quota *ownership.QuotaError
	if !errors.As(err, &quota) || quota.Declared != 5 {
		t.Fatalf("over-quota diff = %v, want a quota error counting 5", err)
	}
	wantWrites(t, maps)
	wantReads(t, maps, 0, 0)
	// The record survived the refusal: the same set is still a no-op diff.
	if res := mustApply(t, r, ownerA, declare(1, 2, 3), 4); res != (Result{Unchanged: 3}) {
		t.Errorf("after refusal = %+v", res)
	}
	wantReads(t, maps, 0, 0)
}

// Ownership is enforced as before on a diff: a key it would add that
// another owner holds refuses all writes of new values, and so does
// a lease another owner holds on a key the diff
// would leave alone.
func TestReconcilerDiffEnforcesOwnership(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	mustApply(t, r, ownerA, declare(1, 2), -1)
	// An operator entry: in the map with its owner, no lease.
	if err := maps.CreateHeadendV4In(0, "10.0.0.3/32", entry(7), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	maps.takeWrites()

	_, err := r.ApplySet(ownerA, AFv4, declare(1, 5, 3), -1)
	if !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		t.Fatalf("declaring the operator's key = %v, want an owner mismatch", err)
	}
	wantWrites(t, maps) // not even the changed 10.0.0.2
	if _, owner, _ := maps.v4Entry("10.0.0.3/32"); owner != bpf.OwnerRPC {
		t.Errorf("operator entry owner = %q", owner)
	}

	if err := r.leases.Acquire(ownership.LeaseHeadendV4, "10.0.0.9/32", ownerB); err != nil {
		t.Fatal(err)
	}
	r.leases.Release(ownership.LeaseHeadendV4, "10.0.0.1/32", ownerA)
	if err := r.leases.Acquire(ownership.LeaseHeadendV4, "10.0.0.1/32", ownerB); err != nil {
		t.Fatal(err)
	}
	_, err = r.ApplySet(ownerA, AFv4, declare(1, 2), -1)
	if !errors.Is(err, ownership.ErrLeaseHeld) {
		t.Fatalf("unchanged key leased by another owner = %v, want a lease error", err)
	}
	wantWrites(t, maps)
}

// A write that fails partway leaves the maps holding part of the new set.
// The record no longer says what the owner holds, so it is dropped and the
// next declaration is applied in full, which reads the maps and converges.
func TestReconcilerFailureAfterChangeAppliesNextInFull(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(*countedMaps)
	}{
		{"write", func(m *countedMaps) { m.failCreate[ID{Prefix: "10.0.0.5/32"}] = true }},
		{"prune", func(m *countedMaps) { m.failDelete[ID{Prefix: "10.0.0.4/32"}] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			maps := newCountedMaps()
			r, _ := newRecordingReconciler(t, maps)
			mustApply(t, r, ownerA, declare(1, 2, 3, 4), -1)
			maps.takeWrites()
			maps.reads()

			tc.fail(maps)
			next := append(declare(1, 9, 3), Desired{TriggerPrefix: "10.0.0.5/32", Entry: entry(5)},
				Desired{TriggerPrefix: "10.0.0.6/32", Entry: entry(6)})
			if _, err := r.ApplySet(ownerA, AFv4, next, -1); err == nil {
				t.Fatal("expected the injected failure")
			}
			if r.record(ownerA, AFv4) != nil {
				t.Fatal("a failed apply kept its record")
			}
			for _, key := range []string{"10.0.0.6/32"} {
				if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV4, key); held {
					t.Errorf("unwritten %s kept a lease for %q", key, holder)
				}
			}
			if holder, held := r.leases.HolderOf(ownership.LeaseHeadendV4, "10.0.0.1/32"); !held || holder != ownerA {
				t.Error("a failure released the lease of an installed entry")
			}
			maps.mu.Lock()
			maps.failCreate, maps.failDelete = map[ID]bool{}, map[ID]bool{}
			maps.mu.Unlock()
			maps.takeWrites()
			maps.reads()

			res := mustApply(t, r, ownerA, next, -1)
			if res.Unchanged != 0 || res.Created+res.Updated != 5 {
				t.Errorf("retry = %+v, want a full rewrite of 5", res)
			}
			if s, _ := maps.reads(); s == 0 {
				t.Error("retry did not read the owner map")
			}
			for prefix, seg := range map[string]byte{"10.0.0.1/32": 1, "10.0.0.2/32": 9, "10.0.0.3/32": 3, "10.0.0.5/32": 5, "10.0.0.6/32": 6} {
				if e, _, ok := maps.v4Entry(prefix); !ok || e.Segments[0][15] != seg {
					t.Errorf("%s = %v %t, want segment %d", prefix, e, ok, seg)
				}
			}
			if _, _, ok := maps.v4Entry("10.0.0.4/32"); ok {
				t.Error("retry left the dropped entry")
			}
			if res := mustApply(t, r, ownerA, next, -1); res.Unchanged != 5 {
				t.Errorf("after the retry = %+v, want a no-op diff", res)
			}
		})
	}
}

// A reconciler starts with no record, as after a daemon restart over pinned
// maps: its first apply reads the maps, prunes what the owner holds and did
// not declare, and rewrites every declared entry. Only then do diffs start.
func TestReconcilerColdStartAppliesInFull(t *testing.T) {
	maps := newCountedMaps()
	for _, d := range declare(1, 2, 3) {
		if err := maps.CreateHeadendV4In(0, d.TriggerPrefix, d.Entry, ownerA); err != nil {
			t.Fatal(err)
		}
	}
	maps.takeWrites()
	r, _ := newRecordingReconciler(t, maps)

	res := mustApply(t, r, ownerA, declare(1, 2), -1)
	if res != (Result{Updated: 2, Pruned: 1}) {
		t.Errorf("cold apply = %+v", res)
	}
	wantWrites(t, maps, "delete v4 10.0.0.3/32", "create v4 10.0.0.1/32", "create v4 10.0.0.2/32")
	if res := mustApply(t, r, ownerA, declare(1, 2), -1); res != (Result{Unchanged: 2}) {
		t.Errorf("second apply = %+v", res)
	}
	wantWrites(t, maps)
}

// A diff cannot see an entry changed behind the reconciler's back. The
// first declaration after the full-apply interval is applied in full, and
// that repairs a deleted entry, a rewritten one, and one written under the
// owner's tag that it never declared.
func TestReconcilerRepairsDriftAtTheFullApplyInterval(t *testing.T) {
	maps := newCountedMaps()
	r, clock := newRecordingReconciler(t, maps)
	r.SetFullApplyInterval(time.Minute)
	set := declare(1, 2, 3)
	mustApply(t, r, ownerA, set, -1)
	maps.takeWrites()

	maps.tamper(func(main map[ID]*bpf.HeadendEntry, owners map[ID]bpf.OwnerTag) {
		delete(main, ID{Prefix: "10.0.0.1/32"})
		delete(owners, ID{Prefix: "10.0.0.1/32"})
		main[ID{Prefix: "10.0.0.2/32"}] = entry(99)
		main[ID{Prefix: "10.0.0.8/32"}] = entry(8)
		owners[ID{Prefix: "10.0.0.8/32"}] = ownerA
	})

	clock.advance(59 * time.Second)
	if res := mustApply(t, r, ownerA, set, -1); res != (Result{Unchanged: 3}) {
		t.Errorf("within the interval = %+v, want a no-op diff", res)
	}
	if _, _, ok := maps.v4Entry("10.0.0.1/32"); ok {
		t.Fatal("a diff repaired the deleted entry; the test no longer shows the window")
	}

	clock.advance(time.Second)
	res := mustApply(t, r, ownerA, set, -1)
	if res != (Result{Created: 1, Updated: 2, Pruned: 1}) {
		t.Errorf("at the interval = %+v, want a full apply", res)
	}
	for i, seg := range []byte{1, 2, 3} {
		prefix := fmt.Sprintf("10.0.0.%d/32", i+1)
		if e, owner, ok := maps.v4Entry(prefix); !ok || owner != ownerA || e.Segments[0][15] != seg {
			t.Errorf("%s = %v %q %t, want segment %d", prefix, e, owner, ok, seg)
		}
	}
	if _, _, ok := maps.v4Entry("10.0.0.8/32"); ok {
		t.Error("full apply left an undeclared entry under the owner's tag")
	}
	// The full apply started a new interval.
	clock.advance(59 * time.Second)
	if res := mustApply(t, r, ownerA, set, -1); res != (Result{Unchanged: 3}) {
		t.Errorf("after the repair = %+v, want a diff", res)
	}
}

// With the interval at zero every declaration is applied in full.
func TestReconcilerZeroIntervalAppliesEveryDeclarationInFull(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	r.SetFullApplyInterval(0)
	mustApply(t, r, ownerA, declare(1, 2), -1)
	maps.takeWrites()
	maps.reads()
	if res := mustApply(t, r, ownerA, declare(1, 2), -1); res != (Result{Updated: 2}) {
		t.Errorf("second apply = %+v, want a full rewrite", res)
	}
	wantWrites(t, maps, "create v4 10.0.0.1/32", "create v4 10.0.0.2/32")
	wantReads(t, maps, 1, 2)
}

// The stateless ApplySet keeps no record and always applies in full.
func TestStatelessApplySetIsAlwaysFull(t *testing.T) {
	maps := newCountedMaps()
	leases := ownership.NewLeases()
	for range 2 {
		res, err := ApplySet(maps, leases, ownerA, AFv4, declare(1, 2), -1)
		if err != nil || res.Unchanged != 0 || res.Created+res.Updated != 2 {
			t.Fatalf("apply = %+v %v", res, err)
		}
	}
	wantWrites(t, maps, "create v4 10.0.0.1/32", "create v4 10.0.0.2/32", "create v4 10.0.0.1/32", "create v4 10.0.0.2/32")
}

// Anything that changes what an owner holds outside a set apply -- an
// incremental write or delete, a prune of the owner, ForgetApplied --
// drops the owner's record, so the next declaration is applied in full and
// prunes what the set does not name.
func TestReconcilerChangesOutsideTheSetForgetTheRecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Reconciler) error
		want   Result
	}{
		{"incremental write", func(r *Reconciler) error {
			return r.CreateHeadendV4("10.0.0.7/32", entry(7), ownerA)
		}, Result{Updated: 2, Pruned: 1}},
		{"incremental delete", func(r *Reconciler) error {
			return r.DeleteHeadendV4("10.0.0.2/32", ownerA)
		}, Result{Created: 1, Updated: 1}},
		{"prune owner", func(r *Reconciler) error {
			_, err := r.PruneOwner(ownerA, AFv4)
			return err
		}, Result{Created: 2}},
		{"forget", func(r *Reconciler) error {
			r.ForgetApplied(ownerA)
			return nil
		}, Result{Updated: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			maps := newCountedMaps()
			r, _ := newRecordingReconciler(t, maps)
			mustApply(t, r, ownerA, declare(1, 2), -1)
			if err := tc.change(r); err != nil {
				t.Fatal(err)
			}
			if res := mustApply(t, r, ownerA, declare(1, 2), -1); res != tc.want {
				t.Errorf("next apply = %+v, want %+v", res, tc.want)
			}
			if res := mustApply(t, r, ownerA, declare(1, 2), -1); res != (Result{Unchanged: 2}) {
				t.Errorf("then = %+v, want a no-op diff", res)
			}
		})
	}
}

// Other producers on the same maps are untouched: an owner's diffs never
// write another owner's keys, and another owner's incremental writes and
// prunes leave this owner's record alone.
func TestReconcilerRecordsAreKeptPerOwner(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	mustApply(t, r, ownerA, declare(1, 2), -1)
	if err := r.CreateHeadendV4("10.0.1.1/32", entry(11), ownerB); err != nil {
		t.Fatal(err)
	}
	if err := maps.CreateHeadendV4In(0, "10.0.2.1/32", entry(21), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ApplySet("plugin:c", AFv4, []Desired{{TriggerPrefix: "10.0.3.1/32", Entry: entry(31)}}, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PruneOwner("plugin:c", AFv4); err != nil {
		t.Fatal(err)
	}
	maps.takeWrites()

	if res := mustApply(t, r, ownerA, declare(1, 3), -1); res != (Result{Updated: 1, Unchanged: 1}) {
		t.Errorf("owner A diff = %+v", res)
	}
	wantWrites(t, maps, "create v4 10.0.0.2/32")
	for prefix, owner := range map[string]bpf.OwnerTag{"10.0.1.1/32": ownerB, "10.0.2.1/32": bpf.OwnerRPC} {
		if _, got, ok := maps.v4Entry(prefix); !ok || got != owner {
			t.Errorf("%s owner = %q %t, want %q", prefix, got, ok, owner)
		}
	}
}

// Both families of one apply diff independently, and a failure in either
// after the maps changed drops the records of both.
func TestReconcilerApplySetsRecordsBothFamilies(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	v6 := []Desired{{TriggerPrefix: "fd00::1/128", Entry: entry(1)}, {TriggerPrefix: "fd00::2/128", Entry: entry(2)}}
	if _, err := r.ApplySets(ownerA, declare(1, 2), v6, -1); err != nil {
		t.Fatal(err)
	}
	maps.takeWrites()
	maps.reads()
	v6[1] = Desired{TriggerPrefix: "fd00::2/128", Entry: entry(9)}
	res, err := r.ApplySets(ownerA, declare(1, 2), v6, -1)
	if err != nil || res != (Result{Updated: 1, Unchanged: 3}) {
		t.Fatalf("diff of both = %+v %v", res, err)
	}
	wantWrites(t, maps, "create v6 fd00::2/128")
	wantReads(t, maps, 0, 1)

	maps.failCreate[ID{Prefix: "10.0.0.3/32"}] = true
	if _, err := r.ApplySets(ownerA, declare(1, 2, 3), v6[:1], -1); err == nil {
		t.Fatal("expected the injected failure")
	}
	if r.record(ownerA, AFv4) != nil || r.record(ownerA, AFv6) != nil {
		t.Error("a failed two-family apply kept a record")
	}
}

// Entries outside the global VRF diff like any other: one keyed by a VRF
// is a different key from the same prefix in another.
func TestReconcilerDiffsVRFEntries(t *testing.T) {
	maps := newCountedMaps()
	r, _ := newRecordingReconciler(t, maps)
	set := []Desired{
		{TriggerPrefix: "10.0.0.0/24", Entry: entry(1)},
		{VRF: 5, TriggerPrefix: "10.0.0.0/24", Entry: entry(5)},
	}
	mustApply(t, r, ownerA, set, -1)
	maps.takeWrites()
	set[1] = Desired{VRF: 6, TriggerPrefix: "10.0.0.0/24", Entry: entry(5)}
	if res := mustApply(t, r, ownerA, set, -1); res != (Result{Created: 1, Pruned: 1, Unchanged: 1}) {
		t.Errorf("moved VRF = %+v", res)
	}
	wantWrites(t, maps, "delete v4 vrf 5 10.0.0.0/24", "create v4 vrf 6 10.0.0.0/24")
}

// Policy refusals still retire omitted keys. No changed value or new key
// can slip through with the removals, even on a full apply.
func TestRefusedSetStillPrunes(t *testing.T) {
	for _, reason := range []string{"owner", "lease", "quota"} {
		for _, cold := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cold=%t", reason, cold), func(t *testing.T) {
				m := newCountedMaps()
				r, _ := newRecordingReconciler(t, m)
				mustApply(t, r, ownerA, declare(1, 2), -1)
				if cold {
					r.ForgetApplied(ownerA)
				}
				const blocked = "10.0.0.3/32"
				q := -1
				switch reason {
				case "owner":
					if err := m.CreateHeadendV4In(0, blocked, entry(7), bpf.OwnerRPC); err != nil {
						t.Fatal(err)
					}
				case "lease":
					if err := r.leases.Acquire(ownership.LeaseHeadendV4, blocked, ownerB); err != nil {
						t.Fatal(err)
					}
				case "quota":
					q = 2
				}
				res, err := r.ApplySet(ownerA, AFv4, declare(1, 9, 3, 4)[1:], q)
				if err == nil || res.Pruned != 1 || res.Total() != 1 {
					t.Fatalf("refusal: %+v, %v", res, err)
				}
				if _, _, ok := m.v4Entry("10.0.0.1/32"); ok {
					t.Fatal("omitted entry remains")
				}
				if _, ok := r.leases.HolderOf(ownership.LeaseHeadendV4, "10.0.0.1/32"); ok {
					t.Fatal("omitted key still leased")
				}
				if old, holder, _ := m.v4Entry("10.0.0.2/32"); holder != ownerA || old != *entry(2) {
					t.Fatal("retained entry changed")
				}
				if _, _, ok := m.v4Entry("10.0.0.4/32"); ok {
					t.Fatal("addition survived refusal")
				}
				mustApply(t, r, ownerA, declare(1, 2), -1)
				if _, _, ok := m.v4Entry("10.0.0.1/32"); !ok {
					t.Fatal("stale record suppressed re-addition")
				}
			})
		}
	}
}

func TestFullSetOnlyRemovesAboveQuota(t *testing.T) {
	m := newCountedMaps()
	r, _ := newRecordingReconciler(t, m)
	mustApply(t, r, ownerA, declare(1, 2, 3), 3)
	r.ForgetApplied(ownerA)
	res, err := r.ApplySet(ownerA, AFv4, declare(1, 2), 1)
	if err != nil || res.Pruned != 1 || res.Unchanged != 2 {
		t.Fatalf("shrinking set: %+v, %v", res, err)
	}
}

func TestOverQuotaMalformedSetLeavesBothFamiliesAlone(t *testing.T) {
	m := &cappedMaps{countedMaps: newCountedMaps(), v4: 1}
	r, _ := newRecordingReconciler(t, m)
	mustApply(t, r, ownerA, declare(1), -1)
	_, err := r.ApplySets(ownerA, declare(1, 2, 3)[1:], []Desired{{TriggerPrefix: "invalid", Entry: entry(1)}}, -1)
	if _, _, ok := m.v4Entry("10.0.0.1/32"); err == nil || !ok {
		t.Fatal("malformed declaration removed a working entry")
	}
}

type unreadableValues struct {
	*countedMaps
	err error
}

func (m *unreadableValues) ListHeadendV4IDs() (map[ID]*bpf.HeadendEntry, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.countedMaps.ListHeadendV4IDs()
}

func TestShrinkingSetCanRetryAfterAValueReadFails(t *testing.T) {
	m := &unreadableValues{countedMaps: newCountedMaps()}
	r, err := NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, r, ownerA, declare(1, 2, 3), 3)
	r.ForgetApplied(ownerA)
	m.err = errors.New("inventory unavailable")
	res, err := r.ApplySet(ownerA, AFv4, declare(1, 2), 1)
	if !errors.Is(err, m.err) || res.Pruned != 0 {
		t.Fatalf("inventory failure: %+v, %v", res, err)
	}
	m.err = nil
	if res := mustApply(t, r, ownerA, declare(1, 2), 1); res.Pruned != 1 {
		t.Fatal("retry did not prune")
	}
}
