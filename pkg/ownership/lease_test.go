package ownership_test

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
)

const (
	ownerA bpf.OwnerTag = "plugin-a"
	ownerB bpf.OwnerTag = "plugin-b"
)

// deniedError is the behavioural contract callers use to tell a policy
// refusal from a host failure without importing this package.
type deniedError interface {
	Denied() bool
}

func mustAcquire(t *testing.T, l *ownership.Leases, kind ownership.LeaseKind, key string, owner bpf.OwnerTag) {
	t.Helper()
	if err := l.Acquire(kind, key, owner); err != nil {
		t.Fatalf("Acquire(%s, %q, %q) = %v, want nil", kind, key, owner, err)
	}
}

// assertKeySet compares unordered key slices. KeysOf documents no order.
func assertKeySet(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	g := slices.Clone(got)
	w := slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	if !slices.Equal(g, w) {
		t.Fatalf("%s = %v, want the set %v", what, got, want)
	}
}

func TestLeasesAcquire(t *testing.T) {
	kind := ownership.LeaseHeadendV4
	const key = "10.0.0.0/24"

	t.Run("free key", func(t *testing.T) {
		l := ownership.NewLeases()
		mustAcquire(t, l, kind, key, ownerA)

		if holder, ok := l.HolderOf(kind, key); !ok || holder != ownerA {
			t.Fatalf("HolderOf = %q, %v, want %q, true", holder, ok, ownerA)
		}
		if got := l.CountOf(kind, ownerA); got != 1 {
			t.Fatalf("CountOf(ownerA) = %d, want 1", got)
		}
	})

	t.Run("same owner re-acquire is idempotent", func(t *testing.T) {
		l := ownership.NewLeases()
		mustAcquire(t, l, kind, key, ownerA)
		mustAcquire(t, l, kind, key, ownerA)

		if got := l.CountOf(kind, ownerA); got != 1 {
			t.Fatalf("CountOf(ownerA) after re-acquire = %d, want 1", got)
		}
	})

	t.Run("empty owner is refused before any state changes", func(t *testing.T) {
		l := ownership.NewLeases()
		err := l.Acquire(kind, key, "")
		if !errors.Is(err, bpf.ErrEmptyOwner) {
			t.Fatalf("Acquire with empty owner = %v, want bpf.ErrEmptyOwner", err)
		}
		if _, ok := l.HolderOf(kind, key); ok {
			t.Fatalf("empty owner acquired %q", key)
		}
	})
}

func TestLeasesAcquireConflict(t *testing.T) {
	kind := ownership.LeaseHeadendV4
	const key = "10.0.0.0/24"

	l := ownership.NewLeases()
	mustAcquire(t, l, kind, key, ownerA)

	err := l.Acquire(kind, key, ownerB)
	if err == nil {
		t.Fatal("Acquire by a second owner succeeded, want a LeaseError")
	}

	var le *ownership.LeaseError
	if !errors.As(err, &le) {
		t.Fatalf("Acquire error type = %T, want *ownership.LeaseError", err)
	}
	if le.Kind != kind || le.Key != key || le.Holder != ownerA {
		t.Fatalf("LeaseError = {Kind:%s Key:%q Holder:%q}, want {%s %q %q}",
			le.Kind, le.Key, le.Holder, kind, key, ownerA)
	}
	if !errors.Is(err, ownership.ErrLeaseHeld) {
		t.Fatalf("errors.Is(err, ErrLeaseHeld) = false, err = %v", err)
	}
	var denied deniedError
	if !errors.As(err, &denied) || !denied.Denied() {
		t.Fatalf("LeaseError.Denied() = false, want true")
	}
	want := `headend_v4 key "10.0.0.0/24" is leased by "plugin-a"`
	if got := err.Error(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}

	if holder, ok := l.HolderOf(kind, key); !ok || holder != ownerA {
		t.Fatalf("failed Acquire changed holder to %q, %v", holder, ok)
	}
	if got := l.CountOf(kind, ownerB); got != 0 {
		t.Fatalf("CountOf(ownerB) = %d, want 0", got)
	}
}

func TestLeasesAcquireKindsAreSeparate(t *testing.T) {
	const key = "10.0.0.0/24"

	l := ownership.NewLeases()
	mustAcquire(t, l, ownership.LeaseHeadendV4, key, ownerA)

	// The same string in another kind is a different resource.
	if err := l.Acquire(ownership.LeaseAdvertise, key, ownerB); err != nil {
		t.Fatalf("Acquire in another kind = %v, want nil", err)
	}
	if holder, _ := l.HolderOf(ownership.LeaseHeadendV4, key); holder != ownerA {
		t.Fatalf("headend_v4 holder = %q, want %q", holder, ownerA)
	}
	if holder, _ := l.HolderOf(ownership.LeaseAdvertise, key); holder != ownerB {
		t.Fatalf("advertise holder = %q, want %q", holder, ownerB)
	}
}

func TestLeasesAcquireAll(t *testing.T) {
	kind := ownership.LeaseHeadendV4

	t.Run("all keys free are all taken", func(t *testing.T) {
		l := ownership.NewLeases()
		taken, err := l.AcquireAll(kind, []string{"a", "b", "c"}, ownerA)
		if err != nil {
			t.Fatalf("AcquireAll = %v, want nil", err)
		}
		assertKeySet(t, "taken", taken, "a", "b", "c")
		if got := l.CountOf(kind, ownerA); got != 3 {
			t.Fatalf("CountOf = %d, want 3", got)
		}
	})

	t.Run("keys already held by the owner are not returned", func(t *testing.T) {
		l := ownership.NewLeases()
		mustAcquire(t, l, kind, "b", ownerA)

		taken, err := l.AcquireAll(kind, []string{"a", "b", "c"}, ownerA)
		if err != nil {
			t.Fatalf("AcquireAll = %v, want nil", err)
		}
		assertKeySet(t, "taken", taken, "a", "c")
		if got := l.CountOf(kind, ownerA); got != 3 {
			t.Fatalf("CountOf = %d, want 3", got)
		}
		for _, key := range []string{"a", "b", "c"} {
			if holder, ok := l.HolderOf(kind, key); !ok || holder != ownerA {
				t.Fatalf("HolderOf(%q) = %q, %v, want %q, true", key, holder, ok, ownerA)
			}
		}
	})

	t.Run("duplicate keys are taken once", func(t *testing.T) {
		l := ownership.NewLeases()
		taken, err := l.AcquireAll(kind, []string{"a", "a", "b"}, ownerA)
		if err != nil {
			t.Fatalf("AcquireAll = %v, want nil", err)
		}
		assertKeySet(t, "taken", taken, "a", "b")
		if got := l.CountOf(kind, ownerA); got != 2 {
			t.Fatalf("CountOf = %d, want 2", got)
		}
	})

	t.Run("empty input takes nothing", func(t *testing.T) {
		l := ownership.NewLeases()
		taken, err := l.AcquireAll(kind, nil, ownerA)
		if err != nil {
			t.Fatalf("AcquireAll(nil) = %v, want nil", err)
		}
		if len(taken) != 0 {
			t.Fatalf("taken = %v, want no keys", taken)
		}
		if got := l.CountOf(kind, ownerA); got != 0 {
			t.Fatalf("CountOf = %d, want 0", got)
		}
	})

	t.Run("empty owner takes nothing", func(t *testing.T) {
		l := ownership.NewLeases()
		taken, err := l.AcquireAll(kind, []string{"a", "b"}, "")
		if !errors.Is(err, bpf.ErrEmptyOwner) {
			t.Fatalf("AcquireAll with empty owner = %v, want bpf.ErrEmptyOwner", err)
		}
		if len(taken) != 0 {
			t.Fatalf("taken = %v, want no keys", taken)
		}
		if _, ok := l.HolderOf(kind, "a"); ok {
			t.Fatal("empty owner acquired keys")
		}
	})
}

func TestLeasesAcquireAllConflictTakesNothing(t *testing.T) {
	kind := ownership.LeaseHeadendV4

	l := ownership.NewLeases()
	mustAcquire(t, l, kind, "held", ownerA)
	mustAcquire(t, l, kind, "mine", ownerB)

	taken, err := l.AcquireAll(kind, []string{"mine", "free", "held"}, ownerB)
	if err == nil {
		t.Fatal("AcquireAll over a held key succeeded, want a LeaseError")
	}
	var le *ownership.LeaseError
	if !errors.As(err, &le) || le.Key != "held" || le.Holder != ownerA {
		t.Fatalf("AcquireAll error = %v, want a LeaseError for %q held by %q", err, "held", ownerA)
	}
	if len(taken) != 0 {
		t.Fatalf("taken after conflict = %v, want no keys", taken)
	}
	// Neither the free key nor any other key was taken.
	if _, ok := l.HolderOf(kind, "free"); ok {
		t.Fatal("AcquireAll took a key despite the conflict")
	}
	// The key ownerB held before the call stays theirs.
	if holder, ok := l.HolderOf(kind, "mine"); !ok || holder != ownerB {
		t.Fatalf("HolderOf(mine) = %q, %v, want %q, true", holder, ok, ownerB)
	}
	if got := l.CountOf(kind, ownerB); got != 1 {
		t.Fatalf("CountOf(ownerB) = %d, want 1", got)
	}
}

func TestLeasesRelease(t *testing.T) {
	kind := ownership.LeaseHeadendV4
	const key = "10.0.0.0/24"

	t.Run("owner releases its own key", func(t *testing.T) {
		l := ownership.NewLeases()
		mustAcquire(t, l, kind, key, ownerA)

		l.Release(kind, key, ownerA)

		if holder, ok := l.HolderOf(kind, key); ok {
			t.Fatalf("HolderOf after Release = %q, true, want not held", holder)
		}
		if got := l.CountOf(kind, ownerA); got != 0 {
			t.Fatalf("CountOf = %d, want 0", got)
		}
	})

	t.Run("another owner cannot release the key", func(t *testing.T) {
		l := ownership.NewLeases()
		mustAcquire(t, l, kind, key, ownerA)

		l.Release(kind, key, ownerB)

		if holder, ok := l.HolderOf(kind, key); !ok || holder != ownerA {
			t.Fatalf("HolderOf = %q, %v, want %q, true", holder, ok, ownerA)
		}
	})

	t.Run("unknown key is a no-op", func(t *testing.T) {
		l := ownership.NewLeases()
		mustAcquire(t, l, kind, key, ownerA)

		l.Release(kind, "10.0.0.1/32", ownerA)
		l.Release(ownership.LeaseHeadendV6, key, ownerA)

		if got := l.CountOf(kind, ownerA); got != 1 {
			t.Fatalf("CountOf = %d, want 1", got)
		}
	})
}

func TestLeasesReleaseOwner(t *testing.T) {
	l := ownership.NewLeases()
	mustAcquire(t, l, ownership.LeaseHeadendV4, "v4-a", ownerA)
	mustAcquire(t, l, ownership.LeaseHeadendV6, "v6-a", ownerA)
	mustAcquire(t, l, ownership.LeaseAdvertise, "adv-a", ownerA)
	mustAcquire(t, l, ownership.LeaseHeadendV4, "v4-b", ownerB)
	mustAcquire(t, l, ownership.LeaseAdvertise, "adv-b", ownerB)

	l.ReleaseOwner(ownerA)

	for _, tc := range []struct {
		kind ownership.LeaseKind
		key  string
	}{
		{ownership.LeaseHeadendV4, "v4-a"},
		{ownership.LeaseHeadendV6, "v6-a"},
		{ownership.LeaseAdvertise, "adv-a"},
	} {
		if holder, ok := l.HolderOf(tc.kind, tc.key); ok {
			t.Fatalf("%s/%q still held by %q after ReleaseOwner", tc.kind, tc.key, holder)
		}
	}
	if got := l.CountOf(ownership.LeaseHeadendV4, ownerB); got != 1 {
		t.Fatalf("CountOf(ownerB, headend_v4) = %d, want 1", got)
	}
	if got := l.CountOf(ownership.LeaseAdvertise, ownerB); got != 1 {
		t.Fatalf("CountOf(ownerB, advertise) = %d, want 1", got)
	}

	// Releasing an owner with no leases changes nothing.
	l.ReleaseOwner("plugin-c")
	if got := l.CountOf(ownership.LeaseHeadendV4, ownerB); got != 1 {
		t.Fatalf("CountOf(ownerB) = %d after unrelated ReleaseOwner, want 1", got)
	}
}

func TestLeasesQueries(t *testing.T) {
	kind := ownership.LeaseHeadendV4

	l := ownership.NewLeases()
	mustAcquire(t, l, kind, "c", ownerA)
	mustAcquire(t, l, kind, "a", ownerA)
	mustAcquire(t, l, kind, "b", ownerB)

	if got := l.CountOf(kind, ownerA); got != 2 {
		t.Fatalf("CountOf(ownerA) = %d, want 2", got)
	}
	assertKeySet(t, "KeysOf(ownerA)", l.KeysOf(kind, ownerA), "a", "c")
	assertKeySet(t, "KeysOf(ownerB)", l.KeysOf(kind, ownerB), "b")
	if got := l.KeysOf(kind, "plugin-c"); len(got) != 0 {
		t.Fatalf("KeysOf(plugin-c) = %v, want no keys", got)
	}
	if holder, ok := l.HolderOf(kind, "missing"); ok || holder != "" {
		t.Fatalf("HolderOf(missing) = %q, %v, want \"\", false", holder, ok)
	}
	if got := l.CountOf(ownership.LeaseHeadendV6, ownerA); got != 0 {
		t.Fatalf("CountOf(ownerA, headend_v6) = %d, want 0", got)
	}
}

func TestLeasesZeroValueReads(t *testing.T) {
	var l ownership.Leases

	if holder, ok := l.HolderOf(ownership.LeaseHeadendV4, "a"); ok || holder != "" {
		t.Fatalf("HolderOf = %q, %v, want \"\", false", holder, ok)
	}
	if got := l.CountOf(ownership.LeaseHeadendV4, ownerA); got != 0 {
		t.Fatalf("CountOf = %d, want 0", got)
	}
	if got := l.KeysOf(ownership.LeaseHeadendV4, ownerA); len(got) != 0 {
		t.Fatalf("KeysOf = %v, want no keys", got)
	}
	// Release paths on an empty table are harmless.
	l.Release(ownership.LeaseHeadendV4, "a", ownerA)
	l.ReleaseOwner(ownerA)
}

// TestLeasesConcurrentAcquire races several owners for one key set. Each key
// can end up with exactly one owner, and every Acquire that succeeded is a
// lease the owner still holds.
func TestLeasesConcurrentAcquire(t *testing.T) {
	const (
		kind      = ownership.LeaseHeadendV4
		keyCount  = 32
		ownerNumb = 8
	)

	l := ownership.NewLeases()
	keys := make([]string, keyCount)
	for i := range keys {
		keys[i] = fmt.Sprintf("10.0.%d.0/24", i)
	}
	owners := make([]bpf.OwnerTag, ownerNumb)
	for i := range owners {
		owners[i] = bpf.OwnerTag(fmt.Sprintf("plugin-%d", i))
	}

	successes := make([]int, ownerNumb)
	var wg sync.WaitGroup
	for i := range owners {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			owner := owners[i]
			for _, key := range keys {
				if err := l.Acquire(kind, key, owner); err == nil {
					successes[i]++
				}
			}
		}(i)
	}
	wg.Wait()

	total := 0
	for i, owner := range owners {
		if successes[i] != l.CountOf(kind, owner) {
			t.Fatalf("owner %q: %d successful Acquires but holds %d", owner, successes[i], l.CountOf(kind, owner))
		}
		total += successes[i]
	}
	if total != keyCount {
		t.Fatalf("successful Acquires = %d, want %d", total, keyCount)
	}

	sumCounts := 0
	for _, owner := range owners {
		sumCounts += l.CountOf(kind, owner)
	}
	if sumCounts != keyCount {
		t.Fatalf("sum of CountOf = %d, want %d", sumCounts, keyCount)
	}

	for _, key := range keys {
		holder, ok := l.HolderOf(kind, key)
		if !ok {
			t.Fatalf("key %q has no holder after the race", key)
		}
		if !slices.Contains(owners, holder) {
			t.Fatalf("key %q holder %q is not one of the owners", key, holder)
		}
	}
}

func TestUnwatchRemovesOnlyTheRetiredConsumer(t *testing.T) {
	l := ownership.NewLeases()
	var retired, live ownership.Notifications
	for _, kind := range []ownership.LeaseKind{ownership.LeaseHeadendV4, ownership.LeaseHeadendV6} {
		for _, key := range []string{"first", "second"} {
			mustAcquire(t, l, kind, key, ownerA)
			l.WatchRelease(kind, key, ownerB, &retired, nil)
			l.WatchRelease(kind, key, ownerB, &retired, nil)
			l.WatchRelease(kind, key, ownerB, &live, nil)
		}
	}
	l.Unwatch(&retired)
	l.ReleaseOwner(ownerA)
	if retired.Take() || !live.Take() {
		t.Fatal("only the remaining consumer should receive releases")
	}
}
