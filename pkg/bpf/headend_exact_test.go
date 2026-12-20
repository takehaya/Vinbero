package bpf

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/config"
)

// foreignOwner is a producer other than the operator RPCs.
const foreignOwner OwnerTag = "bgp:test"

// The exact read and the listing take two lookups per entry. A withdrawal
// of the prefix between them made the second one answer with the covering
// entry, so another prefix's entry was returned as this one's.
func TestHeadendExactReadDuringWithdrawals(t *testing.T) {
	m := headendTestOps(t)
	const broad, narrow = "10.0.0.0/8", "10.1.0.0/16"
	if err := m.CreateHeadendV4(broad, &HeadendEntry{Mode: 2, NumSegments: 8}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var rounds atomic.Int64
	done := make(chan error, 1)
	go func() {
		for ; !stop.Load(); rounds.Add(1) {
			if err := m.CreateHeadendV4(narrow, &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
				done <- err
				return
			}
			if err := m.DeleteHeadendV4(narrow, foreignOwner); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	present, listed := 0, 0
	for range 20000 {
		e, err := m.GetHeadendV4Exact(0, narrow)
		if err == nil {
			present++
		}
		if err == nil && e.NumSegments != 1 {
			t.Errorf("exact read of %s returned the entry of %s", narrow, broad)
			break
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Errorf("exact read: %v", err)
			break
		}
		all, err := m.ListHeadendV4()
		if err != nil {
			t.Errorf("list: %v", err)
			break
		}
		if all[narrow] != nil {
			listed++
		}
		if e := all[narrow]; e != nil && e.NumSegments != 1 {
			t.Errorf("the listing shows the entry of %s under %s", broad, narrow)
			break
		}
	}
	stop.Store(true)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !t.Failed() && (rounds.Load() < 100 || present == 0 || present == 20000 || listed == 0) {
		t.Errorf("the reads did not overlap the writes: %d write rounds, %d of 20000 reads and %d listings saw the entry", rounds.Load(), present, listed)
	}
}

// A delete by another producer must not take a live entry's owner record
// with it: the record is written after the entry, and the delete looked at
// both without a lock.
func TestHeadendForeignDeleteKeepsOwnerRecord(t *testing.T) {
	m := headendTestOps(t)
	const prefix = "10.1.0.0/16"
	var stop atomic.Bool
	refused, absent := 0, 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			existed, err := m.DeleteHeadendV4Existed(0, prefix, OwnerRPC)
			switch {
			case errors.Is(err, ErrEntryOwnerMismatch):
				refused++
			case err != nil:
				t.Errorf("foreign delete: %v", err)
				return
			case existed:
				t.Error("a foreign delete removed the entry")
				return
			default:
				absent++
			}
		}
	}()
	defer func() {
		stop.Store(true)
		<-done
		if !t.Failed() && (refused == 0 || absent == 0) {
			t.Errorf("the deletes did not overlap the writes: %d refused, %d found no entry", refused, absent)
		}
	}()
	for range 20000 {
		if err := m.CreateHeadendV4(prefix, &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
			t.Fatal(err)
		}
		owner, ok, err := m.GetHeadendV4Owner(prefix)
		if err != nil || !ok || owner != foreignOwner {
			t.Fatalf("owner after create = %q, %v, %v; want %q", owner, ok, err, foreignOwner)
		}
		if _, err := m.GetHeadendV4Exact(0, prefix); err != nil {
			t.Fatalf("a foreign delete removed the entry: %v", err)
		}
		if err := m.DeleteHeadendV4(prefix, foreignOwner); err != nil {
			t.Fatal(err)
		}
	}
}

// An owner record without an entry, left by an interrupted delete of
// another producer, is a missing entry and not a conflict. The record
// stays; with the entry there, the conflict is reported.
func TestHeadendDeleteExistedWithForeignOwnerRecord(t *testing.T) {
	m := headendTestOps(t)
	const broad, narrow = "2001:db8::/32", "2001:db8:1::/48"
	entry := &HeadendEntry{Mode: 2, NumSegments: 1}
	for _, p := range []string{broad, narrow} {
		if err := m.CreateHeadendV6(p, entry, foreignOwner); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.DeleteHeadendV6Existed(0, narrow, OwnerRPC); !errors.Is(err, ErrEntryOwnerMismatch) {
		t.Errorf("delete of another producer's entry: %v, want ErrEntryOwnerMismatch", err)
	}
	key, err := BuildHeadendV6Key(0, narrow)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.objs.HeadendV6Map.Delete(key); err != nil {
		t.Fatal(err)
	}
	// A map that cannot be read is neither a missing entry nor a conflict.
	closed, err := m.objs.HeadendV6Map.Clone()
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	if _, err := deleteHeadendExact(closed, m.headendV6Owners, key, OwnerRPC, "v6"); err == nil ||
		errors.Is(err, ErrEntryOwnerMismatch) || errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("delete on a closed map = %v, want the read error", err)
	}
	if existed, err := m.DeleteHeadendV6Existed(0, narrow, OwnerRPC); existed || err != nil {
		t.Errorf("delete with only a foreign record left = %v, %v; want false, nil", existed, err)
	}
	if owner, ok, err := m.GetHeadendV6Owner(narrow); err != nil || !ok || owner != foreignOwner {
		t.Errorf("foreign record after the delete = %q, %v, %v; want it kept", owner, ok, err)
	}
}

// On a kernel whose NextKey is not exact, a delete that conflicts with the
// owner record of another producer reports the conflict without telling a
// missing entry apart, which would take a walk per deleted prefix.
func TestHeadendDeleteConflictWithoutExactNextKey(t *testing.T) {
	m := headendTestOps(t)
	exact := lpmNextKeyExact
	lpmNextKeyExact = func() bool { return false }
	t.Cleanup(func() { lpmNextKeyExact = exact })
	const prefix = "2001:db8:1::/48"
	if err := m.CreateHeadendV6(prefix, &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
		t.Fatal(err)
	}
	key, err := BuildHeadendV6Key(0, prefix)
	if err != nil {
		t.Fatal(err)
	}
	// The record alone, as an interrupted delete leaves it.
	if err := m.objs.HeadendV6Map.Delete(key); err != nil {
		t.Fatal(err)
	}
	if _, err := m.DeleteHeadendV6Existed(0, prefix, OwnerRPC); !errors.Is(err, ErrEntryOwnerMismatch) {
		t.Errorf("delete with a foreign record: %v, want ErrEntryOwnerMismatch", err)
	}
}

// The prune a full plugin reconcile runs scans the owner maps. It used to
// scan under headendLifecycle, so every reconcile held up the writes of
// other producers (BGP) for the whole scan. With nothing to remove it now
// does not take the lock at all.
func TestHeadendPruneUnlistedScansWithoutTheLock(t *testing.T) {
	m := headendTestOps(t)
	if err := m.CreateHeadendV4("10.0.0.0/8", &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
		t.Fatal(err)
	}
	m.headendLifecycle.Lock() // a writer of another producer
	done := make(chan error, 2)
	go func() {
		_, err4 := m.PruneUnlistedHeadendV4(foreignOwner)
		_, err6 := m.PruneUnlistedHeadendV6(foreignOwner)
		done <- errors.Join(err4, err6)
	}()
	select {
	case err := <-done:
		m.headendLifecycle.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		m.headendLifecycle.Unlock()
		if err := <-done; err != nil {
			t.Log(err)
		}
		t.Fatal("the prune waited for headendLifecycle with nothing to remove")
	}
}

// headendKeyPresent matches a key exactly, as a walk of the keys would:
// the first and the last key of the trie, a key between them, a key that
// only a broader one covers, and a key of an empty trie. The walk it falls
// back to on a kernel whose NextKey is not exact answers the same.
func TestHeadendKeyPresent(t *testing.T) {
	for _, check := range []struct {
		name    string
		present func(*ebpf.Map, *HeadendV4Key) (bool, error)
	}{
		{"this kernel", headendKeyPresent[HeadendV4Key]},
		{"walk", headendKeyListed[HeadendV4Key]},
	} {
		t.Run(check.name, func(t *testing.T) {
			m := headendTestOps(t)
			present := func(prefix string) bool {
				t.Helper()
				key, err := BuildHeadendV4Key(0, prefix)
				if err != nil {
					t.Fatal(err)
				}
				ok, err := check.present(m.objs.HeadendV4Map, key)
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}
			if present("10.0.0.0/8") {
				t.Error("a key of an empty trie is present")
			}
			stored := []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "192.168.0.0/24", "0.0.0.0/0"}
			for _, p := range stored {
				if err := m.CreateHeadendV4(p, &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range stored {
				if !present(p) {
					t.Errorf("%s is stored but not present", p)
				}
			}
			for _, p := range []string{"10.2.0.0/16", "10.1.3.0/24", "11.0.0.0/8", "192.168.0.0/25", "192.168.0.0/23"} {
				if present(p) {
					t.Errorf("%s is not stored but present", p)
				}
			}
		})
	}
}

// The probe answers what NextKey of this kernel does on a headend map:
// beside a broader key and a stored key of the same length, NextKey from a
// key that is not stored returns the first key only on a kernel with the
// fix. Without the fix headendKeyPresent must walk, or a Get answers with
// the covering entry.
func TestLPMNextKeyExactProbe(t *testing.T) {
	m := headendTestOps(t)
	for _, p := range []string{"10.0.0.0/8", "10.1.0.0/16"} {
		if err := m.CreateHeadendV4(p, &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
			t.Fatal(err)
		}
	}
	absent, err := BuildHeadendV4Key(0, "10.2.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	var next, first HeadendV4Key
	nextErr := m.objs.HeadendV4Map.NextKey(absent, &next)
	if err := m.objs.HeadendV4Map.NextKey(nil, &first); err != nil {
		t.Fatal(err)
	}
	exact := nextErr == nil && next == first
	t.Logf("NextKey exact on this kernel: %v", exact)
	if probed := probeLPMNextKeyExact(); probed != exact {
		t.Errorf("probe says %v, the headend map %v", probed, exact)
	}
	if _, err := m.GetHeadendV4Exact(0, "10.2.0.0/16"); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("Get of a prefix only 10.0.0.0/8 covers: %v, want ErrKeyNotExist", err)
	}
}

// headendV4TestOps is headendTestOps with room for n headend v4 entries
// of foreignOwner, which it stores: n /24 prefixes.
func headendV4TestOps(t *testing.T, n int) *MapOperations {
	t.Helper()
	cfg := &config.Config{}
	cfg.Setting.Entries.Headendv4.Capacity = n + 1024
	objs, err := ReadCollection(nil, cfg)
	if err != nil {
		if canRunBPF() {
			t.Fatalf("load the BPF collection: %v", err)
		}
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := NewMapOperations(objs)
	for i := range n {
		p := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		if err := m.CreateHeadendV4(p, &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// The exact read checks its key in a few lookups. It used to walk the keys
// from the first one, so a Delete of many prefixes another producer owns,
// each of which takes an exact read, grew with the square of the map.
func TestHeadendExactReadDoesNotWalkTheMap(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: the exact read walks the keys")
	}
	const n = 4000
	m := headendV4TestOps(t, n)
	var entry HeadendEntry
	timeOf := func(read func(prefix string) error) time.Duration {
		start := time.Now()
		for i := 0; i < n; i += 10 {
			if err := read(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)); err != nil {
				t.Fatal(err)
			}
		}
		return time.Since(start)
	}
	lookups := timeOf(func(p string) error {
		key, err := BuildHeadendV4Key(0, p)
		if err != nil {
			return err
		}
		return m.objs.HeadendV4Map.Lookup(key, &entry)
	})
	exact := timeOf(func(p string) error {
		_, err := m.GetHeadendV4Exact(0, p)
		return err
	})
	t.Logf("%d exact reads %v, plain lookups %v", n/10, exact, lookups)
	if exact > 20*lookups {
		t.Errorf("%d exact reads in a map of %d took %v, %d plain lookups %v", n/10, n, exact, n/10, lookups)
	}
}

// On a kernel whose NextKey is not exact, an exact read walks the keys.
// A listing then reads its entries in one walk under headendLifecycle; it
// used to take an exact read per entry, a walk per entry.
func TestHeadendListingWithoutExactNextKey(t *testing.T) {
	const n = 4000
	m := headendV4TestOps(t, n)
	exact := lpmNextKeyExact
	lpmNextKeyExact = func() bool { return false }
	t.Cleanup(func() { lpmNextKeyExact = exact })

	start := time.Now()
	var (
		key   HeadendV4Key
		entry HeadendEntry
		count int
	)
	iter := m.objs.HeadendV4Map.Iterate()
	for iter.Next(&key, &entry) {
		count++
	}
	if err := iter.Err(); err != nil {
		t.Fatal(err)
	}
	walk := time.Since(start)

	start = time.Now()
	all, err := m.ListHeadendV4IDs()
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("listing %v, one walk of %d keys %v", took, count, walk)
	if len(all) != n {
		t.Fatalf("listed %d entries, want %d", len(all), n)
	}
	for id, e := range all {
		if e.Mode != 2 || e.NumSegments != 1 {
			t.Fatalf("%v: entry %+v", id, e)
		}
	}
	if took > 20*walk {
		t.Errorf("listing %d entries took %v, one walk %v", n, took, walk)
	}
}

// A listing walks the map without headendLifecycle and takes it per entry,
// so a writer of another producer waits for one entry, not for the walk.
func TestHeadendListingLetsWritersIn(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: the listing holds the lock for its walk")
	}
	const n = 4000
	m := headendV4TestOps(t, n)
	// listing is odd while a listing runs and counts the listings. The
	// writer keeps the longest of the writes it began during the current
	// listing, so a delay before or between listings does not count.
	var (
		stop    atomic.Bool
		listing atomic.Int64
		maxWait atomic.Int64
		writes  atomic.Int64
	)
	done := make(chan error, 1)
	go func() {
		for !stop.Load() {
			seq := listing.Load()
			start := time.Now()
			err := m.CreateHeadendV6("2001:db8::/32", &HeadendEntry{Mode: 2, NumSegments: 1}, foreignOwner)
			if err == nil {
				err = m.DeleteHeadendV6("2001:db8::/32", foreignOwner)
			}
			if err != nil {
				done <- err
				return
			}
			if d := int64(time.Since(start)); seq%2 == 1 && d > maxWait.Load() {
				maxWait.Store(d)
			}
			writes.Add(1)
		}
		done <- nil
	}()
	// waitWrites waits for the writer to finish a write it began after the
	// call, so that a write it began before has finished too, and stops the
	// test on the writer's error rather than hang.
	waitWrites := func() {
		t.Helper()
		after := writes.Load() + 1
		deadline := time.After(30 * time.Second)
		for writes.Load() <= after {
			select {
			case werr := <-done:
				t.Fatalf("the writer stopped: %v", werr)
			case <-deadline:
				stop.Store(true)
				t.Fatal("the writer made no write in 30s")
			case <-time.After(time.Millisecond):
			}
		}
	}
	waitWrites()
	// A listing that holds the lock for its walk makes a write wait for the
	// whole walk, which the longest write shows. That check proves nothing
	// if the writer did not run during the listing, so the writes that
	// finish during it are counted too; a listing in which the writer was
	// not scheduled is repeated.
	const minWrites = 10
	var (
		all    map[HeadendID]*HeadendEntry
		err    error
		took   time.Duration
		during int64
		wait   time.Duration
	)
	for attempt := 0; attempt < 5 && err == nil && during < minWrites; attempt++ {
		maxWait.Store(0)
		before := writes.Load()
		listing.Add(1)
		start := time.Now()
		all, err = m.ListHeadendV4IDs()
		took = time.Since(start)
		listing.Add(1)
		during = writes.Load() - before
		waitWrites() // the write begun during the listing has finished
		wait = time.Duration(maxWait.Load())
	}
	stop.Store(true)
	if werr := <-done; werr != nil {
		t.Fatal(werr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != n {
		t.Fatalf("listed %d entries, want %d", len(all), n)
	}
	if during < minWrites {
		t.Errorf("%d writes finished during a listing that took %v, want at least %d", during, took, minWrites)
	}
	t.Logf("listing %v, %d writes during it, longest write begun during it %v", took, during, wait)
	if wait > took/2 {
		t.Errorf("a write waited %v during a listing that took %v", wait, took)
	}
}
