package bpf

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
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
