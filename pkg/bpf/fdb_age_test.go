package bpf

import (
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// fdbAgeMaps returns a MapOperations whose FDB and FDB owner maps are
// private: like the shared ones, or (bad) with a different value size, so
// a read of a key they hold fails.
func fdbAgeMaps(t *testing.T, h *xdpTestHelper, badFdb, badOwners bool) (*MapOperations, *ebpf.Map, *ebpf.Map) {
	t.Helper()
	mk := func(like *ebpf.Map, bad bool) *ebpf.Map {
		spec := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: like.KeySize(), ValueSize: like.ValueSize(), MaxEntries: 64}
		if bad {
			spec.ValueSize += 8
		}
		m, err := ebpf.NewMap(spec)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	o := *h.objs
	o.FdbMap = mk(h.objs.FdbMap, badFdb)
	o.FdbOwnerMap = mk(h.objs.FdbOwnerMap, badOwners)
	return NewMapOperations(&o), o.FdbMap, o.FdbOwnerMap
}

func fdbAgeKey(n byte) FdbKey {
	return *buildFdbKey(10, net.HardwareAddr{2, 0, 0, 0, 0, n})
}

// ageFdbEntries deletes, with their owner records, the dynamic entries
// older than maxAgeNs that scope accepts and no other owner holds, checking
// each again just before its delete: one gone, refreshed or made static
// since the scan stays. It returns what it deleted.
func TestAgeFdbEntries(t *testing.T) {
	h := newXDPTestHelper(t)
	m, fdb, owners := fdbAgeMaps(t, h, false, false)
	now := CurrentKtimeNs()
	old := now - uint64(10*time.Second)
	entries := map[byte]FdbEntry{
		1:  {LastSeen: old},                            // aged: deleted
		2:  {LastSeen: old, IsStatic: 1},               // static
		3:  {LastSeen: 0},                              // never seen
		4:  {LastSeen: now + uint64(time.Hour)},        // in the future
		5:  {LastSeen: now - uint64(time.Millisecond)}, // young
		6:  {LastSeen: old},                            // out of scope
		7:  {LastSeen: old},                            // another owner
		8:  {LastSeen: old, IsRemote: 1},               // aged remote: deleted
		9:  {LastSeen: old},                            // gone before the delete
		10: {LastSeen: old},                            // refreshed before the delete
		11: {LastSeen: old},                            // made static before the delete
		12: {LastSeen: old},                            // owned by the RPC: deleted
	}
	for n, e := range entries {
		k := fdbAgeKey(n)
		if err := fdb.Put(&k, &e); err != nil {
			t.Fatal(err)
		}
	}
	for n, tag := range map[byte]OwnerTag{1: OwnerRPC, 7: "bgp:v1:asn=1:evpn", 12: OwnerRPC} {
		k := fdbAgeKey(n)
		if err := m.fdbOwners.Put(&k, tag); err != nil {
			t.Fatal(err)
		}
	}
	scope := func(k FdbKey, _ FdbEntry) bool {
		switch k.Mac[5] {
		case 6:
			return false
		case 9:
			_ = fdb.Delete(&k)
		case 10:
			e := FdbEntry{LastSeen: CurrentKtimeNs()}
			_ = fdb.Put(&k, &e)
		case 11:
			e := FdbEntry{LastSeen: old, IsStatic: 1}
			_ = fdb.Put(&k, &e)
		}
		return true
	}
	got, err := m.ageFdbEntries(uint64(time.Second), scope)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range got {
		if a.BDID != 10 {
			t.Errorf("BDID = %d", a.BDID)
		}
		names = append(names, a.MAC.String()+map[bool]string{true: " remote", false: ""}[a.IsRemote])
	}
	slices.Sort(names)
	if want := []string{"02:00:00:00:00:01", "02:00:00:00:00:08 remote", "02:00:00:00:00:0c"}; !slices.Equal(names, want) {
		t.Errorf("deleted %v, want %v", names, want)
	}
	for n := range entries {
		k := fdbAgeKey(n)
		var e FdbEntry
		present := fdb.Lookup(&k, &e) == nil
		if want := n != 1 && n != 8 && n != 9 && n != 12; present != want {
			t.Errorf("entry %d present = %v, want %v", n, present, want)
		}
	}
	for n, want := range map[byte]bool{1: false, 7: true, 12: false} {
		k := fdbAgeKey(n)
		if _, ok, err := m.fdbOwners.Lookup(&k); err != nil || ok != want {
			t.Errorf("owner of %d present = %v (%v), want %v", n, ok, err, want)
		}
	}
	_ = owners

	// A nil scope takes every aged entry.
	k := fdbAgeKey(20)
	if err := fdb.Put(&k, &FdbEntry{LastSeen: old}); err != nil {
		t.Fatal(err)
	}
	if got, err := m.ageFdbEntries(uint64(time.Second), nil); err != nil || len(got) != 2 {
		t.Errorf("nil scope: %v (%v), want entries 6 and 20", got, err)
	}
}

// A failed owner read stops the deletes and returns what was deleted so
// far with it; a failed scan returns no entries.
func TestAgeFdbEntriesErrors(t *testing.T) {
	h := newXDPTestHelper(t)
	old := CurrentKtimeNs() - uint64(10*time.Second)

	m, fdb, owners := fdbAgeMaps(t, h, false, true)
	k := fdbAgeKey(1)
	if err := fdb.Put(&k, &FdbEntry{LastSeen: old}); err != nil {
		t.Fatal(err)
	}
	if err := owners.Put(&k, make([]byte, owners.ValueSize())); err != nil {
		t.Fatal(err)
	}
	got, err := m.ageFdbEntries(uint64(time.Second), nil)
	if err == nil || got == nil || len(got) != 0 {
		t.Errorf("owner read failure: %v (%v), want an empty list and the error", got, err)
	}
	var e FdbEntry
	if fdb.Lookup(&k, &e) != nil {
		t.Error("the entry whose owner could not be read was deleted")
	}

	m, fdb, _ = fdbAgeMaps(t, h, true, false)
	if err := fdb.Put(&k, make([]byte, fdb.ValueSize())); err != nil {
		t.Fatal(err)
	}
	got, err = m.ageFdbEntries(uint64(time.Second), nil)
	if err == nil || !strings.HasPrefix(err.Error(), "failed to iterate fdb map: ") || got != nil {
		t.Errorf("scan failure: %v (%v), want nil and the iterate error", got, err)
	}
}

func TestFdbMapUsageAfterAgeing(t *testing.T) {
	m, fdb, _ := fdbAgeMaps(t, newXDPTestHelper(t), false, false)
	capacity := int(fdb.MaxEntries())
	for i := range capacity {
		k := fdbAgeKey(byte(i))
		e := FdbEntry{IsStatic: 1}
		if i == 0 {
			e = FdbEntry{LastSeen: CurrentKtimeNs() - uint64(10*time.Second)}
		}
		if err := fdb.Put(&k, &e); err != nil {
			t.Fatal(err)
		}
	}
	aged, err := m.AgeFdbEntries(uint64(time.Second), nil)
	entries, limit, _ := m.FdbMapUsage()
	if limit != capacity {
		t.Fatalf("capacity %d, want %d", limit, capacity)
	}
	if err != nil || len(aged) != 1 || entries != capacity-1 {
		t.Fatalf("aged %d, remaining %d, err %v, want 1 and %d", len(aged), entries, err, capacity-1)
	}
	if _, err := m.LearnFdb(10, aged[0].MAC, 1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.LearnFdb(10, net.HardwareAddr{2, 0, 0, 0, 1, 0}, 1, false); !errors.Is(err, unix.E2BIG) {
		t.Fatalf("insert into full map: %v, want E2BIG", err)
	}
	if entries, _, seq := m.FdbMapUsage(); entries >= 0 || seq != 1 {
		t.Fatalf("failed insert left a stale count of %d", entries)
	}
	if _, err := m.AgeLocalFdbEntries(0, func(uint16) bool { return true }, nil); err != nil {
		t.Fatal(err)
	}
	if entries, _, seq := m.FdbMapUsage(); entries != capacity-1 || seq != 1 {
		t.Fatalf("later walk: entries %d, refusal sequence %d, want %d and 1", entries, seq, capacity-1)
	}
}

// Use the scope check to change each candidate between the walk and the
// delete. Even another stale entry on the same key must survive.
func TestAgeFdbRechecksAfterUnlockedWalk(t *testing.T) {
	m, fdb, _ := fdbAgeMaps(t, newXDPTestHelper(t), false, false)
	const n = 7
	for i := range n {
		k := fdbAgeKey(byte(i))
		e := FdbEntry{Oif: 1, BdId: k.BdId, LastSeen: 1}
		if err := fdb.Put(&k, &e); err != nil {
			t.Fatal(err)
		}
	}
	visited := make(map[FdbKey]bool)
	scope := func(k FdbKey, e FdbEntry) bool {
		if visited[k] {
			if k.Mac[5] == 6 {
				e.LastSeen = CurrentKtimeNs()
				if err := fdb.Put(&k, &e); err != nil {
					t.Fatal(err)
				}
			}
			return k.Mac[5] != 4 // the BD has left the ageing scope
		}
		visited[k] = true
		if !m.controlLifecycle.TryLock() {
			t.Fatal("the walk blocked map writers")
		}
		m.controlLifecycle.Unlock()
		switch k.Mac[5] {
		case 0:
			e.Oif++ // moved, still stale and in scope
		case 1:
			e.IsRemote = 1
			e.PeerIndex = 42
		case 2:
			e.LastSeen++ // refreshed but still older than the threshold
		case 3:
			// An RPC took ownership with the same forwarding value.
			if err := m.CreateFdb(k.BdId, k.Mac[:], &e); err != nil {
				t.Fatal(err)
			}
			return true
		default:
			return true
		}
		if err := fdb.Put(&k, &e); err != nil {
			t.Fatal(err)
		}
		return true
	}
	aged, err := m.ageFdbEntries(uint64(time.Second), scope)
	if err != nil || len(visited) != n || len(aged) != 1 || aged[0].MAC[5] != 5 {
		t.Fatalf("visited %d, aged %v, err %v, want only MAC 5", len(visited), aged, err)
	}
	k := fdbAgeKey(3)
	if tag, ok, err := m.fdbOwners.Lookup(&k); err != nil || !ok || tag != OwnerRPC {
		t.Fatalf("lost RPC owner: %q, %v, %v", tag, ok, err)
	}
}

func TestAgeFdbPreservesConcurrentRefusal(t *testing.T) {
	m, fdb, _ := fdbAgeMaps(t, newXDPTestHelper(t), false, false)
	k := fdbAgeKey(1)
	if err := fdb.Put(&k, &FdbEntry{LastSeen: 1}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		_, err := m.ageFdbEntries(0, func(FdbKey, FdbEntry) bool {
			if !m.controlLifecycle.TryLock() {
				t.Fatal("the walk blocked a refused insert")
			}
			m.observeFdbLocked(-1)
			m.controlLifecycle.Unlock()
			return false
		})
		if err != nil {
			t.Fatal(err)
		}
		if count, _, seq := m.FdbMapUsage(); count != -1 || seq != 1 {
			t.Fatalf("stale count %d, sequence %d, want -1 and 1", count, seq)
		}
	}
	if _, err := m.AgeFdbEntries(0, nil); err != nil {
		t.Fatal(err)
	}
	if count, _, seq := m.FdbMapUsage(); count != 0 || seq != 1 {
		t.Fatalf("after recovery got %d, sequence %d, want 0 and 1", count, seq)
	}
}

// A hash walk that uses the last key as its cursor restarts at the first
// bucket when a writer removes that key. With a full map this aborts the
// walk and no stale entry is removed.
func TestAgeFdbConcurrentDelete(t *testing.T) {
	m, fdb, _ := fdbAgeMaps(t, newXDPTestHelper(t), false, false)
	n := int(fdb.MaxEntries())
	for i := range n {
		k := fdbAgeKey(byte(i))
		if err := fdb.Put(&k, &FdbEntry{Oif: 1, LastSeen: 1}); err != nil {
			t.Fatal(err)
		}
	}
	seen := make(map[FdbKey]bool)
	aged, err := m.ageFdbEntries(0, func(k FdbKey, _ FdbEntry) bool {
		if !seen[k] {
			seen[k] = true
			if len(seen) == n/2 {
				if err := m.DeleteLearnedFdb(k.BdId, k.Mac[:], 1); err != nil {
					t.Fatal(err)
				}
			}
		}
		return true
	})
	if err != nil || len(aged) != n-1 {
		t.Fatalf("aged %d of %d remaining entries, err %v", len(aged), n-1, err)
	}
	if count, _, _ := m.FdbMapUsage(); count > 1 {
		t.Fatalf("the walk counted entries twice, reported %d after ageing", count)
	}
}

// A writer can delete an entry the walk has counted and insert another in a
// bucket it has yet to read. Counting both must not report a map that never
// held more than capacity-1 entries as full.
func TestFdbMapUsageConcurrentReplace(t *testing.T) {
	h := newXDPTestHelper(t)
	// The buckets are seeded per map, so try until the walk sees the new entry.
	for range 64 {
		m, fdb, _ := fdbAgeMaps(t, h, false, false)
		n := int(fdb.MaxEntries()) - 1
		now := CurrentKtimeNs()
		for i := range n {
			k := fdbAgeKey(byte(i))
			// One second old: due for the scope check, which keeps them all.
			if err := fdb.Put(&k, &FdbEntry{Oif: 1, LastSeen: now - uint64(time.Second)}); err != nil {
				t.Fatal(err)
			}
		}
		added := fdbAgeKey(200)
		replaced, seen := false, false
		if _, err := m.ageFdbEntries(0, func(k FdbKey, _ FdbEntry) bool {
			seen = seen || k == added
			if replaced {
				return false
			}
			replaced = true
			if err := m.DeleteLearnedFdb(k.BdId, k.Mac[:], 1); err != nil {
				t.Fatal(err)
			}
			if err := fdb.Put(&added, &FdbEntry{Oif: 1, LastSeen: 1}); err != nil {
				t.Fatal(err)
			}
			return false
		}); err != nil {
			t.Fatal(err)
		}
		if entries, capacity, _ := m.FdbMapUsage(); entries != n && seen || entries >= capacity {
			t.Fatalf("reported %d entries, the map holds %d of %d", entries, n, capacity)
		}
		if seen {
			return
		}
	}
	t.Fatal("no walk read the bucket of the new entry after the replacement")
}
