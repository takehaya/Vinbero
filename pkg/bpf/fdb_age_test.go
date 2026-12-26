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
