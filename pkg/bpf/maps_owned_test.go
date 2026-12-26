package bpf

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// These tests need only maps, not the full program's verifier load.
func newOwnedTestMaps(t *testing.T) *MapOperations {
	t.Helper()
	newMap := func(typ ebpf.MapType, key, value uint32) *ebpf.Map {
		spec := &ebpf.MapSpec{Type: typ, KeySize: key, ValueSize: value, MaxEntries: 32}
		if typ == ebpf.LPMTrie {
			spec.Flags = 1
		}
		m, err := ebpf.NewMap(spec)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	o := &BpfObjects{}
	o.MupUplinkV4Map = newMap(ebpf.LPMTrie, uint32(binary.Size(MupUplinkV4Key{})), uint32(binary.Size(HeadendEntry{})))
	o.MupUplinkV6Map = newMap(ebpf.LPMTrie, uint32(binary.Size(MupUplinkV6Key{})), uint32(binary.Size(HeadendEntry{})))
	o.MupUplinkV4OwnerMap = newMap(ebpf.Hash, uint32(binary.Size(MupUplinkV4Key{})), auxOwnerTagBytes)
	o.MupUplinkV6OwnerMap = newMap(ebpf.Hash, uint32(binary.Size(MupUplinkV6Key{})), auxOwnerTagBytes)
	o.FdbMap = newMap(ebpf.Hash, uint32(binary.Size(FdbKey{})), uint32(binary.Size(FdbEntry{})))
	o.HeadendL2Map = newMap(ebpf.Hash, uint32(binary.Size(HeadendL2Key{})), uint32(binary.Size(HeadendEntry{}))) // read for a local entry's circuit VLAN
	o.FdbOwnerMap = newMap(ebpf.Hash, uint32(binary.Size(FdbKey{})), auxOwnerTagBytes)
	o.BdPeerMap = newMap(ebpf.Hash, uint32(binary.Size(BdPeerKey{})), uint32(binary.Size(HeadendEntry{})))
	o.BdPeerOwnerMap = newMap(ebpf.Hash, uint32(binary.Size(BdPeerKey{})), auxOwnerTagBytes)
	o.BdPeerReverseMap = newMap(ebpf.Hash, uint32(binary.Size(BdPeerReverseKey{})), uint32(binary.Size(BdPeerReverseVal{})))
	o.BdPeerL2ExtMap = newMap(ebpf.Hash, uint32(binary.Size(BpfBdPeerL2ExtKey{})), uint32(binary.Size(BpfBdPeerL2ExtVal{})))
	slots, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1 << 16})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slots.Close() })
	o.BdFloodSlotsMap = slots
	return reopenOwnedTestMaps(o)
}
func reopenOwnedTestMaps(o *BpfObjects) *MapOperations {
	return &MapOperations{objs: o, mupUplinkV4Owners: newEntryOwnerMap(o.MupUplinkV4OwnerMap), mupUplinkV6Owners: newEntryOwnerMap(o.MupUplinkV6OwnerMap), fdbOwners: newEntryOwnerMap(o.FdbOwnerMap), bdPeerOwners: newEntryOwnerMap(o.BdPeerOwnerMap)}
}
func requireOwnerMismatch(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrEntryOwnerMismatch) {
		t.Fatalf("got %v, want owner mismatch", err)
	}
}

func TestOwnedMupUplink(t *testing.T) {
	m := newOwnedTestMaps(t)
	owner := OwnerPluginBundle("routes")
	for _, v6 := range []bool{false, true} {
		create, del, get := m.CreateMupUplinkV4Owned, m.DeleteMupUplinkV4Owned, m.GetMupUplinkV4Owner
		endpoint := "192.0.2.1"
		if v6 {
			create, del, get = m.CreateMupUplinkV6Owned, m.DeleteMupUplinkV6Owned, m.GetMupUplinkV6Owner
			endpoint = "2001:db8::1"
		}
		if err := create(7, endpoint, 100, 32, &HeadendEntry{}, owner); err != nil {
			t.Fatal(err)
		}
		requireOwnerMismatch(t, create(7, endpoint, 100, 32, &HeadendEntry{}, OwnerRPC))
		requireOwnerMismatch(t, del(7, endpoint, 100, 32, OwnerRPC))
		if tag, ok, err := get(7, endpoint, 100, 32); err != nil || !ok || tag != owner {
			t.Fatalf("owner %q %v %v", tag, ok, err)
		}
		if err := del(7, endpoint, 100, 32, owner); err != nil {
			t.Fatal(err)
		}
		if tag, ok, err := get(7, endpoint, 100, 32); err != nil || ok || tag != "" {
			t.Fatalf("owner survived: %q %v %v", tag, ok, err)
		}
	}
	key, _ := buildMupUplinkV4Key(7, "192.0.2.1", 0, 0)
	if err := m.objs.MupUplinkV4Map.Put(key, &HeadendEntry{}); err != nil {
		t.Fatal(err)
	}
	requireOwnerMismatch(t, m.CreateMupUplinkV4Owned(7, "192.0.2.1", 0, 0, &HeadendEntry{}, owner))
	requireOwnerMismatch(t, m.DeleteMupUplinkV4Owned(7, "192.0.2.1", 0, 0, owner))
	// A covering legacy prefix is not the exact entry being claimed.
	if err := m.CreateMupUplinkV4Owned(7, "192.0.2.1", 100, 32, &HeadendEntry{}, owner); err != nil {
		t.Fatal(err)
	}
	restarted := reopenOwnedTestMaps(m.objs)
	inventory, err := restarted.ListMupUplinkV4Owners()
	if err != nil || len(inventory) != 1 {
		t.Fatalf("restart inventory %v %v", inventory, err)
	}
	entries, err := restarted.ListMupUplinkV4()
	if err != nil || len(entries) != 2 {
		t.Fatalf("uplinks: %v, %v", entries, err)
	}
	for k := range inventory {
		if _, ok := entries[k]; !ok {
			t.Fatal("missing exact uplink")
		}
		k.Teid[3]++
		if _, ok := entries[k]; ok {
			t.Fatal("covering prefix matched a different TEID")
		}
	}
	if err := m.objs.MupUplinkV4Map.Freeze(); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteMupUplinkV4Owned(7, "192.0.2.1", 100, 32, owner); err == nil {
		t.Fatal("delete on frozen map succeeded")
	}
	inventory, err = restarted.ListMupUplinkV4Owners()
	if err != nil || len(inventory) != 1 {
		t.Fatalf("failed-delete owner lost %v %v", inventory, err)
	}
}
func TestOwnedFdb(t *testing.T) {
	m := newOwnedTestMaps(t)
	owner := OwnerPluginBundle("routes")
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	operatorMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	if err := m.CreateFdbOwned(100, mac, &FdbEntry{IsRemote: 1, LastSeen: 1}, owner); err != nil {
		t.Fatal(err)
	}
	entry, err := m.GetFdb(100, mac)
	if err != nil || entry.IsStatic != 1 || entry.LastSeen != 0 {
		t.Fatalf("control entry isn't protected: %+v %v", entry, err)
	}
	requireOwnerMismatch(t, m.CreateFdb(100, mac, &FdbEntry{}))
	requireOwnerMismatch(t, m.DeleteFdb(100, mac))
	if err := m.CreateFdb(100, operatorMAC, &FdbEntry{IsStatic: 1}); err != nil {
		t.Fatal(err)
	}
	if n, err := m.FlushFdb(100, false); err != nil || n != 1 {
		t.Fatalf("flush %d %v", n, err)
	}
	if aged, err := m.AgeFdbEntries(1, nil); err != nil || len(aged) != 0 {
		t.Fatalf("ager touched owned entry %v %v", aged, err)
	}
	inventory, err := reopenOwnedTestMaps(m.objs).ListFdbOwners()
	if err != nil || len(inventory) != 1 {
		t.Fatalf("restart inventory %v %v", inventory, err)
	}
	if err := m.objs.FdbMap.Put(buildFdbKey(100, operatorMAC), &FdbEntry{}); err != nil {
		t.Fatal(err)
	}
	requireOwnerMismatch(t, m.CreateFdbOwned(100, operatorMAC, &FdbEntry{}, owner))
	requireOwnerMismatch(t, m.DeleteFdbOwned(100, operatorMAC, owner))
	if err := m.objs.FdbMap.Freeze(); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteFdbOwned(100, mac, owner); err == nil {
		t.Fatal("delete on frozen map succeeded")
	}
	if tag, ok, err := m.GetFdbOwner(100, mac); err != nil || !ok || tag != owner {
		t.Fatalf("failed-delete owner lost %q %v %v", tag, ok, err)
	}
}
func TestOwnedBdPeer(t *testing.T) {
	m := newOwnedTestMaps(t)
	owner := OwnerPluginBundle("routes")
	src := [16]byte{0x20, 1}
	esi := [10]byte{}
	index, err := m.CreateBdPeerAtFreeIndexOwned(100, &HeadendEntry{}, esi, src, true, owner)
	if err != nil {
		t.Fatal(err)
	}
	requireOwnerMismatch(t, m.CreateBdPeer(100, index, &HeadendEntry{}, esi, src, true))
	_, err = m.DeleteBdPeer(100, index)
	requireOwnerMismatch(t, err)
	// A different forward slot must not steal the reverse key.
	requireOwnerMismatch(t, m.CreateBdPeerOwned(100, index+1, &HeadendEntry{}, esi, src, true, OwnerBGPEVPN(65000)))
	if n, err := m.FlushBdPeers(100); err != nil || n != 0 {
		t.Fatalf("flush %d %v", n, err)
	}
	inventory, err := reopenOwnedTestMaps(m.objs).ListBdPeerOwners()
	if err != nil || len(inventory) != 1 {
		t.Fatalf("restart inventory %v %v", inventory, err)
	}
	// Owner cleanup failure leaves an inventoried, unreusable slot.
	if err := m.objs.BdPeerOwnerMap.Freeze(); err != nil {
		t.Fatal(err)
	}
	if occupied, err := m.DeleteBdPeerOwned(100, index, owner); !occupied || err == nil {
		t.Fatalf("cleanup failure %v %v", occupied, err)
	}
	if got := m.FindFreeBdPeerIndex(100); got == index {
		t.Fatal("reused a slot with pending owner cleanup")
	}
	inventory, err = m.ListBdPeerOwners()
	if err != nil || len(inventory) != 1 {
		t.Fatalf("cleanup tombstone lost %v %v", inventory, err)
	}
}
func TestOwnedCreationRequiresOwnerPersistence(t *testing.T) {
	m := newOwnedTestMaps(t)
	owner := OwnerPluginBundle("routes")
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	if err := m.objs.FdbOwnerMap.Freeze(); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateFdbOwned(100, mac, &FdbEntry{}, owner); err == nil {
		t.Fatal("write succeeded without persisted owner")
	}
	if _, err := m.GetFdb(100, mac); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("main map changed: %v", err)
	}
}

func TestOrdinaryOwnerInventoryAfterPartialDeletion(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		name := "v4"
		if v6 {
			name = "v6"
		}
		t.Run(name, func(t *testing.T) {
			keySize := uint32(binary.Size(HeadendV4Key{}))
			if v6 {
				keySize = uint32(binary.Size(HeadendV6Key{}))
			}
			main, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: keySize, ValueSize: uint32(binary.Size(HeadendEntry{})), MaxEntries: 4, Flags: 1})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = main.Close() })
			owners, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: keySize, ValueSize: auxOwnerTagBytes, MaxEntries: 4})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = owners.Close() })
			objects := &BpfObjects{}
			if v6 {
				objects.HeadendV6Map, objects.HeadendV6OwnerMap = main, owners
			} else {
				objects.HeadendV4Map, objects.HeadendV4OwnerMap = main, owners
			}
			fresh := func() *MapOperations {
				return &MapOperations{objs: objects, headendV4Owners: newEntryOwnerMap(objects.HeadendV4OwnerMap), headendV6Owners: newEntryOwnerMap(objects.HeadendV6OwnerMap)}
			}
			m := fresh()
			create, del, list, live := m.CreateHeadendV4, m.DeleteHeadendV4, m.ListHeadendV4Owners, m.ListHeadendV4
			prefix := "10.0.0.1/32"
			if v6 {
				create, del, list, live = m.CreateHeadendV6, m.DeleteHeadendV6, m.ListHeadendV6Owners, m.ListHeadendV6
				prefix = "fd00:10::1/128"
			}
			owner := OwnerPluginBundle("ordinary")
			if err := create(prefix, &HeadendEntry{}, owner); err != nil {
				t.Fatal(err)
			}
			if err := owners.Freeze(); err != nil {
				t.Fatal(err)
			}
			if err := del(prefix, owner); err == nil {
				t.Fatal("frozen owner accepted deletion")
			}
			if entries, err := live(); err != nil || len(entries) != 0 {
				t.Fatalf("main deletion did not precede owner failure: %v %v", entries, err)
			}
			for _, scan := range []func() (map[string]OwnerTag, error){list, func() (map[string]OwnerTag, error) {
				if v6 {
					return fresh().ListHeadendV6Owners()
				}
				return fresh().ListHeadendV4Owners()
			}} {
				inventory, err := scan()
				if err != nil || len(inventory) != 1 || inventory[prefix] != owner {
					t.Fatalf("owner-only reservation missing: %v %v", inventory, err)
				}
			}
			if err := owners.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := list(); err == nil {
				t.Fatal("closed owner inventory reported success")
			}
		})
	}
}

// ListBdPeerRemotes gives, per peer, the remote sources it was written
// with: what a restarted writer reads to tell which of its declarations an
// installed peer belongs to.
func TestBdPeerRemoteInventory(t *testing.T) {
	m := newOwnedTestMaps(t)
	owner := OwnerBGPEVPN(65000)
	esi := [ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	src := [16]byte{0x20, 1, 0xd, 0xb8, 15: 2}
	segment, err := m.CreateBdPeerAtFreeIndexOwned(100, &HeadendEntry{NumSegments: 1}, esi, src, true, owner)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := m.CreateBdPeerAtFreeIndexOwned(100, &HeadendEntry{NumSegments: 1, Flags: HeadendFlagFloodExclude}, [ESILen]byte{}, [16]byte{}, false, owner)
	if err != nil {
		t.Fatal(err)
	}
	remotes, err := m.ListBdPeerRemotes()
	if err != nil {
		t.Fatal(err)
	}
	if got := remotes[BdPeerKey{BdId: 100, Index: segment}]; len(got) != 1 || got[0] != src {
		t.Fatalf("remotes of peer %d = %x, want %x", segment, got, src)
	}
	if got, ok := remotes[BdPeerKey{BdId: 100, Index: plain}]; ok {
		t.Fatalf("peer %d, written without a reverse entry, lists %x", plain, got)
	}
	if _, err := m.DeleteBdPeerOwned(100, segment, owner); err != nil {
		t.Fatal(err)
	}
	if remotes, err = m.ListBdPeerRemotes(); err != nil {
		t.Fatal(err)
	}
	if len(remotes) != 0 {
		t.Fatalf("a deleted peer still lists remotes: %v", remotes)
	}
}

// A plugin's first write of an uplink looks for an untagged entry at its
// key in a few lookups. It used to walk the map, so the first sync of n
// sessions grew with the square of n, all of it under controlLifecycle.
func TestOwnedMupUplinkFirstWriteDoesNotWalkTheMap(t *testing.T) {
	if !lpmNextKeyExact() {
		t.Skip("NextKey of this kernel is not exact: a key it finds is confirmed by a walk")
	}
	const n, writes = 4000, 200
	newMap := func(typ ebpf.MapType, key, value uint32) *ebpf.Map {
		spec := &ebpf.MapSpec{Type: typ, KeySize: key, ValueSize: value, MaxEntries: n + writes + 16}
		if typ == ebpf.LPMTrie {
			spec.Flags = 1
		}
		m, err := ebpf.NewMap(spec)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	o := &BpfObjects{}
	o.MupUplinkV4Map = newMap(ebpf.LPMTrie, uint32(binary.Size(MupUplinkV4Key{})), uint32(binary.Size(HeadendEntry{})))
	o.MupUplinkV4OwnerMap = newMap(ebpf.Hash, uint32(binary.Size(MupUplinkV4Key{})), auxOwnerTagBytes)
	m := &MapOperations{objs: o, mupUplinkV4Owners: newEntryOwnerMap(o.MupUplinkV4OwnerMap)}
	for i := range n {
		if err := m.CreateMupUplinkV4Owned(7, "192.0.2.1", uint32(i), 32, &HeadendEntry{}, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	walk := fastestOf3(func() {
		if err := eachKey(o.MupUplinkV4Map, func(*MupUplinkV4Key) bool { return true }); err != nil {
			t.Fatal(err)
		}
	})
	owner := OwnerPluginBundle("routes")
	start := time.Now()
	for i := range writes {
		if err := m.CreateMupUplinkV4Owned(7, "192.0.2.2", uint32(i), 32, &HeadendEntry{}, owner); err != nil {
			t.Fatal(err)
		}
	}
	took := time.Since(start)
	t.Logf("%d first writes %v, one walk of %d keys %v", writes, took, n, walk)
	if took > 10*walk {
		t.Errorf("%d first writes in a map of %d took %.1f walks", writes, n, float64(took)/float64(walk))
	}
	// An untagged entry at the key still refuses, one that only covers it
	// does not.
	key, _ := buildMupUplinkV4Key(7, "192.0.2.3", 0, 16)
	if err := o.MupUplinkV4Map.Put(key, &HeadendEntry{}); err != nil {
		t.Fatal(err)
	}
	requireOwnerMismatch(t, m.CreateMupUplinkV4Owned(7, "192.0.2.3", 0, 16, &HeadendEntry{}, owner))
	if err := m.CreateMupUplinkV4Owned(7, "192.0.2.3", 5, 32, &HeadendEntry{}, owner); err != nil {
		t.Fatalf("a key an untagged entry only covers: %v", err)
	}
}

func TestBdPeerReverseDeleteChecksOwnerAndIndex(t *testing.T) {
	m := newOwnedTestMaps(t)
	owner := OwnerBGPEVPN(65000)
	src := rangeTestSrc(1)
	idx, err := m.CreateBdPeerAtFreeIndexOwned(100, rangeTestPeer(t, 1, true), [ESILen]byte{}, src, true, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		index uint16
		tag   OwnerTag
		want  int
	}{
		{idx, OwnerPluginBundle("other"), 1},
		{idx + 1, owner, 1},
		{idx, owner, 0},
		{idx, owner, 0},
	} {
		if err := m.DeleteBdPeerReverseIfOwned(100, tc.index, src, tc.tag); err != nil {
			t.Fatal(err)
		}
		if remotes, err := m.ListBdPeerRemotes(); err != nil || len(remotes) != tc.want {
			t.Fatalf("after delete by %v at %d, got %v, %v", tc.tag, tc.index, remotes, err)
		}
	}
}
