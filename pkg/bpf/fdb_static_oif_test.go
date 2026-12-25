package bpf

import (
	"net"
	"testing"
)

// DeleteStaticFdbWhere removes only the local static entries on a gone oif
// that the RPC owns or nobody does. Dynamic, remote and other owners'
// entries stay, and learning can take a removed MAC on another port.
func TestDeleteStaticFdbWhere(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	const bd = 61
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{0x02, 0, 0, 0, 0x61, b} }
	t.Cleanup(func() {
		for b := byte(1); b <= 8; b++ {
			_ = m.DeleteFdb(bd, mac(b))
			_ = m.DeleteFdbOwned(bd, mac(b), "bgp:v1:evpn:test")
		}
	})
	if !m.MayHaveStaticFdbOif(903) {
		t.Error("before a walk every oif may have a static entry")
	}
	put := func(b byte, e *FdbEntry, owner OwnerTag) {
		t.Helper()
		if err := m.CreateFdbOwned(bd, mac(b), e, owner); err != nil {
			t.Fatalf("create %s: %v", mac(b), err)
		}
	}
	put(1, &FdbEntry{Oif: 901, IsStatic: 1}, OwnerRPC)              // removed
	put(2, &FdbEntry{Oif: 902, IsStatic: 1}, OwnerRPC)              // live oif
	put(3, &FdbEntry{Oif: 901, IsStatic: 0, LastSeen: 1}, OwnerRPC) // dynamic
	put(4, &FdbEntry{Oif: 901}, "bgp:v1:evpn:test")                 // another owner
	put(5, &FdbEntry{Oif: 901, IsStatic: 1, IsRemote: 1}, OwnerRPC) // remote
	if _, err := m.LearnFdb(bd, mac(6), 901, false); err != nil {   // learned
		t.Fatal(err)
	}

	calls := map[uint32]int{}
	removed, err := m.DeleteStaticFdbWhere(func(oif uint32) bool {
		calls[oif]++
		return oif == 901
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls[901] != 1 || calls[902] != 1 || len(calls) != 2 {
		t.Errorf("gone called %v, want once for each static oif (901, 902)", calls)
	}
	if len(removed) != 1 || removed[0].BDID != bd || removed[0].MAC.String() != mac(1).String() || removed[0].Oif != 901 {
		t.Fatalf("removed %+v, want only %s on 901", removed, mac(1))
	}
	for b := byte(1); b <= 6; b++ {
		_, err := m.GetFdb(bd, mac(b))
		if got, want := err == nil, b != 1; got != want {
			t.Errorf("%s present = %v, want %v", mac(b), got, want)
		}
	}
	if _, ok, _ := m.GetFdbOwner(bd, mac(1)); ok {
		t.Error("owner record of the removed entry left")
	}
	if ok, err := m.LearnFdb(bd, mac(1), 905, false); err != nil || !ok {
		t.Errorf("learning the removed MAC on a new port: %v, %v", ok, err)
	}

	// The index keeps 902 only: 901 has no entry of the RPC left, and the
	// other owner's entry there is not the RPC's to remove.
	if !m.MayHaveStaticFdbOif(902) || m.MayHaveStaticFdbOif(901) || m.MayHaveStaticFdbOif(903) {
		t.Error("index after the walk: want 902 only")
	}
	put(7, &FdbEntry{Oif: 903, IsStatic: 1}, OwnerRPC)
	if !m.MayHaveStaticFdbOif(903) {
		t.Error("a static entry written after the walk is not in the index")
	}

	// An entry with no owner record (an XDP plugin's write) on a gone oif
	// is removed by the next walk, and a call whose indexed oifs all live
	// does not walk.
	k := buildFdbKey(bd, mac(8))
	if err := h.objs.FdbMap.Update(k, &FdbEntry{Oif: 904, IsStatic: 1, BdId: bd}, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.objs.FdbMap.Delete(k) })
	if removed, err := m.DeleteStaticFdbWhere(func(oif uint32) bool { return oif == 904 }); err != nil || len(removed) != 0 {
		t.Errorf("call with live indexed oifs: %+v, %v; want no walk", removed, err)
	}
	removed, err = m.DeleteStaticFdbWhere(func(oif uint32) bool { return oif == 902 || oif == 904 })
	if err != nil || len(removed) != 2 {
		t.Errorf("removed %+v, %v; want the entries on 902 and 904", removed, err)
	}
	_ = m.DeleteFdb(bd, mac(7))

	// An entry written for a dead oif while the call looks the oifs up
	// (without the lock) is not in its walk. Its oif must stay in the
	// index, so the next call removes it.
	// The oif 907 of an unowned entry is not in the index, so it is looked
	// up after the walk.
	put(9, &FdbEntry{Oif: 906, IsStatic: 1}, OwnerRPC)
	k907 := buildFdbKey(bd, mac(11))
	if err := h.objs.FdbMap.Update(k907, &FdbEntry{Oif: 907, IsStatic: 1, BdId: bd}, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.DeleteFdb(bd, mac(9)); _ = m.DeleteFdb(bd, mac(10)); _ = h.objs.FdbMap.Delete(k907) })
	removed, err = m.DeleteStaticFdbWhere(func(oif uint32) bool {
		if oif == 907 {
			put(10, &FdbEntry{Oif: 906, IsStatic: 1}, OwnerRPC)
		}
		return oif == 906
	})
	if err != nil || len(removed) != 1 || removed[0].MAC.String() != mac(9).String() {
		t.Fatalf("removed %+v, %v; want the entry the walk saw", removed, err)
	}
	if !m.MayHaveStaticFdbOif(906) {
		t.Fatal("the index lost the oif of an entry written during the call")
	}
	if removed, err := m.DeleteStaticFdbWhere(func(oif uint32) bool { return oif == 906 }); err != nil || len(removed) != 1 {
		t.Errorf("next call removed %+v, %v; want the entry written during the first", removed, err)
	}
}
