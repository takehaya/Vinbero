package bpf

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// ecmpPutPath is a one-segment path to fd00:<n>::1 with the given weight.
func ecmpPutPath(n int, weight uint16) EcmpPath {
	var segs [MaxSegments][IPv6AddrLen]uint8
	segs[0] = netip.MustParseAddr(fmt.Sprintf("fd00:%x::1", n)).As16()
	return EcmpPath{Entry: &HeadendEntry{NumSegments: 1, Segments: segs}, Weight: weight}
}

// smallHashLike returns an empty HASH map with the key and value sizes of
// like and room for maxEntries entries, so a write past them fails.
func smallHashLike(t *testing.T, like *ebpf.Map, maxEntries uint32) *ebpf.Map {
	t.Helper()
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: like.KeySize(), ValueSize: like.ValueSize(), MaxEntries: maxEntries})
	if err != nil {
		t.Fatalf("create map: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func ecmpPathSlots(t *testing.T, m *ebpf.Map, groupID uint32) []uint32 {
	t.Helper()
	var out []uint32
	for i := range uint32(EcmpMaxPaths) {
		var e HeadendEntry
		if err := m.Lookup(EcmpPathKey{GroupId: groupID, PathIndex: i}, &e); err == nil {
			out = append(out, i)
		}
	}
	return out
}

// PutEcmpGroup validates the whole request (group id, path count, then per
// path: nil, segment count, weight) before it checks the owner, and
// notifies the outer destinations of the paths even when it refuses.
func TestPutEcmpGroupValidation(t *testing.T) {
	h := newXDPTestHelper(t)
	var notified [][]netip.Addr
	h.mapOps.SetEncapChangeHook(func(d []netip.Addr) { notified = append(notified, d) })
	t.Cleanup(func() { h.mapOps.SetEncapChangeHook(nil) })
	if err := h.mapOps.PutEcmpGroup(5, []EcmpPath{ecmpPutPath(1, 1)}, OwnerTag("bgp:v1:asn=1:ecmp")); err != nil {
		t.Fatal(err)
	}
	bad := ecmpPutPath(2, 1)
	bad.Entry.NumSegments = MaxSegments + 1
	zero := ecmpPutPath(3, 1)
	zero.Entry.NumSegments = 0
	nine := make([]EcmpPath, EcmpMaxPaths+1)
	for i := range nine {
		nine[i] = ecmpPutPath(i, 1)
	}
	cases := []struct {
		name  string
		id    uint32
		paths []EcmpPath
		owner OwnerTag
		want  string
		is    error
	}{
		{"sentinel", 0, []EcmpPath{ecmpPutPath(1, 1)}, OwnerRPC, "ecmp group id 0 is the no-group sentinel", nil},
		{"sentinel before count", 0, nil, OwnerRPC, "ecmp group id 0 is the no-group sentinel", nil},
		{"none", 5, nil, OwnerRPC, "ecmp group 5: 0 paths out of range 1..8", nil},
		{"too many", 5, nine, OwnerRPC, "ecmp group 5: 9 paths out of range 1..8", nil},
		{"nil path", 5, []EcmpPath{ecmpPutPath(1, 1), {Weight: 1}}, OwnerRPC, "ecmp group 5: path 1 is nil", nil},
		{"too many segments", 5, []EcmpPath{bad}, OwnerRPC, fmt.Sprintf("ecmp group 5: path 0 has %d segments, want 1..%d", MaxSegments+1, MaxSegments), nil},
		{"no segments", 5, []EcmpPath{zero}, OwnerRPC, fmt.Sprintf("ecmp group 5: path 0 has 0 segments, want 1..%d", MaxSegments), nil},
		{"segments before weight", 5, []EcmpPath{{Entry: zero.Entry, Weight: 0}}, OwnerRPC, fmt.Sprintf("ecmp group 5: path 0 has 0 segments, want 1..%d", MaxSegments), nil},
		{"zero weight", 5, []EcmpPath{ecmpPutPath(1, 1), ecmpPutPath(2, 0)}, OwnerRPC, "ecmp group 5: path 1 has zero weight (marks an unused slot)", nil},
		{"path order", 5, []EcmpPath{ecmpPutPath(1, 0), {Weight: 1}}, OwnerRPC, "ecmp group 5: path 0 has zero weight (marks an unused slot)", nil},
		{"validation before owner", 5, []EcmpPath{ecmpPutPath(1, 0)}, OwnerRPC, "ecmp group 5: path 0 has zero weight (marks an unused slot)", nil},
		{"owner mismatch", 5, []EcmpPath{ecmpPutPath(1, 1)}, OwnerRPC, "", ErrEntryOwnerMismatch},
		{"empty owner", 6, []EcmpPath{ecmpPutPath(1, 1)}, "", "", ErrEmptyOwner},
	}
	for _, c := range cases {
		notified = nil
		err := h.mapOps.PutEcmpGroup(c.id, c.paths, c.owner)
		switch {
		case c.is != nil && !errors.Is(err, c.is):
			t.Errorf("%s: err = %v, want %v", c.name, err, c.is)
		case c.is == nil && (err == nil || err.Error() != c.want):
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
		if want := h.mapOps.ecmpPathDsts(c.paths); len(want) > 0 && (len(notified) != 1 || len(notified[0]) != len(want)) {
			t.Errorf("%s: notified %v, want one notification of %v", c.name, notified, want)
		}
	}
	if info, _, err := h.mapOps.GetEcmpGroup(6); err != nil || info != nil {
		t.Errorf("a refused put left group 6: %+v, %v", info, err)
	}
}

// A failed write of a fresh group removes the path slots it wrote (also
// when the group info or the owner cannot be written); a failed replace
// leaves the slots and the installed group info as they are. A replace
// trims the tail slots before it resets the liveness bitmap.
func TestPutEcmpGroupFailures(t *testing.T) {
	h := newXDPTestHelper(t)
	const id = 9
	three := []EcmpPath{ecmpPutPath(1, 1), ecmpPutPath(2, 2), ecmpPutPath(3, 3)}
	withMaps := func(swap func(o *BpfObjects)) (*MapOperations, *BpfObjects) {
		o := *h.objs
		swap(&o)
		return NewMapOperations(&o), &o
	}

	t.Run("fresh, owner before any path", func(t *testing.T) {
		m, _ := withMaps(func(o *BpfObjects) {
			o.EcmpPathMap = smallHashLike(t, h.objs.EcmpPathMap, 1)
			o.EcmpGroupOwnerMap = smallHashLike(t, h.objs.EcmpGroupOwnerMap, 1)
			if err := newEntryOwnerMap(o.EcmpGroupOwnerMap).Put(uint32(1), OwnerRPC); err != nil {
				t.Fatal(err)
			}
		})
		// Neither map can fit the declaration. A crash during a path
		// write must already have left an owner for the next sweep.
		err := m.PutEcmpGroupPolicy(PluginGroupBase, three, OwnerPluginBundle("chain"), 1, true)
		if err == nil || !strings.HasPrefix(err.Error(), "failed to put ecmp group owner: ") {
			t.Fatalf("expected the owner write to fail first, got %v", err)
		}
	})

	t.Run("fresh, path write fails", func(t *testing.T) {
		m, o := withMaps(func(o *BpfObjects) { o.EcmpPathMap = smallHashLike(t, h.objs.EcmpPathMap, 2) })
		err := m.PutEcmpGroup(id, three, OwnerRPC)
		if err == nil || !strings.HasPrefix(err.Error(), "put ecmp_path_map[9,2]: ") {
			t.Fatalf("err = %v, want the write of path 2", err)
		}
		if got := ecmpPathSlots(t, o.EcmpPathMap, id); len(got) != 0 {
			t.Errorf("slots %v left, want the written ones removed", got)
		}
		if info, _, _ := h.mapOps.GetEcmpGroup(id); info != nil {
			t.Errorf("group info written: %+v", info)
		}
		if _, ok, err := newEntryOwnerMap(o.EcmpGroupOwnerMap).Lookup(uint32(id)); ok || err != nil {
			t.Errorf("owner written (%v)", err)
		}
	})

	t.Run("fresh, group write fails", func(t *testing.T) {
		g := smallHashLike(t, h.objs.EcmpGroupMap, 1)
		if err := g.Put(uint32(1000), make([]byte, g.ValueSize())); err != nil {
			t.Fatal(err)
		}
		m, o := withMaps(func(o *BpfObjects) {
			o.EcmpPathMap = smallHashLike(t, h.objs.EcmpPathMap, 64)
			o.EcmpGroupMap = g
		})
		err := m.PutEcmpGroup(id, three, OwnerRPC)
		if err == nil || !strings.HasPrefix(err.Error(), "failed to put ecmp group entry: ") {
			t.Fatalf("err = %v, want the group write", err)
		}
		if got := ecmpPathSlots(t, o.EcmpPathMap, id); len(got) != 0 {
			t.Errorf("slots %v left, want them removed", got)
		}
	})

	t.Run("fresh, owner write fails", func(t *testing.T) {
		ow := smallHashLike(t, h.objs.EcmpGroupOwnerMap, 1)
		if err := ow.Put(uint32(1000), make([]byte, ow.ValueSize())); err != nil {
			t.Fatal(err)
		}
		m, o := withMaps(func(o *BpfObjects) {
			o.EcmpPathMap = smallHashLike(t, h.objs.EcmpPathMap, 64)
			o.EcmpGroupMap = smallHashLike(t, h.objs.EcmpGroupMap, 4)
			o.EcmpGroupOwnerMap = ow
		})
		err := m.PutEcmpGroup(id, three, OwnerRPC)
		if err == nil || !strings.HasPrefix(err.Error(), "failed to put ecmp group owner: ") {
			t.Fatalf("err = %v, want the owner write", err)
		}
		if got := ecmpPathSlots(t, o.EcmpPathMap, id); len(got) != 0 {
			t.Errorf("slots %v left, want them removed", got)
		}
		var info EcmpGroupInfo
		if err := o.EcmpGroupMap.Lookup(uint32(id), &info); err == nil {
			t.Error("group info left behind")
		}
	})

	t.Run("replace, path write fails", func(t *testing.T) {
		p := smallHashLike(t, h.objs.EcmpPathMap, 3)
		m, o := withMaps(func(o *BpfObjects) {
			o.EcmpPathMap = p
			o.EcmpGroupMap = smallHashLike(t, h.objs.EcmpGroupMap, 4)
			o.EcmpGroupOwnerMap = smallHashLike(t, h.objs.EcmpGroupOwnerMap, 4)
		})
		if err := m.PutEcmpGroup(id, three[:2], OwnerRPC); err != nil {
			t.Fatal(err)
		}
		if err := p.Put(EcmpPathKey{GroupId: 77, PathIndex: 0}, &HeadendEntry{}); err != nil {
			t.Fatal(err)
		}
		err := m.PutEcmpGroup(id, three, OwnerRPC)
		if err == nil || !strings.HasPrefix(err.Error(), "put ecmp_path_map[9,2]: ") {
			t.Fatalf("err = %v, want the write of path 2", err)
		}
		if got := ecmpPathSlots(t, o.EcmpPathMap, id); len(got) != 2 {
			t.Errorf("slots %v, want 0 and 1 kept", got)
		}
		var info EcmpGroupInfo
		if err := o.EcmpGroupMap.Lookup(uint32(id), &info); err != nil || info.NumPaths != 2 {
			t.Errorf("group info %+v (%v), want the old one with 2 paths", info, err)
		}
	})

	t.Run("replace, liveness reset fails after the trim", func(t *testing.T) {
		live, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 16})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = live.Close() })
		m, o := withMaps(func(o *BpfObjects) {
			o.EcmpPathMap = smallHashLike(t, h.objs.EcmpPathMap, 64)
			o.EcmpGroupMap = smallHashLike(t, h.objs.EcmpGroupMap, 4)
			o.EcmpGroupOwnerMap = smallHashLike(t, h.objs.EcmpGroupOwnerMap, 4)
			o.EcmpLiveMap = live
		})
		if err := m.PutEcmpGroup(id, three, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		err = m.PutEcmpGroup(id, three[:1], OwnerRPC)
		if err == nil || !strings.HasPrefix(err.Error(), "reset ecmp_live_map[9]: ") {
			t.Fatalf("err = %v, want the liveness reset", err)
		}
		if got := ecmpPathSlots(t, o.EcmpPathMap, id); len(got) != 1 || got[0] != 0 {
			t.Errorf("slots %v, want only 0 left", got)
		}
		var info EcmpGroupInfo
		if err := o.EcmpGroupMap.Lookup(uint32(id), &info); err != nil || info.NumPaths != 1 || info.Weight[0] != 1 || info.Weight[1] != 0 {
			t.Errorf("group info %+v (%v), want the new one", info, err)
		}
	})
}

// Even a single-path update must check the owner inside the same
// critical section as creation and deletion. Otherwise it can write
// into a different group that has reused the ID.
func TestEcmpLifecycleCoversOwnerOperations(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	for _, step := range []struct {
		name string
		run  func(OwnerTag) error
	}{
		{"create", func(owner OwnerTag) error { return m.PutEcmpGroup(42, []EcmpPath{ecmpPutPath(1, 1)}, owner) }},
		{"path", func(owner OwnerTag) error { return m.SetEcmpPath(42, 0, ecmpPutPath(2, 1).Entry, owner) }},
		{"delete", func(owner OwnerTag) error { return m.DeleteEcmpGroup(42, owner) }},
	} {
		checked := false
		m.ecmpGroupOwners.testHook = func(op string) {
			checked = checked || op == "lookup"
			if m.ecmpLifecycle.TryLock() {
				m.ecmpLifecycle.Unlock()
				t.Errorf("%s: %s outside the group lock", step.name, op)
			}
		}
		if err := step.run(OwnerRPC); err != nil || !checked {
			t.Fatalf("%s: checked owner = %v, err = %v", step.name, checked, err)
		}
	}
}
