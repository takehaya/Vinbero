package bpf

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// bdPeerMaps are private BD peer maps for one createBdPeerLocked case.
type bdPeerMaps struct {
	fwd, rev, ext, flood *ebpf.Map
}

// newBdPeerMap makes a private map like like. kind "" is a working map,
// "full" one that fill leaves with no room for another entry, "bad" one
// whose value size differs: a read of a key it holds and every write fail;
// "badkey" one whose key size differs: every operation fails.
func newBdPeerMap(t *testing.T, like *ebpf.Map, kind string, fill func(*ebpf.Map)) *ebpf.Map {
	t.Helper()
	spec := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: like.KeySize(), ValueSize: like.ValueSize(), MaxEntries: 64}
	switch kind {
	case "full":
		spec.MaxEntries = 1
	case "bad":
		spec.ValueSize += 8
	case "badkey":
		spec.KeySize += 8
	}
	m, err := ebpf.NewMap(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if kind == "full" {
		fill(m)
	}
	return m
}

// createBdPeerLocked snapshots the slot, sets its flood bit, writes the
// forward entry, then (writeReverse) the reverse entry, then the ESI ext
// entry (or deletes a stale one for a zero ESI). A failure after the
// forward write puts back what the slot held before -- the previous
// forward entry, or none and a cleared flood bit -- and the previous
// reverse entry; a failed snapshot or flood-bit write changes nothing.
func TestCreateBdPeerLockedSteps(t *testing.T) {
	h := newXDPTestHelper(t)
	const bd = 1
	floodIdx := uint16(3)
	outIdx := uint16(FloodPeerRange.Base + FloodPeerRange.Count + 5)
	if !FloodPeerRange.Contains(floodIdx) || FloodPeerRange.Contains(outIdx) {
		t.Fatal("index choice does not match the flood range")
	}
	src := netip.MustParseAddr("fc00::9").As16()
	esi := [ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	newEntry := &HeadendEntry{NumSegments: 1, BdId: bd}
	newEntry.Segments[0] = netip.MustParseAddr("fd00::1").As16()
	oldEntry := &HeadendEntry{NumSegments: 1, BdId: bd}
	oldEntry.Segments[0] = netip.MustParseAddr("fd00::2").As16()

	type tc struct {
		name             string
		index            uint16
		writeReverse     bool
		esi              [ESILen]byte
		prevFwd, prevRev bool // the slot / reverse key held an entry before
		prevExt          bool
		fwd, rev, ext    string // map kinds
		badFlood         bool
		err              string
		wantFwd          *HeadendEntry // nil: absent
		wantFlood        bool
		wantRev          *BdPeerReverseVal
		wantExt          bool
		leaked           bool
	}
	oldRev := &BdPeerReverseVal{Index: 9}
	cases := []tc{
		{name: "fresh, forward only", index: floodIdx, prevExt: true, wantFwd: newEntry, wantFlood: true},
		{name: "fresh, all", index: floodIdx, writeReverse: true, esi: esi, wantFwd: newEntry, wantFlood: true,
			wantRev: &BdPeerReverseVal{Index: floodIdx, Esi: esi}, wantExt: true},
		{name: "refresh, all", index: floodIdx, writeReverse: true, esi: esi, prevFwd: true, prevRev: true, wantFwd: newEntry, wantFlood: true,
			wantRev: &BdPeerReverseVal{Index: floodIdx, Esi: esi}, wantExt: true},
		{name: "outside the flood range", index: outIdx, wantFwd: newEntry},
		{name: "snapshot fails", index: floodIdx, fwd: "bad", err: "read existing bd peer entry {bd 1, index 3}: "},
		{name: "flood bit fails", index: floodIdx, badFlood: true, err: "read the flood slots of bd 1: "},
		{name: "fresh forward write fails", index: floodIdx, fwd: "full", err: "failed to put bd peer entry: "},
		{name: "reverse read fails, fresh", index: floodIdx, writeReverse: true, rev: "bad", err: "read existing bd peer reverse entry {bd 1}: "},
		{name: "reverse read fails, refresh", index: floodIdx, writeReverse: true, prevFwd: true, rev: "bad",
			err: "read existing bd peer reverse entry {bd 1}: ", wantFwd: oldEntry, wantFlood: true},
		{name: "reverse write fails, fresh", index: floodIdx, writeReverse: true, rev: "full", err: "failed to put bd peer reverse entry: "},
		{name: "reverse write fails, refresh", index: outIdx, writeReverse: true, prevFwd: true, rev: "full",
			err: "failed to put bd peer reverse entry: ", wantFwd: oldEntry},
		{name: "ext write fails, fresh", index: floodIdx, writeReverse: true, esi: esi, ext: "full", err: "failed to put bd peer L2 ESI ext: "},
		{name: "ext write fails, refresh", index: floodIdx, writeReverse: true, esi: esi, prevFwd: true, prevRev: true, ext: "full",
			err: "failed to put bd peer L2 ESI ext: ", wantFwd: oldEntry, wantFlood: true, wantRev: oldRev},
		{name: "ext write fails, no reverse", index: floodIdx, esi: esi, prevRev: true, ext: "full",
			err: "failed to put bd peer L2 ESI ext: ", wantRev: oldRev},
		{name: "stale ext delete fails, refresh", index: floodIdx, writeReverse: true, prevFwd: true, prevRev: true, ext: "badkey",
			err: "delete stale bd peer L2 ESI ext: ", wantFwd: oldEntry, wantFlood: true, wantRev: oldRev},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := &BdPeerKey{BdId: bd, Index: c.index}
			rKey := &BdPeerReverseKey{BdId: bd, SrcAddr: src}
			extKey := &BpfBdPeerL2ExtKey{BdId: bd, Index: c.index}
			pm := bdPeerMaps{
				fwd: newBdPeerMap(t, h.objs.BdPeerMap, c.fwd, func(m *ebpf.Map) { _ = m.Put(&BdPeerKey{BdId: 7}, oldEntry) }),
				rev: newBdPeerMap(t, h.objs.BdPeerReverseMap, c.rev, func(m *ebpf.Map) { _ = m.Put(&BdPeerReverseKey{BdId: 7}, oldRev) }),
				ext: newBdPeerMap(t, h.objs.BdPeerL2ExtMap, c.ext, func(m *ebpf.Map) { _ = m.Put(&BpfBdPeerL2ExtKey{BdId: 7}, &BpfBdPeerL2ExtVal{}) }),
			}
			if c.fwd == "bad" {
				if err := pm.fwd.Put(key, make([]byte, pm.fwd.ValueSize())); err != nil {
					t.Fatal(err)
				}
			}
			if c.rev == "bad" {
				if err := pm.rev.Put(rKey, make([]byte, pm.rev.ValueSize())); err != nil {
					t.Fatal(err)
				}
			}
			if c.badFlood {
				pm.flood = newBdPeerMap(t, h.objs.BdFloodSlotsMap, "", nil)
			} else {
				fl, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 16})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = fl.Close() })
				pm.flood = fl
			}
			if c.prevFwd {
				if err := pm.fwd.Put(key, oldEntry); err != nil {
					t.Fatal(err)
				}
				if FloodPeerRange.Contains(c.index) {
					if err := pm.flood.Put(uint32(bd), uint32(1)<<c.index); err != nil {
						t.Fatal(err)
					}
				}
			}
			if c.prevRev {
				if err := pm.rev.Put(rKey, oldRev); err != nil {
					t.Fatal(err)
				}
			}
			if c.prevExt {
				if err := pm.ext.Put(extKey, &BpfBdPeerL2ExtVal{Esi: esi}); err != nil {
					t.Fatal(err)
				}
			}
			o := *h.objs
			o.BdPeerMap, o.BdPeerReverseMap, o.BdPeerL2ExtMap, o.BdFloodSlotsMap = pm.fwd, pm.rev, pm.ext, pm.flood
			m := NewMapOperations(&o)
			var notified []netip.Addr
			m.SetEncapChangeHook(func(d []netip.Addr) { notified = append(notified, d...) })

			m.bdPeerLifecycle.Lock()
			err := m.createBdPeerLocked(bd, c.index, newEntry, c.esi, src, c.writeReverse)
			m.bdPeerLifecycle.Unlock()

			switch {
			case c.err == "" && err != nil:
				t.Fatalf("err = %v", err)
			case c.err != "" && (err == nil || !strings.HasPrefix(err.Error(), c.err)):
				t.Fatalf("err = %v, want prefix %q", err, c.err)
			}
			if errors.Is(err, ErrBdPeerForwardLeaked) != c.leaked {
				t.Errorf("ErrBdPeerForwardLeaked = %v, want %v", !c.leaked, c.leaked)
			}
			if len(notified) != 1 || notified[0] != netip.MustParseAddr("fd00::1") {
				t.Errorf("notified %v, want fd00::1", notified)
			}
			if c.fwd != "bad" {
				var got HeadendEntry
				ferr := pm.fwd.Lookup(key, &got)
				switch {
				case c.wantFwd == nil && ferr == nil:
					t.Errorf("forward entry present: %+v", got)
				case c.wantFwd != nil && (ferr != nil || got.Segments[0] != c.wantFwd.Segments[0]):
					t.Errorf("forward entry %+v (%v), want segment %v", got, ferr, c.wantFwd.Segments[0])
				}
			}
			if !c.badFlood {
				var bits uint32
				if err := pm.flood.Lookup(uint32(bd), &bits); err != nil {
					t.Fatal(err)
				}
				if set := FloodPeerRange.Contains(c.index) && bits&(1<<c.index) != 0; set != c.wantFlood {
					t.Errorf("flood bit = %v, want %v (bits %#x)", set, c.wantFlood, bits)
				}
			}
			if c.rev != "bad" {
				var got BdPeerReverseVal
				rerr := pm.rev.Lookup(rKey, &got)
				switch {
				case c.wantRev == nil && rerr == nil:
					t.Errorf("reverse entry present: %+v", got)
				case c.wantRev != nil && (rerr != nil || got.Index != c.wantRev.Index || got.Esi != c.wantRev.Esi):
					t.Errorf("reverse entry %+v (%v), want %+v", got, rerr, *c.wantRev)
				}
			}
			var ext BpfBdPeerL2ExtVal
			if eerr := pm.ext.Lookup(extKey, &ext); (eerr == nil) != c.wantExt {
				t.Errorf("ext entry present = %v, want %v", eerr == nil, c.wantExt)
			}
		})
	}
}

// A restore that fails is reported in the error, which then carries
// ErrBdPeerForwardLeaked; a restore that succeeds leaves the error as it
// is. Real maps cannot fail the restore, so a stand-in does. Unprivileged.
func TestWithBdPeerForwardRestore(t *testing.T) {
	base := errors.New("failed to put bd peer reverse entry: boom")
	restored := false
	if err := withBdPeerForwardRestore(base, func() error { restored = true; return nil }); err != base || !restored {
		t.Errorf("successful restore: err = %v (restored %v), want the error unchanged", err, restored)
	}
	err := withBdPeerForwardRestore(base, func() error { return errors.New("put failed") })
	want := "failed to put bd peer reverse entry: boom (restoring the previous forward entry also failed: put failed): " + ErrBdPeerForwardLeaked.Error()
	if err == nil || err.Error() != want || !errors.Is(err, ErrBdPeerForwardLeaked) || !errors.Is(err, base) {
		t.Errorf("failed restore: err = %v, want %q wrapping both", err, want)
	}
}

// Every reverse entry that points at a deleted peer goes, and no other,
// also when the reverse map is full: the scan collects them before it
// deletes any, since a deletion restarts a hash map's iteration, which then
// exceeds its limit and fails the deletion. A start that removes an earlier
// run's peers would otherwise stop on every attempt.
func TestDeleteBdPeerWithFullReverseMap(t *testing.T) {
	h := newXDPTestHelper(t)
	const bd, perPeer = 1, 2
	o := *h.objs
	o.BdPeerReverseMap = newBdPeerMap(t, h.objs.BdPeerReverseMap, "", nil)
	m := NewMapOperations(&o)
	entry := &HeadendEntry{NumSegments: 1, BdId: bd}
	entry.Segments[0] = netip.MustParseAddr("fd00::1").As16()
	peers := int(o.BdPeerReverseMap.MaxEntries()) / perPeer
	for i := range peers {
		if err := m.CreateBdPeerOwned(bd, uint16(i), entry, [ESILen]byte{}, [IPv6AddrLen]byte{}, false, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		for j := range perPeer {
			rKey := &BdPeerReverseKey{BdId: bd}
			rKey.SrcAddr[0], rKey.SrcAddr[14], rKey.SrcAddr[15] = 0xfc, byte(i), byte(j)
			if err := o.BdPeerReverseMap.Put(rKey, &BdPeerReverseVal{Index: uint16(i)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i := range peers {
		if existed, err := m.DeleteBdPeer(bd, uint16(i)); err != nil || !existed {
			t.Fatalf("delete peer %d: existed %v, err %v", i, existed, err)
		}
		left := 0
		var k BdPeerReverseKey
		var v BdPeerReverseVal
		iter := o.BdPeerReverseMap.Iterate()
		for iter.Next(&k, &v) {
			left++
			if int(v.Index) <= i {
				t.Errorf("a reverse entry of the deleted peer %d is left", v.Index)
			}
		}
		if err := iter.Err(); err != nil {
			t.Fatal(err)
		}
		if want := (peers - i - 1) * perPeer; left != want {
			t.Fatalf("after peer %d: %d reverse entries left, want %d", i, left, want)
		}
	}
}
