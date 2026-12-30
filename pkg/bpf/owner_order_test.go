package bpf

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// Fail the forwarding write itself. Looking at just the final state after
// rollback would miss a writer that publishes the entry before its owner.
func TestOwnerBeforeLPMWrite(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	for _, f := range headendKeyFamilies(h) {
		t.Run(f.name, func(t *testing.T) {
			const vrf = 7
			owner := OwnerBGPVPN(65000, "")
			write := func(mode uint8) error {
				return f.createIn(vrf, f.longer, &HeadendEntry{Mode: mode}, owner)
			}
			m.lpmPutFault = func(*ebpf.Map) error {
				if got, ok, err := f.getOwnerIn(vrf, f.longer); err != nil || !ok || got != owner {
					t.Errorf("owner at forwarding write = %q, %v, %v", got, ok, err)
				}
				return unix.ENOMEM
			}
			if err := write(1); !errors.Is(err, unix.ENOMEM) {
				t.Fatalf("insert error = %v", err)
			}
			if _, ok, err := f.getOwnerIn(vrf, f.longer); err != nil || ok {
				t.Fatalf("reservation after rollback = %v, %v", ok, err)
			}
			fail := m.lpmPutFault
			m.lpmPutFault = nil
			if err := write(2); err != nil {
				t.Fatal(err)
			}
			m.lpmPutFault = fail
			if err := write(3); !errors.Is(err, unix.ENOMEM) {
				t.Fatalf("replace error = %v", err)
			}
			m.lpmPutFault = nil
			if got, ok, err := f.getOwnerIn(vrf, f.longer); err != nil || !ok || got != owner {
				t.Fatalf("lost previous owner %q, %v, %v", got, ok, err)
			}
			if e, err := f.getIn(vrf, f.longer); err != nil || e.Mode != 2 {
				t.Fatalf("lost previous entry %v, %v", e, err)
			}
		})
	}
}

// One key of each paired entry map. All these calls use the same map
// handles, but after a stop the locks and in-memory state are discarded.
type ownerRow struct {
	main           *ebpf.Map
	owners         *entryOwnerMap
	key            any
	create, remove func(OwnerTag) error
}

func ownerRows(t *testing.T, m *MapOperations) map[string]ownerRow {
	t.Helper()
	const vrf, v4, v6 = 7, "192.0.2.0/24", "2001:db8:1::/48"
	const ep4, ep6, sid = "198.51.100.1", "2001:db8:2::1", "fd00:1:10::1/128"
	h4, _ := BuildHeadendV4Key(vrf, v4)
	h6, _ := BuildHeadendV6Key(vrf, v6)
	u4, _ := buildMupUplinkV4Key(vrf, ep4, 100, 32)
	u6, _ := buildMupUplinkV6Key(vrf, ep6, 100, 32)
	mac := []byte{2, 0, 0, 0, 0, 3}
	e := &HeadendEntry{NumSegments: 1}
	return map[string]ownerRow{
		"headend4": {m.objs.HeadendV4Map, m.headendV4Owners, h4,
			func(o OwnerTag) error { return m.CreateHeadendV4In(vrf, v4, e, o) },
			func(o OwnerTag) error { return m.DeleteHeadendV4In(vrf, v4, o) }},
		"headend6": {m.objs.HeadendV6Map, m.headendV6Owners, h6,
			func(o OwnerTag) error { return m.CreateHeadendV6In(vrf, v6, e, o) },
			func(o OwnerTag) error { return m.DeleteHeadendV6In(vrf, v6, o) }},
		"mup4": {m.objs.MupUplinkV4Map, m.mupUplinkV4Owners, u4,
			func(o OwnerTag) error { return m.CreateMupUplinkV4Owned(vrf, ep4, 100, 32, e, o) },
			func(o OwnerTag) error { return m.DeleteMupUplinkV4Owned(vrf, ep4, 100, 32, o) }},
		"mup6": {m.objs.MupUplinkV6Map, m.mupUplinkV6Owners, u6,
			func(o OwnerTag) error { return m.CreateMupUplinkV6Owned(vrf, ep6, 100, 32, e, o) },
			func(o OwnerTag) error { return m.DeleteMupUplinkV6Owned(vrf, ep6, 100, 32, o) }},
		"sid": {m.objs.SidFunctionMap, m.sidFunctionOwners, mustKey(t, sid),
			func(o OwnerTag) error { return m.CreateSidFunction(sid, &SidFunctionEntry{Action: actionEnd}, nil, o) },
			func(o OwnerTag) error { return m.DeleteSidFunction(sid, o) }},
		"fdb": {m.objs.FdbMap, m.fdbOwners, buildFdbKey(100, mac),
			func(o OwnerTag) error { return m.CreateFdbOwned(100, mac, &FdbEntry{IsStatic: 1}, o) },
			func(o OwnerTag) error { return m.DeleteFdbOwned(100, mac, o) }},
		"peer": {m.objs.BdPeerMap, m.bdPeerOwners, &BdPeerKey{BdId: 100, Index: 1},
			func(o OwnerTag) error { return m.CreateBdPeerOwned(100, 1, e, [10]byte{1}, [16]byte{1}, true, o) },
			func(o OwnerTag) error { _, err := m.DeleteBdPeerOwned(100, 1, o); return err }},
		"ecmp": {m.objs.EcmpGroupMap, m.ecmpGroupOwners, uint32(42),
			func(o OwnerTag) error { return m.PutEcmpGroup(42, []EcmpPath{ecmpPutPath(1, 1)}, o) },
			func(o OwnerTag) error { return m.DeleteEcmpGroup(42, o) }},
	}
}

func (r ownerRow) interrupt(t *testing.T, op func(OwnerTag) error, owner OwnerTag) {
	t.Helper()
	const stopped = "stopped between map writes"
	r.owners.testHook = func(op string) {
		if op != "lookup" {
			panic(stopped)
		}
	}
	defer func() {
		if v := recover(); v != stopped {
			t.Fatalf("unexpected stop: %v", v)
		}
		if got, ok, err := r.owners.Lookup(r.key); err != nil || !ok || got != owner {
			t.Fatalf("interrupted owner = %q, %v, %v", got, ok, err)
		}
		if data, err := r.main.LookupBytes(r.key); err != nil || data != nil {
			t.Fatalf("forwarding row at stop = %x, %v", data, err)
		}
	}()
	err := op(owner)
	t.Fatalf("never reached the reservation: %v", err)
}

func TestOwnerRestartAfterInterruptedWrite(t *testing.T) {
	objs := newXDPTestHelper(t).objs
	plugin := OwnerPluginBundle("restart")
	for name := range ownerRows(t, NewMapOperations(objs)) {
		for _, step := range []string{"create", "delete"} {
			for _, first := range []OwnerTag{plugin, OwnerRPC} {
				t.Run(name+"/"+step+"/"+string(first), func(t *testing.T) {
					before := ownerRows(t, NewMapOperations(objs))[name]
					if step == "delete" {
						if err := before.create(plugin); err != nil {
							t.Fatal(err)
						}
						before.interrupt(t, before.remove, plugin)
					} else {
						before.interrupt(t, before.create, plugin)
					}
					m := NewMapOperations(objs)
					if err := m.RecoverEntryOwners(nil); err != nil {
						t.Fatal(err)
					}
					if _, _, err := m.RecoverSidHolds(); err != nil {
						t.Fatal(err)
					}
					after := ownerRows(t, m)[name]
					if _, ok, err := after.owners.Lookup(after.key); err != nil || ok {
						t.Fatalf("reservation after recovery = %v, %v", ok, err)
					}
					if err := after.create(first); err != nil {
						t.Fatal(err)
					}
					second := OwnerRPC
					if first == OwnerRPC {
						second = plugin
					}
					requireOwnerMismatch(t, after.create(second))
					requireOwnerMismatch(t, after.remove(second))
					if err := m.RecoverEntryOwners(nil); err != nil {
						t.Fatal(err)
					}
					if got, ok, err := after.owners.Lookup(after.key); err != nil || !ok || got != first {
						t.Fatalf("live owner after recovery = %q, %v, %v", got, ok, err)
					}
					after.owners.testHook = func(op string) {
						if op != "lookup" {
							t.Fatal("same owner rewritten")
						}
					}
					if err := after.create(first); err != nil {
						t.Fatal(err)
					}
					after.owners.testHook = nil
					if err := after.remove(first); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

func TestOwnerRecoveryDeleteErrorNamesKey(t *testing.T) {
	for name, want := range map[string]string{
		"sid":      "fd00:1:10::1/128",
		"headend4": "vrf 7 192.0.2.0/24",
		"mup6":     "2001:db8:2::1",
		"fdb":      "02:00:00:00:00:03",
		"peer":     "BD 100 peer 1",
		"ecmp":     "group 42",
	} {
		t.Run(name, func(t *testing.T) {
			m := newXDPTestHelper(t).mapOps
			row := ownerRows(t, m)[name]
			// Freeze a private owner hash. The collection is shared by tests.
			row.owners.m = newBdPeerMap(t, row.owners.m, "", nil)
			if err := row.owners.Put(row.key, OwnerRPC); err != nil {
				t.Fatal(err)
			}
			if err := row.owners.m.Freeze(); err != nil {
				t.Fatal(err)
			}
			err := m.RecoverEntryOwners(nil)
			if err == nil {
				_, _, err = m.RecoverSidHolds()
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("recovery error %v, want key %q", err, want)
			}
		})
	}
}

func TestOwnerRecoveryKeepsLegacyHeadends(t *testing.T) {
	h := newXDPTestHelper(t)
	for _, f := range headendKeyFamilies(h) {
		t.Run(f.name, func(t *testing.T) {
			const vrf = 7
			auto := OwnerBGPVPN(65000, "")
			e := &HeadendEntry{Mode: 2}
			f.putRaw(t, vrf, f.cover, e)
			f.putRawOwner(t, vrf, f.longer, OwnerRPC)
			if err := f.create(f.longer, e, OwnerRPC); err != nil {
				t.Fatal(err)
			}
			core, logs := observer.New(zap.WarnLevel)
			if err := h.mapOps.RecoverEntryOwners(zap.New(core)); err != nil {
				t.Fatal(err)
			}
			for _, prefix := range []string{f.cover, f.longer} {
				if logs.FilterField(zap.Uint32("vrf", vrf)).FilterField(zap.String("prefix", prefix)).Len() != 1 {
					t.Errorf("expected a warning for VRF %d %s: %v", vrf, prefix, logs.All())
				}
			}
			if err := f.createIn(vrf, f.longer, e, auto); err != nil {
				t.Fatalf("cover hid the missing key: %v", err)
			}
			if tag, _, err := f.getOwner(f.longer); err != nil || tag != OwnerRPC {
				t.Fatalf("other VRF lost its owner: %q, %v", tag, err)
			}
			requireOwnerMismatch(t, f.createIn(vrf, f.cover, &HeadendEntry{}, auto))
			requireOwnerMismatch(t, f.removeIn(vrf, f.cover, OwnerPluginBundle("other")))
			if got, err := f.getIn(vrf, f.cover); err != nil || *got != *e {
				t.Fatalf("legacy cover = %v, %v", got, err)
			}
			if _, ok, err := f.getOwnerIn(vrf, f.cover); err != nil || ok {
				t.Fatalf("guessed an owner for the cover: %v, %v", ok, err)
			}
			if err := f.removeIn(vrf, f.cover, OwnerRPC); err != nil {
				t.Fatal(err)
			}
			if err := f.createIn(vrf, f.cover, e, auto); err != nil {
				t.Fatalf("legacy key still reserved after operator delete: %v", err)
			}
		})
	}
}

// A failed RPC over a protected prefix normally leaves it protected.
// If even the put-back fails there is no longer an entry to protect.
func TestOwnerRecoveryLostHeadend(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	const prefix = "192.0.2.0/24"
	k, _ := BuildHeadendV4Key(0, prefix)
	if err := m.objs.HeadendV4Map.Put(k, &HeadendEntry{}); err != nil {
		t.Fatal(err)
	}
	if err := m.RecoverEntryOwners(nil); err != nil {
		t.Fatal(err)
	}
	auto := OwnerBGPVPN(65000, "")
	for _, restore := range []error{nil, unix.ENOMEM} {
		failLPMWrites(m, m.objs.HeadendV4Map, unix.ENOSPC, unix.ENOMEM, restore)
		if err := m.CreateHeadendV4(prefix, &HeadendEntry{}, OwnerRPC); !errors.Is(err, unix.ENOMEM) {
			t.Fatalf("expected failed replacement: %v", err)
		}
		err := m.CreateHeadendV4(prefix, &HeadendEntry{}, auto)
		if restore == nil {
			requireOwnerMismatch(t, err)
		} else if err != nil {
			t.Fatalf("lost prefix still reserved: %v", err)
		}
	}
}

func TestOwnerRecoveryNoncanonicalLPM(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	const p = "192.0.2.0/25"
	for _, vrf := range []uint32{1, 2} {
		k, _ := BuildHeadendV4Key(vrf, p)
		if vrf == 1 {
			if err := m.headendV4Owners.Put(k, OwnerRPC); err != nil {
				t.Fatal(err)
			}
		}
		k.Addr[3] = 9
		if err := m.objs.HeadendV4Map.Put(k, &HeadendEntry{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.RecoverEntryOwners(nil); err != nil {
		t.Fatal(err)
	}
	if tag, ok, err := m.GetHeadendV4OwnerIn(1, p); err != nil || !ok || tag != OwnerRPC {
		t.Errorf("lost owner of live prefix: %q, %v, %v", tag, ok, err)
	}
	requireOwnerMismatch(t, m.DeleteHeadendV4In(2, p, OwnerBGPVPN(65000, "")))
	if refs, err := m.HeadendVRFRefs(1); err != nil || refs.Entries[OwnerRPC] != 1 || len(refs.OwnerOnly) != 0 {
		t.Errorf("VRF owner inventory = %+v, %v", refs, err)
	}
	if n, err := m.FlushHeadendV4AllVRFs(OwnerPluginBundle("other")); err != nil || n != 0 {
		t.Errorf("plugin flush took %d entries: %v", n, err)
	}
	if n, err := m.FlushHeadendV4AllVRFs(OwnerRPC); err != nil || n != 2 {
		t.Errorf("operator flush took %d entries: %v", n, err)
	}
}

func TestOwnerRecoveryNoncanonicalOwner(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	const prefix = "192.0.2.9/25"
	owner := OwnerPluginBundle("legacy")
	k, _ := BuildHeadendV4Key(1, prefix)
	raw := *k
	raw.Addr[3] = 9
	if err := m.objs.HeadendV4Map.Put(&raw, &HeadendEntry{GroupId: 77}); err != nil {
		t.Fatal(err)
	}
	// Exercise the confirmation walk even on a kernel with exact NextKey.
	if found, err := headendKeyListed(m.objs.HeadendV4Map, k); err != nil || !found {
		t.Errorf("walk missed the stored prefix: %v, %v", found, err)
	}
	if err := m.headendV4Owners.Put(&raw, owner); err != nil {
		t.Fatal(err)
	}
	if err := m.RecoverEntryOwners(nil); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if got, ok, err := m.headendV4Owners.Lookup(k); err != nil || !ok || got != owner {
			t.Errorf("owner of canonical key: %q, %v, %v", got, ok, err)
		}
		if _, ok, err := m.headendV4Owners.Lookup(&raw); err != nil || ok {
			t.Errorf("owner under host bits: %v, %v", ok, err)
		}
	}
	check()
	if err := m.headendV4Owners.Delete(k); err != nil {
		t.Fatal(err)
	}
	if err := m.RestoreHeadendOwner(HeadendID{VRF: 1, Prefix: prefix}, 77, owner); err != nil {
		t.Fatal(err)
	}
	check()
	// An interruption while copying a tag can leave two equal records.
	for _, tag := range []OwnerTag{owner, OwnerRPC} {
		if err := m.headendV4Owners.Put(&raw, tag); err != nil {
			t.Fatal(err)
		}
		err := m.RecoverEntryOwners(nil)
		if tag != owner {
			requireOwnerMismatch(t, err)
		} else if err != nil {
			t.Fatal(err)
		} else {
			check()
		}
	}
}

func TestOwnerRecoveryDoesNotAdoptReplacedTrigger(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	const prefix = "192.0.2.0/25"
	k, _ := BuildHeadendV4Key(1, prefix)
	raw := *k
	raw.Addr[3] = 9
	// An old repair wrote the raw owner. A later operator write
	// replaced the trigger but stopped before recording its owner.
	plugin := OwnerPluginBundle("old")
	if err := m.headendV4Owners.Put(&raw, plugin); err != nil {
		t.Fatal(err)
	}
	if err := m.objs.HeadendV4Map.Put(k, &HeadendEntry{Mode: 2}); err != nil {
		t.Fatal(err)
	}
	if err := m.RecoverEntryOwners(nil); err != nil {
		t.Fatal(err)
	}
	if tags, err := m.ListHeadendV4OwnerIDs(); err != nil || len(tags) != 0 {
		t.Errorf("attributed a different trigger to its old owner: %v, %v", tags, err)
	}
	requireOwnerMismatch(t, m.DeleteHeadendV4In(1, prefix, plugin))
	if err := m.DeleteHeadendV4In(1, prefix, OwnerRPC); err != nil {
		t.Fatal(err)
	}
}

func TestOwnerRecoveryCompletedTriggerReplacement(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	const prefix = "192.0.2.0/25"
	k, _ := BuildHeadendV4Key(1, prefix)
	raw := *k
	raw.Addr[3] = 9
	if err := m.objs.HeadendV4Map.Put(&raw, &HeadendEntry{GroupId: 77}); err != nil {
		t.Fatal(err)
	}
	if err := m.headendV4Owners.Put(&raw, OwnerPluginBundle("old")); err != nil {
		t.Fatal(err)
	}
	// Replacing the trie node rewrites its key bytes, but the owner
	// hash still has the old repair's record under the unmasked key.
	if err := m.CreateHeadendV4In(1, prefix, &HeadendEntry{Mode: 2}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := m.RecoverEntryOwners(nil); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := m.headendV4Owners.Lookup(k); err != nil || !ok || got != OwnerRPC {
		t.Errorf("replacement owner = %q, %v, %v", got, ok, err)
	}
	if _, ok, err := m.headendV4Owners.Lookup(&raw); err != nil || ok {
		t.Errorf("stale owner under host bits: %v, %v", ok, err)
	}
}

func TestOwnerRecoveryWarnsForUntaggedFloodPeer(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	const bd = 17
	// No reverse or ESI entry identifies this slot. The other untagged
	// peer is a synthetic ES peer in the earlier layout.
	for index, group := range map[uint16]uint32{0: EcmpGroupNone, 8: 77} {
		if err := m.objs.BdPeerMap.Put(&BdPeerKey{BdId: bd, Index: index}, &HeadendEntry{GroupId: group}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.CreateBdPeer(bd, 1, &HeadendEntry{}, [10]byte{}, [16]byte{}, false); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	if err := m.RecoverEntryOwners(zap.New(core)); err != nil {
		t.Fatal(err)
	}
	kept := logs.FilterMessage("keeping flood peer without an owner for the operator")
	if kept.Len() != 1 || kept.FilterField(zap.Uint16("bd_id", bd)).FilterField(zap.Uint16("index", 0)).Len() != 1 {
		t.Errorf("expected a warning only for the untagged flood peer: %v", logs.All())
	}
	_, err := m.DeleteBdPeerOwned(bd, 0, OwnerBGPEVPN(65000))
	requireOwnerMismatch(t, err)
	if _, err := m.GetBdPeer(bd, 8); err != nil {
		t.Errorf("lost ES peer before the EVPN sweep: %v", err)
	}
}

func TestOwnerRecoveryRemovesUntaggedUnicastPeer(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	const bd = 100
	index := UnicastPeerRange.Base
	entry := rangeTestPeer(t, 1, true)
	src := rangeTestSrc(1)
	evpn := OwnerBGPEVPN(65000)
	if err := m.CreateBdPeerOwned(bd, index, entry, [10]byte{1}, src, true, evpn); err != nil {
		t.Fatal(err)
	}
	if err := m.bdPeerOwners.Delete(&BdPeerKey{BdId: bd, Index: index}); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateBdPeerOwned(bd, index+1, entry, [10]byte{}, rangeTestSrc(2), true, evpn); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	if err := m.RecoverEntryOwners(zap.New(core)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.GetBdPeer(bd, index); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("untagged unicast peer survived: %v", err)
	}
	if ok, err := m.bdPeerCompanionsPresent(bd, index); err != nil || ok {
		t.Errorf("unicast companions left: %v, %v", ok, err)
	}
	if _, err := m.GetBdPeer(bd, index+1); err != nil {
		t.Errorf("lost tagged peer: %v", err)
	}
	for _, event := range []string{"removed unicast peer without an owner", "removed stale BD peer reverse entry", "removed stale BD peer ESI"} {
		if logs.FilterMessage(event).FilterField(zap.Uint16("bd_id", bd)).FilterField(zap.Uint16("index", index)).Len() != 1 {
			t.Errorf("missing %q: %v", event, logs.All())
		}
	}
	if err := m.CreateBdPeerOwned(bd, index, entry, [10]byte{}, src, true, OwnerPluginBundle("next")); err != nil {
		t.Errorf("cannot reuse slot and source: %v", err)
	}
}

func TestOwnerRecoveryPartialGroupsAndPeers(t *testing.T) {
	h := newXDPTestHelper(t)
	before := ownerRows(t, h.mapOps)
	for _, name := range []string{"ecmp", "peer"} {
		r := before[name]
		if err := r.create(OwnerPluginBundle("gone")); err != nil {
			t.Fatal(err)
		}
		if err := r.main.Delete(r.key); err != nil {
			t.Fatal(err)
		}
	}
	m := NewMapOperations(h.objs)
	core, logs := observer.New(zap.WarnLevel)
	if err := m.RecoverEntryOwners(zap.New(core)); err != nil {
		t.Fatal(err)
	}
	for _, message := range []string{"removed stale ECMP path", "removed stale ECMP group reservation",
		"removed stale BD peer reverse entry", "removed stale BD peer reservation"} {
		if logs.FilterMessage(message).Len() != 1 {
			t.Errorf("expected exactly one %q: %v", message, logs.All())
		}
	}
	if logs.FilterField(zap.Uint32("group_id", 42)).FilterField(zap.Int("path_index", 0)).Len() != 1 ||
		logs.FilterField(zap.Uint16("bd_id", 100)).FilterFieldKey("source").Len() != 1 {
		t.Errorf("missing path or reverse key: %v", logs.All())
	}
	if slots := ecmpPathSlots(t, h.objs.EcmpPathMap, 42); len(slots) != 0 {
		t.Fatalf("partial paths left: %v", slots)
	}
	if ok, err := m.bdPeerCompanionsPresent(100, 1); err != nil || ok {
		t.Fatalf("peer companions left: %v, %v", ok, err)
	}
	for _, name := range []string{"ecmp", "peer"} {
		if err := ownerRows(t, m)[name].create(OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOwnerRecoveryLearnedFDB(t *testing.T) {
	m := newOwnedTestMaps(t)
	for i, owner := range []OwnerTag{OwnerBGPEVPN(65000), OwnerRPC} {
		mac := []byte{2, 0, 0, 0, 0, byte(i)}
		key := buildFdbKey(100, mac)
		if err := m.fdbOwners.Put(key, owner); err != nil {
			t.Fatal(err)
		}
		if err := m.objs.FdbMap.Put(key, &FdbEntry{LastSeen: 1, Oif: 7}); err != nil {
			t.Fatal(err)
		}
		if err := m.RecoverEntryOwners(nil); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := m.fdbOwners.Lookup(key); err != nil || ok {
			t.Fatalf("dynamic MAC with %q owner: %v, %v", owner, ok, err)
		}
		if got, err := m.GetFdb(100, mac); err != nil || got.Oif != 7 {
			t.Fatalf("lost learned MAC: %v, %v", got, err)
		}
		if learned, err := m.LearnFdb(100, mac, 8, true); err != nil || !learned {
			t.Fatalf("abandoned %q owner blocked learning: %v, %v", owner, learned, err)
		}
		if err := m.CreateFdbOwned(100, mac, &FdbEntry{IsRemote: 1, PeerIndex: 1}, OwnerBGPEVPN(65001)); err != nil {
			t.Fatalf("abandoned %q owner blocked EVPN: %v", owner, err)
		}
	}
}
