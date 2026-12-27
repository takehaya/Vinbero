package cplane

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// inPlaceFakeSIDOps is pinnedFakeSIDOps with the map layer's in-place
// change (bpf.UpdateSidFunctionInPlace): it replaces the entry under the
// same prefix with a new aux index, or fails as told.
type inPlaceFakeSIDOps struct {
	*pinnedFakeSIDOps
	switchErr error
	inPlace   []string
}

func newInPlaceFakeSIDOps() *inPlaceFakeSIDOps {
	return &inPlaceFakeSIDOps{pinnedFakeSIDOps: newPinnedFakeSIDOps()}
}

func (f *inPlaceFakeSIDOps) UpdateSidFunctionInPlace(prefix string, owner bpf.OwnerTag, slot uint8, aux *bpf.SidAuxEntry, ifindex uint32) (uint32, error) {
	if f.switchErr != nil {
		return 0, f.switchErr
	}
	f.mu.Lock()
	if _, ok := f.entries[prefix]; !ok || f.owners[prefix] != owner {
		f.mu.Unlock()
		return 0, bpf.ErrNotInPlace
	}
	var idx uint16
	if aux != nil {
		f.auxNext++
		idx = f.auxNext
	}
	f.entries[prefix] = &bpf.SidFunctionEntry{Action: slot, AuxIndex: idx}
	f.inPlace = append(f.inPlace, prefix)
	f.mu.Unlock()
	if aux != nil {
		f.auxMu.Lock()
		f.aux[uint32(idx)] = *aux
		f.auxOwner[uint32(idx)] = bpf.AuxOwnerBuiltin
		f.auxMu.Unlock()
	}
	if ifindex != 0 && f.grants != nil {
		if err := f.grants.PutEndtVRFGrant(uint32(idx), ifindex); err != nil {
			return 0, err
		}
	}
	return uint32(idx), nil
}

// updateFixture is one daemon run with the in-place map layer, a store
// (persistent) or none, and a change hook that records whether the SID was
// serving each time it ran.
type updateFixture struct {
	t       *testing.T
	store   *Store
	maps    *inPlaceFakeSIDOps
	grants  *fakeGrantOps
	resolve func(string) (uint32, error)
	set     *LocalSIDSet
	serving []bool
}

func newUpdateFixture(t *testing.T, persistent bool) *updateFixture {
	f := &updateFixture{t: t, maps: newInPlaceFakeSIDOps(), resolve: decapResolver}
	if persistent {
		f.store = newTestStore(t)
	}
	f.start()
	return f
}

func (f *updateFixture) start() {
	f.t.Helper()
	f.grants = newFakeGrantOps()
	f.maps.grants = f.grants
	resolve := func(name string) (uint32, error) { return f.resolve(name) }
	if f.store == nil {
		f.set = NewLocalSIDSet(&fakeAllocator{}, f.maps, f.grants, byIfindex(resolve))
	} else {
		f.store = reopenInventory(f.t, f.store)
		f.set = NewLocalSIDSet(inventoryAllocator(f.t), f.maps, f.grants, byIfindex(resolve))
		if err := f.set.enablePersistence(f.store); err != nil {
			f.t.Fatal(err)
		}
	}
	f.serving = nil
	f.set.SetChangeHook(func(string, []uint16) error {
		_, _, ok := f.set.DecapSID(ownerA, "tenant-a")
		f.serving = append(f.serving, ok)
		return nil
	})
	f.maps.resetLog()
	f.maps.inPlace = nil
}

func (f *updateFixture) apply(want ...LocalSID) ([]AllocatedSID, error) {
	got, _, err := f.set.Apply(ownerA, want, unlimited)
	return got, err
}

func (f *updateFixture) inventory() []byte {
	f.t.Helper()
	if f.store == nil {
		return nil
	}
	body, err := os.ReadFile(filepath.Join(f.store.Dir(), "local-sids", "state.json"))
	if err != nil {
		f.t.Fatal(err)
	}
	return body
}

func decapSIDDecl(aux ...byte) LocalSID {
	return LocalSID{Name: "self", Locator: "main", Slot: 33, AuxRaw: aux, DecapVRF: "tenant-a"}
}

// An eligible change (aux bytes or slot; same locator, address, argument
// length and decap VRF) keeps the entry: no delete and no create, the SID
// serves at every hook call (nothing is withdrawn), the record and the
// live set carry the new declaration, and the new aux index has its grant.
func TestInPlaceChangeKeepsTheEntry(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			to   LocalSID
		}{
			{"aux bytes", decapSIDDecl(9, 9)},
			{"slot", LocalSID{Name: "self", Locator: "main", Slot: 34, AuxRaw: []byte{1}, DecapVRF: "tenant-a"}},
			{"aux dropped", decapSIDDecl()},
		} {
			t.Run(map[bool]string{false: "memory/", true: "store/"}[persistent]+tc.name, func(t *testing.T) {
				f := newUpdateFixture(t, persistent)
				first, err := f.apply(decapSIDDecl(1))
				if err != nil {
					t.Fatal(err)
				}
				f.maps.resetLog()
				f.serving = nil
				got, err := f.apply(tc.to)
				if err != nil {
					t.Fatal(err)
				}
				if ops := f.maps.log(); len(ops) != 0 || len(f.maps.inPlace) != 1 {
					t.Fatalf("dispatch writes %v, in-place %v; want one in-place change only", ops, f.maps.inPlace)
				}
				if got[0].SID != first[0].SID || got[0].auxIndex == first[0].auxIndex {
					t.Fatalf("after the change %+v, before %+v", got[0], first[0])
				}
				if len(f.serving) == 0 || slices.Contains(f.serving, false) {
					t.Fatalf("serving at the hook calls: %v; want only true", f.serving)
				}
				if f.grants.grants[got[0].auxIndex] != 42 {
					t.Fatalf("grants %v", f.grants.grants)
				}
				live := f.set.LiveSIDs(ownerA)
				if live[0].Slot != tc.to.Slot || !bytes.Equal(live[0].AuxRaw, tc.to.AuxRaw) {
					t.Fatalf("live %+v, want %+v", live[0], tc.to)
				}
				if persistent {
					records, err := reopenInventory(t, f.store).sids.load()
					if err != nil || records[0].Slot != tc.to.Slot || !bytes.Equal(records[0].AuxRaw, tc.to.AuxRaw) {
						t.Fatalf("record %+v, %v", records, err)
					}
				}
			})
		}
	}
}

// Rows 1-3, 7 and 9 of the failure table: a failure before or at the
// switch leaves the old binding in the maps, the live set and (after the
// write-back) the record; nothing is removed.
func TestInPlaceChangeFailuresKeepTheOldBinding(t *testing.T) {
	for _, tc := range []struct {
		name        string
		persistent  bool
		writes      []string // inventory writes: "ok", "fail" (before the rename), "after" (renamed, sync failed)
		resolveFail bool
		switchFail  bool
		recordAfter string // "old" or "new": the record on disk afterwards
	}{
		{"VRF resolution fails", true, nil, true, false, "old"},
		{"record write fails before the rename", true, []string{"fail"}, false, false, "old"},
		{"record write renamed, sync fails", true, []string{"after"}, false, false, "old"},
		{"entry switch fails", true, nil, false, true, "old"},
		{"entry switch fails, write-back fails", true, []string{"ok", "fail"}, false, true, "new"},
		{"entry switch fails, no store", false, nil, false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUpdateFixture(t, tc.persistent)
			first, err := f.apply(decapSIDDecl(1))
			if err != nil {
				t.Fatal(err)
			}
			before := f.inventory()
			f.maps.resetLog()
			if tc.persistent {
				f.store.sids.write = scriptedInventoryWrites(tc.writes...)
			}
			if tc.resolveFail {
				f.resolve = func(string) (uint32, error) { return 0, errors.New("vrf gone") }
			}
			if tc.switchFail {
				f.maps.switchErr = errors.New("map full")
			}
			if _, err := f.apply(decapSIDDecl(2)); err == nil {
				t.Fatal("the change succeeded")
			}
			if ops := f.maps.log(); len(ops) != 0 {
				t.Fatalf("a failed change removed or created entries: %v", ops)
			}
			entry, _ := f.maps.entryFor(first[0].dispatchPrefix())
			live := f.set.LiveSIDs(ownerA)
			if entry == nil || uint32(entry.AuxIndex) != first[0].auxIndex || !bytes.Equal(live[0].AuxRaw, []byte{1}) {
				t.Fatalf("entry %+v, live %+v; want the old binding", entry, live)
			}
			if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok {
				t.Fatal("the SID stopped serving after a failed change")
			}
			switch tc.recordAfter {
			case "old":
				if !bytes.Equal(f.inventory(), before) {
					t.Fatal("the old record was not written back")
				}
			case "new":
				if bytes.Equal(f.inventory(), before) {
					t.Fatal("the record should still be the new one (its write-back failed)")
				}
			}
		})
	}
}

// scriptedInventoryWrites makes the inventory writes behave as listed:
// "ok" writes, "fail" fails before anything is written, "after" writes and
// then fails, as a directory sync after the rename would.
func scriptedInventoryWrites(script ...string) func(string, []byte) error {
	n := 0
	return func(path string, body []byte) error {
		step := "ok"
		if n < len(script) {
			step = script[n]
		}
		n++
		switch step {
		case "fail":
			return errors.New("write failed")
		case "after":
			if err := writeFileAtomic(path, body); err != nil {
				return err
			}
			return errors.New("sync failed after the rename")
		}
		return writeFileAtomic(path, body)
	}
}

// Rows 9, 11 and 12 across a restart: a record left new while the maps
// hold the old binding (a failed write-back, or a stop after the record and
// before the switch) is not adopted -- the next start installs the
// declaration again; after a completed change the next start adopts it.
func TestInPlaceChangeAcrossARestart(t *testing.T) {
	t.Run("record new, entry old", func(t *testing.T) {
		f := newUpdateFixture(t, true)
		if _, err := f.apply(decapSIDDecl(1)); err != nil {
			t.Fatal(err)
		}
		f.store.sids.write = scriptedInventoryWrites("ok", "fail")
		f.maps.switchErr = errors.New("map full")
		if _, err := f.apply(decapSIDDecl(2)); err == nil {
			t.Fatal("the change succeeded")
		}
		f.maps.switchErr = nil
		f.start()
		got, err := f.apply(decapSIDDecl(2))
		if err != nil {
			t.Fatal(err)
		}
		if ops := f.maps.log(); len(ops) != 2 || len(f.maps.inPlace) != 0 {
			t.Fatalf("restart: dispatch writes %v, in-place %v; want a reinstall", ops, f.maps.inPlace)
		}
		if !bytes.Equal(got[0].auxRaw, []byte{2}) {
			t.Fatalf("after the restart %+v", got[0])
		}
	})
	t.Run("change completed", func(t *testing.T) {
		f := newUpdateFixture(t, true)
		if _, err := f.apply(decapSIDDecl(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.apply(decapSIDDecl(2)); err != nil {
			t.Fatal(err)
		}
		f.start()
		if _, err := f.apply(decapSIDDecl(2)); err != nil {
			t.Fatal(err)
		}
		if ops := f.maps.log(); len(ops) != 0 || len(f.maps.inPlace) != 0 {
			t.Fatalf("restart: dispatch writes %v, in-place %v; want adoption only", ops, f.maps.inPlace)
		}
	})
}

// What is not changed in place keeps today's path: a map layer that finds
// no entry to change, a record still loaded from the inventory (before its
// adoption; the graceful-restart window), an argument length change and a
// locator change.
func TestInPlaceChangeFallsBack(t *testing.T) {
	t.Run("map layer finds no entry", func(t *testing.T) {
		f := newUpdateFixture(t, true)
		if _, err := f.apply(decapSIDDecl(1)); err != nil {
			t.Fatal(err)
		}
		f.maps.resetLog()
		f.maps.switchErr = bpf.ErrNotInPlace
		if _, err := f.apply(decapSIDDecl(2)); err != nil {
			t.Fatal(err)
		}
		if ops := f.maps.log(); len(ops) != 2 {
			t.Fatalf("dispatch writes %v, want delete then create", ops)
		}
	})
	t.Run("record from the inventory", func(t *testing.T) {
		f := newUpdateFixture(t, true)
		if _, err := f.apply(decapSIDDecl(1)); err != nil {
			t.Fatal(err)
		}
		f.start()
		if _, err := f.apply(decapSIDDecl(2)); err != nil {
			t.Fatal(err)
		}
		if ops := f.maps.log(); len(ops) != 2 || len(f.maps.inPlace) != 0 {
			t.Fatalf("dispatch writes %v, in-place %v; want today's reinstall", ops, f.maps.inPlace)
		}
	})
	t.Run("argument length", func(t *testing.T) {
		f := newUpdateFixture(t, true)
		before, err := f.apply(LocalSID{Name: "self", Locator: "main", Slot: 33})
		if err != nil {
			t.Fatal(err)
		}
		f.maps.resetLog()
		after, err := f.apply(LocalSID{Name: "self", Locator: "main", Slot: 33, ArgumentLen: 16})
		if err != nil {
			t.Fatal(err)
		}
		// Not in place: handed over to a new address, the old entry drains.
		ops := f.maps.log()
		if len(f.maps.inPlace) != 0 || len(ops) != 1 || ops[0] != "create "+after[0].dispatchPrefix() ||
			after[0].SID == before[0].SID {
			t.Fatalf("dispatch writes %v, in-place %v, %s -> %s", ops, f.maps.inPlace, before[0].SID, after[0].SID)
		}
	})
}

// A plugin's own advertisement that names a SID changed in place is not
// withdrawn: the SID keeps its address.
func TestInPlaceChangeKeepsThePluginsAdvertisements(t *testing.T) {
	maps := newInPlaceFakeSIDOps()
	sids := NewLocalSIDSet(&fakeAllocator{}, maps, nil, nil)
	allocated, _, err := sids.Apply(ownerA, []LocalSID{{Name: "self", Locator: "main", Slot: 33, AuxRaw: []byte{1}}}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	advertiser := &fakeAdvertiser{}
	advertisements := NewAdvertiseSet(advertiser, NewLeases())
	if _, err := putRoutes(context.Background(), advertisements, ownerA, []AdvertisedRoute{
		vpnRoute("10.7.0.0/24", allocated[0].SID.String()),
	}, unlimited); err != nil {
		t.Fatal(err)
	}
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Capabilities: testCaps(), Guard: testGuard(),
		Behaviors: []uint16{0x8001}, LocalSIDs: sids, Advertise: advertisements, Quotas: Quotas{MaxLocalSIDs: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.applyTransaction(&applyTxn{
		kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID,
		sids: []LocalSID{{Name: "self", Locator: "main", Slot: 33, AuxRaw: []byte{2}}}, seq: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if advertisements.LiveCount(ownerA) != 1 || len(maps.inPlace) != 1 {
		t.Fatalf("advertisements %d, in-place %v; want the route kept and one in-place change",
			advertisements.LiveCount(ownerA), maps.inPlace)
	}
}

// The example plugin, replaced with a configuration that moves its SID to
// another endpoint slot, publishes without withdrawing anything: the SID is
// changed in place and keeps its address, so even a withdrawal that would
// fail is never attempted.
func TestExampleSlotChangeIsInPlace(t *testing.T) {
	maps := newInPlaceFakeSIDOps()
	f := &sidDependencyFixture{sids: NewLocalSIDSet(&fakeAllocator{}, maps, nil, nil), advertiser: &fakeAdvertiser{}}
	allocated, _, err := f.sids.Apply(ownerA, []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	f.oldSID = allocated[0].SID
	f.advertisements = NewAdvertiseSet(f.advertiser, NewLeases())
	if _, err := putRoutes(context.Background(), f.advertisements, ownerA, []AdvertisedRoute{
		vpnRoute("10.7.0.0/24", f.oldSID.String()),
	}, unlimited); err != nil {
		t.Fatal(err)
	}
	f.ops, err = NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Capabilities: testCaps(), Guard: testGuard(),
		Behaviors: []uint16{0x8001}, LocalSIDs: f.sids, Advertise: f.advertisements, Quotas: Quotas{MaxLocalSIDs: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.advertiser.failWithdraw = "10.7.0.0/24"
	maps.resetLog()
	inst, err := exampleInstantiate(context.Background(), wasm.Config{
		Name: "custom-behavior", Module: examplePlugin(t),
		ConfigBlob: exampleConfig(0x8001, "main", "10.7.0.0/24", testVRF, 34, "2001:db8::1"),
		Ops:        f.ops, Capabilities: testCaps(), Grants: claimGrants(t, 0x8001),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close(context.Background()) }()
	if err := f.ops.Publish(); err != nil {
		t.Fatalf("publication failed: %v", err)
	}
	f.assertReferencesOwned(t)
	live := f.sids.LiveSIDs(ownerA)
	if len(live) != 1 || live[0].Slot != 34 || !f.sids.OwnsSID(ownerA, f.oldSID) || len(maps.inPlace) != 1 || len(maps.log()) != 0 {
		t.Fatalf("live %+v, in-place %v, dispatch writes %v; want slot 34 at the same address, changed in place",
			live, maps.inPlace, maps.log())
	}
	if f.advertisements.LiveCount(ownerA) != 1 {
		t.Fatal("the advertisement of a SID changed in place was withdrawn")
	}
}

// Without a store, a change in place whose entry is gone falls back to a
// reinstall; when that fails the plugin's routes still name the address
// (unchangedAddresses kept them), so the name keeps it, stranded, and the
// next declaration installs it again at the same address.
func TestAFailedReinstallKeepsTheAddressWithoutAStore(t *testing.T) {
	f := newUpdateFixture(t, false)
	before, err := f.apply(decapSIDDecl(1))
	if err != nil {
		t.Fatal(err)
	}
	prefix := before[0].dispatchPrefix()
	f.maps.mu.Lock()
	delete(f.maps.entries, prefix)
	delete(f.maps.owners, prefix)
	f.maps.failOn = prefix
	f.maps.mu.Unlock()
	if _, err := f.apply(decapSIDDecl(2)); err == nil {
		t.Fatal("the failed reinstall was not reported")
	}
	alloc := f.set.alloc.(*fakeAllocator)
	if n := alloc.releasedCount(); n != 0 {
		t.Fatalf("released %v after a failed reinstall, want the address kept", alloc.released)
	}
	if got, ok := f.set.live[ownerA]["self"]; !ok || got.SID != before[0].SID || !got.stranded {
		t.Fatalf("record %+v %v, want %s kept stranded", got, ok, before[0].SID)
	}
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID answers a SID with no entry")
	}
	f.maps.mu.Lock()
	f.maps.failOn = ""
	f.maps.mu.Unlock()
	after, err := f.apply(decapSIDDecl(2))
	if err != nil {
		t.Fatal(err)
	}
	if after[0].SID != before[0].SID || after[0].stranded || alloc.releasedCount() != 0 {
		t.Fatalf("retry gave %s (stranded %v, released %v), want %s installed again",
			after[0].SID, after[0].stranded, alloc.released, before[0].SID)
	}
}
