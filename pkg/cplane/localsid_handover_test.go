package cplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// handoverFixture is restartFixture with a second locator and a clock the
// test sets: one daemon run over shared pinned maps and one store.
type handoverFixture struct {
	*restartFixture
	clock time.Time
}

func newHandoverFixture(t *testing.T) *handoverFixture {
	f := &handoverFixture{restartFixture: newRestartFixture(t), clock: time.Unix(1_800_000_000, 0)}
	f.prepare()
	return f
}

// restart begins another daemon run over the same maps and store.
func (f *handoverFixture) restart() {
	f.t.Helper()
	f.start()
	f.prepare()
}

func secondLocator() locator.Locator {
	return locator.Locator{Name: "second", Prefix: netip.MustParsePrefix("fd00:1:2::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic,
		FunctionAutoStart: 1, FunctionAutoEnd: 16,
	}
}

// handoverGuard is testGuard over the fixture's two locators.
func handoverGuard() *Guard {
	return handoverGuardFor(testScope())
}

func handoverGuardFor(scope Scope) *Guard {
	return NewGuard(scope, &fakeLocatorSource{byName: map[string]locator.Locator{
		"main": inventoryLocator(), "second": secondLocator(),
	}}, testBindings())
}

func (f *handoverFixture) prepare() {
	f.t.Helper()
	second := secondLocator()
	if err := f.allocator().Add(&second); err != nil {
		f.t.Fatal(err)
	}
	f.set.now = func() time.Time { return f.clock }
}

func (f *handoverFixture) allocator() *locator.Manager {
	return f.set.alloc.(*locator.Manager)
}

func (f *handoverFixture) tryApply(want ...LocalSID) ([]AllocatedSID, error) {
	got, _, err := f.set.Apply(ownerA, want, unlimited)
	return got, err
}

func (f *handoverFixture) records() sidInventory {
	f.t.Helper()
	var inv sidInventory
	if err := json.Unmarshal(f.inventory(), &inv); err != nil {
		f.t.Fatal(err)
	}
	return inv
}

// step runs one drain step at the fixture's clock with the given addresses
// named by routes.
func (f *handoverFixture) step(named ...netip.Addr) bool {
	f.t.Helper()
	again, err := f.set.drainStep(ownerA, f.clock, func(sid netip.Addr) bool { return slices.Contains(named, sid) })
	if err != nil {
		f.t.Fatalf("drain step: %v", err)
	}
	return again
}

func selfDecl(loc string, slot, arg uint32) LocalSID {
	return LocalSID{Name: "self", Locator: loc, Slot: slot, ArgumentLen: arg}
}

func decapSelf(loc string, slot uint32) LocalSID {
	return LocalSID{Name: "self", Locator: loc, Slot: slot, AuxRaw: []byte{1, 2}, DecapVRF: "tenant-a"}
}

// Generation 0 keeps the key every SID had before handovers, so an
// existing inventory and its reservations are read unchanged; later
// generations are distinct and length-framed.
func TestGenerationReservationKeys(t *testing.T) {
	if generationReservationKey(ownerA, "self", 0) != sidReservationKey(ownerA, "self") {
		t.Fatal("generation 0 changed the existing key")
	}
	keys := map[string]bool{}
	for _, k := range []string{
		generationReservationKey(ownerA, "self", 1),
		generationReservationKey(ownerA, "self", 2),
		generationReservationKey(ownerA, "self/1", 0),
		generationReservationKey(ownerA, "s", 1),
		generationReservationKey(ownerB, "self", 1),
	} {
		if keys[k] {
			t.Fatalf("key %q repeats", k)
		}
		keys[k] = true
	}
}

// The handover itself, for a locator change and an argument-length change:
// the new SID is installed at a fresh address and nothing is deleted; the
// old entry, its grant and its record stay; it is still owned (its routes
// stay valid) but no longer what the name is declared as, and DecapSID
// answers the new one; the inventory is version 2 with the old record
// draining and the new one at generation 1.
func TestHandoverKeepsTheOldEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		next LocalSID
	}{
		{"locator", decapSelf("second", 34)},
		{"argument length", func() LocalSID { d := decapSelf("main", 34); d.ArgumentLen = 16; return d }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandoverFixture(t)
			before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
			f.maps.resetLog()

			after := f.apply([]LocalSID{tc.next})[0]
			if ops := f.maps.log(); len(ops) != 1 || ops[0] != "create "+after.dispatchPrefix() {
				t.Fatalf("map writes %v, want only the new entry", ops)
			}
			if after.SID == before.SID || after.generation != 1 {
				t.Fatalf("new SID %s generation %d, old %s", after.SID, after.generation, before.SID)
			}
			if e, ok := f.maps.entryFor(before.dispatchPrefix()); !ok || e.Action != 33 {
				t.Fatalf("old entry %+v present %v", e, ok)
			}
			if f.grants.grants[before.auxIndex] != 42 {
				t.Fatalf("old grant gone: %v", f.grants.grants)
			}
			if !f.set.OwnsSID(ownerA, before.SID) || !f.set.OwnsSID(ownerA, after.SID) {
				t.Fatal("both SIDs must be owned while the old one drains")
			}
			if live := f.set.LiveSIDs(ownerA); len(live) != 1 || !slices.Equal(live[0].AuxRaw, tc.next.AuxRaw) ||
				live[0].Locator != tc.next.Locator || live[0].ArgumentLen != tc.next.ArgumentLen {
				t.Fatalf("declared set %+v", live)
			}
			if tc.next.ArgumentLen == 0 {
				if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != after.SID {
					t.Fatalf("DecapSID = %s %v, want the new SID", sid, ok)
				}
			}
			if _, kept := f.set.unchangedAddresses(ownerA, []LocalSID{tc.next})[before.SID]; !kept {
				t.Fatal("the pre-apply withdrawal would drop the old SID's routes")
			}
			if vrfs := f.set.DecapVRFsForSlot(33); !slices.Equal(vrfs, []string{"tenant-a"}) {
				t.Fatalf("slot 33 VRFs %v: the draining SID still dispatches there", vrfs)
			}
			if scope := f.set.inventoryScopes()["a"]; !slices.Contains(scope.Locators, "main") || !slices.Contains(scope.EndpointSlots, 33) {
				t.Fatalf("restore scope %+v lost the draining SID", scope)
			}
			inv := f.records()
			if inv.Version != sidInventoryDrainVersion || len(inv.Records) != 2 {
				t.Fatalf("inventory %+v", inv)
			}
			old, cur := inv.Records[0], inv.Records[1]
			if !old.Draining || old.Generation != 0 || old.SID != before.SID ||
				old.DrainDeadline != f.clock.Add(drainDeadline).Unix() {
				t.Fatalf("old record %+v", old)
			}
			if cur.Draining || cur.Generation != 1 || cur.SID != after.SID {
				t.Fatalf("new record %+v", cur)
			}
		})
	}
}

// Rows F9 and the grace: a draining SID no route names is retired (the
// change hook runs) and removed drainGrace later; a route naming it again
// restarts that. Removal deletes only its entry, drops its record (the
// inventory is version 1 again, readable by an older daemon) and gives its
// address back; the next start reads that inventory and keeps the current
// SID.
func TestHandoverDrainsAndRemoves(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	after := f.apply([]LocalSID{decapSelf("second", 33)})[0]
	f.maps.resetLog()
	f.changes = 0

	if f.step(before.SID) || f.changes != 0 {
		t.Fatalf("a named SID was touched (hook calls %d)", f.changes)
	}
	f.step()
	if f.changes != 1 || !f.set.HoldsDraining(ownerA) {
		t.Fatalf("retire: hook calls %d", f.changes)
	}
	f.clock = f.clock.Add(10 * time.Second)
	f.step(before.SID) // named again: the grace starts over
	f.clock = f.clock.Add(10 * time.Second)
	f.step()
	f.clock = f.clock.Add(drainGrace - time.Second)
	f.step()
	if len(f.maps.log()) != 0 {
		t.Fatalf("removed before the grace: %v", f.maps.log())
	}
	f.clock = f.clock.Add(time.Second)
	f.step()
	if ops := f.maps.log(); len(ops) != 1 || ops[0] != "delete "+before.dispatchPrefix() {
		t.Fatalf("map writes %v, want the old entry deleted", ops)
	}
	if f.set.HoldsDraining(ownerA) || f.set.OwnsSID(ownerA, before.SID) || !f.set.OwnsSID(ownerA, after.SID) {
		t.Fatal("drain not finished")
	}
	if _, bound := f.allocator().BindingOf(before.SID); bound {
		t.Fatal("old address still reserved")
	}
	// Version 2 stays while the name is past generation 0.
	if inv := f.records(); inv.Version != sidInventoryDrainVersion || len(inv.Records) != 1 || inv.Records[0].SID != after.SID ||
		inv.Records[0].Generation != 1 || inv.Records[0].Draining {
		t.Fatalf("inventory %+v", inv)
	}
	f.restart()
	if got := f.apply([]LocalSID{decapSelf("second", 33)}); got[0].SID != after.SID || len(f.maps.log()) != 0 {
		t.Fatalf("after restart: %+v, writes %v", got, f.maps.log())
	}
}

// handoverOps is a plugin's apply path over the fixture's tracker, with
// its own advertisements.
func handoverOps(t *testing.T, f *handoverFixture) (*PluginOps, *AdvertiseSet) {
	t.Helper()
	advertisements := NewAdvertiseSet(&fakeAdvertiser{}, NewLeases())
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Capabilities: testCaps(), Guard: handoverGuard(),
		Behaviors: []uint16{0x8001}, LocalSIDs: f.set, Advertise: advertisements, Quotas: Quotas{MaxLocalSIDs: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ops, advertisements
}

func applySIDs(t *testing.T, ops *PluginOps, seq uint64, sids ...LocalSID) {
	t.Helper()
	if err := ops.applyTransaction(&applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, sids: sids, seq: seq}); err != nil {
		t.Fatal(err)
	}
}

func applyRoutes(t *testing.T, ops *PluginOps, seq uint64, routes ...AdvertisedRoute) {
	t.Helper()
	if err := ops.applyTransaction(&applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, routes: routes, seq: seq}); err != nil {
		t.Fatal(err)
	}
}

// Through the plugin's apply path: the pre-apply withdrawal keeps the route
// naming the SID being handed over (it does withdraw for a SID that serves
// nothing), and a plugin that never moves it (F8) has it withdrawn at the
// deadline by re-resolution, after which the SID is retired and removed.
func TestHandoverKeepsRoutesUntilTheDeadline(t *testing.T) {
	f := newHandoverFixture(t)
	ops, advertisements := handoverOps(t, f)
	applySIDs(t, ops, 1, selfDecl("main", 33, 0))
	old := f.set.LiveSIDs(ownerA)
	oldSID := byName(f.apply(old), "self").SID
	applyRoutes(t, ops, 2, vpnRoute("10.7.0.0/24", oldSID.String()))

	applySIDs(t, ops, 3, selfDecl("second", 33, 0))
	if routes := advertisements.LiveRoutes(ownerA); len(routes) != 1 || routes[0].SRv6SID != oldSID.String() {
		t.Fatalf("routes %+v: the handover withdrew the old SID's route", routes)
	}
	ctx := context.Background()
	if err := ops.DrainLocalSIDs(ctx, f.clock.Add(drainDeadline-time.Second)); err != nil {
		t.Fatal(err)
	}
	if advertisements.LiveCount(ownerA) != 1 || !f.set.OwnsSID(ownerA, oldSID) {
		t.Fatal("touched before the deadline")
	}
	if err := ops.DrainLocalSIDs(ctx, f.clock.Add(drainDeadline)); err != nil {
		t.Fatal(err)
	}
	if advertisements.LiveCount(ownerA) != 0 || f.set.OwnsSID(ownerA, oldSID) {
		t.Fatalf("at the deadline: routes %d, owned %v", advertisements.LiveCount(ownerA), f.set.OwnsSID(ownerA, oldSID))
	}
	f.maps.resetLog()
	for _, at := range []time.Duration{drainDeadline + time.Second, drainDeadline + time.Second + drainGrace} {
		if err := ops.DrainLocalSIDs(ctx, f.clock.Add(at)); err != nil {
			t.Fatal(err)
		}
	}
	if f.set.HoldsDraining(ownerA) || len(f.maps.log()) != 1 {
		t.Fatalf("not removed after the grace: %v", f.maps.log())
	}
}

// A SID that serves nothing (its entry is gone) is not handed over: its
// routes are withdrawn first and it is replaced, as before.
func TestHandoverOnlyForAServingSID(t *testing.T) {
	f := newHandoverFixture(t)
	ops, advertisements := handoverOps(t, f)
	applySIDs(t, ops, 1, selfDecl("main", 33, 0))
	sid := byName(f.apply(f.set.LiveSIDs(ownerA)), "self")
	applyRoutes(t, ops, 2, vpnRoute("10.7.0.0/24", sid.SID.String()))
	f.maps.mu.Lock()
	delete(f.maps.entries, sid.dispatchPrefix())
	delete(f.maps.owners, sid.dispatchPrefix())
	f.maps.mu.Unlock()

	// Replaced one for one, so even a quota of one SID admits it.
	ops.quotas.MaxLocalSIDs = 1
	applySIDs(t, ops, 3, selfDecl("second", 33, 0))
	if advertisements.LiveCount(ownerA) != 0 || f.set.HoldsDraining(ownerA) {
		t.Fatal("a SID that serves nothing was handed over")
	}
}

// F1: a handover adds a draining SID, so it counts against the quota; a
// declaration that only keeps or shrinks the set is never refused for its
// drains.
func TestHandoverQuota(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{selfDecl("main", 33, 0)})
	inv := f.inventory()
	_, _, err := f.set.Apply(ownerA, []LocalSID{selfDecl("second", 33, 0)}, 1)
	var quota *QuotaError
	if !errors.As(err, &quota) || f.set.HoldsDraining(ownerA) || string(f.inventory()) != string(inv) {
		t.Fatalf("over quota: %v", err)
	}
	if _, _, err := f.set.Apply(ownerA, []LocalSID{selfDecl("second", 33, 0)}, 2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.set.Apply(ownerA, []LocalSID{selfDecl("main", 33, 0)}, 2); !errors.As(err, &quota) {
		t.Fatalf("second handover over quota: %v", err)
	}
	if _, _, err := f.set.Apply(ownerA, []LocalSID{{Name: "extra", Locator: "main", Slot: 40}, selfDecl("second", 33, 0)}, 2); !errors.As(err, &quota) {
		t.Fatalf("new name over quota with a drain: %v", err)
	}
	// A quota lowered under what is held: redeclaring the same set does
	// not grow it, and dropping a name shrinks it.
	if _, _, err := f.set.Apply(ownerA, []LocalSID{selfDecl("second", 33, 0)}, 1); err != nil {
		t.Fatalf("an unchanged set refused for a drain: %v", err)
	}
	if _, _, err := f.set.Apply(ownerA, nil, 1); err != nil {
		t.Fatalf("shrinking refused for a drain: %v", err)
	}
}

// F2: an allocation that fails refuses the declaration with nothing
// changed.
func TestHandoverAllocationFailure(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	inv := f.inventory()
	f.maps.resetLog()
	if _, err := f.tryApply(selfDecl("missing", 33, 0)); err == nil {
		t.Fatal("allocation from a missing locator succeeded")
	}
	if f.set.HoldsDraining(ownerA) || len(f.maps.log()) != 0 || string(f.inventory()) != string(inv) ||
		f.set.LiveSIDs(ownerA)[0].Locator != "main" || !f.set.OwnsSID(ownerA, before.SID) {
		t.Fatal("a refused handover changed something")
	}
}

// F3 and F4: a failed inventory write leaves memory as written -- the old
// SID draining, the new one reserved but not installed -- and refuses the
// declaration; the old SID keeps serving. The next declaration installs the
// new SID, in the same run or after a restart (the rename may have
// happened).
func TestHandoverInventoryWriteFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		script  string
		restart bool
	}{
		{"write failed", "fail", false},
		{"renamed, then failed, then restart", "after", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandoverFixture(t)
			before := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
			f.maps.resetLog()
			f.store.sids.write = scriptedInventoryWrites(tc.script)
			if _, err := f.tryApply(selfDecl("second", 33, 0)); err == nil {
				t.Fatal("write failure hidden")
			}
			if len(f.maps.log()) != 0 || !f.set.OwnsSID(ownerA, before.SID) || !f.set.HoldsDraining(ownerA) {
				t.Fatalf("after the failure: writes %v", f.maps.log())
			}
			if tc.restart {
				f.restart()
			}
			after := f.apply([]LocalSID{selfDecl("second", 33, 0)})[0]
			if _, ok := f.maps.entryFor(before.dispatchPrefix()); !ok || after.SID == before.SID {
				t.Fatal("old entry lost")
			}
			if _, ok := f.maps.entryFor(after.dispatchPrefix()); !ok || !f.set.HoldsDraining(ownerA) {
				t.Fatal("new SID not installed, or the drain lost")
			}
		})
	}
}

// F5: a new install that fails puts the old SID back as current, rewrites
// the inventory without the new one and gives the new address back.
func TestHandoverInstallFailure(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	inv := f.inventory()
	f.maps.failOn = "fd00:1:2:1::/128"
	if _, err := f.tryApply(selfDecl("second", 33, 0)); err == nil {
		t.Fatal("install failure hidden")
	}
	if f.set.HoldsDraining(ownerA) || f.set.LiveSIDs(ownerA)[0].Locator != "main" || !f.set.OwnsSID(ownerA, before.SID) {
		t.Fatal("old SID not current again")
	}
	if string(f.inventory()) != string(inv) {
		t.Fatalf("inventory %s, want %s", f.inventory(), inv)
	}
	if _, bound := f.allocator().BindingOf(netip.MustParseAddr("fd00:1:2:1::")); bound {
		t.Fatal("new address still reserved")
	}
}

// F6: a new install left stranded (grant and rollback both failed) keeps
// the old SID draining and the new one stranded; the next declaration
// reinstalls the new one.
func TestHandoverStrandedInstall(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.grants.putErr = errors.New("grant write failed")
	f.maps.delFailOn = "fd00:1:2:1::/128"
	_, err := f.tryApply(decapSelf("second", 33))
	if !errors.Is(err, errInstallEntryStranded) || !f.set.HoldsDraining(ownerA) || !f.set.OwnsSID(ownerA, before.SID) {
		t.Fatalf("stranded install: %v", err)
	}
	f.grants.putErr, f.maps.delFailOn = nil, ""
	after := f.apply([]LocalSID{decapSelf("second", 33)})[0]
	if after.stranded || f.grants.grants[after.auxIndex] != 42 || f.grants.grants[before.auxIndex] != 42 {
		t.Fatalf("recovery: %+v grants %v", after, f.grants.grants)
	}
}

// F7 and F11: across a restart both SIDs are kept without a map write --
// the current one adopted by its declaration, the draining one against its
// own record, both grants written again; the drain keeps its stored
// deadline, and its grace waits until the owner's routes are applied
// again, unless the deadline passes first.
func TestHandoverAcrossARestart(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.apply([]LocalSID{decapSelf("second", 34)})
	deadline := f.records().Records[0].DrainDeadline

	f.restart()
	f.clock = f.clock.Add(time.Minute)
	after := f.apply([]LocalSID{decapSelf("second", 34)})[0]
	if ops := f.maps.log(); len(ops) != 0 {
		t.Fatalf("map writes after restart %v", ops)
	}
	drains := f.set.drainsOf(ownerA)
	if len(drains) != 1 || drains[0].stranded || f.grants.grants[drains[0].auxIndex] != 42 || f.grants.grants[after.auxIndex] != 42 {
		t.Fatalf("drain %+v grants %v", drains, f.grants.grants)
	}
	if !f.set.OwnsSID(ownerA, before.SID) || f.records().Records[0].DrainDeadline != deadline {
		t.Fatal("the drain lost its ownership or its deadline")
	}
	f.step()
	if f.set.drainsOf(ownerA)[0].drain.phase != drainDraining {
		t.Fatal("retired before the owner's routes were replayed")
	}
	f.set.MarkRoutesReplayed(ownerA)
	f.step()
	if f.set.drainsOf(ownerA)[0].drain.phase != drainQuiet {
		t.Fatal("not retired after the replay")
	}

	// Without a replay the stored deadline still ends it: at the deadline
	// it stops being owned, then retires, then goes after the grace.
	g := newHandoverFixture(t)
	g.apply([]LocalSID{selfDecl("main", 33, 0)})
	g.apply([]LocalSID{selfDecl("second", 33, 0)})
	g.restart()
	g.apply([]LocalSID{selfDecl("second", 33, 0)})
	g.clock = g.clock.Add(drainDeadline)
	if !g.step() || g.set.drainsOf(ownerA)[0].drain.phase != drainExpired {
		t.Fatal("not expired at the deadline with the owner's routes unknown")
	}
	g.step()
	g.clock = g.clock.Add(drainGrace)
	g.step()
	if g.set.HoldsDraining(ownerA) {
		t.Fatal("a drain outlived its stored deadline")
	}
}

// F11: a draining entry that no longer holds what its record says is not
// adopted after a restart; it is removed.
func TestHandoverRestartRemovesAChangedDrain(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	f.apply([]LocalSID{selfDecl("second", 33, 0)})
	f.maps.mu.Lock()
	f.maps.entries[before.dispatchPrefix()].Action = 40
	f.maps.mu.Unlock()
	f.restart()
	f.apply([]LocalSID{selfDecl("second", 33, 0)})
	if ops := f.maps.log(); len(ops) != 1 || ops[0] != "delete "+before.dispatchPrefix() || f.set.HoldsDraining(ownerA) {
		t.Fatalf("writes %v, drains %v", ops, f.set.HoldsDraining(ownerA))
	}
}

// F12: the first declaration after a restart that moves the address hands
// over the entry the earlier run installed rather than replacing it.
func TestHandoverAfterRestart(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.restart()
	after := f.apply([]LocalSID{decapSelf("second", 33)})[0]
	if ops := f.maps.log(); len(ops) != 1 || ops[0] != "create "+after.dispatchPrefix() {
		t.Fatalf("map writes %v", ops)
	}
	drains := f.set.drainsOf(ownerA)
	if len(drains) != 1 || drains[0].SID != before.SID || drains[0].stranded || f.grants.grants[drains[0].auxIndex] != 42 {
		t.Fatalf("drains %+v grants %v", drains, f.grants.grants)
	}
}

// F13 and F14: a second change during a drain is another handover with the
// next generation; a name dropped and declared again while its old SID
// drains never reuses that SID's reservation.
func TestHandoverGenerations(t *testing.T) {
	f := newHandoverFixture(t)
	first := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	second := f.apply([]LocalSID{selfDecl("second", 33, 0)})[0]
	third := f.apply([]LocalSID{selfDecl("main", 33, 16)})[0]
	if second.generation != 1 || third.generation != 2 || len(f.set.drainsOf(ownerA)) != 2 {
		t.Fatalf("generations %d %d, drains %d", second.generation, third.generation, len(f.set.drainsOf(ownerA)))
	}
	if _, err := f.tryApply(); err != nil {
		t.Fatal(err)
	}
	again := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	if again.generation == 0 || again.generation == 1 || again.SID == first.SID || again.SID == second.SID {
		t.Fatalf("re-added name took generation %d at %s", again.generation, again.SID)
	}
	for _, d := range f.set.drainsOf(ownerA) {
		if _, bound := f.allocator().BindingOf(d.SID); !bound {
			t.Fatalf("draining %s lost its reservation", d.SID)
		}
	}
	inv := f.records()
	if inv.Version != sidInventoryDrainVersion || len(inv.Records) != 3 {
		t.Fatalf("inventory %+v", inv)
	}
}

// F15: unregistering removes the draining SIDs too; so does narrowing the
// scope off their locator, routes first, while the current SID stays.
func TestHandoverReleaseAndScope(t *testing.T) {
	t.Run("release", func(t *testing.T) {
		f := newHandoverFixture(t)
		f.apply([]LocalSID{selfDecl("main", 33, 0)})
		f.apply([]LocalSID{selfDecl("second", 33, 0)})
		if err := f.set.ReleaseOwner(ownerA); err != nil {
			t.Fatal(err)
		}
		if f.set.HoldsDraining(ownerA) || f.maps.count() != 0 || len(f.records().Records) != 0 {
			t.Fatal("unregister left a drain")
		}
	})
	t.Run("scope", func(t *testing.T) {
		f := newHandoverFixture(t)
		ops, advertisements := handoverOps(t, f)
		applySIDs(t, ops, 1, selfDecl("main", 33, 0))
		oldSID := byName(f.apply(f.set.LiveSIDs(ownerA)), "self").SID
		applyRoutes(t, ops, 2, vpnRoute("10.7.0.0/24", oldSID.String()))
		applySIDs(t, ops, 3, selfDecl("second", 33, 0))
		narrow, err := ParseScope(ScopeSpec{Locators: []string{"second"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{33}})
		if err != nil {
			t.Fatal(err)
		}
		ops.guard = handoverGuardFor(narrow)
		if _, err := ops.PruneOutOfScope(context.Background()); err != nil {
			t.Fatal(err)
		}
		if f.set.HoldsDraining(ownerA) || advertisements.LiveCount(ownerA) != 0 || len(f.set.LiveSIDs(ownerA)) != 1 {
			t.Fatalf("drain %v routes %d", f.set.HoldsDraining(ownerA), advertisements.LiveCount(ownerA))
		}
	})
}

// F16: a strict-input owner whose composition still names a SID at its
// deadline has the composition re-derived, which fails as it does for a
// released SID, and its routes are withdrawn.
func TestHandoverDeadlineWithComposition(t *testing.T) {
	f := newHandoverFixture(t)
	p, _ := compositionOps(t)
	p.guard = handoverGuard()
	p.caps[wasm.CapAdvertise] = struct{}{}
	p.caps[wasm.CapLocalSID] = struct{}{}
	p.policy.contexts[0].families = append(p.policy.contexts[0].families, "vpnv4")
	p.localSIDs = f.set
	p.advertise = NewAdvertiseSet(&fakeAdvertiser{}, p.leases)
	alloc, _, err := f.set.Apply(p.owner, []LocalSID{selfDecl("main", 33, 0)}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	attr := gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(alloc[0].SID, gp.END_DT4)))
	n, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.7.0.0/24"), *gp.NewMPLSLabelStack(0), gp.NewRouteDistinguisherTwoOctetAS(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	mp, err := gp.NewPathAttributeMpReachNLRI(gp.RF_IPv4_VPN, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	a := rawAdvertisement(t, gp.RF_IPv4_VPN, n, gp.NewPathAttributeOrigin(0), mp, attr)
	a.Vrf = testVRF
	if err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 1, BgpAdvertisements: []*v1.PluginBgpAdvertisement{a}}); err != nil {
		t.Fatal(err)
	}
	applySIDs(t, p, 100, selfDecl("second", 33, 0))
	if p.advertise.LiveCount(p.owner) != 1 || !f.set.HoldsDraining(p.owner) {
		t.Fatal("the handover withdrew the composition's route")
	}
	_ = p.DrainLocalSIDs(context.Background(), f.clock.Add(drainDeadline))
	if p.advertise.LiveCount(p.owner) != 0 || f.set.OwnsSID(p.owner, alloc[0].SID) {
		t.Fatal("route naming the expired SID kept")
	}
}

// F17: the format rules. A version-1 record carries no handover state; a
// draining record has a deadline and only it does; a name has one current
// record; an unknown version is refused.
func TestHandoverInventoryFormat(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{selfDecl("main", 33, 0)})
	f.apply([]LocalSID{selfDecl("second", 33, 0)})
	good := f.records()
	path := filepath.Join(f.store.Dir(), "local-sids", "state.json")
	for _, tc := range []struct {
		name   string
		mutate func(*sidInventory)
	}{
		{"version 1 with a generation", func(inv *sidInventory) { inv.Version = 1 }},
		{"draining without a deadline", func(inv *sidInventory) { inv.Records[0].DrainDeadline = 0 }},
		{"deadline without draining", func(inv *sidInventory) { inv.Records[1].DrainDeadline = 5 }},
		{"two current records", func(inv *sidInventory) {
			inv.Records[0].Draining, inv.Records[0].DrainDeadline, inv.Records[0].DrainPhase = false, 0, ""
		}},
		{"draining without a phase", func(inv *sidInventory) { inv.Records[0].DrainPhase = "" }},
		{"a phase that is not stored", func(inv *sidInventory) { inv.Records[0].DrainPhase = "quiet" }},
		{"a phase on a current record", func(inv *sidInventory) { inv.Records[1].DrainPhase = "held" }},
		{"unknown version", func(inv *sidInventory) { inv.Version = 3 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := good
			inv.Records = slices.Clone(good.Records)
			tc.mutate(&inv)
			body, err := json.Marshal(inv)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.sids.load(); err == nil {
				t.Fatal("loaded")
			}
		})
	}
	body, _ := json.Marshal(good)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.sids.load(); err != nil {
		t.Fatalf("a valid version 2 inventory: %v", err)
	}
	if good.Records[0].DrainPhase != "draining" || good.Records[1].DrainPhase != "" {
		t.Fatalf("stored phases %q, %q", good.Records[0].DrainPhase, good.Records[1].DrainPhase)
	}
}

// F18: while the old SID drains, its decap grant stays, so a VRF delete is
// refused on it as on any granted VRF.
func TestHandoverKeepsTheDecapGrant(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.apply([]LocalSID{decapSelf("second", 33)})
	refs := 0
	for _, ifindex := range f.grants.grants {
		if ifindex == 42 {
			refs++
		}
	}
	if f.grants.grants[before.auxIndex] != 42 || refs != 2 {
		t.Fatalf("grants %v", f.grants.grants)
	}
}

// F20: Close stops the drain loop and waits for it.
func TestCloseStopsTheDrainLoop(t *testing.T) {
	m, err := NewManager(ManagerConfig{Store: newTestStore(t), Headend: newFakeHeadendOps(), Locators: locator.NewManager(),
		SIDFunctions: newFakeSIDOps(), Source: newFakeSource()})
	if err != nil {
		t.Fatal(err)
	}
	if m.drainDone == nil {
		t.Fatal("no drain loop with a store")
	}
	m.Close(context.Background())
	select {
	case <-m.drainDone:
	default:
		t.Fatal("drain loop still running after Close")
	}
	m.Close(context.Background())
}

// F10: a removal that fails -- the entry delete, or the inventory write --
// leaves the SID draining and its address reserved, and the next step
// retries it; a retire hook that fails leaves it unretired.
func TestHandoverRemovalFailureRetries(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.apply([]LocalSID{decapSelf("second", 33)})

	f.set.SetChangeHook(func(string, []uint16) error { return errors.New("withdrawal failed") })
	if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err == nil {
		t.Fatal("retire hook failure hidden")
	}
	if f.set.drainsOf(ownerA)[0].drain.phase != drainDraining {
		t.Fatal("retired although the hook failed")
	}
	f.set.SetChangeHook(func(string, []uint16) error { return nil })
	f.step()
	f.clock = f.clock.Add(drainGrace)

	f.maps.delFailOn = before.dispatchPrefix()
	if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err == nil {
		t.Fatal("delete failure hidden")
	}
	if !f.set.HoldsDraining(ownerA) || f.set.OwnsSID(ownerA, before.SID) {
		t.Fatal("a failed removal must keep the drain, no longer owned")
	}
	if _, bound := f.allocator().BindingOf(before.SID); !bound {
		t.Fatal("address released before its entry was removed")
	}
	f.maps.delFailOn = ""
	f.store.sids.write = scriptedInventoryWrites("fail")
	if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err == nil {
		t.Fatal("inventory failure hidden")
	}
	if _, bound := f.allocator().BindingOf(before.SID); !bound || !f.set.HoldsDraining(ownerA) {
		t.Fatal("address released before its record was removed")
	}
	f.step()
	if _, bound := f.allocator().BindingOf(before.SID); bound || f.set.HoldsDraining(ownerA) {
		t.Fatal("retry did not finish the removal")
	}
	if inv := f.records(); inv.Version != sidInventoryDrainVersion || len(inv.Records) != 1 || inv.Records[0].Draining {
		t.Fatalf("inventory %+v", inv)
	}
}

// F10, F15: a decap SID removed before it was retired -- by unregistering, a
// narrowed scope or a restart -- has the change hook run first; if that
// fails it is not removed, and a later attempt removes it.
func TestHandoverForcedRemovalRunsTheHook(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.apply([]LocalSID{decapSelf("second", 33)})
	failing := true
	f.set.SetChangeHook(func(string, []uint16) error {
		if failing {
			return errors.New("withdrawal failed")
		}
		return nil
	})
	if err := f.set.releaseDraining(ownerA); err == nil {
		t.Fatal("removed although the hook failed")
	}
	if _, ok := f.maps.entryFor(before.dispatchPrefix()); !ok || !f.set.HoldsDraining(ownerA) {
		t.Fatal("drain removed under a failed hook")
	}
	failing = false
	if err := f.set.releaseDraining(ownerA); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.maps.entryFor(before.dispatchPrefix()); ok || f.set.HoldsDraining(ownerA) {
		t.Fatal("drain kept after the hook succeeded")
	}
}

// F3 and F6 with time passing: while the replacement is not installed, the
// old SID is still what serves the name -- DecapSID answers it, and it
// neither retires nor expires, even past its deadline. Once the replacement
// installs, the drain runs as usual.
func TestHandoverWaitsForAFailedReplacement(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fail  func(f *handoverFixture)
		clear func(f *handoverFixture)
	}{
		{"inventory write", func(f *handoverFixture) { f.store.sids.write = scriptedInventoryWrites("fail") }, func(*handoverFixture) {}},
		{"stranded install", func(f *handoverFixture) {
			f.grants.putErr = errors.New("grant write failed")
			f.maps.delFailOn = "fd00:1:2:1::/128"
		}, func(f *handoverFixture) { f.grants.putErr, f.maps.delFailOn = nil, "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandoverFixture(t)
			before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
			tc.fail(f)
			if _, err := f.tryApply(decapSelf("second", 33)); err == nil {
				t.Fatal("failure hidden")
			}
			if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != before.SID {
				t.Fatalf("DecapSID = %s %v, want the old SID while the replacement is not installed", sid, ok)
			}
			for _, at := range []time.Duration{0, drainGrace, drainDeadline, drainDeadline + drainGrace} {
				if _, err := f.set.drainStep(ownerA, f.clock.Add(at), func(netip.Addr) bool { return false }); err != nil {
					t.Fatal(err)
				}
			}
			if _, ok := f.maps.entryFor(before.dispatchPrefix()); !ok || !f.set.OwnsSID(ownerA, before.SID) {
				t.Fatal("the old SID went while its replacement was not installed")
			}
			tc.clear(f)
			after := f.apply([]LocalSID{decapSelf("second", 33)})[0]
			if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != after.SID {
				t.Fatalf("DecapSID = %s %v after the replacement installed", sid, ok)
			}
			f.clock = f.clock.Add(drainDeadline + drainGrace)
			f.step()
			f.clock = f.clock.Add(drainGrace)
			f.step()
			if f.set.HoldsDraining(ownerA) {
				t.Fatal("drain did not run once the replacement installed")
			}
		})
	}
}

// A drain whose plugin is not running after a restart (not restored) still
// ends at its stored deadline: the manager advances it without routes.
func TestHandoverDrainsForAPluginThatIsNotRunning(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	f.apply([]LocalSID{selfDecl("second", 33, 0)})
	m, err := NewManager(ManagerConfig{Store: reopenInventory(t, f.store), Headend: newFakeHeadendOps(),
		Locators: locator.NewManager(), SIDFunctions: f.maps, Source: newFakeSource()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	ctx := context.Background()
	m.DrainLocalSIDs(ctx, f.clock.Add(drainDeadline-time.Second))
	if !m.localSIDs.HoldsDraining(ownerA) {
		t.Fatal("drained before its deadline without the owner's routes")
	}
	for _, at := range []time.Duration{drainDeadline, drainDeadline + drainInterval, drainDeadline + drainInterval + drainGrace} {
		m.DrainLocalSIDs(ctx, f.clock.Add(at))
	}
	if _, ok := f.maps.entryFor(before.dispatchPrefix()); ok || m.localSIDs.HoldsDraining(ownerA) {
		t.Fatal("drain of a plugin that is not running outlived its deadline")
	}
}

// A SID still serving its name after a failed replacement and then removed
// by force (here: unregistering) is no longer answered by DecapSID while the
// change hook runs, so auto-advertise withdraws it before the entry goes; if
// the hook fails, it is answered again and stays.
func TestHandoverForcedRemovalOfAServingDrain(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.store.sids.write = scriptedInventoryWrites("fail")
	if _, err := f.tryApply(decapSelf("second", 33)); err == nil {
		t.Fatal("write failure hidden")
	}
	fail := true
	var seen []bool
	f.set.SetChangeHook(func(string, []uint16) error {
		sid, _, ok := f.set.DecapSID(ownerA, "tenant-a")
		seen = append(seen, ok && sid == before.SID)
		if fail {
			return errors.New("withdrawal failed")
		}
		return nil
	})
	if err := f.set.releaseDraining(ownerA); err == nil {
		t.Fatal("removed although the hook failed")
	}
	if !slices.Equal(seen, []bool{false, true}) {
		t.Fatalf("DecapSID answered the old SID during the hook calls: %v, want hidden then restored", seen)
	}
	if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != before.SID {
		t.Fatal("the old SID no longer serves its name after a failed removal")
	}
	fail, seen = false, nil
	if err := f.set.releaseDraining(ownerA); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen, []bool{false}) || f.set.HoldsDraining(ownerA) {
		t.Fatalf("hook saw %v; drains left %v", seen, f.set.HoldsDraining(ownerA))
	}
}

// A failed replacement holds only the newest drain of its name, the one
// still serving it; an older generation drains and ends at its deadline.
func TestHandoverFailedReplacementHoldsOnlyTheNewestDrain(t *testing.T) {
	f := newHandoverFixture(t)
	first := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	second := f.apply([]LocalSID{decapSelf("second", 33)})[0]
	f.store.sids.write = scriptedInventoryWrites("fail")
	if _, err := f.tryApply(decapSelf("main", 34)); err == nil {
		t.Fatal("write failure hidden")
	}
	f.store.sids.write = writeFileAtomic
	for _, at := range []time.Duration{drainDeadline, drainDeadline + drainGrace} {
		if _, err := f.set.drainStep(ownerA, f.clock.Add(at), func(netip.Addr) bool { return false }); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := f.maps.entryFor(first.dispatchPrefix()); ok {
		t.Fatal("the oldest generation outlived its deadline")
	}
	if _, ok := f.maps.entryFor(second.dispatchPrefix()); !ok || !f.set.OwnsSID(ownerA, second.SID) {
		t.Fatal("the SID still serving the name went")
	}
}

// G1: a held SID's deadline starts when its name's SID installs, not at the
// handover: the plugin had no SID to move its routes to before that.
func TestHandoverDeadlineStartsWhenTheReplacementInstalls(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.store.sids.write = scriptedInventoryWrites("fail")
	if _, err := f.tryApply(decapSelf("second", 33)); err == nil {
		t.Fatal("write failure hidden")
	}
	f.store.sids.write = writeFileAtomic
	f.clock = f.clock.Add(drainDeadline + time.Minute)
	f.step(before.SID)
	installedAt := f.clock
	f.apply([]LocalSID{decapSelf("second", 33)})
	if r := f.records().Records[0]; r.DrainPhase != "draining" || r.DrainDeadline != installedAt.Add(drainDeadline).Unix() {
		t.Fatalf("drain record %+v, want draining until install+deadline", r)
	}
	f.clock = installedAt.Add(drainDeadline - time.Second)
	if f.step(before.SID) || !f.set.OwnsSID(ownerA, before.SID) {
		t.Fatal("expired before the deadline counted from the install")
	}
	f.clock = installedAt.Add(drainDeadline)
	if !f.step(before.SID) || f.set.OwnsSID(ownerA, before.SID) {
		t.Fatal("not expired at the deadline counted from the install")
	}
}

// G2: a SID held for a failed replacement is stored held and stays held
// after a restart -- DecapSID answers it, no deadline ends it, even with its
// plugin not running -- until its name's SID installs; then it drains with a
// fresh deadline. A drain never goes while its name has no installed SID.
func TestHandoverHeldAcrossARestart(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.grants.putErr = errors.New("grant write failed")
	f.maps.delFailOn = "fd00:1:2:1::/128"
	if _, err := f.tryApply(decapSelf("second", 33)); !errors.Is(err, errInstallEntryStranded) {
		t.Fatalf("stranded install: %v", err)
	}
	f.grants.putErr, f.maps.delFailOn = nil, ""
	if r := f.records().Records[0]; !r.Draining || r.DrainPhase != "held" {
		t.Fatalf("drain record %+v, want held", r)
	}

	f.restart()
	for _, at := range []time.Duration{0, drainDeadline, drainDeadline + drainGrace, 2 * drainDeadline} {
		if err := f.set.DrainWithoutRoutes(ownerA, f.clock.Add(at)); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := f.maps.entryFor(before.dispatchPrefix()); !ok || !f.set.HoldsDraining(ownerA) {
		t.Fatal("a held SID went after a restart while its name had no installed SID")
	}
	if err := f.set.adoptRestoredDrains(ownerA); err != nil {
		t.Fatal(err)
	}
	if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != before.SID {
		t.Fatalf("DecapSID = %s %v after the restart, want the held SID", sid, ok)
	}

	f.clock = f.clock.Add(3 * drainDeadline)
	after := f.apply([]LocalSID{decapSelf("second", 33)})[0]
	if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != after.SID {
		t.Fatalf("DecapSID = %s %v once the name's SID installed", sid, ok)
	}
	d := f.set.drainsOf(ownerA)[0].drain
	if d.phase != drainDraining || !d.deadline.Equal(f.clock.Add(drainDeadline)) {
		t.Fatalf("drain %+v, want draining with a fresh deadline", d)
	}
}

// A held SID whose name is no longer declared drains: the plugin gave the
// name up, so nothing will install for it.
func TestHandoverHeldNameReleased(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{decapSelf("main", 33)})
	f.store.sids.write = scriptedInventoryWrites("fail")
	if _, err := f.tryApply(decapSelf("second", 33)); err == nil {
		t.Fatal("write failure hidden")
	}
	f.store.sids.write = writeFileAtomic
	if _, err := f.tryApply(); err != nil {
		t.Fatal(err)
	}
	d := f.set.drainsOf(ownerA)[0].drain
	if d.phase != drainDraining || !d.deadline.Equal(f.clock.Add(drainDeadline)) {
		t.Fatalf("drain %+v, want draining once its name was released", d)
	}
}

// F20: Close waits for a drain iteration in flight: here a change hook the
// iteration runs, for a decap SID past its deadline whose plugin is not
// running. Close returns only after the hook does.
func TestCloseWaitsForADrainIteration(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{decapSelf("main", 33)})
	f.apply([]LocalSID{decapSelf("second", 33)})
	entered, release := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	ticks := make(chan time.Time)
	m, err := NewManager(ManagerConfig{Store: reopenInventory(t, f.store), Headend: newFakeHeadendOps(),
		Locators: locator.NewManager(), SIDFunctions: f.maps, Source: newFakeSource(), drainTicks: ticks,
		OnClaimedSIDChange: func(string, []uint16) error {
			close(entered)
			<-release
			finished.Store(true)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	ticks <- f.clock.Add(drainDeadline) // expires it
	go func() { ticks <- f.clock.Add(drainDeadline + drainInterval) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the drain iteration never ran the change hook")
	}
	closed := make(chan bool)
	go func() {
		m.Close(context.Background())
		closed <- finished.Load()
	}()
	time.Sleep(50 * time.Millisecond)
	close(release)
	if !<-closed {
		t.Fatal("Close returned while a drain iteration was still running")
	}
}

// A drain restored from the inventory and not yet confirmed against its
// record (the owner has not applied its SIDs in this run) is not retired on
// an empty route set, even once the owner's routes are replayed: only its
// deadline ends it before then.
func TestHandoverUnconfirmedDrainWaits(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.apply([]LocalSID{decapSelf("second", 33)})
	f.restart()
	f.set.MarkRoutesReplayed(ownerA)
	f.step()
	if d := f.set.drainsOf(ownerA)[0].drain; d.phase != drainDraining {
		t.Fatalf("an unconfirmed drain went %s before its deadline", d.phase)
	}
	if _, ok := f.maps.entryFor(before.dispatchPrefix()); !ok {
		t.Fatal("entry gone")
	}
	f.clock = f.clock.Add(drainDeadline)
	f.step()
	if d := f.set.drainsOf(ownerA)[0].drain; d.phase != drainExpired {
		t.Fatalf("an unconfirmed drain is %s at its deadline, want expired", d.phase)
	}
	f.step()
	if d := f.set.drainsOf(ownerA)[0].drain; d.phase != drainQuiet {
		t.Fatalf("an unconfirmed drain is %s after its deadline, want quiet", d.phase)
	}
}

// A handed-over SID is installed under its generation's identity, so the old
// address, once removed and held, is never taken back by the newer SID;
// generation 0 is the identity a SID had before generations existed.
func TestHandoverInstallsUnderItsGeneration(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	after := f.apply([]LocalSID{decapSelf("second", 33)})[0]
	ref := sidhold.VRFRef{Name: "tenant-a", ID: 1, Saved: true}
	f.maps.mu.Lock()
	old, cur := f.maps.ids[before.dispatchPrefix()], f.maps.ids[after.dispatchPrefix()]
	f.maps.mu.Unlock()
	if old != sidhold.Plugin(string(ownerA), "self", ref, 0) || cur != sidhold.Plugin(string(ownerA), "self", ref, 1) || old == cur {
		t.Fatalf("identities %q and %q", old, cur)
	}
}

// A name keeps its generation after its drains are gone: the inventory stays
// version 2 while any record is past generation 0, so a restart cannot hand
// a later SID of the name an identity an earlier one already had.
func TestHandoverGenerationOutlivesTheDrain(t *testing.T) {
	f := newHandoverFixture(t)
	first := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	second := f.apply([]LocalSID{selfDecl("second", 33, 0)})[0]
	f.step()
	f.clock = f.clock.Add(drainGrace)
	f.step()
	if f.set.HoldsDraining(ownerA) {
		t.Fatal("drain not removed")
	}
	if inv := f.records(); inv.Version != sidInventoryDrainVersion || len(inv.Records) != 1 || inv.Records[0].Generation != 1 {
		t.Fatalf("inventory %+v, want version 2 keeping generation 1", inv)
	}
	f.restart()
	f.apply([]LocalSID{selfDecl("second", 33, 0)})
	third := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	f.maps.mu.Lock()
	ids := []sidhold.Identity{f.maps.ids[first.dispatchPrefix()], f.maps.ids[second.dispatchPrefix()], f.maps.ids[third.dispatchPrefix()]}
	f.maps.mu.Unlock()
	if third.generation != 2 || ids[2] != sidhold.Plugin(string(ownerA), "self", sidhold.VRFRef{}, 2) || ids[2] == ids[1] {
		t.Fatalf("third SID generation %d, identities %q", third.generation, ids)
	}
}

// A held drain whose name was released settles at the apply that leaves the
// name out, before anything else in that apply can fail: here across a
// restart, with the removal of the name's stranded current SID failing.
func TestHandoverHeldNameReleasedAcrossARestart(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{decapSelf("main", 33)})
	f.grants.putErr = errors.New("grant write failed")
	f.maps.delFailOn = "fd00:1:2:1::/128"
	if _, err := f.tryApply(decapSelf("second", 33)); !errors.Is(err, errInstallEntryStranded) {
		t.Fatalf("stranded install: %v", err)
	}
	f.grants.putErr = nil
	f.restart()
	if _, err := f.tryApply(); err == nil {
		t.Fatal("the failing removal was hidden")
	}
	if d := f.set.drainsOf(ownerA)[0].drain; d.phase != drainDraining || !d.deadline.Equal(f.clock.Add(drainDeadline)) {
		t.Fatalf("drain %+v, want draining once its released name was seen", d)
	}
	if r := f.records().Records[0]; r.DrainPhase != "draining" {
		t.Fatalf("drain record %+v, want draining", r)
	}
}

// Pruning a held drain's replacement while the name stays declared (a scope
// narrowed off the new locator only) keeps the drain held and serving: its
// name has no installed SID.
func TestHandoverHeldThroughAPrunedReplacement(t *testing.T) {
	f := newHandoverFixture(t)
	before := f.apply([]LocalSID{decapSelf("main", 33)})[0]
	f.store.sids.write = scriptedInventoryWrites("fail")
	if _, err := f.tryApply(decapSelf("second", 33)); err == nil {
		t.Fatal("write failure hidden")
	}
	f.store.sids.write = writeFileAtomic
	if _, err := f.set.PruneExcept(ownerA, nil); err != nil {
		t.Fatal(err)
	}
	if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != before.SID || f.set.drainsOf(ownerA)[0].drain.phase != drainHeld {
		t.Fatalf("DecapSID = %s %v; the held drain went with its replacement", sid, ok)
	}
}

// A plugin not running when the drain loop looked may be starting: the
// empty route set used for it is never taken to mean no route names a SID,
// even once that owner's routes are marked replayed. Only the deadline
// retires the SID.
func TestDrainWithoutRoutesWaitsForTheDeadline(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{decapSelf("main", 33)})
	f.apply([]LocalSID{decapSelf("second", 33)})
	f.restart()
	if err := f.set.adoptRestoredDrains(ownerA); err != nil {
		t.Fatal(err)
	}
	f.set.MarkRoutesReplayed(ownerA)
	if err := f.set.DrainWithoutRoutes(ownerA, f.clock); err != nil {
		t.Fatal(err)
	}
	if d := f.set.drainsOf(ownerA)[0].drain; d.phase != drainDraining {
		t.Fatalf("drain went %s before its deadline without its plugin's routes", d.phase)
	}
	// At the deadline it stops being owned first, so a route the starting
	// plugin may have applied is re-resolved away by that plugin's own
	// next step; only a later step retires it.
	for i, want := range []drainPhase{drainExpired, drainQuiet} {
		if err := f.set.DrainWithoutRoutes(ownerA, f.clock.Add(drainDeadline+time.Duration(i)*drainInterval)); err != nil {
			t.Fatal(err)
		}
		if d := f.set.drainsOf(ownerA)[0].drain; d.phase != want {
			t.Fatalf("drain is %s, want %s", d.phase, want)
		}
	}
}

// An unregister whose drain removal failed part way leaves the instance
// retired; its drain loop still retries the removal until it completes.
func TestRetiredOpsRetryDrainRemoval(t *testing.T) {
	f := newHandoverFixture(t)
	ops, _ := handoverOps(t, f)
	before := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	f.apply([]LocalSID{selfDecl("second", 33, 0)})
	f.maps.delFailOn = before.dispatchPrefix()
	if err := f.set.releaseDraining(ownerA); err == nil {
		t.Fatal("removal failure hidden")
	}
	if d := f.set.drainsOf(ownerA)[0].drain; d.phase != drainRemoving {
		t.Fatalf("drain %s, want removing", d.phase)
	}
	f.maps.delFailOn = ""
	ops.mu.Lock()
	ops.retired = true
	ops.mu.Unlock()
	if err := ops.DrainLocalSIDs(context.Background(), f.clock); err != nil {
		t.Fatal(err)
	}
	if f.set.HoldsDraining(ownerA) {
		t.Fatal("a retired instance did not retry the removal")
	}
	if _, ok := f.maps.entryFor(before.dispatchPrefix()); ok {
		t.Fatal("entry left")
	}
}

// Replacing a current SID that no longer serves (its entry gone) with one at
// another address keeps the name's generations growing, although the old
// record is removed before the new reservation: no identity repeats.
func TestHandoverGenerationGrowsThroughAReplacement(t *testing.T) {
	f := newHandoverFixture(t)
	f.apply([]LocalSID{selfDecl("main", 33, 0)})
	second := f.apply([]LocalSID{selfDecl("second", 33, 0)})[0]
	f.step()
	f.clock = f.clock.Add(drainGrace)
	f.step()
	f.restart()
	f.maps.mu.Lock()
	delete(f.maps.entries, second.dispatchPrefix())
	f.maps.mu.Unlock()
	third := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	if third.generation != 2 || f.set.HoldsDraining(ownerA) {
		t.Fatalf("replacement generation %d (drains %v), want 2 and no handover", third.generation, f.set.HoldsDraining(ownerA))
	}
}
