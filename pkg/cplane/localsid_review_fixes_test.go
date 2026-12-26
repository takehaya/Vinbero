package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

func TestReviewFixUpdateInPlaceAndAdoptPinnedClearAwaitingRedeclare(t *testing.T) {
	t.Run("updateInPlace", func(t *testing.T) {
		f := newHandoverFixture(t)
		orig := LocalSID{Name: "svc", Locator: "main", Slot: 32, AuxRaw: []byte{1}}
		got, err := f.tryApply(orig)
		if err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		f.set.MarkAwaitingRedeclare(ownerA, time.Now())
		if !f.set.HasUnadopted(ownerA) {
			t.Fatal("expected HasUnadopted=true after MarkAwaitingRedeclare")
		}
		changed := LocalSID{Name: "svc", Locator: "main", Slot: 33, AuxRaw: []byte{2}}
		updated, err := f.tryApply(changed)
		if err != nil {
			t.Fatalf("in-place update: %v", err)
		}
		if updated[0].SID != got[0].SID {
			t.Fatalf("expected in-place SID %s, got %s", got[0].SID, updated[0].SID)
		}
		if f.set.HasUnadopted(ownerA) {
			t.Fatal("HasUnadopted remained true after successful updateInPlace")
		}
		aborted, err := f.set.ReleaseUnadoptedIf(ownerA, AllocatedSID.unadopted, nil)
		if err != nil || aborted {
			t.Fatalf("ReleaseUnadoptedIf: aborted=%v err=%v", aborted, err)
		}
		if f.set.LiveCount(ownerA) != 1 {
			t.Fatalf("live SID was deleted by ReleaseUnadoptedIf: count=%d", f.set.LiveCount(ownerA))
		}
	})

	t.Run("adoptPinned", func(t *testing.T) {
		f := newHandoverFixture(t)
		orig := LocalSID{Name: "svc", Locator: "main", Slot: 32, AuxRaw: []byte{1}}
		if _, err := f.tryApply(orig); err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		f.restart()
		f.set.MarkAwaitingRedeclare(ownerA, time.Now())
		if _, err := f.tryApply(orig); err != nil {
			t.Fatalf("adoptPinned apply: %v", err)
		}
		if f.set.HasUnadopted(ownerA) {
			t.Fatal("HasUnadopted remained true after successful adoptPinned")
		}
		aborted, err := f.set.ReleaseUnadoptedIf(ownerA, AllocatedSID.unadopted, nil)
		if err != nil || aborted {
			t.Fatalf("ReleaseUnadoptedIf: aborted=%v err=%v", aborted, err)
		}
		if f.set.LiveCount(ownerA) != 1 {
			t.Fatalf("adopted SID was deleted by ReleaseUnadoptedIf: count=%d", f.set.LiveCount(ownerA))
		}
	})
}

func TestReviewFixUpdateInPlacePreservesHighGeneration(t *testing.T) {
	f := newHandoverFixture(t)
	orig := decapSelf("main", 32)
	if _, err := f.tryApply(orig); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	// Fail the handover install to second locator so undoHandover records
	// highGen=1 while current stays at generation 0 with no draining record.
	f.grants.putErr = errors.New("injected grant failure")
	if _, err := f.tryApply(decapSelf("second", 32)); err == nil {
		t.Fatal("expected handover install failure")
	}
	f.grants.putErr = nil

	// Perform an in-place update on generation 0; HighGeneration=1 must stay on disk.
	if _, err := f.tryApply(decapSelf("main", 33)); err != nil {
		t.Fatalf("updateInPlace: %v", err)
	}
	inv := f.records()
	if len(inv.Records) != 1 || inv.Records[0].HighGeneration != 1 {
		t.Fatalf("inventory after updateInPlace = %+v, want HighGeneration=1", inv.Records)
	}
	// After restart, a subsequent handover must advance to generation 2 (not reuse 1).
	f.restart()
	if _, err := f.tryApply(decapSelf("second", 33)); err != nil {
		t.Fatalf("post-restart handover: %v", err)
	}
	f.set.mu.Lock()
	gotGen := f.set.live[ownerA][orig.Name].generation
	f.set.mu.Unlock()
	if gotGen != 2 {
		t.Fatalf("post-restart handover generation = %d, want 2", gotGen)
	}
}

func TestReviewFixHighGenPrunedOnUniqueNameCycling(t *testing.T) {
	f := newHandoverFixture(t)
	for i := range 20 {
		name := fmt.Sprintf("ephemeral-%d", i)
		if _, err := f.tryApply(LocalSID{Name: name, Locator: "main", Slot: 32}); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	if _, err := f.tryApply(); err != nil {
		t.Fatalf("clear all: %v", err)
	}
	f.set.mu.Lock()
	remaining := len(f.set.highGen[ownerA])
	f.set.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("highGen retained %d deleted names, want 0", remaining)
	}
}

func TestReviewFixReleaseUnadoptedAndPruneSettleHeldDrainsAndCatchUp(t *testing.T) {
	t.Run("ReleaseUnadoptedIf_honors_behind_and_settles_held_drain", func(t *testing.T) {
		f := newHandoverFixture(t)
		if _, err := f.tryApply(LocalSID{Name: "svc", Locator: "main", Slot: 32}); err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		// Force a held drain (gen 0) alongside an unadopted live gen 1.
		f.set.mu.Lock()
		live0 := f.set.live[ownerA]["svc"]
		held := live0
		held.drain = drainState{phase: drainHeld}
		f.set.draining[ownerA] = []AllocatedSID{held}
		live1 := live0
		live1.generation = 1
		live1.awaitingRedeclare = true
		f.set.live[ownerA]["svc"] = live1
		f.set.behind = true
		f.set.mu.Unlock()

		// While inventory writes fail, ReleaseUnadoptedIf must stop at catchUp.
		f.store.sids.write = scriptedInventoryWrites("fail")
		if _, err := f.set.ReleaseUnadoptedIf(ownerA, AllocatedSID.unadopted, nil); err == nil {
			t.Fatal("expected ReleaseUnadoptedIf to fail when behind and catchUp fails")
		}
		if f.set.LiveCount(ownerA) != 1 {
			t.Fatal("ReleaseUnadoptedIf removed SID despite failed catchUp")
		}

		// Once writes succeed, ReleaseUnadoptedIf removes live1 and settles held gen 0 to drainDraining.
		f.store.sids.write = writeFileAtomic
		if aborted, err := f.set.ReleaseUnadoptedIf(ownerA, AllocatedSID.unadopted, nil); err != nil || aborted {
			t.Fatalf("ReleaseUnadoptedIf: aborted=%v err=%v", aborted, err)
		}
		drains := f.set.drainsOf(ownerA)
		if len(drains) != 1 || drains[0].drain.phase != drainDraining {
			t.Fatalf("drains after ReleaseUnadoptedIf = %+v, want 1 drainDraining", drains)
		}
	})
}

func TestReviewFixDrainReconcilesIndependentAdvertiseWithCachedComposition(t *testing.T) {
	f := newHandoverFixture(t)
	adv := &fakeAdvertiser{}
	advSet := NewAdvertiseSet(adv, nil)
	caps, err := wasm.ParseCapabilities([]string{"headend", "advertise", "local_sid"})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner:        ownerA,
		Headend:      newFakeHeadendOps(),
		Capabilities: caps,
		Guard:        handoverGuard(),
		Advertise:    advSet,
		LocalSIDs:    f.set,
		StrictInputs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a cached headend-only composition alongside an independently
	// advertised route referencing a draining SID.
	oldSID, err := f.tryApply(LocalSID{Name: "svc", Locator: "main", Slot: 32})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.tryApply(LocalSID{Name: "svc", Locator: "second", Slot: 32}); err != nil {
		t.Fatal(err)
	}
	route := AdvertisedRoute{
		Family:  "vpnv4",
		VRF:     testVRF,
		Prefix:  "10.10.0.0/24",
		NextHop: "fd00:feed::1",
		SRv6SID: oldSID[0].SID.String(),
	}
	ops.applyMu.Lock()
	if err := ops.applyAdvertiseTxnLocked(&applyTxn{
		kind:   v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE,
		routes: []AdvertisedRoute{route},
	}); err != nil {
		ops.applyMu.Unlock()
		t.Fatalf("applyAdvertiseTxnLocked: %v", err)
	}
	ops.mu.Lock()
	ops.compositionValid = true
	ops.latestComposition = &applyTxn{
		kind:        v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION,
		composition: &v1.PluginApplyChunk{},
	}
	ops.mu.Unlock()
	ops.applyMu.Unlock()

	if len(advSet.LiveRoutes(ownerA)) != 1 {
		t.Fatalf("expected 1 live route before drain expiry")
	}
	// Advance past drainDeadline: DrainLocalSIDs must reconcile the independently
	// advertised route and withdraw it even though compositionValid is true.
	if err := ops.DrainLocalSIDs(context.Background(), f.clock.Add(drainDeadline+time.Second)); err != nil {
		t.Fatalf("DrainLocalSIDs: %v", err)
	}
	if got := advSet.LiveRoutes(ownerA); len(got) != 0 {
		t.Fatalf("live routes after drain expiry = %+v, want withdrawn", got)
	}
}

func TestReviewFixPeerRoutesHeldUntilProtectsRestoredRunningPlugin(t *testing.T) {
	f := newHandoverFixture(t)
	if _, err := f.tryApply(LocalSID{Name: "svc", Locator: "main", Slot: 32}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.tryApply(LocalSID{Name: "svc", Locator: "second", Slot: 32}); err != nil {
		t.Fatal(err)
	}
	// Restart with a PeerRoutesHeldUntil horizon well past drainDeadline + drainGrace.
	f.restart()
	horizon := f.clock.Add(drainDeadline + time.Hour)
	f.set.peerRoutesHeldUntil = horizon

	// Plugin restarts, redeclares its current SID (adopting the restored drain),
	// and applies an empty route set (MarkRoutesReplayed).
	if _, err := f.tryApply(LocalSID{Name: "svc", Locator: "second", Slot: 32}); err != nil {
		t.Fatalf("post-restart apply: %v", err)
	}
	f.set.MarkRoutesReplayed(ownerA)

	// Stepping before horizon must NOT retire or remove the restored drain.
	for _, dt := range []time.Duration{time.Second, drainGrace + time.Second, drainDeadline + drainGrace} {
		f.clock = f.clock.Add(dt)
		if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err != nil {
			t.Fatalf("drainStep before horizon: %v", err)
		}
		if !f.set.HoldsDraining(ownerA) {
			t.Fatalf("restored drain was removed before PeerRoutesHeldUntil (at %s < %s)", f.clock, horizon)
		}
	}

	// Once past horizon, normal retirement + drainGrace removes it.
	f.clock = horizon
	if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err != nil {
		t.Fatalf("drainStep at horizon: %v", err)
	}
	f.clock = horizon.Add(drainGrace)
	if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err != nil {
		t.Fatalf("drainStep after grace: %v", err)
	}
	if f.set.HoldsDraining(ownerA) {
		t.Fatal("restored drain was not removed after PeerRoutesHeldUntil + drainGrace")
	}
}

func TestReviewFixDrainHookDelayPreservesFullDrainGrace(t *testing.T) {
	f := newHandoverFixture(t)
	if _, err := f.tryApply(decapSelf("main", 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.tryApply(decapSelf("second", 32)); err != nil {
		t.Fatal(err)
	}
	// Simulate a slow withdrawal hook taking 25s (> half of drainGrace).
	hookRan := false
	f.set.SetChangeHook(func(string, []uint16) error {
		hookRan = true
		f.clock = f.clock.Add(25 * time.Second)
		return nil
	})
	tickAt := f.clock
	if _, err := f.set.drainStep(ownerA, tickAt, func(netip.Addr) bool { return false }); err != nil {
		t.Fatalf("drainStep: %v", err)
	}
	if !hookRan {
		t.Fatal("expected change hook to run for decap drain")
	}
	// 10s after the original tickAt (and 15s before the hook even finished + 30s),
	// wait: f.clock is now tickAt + 25s. Advancing by 20s (< drainGrace=30s since
	// hook completion) must NOT remove the drain yet.
	f.clock = f.clock.Add(20 * time.Second)
	if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err != nil {
		t.Fatalf("drainStep at hook+20s: %v", err)
	}
	if !f.set.HoldsDraining(ownerA) {
		t.Fatal("drain was removed before full drainGrace elapsed after withdrawal hook")
	}
	// Advancing another 10s reaches hook+30s == drainGrace and removes it.
	f.clock = f.clock.Add(10 * time.Second)
	if _, err := f.set.drainStep(ownerA, f.clock, func(netip.Addr) bool { return false }); err != nil {
		t.Fatalf("drainStep at hook+30s: %v", err)
	}
	if f.set.HoldsDraining(ownerA) {
		t.Fatal("drain was not removed once full drainGrace elapsed after withdrawal hook")
	}
}

func TestReviewFixWaitingDrainsNotBeforeWhenPinnedEntryMissing(t *testing.T) {
	d := newDrainManager(t)
	oldPrefix := d.old.dispatchPrefix()
	d.m.Close(context.Background())

	// Remove the pinned BPF entry before restart so the restored drain has no entry.
	d.f.maps.mu.Lock()
	delete(d.f.maps.entries, oldPrefix)
	d.f.maps.mu.Unlock()

	start := time.Now()
	horizon := start.Add(drainDeadline + time.Hour)
	m := startDrainManager(t, d.f, &fakeAdvertiser{}, horizon)
	u := m.Unrestored()
	if len(u) != 1 || len(u[0].Waiting) != 1 {
		t.Fatalf("unrestored = %+v, want 1 waiting drain", u)
	}
	if got := u[0].Waiting[0].NotBefore; !got.Equal(horizon) {
		t.Fatalf("missing-entry NotBefore = %s, want peer horizon %s", got, horizon)
	}
}

func TestReviewFixOrphanHeldDrainMarkedAwaitingRedeclareAndSettledOnExpiry(t *testing.T) {
	f := newHandoverFixture(t)
	if _, err := f.tryApply(decapSelf("main", 32)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	// Fail handover write so gen 0 stays drainHeld and gen 1 is in live, then
	// prune live gen 1 (simulating a strict-input scope narrow leaving only gen 0 held).
	f.store.sids.write = scriptedInventoryWrites("fail")
	if _, err := f.tryApply(decapSelf("second", 32)); err == nil {
		t.Fatal("expected write failure")
	}
	f.store.sids.write = writeFileAtomic
	if _, err := f.set.PruneExcept(ownerA, nil); err != nil {
		t.Fatalf("PruneExcept: %v", err)
	}
	if f.set.LiveCount(ownerA) != 0 {
		t.Fatalf("expected 0 live SIDs after PruneExcept, got %d", f.set.LiveCount(ownerA))
	}

	f.set.MarkAwaitingRedeclare(ownerA, time.Now())
	if !f.set.HasUnadopted(ownerA) {
		t.Fatal("expected HasUnadopted=true for orphaned held drain after MarkAwaitingRedeclare")
	}
	aborted, err := f.set.ReleaseUnadoptedIf(ownerA, AllocatedSID.unadopted, nil)
	if err != nil || aborted {
		t.Fatalf("ReleaseUnadoptedIf: aborted=%v err=%v", aborted, err)
	}
	if f.set.HasUnadopted(ownerA) {
		t.Fatal("expected HasUnadopted=false after settling orphaned held drain")
	}
	drains := f.set.drainsOf(ownerA)
	if len(drains) != 1 || drains[0].drain.phase != drainDraining {
		t.Fatalf("drains after expiry = %+v, want 1 drainDraining", drains)
	}
}
