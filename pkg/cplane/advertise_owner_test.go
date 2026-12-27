package cplane

import (
	"errors"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"go.uber.org/zap"
)

func TestOwnerNumbersStagedRoutesAtPublication(t *testing.T) {
	old, set, _ := advertiseOps(t, NewLeases())
	succ := successorOps(t, old, old.guard)
	if err := declareAdvertise(t, succ, declaredVPNRoute("10.8.0.0/24")); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := declareAdvertise(t, old, declaredVPNRoute("10.7.0.0/24")); err != nil {
			t.Fatal(err)
		}
	}
	last := old.advertiseDeclSeq
	old.retire()
	takeOver(t, succ, old)
	if err := succ.Publish(); err != nil {
		t.Fatal(err)
	}
	if succ.advertiseDeclSeq <= last {
		t.Fatalf("publication numbered %d after predecessor %d", succ.advertiseDeclSeq, last)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 1 || live[0].Prefix != "10.8.0.0/24" {
		t.Fatalf("stale routes: %v", live)
	}
}

func TestOwnerClearFencesCapturedRouteWork(t *testing.T) {
	p, set, _ := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, p, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatal(err)
	}
	captured := &applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, seq: p.advertiseDeclSeq, routes: p.advertiseDecl}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := p.applyTransaction(captured); err != nil {
		t.Fatal(err)
	}
	if p.advertiseDeclHeld.Load() || set.LiveCount(ownerA) != 0 {
		t.Fatal("captured commit revived a cleared declaration")
	}
}

func ownerHandoff(t *testing.T, pending bool) (*PluginOps, *serviceFake) {
	t.Helper()
	set := NewAdvertiseSet(&fakeAdvertiser{}, NewLeases())
	f := newServiceFake()
	p := compositionOpsWithRoutes(t, f, set)
	publishComposition(t, p)
	if pending {
		f.failOn = "10.0.0.1/32"
	}
	if err := putComposition(p, desiredComposition(100)); acceptedWaiting(err) != pending || !acceptedWaiting(err) && err != nil {
		t.Fatalf("first apply: %v", err)
	}
	p.retire()
	succ := compositionOpsWithRoutes(t, f, set)
	succ.applyMu = p.applyMu
	succ.groups.sources = newSourceTracker(succ.policy, succ.logger)
	succ.services, succ.headend = p.services, p.headend
	f.failOn = ""
	m := &Manager{logger: zap.NewNop(), ownerFlushes: map[string]uint64{}}
	if err := m.takeOverOwnerState(t.Context(), Registration{Name: "p"}, &plugin{name: "p", ops: succ}, &plugin{name: "p", ops: p}, true); err != nil {
		t.Fatal(err)
	}
	publishComposition(t, succ)
	return succ, f
}

func TestOwnerKeepsAForwardingRetryAcrossHandoff(t *testing.T) {
	succ, f := ownerHandoff(t, true)
	succ.RetryPending()
	if f.v4["10.0.0.1/32"] == nil || len(f.uplinks) != 1 {
		t.Fatal("handoff lost the accepted forwarding goal")
	}
}

func TestOwnerRefreshLeavesRevisionsWithTheirInstance(t *testing.T) {
	succ, _ := ownerHandoff(t, false)
	succ.resolveMUPInstance = func(string) (uint32, error) { return 8, nil }
	if _, err := succ.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if desired, applied, failure := succ.OutputState(); desired != 0 || applied != 0 || failure != "" {
		t.Fatalf("inherited revision %d/%d, failure %s", applied, desired, failure)
	}
}

func TestOwnerNarrowingWithoutARegisteredPredecessor(t *testing.T) {
	old, set, bindings := advertiseOps(t, NewLeases())
	if err := declareAdvertise(t, old, declaredVPNRoute("10.7.0.0/24")); err != nil {
		t.Fatal(err)
	}
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	if _, err := old.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	old.retire()
	// A failed prune leaves the owner but no instance in the registry.
	scope := narrowScope(t)
	scope.VRFs = nil
	next := successorOps(t, old, NewGuard(scope, testLocators(), bindings))
	m := &Manager{logger: zap.NewNop(), ownerFlushes: map[string]uint64{}}
	if err := m.takeOverOwnerState(t.Context(), Registration{Name: "p"}, &plugin{name: "p", ops: next}, nil, false); err != nil {
		t.Fatal(err)
	}
	next.retire()
	succ := successorOps(t, next, old.guard)
	takeOver(t, succ, next)
	bindings.set(testVRF, blue)
	if _, err := succ.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if set.LiveCount(ownerA) != 0 {
		t.Fatal("scope change revived a route the narrower registration removed")
	}
}

func TestOwnerClearDiscardsRefusedWork(t *testing.T) {
	p, _ := compositionOps(t)
	set := desiredComposition(1)
	set.ForwardingHeadends[0].Context = "denied"
	if err := putComposition(p, set); err == nil {
		t.Fatal("missing refusal")
	}
	tx := p.pending[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION]
	if tx == nil {
		t.Fatal("missing held composition")
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	p.holdRefused(tx)
	if n := p.PendingDeclarations(); n != 0 {
		t.Fatalf("cleared owner has %d retries", n)
	}
}

func TestOwnerFailedSubscriptionLeavesNoIntent(t *testing.T) {
	src := newFakeSource()
	src.regErr = errors.New("subscription refused")
	m, _ := newTestManager(t, src, newFakeClaims())
	reg := Registration{Name: "declare", Module: declareModule(t), Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope()}
	if err := m.Register(t.Context(), reg); !errors.Is(err, src.regErr) {
		t.Fatalf("missing refusal: %v", err)
	}
	m.advertise.mu.Lock()
	defer m.advertise.mu.Unlock()
	if len(m.advertise.intents) > 0 {
		t.Fatal("unpublished registration left owner state")
	}
}

func TestOwnerDrainDropsAnUnboundRouteAfterHandoff(t *testing.T) {
	w := newModelWorld(t, false)
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s2"})); err != nil {
		t.Fatal(err)
	}
	if err := w.commit(localSIDDecl(mSIDsMoved)); err != nil {
		t.Fatal(err)
	}
	w.bindings.remove(mVRFA)
	if _, err := w.p.ReconcileAdvertised(t.Context(), mVRFA); err != nil {
		t.Fatal(err)
	}
	w.successor(w.scope, nil, nil)
	if len(w.p.advertiseDecl) != 1 || len(w.wireOf()) != 0 {
		t.Fatal("missing hidden route before drain")
	}
	w.fix.clock = w.fix.clock.Add(drainDeadline + time.Second)
	if err := w.p.DrainLocalSIDs(t.Context(), w.fix.clock); err != nil {
		t.Fatal(err)
	}
	if len(w.p.advertiseDecl) != 0 {
		t.Fatal("hidden route still names a released SID")
	}
}

// useAdvertiseSet gives p the advertise set and, as NewPluginOps does, the
// owner's route intent kept there, which successive registrations share.
func useAdvertiseSet(p *PluginOps, set *AdvertiseSet) {
	p.advertise = set
	p.routeIntent = set.intent(p.owner)
}

func TestOwnerTakeoverKeepsPathAcrossAdditions(t *testing.T) {
	for _, inherited := range []bool{false, true} {
		t.Run(map[bool]string{false: "new", true: "inherited"}[inherited], func(t *testing.T) {
			w := newModelWorld(t, true)
			if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"})); err != nil {
				t.Fatal(err)
			}
			add := compositionDecl([]string{mP1, mP2}, mRoute{mP1, mVRFA, "s2"})
			if inherited {
				w.fwd.failOn = mP2
				if err := w.commit(add); !acceptedWaiting(err) {
					t.Fatal(err)
				}
			}
			old := w.p
			old.retire()
			next := compositionOpsWithRoutes(t, old.services.maps.(*serviceFake), old.advertise)
			next.applyMu = old.applyMu
			next.services, next.headend, next.localSIDs = old.services, old.headend, old.localSIDs
			next.policy, next.caps, next.guard = old.policy, old.caps, old.guard
			next.groups.sources = newSourceTracker(next.policy, next.logger)
			if _, err := next.keepOutputs(t.Context(), old, time.Now()); err != nil {
				t.Fatal(err)
			}
			next.beginInputReplay()
			publishComposition(t, next)
			w.p = next
			if inherited {
				_, _ = next.reconcileRouteEdits(t.Context())
			} else {
				w.wire.failAdv[mP1] = true
				if err := w.commit(add); !acceptedWaiting(err) {
					t.Fatal(err)
				}
			}
			if got := w.wireOf()[wireKey(mRDA, mP1)]; got != w.addr["s1"].String() {
				t.Fatalf("old path lost across addition: %+v", w.log.take())
			}
			w.heal()
			next.RetryPending()
			if got := w.wireOf()[wireKey(mRDA, mP1)]; got != w.addr["s2"].String() {
				t.Fatalf("update did not recover: %+v", w.log.take())
			}
		})
	}
}
