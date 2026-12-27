package cplane

import (
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func holdInvalidAdvertisement(t *testing.T, w *modelWorld) {
	w.p.beginInputReplay()
	if err := w.commit(declAOut); err != nil {
		t.Fatal(err)
	}
	w.m.publish(w.pl, nil)
	if w.p.pending[declAOut.kind] == nil {
		t.Fatal("missing held set")
	}
}

func TestOwnerHeldRelease(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(declA1); err != nil {
		t.Fatal(err)
	}
	w.wire.failWd[mP1] = true
	if err := w.commit(advertiseDecl(declA1.routes[1])); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	holdInvalidAdvertisement(t, w)
	if !w.p.withdrawalsPending() {
		t.Fatal("missing withdrawal delay")
	}
	if err := w.commit(localSIDDecl(mSIDsOne)); err != nil {
		t.Fatal(err)
	}
	w.heal()
	w.log.take()
	for range 5 {
		allowRouteRetry(w.p)
		w.p.RetryPending()
	}
	if len(w.wireOf()) != 0 {
		t.Fatalf("stale wire=%v, retry=%v, withdrawals pending=%v, pending=%d calls=%v", w.wireOf(), w.p.edits.scheduled(), w.p.withdrawalsPending(), w.p.PendingDeclarations(), w.log.take())
	}
}

func TestOwnerHeldReplay(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(declA1); err != nil {
		t.Fatal(err)
	}
	holdInvalidAdvertisement(t, w)
	w.setRD(mVRFA, mRDA2)
	if len(w.wireOf()) != 1 {
		t.Fatal(w.wireOf())
	}
	w.p.beginInputReplay()
	w.m.publish(w.pl, nil)
	if w.p.pending[declAOut.kind] != nil || !w.p.edits.scheduled() {
		t.Fatal("expected a full reconcile owed")
	}
	w.setRD(mVRFB, mRDA)
	for range 5 {
		w.p.RetryPending()
	}
	if len(w.wireOf()) != 2 {
		t.Fatalf("wire=%v, declared=%d waiting=%d retry=%v pending=%d calls=%v", w.wireOf(), len(w.p.advertiseDecl), w.p.waiting.Load(), w.p.edits.scheduled(), w.p.PendingDeclarations(), w.log.take())
	}
}

func TestOwnerHeldWinnerLeaves(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	w.setRD(mVRFB, mRDA)
	if err := w.commit(declA2); err != nil {
		t.Fatal(err)
	}
	if w.wireOf()[bKey] != w.addr["s1"].String() || w.p.suppressed.Load() != 1 {
		t.Fatal("wrong initial selection", w.wireOf())
	}
	holdInvalidAdvertisement(t, w)
	if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err != nil {
		t.Fatal(err)
	}
	if len(w.wireOf()) != 0 {
		t.Fatal("still advertising before replay", w.wireOf())
	}
	w.p.beginInputReplay()
	w.p.RetryPending()
	w.m.publish(w.pl, nil)
	for range 5 {
		w.p.RetryPending()
	}
	if w.wireOf()[bKey] != w.addr["s2"].String() {
		t.Fatalf("wire=%v declared=%d suppressed=%d waiting=%d pending=%d retry=%v calls=%v", w.wireOf(), len(w.p.advertiseDecl), w.p.suppressed.Load(), w.p.waiting.Load(), w.p.PendingDeclarations(), w.p.edits.scheduled(), w.log.take())
	}
}

func TestOwnerReleaseOwnBackoff(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(declA1); err != nil {
		t.Fatal(err)
	}
	w.log.take()
	w.wire.failWd[mP1] = true
	if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err == nil {
		t.Fatal("expected release failure")
	}
	for range 3 {
		w.p.RetryPending()
	}
	if calls := w.log.take(); len(calls) != 1 {
		t.Fatalf("withdrawals pending=%v batches=3 calls=%v", w.p.withdrawalsPending(), calls)
	}
	if !w.fix.set.OwnsSID(w.owner(), w.addr["s1"]) {
		t.Fatal("released a SID while withdrawal failed")
	}
	w.heal()
	allowRouteRetry(w.p)
	w.p.RetryPending()
	if w.fix.set.OwnsSID(w.owner(), w.addr["s1"]) || w.p.PendingDeclarations() != 0 {
		t.Fatal("release did not finish after recovery")
	}
}

func TestOwnerHeldWithdrawLog(t *testing.T) {
	w := newModelWorld(t, true)
	core, logs := observer.New(zap.DebugLevel)
	w.p.logger = zap.New(core)
	w.m.logger = w.p.logger
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); err != nil {
		t.Fatal(err)
	}
	b, _ := w.bindings.Get(mVRFB)
	b.MaxPrefixes = 1
	w.bindings.set(mVRFB, b)
	w.p.beginInputReplay()
	d := advertiseDecl(mRoute{mP2, mVRFB, "s2"}, mRoute{mP3, mVRFB, "s2"})
	if err := w.commit(d); err != nil {
		t.Fatal(err)
	}
	w.m.publish(w.pl, nil)
	if w.p.pending[d.kind] == nil {
		t.Fatal("missing held set")
	}
	w.setRD(mVRFB, mRDB)
	w.wire.failWd[mP1] = true
	logs.TakeAll()
	w.log.take()
	for range 3 {
		allowRouteRetry(w.p)
		w.p.RetryPending()
	}
	if !w.p.withdrawalsPending() {
		t.Fatal("missing withdrawal delay")
	}
	warnings := logs.FilterLevelExact(zap.WarnLevel).FilterFieldKey("error").All()
	if len(warnings) != 1 || !strings.Contains(warnings[0].ContextMap()["error"].(string), mP1) || logs.FilterMessage("applied a declaration that was held from before the plugin was live").Len() != 0 {
		t.Fatalf("pending=%v waiting=%v output=%q calls=%v", w.p.PendingDeclarations(), w.p.waiting.Load(), w.p.outputFailure, w.log.take())
	}
}

func TestOwnerTwoBindingEdits(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(declA1); err != nil {
		t.Fatal(err)
	}
	w.p.beginInputReplay()
	if err := w.commit(advertiseDecl(declA1.routes[1], mRoute{mP3, mVRFB, "s2"})); err != nil {
		t.Fatal(err)
	}
	b, _ := w.bindings.Get(mVRFB)
	b.MaxPrefixes = 1
	w.bindings.set(mVRFB, b)
	w.m.ReconcileAdvertised(t.Context(), mVRFB)
	w.m.publish(w.pl, nil)
	if w.p.pending[declAOut.kind] == nil {
		t.Fatal("missing held set")
	}
	w.setRD(mVRFA, mRDA2)
	w.p.RetryPending()
	w.p.beginInputReplay()
	w.setRD(mVRFB, mRDA)
	w.p.RetryPending()
	w.m.publish(w.pl, nil)
	for range 5 {
		w.p.RetryPending()
	}
	if len(w.wireOf()) != 2 {
		t.Fatalf("wire=%v declared=%d waiting=%d pending=%d retry=%v calls=%v", w.wireOf(), len(w.p.advertiseDecl), w.p.waiting.Load(), w.p.PendingDeclarations(), w.p.edits.scheduled(), w.log.take())
	}
}

func TestHeldReplayKeepsTheBGPDelay(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	w.wire.failAdv[mP1] = true
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	w.log.take()
	holdInvalidAdvertisement(t, w)
	w.setRD(mVRFB, mRDA)
	w.p.beginInputReplay()
	w.m.publish(w.pl, nil)
	w.p.RetryPending()
	if calls := w.log.take(); len(calls) != 0 {
		t.Fatalf("retried before the failed route's deadline: %+v", calls)
	}
	w.heal()
	allowRouteRetry(w.p)
	w.p.RetryPending()
	if got := w.wireOf()[wireKey(mRDA, mP1)]; got != w.addr["s1"].String() {
		t.Fatalf("after recovery: %v", w.wireOf())
	}
}

// A refused ADVERTISE lets the earlier composition state its routes.
// A delay applying that composition must not revoke this permission.
// A later binding edit still cannot originate a replacement path.
func TestEarlierCompositionFinishesDuringAHold(t *testing.T) {
	for _, fail := range []string{"withdraw", "advertise"} {
		t.Run(fail, func(t *testing.T) {
			w := newModelWorld(t, true)
			w.p.routeWake = make(chan struct{}, 1)
			if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"})); err != nil {
				t.Fatal(err)
			}
			w.wire.failWd[mP1] = fail == "withdraw"
			w.wire.failAdv[mP2] = fail == "advertise"
			w.p.beginInputReplay()
			for _, d := range []mDecl{compositionDecl([]string{mP2}, mRoute{mP2, mVRFA, "s2"}), declAOut} {
				if err := w.commit(d); err != nil {
					t.Fatal(err)
				}
			}
			w.m.publish(w.pl, nil)
			if w.p.pending[declAOut.kind] == nil || w.wireOf()[wireKey(mRDA, mP2)] != "" {
				t.Fatalf("expected a held statement and a waiting route: %v", w.wireOf())
			}
			w.heal()
			w.setRD(mVRFB, mRDA)
			allowRouteRetry(w.p)
			w.p.RetryPending()
			if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP2)] != w.addr["s2"].String() {
				t.Fatalf("after recovery: %v, calls %+v", got, w.log.take())
			}
			w.setRD(mVRFA, mRDA2)
			allowRouteRetry(w.p)
			w.p.RetryPending()
			if len(w.wireOf()) != 0 {
				t.Fatalf("advertised changed binding during a hold: %v", w.wireOf())
			}
			w.p.beginInputReplay()
			w.m.publish(w.pl, nil)
			w.p.RetryPending()
			if got := w.wireOf()[wireKey(mRDA2, mP2)]; got != w.addr["s2"].String() {
				t.Fatalf("after replay: %v", w.wireOf())
			}
		})
	}
}

func TestOwnerPartialReleaseChurn(t *testing.T) {
	for _, end := range []string{"retry", "replay", "replace", "refuse replacement"} {
		t.Run(end, func(t *testing.T) {
			w := newModelWorld(t, true)
			w.p.routeWake = make(chan struct{}, 1)
			if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"}, mRoute{mP2, mVRFA, "s1"})); err != nil {
				t.Fatal(err)
			}
			w.wire.failWd[mP1] = true
			if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err == nil {
				t.Fatal("missing withdrawal failure")
			}
			if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP1)] == "" {
				t.Fatalf("after partial withdrawal: %v", got)
			}
			w.log.take()
			for range 5 {
				w.p.RetryPending()
			}
			w.setRD(mVRFB, mRDB)
			if calls := w.log.take(); len(calls) != 0 {
				t.Fatalf("retried during backoff: %+v", calls)
			}
			w.heal()
			switch end {
			case "replay":
				w.p.beginInputReplay()
				w.m.publish(w.pl, nil)
			case "replace":
				if err := w.commit(localSIDDecl(mSIDsBoth)); err != nil {
					t.Fatal(err)
				}
			case "refuse replacement":
				if err := w.commit(localSIDDecl([]LocalSID{mSIDsBoth[0], mSIDsBoth[0]})); err == nil {
					t.Fatal("accepted duplicate SID")
				}
			case "retry":
				allowRouteRetry(w.p)
				w.p.RetryPending()
				if len(w.wireOf()) != 0 || w.fix.set.OwnsSID(w.owner(), w.addr["s1"]) {
					t.Fatalf("release incomplete: %v", w.wireOf())
				}
				return
			}
			w.p.RetryPending()
			if got := w.wireOf(); len(got) != 2 || got[wireKey(mRDA, mP2)] != w.addr["s1"].String() {
				t.Fatalf("cancellation did not restore the route: %v", got)
			}
		})
	}
}

func TestOwnerHeldReleaseDefersNewAddressesOnlyOnDepartingSIDs(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	a := mRoute{mP1, mVRFA, "s1"}
	if err := w.commit(advertiseDecl(a)); err != nil {
		t.Fatal(err)
	}
	w.wire.failWd[mP1] = true
	if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err == nil {
		t.Fatal("missing withdrawal failure")
	}
	w.log.take()
	if err := w.commit(advertiseDecl(a, mRoute{mP2, mVRFA, "s1"}, mRoute{mP3, mVRFA, "s2"})); !acceptedWaiting(err) {
		t.Fatalf("expected a waiting route: %v", err)
	}
	if calls := w.log.take(); len(calls) != 1 || calls[0].op != "advertise" || calls[0].sid != w.addr["s2"].String() {
		t.Fatalf("held release: %+v", calls)
	}
}

func TestReplacingReleaseAfterFailedSIDDelete(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); err != nil {
		t.Fatal(err)
	}
	w.fix.maps.delFailOn = w.addr["s1"].String() + "/128"
	if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err == nil || len(w.wireOf()) != 0 {
		t.Fatalf("expected the SID delete to fail after withdrawal: %v, wire=%v", err, w.wireOf())
	}
	w.setRD(mVRFB, mRDB)
	if len(w.wireOf()) != 0 {
		t.Fatal("advertised while the SID was leaving")
	}
	w.fix.maps.delFailOn = ""
	if err := w.commit(localSIDDecl(mSIDsBoth)); err != nil {
		t.Fatal(err)
	}
	w.p.RetryPending()
	if got := w.wireOf(); got[wireKey(mRDA, mP1)] != w.addr["s1"].String() {
		t.Fatalf("replacing release lost the accepted route: wire=%v declared=%v", got, w.p.advertiseDecl)
	}
}

// A replay that omits the composition gives it no new opportunity to
// advertise a missing path while a newer ADVERTISE is held.
func TestUnrepeatedCompositionWaitsForTheHoldToEnd(t *testing.T) {
	w := newModelWorld(t, true)
	w.wire.failAdv[mP1] = true
	if err := w.commit(declC1); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	holdInvalidAdvertisement(t, w)
	w.heal()
	allowRouteRetry(w.p)
	w.p.RetryPending()
	if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP3)] == "" {
		t.Fatalf("during hold: %v", got)
	}
	w.p.beginInputReplay()
	w.m.publish(w.pl, nil)
	w.p.RetryPending()
	if got := w.wireOf(); len(got) != 2 {
		t.Fatalf("after cancellation: %v", got)
	}
}

func TestOwnerReleaseCancelledDuringBindingEdit(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"}, mRoute{mP2, mVRFA, "s1"}, mRoute{mP3, mVRFB, "s2"})); err != nil {
		t.Fatal(err)
	}
	w.wire.failWd[mP1] = true
	if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err == nil {
		t.Fatal("missing withdrawal failure")
	}
	w.heal()
	if got := w.wireOf(); len(got) != 2 || got[wireKey(mRDA, mP2)] != "" {
		t.Fatalf("expected only the second path to be withdrawn: %v", got)
	}
	// The RD edit has already deferred P2 when the duplicate SID set
	// cancels the release. Its refusal does not run another route pass.
	duplicate := localSIDDecl([]LocalSID{mSIDsBoth[0], mSIDsBoth[0]})
	w.commitDuringEdit(duplicate, mVRFB, mRDA2)
	w.p.RetryPending()
	if got := w.wireOf(); len(got) != 3 || got[wireKey(mRDA, mP2)] != w.addr["s1"].String() {
		t.Fatalf("lost the retry after cancellation: %v", got)
	}
}
