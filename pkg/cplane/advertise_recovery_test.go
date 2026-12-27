package cplane

import (
	"net/netip"
	"testing"
	"time"
)

func TestFailedWithdrawalDelaysForwardingAndRetries(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"})); err != nil {
		t.Fatal(err)
	}
	prev := netip.AddrFrom16(w.fwd.v4[mP1].Segments[0])
	w.log.take()
	w.wire.failWd[mP1] = true
	c := desiredComposition(2)
	c.MupUplinks, c.EvpnForwards = nil, nil
	c.ForwardingHeadends[0].Entry.TriggerPrefix = mP1
	c.ForwardingHeadends[0].Entry.Segments = []string{"fd00:b::1"}
	if err := putComposition(w.p, c); !acceptedWaiting(err) {
		t.Fatalf("want blocked withdrawal, got %v", err)
	}
	if got := netip.AddrFrom16(w.fwd.v4[mP1].Segments[0]); got != prev {
		t.Errorf("still advertising %v but %s changed from %s to %s, calls=%+v", w.wireOf(), mP1, prev, got, w.log.take())
	}
	if calls := w.log.take(); len(calls) != 1 || calls[0].op != "withdraw" || !calls[0].fail {
		t.Fatalf("first attempt: %+v", calls)
	}
	var next time.Time
	for _, f := range w.p.delays {
		next = f.next
	}
	if next.IsZero() {
		t.Fatal("no retry scheduled")
	}
	for range 3 {
		w.p.RetryPending()
	}
	if calls := w.log.take(); time.Now().Before(next) && len(calls) > 0 {
		t.Errorf("retried before deadline: %+v", calls)
	}
	w.heal()
	allowRouteRetry(w.p)
	w.p.RetryPending()
	if got := netip.AddrFrom16(w.fwd.v4[mP1].Segments[0]); got.String() != "fd00:b::1" || len(w.wireOf()) != 0 || w.p.PendingDeclarations() != 0 {
		t.Fatalf("after recovery: target %s, wire %v, pending %d", got, w.wireOf(), w.p.PendingDeclarations())
	}
}

func TestSIDReleaseCompletesARouteMove(t *testing.T) {
	w := newModelWorld(t, true)
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); err != nil {
		t.Fatal(err)
	}
	w.wire.failWd[mP1] = true
	w.setRD(mVRFA, mRDB)
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s2"})); !acceptedWaiting(err) {
		t.Fatalf("expected accepted with waits, got %v", err)
	}
	w.heal()
	if err := w.commit(localSIDDecl([]LocalSID{{Name: "s2", Locator: "main", Slot: 34}})); err != nil {
		t.Fatal(err)
	}
	if w.p.waiting.Load() != 0 || w.p.edits.scheduled() {
		t.Fatal("SID release left the move pending")
	}
	if w.wireOf()[wireKey(mRDB, mP1)] != w.addr["s2"].String() {
		t.Fatalf("wire %v want %s via %s, waiting=%d retry=%v failed=%v calls=%+v", w.wireOf(), wireKey(mRDB, mP1), w.addr["s2"], w.p.waiting.Load(), w.p.edits.scheduled(), w.p.delays, w.log.take())
	}
}

func TestRefusedStagedSIDSetKeepsTheLiveRoute(t *testing.T) {
	w := newModelWorld(t, true)
	a := advertiseDecl(mRoute{mP1, mVRFA, "s1"})
	if err := w.commit(a); err != nil {
		t.Fatal(err)
	}
	w.log.take()
	w.p.beginInputReplay()
	if err := w.commit(a); err != nil {
		t.Fatal(err)
	}
	invalid := localSIDDecl([]LocalSID{mSIDsBoth[1], mSIDsBoth[1]})
	if err := w.commit(invalid); err != nil {
		t.Fatal(err)
	}
	w.m.publish(w.pl, nil)
	if calls := w.log.take(); len(calls) != 0 {
		t.Fatalf("refusal changed a live route: %+v", calls)
	}
	if w.p.pending[invalid.kind] == nil {
		t.Fatal("invalid set was not held")
	}
	if err := w.commit(localSIDDecl(mSIDsBoth)); err != nil {
		t.Fatal(err)
	}
	w.p.RetryPending()
	if w.wireOf()[wireKey(mRDA, mP1)] != w.addr["s1"].String() {
		t.Fatalf("wire %v, still owns s1=%v, declared=%d calls=%+v", w.wireOf(), w.p.localSIDs.OwnsSID(w.owner(), w.addr["s1"]), len(w.p.advertiseDecl), w.log.take())
	}
}

func TestSIDReleaseDoesNotRestoreAnOldCompositionPath(t *testing.T) {
	w := newModelWorld(t, true)
	if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"}, mRoute{mP2, mVRFA, "s2"})); err != nil {
		t.Fatal(err)
	}
	w.wire.failWd[mP2] = true
	if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s2"})); !acceptedWaiting(err) {
		t.Fatalf("expected blocked composition: %v", err)
	}
	w.log.take()
	if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err != nil {
		t.Fatal(err)
	}
	if got := w.wireOf()[wireKey(mRDA, mP1)]; got != "" {
		t.Fatalf("route via %s went out before forwarding: %+v", got, w.log.take())
	}
	w.heal()
	w.p.RetryPending()
	if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP1)] != w.addr["s2"].String() {
		t.Fatalf("after recovery: %v", got)
	}
}

func TestBlockedMoveReplacesTheDestinationRetry(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	w.wire.operator[wireKey(mRDB, mP1)] = true
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"}, mRoute{mP1, mVRFB, "s2"})); !acceptedWaiting(err) {
		t.Fatalf("expected destination refusal: %v", err)
	}
	allowRouteRetry(w.p)
	w.wire.failWd[mP1] = true
	w.setRD(mVRFA, mRDB)
	w.log.take()
	if len(w.p.delays) != 1 || !w.p.withdrawalsPending() {
		t.Fatalf("only the source withdrawal should be pending: %+v", w.p.delays)
	}
	w.p.RetryPending()
	if calls := w.log.take(); len(calls) > 0 {
		t.Fatalf("destination retry bypassed the withdrawal delay: %+v", calls)
	}
	delete(w.wire.operator, wireKey(mRDB, mP1))
	w.heal()
	allowRouteRetry(w.p)
	w.p.RetryPending()
	if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDB, mP1)] != w.addr["s1"].String() {
		t.Fatalf("after recovery: %v", got)
	}
}

func TestHeldSetsRespectWithdrawalDelay(t *testing.T) {
	for _, held := range []string{"local SID", "advertise"} {
		t.Run(held, func(t *testing.T) {
			w := newModelWorld(t, true)
			w.p.routeWake = make(chan struct{}, 1)
			if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"})); err != nil {
				t.Fatal(err)
			}
			w.wire.failWd[mP1] = true
			c := compositionDecl([]string{mP2})
			if held == "advertise" {
				w.p.beginInputReplay()
				if err := w.commit(c); err != nil {
					t.Fatal(err)
				}
				if err := w.commit(declAOut); err != nil {
					t.Fatal(err)
				}
				w.m.publish(w.pl, nil)
			} else {
				if err := w.commit(c); !acceptedWaiting(err) {
					t.Fatalf("expected blocked composition: %v", err)
				}
				if err := w.commit(localSIDDecl(mSIDsBoth[1:])); err == nil {
					t.Fatal("expected held SID release")
				}
			}
			if !w.p.withdrawalsPending() || len(w.p.pending) == 0 {
				t.Fatalf("expected held set and withdrawal: %+v, %+v", w.p.pending, w.log.take())
			}
			w.log.take()
			w.p.RetryPending()
			if calls := w.log.take(); len(calls) != 0 {
				t.Fatalf("retried too soon: %+v", calls)
			}
			allowRouteRetry(w.p)
			w.p.RetryPending()
			w.p.RetryPending()
			if calls := w.log.take(); len(calls) != 1 || calls[0].op != "withdraw" || !calls[0].fail {
				t.Fatalf("want one attempt at the next deadline: %+v", calls)
			}
			w.heal()
			allowRouteRetry(w.p)
			w.p.RetryPending()
			w.p.RetryPending()
			if len(w.wireOf()) != 0 || w.p.forwardPending.Load() || (held == "local SID" && len(w.p.pending) > 0) {
				t.Fatalf("after recovery: %v, %+v", w.wireOf(), w.log.take())
			}
		})
	}
}

func (p *PluginOps) withdrawalsPending() bool {
	for _, d := range p.delays {
		if d.withdraw {
			return true
		}
	}
	return false
}

func TestEarlierCompositionWaitsForAFailedIndependentMove(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"})); err != nil {
		t.Fatal(err)
	}
	w.p.beginInputReplay()
	for _, d := range []mDecl{compositionDecl([]string{mP2}), advertiseDecl(mRoute{mP1, mVRFA, "s2"})} {
		if err := w.commit(d); err != nil {
			t.Fatal(err)
		}
	}
	w.wire.failAdv[mP1], w.wire.failWd[mP1] = true, true
	w.m.publish(w.pl, nil)
	key := wireKey(mRDA, mP1)
	if w.wireOf()[key] != w.addr["s1"].String() || w.fwd.v4[mP1] == nil || w.fwd.v4[mP2] != nil {
		t.Fatalf("lost forwarding behind failed move: wire=%v, forwarding=%v, calls=%v", w.wireOf(), w.forwarding(), w.log.take())
	}
	w.heal()
	allowRouteRetry(w.p)
	w.p.RetryPending()
	if w.wireOf()[key] != w.addr["s2"].String() || w.fwd.v4[mP2] == nil || w.fwd.v4[mP1] != nil {
		t.Fatalf("move incomplete: wire=%v forwarding=%v", w.wireOf(), w.forwarding())
	}
}

func TestSupersedingPendingServiceReplacement(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.routeWake = make(chan struct{}, 1)
	apply := func(rev uint64, sid, target string) error {
		c := desiredComposition(rev)
		c.ForwardingHeadends, c.MupUplinks = nil, nil
		c.EvpnForwards[0].SrcAddr = target
		c.BgpAdvertisements = append(c.BgpAdvertisements, w.rawRoute(mRoute{mP1, mVRFA, sid}))
		return putComposition(w.p, c)
	}
	if err := apply(1, "s1", "fd00:c::1"); err != nil {
		t.Fatal(err)
	}
	w.wire.failWd[mP1] = true
	if err := apply(2, "s2", "fd00:c::3"); !acceptedWaiting(err) {
		t.Fatalf("expected a blocked withdrawal: %v", err)
	}
	w.wire.failWd[mP1] = false
	w.wire.failAdv[mP1] = true
	if err := apply(3, "s2", "fd00:c::3"); !acceptedWaiting(err) {
		t.Fatalf("expected a blocked update: %v", err)
	}
	if got := w.wireOf(); len(got) != 0 {
		t.Fatalf("old route survived a service overwrite: %v", got)
	}
	w.heal()
	allowRouteRetry(w.p)
	w.p.RetryPending()
	if got := w.wireOf(); got[wireKey(mRDA, mP1)] != w.addr["s2"].String() {
		t.Fatalf("recovery: %v", got)
	}
}
