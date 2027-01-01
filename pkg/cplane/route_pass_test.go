package cplane

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestBindingEditKeepsTheOtherVRF(t *testing.T) {
	p, set, bindings := twoVRFOps(t)

	if err := declareAdvertise(t, p, declaredVPNRoute("10.7.0.0/24"), routeInB("10.8.0.0/24")); err != nil {
		t.Fatal(err)
	}

	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context(), testVRF); err != nil {
		t.Fatal(err)
	}
	if set.LiveCount(ownerA) != 1 {
		t.Fatalf("live %v", set.LiveRoutes(ownerA))
	}
}

func TestLeaseReleaseWakesTheOwner(t *testing.T) {
	p, set, _ := twoVRFOps(t)
	p.routeWake = make(chan struct{}, 1)
	r := AdvertisedRoute{Family: bgp.FamilyVPNv4, RD: testRD, VRF: testVRF, Prefix: "10.7.0.0/24"}
	if err := set.leases.Acquire(LeaseAdvertise, r.key(), ownerB); err != nil {
		t.Fatal(err)
	}
	if err := declareAdvertise(t, p, declaredVPNRoute(r.Prefix), routeInB("10.8.0.0/24")); !acceptedWaiting(err) {
		t.Fatalf("commit: %v", err)
	}

	set.leases.ReleaseOwner(ownerB)
	select {
	case <-p.routeWake:
	default:
		t.Fatal("no lease notification")
	}
	p.RetryPending()
	if set.LiveCount(ownerA) != 2 || p.PendingDeclarations() != 0 {
		t.Fatalf("live %v, pending %d", set.LiveRoutes(ownerA), p.PendingDeclarations())
	}
}

func TestWorkerPacesLeaseWakes(t *testing.T) {
	t.Run("ten times the retry", func(t *testing.T) {
		testWorkerPacesLeaseWakes(t, 10*time.Millisecond, 10, 110*time.Millisecond)
	})
	t.Run("at most a second", func(t *testing.T) {
		testWorkerPacesLeaseWakes(t, 200*time.Millisecond, 5, 1200*time.Millisecond)
	})
}

func testWorkerPacesLeaseWakes(t *testing.T, cost time.Duration, releases int, second time.Duration) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		p, set, _ := twoVRFOps(t)
		start := time.Now()
		var runs []time.Duration
		idleHeadendWorker(t, p, func() {
			runs = append(runs, time.Since(start))
			p.RetryPending()
			time.Sleep(cost)
		})
		r := AdvertisedRoute{Family: bgp.FamilyVPNv4, RD: testRD, VRF: testVRF, Prefix: "10.7.0.0/24"}
		if err := set.leases.Acquire(LeaseAdvertise, r.key(), ownerB); err != nil {
			t.Fatal(err)
		}
		if err := declareAdvertise(t, p, declaredVPNRoute(r.Prefix)); !acceptedWaiting(err) {
			t.Fatalf("commit: %v", err)
		}

		for range releases {
			if err := p.leases.Acquire(LeaseHeadendV4, r.Prefix, ownerB); err != nil {
				t.Fatal(err)
			}
			p.leases.WatchRelease(LeaseHeadendV4, r.Prefix, p.owner, &p.rowReleases, p.routeWake)
			p.leases.Release(LeaseHeadendV4, r.Prefix, ownerB)
			time.Sleep(cost)
		}
		synctest.Wait()
		if len(p.routeWake) != 1 {
			t.Fatal("no row wake queued during the pause")
		}
		// The advertisement lease is released with a row wake already queued.
		set.leases.ReleaseOwner(ownerB)
		time.Sleep(second + cost - time.Since(start))
		synctest.Wait()
		if !slices.Equal(runs, []time.Duration{0, second}) || set.LiveCount(ownerA) != 1 {
			t.Fatalf("retry times %v, live %d, want [0s %v] and 1", runs, set.LiveCount(ownerA), second)
		}
	})
}

func TestRebindingAnUnwithdrawnKeyEndsTheRetry(t *testing.T) {
	p, set, b := advertiseOps(t, NewLeases())
	r := declaredVPNRoute("10.7.0.0/24")
	if err := declareAdvertise(t, p, r); err != nil {
		t.Fatal(err)
	}
	saved, _ := b.Get(testVRF)
	set.adv.(*fakeAdvertiser).failWithdraw = r.Prefix
	b.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context(), testVRF); err == nil {
		t.Fatal("withdraw should fail")
	}
	b.set(testVRF, saved)
	if _, err := p.ReconcileAdvertised(t.Context(), testVRF); err != nil {
		t.Fatal(err)
	}
	if got := p.PendingDeclarations(); got != 0 {
		t.Fatalf("still pending: %d", got)
	}
}

func TestSIDDrainDropsWaitingRoutesAndFillsTheCap(t *testing.T) {
	for _, blocked := range []bool{true, false} {
		w := newModelWorld(t, false)
		w.wire.failAdv[mP1] = blocked
		err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s2"}, mRoute{mP2, mVRFA, "s1"}))
		if blocked != acceptedWaiting(err) || (!blocked && err != nil) {
			t.Fatalf("commit: %v", err)
		}
		if err := w.commit(localSIDDecl(mSIDsMoved)); err != nil {
			t.Fatal(err)
		}
		if !blocked {
			b, _ := w.bindings.Get(mVRFA)
			b.MaxPrefixes = 1
			w.bindings.set(mVRFA, b)
			if _, err := w.p.ReconcileAdvertised(t.Context(), mVRFA); err != nil {
				t.Fatal(err)
			}
		}
		w.fix.clock = w.fix.clock.Add(drainDeadline + time.Second)
		if err := w.p.DrainLocalSIDs(t.Context(), w.fix.clock); err != nil {
			t.Fatal(err)
		}
		w.heal()
		w.p.RetryPending()
		if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP2)] == "" {
			t.Fatalf("blocked %v: after the drain, got %v", blocked, got)
		}
	}
}

func TestFailedWithdrawalWaitsBeforeAnotherVRFTakesTheKey(t *testing.T) {
	p, set, bindings := twoVRFOps(t)
	prefix := "10.7.0.0/24"
	if err := declareAdvertise(t, p, declaredVPNRoute(prefix)); err != nil {
		t.Fatal(err)
	}
	a, _ := bindings.Get(testVRF)
	a.RD = "65000:9"
	bindings.set(testVRF, a)
	b, _ := bindings.Get("vpn-b")
	b.RD = testRD
	bindings.set("vpn-b", b)
	adv := set.adv.(*fakeAdvertiser)
	adv.failWithdraw = prefix
	if err := declareAdvertise(t, p, declaredVPNRoute(prefix), routeInB(prefix)); !acceptedWaiting(err) {
		t.Fatalf("commit: %v", err)
	}
	if live := set.LiveRoutes(ownerA); len(live) != 1 || live[0].VRF != testVRF {
		t.Fatalf("lost the failed withdrawal: %v", live)
	}
	adv.failWithdraw = ""
	p.RetryPending()
	if live := set.LiveRoutes(ownerA); len(live) != 2 {
		t.Fatalf("after retry: %v", live)
	}
}

func TestRepeatingLocalSIDsPreservesTheBGPRetryDelay(t *testing.T) {
	w := newModelWorld(t, false)
	w.wire.failAdv[mP1] = true
	if err := w.commit(declA1); !acceptedWaiting(err) {
		t.Fatalf("commit: %v", err)
	}
	w.heal()
	if err := w.commit(localSIDDecl(mSIDsBoth)); err != nil {
		t.Fatal(err)
	}
	if got := w.wireOf(); len(got) != 1 {
		t.Fatalf("repeating unchanged SIDs retried the failed route: %v", got)
	}
}

func TestShadowedAndCappedRoutesDoNotWait(t *testing.T) {
	p, set, b := twoVRFOps(t)
	a, _ := b.Get(testVRF)
	other, _ := b.Get("vpn-b")
	original := other.RD
	other.RD = a.RD
	b.set("vpn-b", other)
	first, second := "10.7.0.0/24", "10.8.0.0/24"
	for range 2 {
		if err := declareAdvertise(t, p, declaredVPNRoute(first), declaredVPNRoute(second), routeInB(first)); err != nil {
			t.Errorf("shared key: %v", err)
		}
	}
	check := func(live int) {
		t.Helper()
		if n := p.PendingDeclarations(); n != 0 || set.LiveCount(ownerA) != live || int(p.suppressed.Load()) != 3-live {
			t.Errorf("live %d, pending %d", set.LiveCount(ownerA), n)
		}
	}
	check(2)
	edit := func(vrf string) {
		t.Helper()
		if _, err := p.ReconcileAdvertised(t.Context(), vrf); err != nil {
			t.Fatal(err)
		}
	}
	a.MaxPrefixes = 1
	b.set(testVRF, a)
	edit(testVRF)
	check(1)
	other.RD = original
	b.set("vpn-b", other)
	edit("vpn-b")
	check(2)
	a.MaxPrefixes = 0
	b.set(testVRF, a)
	edit(testVRF)
	check(3)
}

func TestOwnerInPlaceUpdates(t *testing.T) {
	t.Run("unrelated shared key", func(t *testing.T) {
		w := newModelWorld(t, true)
		w.setRD(mVRFB, mRDA)
		if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); err != nil {
			t.Fatal(err)
		}
		w.log.take()
		if err := w.commit(advertiseDecl(mRoute{mP1, mVRFB, "s2"}, mRoute{mP2, mVRFA, "s1"}, mRoute{mP2, mVRFB, "s1"})); err != nil {
			t.Fatal(err)
		}
		if calls := w.log.take(); len(calls) != 2 || calls[0].op != "advertise" || calls[0].sid != w.addr["s2"].String() || w.p.suppressed.Load() != 1 {
			t.Fatalf("expected an in-place move and one shared key: %+v", calls)
		}
	})

	t.Run("the live route exceeds its cap", func(t *testing.T) {
		w := newModelWorld(t, true)
		w.setRD(mVRFB, mRDA)
		if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"}, mRoute{mP2, mVRFA, "s1"}, mRoute{mP2, mVRFB, "s2"})); err != nil {
			t.Fatal(err)
		}
		w.wire.failAdv[mP2] = true
		b, _ := w.bindings.Get(mVRFA)
		b.MaxPrefixes = 1
		w.bindings.set(mVRFA, b)
		w.m.ReconcileAdvertised(t.Context(), mVRFA)
		if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP1)] == "" {
			t.Fatalf("kept a capped route across a failed update: %v", got)
		}
	})

	t.Run("independent route target edit", func(t *testing.T) {
		w := newModelWorld(t, true)
		if err := w.commit(compositionDecl([]string{mP1})); err != nil {
			t.Fatal(err)
		}
		w.fwd.failOn = mP2
		if err := w.commit(compositionDecl([]string{mP2})); !acceptedWaiting(err) {
			t.Fatal(err)
		}
		if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); err != nil {
			t.Fatal(err)
		}
		w.log.take()
		w.bindings.set(mVRFA, vrfbgp.Binding{VRFName: mVRFA, RD: mRDA, ExportRTs: []string{mRDA, "65000:777"}}.Normalize())
		w.m.ReconcileAdvertised(t.Context(), mVRFA)
		var updates int
		for _, call := range w.log.take() {
			if call.op == "withdraw" {
				t.Fatalf("withdrew independent route: %+v", call)
			}
			if call.op == "advertise" {
				updates++
			}
		}
		if updates != 1 {
			t.Fatalf("got %d updates", updates)
		}
	})
}
