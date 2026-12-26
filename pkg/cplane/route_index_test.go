package cplane

import (
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type bindingReads struct {
	VRFBindingSource
	reads map[string]int
}

func (b bindingReads) Get(name string) (vrfbgp.Binding, bool) {
	b.reads[name]++
	return b.VRFBindingSource.Get(name)
}

func TestBindingEditResolvesOnlyThatVRF(t *testing.T) {
	p, set, bindings := twoVRFOps(t)
	reads := bindingReads{bindings, map[string]int{}}
	p.guard.bindings = reads
	if err := declareAdvertise(t, p, declaredVPNRoute("10.7.0.0/24"), routeInB("10.8.0.0/24")); err != nil {
		t.Fatal(err)
	}
	clear(reads.reads)
	bindings.remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context(), testVRF); err != nil {
		t.Fatal(err)
	}
	if reads.reads["vpn-b"] != 0 || set.LiveCount(ownerA) != 1 {
		t.Fatalf("reads %v, live %v", reads.reads, set.LiveRoutes(ownerA))
	}
}

func TestLeaseReleaseWakesOnlyTheWaitingRoute(t *testing.T) {
	p, set, bindings := twoVRFOps(t)
	reads := bindingReads{bindings, map[string]int{}}
	p.guard.bindings = reads
	p.routeWake = make(chan struct{}, 1)
	r := AdvertisedRoute{Family: bgp.FamilyVPNv4, RD: testRD, VRF: testVRF, Prefix: "10.7.0.0/24"}
	if err := set.leases.Acquire(LeaseAdvertise, r.key(), ownerB); err != nil {
		t.Fatal(err)
	}
	if err := declareAdvertise(t, p, declaredVPNRoute(r.Prefix), routeInB("10.8.0.0/24")); !acceptedWaiting(err) {
		t.Fatalf("commit: %v", err)
	}
	clear(reads.reads)
	set.leases.ReleaseOwner(ownerB)
	select {
	case <-p.routeWake:
	default:
		t.Fatal("no lease notification")
	}
	p.RetryPending()
	if reads.reads["vpn-b"] != 0 || set.LiveCount(ownerA) != 2 || p.PendingDeclarations() != 0 {
		t.Fatalf("reads %v, live %v, pending %d", reads.reads, set.LiveRoutes(ownerA), p.PendingDeclarations())
	}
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
