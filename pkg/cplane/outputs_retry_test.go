package cplane

import (
	"context"
	"errors"
	"maps"
	"math/rand/v2"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestInheritedForwardingExpiresEvenAfterSuccessfulRetry(t *testing.T) {
	for _, finish := range []bool{false, true} {
		p, f := ownerHandoff(t, true)
		if finish {
			p.RetryPending()
		}
		p.restoredHoldOverride = time.Nanosecond
		p.expireKept()
		p.RetryPending()
		if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
			t.Fatal(err)
		}
		if p.forward != nil || len(f.v4)+len(f.uplinks)+len(f.peers)+len(f.fdb)+p.PendingDeclarations() != 0 {
			t.Fatalf("finished %t: expired work came back: %v, %v", finish, f.v4, f.uplinks)
		}
	}
}

func timedRouteSuccessor(t *testing.T, p *PluginOps) *PluginOps {
	t.Helper()
	next := successorOps(t, p, p.guard)
	policy, err := parseInputPolicy(compositionPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	next.policy = policy
	next.strictInputs = true
	next.groups.sources = newSourceTracker(policy, next.logger)
	p.retire()
	if _, err = next.keepOutputs(t.Context(), p, time.Now()); err != nil {
		t.Fatal(err)
	}
	next.beginInputReplay()
	publishComposition(t, next)
	next.localSIDs.ConfirmDeclared(ownerA, []LocalSID{{Name: "s", Locator: "main", Slot: 33}}, unlimited)
	return next
}

func TestInheritedRefusalKeepsItsDeadline(t *testing.T) {
	for _, expireFirst := range []bool{false, true} {
		p, set, _ := advertiseOps(t, NewLeases())
		first, second := declaredVPNRoute("10.0.1.0/24"), declaredVPNRoute("10.0.2.0/24")
		if err := declareAdvertise(t, p, first); err != nil {
			t.Fatal(err)
		}
		p.published = false
		p.quotas.MaxAdvertisedRoutes = 1
		if err := declareAdvertise(t, p, first, second); err != nil {
			t.Fatal(err)
		}
		if err := p.Publish(); err == nil {
			t.Fatal("expected quota refusal")
		}
		next := timedRouteSuccessor(t, p)
		next.quotas.MaxAdvertisedRoutes = 1
		next.RetryPending()
		next = timedRouteSuccessor(t, next)
		if !expireFirst {
			next.RetryPending()
			if set.LiveCount(ownerA) != 2 {
				t.Fatal("lost the newer held set across registrations")
			}
		}
		next.restoredHoldOverride = time.Nanosecond
		next.expireKept()
		next.RetryPending()
		if set.LiveCount(ownerA) != 0 || next.PendingDeclarations() != 0 {
			t.Fatal("inherited routes survived their deadline")
		}
	}
}

// Track actual BGP calls independently of the owner's live record.
type registrationWire struct {
	fakeAdvertiser
	live    map[string]bool
	refused string
}

func (w *registrationWire) Advertise(_ context.Context, r bgp.VPNRoute) error {
	if w.refused == r.Prefix {
		return errors.New("another producer originates this prefix")
	}
	w.live[r.Prefix] = true
	return nil
}
func (w *registrationWire) Withdraw(_ context.Context, k bgp.RouteKey) error {
	delete(w.live, k.Prefix)
	return nil
}

func TestRegistrationRouteModel(t *testing.T) {
	const leased = "10.0.1.0/24"
	const busy = "10.0.2.0/24"
	prefixes := []string{leased, busy, "10.0.3.0/24", "10.0.4.0/24"}
	for seed := range 12 {
		rng := rand.New(rand.NewPCG(17, uint64(seed)))
		leases := NewLeases()
		p, set, _ := advertiseOps(t, leases)
		wire := &registrationWire{live: map[string]bool{}, refused: busy}
		set.adv = wire
		if err := leases.Acquire(LeaseAdvertise, vpnRoute(leased, "").key(), ownerB); err != nil {
			t.Fatal(err)
		}
		held, inherited := true, false
		mask := 0
		for step := range 80 {
			event := rng.IntN(7)
			switch event {
			case 0, 1:
				p = timedRouteSuccessor(t, p)
				inherited = true
			case 2:
				if inherited {
					mask = 0
				}
				p.restoredHoldOverride = time.Nanosecond
				p.expireKept()
				p.restoredHoldOverride = 0
			case 3:
				held = false
				leases.ReleaseOwner(ownerB)
			case 4:
				wire.refused = ""
			default:
				mask = rng.IntN(16)
				inherited = false
				var routes []*v1.PluginAdvertisedRoute
				for i, k := range prefixes {
					if mask&(1<<i) != 0 {
						routes = append(routes, declaredVPNRoute(k))
					}
				}
				if err := declareAdvertise(t, p, routes...); err != nil && !acceptedWaiting(err) {
					t.Fatal(err)
				}
			}
			p.RetryPending()
			want := map[string]bool{}
			for i, k := range prefixes {
				if mask&(1<<i) != 0 && !(held && k == leased) && wire.refused != k {
					want[k] = true
				}
			}
			if !maps.Equal(wire.live, want) {
				t.Fatalf("seed %d step %d event %d: wire %v, want %v", seed, step, event, wire.live, want)
			}
		}
	}
}

func TestSecondTakeoverDoesNotExtendInheritedWrites(t *testing.T) {
	p, f := ownerHandoff(t, true)
	p.RetryPending()
	p.forward.txn.inherited = time.Now().Add(-time.Hour)
	p.retire()
	next := compositionOpsWithRoutes(t, f, p.advertise)
	next.groups.sources = newSourceTracker(next.policy, next.logger)
	next.services, next.headend = p.services, p.headend
	if _, err := next.keepOutputs(t.Context(), p, time.Now()); err != nil {
		t.Fatal(err)
	}
	publishComposition(t, next)
	next.expireKept()
	next.RetryPending()
	if len(f.v4)+len(f.uplinks)+len(f.peers)+len(f.fdb) != 0 {
		t.Fatalf("second takeover extended the deadline: %v %v", f.v4, f.uplinks)
	}
}

func TestInheritedSetStillOwesOmittedWithdrawal(t *testing.T) {
	p, set, _ := advertiseOps(t, NewLeases())
	const old = "10.0.0.0/24"
	if err := declareAdvertise(t, p, declaredVPNRoute(old)); err != nil {
		t.Fatal(err)
	}
	p.published = false
	p.quotas.MaxAdvertisedRoutes = 1
	if err := declareAdvertise(t, p, declaredVPNRoute("10.0.1.0/24"), declaredVPNRoute("10.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil {
		t.Fatal("expected quota refusal")
	}
	next := timedRouteSuccessor(t, p)
	a := set.adv.(*fakeAdvertiser)
	a.failWithdraw = old
	next.RetryPending()
	if set.LiveCount(ownerA) != 3 {
		t.Fatal("expected one stuck withdrawal and two new routes")
	}
	next.restoredHoldOverride = time.Nanosecond
	next.expireKept()
	a.failWithdraw = ""
	next.expireKept()
	next.RetryPending()
	if set.LiveCount(ownerA) != 0 {
		t.Fatalf("withdrawal lost: %v", set.LiveRoutes(ownerA))
	}
}

func TestInheritedForwardingRespectsNewPendingMatches(t *testing.T) {
	p, f := ownerHandoff(t, true)
	p.RetryPending()
	resolve := p.resolveMUPInstance
	missing := errors.New("binding missing")
	p.resolveMUPInstance = func(string) (uint32, error) { return 0, missing }
	if err := putComposition(p, desiredComposition(1)); !errors.Is(err, missing) {
		t.Fatal(err)
	}
	p.resolveMUPInstance = resolve
	p.restoredHoldOverride = time.Nanosecond
	p.expireKept()
	if f.v4["10.0.0.1/32"] == nil || len(f.uplinks) != 1 || len(f.peers) != 1 || len(f.fdb) != 1 {
		t.Fatal("matching outputs dropped at expiry")
	}
}

func TestInheritedCompositionRetryDoesNotReportOldRevision(t *testing.T) {
	p, f := ownerHandoff(t, false)
	missing := errors.New("binding missing")
	p.resolveMUPInstance = func(string) (uint32, error) { return 0, missing }
	if err := putComposition(p, desiredComposition(7)); !errors.Is(err, missing) {
		t.Fatal(err)
	}
	p.retire()
	next := compositionOpsWithRoutes(t, f, p.advertise)
	next.groups.sources = newSourceTracker(next.policy, next.logger)
	next.services, next.headend = p.services, p.headend
	if _, err := next.keepOutputs(t.Context(), p, time.Now()); err != nil {
		t.Fatal(err)
	}
	publishComposition(t, next)
	next.RetryPending()
	if d, a, _ := next.OutputState(); d != 0 || a != 0 {
		t.Fatalf("reported inherited revision %d/%d", d, a)
	}
}

func TestBeginInstanceDropsNonPolicyRefusals(t *testing.T) {
	p, _, _ := advertiseOps(t, NewLeases())
	p.holdRefused(&applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4})
	p.BeginInstance()
	if p.PendingDeclarations() != 0 {
		t.Fatal("previous instance's pending declaration survived")
	}
}

func TestTakeoverDropsWaitingSIDOutsideKnownLocators(t *testing.T) {
	old, _, bindings := advertiseOps(t, NewLeases())
	r := declaredVPNRoute("10.6.0.0/24")
	r.Srv6Sid = "fd00:1::2"
	if err := declareAdvertise(t, old, r); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	scope := narrowScope(t)
	scope.Locators = []string{"second"}
	p := successorOps(t, old, NewGuard(scope, testLocators(), bindings))
	old.retire()
	p.restrictOwnerRoutesLocked()
	if len(p.advertiseDecl) != 0 || p.PendingDeclarations() != 0 {
		t.Fatal("kept an out-of-scope SID")
	}
}
