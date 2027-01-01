package cplane

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
)

// No guest events. Inside synctest, Wait lets the worker process every
// wake without advancing the clock to the 15-second retry.
func idleHeadendWorker(t *testing.T, p *PluginOps, beforeBatch func()) *worker {
	t.Helper()
	w := newWorker("waiter", p.logger, nil, nil, nil, nil, 0, beforeBatch)
	t.Cleanup(w.close)
	p.routeWake = w.routeWake
	synctest.Wait()
	return w
}

func headendPair(t *testing.T) (*PluginOps, *PluginOps, *serviceFake) {
	t.Helper()
	a, f := compositionOps(t)
	b := headendWaiter(t, a)
	publishComposition(t, b)
	return a, b, f
}

func headendWaiter(t *testing.T, a *PluginOps) *PluginOps {
	t.Helper()
	b, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerB, HeadendReconciler: a.headend, ApplyMutex: a.applyMu,
		Services: a.services, Policy: a.policy, StrictInputs: true, Capabilities: a.caps, Guard: a.guard,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHeadendReleaseMovesOnlyTheWithdrawnRow(t *testing.T) {
	for _, how := range []string{"withdraw", "replay"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b, f := headendPair(t)
				idleHeadendWorker(t, b, b.RetryPending)
				keep := grp("keep", [2]byte{2, 2})
				if err := putGroups(a, grp("move", [2]byte{1, 1}), keep); err != nil {
					t.Fatal(err)
				}
				if putGroupsKept(t, b, grp("move", [2]byte{1, 9}), grp("other", [2]byte{3, 3})) == "" {
					t.Fatal("expected a refused group")
				}
				wantOwned(t, b, f, "10.0.0.3/32/3")
				f.takeWrites()
				if how == "replay" {
					a.beginInputReplay()
					if err := completeGroups(a, keep); err != nil {
						t.Fatal(err)
					}
					publishReplay(t, a)
				} else if err := putGroups(a, grp("move")); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				wantOwned(t, a, f, "10.0.0.2/32/2")
				wantOwned(t, b, f, "10.0.0.1/32/9", "10.0.0.3/32/3")
				if got := f.takeWrites(); !slices.Equal(got, []string{"delete v4 10.0.0.1/32", "create v4 10.0.0.1/32"}) {
					t.Errorf("handover writes = %v", got)
				}
			})
		})
	}
}

func TestHeadendReleaseWatchesEachGroupAndRearms(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, f := headendPair(t)
		w := idleHeadendWorker(t, b, b.RetryPending)
		if err := putGroups(a, oneEach("a", 1, 4)...); err != nil {
			t.Fatal(err)
		}
		if err := putGroups(b, grp("first", [2]byte{1, 2}), grp("second", [2]byte{2, 2}),
			grp("together", [2]byte{3, 2}, [2]byte{4, 2})); err != nil {
			t.Fatal(err)
		}
		release := func(key string) {
			t.Helper()
			if err := putGroups(a, grp(key)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		release("a01")
		wantOwned(t, a, f, "10.0.0.1/32/1", "10.0.0.3/32/1", "10.0.0.4/32/1")
		wantOwned(t, b, f, "10.0.0.2/32/2")
		release("a02")
		wantOwned(t, b, f, "10.0.0.2/32/2")
		release("a03")
		wantOwned(t, b, f, "10.0.0.2/32/2", "10.0.0.3/32/2", "10.0.0.4/32/2")

		// Both the group and accepted forwarding can be waiting on this key.
		b.leases.WatchRelease(LeaseHeadendV4, "10.0.0.1/32", b.owner, &b.releases, b.routeWake)
		w.close()
		b.retire()
		release("a00")
		if len(w.routeWake) != 0 {
			t.Error("release woke the retired worker")
		}
	})
}

func TestHeadendReleaseRetriesStagedIPv6Set(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		maps := newVRFHeadendOps()
		scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"2001:db8::/32"}, VRFs: []string{"blue"}})
		if err != nil {
			t.Fatal(err)
		}
		p, err := NewPluginOps(PluginOpsConfig{
			Owner: ownerB, Headend: maps, VRFs: &fakeVRFs{ids: map[string]uint32{"blue": 5}},
			Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}, Guard: NewGuard(scope, nil, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		idleHeadendWorker(t, p, p.RetryPending)
		keys := []string{"2001:db8:1::/64", "2001:db8:2::/64"}
		for _, k := range keys {
			if err := p.headend.CreateHeadendV6In(5, k, groupEntry(1), ownerA); err != nil {
				t.Fatal(err)
			}
		}
		chunk := &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{
			headendIn("blue", "2001:db8:1::7/64", "fd00::9"), headendIn("blue", "2001:db8:2::8/64", "fd00::9"),
		}}
		if err := putChunk(p, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6, chunk); err != nil {
			t.Fatal(err)
		}
		if err := p.Publish(); !errors.Is(err, ErrLeaseHeld) {
			t.Fatalf("publication = %v, want a lease conflict", err)
		}
		for _, k := range keys {
			if err := p.headend.DeleteHeadendV6In(5, k, ownerA); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		for _, k := range keys {
			id := vrfKey(5, k)
			if maps.o6[id] != ownerB || maps.v6[id] == nil || maps.v6[id].Segments[0][15] != 9 {
				t.Errorf("missing waiter row or owner at %v", id)
			}
		}
	})
}

func TestHeadendReleaseDoesNotSpinOnRPCOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, f := headendPair(t)
		retries := 0
		idleHeadendWorker(t, b, func() {
			retries++
			if retries <= 2 { // Bound a broken implementation that keeps waking itself.
				b.RetryPending()
			}
		})
		if err := putGroups(a, grp("a", [2]byte{1, 1})); err != nil {
			t.Fatal(err)
		}
		f.seedV4("10.0.0.2/32", bpf.OwnerRPC)
		if err := putGroups(b, grp("leased", [2]byte{1, 9}), grp("rpc", [2]byte{2, 9})); err != nil {
			t.Fatal(err)
		}
		if err := putGroups(a, grp("a")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		wantOwned(t, b, f, "10.0.0.1/32/9")
		if retries != 1 || b.PendingDeclarations() != 1 {
			t.Errorf("got %d retries and %d pending, want one wake and only RPC pending", retries, b.PendingDeclarations())
		}
	})
}

func TestHeadendReleaseAcrossTakeover(t *testing.T) {
	for _, when := range []string{"during replay", "after publication"} {
		t.Run(when, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b, f := headendPair(t)
				old := idleHeadendWorker(t, b, b.RetryPending)
				if err := putGroups(a, grp("move", [2]byte{1, 1})); err != nil {
					t.Fatal(err)
				}
				if err := putComposition(b, forwardingComposition(1, [2]byte{1, 9})); !errors.Is(err, ErrLeaseHeld) {
					t.Fatalf("expected a refused composition, got %v", err)
				}
				old.close()
				b.retire()
				next := headendWaiter(t, a)
				next.groups.sources = newSourceTracker(next.policy, next.logger)
				idleHeadendWorker(t, next, next.RetryPending)
				if _, err := next.keepOutputs(t.Context(), b, time.Now()); err != nil {
					t.Fatal(err)
				}
				next.beginInputReplay()
				if when == "after publication" {
					publishComposition(t, next)
					synctest.Wait()
				}
				time.Sleep(time.Second)
				if err := putGroups(a, grp("move")); err != nil {
					t.Fatal(err)
				}
				if when == "during replay" {
					synctest.Wait()
					wantOwned(t, next, f)
					publishComposition(t, next)
				}
				synctest.Wait()
				wantOwned(t, next, f, "10.0.0.1/32/9")
			})
		})
	}
}

func TestHeadendReleaseOfSharedMUPGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, f := compositionOps(t)
		idleHeadendWorker(t, p, p.RetryPending)
		af, key, mode, err := gateEntry("10.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		refs := func(owner bpf.OwnerTag, n int) {
			t.Helper()
			if err := p.headend.SetGateReferences(af, 0, key, mode, owner, n); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		refs(ownerA, 1)
		refs(ownerB, 1)
		err = putComposition(p, forwardingComposition(1, [2]byte{1, 9}))
		var conflict *LeaseError
		if !errors.As(err, &conflict) || conflict.Holder != headend.MUPGateOwner {
			t.Errorf("expected the gate's lease, got %v", err)
		}
		refs(ownerA, 0)
		if f.owner4[key] != headend.MUPGateOwner {
			t.Fatal("lost a gate still in use")
		}
		refs(ownerB, 0)
		wantOwned(t, p, f, "10.0.0.1/32/9")
	})
}

func TestHeadendReleaseSkipsOwnLease(t *testing.T) {
	p, f := compositionOps(t)
	p.routeWake = make(chan struct{}, 1)
	const prefix = "192.0.2.1/32"
	if err := p.headend.CreateHeadendV4In(7, prefix, groupEntry(1), p.owner); err != nil {
		t.Fatal(err)
	}
	// The row and owner record disappear outside the reconciler. The
	// shared MUP gate now needs this prefix under a different owner.
	if err := f.DeleteHeadendV4In(7, prefix, p.owner); err != nil {
		t.Fatal(err)
	}
	m := desiredComposition(1)
	m.ForwardingHeadends, m.EvpnForwards = nil, nil
	err := putComposition(p, m)
	var conflict *LeaseError
	if !errors.As(err, &conflict) || conflict.Holder != p.owner || !acceptedWaiting(err) {
		t.Fatalf("expected forwarding blocked by the plugin's own lease, got %v", err)
	}
	if len(p.routeWake) != 0 {
		t.Fatal("the gate woke the plugin on its own lease")
	}
}

// The composition passed preflight but its first write failed. A competing
// owner can acquire the key before the worker's next forwarding attempt.
func TestHeadendReleaseRetriesAcceptedComposition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, f := headendPair(t)
		idleHeadendWorker(t, b, b.RetryPending)
		f.failOn = "10.0.0.1/32"
		if err := putComposition(b, forwardingComposition(1, [2]byte{1, 9})); !acceptedWaiting(err) {
			t.Fatalf("expected accepted composition waiting to write, got %v", err)
		}
		f.failOn = ""
		if err := putGroups(a, grp("a", [2]byte{1, 1})); err != nil {
			t.Fatal(err)
		}
		time.Sleep(retryInterval)
		synctest.Wait()
		if !b.forwardPending.Load() || b.retryDue() {
			t.Fatal("expected forwarding to be waiting for its next deadline")
		}
		if err := putGroups(a, grp("a")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		wantOwned(t, b, f, "10.0.0.1/32/9")
	})
}
