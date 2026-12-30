package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/fib"
)

// Without graceful restart the applier removes the kernel routes an earlier
// run left before it takes any route; with it they stay for the sweep.
func TestEarlierRunUnicastAtBoot(t *testing.T) {
	p1, p2 := netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48")
	for _, m := range []struct {
		name string
		gr   bool
	}{{"without graceful restart", false}, {"with graceful restart", true}} {
		t.Run(m.name, func(t *testing.T) {
			kf := newKernelFib(p1, p2)
			newUnicastApplier(t, kf, m.gr, zap.NewNop())
			for _, p := range []netip.Prefix{p1, p2} {
				if kf.has(p) != m.gr {
					t.Errorf("route %s present after boot = %v, want %v", p, kf.has(p), m.gr)
				}
			}
		})
	}
}

// A route the boot cannot remove is pending: the applier asks for a unicast
// pass once the retry is wired, and the pass removes the route.
func TestEarlierRunUnicastAtBootRetried(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1::/48")
	kf := newKernelFib(p)
	kf.failDeletes = 1
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	if pending, _ := unicastState(a, p); !pending || !kf.has(p) {
		t.Fatalf("after the failed delete: pending %v, route present %v; want both", pending, kf.has(p))
	}
	tracked := 0
	a.SetTrackedRetry(func() { tracked++ })
	asked := 0
	a.SetUnicastRetry(func() { asked++ })
	if asked != 1 || tracked != 0 {
		t.Errorf("passes asked for: unicast %d, tracked %d; want 1, 0", asked, tracked)
	}
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	if pending, _ := unicastState(a, p); pending || kf.has(p) {
		t.Errorf("after the retry: pending %v, route present %v; want neither", pending, kf.has(p))
	}
}

// A boot that cannot list the routes logs that and removes none.
func TestEarlierRunUnicastAtBootListFails(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1::/48")
	f := &cleanupFib{inventory: []fib.Route{{Prefix: p}}, listErr: errors.New("dump interrupted")}
	core, logs := observer.New(zap.ErrorLevel)
	newUnicastApplier(t, f, false, zap.New(core))
	if len(f.deleted) != 0 {
		t.Errorf("deleted %v without a listing", f.deleted)
	}
	if logs.Len() != 1 {
		t.Errorf("errors logged = %v, want one", logs.All())
	}
}

// partialFib is a kernelFib whose listings fail or miss a route, in the order
// of plan; once it is used up they are complete.
type partialFib struct {
	*kernelFib
	plan []string
}

func (f *partialFib) List() ([]fib.Route, error) {
	routes, err := f.kernelFib.List()
	if len(f.plan) == 0 || err != nil {
		return routes, err
	}
	step := f.plan[0]
	f.plan = f.plan[1:]
	if step == "fail" {
		return nil, errors.New("try again")
	}
	return routes[1:], nil
}

// A listing that fails, or misses a route without saying so, is followed by
// another one, so no route stays.
func TestEarlierRunUnicastAtBootListsAgain(t *testing.T) {
	p1, p2 := netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48")
	for _, plan := range [][]string{{"fail"}, {"miss one"}, {"fail", "miss one"}} {
		f := &partialFib{kernelFib: newKernelFib(p1, p2), plan: plan}
		newUnicastApplier(t, f, false, zap.NewNop())
		if f.has(p1) || f.has(p2) {
			t.Errorf("listings %v: route %s present %v, route %s present %v; want neither", plan, p1, f.has(p1), p2, f.has(p2))
		}
	}
}

// When an incomplete listing misses one route and deleting the returned route
// fails, boot cleanup still lists again so the missed route is discovered and
// removed while the failed route stays pending for unicast retry.
func TestEarlierRunUnicastAtBootMissAndDeleteFailure(t *testing.T) {
	p1, p2 := netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48")
	kf := newKernelFib(p1, p2)
	kf.failDeletes = 1
	f := &partialFib{kernelFib: kf, plan: []string{"miss one"}}
	a := newUnicastApplier(t, f, false, zap.NewNop())

	// partialFib drops routes[0] on the first listing (returning only p2 or p1
	// depending on map/order); whichever single route was returned failed to
	// delete and must be pending, while the missed route must now be gone.
	present := 0
	for _, p := range []netip.Prefix{p1, p2} {
		if kf.has(p) {
			present++
			if pending, _ := unicastState(a, p); !pending {
				t.Errorf("remaining route %s is not marked pending", p)
			}
		}
	}
	if present != 1 {
		t.Fatalf("routes still present after boot = %d, want 1 (failed delete pending, missed route removed)", present)
	}
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	if kf.has(p1) || kf.has(p2) {
		t.Fatalf("after unicast retry: p1=%v p2=%v, want both removed", kf.has(p1), kf.has(p2))
	}
}

// The graceful restart sweep and the removal at stop list the routes again
// after a listing that missed one without saying so, so no route of an
// earlier run or of this one stays. A route this run holds stays at the
// sweep.
func TestUnicastSweepAndCleanupListAgain(t *testing.T) {
	p1, p2, p3 := netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48"), netip.MustParsePrefix("2001:db8:3::/48")
	t.Run("graceful restart sweep", func(t *testing.T) {
		// The boot's listing misses one of the earlier run's routes.
		f := &partialFib{kernelFib: newKernelFib(p1, p2), plan: []string{"miss one"}}
		a := newUnicastApplier(t, f, true, zap.NewNop())
		announceUnicast(a, p3)
		swept, err := a.SweepRetained()
		if err != nil || swept.Unicast != 2 {
			t.Errorf("SweepRetained = %+v, %v; want 2 unicast routes removed", swept, err)
		}
		if f.has(p1) || f.has(p2) || !f.has(p3) {
			t.Errorf("after the sweep: %s %v, %s %v, %s %v; want only the announced %s", p1, f.has(p1), p2, f.has(p2), p3, f.has(p3), p3)
		}
	})
	t.Run("stop", func(t *testing.T) {
		f := &partialFib{kernelFib: newKernelFib(p1, p2)}
		a := newUnicastApplier(t, f, true, zap.NewNop())
		announceUnicast(a, p3)
		f.plan = []string{"miss one"}
		if err := a.CleanupFIB(); err != nil {
			t.Fatal(err)
		}
		if f.has(p1) || f.has(p2) || f.has(p3) {
			t.Errorf("after CleanupFIB: %s %v, %s %v, %s %v; want none", p1, f.has(p1), p2, f.has(p2), p3, f.has(p3))
		}
	})
}

// A route this run wrote goes at stop even when the listing that succeeded
// after a failed one misses it.
func TestCleanupFIBRemovesRecordedRouteAListingMissed(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1::/48")
	f := &partialFib{kernelFib: newKernelFib()}
	a := newUnicastApplier(t, f, false, zap.NewNop())
	announceUnicast(a, p)
	if !f.has(p) {
		t.Fatal("the announced route was not written")
	}
	f.plan = []string{"fail", "miss one"}
	if err := a.CleanupFIB(); err != nil {
		t.Fatal(err)
	}
	if f.has(p) || f.deleteCount() != 1 {
		t.Errorf("after CleanupFIB: present %v, deletes %d; want gone after one delete", f.has(p), f.deleteCount())
	}
}

// A partial listing can leave an earlier run's route behind. If every
// subsequent attempt fails, report that failure and still remove each
// recorded prefix once, including the one the listing missed.
func TestCleanupFIBReportsFailedRelist(t *testing.T) {
	f := &partialFib{kernelFib: newKernelFib()}
	a := newUnicastApplier(t, f, false, zap.NewNop())
	p := netip.MustParsePrefix("2001:db8:1::/48")
	q := netip.MustParsePrefix("2001:db8:2::/48")
	announceUnicast(a, p)
	announceUnicast(a, q)
	f.plan = []string{"miss one", "fail", "fail", "fail", "fail"}
	if err := a.CleanupFIB(); err == nil {
		t.Error("CleanupFIB lost the final listing error")
	}
	if f.has(p) || f.has(q) || f.deleteCount() != 2 {
		t.Errorf("after CleanupFIB: %s %v, %s %v, deletes %d; want both gone after two deletes", p, f.has(p), q, f.has(q), f.deleteCount())
	}
}

// The graceful restart sweep that lists the routes again holds the unicast
// lock for one removal at a time, so an announcement that arrives meanwhile
// is written before the sweep has removed every route it found.
func TestUnicastSweepRelistLetsAnnouncementIn(t *testing.T) {
	var old []netip.Prefix
	for i := range 10 {
		old = append(old, netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", i)))
	}
	// The boot's listing fails, so the sweep finds every route by listing.
	f := &partialFib{kernelFib: newKernelFib(old...), plan: []string{"fail"}}
	a := newUnicastApplier(t, f, true, zap.NewNop())
	first := make(chan struct{})
	ready := make(chan struct{})
	var once sync.Once
	f.onWrite = func() {
		once.Do(func() {
			close(first)
			<-ready
		})
		// The only write that could start after the last delete is the
		// announcement. Check here, before it releases the unicast lock.
		if n := f.deleteCount(); n >= len(old) {
			t.Errorf("the announcement was written after %d removals, want fewer than %d", n, len(old))
		}
		time.Sleep(10 * time.Millisecond)
	}
	done := make(chan error, 1)
	go func() {
		_, err := a.SweepRetained()
		done <- err
	}()
	select {
	case <-first:
	case err := <-done:
		t.Fatalf("sweep ended before the first delete: %v", err)
	}
	p := netip.MustParsePrefix("2001:db8:ffff::/48")
	close(ready)
	announceUnicast(a, p)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !f.has(p) {
		t.Errorf("announced route %s missing after the sweep", p)
	}
	for _, q := range old {
		if f.has(q) {
			t.Errorf("route %s of the earlier run left after the sweep", q)
		}
	}
}

type cleanupLockProbe struct {
	fib.Injector
	a                                *Applier
	lists, deletes, locked, recorded int
}

func (f *cleanupLockProbe) check() {
	u := f.a.unicast
	if !u.mu.TryLock() {
		f.locked++
		return
	}
	f.recorded += len(u.paths) + len(u.installed) + len(u.pending)
	u.mu.Unlock()
}

func (f *cleanupLockProbe) List() ([]fib.Route, error) {
	f.lists++
	f.check()
	return f.Injector.List()
}

func (f *cleanupLockProbe) Delete(p netip.Prefix) error {
	f.deletes++
	f.check()
	return f.Injector.Delete(p)
}

func TestCleanupFIBForgetsBeforeNetlink(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	kf.refuse[hopB] = true
	pending := netip.MustParsePrefix("2001:db8:ff::/64")
	a.Apply(unicastFrom(fromB, pending, hopB))
	if _, ok := a.unicast.pending[pending]; !ok || !kf.has(sharedPrefix) {
		t.Fatal("want a pending and an installed route")
	}
	probe := &cleanupLockProbe{Injector: kf, a: a}
	a.fib = probe
	if err := a.CleanupFIB(); err != nil {
		t.Fatal(err)
	}
	if probe.lists != 2 || probe.deletes != 2 || probe.locked != 0 || probe.recorded != 0 {
		t.Fatalf("listings %d, deletions %d, under lock %d, still recorded %d",
			probe.lists, probe.deletes, probe.locked, probe.recorded)
	}
	// A pass that took its work list before shutdown rechecks the record.
	delete(kf.refuse, hopB)
	if err := a.retryPendingPrefix(pending); err != nil || kf.has(pending) {
		t.Fatalf("late retry after cleanup: %v, installed %v", err, kf.has(pending))
	}
}
