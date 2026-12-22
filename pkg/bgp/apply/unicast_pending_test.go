package apply

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// kernelFib models the kernel table the unicast path writes. Add puts a route
// in; Delete takes it out and, as fib.Injector documents, reports a prefix
// that is not there as removed. failDeletes makes that many of the next
// deletes fail and leave the route in place (a negative count fails every
// one); flaky fails every other delete. onWrite, when set before the applier
// runs, is called inside every Add and Delete. It is safe for concurrent use.
type kernelFib struct {
	mu          sync.Mutex
	routes      map[netip.Prefix]fib.Route
	deletes     int // attempts, failed or not
	failDeletes int
	failAdds    int
	flaky       bool
	onWrite     func()
}

var (
	errDeleteFailed = errors.New("netlink delete failed")
	errAddFailed    = errors.New("netlink add failed")
)

// newKernelFib returns a table that holds routes for earlier, as an earlier
// run left them.
func newKernelFib(earlier ...netip.Prefix) *kernelFib {
	f := &kernelFib{routes: make(map[netip.Prefix]fib.Route)}
	for _, p := range earlier {
		f.routes[p] = fib.Route{Prefix: p}
	}
	return f
}

func (f *kernelFib) Add(r fib.Route) error {
	if f.onWrite != nil {
		f.onWrite()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAdds > 0 {
		f.failAdds--
		return errAddFailed
	}
	f.routes[r.Prefix] = r
	return nil
}

func (f *kernelFib) Delete(p netip.Prefix) error {
	if f.onWrite != nil {
		f.onWrite()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	switch {
	case f.failDeletes < 0, f.flaky && f.deletes%2 == 0:
		return errDeleteFailed
	case f.failDeletes > 0:
		f.failDeletes--
		return errDeleteFailed
	}
	delete(f.routes, p)
	return nil
}

func (f *kernelFib) List() ([]fib.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fib.Route, 0, len(f.routes))
	for _, r := range f.routes {
		out = append(out, r)
	}
	return out, nil
}

func (f *kernelFib) has(p netip.Prefix) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.routes[p]
	return ok
}

// gateway is the next hop of p's route, or the zero Addr without one.
func (f *kernelFib) gateway(p netip.Prefix) netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	if hops := f.routes[p].NextHops; len(hops) == 1 {
		return hops[0].Gw
	}
	return netip.Addr{}
}

func (f *kernelFib) deleteCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deletes
}

func (f *kernelFib) set(fn func(*kernelFib)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// removeOutside takes p out of the table the way an operator's `ip route del`
// would, without the applier.
func (f *kernelFib) removeOutside(p netip.Prefix) {
	f.set(func(f *kernelFib) { delete(f.routes, p) })
}

func newUnicastApplier(t *testing.T, f fib.Injector, gr bool, logger *zap.Logger) *Applier {
	t.Helper()
	var opts []Option
	if gr {
		opts = append(opts, WithGracefulRestart())
	}
	return NewApplier(&inventoryDP{fakeHeadend: newFakeHeadend()}, testLocatorManager(t),
		vrfbgp.NewManager(), f, "LOC1", 65000, logger, opts...)
}

func announceUnicast(a *Applier, p netip.Prefix) { announceUnicastVia(a, p, "fd00:1::2") }

func announceUnicastVia(a *Applier, p netip.Prefix, nextHop string) {
	a.Apply(bgp.RouteEvent{
		Family:  bgp.FamilyIPv6Unicast,
		Unicast: &bgp.UnicastRoute{Prefix: p.String(), NextHop: nextHop},
	})
}

func withdrawUnicast(a *Applier, p netip.Prefix) {
	a.Apply(bgp.RouteEvent{
		Family:     bgp.FamilyIPv6Unicast,
		IsWithdraw: true,
		Unicast:    &bgp.UnicastRoute{Prefix: p.String()},
	})
}

// unicastState reports whether p is pending and whether the applier
// records it as installed.
func unicastState(a *Applier, p netip.Prefix) (pending, installed bool) {
	a.unicast.mu.Lock()
	defer a.unicast.mu.Unlock()
	_, pending = a.unicast.pending[p]
	_, installed = a.unicast.installed[p]
	return pending, installed
}

// countRetryRequests installs a unicast retry that counts its calls.
func countRetryRequests(a *Applier) *atomic.Int32 {
	var n atomic.Int32
	a.SetUnicastRetry(func() { n.Add(1) })
	return &n
}

var unicastModes = []struct {
	name string
	gr   bool
}{
	{"without graceful restart", false},
	{"with graceful restart", true},
}

// A withdraw whose kernel delete fails leaves the prefix pending removal: the
// applier asks for a unicast pass, the pass removes the route, and a removal
// that succeeded is not tried again. Without graceful restart there is no
// sweep, so the pending removal is the only record of the route.
func TestUnicastFailedWithdrawRetriedUntilRemoved(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	for _, m := range unicastModes {
		t.Run(m.name, func(t *testing.T) {
			kf := newKernelFib()
			a := newUnicastApplier(t, kf, m.gr, zap.NewNop())
			requests := countRetryRequests(a)
			announceUnicast(a, p)
			kf.set(func(f *kernelFib) { f.failDeletes = 1 })
			withdrawUnicast(a, p)
			if !kf.has(p) {
				t.Fatal("setup: the failed delete removed the route")
			}
			if pending, installed := unicastState(a, p); !pending || installed {
				t.Errorf("after the failed withdraw: pending %v, installed %v; want pending only", pending, installed)
			}
			if n := requests.Load(); n != 1 {
				t.Errorf("unicast retry requests after the failed withdraw = %d, want 1", n)
			}
			if err := a.ReconcileUnicast(); err != nil {
				t.Fatalf("ReconcileUnicast = %v, want the pending removal done", err)
			}
			if kf.has(p) {
				t.Fatal("the withdrawn route is still in the kernel after the unicast pass")
			}
			if pending, installed := unicastState(a, p); pending || installed {
				t.Errorf("after the retry: pending %v, installed %v; want neither", pending, installed)
			}
			before := kf.deleteCount()
			if err := a.ReconcileUnicast(); err != nil {
				t.Fatalf("second ReconcileUnicast = %v", err)
			}
			if n := kf.deleteCount() - before; n != 0 {
				t.Errorf("a removal that succeeded was tried %d more times", n)
			}
			if n := requests.Load(); n != 1 {
				t.Errorf("unicast retry requests = %d, want still 1", n)
			}
		})
	}
}

// A route that is already gone when the pending removal is retried (an
// operator removed it, or its device went away) counts as removed: Delete
// reports a missing route as success, so the removal ends instead of being
// retried. A withdraw of a route that was never installed is likewise not
// pending.
func TestUnicastPendingRemovalOfMissingRouteSucceeds(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	kf := newKernelFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	requests := countRetryRequests(a)

	withdrawUnicast(a, netip.MustParsePrefix("2001:db8:a::/64"))
	if n := requests.Load(); n != 0 {
		t.Errorf("a withdraw of a route never installed asked for %d unicast passes", n)
	}

	announceUnicast(a, p)
	kf.set(func(f *kernelFib) { f.failDeletes = 1 })
	withdrawUnicast(a, p)
	kf.removeOutside(p)
	before := kf.deleteCount()
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v, want a missing route counted as removed", err)
	}
	if n := kf.deleteCount() - before; n != 1 {
		t.Fatalf("delete attempts in the pass = %d, want 1 (the pending removal)", n)
	}
	before = kf.deleteCount()
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("second ReconcileUnicast = %v", err)
	}
	if n := kf.deleteCount() - before; n != 0 {
		t.Errorf("the removal of a missing route was tried %d more times", n)
	}
}

// Under graceful restart a prefix pending removal is not one this run holds:
// the sweep removes it if the earlier run had installed it too. One only this
// run installed is not the earlier run's, so the sweep neither removes nor
// counts it, and the unicast pass removes it.
func TestUnicastSweepTakesOnlyEarlierRunsPending(t *testing.T) {
	both := netip.MustParsePrefix("2001:db8:1::/48")
	thisRun := netip.MustParsePrefix("2001:db8:2::/48")
	kf := newKernelFib(both)
	a := newUnicastApplier(t, kf, true, zap.NewNop())
	announceUnicast(a, both)
	announceUnicast(a, thisRun)
	kf.set(func(f *kernelFib) { f.failDeletes = 2 })
	withdrawUnicast(a, both)
	withdrawUnicast(a, thisRun)
	if !kf.has(both) || !kf.has(thisRun) {
		t.Fatal("setup: a failed delete removed a route")
	}
	swept, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if kf.has(both) || !kf.has(thisRun) {
		t.Errorf("after the sweep the kernel holds %v / %v, want only this run's", kf.has(both), kf.has(thisRun))
	}
	if swept.Unicast != 1 || swept.Failed != 0 {
		t.Errorf("sweep = %+v, want 1 unicast route removed", swept)
	}
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	if kf.has(thisRun) {
		t.Error("the route only this run installed is still in the kernel after the unicast pass")
	}
}

// A route of the earlier run whose removal by the sweep fails stays pending:
// the sweep asks for a unicast pass, which removes it.
func TestUnicastSweepFailureStaysPending(t *testing.T) {
	stale := netip.MustParsePrefix("2001:db8:3::/48")
	kf := newKernelFib(stale)
	a := newUnicastApplier(t, kf, true, zap.NewNop())
	requests := countRetryRequests(a)
	kf.set(func(f *kernelFib) { f.failDeletes = 1 })
	swept, err := a.SweepRetained()
	if err == nil || swept.Failed != 1 || swept.Unicast != 0 {
		t.Fatalf("sweep = %+v, %v; want one failure reported", swept, err)
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("unicast retry requests after the failed sweep = %d, want 1", n)
	}
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	if kf.has(stale) {
		t.Error("the earlier run's route is still in the kernel after the unicast pass")
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("unicast retry requests after the pass = %d, want still 1", n)
	}
}

// An announce of a prefix pending removal ends the removal: the install
// wins, and no delete reaches the kernel after it, from the unicast pass or
// the sweep.
func TestUnicastAnnounceEndsPendingRemoval(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	for _, m := range unicastModes {
		t.Run(m.name, func(t *testing.T) {
			kf := newKernelFib()
			a := newUnicastApplier(t, kf, m.gr, zap.NewNop())
			announceUnicast(a, p)
			kf.set(func(f *kernelFib) { f.failDeletes = 1 })
			withdrawUnicast(a, p)
			announceUnicast(a, p)
			if pending, installed := unicastState(a, p); pending || !installed {
				t.Errorf("after the re-announce: pending %v, installed %v; want installed only", pending, installed)
			}
			before := kf.deleteCount()
			if err := a.ReconcileUnicast(); err != nil {
				t.Fatalf("ReconcileUnicast = %v", err)
			}
			if _, err := a.SweepRetained(); err != nil { // nothing to do without graceful restart
				t.Fatalf("SweepRetained = %v", err)
			}
			if n := kf.deleteCount() - before; n != 0 || !kf.has(p) {
				t.Fatalf("after the re-announce: %d deletes, route installed %v; want none and installed", n, kf.has(p))
			}
		})
	}
}

// An announce of a prefix pending removal whose install fails too turns the
// removal into an install: the unicast pass installs the announced route and
// never deletes the prefix. With the withdrawn route's next hop the kernel
// already holds what BGP wants, and BGP would not send it again after a
// delete; with another next hop the old route is replaced.
func TestUnicastFailedReinstallIsInstalledNotRemoved(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	for _, m := range unicastModes {
		for _, nextHop := range []string{"fd00:1::2", "fd00:1::3"} {
			t.Run(m.name+", via "+nextHop, func(t *testing.T) {
				kf := newKernelFib(p) // the earlier run had it too
				a := newUnicastApplier(t, kf, m.gr, zap.NewNop())
				requests := countRetryRequests(a)
				announceUnicastVia(a, p, "fd00:1::2")
				kf.set(func(f *kernelFib) { f.failDeletes, f.failAdds = 1, 2 })
				withdrawUnicast(a, p)
				announceUnicastVia(a, p, nextHop)
				if n := requests.Load(); n != 1 {
					t.Errorf("unicast retry requests = %d, want 1: the prefix was pending already when the install failed", n)
				}
				before := kf.deleteCount()
				if _, err := a.SweepRetained(); err != nil {
					t.Fatalf("SweepRetained = %v", err)
				}
				var tw *TrackedWriteError
				if err := a.ReconcileUnicast(); !errors.As(err, &tw) || tw.Unicast != 1 {
					t.Fatalf("ReconcileUnicast with the install still failing = %v, want 1 unicast route pending", err)
				}
				if err := a.ReconcileUnicast(); err != nil {
					t.Fatalf("ReconcileUnicast = %v, want the install done", err)
				}
				if n := kf.deleteCount() - before; n != 0 {
					t.Errorf("%d deletes of a prefix BGP announces, want none", n)
				}
				if got, want := kf.gateway(p), netip.MustParseAddr(nextHop); got != want {
					t.Errorf("kernel route via %v, want %v", got, want)
				}
				if pending, installed := unicastState(a, p); pending || !installed {
					t.Errorf("after the pass: pending %v, installed %v; want installed only", pending, installed)
				}
			})
		}
	}
}

// The last event decides what a pending prefix needs: a withdraw after a
// failed re-install makes it a removal again.
func TestUnicastWithdrawEndsPendingInstall(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	kf := newKernelFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	announceUnicast(a, p)
	kf.set(func(f *kernelFib) { f.failDeletes, f.failAdds = 2, 1 })
	withdrawUnicast(a, p)
	announceUnicast(a, p)
	withdrawUnicast(a, p)
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	if kf.has(p) {
		t.Error("the withdrawn route is in the kernel after the unicast pass")
	}
}

// The first install of a prefix that fails is retried, though no event will hit
// the prefix again, and each pass that fails logs one line however many
// prefixes wait.
func TestUnicastFailedFirstInstallIsRetried(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("2001:db8:9::/64"), netip.MustParsePrefix("2001:db8:a::/64")}
	for _, m := range unicastModes {
		t.Run(m.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.ErrorLevel)
			kf := newKernelFib()
			a := newUnicastApplier(t, kf, m.gr, zap.New(core))
			requests := countRetryRequests(a)
			kf.set(func(f *kernelFib) { f.failAdds = 2 * len(prefixes) })
			for _, p := range prefixes {
				announceUnicast(a, p)
				if pending, installed := unicastState(a, p); !pending || installed {
					t.Errorf("%s: pending %v, installed %v; want pending only", p, pending, installed)
				}
			}
			if n := requests.Load(); n != 2 {
				t.Errorf("unicast retry requests = %d, want one for each prefix", n)
			}
			logs.TakeAll()
			var tw *TrackedWriteError
			if err := a.ReconcileUnicast(); !errors.As(err, &tw) || tw.Unicast != 2 {
				t.Fatalf("ReconcileUnicast with the installs still failing = %v, want 2 unicast routes pending", err)
			}
			if n := logs.TakeAll(); len(n) != 1 || n[0].Message != "write pending unicast routes" {
				t.Errorf("error lines of the pass = %v, want the one for both prefixes", n)
			}
			if err := a.ReconcileUnicast(); err != nil {
				t.Fatalf("ReconcileUnicast = %v", err)
			}
			for _, p := range prefixes {
				if pending, installed := unicastState(a, p); pending || !installed || !kf.has(p) {
					t.Errorf("%s: pending %v, installed %v, in the kernel %v; want installed", p, pending, installed, kf.has(p))
				}
			}
		})
	}
}

// Kernel routes have a retry of their own: the tracked pass neither writes a
// pending one nor fails because of it, so a next hop that stays unreachable
// does not use up the retries of the other families.
func TestUnicastFailureIsNotTheTrackedPass(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	kf := newKernelFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	tracked := 0
	a.SetTrackedRetry(func() { tracked++ })
	requests := countRetryRequests(a)
	kf.set(func(f *kernelFib) { f.failAdds = 1 })
	announceUnicast(a, p)
	if err := a.ReconcileTracked(); err != nil || tracked != 0 || kf.has(p) {
		t.Errorf("ReconcileTracked = %v, requests for it %d, route written %v; want none", err, tracked, kf.has(p))
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("unicast retry requests = %d, want 1", n)
	}
}

// A removal that fails before the daemon installed the retry is not lost:
// installing it asks for the pass, once.
func TestUnicastFailureBeforeRetryInstalled(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	kf := newKernelFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	announceUnicast(a, p)
	kf.set(func(f *kernelFib) { f.failDeletes = 1 })
	withdrawUnicast(a, p)
	if n := countRetryRequests(a).Load(); n != 1 {
		t.Errorf("requests when the retry is installed = %d, want 1", n)
	}
	if n := countRetryRequests(a).Load(); n != 0 {
		t.Errorf("requests when it is installed again = %d, want 0", n)
	}
}

// A withdraw that fails while a replay of other families runs asks for the
// unicast pass, since the pass that ends the replay writes no kernel route.
func TestUnicastFailedWithdrawDuringReplay(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	kf := newKernelFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	requests := countRetryRequests(a)
	announceUnicast(a, p)
	err := a.ReplayAndReconcile(func(scope ReplayScope) error {
		return scope(func() error {
			kf.set(func(f *kernelFib) { f.failDeletes = 1 })
			withdrawUnicast(a, p)
			return nil
		})
	})
	if err != nil || requests.Load() != 1 || !kf.has(p) {
		t.Errorf("replay = %v, unicast retry requests %d, route left %v; want 1 request, and the route left to the unicast pass",
			err, requests.Load(), kf.has(p))
	}
	if err := a.ReconcileUnicast(); err != nil || kf.has(p) {
		t.Errorf("ReconcileUnicast = %v, route left %v; want it removed", err, kf.has(p))
	}
}

// CleanupFIB leaves nothing pending, so a unicast pass that runs after it
// does not install a route again.
func TestCleanupFIBEndsPending(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	kf := newKernelFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	announceUnicast(a, p)
	kf.set(func(f *kernelFib) { f.failDeletes, f.failAdds = 1, 1 })
	withdrawUnicast(a, p)
	announceUnicast(a, p)
	if err := a.CleanupFIB(); err != nil {
		t.Fatalf("CleanupFIB = %v", err)
	}
	if pending, _ := unicastState(a, p); pending {
		t.Error("still pending after CleanupFIB")
	}
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	if kf.has(p) {
		t.Error("the unicast pass installed a route again after CleanupFIB")
	}
}

// The applier asks for a unicast pass once per failed withdraw; each pass
// tries every pending removal once, logs one line for the failures, reports what is still
// pending in its error and asks for nothing itself, so how often it is tried
// is the caller's to bound (vpnReplayer in pkg/server). The prefix stays
// pending however many passes fail, and the next one removes it once the
// kernel takes the delete.
func TestUnicastPendingRemovalTriedOncePerPass(t *testing.T) {
	const passes = 3
	p := netip.MustParsePrefix("2001:db8:9::/64")
	for _, m := range unicastModes {
		t.Run(m.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.InfoLevel)
			kf := newKernelFib()
			a := newUnicastApplier(t, kf, m.gr, zap.New(core))
			requests := countRetryRequests(a)
			announceUnicast(a, p)
			kf.set(func(f *kernelFib) { f.failDeletes = -1 })
			withdrawUnicast(a, p)
			if n := requests.Load(); n != 1 {
				t.Fatalf("unicast retry requests after the failed withdraw = %d, want 1", n)
			}
			for pass := range passes {
				before := kf.deleteCount()
				err := a.ReconcileUnicast()
				var tw *TrackedWriteError
				if !errors.As(err, &tw) || tw.Unicast != 1 || tw.Failed() != 1 {
					t.Fatalf("pass %d: ReconcileUnicast = %v, want a *TrackedWriteError with the pending removal", pass, err)
				}
				if n := kf.deleteCount() - before; n != 1 {
					t.Fatalf("pass %d made %d delete attempts, want 1", pass, n)
				}
			}
			if n := requests.Load(); n != 1 {
				t.Errorf("unicast retry requests after the passes = %d, want still 1: a pass reports by its error", n)
			}
			for line, want := range map[string]int{"withdraw unicast route": 1, "write pending unicast routes": passes} {
				if n := logs.FilterMessage(line).FilterLevelExact(zapcore.ErrorLevel).Len(); n != want {
					t.Errorf("error lines %q = %d, want %d", line, n, want)
				}
			}
			if !kf.has(p) {
				t.Fatal("setup: a failing delete removed the route")
			}
			if pending, installed := unicastState(a, p); !pending || installed {
				t.Fatalf("after the passes: pending %v, installed %v; want still pending, not installed", pending, installed)
			}

			kf.set(func(f *kernelFib) { f.failDeletes = 0 })
			if err := a.ReconcileUnicast(); err != nil {
				t.Fatalf("ReconcileUnicast after the kernel recovered = %v", err)
			}
			if n := logs.FilterMessage("pending unicast route removed").FilterLevelExact(zapcore.InfoLevel).Len(); n != 1 {
				t.Errorf("info lines for the retried removal = %d, want 1", n)
			}
			if kf.has(p) {
				t.Error("the pending removal was dropped")
			}
		})
	}
}

// Every kernel write of the unicast path, on the route goroutine, in the
// unicast pass and in the sweep, happens with the unicast lock held, so a
// pass or sweep running off the route goroutine cannot delete a route
// between an announce's install and its record.
func TestUnicastKernelWritesHoldTheLock(t *testing.T) {
	for _, m := range unicastModes {
		t.Run(m.name, func(t *testing.T) {
			stale := netip.MustParsePrefix("2001:db8:3::/48")
			p := netip.MustParsePrefix("2001:db8:9::/64")
			q := netip.MustParsePrefix("2001:db8:a::/64")
			kf := newKernelFib(stale)
			a := newUnicastApplier(t, kf, m.gr, zap.NewNop())
			var writes, unlocked int
			kf.onWrite = func() {
				writes++
				if a.unicast.mu.TryLock() {
					a.unicast.mu.Unlock()
					unlocked++
				}
			}
			announceUnicast(a, p)
			kf.set(func(f *kernelFib) { f.failDeletes = 1 })
			withdrawUnicast(a, p)
			_ = a.ReconcileUnicast()
			announceUnicast(a, q)
			kf.set(func(f *kernelFib) { f.failDeletes = 1 })
			withdrawUnicast(a, q)
			_, _ = a.SweepRetained()
			_ = a.ReconcileUnicast()
			if writes < 5 {
				t.Fatalf("kernel writes = %d, want at least 5", writes)
			}
			if unlocked != 0 {
				t.Errorf("%d of %d kernel writes ran without the unicast lock", unlocked, writes)
			}
		})
	}
}

// Withdraws, announces, unicast passes and the sweep running at once, with
// half the deletes failing, end where the last event of each prefix says
// once the kernel takes deletes again: announced prefixes installed (no
// delete after their install), withdrawn ones and the earlier run's
// undelivered ones removed.
func TestUnicastConcurrentWithdrawAnnounceSweep(t *testing.T) {
	var prefixes []netip.Prefix
	for i := range 8 {
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, byte(i)}), 48))
	}
	undelivered := []netip.Prefix{netip.MustParsePrefix("2001:db8:f0::/48"), netip.MustParsePrefix("2001:db8:f1::/48")}
	kf := newKernelFib(append([]netip.Prefix{prefixes[0], prefixes[5]}, undelivered...)...)
	a := newUnicastApplier(t, kf, true, zap.NewNop())
	kf.set(func(f *kernelFib) { f.flaky = true })

	const rounds = 40
	done, half := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { // the route goroutine
		defer wg.Done()
		defer close(done)
		for round := range rounds {
			if round == rounds/2 {
				close(half)
			}
			for i, p := range prefixes {
				if (round+i)%2 == 0 {
					announceUnicast(a, p)
				} else {
					withdrawUnicast(a, p)
				}
			}
		}
		for i, p := range prefixes {
			if i < len(prefixes)/2 {
				announceUnicast(a, p)
			} else {
				withdrawUnicast(a, p)
			}
		}
	}()
	go func() { // the unicast retry
		defer wg.Done()
		for {
			_ = a.ReconcileUnicast()
			select {
			case <-done:
				return
			default:
			}
		}
	}()
	go func() { // the restart timer
		defer wg.Done()
		<-half
		_, _ = a.SweepRetained()
	}()
	wg.Wait()

	kf.set(func(f *kernelFib) { f.flaky = false })
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast after the kernel recovered = %v", err)
	}
	for i, p := range prefixes {
		if want := i < len(prefixes)/2; kf.has(p) != want {
			t.Errorf("%s in the kernel = %v, want %v", p, kf.has(p), want)
		}
	}
	for _, p := range undelivered {
		if kf.has(p) {
			t.Errorf("%s of the earlier run is still in the kernel", p)
		}
	}
}
