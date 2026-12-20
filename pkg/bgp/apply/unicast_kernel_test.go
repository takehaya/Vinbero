package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
)

// A route the kernel reports removed is written again at once, over the other
// path when its own next hop is gone, and is pending when no path can be
// written. A route this applier removed, or never had, is not.
func TestUnicastKernelRouteGone(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	requests := countRetryRequests(a)
	gone := func(p netip.Prefix) {
		t.Helper()
		if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Gone: []netip.Prefix{p}}); err != nil {
			t.Fatalf("kernelRoutesChanged = %v", err)
		}
	}
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))

	kf.refuse[hopA] = true
	kf.removeOutside(sharedPrefix)
	gone(sharedPrefix)
	wantGateway(t, kf, hopB)
	if n := requests.Load(); n != 0 {
		t.Errorf("unicast retry requests = %d, want none: the other path went in", n)
	}

	kf.refuse[hopB] = true
	kf.removeOutside(sharedPrefix)
	gone(sharedPrefix)
	if pending, installed := unicastState(a, sharedPrefix); !pending || installed || requests.Load() != 1 {
		t.Errorf("pending %v, installed %v, requests %d; want pending and one request", pending, installed, requests.Load())
	}

	// A prefix that is not installed by this run, but whose earlier route is
	// gone now, is written at once too.
	clear(kf.refuse)
	gone(sharedPrefix)
	wantGateway(t, kf, hopA)

	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	a.Apply(unicastWithdrawFrom(fromB, sharedPrefix))
	before := kf.writes
	gone(sharedPrefix)
	gone(netip.MustParsePrefix("2001:db8:77::/64"))
	if kf.writes != before || kf.has(sharedPrefix) {
		t.Errorf("%d writes for routes that are not installed, want none", kf.writes-before)
	}
}

// When a network becomes connected, the prefixes with a next hop in it get
// their preferred route, whatever kept it out: a refused install, a fallback to
// another path, or a removal the kernel did not report. A route the kernel still
// holds is not written, so the change can be reported any number of times.
func TestUnicastNetworkConnected(t *testing.T) {
	connected := func(networks ...string) (c netlinkwatch.MainRouteChanges) {
		for _, n := range networks {
			c.Connected = append(c.Connected, netip.MustParsePrefix(n))
		}
		return c
	}
	elsewhere := netip.MustParseAddr("fd00:2::1")
	for name, setup := range map[string]func(*Applier, *refusingFib){
		"refused install": func(a *Applier, kf *refusingFib) {
			kf.refuse[hopA] = true
			a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
		},
		"on the other path": func(a *Applier, kf *refusingFib) {
			kf.refuse[hopA] = true
			a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
			a.Apply(unicastFrom(fromB, sharedPrefix, elsewhere))
			wantGateway(t, kf, elsewhere)
		},
		"removed unseen": func(a *Applier, kf *refusingFib) {
			a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
			kf.removeOutside(sharedPrefix)
		},
	} {
		t.Run(name, func(t *testing.T) {
			kf := newRefusingFib()
			a := newUnicastApplier(t, kf, false, zap.NewNop())
			a.Apply(unicastFrom(fromA, netip.MustParsePrefix("2001:db8:a::/64"), hopA)) // the kernel keeps it
			setup(a, kf)
			clear(kf.refuse)
			change := func(c netlinkwatch.MainRouteChanges, writes int) {
				t.Helper()
				before := kf.writes
				if err := a.kernelRoutesChanged(c); err != nil {
					t.Fatalf("kernelRoutesChanged = %v", err)
				}
				if n := kf.writes - before; n != writes {
					t.Errorf("writes after %+v = %d, want %d", c, n, writes)
				}
			}
			change(connected("fd00:3::/64"), 0)
			change(connected("fd00:3::/64", "fd00:1::/64"), 1)
			wantGateway(t, kf, hopA)
			if pending, _ := unicastState(a, sharedPrefix); pending {
				t.Error("still pending after the install")
			}
			change(connected("fd00:1::/64"), 0)
		})
	}
}

// After changes were missed, every prefix is compared with the kernel: a route
// it lost meanwhile is written, over the path that is left, and one it still
// holds is not, on the preferred path or on another. The preferred path is
// tried each time, and taken once the kernel takes it.
func TestUnicastKernelChangesMissed(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, netip.MustParsePrefix("2001:db8:a::/64"), hopB))
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	kf.refuse[hopA] = true
	kf.removeOutside(sharedPrefix)
	before := kf.writes
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Missed: true}); err != nil {
		t.Fatalf("kernelRoutesChanged = %v", err)
	}
	wantGateway(t, kf, hopB)
	if n := kf.writes - before; n != 2 {
		t.Errorf("writes = %d, want 2: the lost prefix over each of its next hops", n)
	}

	var routes []fib.Route
	kf.onWrite = func() { routes = append(routes, fib.Route{}) } // writes the kernel takes
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Missed: true}); err != nil || len(routes) != 0 {
		t.Errorf("kernelRoutesChanged = %v with %d routes written, want none: the kernel holds both", err, len(routes))
	}
	wantGateway(t, kf, hopB)
	clear(kf.refuse)
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Missed: true}); err != nil {
		t.Fatalf("kernelRoutesChanged = %v", err)
	}
	wantGateway(t, kf, hopA)
}

// failingList is a refusingFib whose routes cannot be listed.
type failingList struct{ *refusingFib }

func (failingList) List() ([]fib.Route, error) { return nil, netlink.ErrDumpInterrupted }

// Without a listing, a route the kernel may still hold is not written again, and
// a pending prefix only when its next hop is in a connected network; the error asks for another call, and that one, which
// connects nothing, leaves the pending prefixes to their own retries.
func TestUnicastKernelChangesWithoutListing(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, failingList{kf}, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, netip.MustParsePrefix("2001:db8:a::/64"), hopA))
	kf.refuse[hopA] = true
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	clear(kf.refuse)
	for _, tc := range []struct {
		c      netlinkwatch.MainRouteChanges
		writes int
	}{
		{netlinkwatch.MainRouteChanges{Missed: true}, 0},
		{netlinkwatch.MainRouteChanges{Missed: true, Connected: []netip.Prefix{netip.MustParsePrefix("fd00:3::/64")}}, 0},
		{netlinkwatch.MainRouteChanges{Connected: []netip.Prefix{netip.MustParsePrefix("fd00:1::/64")}}, 1},
	} {
		before := kf.writes
		if err := a.kernelRoutesChanged(tc.c); !errors.Is(err, netlink.ErrDumpInterrupted) {
			t.Errorf("kernelRoutesChanged = %v, want the listing's error", err)
		}
		if n := kf.writes - before; n != tc.writes {
			t.Errorf("writes after %+v = %d, want %d", tc.c, n, tc.writes)
		}
	}
	wantGateway(t, kf, hopA)
}

// dropOnList is a refusingFib that loses a route, and refuses its next hop from
// then on, just before its routes are listed.
type dropOnList struct {
	*refusingFib
	lose netip.Prefix
	via  netip.Addr
}

func (f dropOnList) List() ([]fib.Route, error) {
	f.refuse[f.via] = true
	f.removeOutside(f.lose)
	return f.refusingFib.List()
}

// A route written again for its removal, and lost unreported right after, is
// restored by the listing that shows it missing.
func TestUnicastKernelRouteLostAgain(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, dropOnList{kf, sharedPrefix, hopA}, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	kf.removeOutside(sharedPrefix)
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Gone: []netip.Prefix{sharedPrefix}, Missed: true}); err != nil {
		t.Fatalf("kernelRoutesChanged = %v", err)
	}
	wantGateway(t, kf, hopB)
}

// One interface can carry many prefixes: its loss is one log line, and each
// prefix is tried once, also when its network is connected again by then.
func TestUnicastKernelChangesLogOnce(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.New(core))
	prefixes := []netip.Prefix{sharedPrefix, netip.MustParsePrefix("2001:db8:a::/64"), netip.MustParsePrefix("2001:db8:b::/64")}
	for _, p := range prefixes {
		a.Apply(unicastFrom(fromA, p, hopA))
		kf.removeOutside(p)
	}
	kf.refuse[hopA] = true
	logs.TakeAll()
	before := kf.writes
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{
		Gone:      prefixes,
		Connected: []netip.Prefix{netip.MustParsePrefix("fd00:1::/64")},
	}); err != nil {
		t.Fatalf("kernelRoutesChanged = %v", err)
	}
	if n := kf.writes - before; n != len(prefixes) {
		t.Errorf("writes = %d, want one for each of %d prefixes", n, len(prefixes))
	}
	lines := logs.TakeAll()
	if len(lines) != 1 || lines[0].Level != zapcore.WarnLevel || lines[0].ContextMap()["failed"] != int64(len(prefixes)) {
		t.Errorf("log lines = %+v, want one warning with %d failures", lines, len(prefixes))
	}
}

// Refusals that leave the kernel's routes as they were, as fib wraps them.
func TestGatewayRefused(t *testing.T) {
	for err, want := range map[error]bool{
		unix.EHOSTUNREACH: true, unix.ENETUNREACH: true, unix.ENETDOWN: true, unix.EINVAL: true,
		unix.ENOBUFS: false, errAddFailed: false,
	} {
		if got := gatewayRefused(fmt.Errorf("fib: add route: %w", err)); got != want {
			t.Errorf("gatewayRefused(%v) = %v, want %v", err, got, want)
		}
	}
}

// inTestNetns runs the test on its thread in a fresh network namespace with the
// interface up0 up. Needs root.
func inTestNetns(t *testing.T) netlink.Link {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (network namespace)")
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	created, err := netns.New()
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = orig.Close()
		_ = created.Close()
		runtime.UnlockOSThread()
	})
	dev := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "up0"}}
	if err := netlink.LinkAdd(dev); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(dev); err != nil {
		t.Fatal(err)
	}
	return dev
}

// connect gives dev an address in hopA's network, which makes it connected.
func connect(t *testing.T, dev netlink.Link) {
	t.Helper()
	connectTo(t, dev, "fd00:1::1/64")
}

func connectTo(t *testing.T, dev netlink.Link, address string) {
	t.Helper()
	addr, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	addr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(dev, addr); err != nil {
		t.Fatal(err)
	}
}

// waitKernelRoute waits until sharedPrefix is, or is not, in the kernel's main
// table.
func waitKernelRoute(t *testing.T, want bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		routes, err := fib.NewKernelInjector().List()
		has := false
		for _, r := range routes {
			has = has || r.Prefix == sharedPrefix
		}
		if err == nil && has == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("route in the kernel = %v (%v), want %v", has, err, want)
		}
	}
}

// Against the kernel, and without any retry: a route whose next hop is not
// connected yet goes in once it is, one the kernel drops with its interface
// comes back with it, also when the kernel does not report the removal, and one
// another program removes is put back. After stop nothing is written any more.
func TestWatchKernelRoutes(t *testing.T) {
	dev := inTestNetns(t)
	a := newUnicastApplier(t, fib.NewKernelInjector(), false, zap.NewNop())
	stop, err := a.WatchKernelRoutes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	waitKernelRoute(t, false)
	connect(t, dev)
	waitKernelRoute(t, true)

	flap := func() {
		t.Helper()
		if err := netlink.LinkSetDown(dev); err != nil {
			t.Fatal(err)
		}
		waitKernelRoute(t, false)
		if err := netlink.LinkSetUp(dev); err != nil {
			t.Fatal(err)
		}
		connect(t, dev)
		waitKernelRoute(t, true)
	}
	flap()
	const quiet = "/proc/sys/net/ipv6/route/skip_notify_on_dev_down"
	if err := os.WriteFile(quiet, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	flap()

	if err := fib.NewKernelInjector().Delete(sharedPrefix); err != nil {
		t.Fatal(err)
	}
	waitKernelRoute(t, true)

	// A pending prefix and one the kernel loses: neither is written after stop.
	waiting := netip.MustParsePrefix("2001:db8:a::/64")
	a.Apply(unicastFrom(fromA, waiting, netip.MustParseAddr("fd00:7::2")))
	stop()
	if err := fib.NewKernelInjector().Delete(sharedPrefix); err != nil {
		t.Fatal(err)
	}
	connectTo(t, dev, "fd00:7::1/64")
	time.Sleep(200 * time.Millisecond)
	routes, err := fib.NewKernelInjector().List()
	if err != nil || len(routes) != 0 {
		t.Errorf("routes after stop = %v (%v), want none", routes, err)
	}
}
