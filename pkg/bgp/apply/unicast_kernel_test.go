package apply

import (
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
)

// A route the kernel reports removed is written again at once, over the other
// path when its own next hop is gone, and is pending when no path can be
// written. A route this applier removed, or never had, is not.
func TestUnicastKernelRouteGone(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	requests := countRetryRequests(a)
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))

	kf.refuse[hopA] = true
	kf.removeOutside(sharedPrefix)
	a.kernelRouteGone(sharedPrefix)
	wantGateway(t, kf, hopB)
	if n := requests.Load(); n != 0 {
		t.Errorf("unicast retry requests = %d, want none: the other path went in", n)
	}

	kf.refuse[hopB] = true
	kf.removeOutside(sharedPrefix)
	a.kernelRouteGone(sharedPrefix)
	if pending, installed := unicastState(a, sharedPrefix); !pending || installed || requests.Load() != 1 {
		t.Errorf("pending %v, installed %v, requests %d; want pending and one request", pending, installed, requests.Load())
	}

	clear(kf.refuse)
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	a.Apply(unicastWithdrawFrom(fromB, sharedPrefix))
	before := kf.writes
	a.kernelRouteGone(sharedPrefix)
	a.kernelRouteGone(netip.MustParsePrefix("2001:db8:77::/64"))
	if kf.writes != before || kf.has(sharedPrefix) {
		t.Errorf("%d writes for routes that are not installed, want none", kf.writes-before)
	}
}

// A network that is connected again gets the routes with a next hop in it,
// whatever kept them out: a refused install, a fallback to another path, or a
// removal the kernel did not report.
func TestUnicastNetworkConnected(t *testing.T) {
	network := netip.MustParsePrefix("fd00:1::/64")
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
			other := netip.MustParsePrefix("2001:db8:a::/64")
			a.Apply(unicastFrom(fromA, other, elsewhere))
			setup(a, kf)
			clear(kf.refuse)
			before := kf.writes
			a.networkConnected(netip.MustParsePrefix("fd00:3::/64"))
			a.networkConnected(netip.MustParsePrefix("::/0"))
			if kf.writes != before {
				t.Errorf("%d writes for a network without a next hop, or a default route; want none", kf.writes-before)
			}
			a.networkConnected(network)
			wantGateway(t, kf, hopA)
			if kf.writes != before+1 {
				t.Errorf("writes = %d, want 1: only the prefix with a next hop in the network", kf.writes-before)
			}
			if pending, _ := unicastState(a, sharedPrefix); pending {
				t.Error("still pending after the install")
			}
		})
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
	addr, err := netlink.ParseAddr("fd00:1::1/64")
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

	stop()
	if err := fib.NewKernelInjector().Delete(sharedPrefix); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	waitKernelRoute(t, false)
}
