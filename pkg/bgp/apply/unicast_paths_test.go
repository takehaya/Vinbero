package apply

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/fib"
)

// Two peers that announce the same prefix, each with its own next hop. The
// path of fromA is preferred: its address is the lower one, though not in
// string order.
var (
	fromA = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::9")}
	fromB = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::10")}
	hopA  = netip.MustParseAddr("fd00:1::a")
	hopB  = netip.MustParseAddr("fd00:1::b")
	hopC  = netip.MustParseAddr("fd00:1::c")

	sharedPrefix = netip.MustParsePrefix("2001:db8:9::/64")
)

func unicastFrom(src bgp.PathSource, p netip.Prefix, nextHop netip.Addr) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family:  bgp.FamilyIPv6Unicast,
		Source:  src,
		Unicast: &bgp.UnicastRoute{Prefix: p.String(), NextHop: nextHop.String()},
	}
}

func unicastWithdrawFrom(src bgp.PathSource, p netip.Prefix) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family:     bgp.FamilyIPv6Unicast,
		Source:     src,
		IsWithdraw: true,
		Unicast:    &bgp.UnicastRoute{Prefix: p.String()},
	}
}

// refusingFib is a kernelFib that refuses routes over the next hops in refuse,
// as the kernel does with a gateway it cannot reach, fails those over the next
// hops in fail with their error, and counts the writes.
type refusingFib struct {
	*kernelFib
	refuse map[netip.Addr]bool
	fail   map[netip.Addr]error
	writes int
}

func newRefusingFib(earlier ...netip.Prefix) *refusingFib {
	f := &refusingFib{kernelFib: newKernelFib(earlier...), refuse: map[netip.Addr]bool{}, fail: map[netip.Addr]error{}}
	f.onWrite = func() { f.writes++ }
	return f
}

func (f *refusingFib) Add(r fib.Route) error {
	if len(r.NextHops) == 1 && f.refuse[r.NextHops[0].Gw] {
		f.writes++
		return unix.EHOSTUNREACH
	}
	if len(r.NextHops) == 1 && f.fail[r.NextHops[0].Gw] != nil {
		f.writes++
		return f.fail[r.NextHops[0].Gw]
	}
	return f.kernelFib.Add(r)
}

func wantGateway(t *testing.T, f *refusingFib, want netip.Addr) {
	t.Helper()
	if got := f.gateway(sharedPrefix); !f.has(sharedPrefix) || got != want {
		t.Fatalf("kernel route present %v via %v, want via %v", f.has(sharedPrefix), got, want)
	}
}

// A prefix two peers announce keeps a route while either still does: a
// withdraw moves it to the path that is left, and the last one removes it.
// Which path is used does not depend on the order they arrived in.
func TestUnicastTwoPeersWithdraw(t *testing.T) {
	announce := map[bgp.PathSource]netip.Addr{fromA: hopA, fromB: hopB}
	for _, m := range unicastModes {
		for _, order := range [][2]bgp.PathSource{{fromA, fromB}, {fromB, fromA}} {
			for _, first := range []bgp.PathSource{fromA, fromB} {
				t.Run(m.name+", "+order[0].String()+" first, withdraw "+first.String(), func(t *testing.T) {
					kf := newRefusingFib()
					a := newUnicastApplier(t, kf, m.gr, zap.NewNop())
					for _, src := range order {
						a.Apply(unicastFrom(src, sharedPrefix, announce[src]))
					}
					wantGateway(t, kf, hopA)

					last, before := fromB, kf.writes
					if first == fromB {
						last = fromA
					}
					a.Apply(unicastWithdrawFrom(first, sharedPrefix))
					wantGateway(t, kf, announce[last])
					if n := kf.deleteCount(); n != 0 {
						t.Errorf("%d deletes of a prefix %s still announces, want none", n, last)
					}
					if first == fromB && kf.writes != before {
						t.Errorf("the withdraw of a path the route does not use wrote %d times", kf.writes-before)
					}

					a.Apply(unicastWithdrawFrom(last, sharedPrefix))
					if kf.has(sharedPrefix) {
						t.Error("the route is still in the kernel after the last withdraw")
					}
					if len(a.unicast.paths) != 0 || len(a.unicast.installed) != 0 {
						t.Errorf("still recorded: paths %v, installed %v", a.unicast.paths, a.unicast.installed)
					}
				})
			}
		}
	}
}

// A prefix is the same one however its host bits are spelled.
func TestUnicastPrefixIsMasked(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, netip.MustParsePrefix("2001:db8:9::7/64"), hopA))
	wantGateway(t, kf, hopA)
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	if kf.has(sharedPrefix) || len(a.unicast.paths) != 0 {
		t.Errorf("route left %v, paths %v; want neither", kf.has(sharedPrefix), a.unicast.paths)
	}
}

// Two ADD-PATH paths of one peer are two paths.
func TestUnicastAddPathWithdraw(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	one, two := bgp.PathSource{Peer: fromA.Peer, PathID: 1}, bgp.PathSource{Peer: fromA.Peer, PathID: 2}
	a.Apply(unicastFrom(two, sharedPrefix, hopB))
	a.Apply(unicastFrom(one, sharedPrefix, hopA))
	wantGateway(t, kf, hopA)
	a.Apply(unicastWithdrawFrom(one, sharedPrefix))
	wantGateway(t, kf, hopB)
}

// An UPDATE replaces the path its peer sent before, also when its next hop
// cannot be used.
func TestUnicastUpdateReplacesPeersPath(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	a.Apply(unicastFrom(fromA, sharedPrefix, hopC))
	wantGateway(t, kf, hopC)
	bad := unicastFrom(fromA, sharedPrefix, hopA)
	bad.Unicast.NextHop = "fd00:1::zz"
	a.Apply(bad)
	wantGateway(t, kf, hopB)
}

// A preferred path the kernel refuses does not keep the prefix from the other
// peer's, whichever arrives first.
func TestUnicastRefusedNextHopUsesOtherPeer(t *testing.T) {
	for name, order := range map[string][2]bgp.RouteEvent{
		"refused first": {unicastFrom(fromA, sharedPrefix, hopA), unicastFrom(fromB, sharedPrefix, hopB)},
		"refused last":  {unicastFrom(fromB, sharedPrefix, hopB), unicastFrom(fromA, sharedPrefix, hopA)},
	} {
		t.Run(name, func(t *testing.T) {
			kf := newRefusingFib()
			kf.refuse[hopA] = true
			a := newUnicastApplier(t, kf, false, zap.NewNop())
			a.Apply(order[0])
			a.Apply(order[1])
			wantGateway(t, kf, hopB)
			if pending, _ := unicastState(a, sharedPrefix); pending {
				t.Error("pending, though the prefix has a route")
			}
		})
	}
}

// A write over the preferred next hop that fails for another reason than a
// gateway the kernel refuses (here a full socket buffer) leaves the prefix on
// the next hop written and pending, so the unicast pass tries the preferred one
// again, though neither an UPDATE nor a change of the kernel's routes comes. A
// pass that ends as the one before it did shows the cause in its summary line
// and is not warned about again. Once the preferred write succeeds, the prefix
// is back on it; once the kernel refuses that gateway instead, the prefix
// stays where it is and waits for a change of the kernel's routes.
func TestUnicastTransientFailureIsRetried(t *testing.T) {
	triggers := map[string]func(t *testing.T, a *Applier){
		"on an UPDATE": func(_ *testing.T, a *Applier) { a.Apply(unicastFrom(fromA, sharedPrefix, hopA)) },
		"on a rewrite after the kernel removed the route": func(t *testing.T, a *Applier) {
			if _, err := a.kernelRouteGone(sharedPrefix); err != nil {
				t.Fatalf("kernelRouteGone = %v", err)
			}
		},
	}
	const warn = "unicast route installed over a less preferred path"
	for name, trigger := range triggers {
		for _, end := range []string{"written", "refused"} {
			t.Run(name+", then "+end, func(t *testing.T) {
				kf := newRefusingFib()
				core, logs := observer.New(zapcore.InfoLevel)
				a := newUnicastApplier(t, kf, false, zap.New(core))
				requests := countRetryRequests(a)
				a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
				if name != "on an UPDATE" {
					a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
				}
				kf.fail[hopA] = unix.ENOBUFS
				trigger(t, a)
				wantGateway(t, kf, hopB)
				if pending, _ := unicastState(a, sharedPrefix); !pending || requests.Load() != 1 {
					t.Fatalf("pending %v, requests %d; want pending and 1 request", pending, requests.Load())
				}
				var tw *TrackedWriteError
				if err := a.ReconcileUnicast(); !errors.As(err, &tw) || tw.Unicast != 1 {
					t.Fatalf("ReconcileUnicast = %v with the preferred write still failing, want 1 unicast prefix", err)
				}
				wantGateway(t, kf, hopB)
				if n := logs.FilterMessage(warn).Len(); n != 1 {
					t.Errorf("%d warnings %q, want 1", n, warn)
				}
				summary := logs.FilterMessage("write pending unicast routes").All()
				if len(summary) != 1 || !strings.Contains(summary[0].ContextMap()["last_error"].(string), unix.ENOBUFS.Error()) {
					t.Errorf("pass summary %v, want one line with the cause %v", summary, unix.ENOBUFS)
				}
				if n := logs.FilterMessage("pending unicast route installed").Len(); n != 0 {
					t.Errorf("%d lines that the pending route was installed, want none while it waits", n)
				}
				if requests.Load() != 1 {
					t.Errorf("%d requests for the pass, want the first one only", requests.Load())
				}
				delete(kf.fail, hopA)
				want := hopA
				if end == "refused" {
					kf.refuse[hopA] = true
					want = hopB
				}
				if err := a.ReconcileUnicast(); err != nil {
					t.Fatalf("ReconcileUnicast = %v", err)
				}
				wantGateway(t, kf, want)
				if pending, _ := unicastState(a, sharedPrefix); pending {
					t.Error("pending after the pass ended the retry")
				}
				if end == "refused" {
					w := logs.FilterMessage(warn).All()
					if len(w) != 2 || w[1].ContextMap()["retry"] != false {
						t.Errorf("warnings %v, want a second one without retry", w)
					}
				}
			})
		}
	}
}

// A write of a waiting prefix over the same route is warned about again when
// its errors change: here an UPDATE brings a third path, preferred to the one
// written, that fails too. The pass after it ends the same way and is not.
func TestUnicastRetryWarnsWhenCauseChanges(t *testing.T) {
	fromC := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::1")}
	kf := newRefusingFib()
	core, logs := observer.New(zapcore.WarnLevel)
	a := newUnicastApplier(t, kf, false, zap.New(core))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	kf.fail[hopA] = unix.ENOBUFS
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	kf.fail[hopC] = unix.ETIMEDOUT
	a.Apply(unicastFrom(fromC, sharedPrefix, hopC))
	_ = a.ReconcileUnicast()
	wantGateway(t, kf, hopB)
	if n := logs.FilterMessage("unicast route installed over a less preferred path").Len(); n != 2 {
		t.Errorf("%d warnings, want one per set of errors (2)", n)
	}
}

// A write of a prefix waiting for a retry that ends with the same errors over
// another route is warned about again: the warning names the route written.
func TestUnicastRetryWarnsWhenRouteChanges(t *testing.T) {
	fromD := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::20")} // fromA and fromB are preferred
	const warn = "unicast route installed over a less preferred path"
	kf := newRefusingFib()
	core, logs := observer.New(zapcore.WarnLevel)
	a := newUnicastApplier(t, kf, false, zap.New(core))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	a.Apply(unicastFrom(fromD, sharedPrefix, hopC))
	kf.fail[hopA] = unix.ENOBUFS
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	wantGateway(t, kf, hopB)
	a.Apply(unicastWithdrawFrom(fromB, sharedPrefix))
	wantGateway(t, kf, hopC)
	_ = a.ReconcileUnicast()
	w := logs.FilterMessage(warn).All()
	if len(w) != 2 || w[0].ContextMap()["nexthop"] != hopB.String() || w[1].ContextMap()["nexthop"] != hopC.String() {
		t.Fatalf("warnings %v, want one over %s and one over %s", w, hopB, hopC)
	}
	if pending, _ := unicastState(a, sharedPrefix); !pending {
		t.Error("not pending over the route written after the withdrawal")
	}
}

// An error the same write fails with again, such as one the netlink library
// raises before the kernel sees the route, is not retried: the prefix goes
// over the next path and is not pending, as with a refused gateway.
func TestUnicastLastingFailureIsNotRetried(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	kf.fail[hopA] = errors.New("gateway, source, and destination ip are not the same IP family")
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	wantGateway(t, kf, hopB)
	if pending, _ := unicastState(a, sharedPrefix); pending {
		t.Error("pending after an error a retry cannot get past")
	}
}

// When the path that is left cannot be installed, the prefix is pending: the
// unicast pass installs it, over the path that is left by then, and never
// deletes the prefix.
func TestUnicastFailedMoveToOtherPeerIsRetried(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	requests := countRetryRequests(a)
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	kf.refuse[hopB] = true
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	if pending, _ := unicastState(a, sharedPrefix); !pending || requests.Load() != 1 {
		t.Fatalf("pending %v, requests %d; want pending and 1 request", pending, requests.Load())
	}
	if err := a.ReconcileUnicast(); err == nil {
		t.Fatal("ReconcileUnicast = nil with the next hop still refused")
	}
	// The path that is left changes while it waits.
	kf.refuse[hopC] = true
	a.Apply(unicastFrom(fromB, sharedPrefix, hopC))
	clear(kf.refuse)
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	wantGateway(t, kf, hopC)
	if n := kf.deleteCount(); n != 0 {
		t.Errorf("%d deletes of an announced prefix, want none", n)
	}
}

// Two peers withdraw in turn and the removal fails each time, with a failed
// install in between: the unicast pass removes the route.
func TestUnicastPendingRemovalFollowsPaths(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	kf.set(func(f *kernelFib) { f.failDeletes = 1 })
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	kf.refuse[hopB] = true
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	kf.set(func(f *kernelFib) { f.failDeletes = 1 })
	a.Apply(unicastWithdrawFrom(fromB, sharedPrefix))
	if pending, _ := unicastState(a, sharedPrefix); !pending || !kf.has(sharedPrefix) {
		t.Fatalf("pending %v, route left %v; want the removal pending", pending, kf.has(sharedPrefix))
	}
	kf.refuse[hopB] = false
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	if kf.has(sharedPrefix) {
		t.Error("the withdrawn route is in the kernel after the unicast pass")
	}
}

// The peers that are left are chosen among by the same order when one of them
// shares the withdrawn path's next hop.
func TestUnicastSharedNextHopKeepsOrder(t *testing.T) {
	fromC := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::11")}
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	a.Apply(unicastFrom(fromC, sharedPrefix, hopA))
	wantGateway(t, kf, hopA)
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	wantGateway(t, kf, hopB)
	a.Apply(unicastWithdrawFrom(fromB, sharedPrefix))
	wantGateway(t, kf, hopA)
}

// With two next hops announced and every write failing, which of them the
// kernel holds is not certain, so the prefix is pending, and a withdraw of the
// one tried first writes the other again.
func TestUnicastAllWritesRefusedIsPending(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	kf.refuse[hopA], kf.refuse[hopB] = true, true
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	if pending, _ := unicastState(a, sharedPrefix); !pending {
		t.Error("not pending after every write failed")
	}
	clear(kf.refuse)
	before := kf.writes
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	if kf.writes != before+1 {
		t.Errorf("the withdraw wrote %d times, want 1", kf.writes-before)
	}
	wantGateway(t, kf, hopB)
}

// A failed write of the route last installed is retried too: whether the kernel
// still holds it is not known. The prefix stays pending, with one request for
// the pass, however many writes fail until one succeeds.
func TestUnicastFailedRewriteIsRetried(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	requests := countRetryRequests(a)
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	kf.refuse[hopA], kf.refuse[hopC] = true, true
	for _, hop := range []netip.Addr{hopA, hopC, hopA} {
		before := kf.writes
		a.Apply(unicastFrom(fromA, sharedPrefix, hop))
		if pending, _ := unicastState(a, sharedPrefix); !pending || requests.Load() != 1 || kf.writes != before+1 {
			t.Errorf("after the failed write via %s: pending %v, requests %d, writes %d; want pending and one of each",
				hop, pending, requests.Load(), kf.writes-before)
		}
	}
	clear(kf.refuse)
	before := kf.writes
	if err := a.ReconcileUnicast(); err != nil || kf.writes != before+1 {
		t.Errorf("ReconcileUnicast = %v with %d writes, want hopA written once", err, kf.writes-before)
	}
	wantGateway(t, kf, hopA)
}

// The sweep keeps the earlier run's route of a prefix a peer announces again:
// one this run installed as it is, also after another peer withdrew it, and
// one whose install failed until the unicast pass has replaced it. A prefix
// every peer withdrew again is not kept.
func TestUnicastSweepKeepsAnnounced(t *testing.T) {
	t.Run("one of two peers withdrew", func(t *testing.T) {
		kf := newRefusingFib(sharedPrefix)
		a := newUnicastApplier(t, kf, true, zap.NewNop())
		a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
		a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
		a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
		if swept, err := a.SweepRetained(); err != nil || swept.Unicast != 0 {
			t.Fatalf("SweepRetained = %+v, %v; want nothing removed", swept, err)
		}
		wantGateway(t, kf, hopB)
	})
	t.Run("the install failed", func(t *testing.T) {
		kf := newRefusingFib(sharedPrefix)
		a := newUnicastApplier(t, kf, true, zap.NewNop())
		requests := countRetryRequests(a)
		kf.refuse[hopA] = true
		a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
		if swept, err := a.SweepRetained(); err != nil || swept.Unicast != 0 || !kf.has(sharedPrefix) {
			t.Fatalf("SweepRetained = %+v, %v, route kept %v; want it kept", swept, err, kf.has(sharedPrefix))
		}
		if n := requests.Load(); n != 1 {
			t.Errorf("unicast retry requests after the sweep = %d, want 1", n)
		}
		kf.refuse[hopA] = false
		if err := a.ReconcileUnicast(); err != nil {
			t.Fatalf("ReconcileUnicast = %v", err)
		}
		wantGateway(t, kf, hopA)
	})
	t.Run("the install failed and the peer withdrew", func(t *testing.T) {
		kf := newRefusingFib(sharedPrefix)
		a := newUnicastApplier(t, kf, true, zap.NewNop())
		kf.refuse[hopA] = true
		a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
		kf.set(func(f *kernelFib) { f.failDeletes = 1 })
		a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
		if !kf.has(sharedPrefix) {
			t.Fatal("setup: the failed delete removed the route")
		}
		if _, err := a.SweepRetained(); err != nil || kf.has(sharedPrefix) {
			t.Fatalf("SweepRetained = %v, route kept %v; want it removed", err, kf.has(sharedPrefix))
		}
	})
}

// A withdraw that arrives after CleanupFIB does not install the other peer's
// path.
func TestCleanupFIBForgetsPaths(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	if err := a.CleanupFIB(); err != nil {
		t.Fatalf("CleanupFIB = %v", err)
	}
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	if kf.has(sharedPrefix) {
		t.Error("a withdraw installed a route after CleanupFIB")
	}
}

// unicastDemux puts an applier behind a demux in which a plugin claims
// pluginBehavior, as the daemon does.
func unicastDemux(t *testing.T, f fib.Injector) *identityRouteSource {
	t.Helper()
	src, _ := unicastDemuxFor(t, newUnicastApplier(t, f, false, zap.NewNop()))
	return src
}

// unicastDemuxFor is unicastDemux for a, and returns what releases the claim.
func unicastDemuxFor(t *testing.T, a *Applier) (src *identityRouteSource, release func()) {
	t.Helper()
	src = &identityRouteSource{}
	d := demux.New(src, nil, nil)
	claims := demux.NewClaimRegistry(nil)
	if err := claims.Claim("custom", []uint16{pluginBehavior}); err != nil {
		t.Fatal(err)
	}
	d.SetClaimRegistry(claims)
	d.SetVPNImportResolver(a.ImportVRFs)
	if _, err := d.RegisterBuiltin("applier", nil, a.Apply); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Stop)
	return src, func() {
		claims.Release("custom")
		d.RefreshBuiltinClaims()
	}
}

// The demux delivers the withdraw of one peer's path and does not deliver the
// other peer's again, so the applier has to keep the prefix itself.
func TestDemuxUnicastWithdrawKeepsOtherPeer(t *testing.T) {
	for _, gone := range []bgp.PathSource{fromA, fromB} {
		t.Run("withdraw "+gone.String(), func(t *testing.T) {
			kf := newRefusingFib()
			src := unicastDemux(t, kf)
			src.handler(unicastFrom(fromA, sharedPrefix, hopA))
			src.handler(unicastFrom(fromB, sharedPrefix, hopB))
			src.handler(unicastWithdrawFrom(gone, sharedPrefix))
			want, last := hopB, fromB
			if gone == fromB {
				want, last = hopA, fromA
			}
			wantGateway(t, kf, want)
			src.handler(unicastWithdrawFrom(last, sharedPrefix))
			if kf.has(sharedPrefix) {
				t.Error("the route is still in the kernel after the last withdraw")
			}
		})
	}
}

// A path a plugin claims takes the whole unicast prefix from the applier, the
// other peer's path included. When the claimed path goes away the other one is
// installed again.
func TestDemuxUnicastClaimWithholdsPrefix(t *testing.T) {
	kf := newRefusingFib()
	src := unicastDemux(t, kf)
	src.handler(unicastFrom(fromA, sharedPrefix, hopA))
	claimed := unicastFrom(fromB, sharedPrefix, hopB)
	claimed.EndpointBehavior = pluginBehavior
	src.handler(claimed)
	if kf.has(sharedPrefix) {
		t.Fatal("the applier kept a route for a prefix a plugin claimed")
	}
	src.handler(unicastWithdrawFrom(fromB, sharedPrefix))
	wantGateway(t, kf, hopA)
}

// The same with both paths delivered before the plugin claims either: the
// demux withdraws them one by one, and no route is left.
func TestDemuxUnicastClaimAfterBothDelivered(t *testing.T) {
	for _, taken := range []bgp.PathSource{fromA, fromB} {
		t.Run("claim "+taken.String(), func(t *testing.T) {
			kf := newRefusingFib()
			src := unicastDemux(t, kf)
			src.handler(unicastFrom(fromA, sharedPrefix, hopA))
			src.handler(unicastFrom(fromB, sharedPrefix, hopB))
			claimed := unicastFrom(taken, sharedPrefix, hopC)
			claimed.EndpointBehavior = pluginBehavior
			src.handler(claimed)
			if kf.has(sharedPrefix) {
				t.Fatal("the applier kept a route for a prefix a plugin claimed")
			}
			src.handler(unicastWithdrawFrom(taken, sharedPrefix))
			want := hopA
			if taken == fromA {
				want = hopB
			}
			wantGateway(t, kf, want)
		})
	}
}

// The install that follows the release of a claim is retried when it fails: the
// demux delivers the retained paths once.
func TestDemuxUnicastInstallAfterClaimIsRetried(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	requests := countRetryRequests(a)
	src, release := unicastDemuxFor(t, a)
	src.handler(unicastFrom(fromA, sharedPrefix, hopA))
	claimed := unicastFrom(fromB, sharedPrefix, hopB)
	claimed.EndpointBehavior = pluginBehavior
	src.handler(claimed)
	kf.refuse[hopA], kf.refuse[hopB] = true, true
	release()
	if kf.has(sharedPrefix) {
		t.Fatal("setup: the refused install left a route")
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("unicast retry requests = %d, want 1", n)
	}
	clear(kf.refuse)
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v", err)
	}
	wantGateway(t, kf, hopA)
}
