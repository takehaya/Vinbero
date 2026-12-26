package apply

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
)

// fakeResolver stands for the MainTable: the gateways each next hop resolves
// to, none when it is the gateway itself, and the next hops held. With
// unfilled set, it has no routes yet (Waits); with fillOnResolve, it has them
// from the next Resolve on, as a copy filled while a write resolves.
type fakeResolver struct {
	mu            sync.Mutex
	via           map[netip.Addr][]fib.NextHop
	held          map[netip.Addr]int
	unfilled      bool
	fillOnResolve bool
}

func (r *fakeResolver) Waits(netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unfilled
}

func (r *fakeResolver) Hold(nh netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.held[nh]++
}

func (r *fakeResolver) Release(nh netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held[nh]--; r.held[nh] == 0 {
		delete(r.held, nh)
	}
}

func (r *fakeResolver) Resolve(nh netip.Addr) []fib.NextHop {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fillOnResolve {
		r.unfilled = false
		return nil // resolved before the copy was filled
	}
	return slices.Clone(r.via[nh])
}

func (r *fakeResolver) set(nh netip.Addr, via ...fib.NextHop) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(via) == 0 {
		delete(r.via, nh)
		return
	}
	r.via[nh] = via
}

var (
	loopback = netip.MustParseAddr("fd00:ff::1") // a peer's loopback behind a router
	behind   = netip.MustParsePrefix("fd00:ff::/64")
	router1  = fib.NextHop{Gw: netip.MustParseAddr("fe80::1"), Ifindex: 7}
	router2  = fib.NextHop{Gw: netip.MustParseAddr("fe80::2"), Ifindex: 8}
	// routerG is a router with a global address, in routerNet.
	routerG   = fib.NextHop{Gw: netip.MustParseAddr("fd00:2::2"), Ifindex: 7}
	routerNet = netip.MustParsePrefix("fd00:2::/64")
)

func resolvingApplier(t *testing.T) (*Applier, *refusingFib, *fakeResolver) {
	t.Helper()
	kf := newRefusingFib()
	kf.refuse[loopback] = true // not directly connected
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	r := &fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}}
	a.setNextHopResolver(r)
	return a, kf, r
}

func wantRoute(t *testing.T, kf *refusingFib, p netip.Prefix, want ...fib.NextHop) {
	t.Helper()
	kf.mu.Lock()
	defer kf.mu.Unlock()
	r, ok := kf.routes[p]
	if !ok || !slices.Equal(r.NextHops, want) {
		t.Fatalf("kernel route of %s present %v over %+v, want over %+v", p, ok, r.NextHops, want)
	}
}

// A next hop the main table reaches over a router is resolved to the router,
// on its interface, and the route follows the route it resolves over: it
// moves when that route does, and only then; when the next hop does not
// resolve any more, the route written stays and the prefix is pending until it
// resolves again. A next hop in a connected network is the gateway as before.
func TestUnicastNextHopResolved(t *testing.T) {
	a, kf, r := resolvingApplier(t)
	requests := countRetryRequests(a)
	r.set(loopback, router1)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	wantRoute(t, kf, sharedPrefix, router1)

	connected := netip.MustParsePrefix("2001:db8:a::/64")
	a.Apply(unicastFrom(fromA, connected, hopA))
	wantRoute(t, kf, connected, fib.NextHop{Gw: hopA})

	change := func(networks []string, writes int) {
		t.Helper()
		var c netlinkwatch.MainRouteChanges
		for _, n := range networks {
			c.Changed = append(c.Changed, netip.MustParsePrefix(n))
		}
		before := kf.writes
		if err := a.kernelRoutesChanged(c); err != nil {
			t.Fatalf("kernelRoutesChanged = %v", err)
		}
		if n := kf.writes - before; n != writes {
			t.Errorf("writes after a change of %v = %d, want %d", networks, n, writes)
		}
	}
	change([]string{behind.String(), "fd00:1::/64"}, 0) // resolves as before

	r.set(loopback, router2, router1)
	change([]string{"fd00:fe::/64"}, 0) // not where the next hop is
	change([]string{behind.String()}, 1)
	wantRoute(t, kf, sharedPrefix, router2, router1)

	r.set(loopback)
	change([]string{"fd00::/16"}, 1)
	wantRoute(t, kf, sharedPrefix, router2, router1)
	if pending, _ := unicastState(a, sharedPrefix); !pending || requests.Load() != 1 {
		t.Errorf("pending %v with %d retry requests, want pending and one request", pending, requests.Load())
	}

	r.set(loopback, router1)
	change([]string{"fd00:ff::1/128"}, 1)
	wantRoute(t, kf, sharedPrefix, router1)
	if pending, _ := unicastState(a, sharedPrefix); pending {
		t.Error("still pending once the next hop resolves")
	}
}

// A change of the routes behind one next hop writes the prefixes over that
// next hop, however many prefixes go over others.
func TestUnicastResolveChangeReachesItsPrefixesOnly(t *testing.T) {
	a, kf, r := resolvingApplier(t)
	r.set(loopback, router1)
	for i := range 500 {
		a.Apply(unicastFrom(fromA, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0xa, byte(i >> 8), byte(i)}), 64), hopA))
	}
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	other := netip.MustParsePrefix("2001:db8:b::/64")
	a.Apply(unicastFrom(fromB, other, loopback))
	a.Apply(unicastFrom(fromA, other, hopA)) // preferred: the route goes over hopA

	r.set(loopback, router2)
	var written []netip.Prefix
	before := kf.writes
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Changed: []netip.Prefix{behind}}); err != nil {
		t.Fatal(err)
	}
	for p, rt := range kf.routes {
		if slices.Equal(rt.NextHops, []fib.NextHop{router2}) {
			written = append(written, p)
		}
	}
	if n := kf.writes - before; n != 1 || !slices.Equal(written, []netip.Prefix{sharedPrefix}) {
		t.Errorf("%d writes, routes over the new gateway %v; want one, of %s", n, written, sharedPrefix)
	}
	a.Apply(unicastWithdrawFrom(fromA, other))
	wantRoute(t, kf, other, router2)

	// Forgotten paths leave the index.
	a.Apply(unicastWithdrawFrom(fromB, other))
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	a.unicast.mu.Lock()
	_, indexed := a.unicast.byHop.prefixes[loopback]
	a.unicast.mu.Unlock()
	if indexed {
		t.Error("the next hop is still indexed after its last path went")
	}
}

// A route held over the gateways its next hop resolved to counts as held
// only while the kernel holds it over each of them.
func TestUnicastResolvedRouteRestored(t *testing.T) {
	a, kf, r := resolvingApplier(t)
	r.set(loopback, router1, router2)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	connected := netlinkwatch.MainRouteChanges{Connected: []netip.Prefix{behind}}
	before := kf.writes
	if err := a.kernelRoutesChanged(connected); err != nil || kf.writes != before {
		t.Fatalf("kernelRoutesChanged = %v with %d writes, want none: the kernel holds the route", err, kf.writes-before)
	}
	kf.mu.Lock()
	kf.routes[sharedPrefix] = fib.Route{Prefix: sharedPrefix, NextHops: []fib.NextHop{router1}}
	kf.mu.Unlock()
	if err := a.kernelRoutesChanged(connected); err != nil {
		t.Fatal(err)
	}
	wantRoute(t, kf, sharedPrefix, router1, router2)
}

// Against the kernel: the first next hop of a family behind a router, which
// reaches the kernel before the copy of the family is filled and is refused,
// is installed over the router once the family is listed, for IPv6 and then
// for IPv4, with the IPv6 copy kept meanwhile. The route to the next hop
// itself never resolves over its own route; a route moves with the route it
// resolves over. A next hop in a connected network is the gateway.
func TestUnicastNextHopBehindRouter_Kernel(t *testing.T) {
	dev := inTestNetns(t)
	connect(t, dev)
	connectTo(t, dev, "10.0.0.1/24")
	router := net.ParseIP("fd00:1::2")
	igp := &netlink.Route{LinkIndex: dev.Attrs().Index, Dst: mustNet(t, "fd00:ff::/48"), Gw: router, Protocol: unix.RTPROT_STATIC, Priority: 20}
	igp4 := &netlink.Route{LinkIndex: dev.Attrs().Index, Dst: mustNet(t, "192.0.2.0/24"), Gw: net.ParseIP("10.0.0.2"), Protocol: unix.RTPROT_STATIC}
	for _, r := range []*netlink.Route{igp, igp4} {
		if err := netlink.RouteAdd(r); err != nil {
			t.Fatal(err)
		}
	}
	a := newUnicastApplier(t, fib.NewKernelInjector(), false, zap.NewNop())
	stop, err := a.WatchKernelRoutes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	self := netip.PrefixFrom(loopback, 128)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	a.Apply(unicastFrom(fromA, self, loopback))
	a.Apply(unicastFrom(fromA, netip.MustParsePrefix("2001:db8:a::/64"), hopA))
	waitGateways(t, sharedPrefix, "fd00:1::2")
	waitGateways(t, self, "fd00:1::2")
	waitGateways(t, netip.MustParsePrefix("2001:db8:a::/64"), hopA.String())

	v4 := netip.MustParsePrefix("198.51.100.0/24")
	a.Apply(unicastFrom(fromA, v4, netip.MustParseAddr("192.0.2.1")))
	waitGateways(t, v4, "10.0.0.2")

	igp.Gw = net.ParseIP("fd00:1::3")
	if err := netlink.RouteReplace(igp); err != nil {
		t.Fatal(err)
	}
	waitGateways(t, sharedPrefix, "fd00:1::3")
	waitGateways(t, self, "fd00:1::3")
}

// The resolver holds each next hop a path goes over once, from the first
// path over it to the last: one set later holds those of the paths recorded
// before, and CleanupFIB releases them all.
func TestUnicastNextHopsHeld(t *testing.T) {
	kf := newRefusingFib()
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	r := &fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}}
	a.setNextHopResolver(r)
	held := func(want map[netip.Addr]int) {
		t.Helper()
		r.mu.Lock()
		defer r.mu.Unlock()
		if !maps.Equal(r.held, want) {
			t.Errorf("held %v, want %v", r.held, want)
		}
	}
	held(map[netip.Addr]int{loopback: 1})
	other := netip.MustParsePrefix("2001:db8:b::/64")
	a.Apply(unicastFrom(fromA, other, loopback))
	a.Apply(unicastFrom(fromB, other, hopA))
	held(map[netip.Addr]int{loopback: 1, hopA: 1})
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	a.Apply(unicastFrom(fromA, other, hopA)) // fromA moves off loopback
	held(map[netip.Addr]int{hopA: 1})
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	if err := a.CleanupFIB(); err != nil {
		t.Fatal(err)
	}
	held(map[netip.Addr]int{})
}

func mustNet(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// waitGateways waits until the kernel holds Vinbero's route to p over the
// gateway gw.
func waitGateways(t *testing.T, p netip.Prefix, gw string) {
	t.Helper()
	want := netip.MustParseAddr(gw)
	var got []fib.Route
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		routes, err := fib.NewKernelInjector().List()
		if err != nil {
			continue
		}
		got = routes
		for _, r := range routes {
			if r.Prefix == p && len(r.NextHops) == 1 && r.NextHops[0].Gw == want {
				return
			}
		}
	}
	t.Fatalf("kernel routes %+v, want %s over %s", got, p, gw)
}

// A route over a resolved gateway that the kernel removed without a report,
// with its link, is written again when the gateway's network is connected
// again, though the next hop is not in that network.
func TestUnicastResolvedRouteLostUnreported(t *testing.T) {
	a, kf, r := resolvingApplier(t)
	r.set(loopback, routerG)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	kf.removeOutside(sharedPrefix)
	before := kf.writes
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Connected: []netip.Prefix{routerNet}}); err != nil {
		t.Fatal(err)
	}
	wantRoute(t, kf, sharedPrefix, routerG)
	if n := kf.writes - before; n != 1 {
		t.Errorf("writes = %d, want 1", n)
	}
}

// A path the prefix prefers, which the kernel refused over the gateway its
// next hop resolved to, is tried again when that gateway's network is
// connected again, though the route written went over another path; the
// gateways it was refused over leave the index when the prefix goes. A route
// over an IPv6 link-local gateway that the kernel removed without a report
// is written again when the link-local network of that gateway's link, and
// not of another, is connected again.
func TestUnicastRefusedResolvedPathTriedAgain(t *testing.T) {
	a, kf, r := resolvingApplier(t)
	r.set(loopback, routerG)
	kf.refuse[routerG.Gw] = true // its network is gone
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	wantRoute(t, kf, sharedPrefix, fib.NextHop{Gw: hopB})

	delete(kf.refuse, routerG.Gw)
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Connected: []netip.Prefix{routerNet}}); err != nil {
		t.Fatal(err)
	}
	wantRoute(t, kf, sharedPrefix, routerG)

	r.set(loopback, router1)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	wantRoute(t, kf, sharedPrefix, router1)
	kf.removeOutside(sharedPrefix)
	linkLocal := []netip.Prefix{netip.MustParsePrefix("fe80::/64")}
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Connected: linkLocal, LinkLocal: []int{router1.Ifindex + 1}}); err != nil {
		t.Fatal(err)
	}
	kf.mu.Lock()
	_, written := kf.routes[sharedPrefix]
	kf.mu.Unlock()
	if written {
		t.Error("the link-local network of another link wrote the route")
	}
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Connected: linkLocal, LinkLocal: []int{router1.Ifindex}}); err != nil {
		t.Fatal(err)
	}
	wantRoute(t, kf, sharedPrefix, router1)

	r.set(loopback, routerG)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	a.Apply(unicastWithdrawFrom(fromB, sharedPrefix))
	a.unicast.mu.Lock()
	defer a.unicast.mu.Unlock()
	if len(a.unicast.byGateway.prefixes) != 0 || len(a.unicast.gateways) != 0 || len(a.unicast.hopVia) != 0 {
		t.Errorf("still indexed: gateways %v, resolutions %v", a.unicast.gateways, a.unicast.hopVia)
	}
}

// A change of the routes to a network that leaves what a next hop in it
// resolves to as it was writes nothing: not the route over it, nor a try of
// the path a prefix prefers that the kernel refused. A prefix written over
// another resolution meanwhile is still found when the next hop resolves
// back.
func TestUnicastUnchangedResolutionWritesNothing(t *testing.T) {
	a, kf, r := resolvingApplier(t)
	r.set(loopback, routerG)
	kf.refuse[routerG.Gw] = true
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	other := netip.MustParsePrefix("2001:db8:b::/64")
	a.Apply(unicastFrom(fromA, other, loopback))
	changed := func(writes int) {
		t.Helper()
		before := kf.writes
		if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Changed: []netip.Prefix{netip.MustParsePrefix("fd00::/16")}}); err != nil {
			t.Fatal(err)
		}
		if n := kf.writes - before; n != writes {
			t.Errorf("%d writes, want %d", n, writes)
		}
	}
	changed(2) // what the next hop resolves to is not known yet: both are tried
	changed(0)
	changed(0)

	// The table changes, a prefix is written over the new resolution, and the
	// table changes back before the change is seen.
	r.set(loopback, router2)
	third := netip.MustParsePrefix("2001:db8:c::/64")
	a.Apply(unicastFrom(fromA, third, loopback))
	wantRoute(t, kf, third, router2)
	r.set(loopback, routerG)
	delete(kf.refuse, routerG.Gw)
	changed(3)
	for _, p := range []netip.Prefix{sharedPrefix, other, third} {
		wantRoute(t, kf, p, routerG)
	}
}

// The index finds the addresses in a network, each zone of one, and forgets
// an address with its last prefix.
func TestHopIndex(t *testing.T) {
	x := newHopIndex()
	p, q := netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("2001:db8:2::/64")
	addrs := []string{"fe80::1%a", "fe80::1%b", "fd00::1", "fd00:1::1", "10.0.0.1", "::ffff:10.0.0.1"}
	for _, s := range addrs {
		x.add(netip.MustParseAddr(s), p)
	}
	x.add(netip.MustParseAddr("fd00::1"), q)
	in := func(n string) []string {
		var out []string
		x.within(netip.MustParsePrefix(n), func(a netip.Addr) { out = append(out, a.String()) })
		slices.Sort(out)
		return out
	}
	for n, want := range map[string][]string{
		"fe80::/64":         {"fe80::1%a", "fe80::1%b"},
		"fd00::/16":         {"fd00:1::1", "fd00::1"},
		"fd00::1/128":       {"fd00::1"},
		"10.0.0.0/8":        {"10.0.0.1"},
		"::ffff:0.0.0.0/96": {"::ffff:10.0.0.1"},
		"192.0.2.0/24":      nil,
	} {
		if got := in(n); !slices.Equal(got, want) {
			t.Errorf("within(%s) = %v, want %v", n, got, want)
		}
	}
	x.remove(netip.MustParseAddr("fe80::1%a"), p)
	x.remove(netip.MustParseAddr("fd00::1"), p)
	if got := in("fe80::/10"); !slices.Equal(got, []string{"fe80::1%b"}) {
		t.Errorf("after one zone went: %v", got)
	}
	if got := in("fd00::1/128"); !slices.Equal(got, []string{"fd00::1"}) {
		t.Errorf("fd00::1 still has a prefix: %v", got)
	}
	x.remove(netip.MustParseAddr("fd00::1"), q)
	x.remove(netip.MustParseAddr("fe80::1%b"), p)
	if got := in("::/0"); !slices.Equal(got, []string{"::ffff:10.0.0.1", "fd00:1::1"}) {
		t.Errorf("left = %v", got)
	}
}

// Routes that arrive before the copy of the main table is filled, over next
// hops the kernel refuses as gateways, log no error or warning each and are
// left to the listing that fills it, not to the unicast pass. The routes
// written after it share one line, and a prefix whose next hop is refused
// still is logged with its prefix and goes to the pass; one that went over a
// less preferred path meanwhile, and stays on it, gets the warning then.
func TestUnicastAwaitingCopyNotLogged(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	kf := newRefusingFib()
	stray := netip.MustParseAddr("fd00:fe::1") // resolves over nothing
	kf.refuse[loopback], kf.refuse[stray] = true, true
	a := newUnicastApplier(t, kf, false, zap.New(core))
	r := &fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}, unfilled: true}
	a.setNextHopResolver(r)
	requests := countRetryRequests(a)
	var resolving, refused []netip.Prefix
	for i := range 20 {
		p := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0xa, byte(i)}), 64)
		nh := loopback
		if i%5 == 0 {
			nh, refused = stray, append(refused, p)
		} else {
			resolving = append(resolving, p)
		}
		a.Apply(unicastFrom(fromA, p, nh))
	}
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB)) // installed over the connected path meanwhile
	wantRoute(t, kf, sharedPrefix, fib.NextHop{Gw: hopB})
	fallback := netip.MustParsePrefix("2001:db8:f::/64") // prefers stray, stays over hopB
	a.Apply(unicastFrom(fromA, fallback, stray))
	a.Apply(unicastFrom(fromB, fallback, hopB))
	wantRoute(t, kf, fallback, fib.NextHop{Gw: hopB})
	if n := logs.FilterLevelExact(zapcore.ErrorLevel).Len() + logs.FilterLevelExact(zapcore.WarnLevel).Len(); n != 0 {
		t.Fatalf("%d error or warning lines before the copy is filled: %v", n, logs.All())
	}
	if err := a.ReconcileUnicast(); err != nil || requests.Load() != 0 {
		t.Fatalf("ReconcileUnicast = %v after %d requests, want nil and none: the fill writes them", err, requests.Load())
	}
	for _, p := range slices.Concat(resolving, refused) {
		if pending, _ := unicastState(a, p); !pending {
			t.Fatalf("%s is not pending", p)
		}
	}

	r.mu.Lock()
	r.unfilled = false
	r.mu.Unlock()
	r.set(loopback, router1)
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Changed: []netip.Prefix{netip.MustParsePrefix("::/0")}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range slices.Concat(resolving, []netip.Prefix{sharedPrefix}) {
		wantRoute(t, kf, p, router1)
	}
	installs := logs.FilterMessage("install unicast route").FilterLevelExact(zapcore.ErrorLevel).All()
	var logged []string
	for _, e := range installs {
		logged = append(logged, e.ContextMap()["prefix"].(string))
	}
	var want []string
	for _, p := range refused {
		want = append(want, p.String())
	}
	slices.Sort(logged)
	slices.Sort(want)
	if !slices.Equal(logged, want) {
		t.Errorf("install errors logged for %v, want for %v", logged, want)
	}
	if n := logs.FilterMessage("wrote unicast routes again after a change of the kernel's routes").Len(); n != 1 {
		t.Errorf("%d summary lines, want 1", n)
	}
	warned := logs.FilterMessage("unicast route installed over a less preferred path").FilterLevelExact(zapcore.WarnLevel).All()
	if len(warned) != 1 || warned[0].ContextMap()["prefix"] != fallback.String() {
		t.Errorf("less preferred path warnings %v, want one for %s", warned, fallback)
	}
	wantRoute(t, kf, fallback, fib.NextHop{Gw: hopB})
	var tw *TrackedWriteError
	if err := a.ReconcileUnicast(); !errors.As(err, &tw) || tw.Unicast != len(refused) || requests.Load() == 0 {
		t.Errorf("ReconcileUnicast = %v after %d requests, want the %d refused prefixes pending for the pass", err, requests.Load(), len(refused))
	}
}

// A prefix that awaits the copy of the main table and is withdrawn, when the
// kernel's delete fails, is left to the unicast pass, which removes it.
func TestUnicastAwaitingCopyWithdrawFails(t *testing.T) {
	kf := newRefusingFib()
	kf.refuse[loopback] = true
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.setNextHopResolver(&fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}, unfilled: true})
	requests := countRetryRequests(a)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	kf.set(func(f *kernelFib) { f.failDeletes = -1 })
	a.Apply(unicastWithdrawFrom(fromA, sharedPrefix))
	if pending, _ := unicastState(a, sharedPrefix); !pending || requests.Load() != 1 {
		t.Fatalf("after the failed delete: pending %v, %d retry requests; want pending and one", pending, requests.Load())
	}
	var tw *TrackedWriteError
	if err := a.ReconcileUnicast(); !errors.As(err, &tw) || tw.Unicast != 1 {
		t.Fatalf("ReconcileUnicast = %v, want the pending removal", err)
	}
	kf.set(func(f *kernelFib) { f.failDeletes = 0 })
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast after the kernel recovered = %v", err)
	}
	if pending, _ := unicastState(a, sharedPrefix); pending {
		t.Error("still pending")
	}
}

// A copy filled while a write resolves its next hop, before the kernel
// refuses it, still leaves the prefix awaiting: the listing that filled the
// copy writes it again.
func TestUnicastAwaitingCopyFilledDuringWrite(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	kf := newRefusingFib()
	kf.refuse[loopback] = true
	a := newUnicastApplier(t, kf, false, zap.New(core))
	r := &fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}, unfilled: true, fillOnResolve: true}
	a.setNextHopResolver(r)
	requests := countRetryRequests(a)
	a.Apply(unicastFrom(fromA, sharedPrefix, loopback))
	if n := logs.Len(); n != 0 || requests.Load() != 0 {
		t.Errorf("%d warning or error lines, %d retry requests; want none: %v", n, requests.Load(), logs.All())
	}
	a.unicast.mu.Lock()
	_, awaiting := a.unicast.awaiting[sharedPrefix]
	a.unicast.mu.Unlock()
	if !awaiting {
		t.Fatal("the prefix does not await the fill")
	}
	r.mu.Lock()
	r.fillOnResolve = false
	r.mu.Unlock()
	r.set(loopback, router1)
	if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Changed: []netip.Prefix{netip.MustParsePrefix("::/0")}}); err != nil {
		t.Fatal(err)
	}
	wantRoute(t, kf, sharedPrefix, router1)
}

// unicastSets reports whether p is pending, with what cause, awaits the copy
// of the main table or is unwarned, and fails t when an awaiting prefix is
// not pending: the unicast pass counts the pending ones that do not await.
func unicastSets(t *testing.T, a *Applier, p netip.Prefix) (pending bool, cause error, awaiting, unwarned bool) {
	t.Helper()
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	cause, pending = u.pending[p]
	_, awaiting = u.awaiting[p]
	_, unwarned = u.unwarned[p]
	for q := range u.awaiting {
		if _, ok := u.pending[q]; !ok {
			t.Errorf("%s awaits the copy but is not pending", q)
		}
	}
	return pending, cause, awaiting, unwarned
}

// A prefix installed over a less preferred path, after the kernel refused a
// preferred next hop that awaits the copy of the main table and a write over
// another failed for a reason a retry can get past, is pending with the
// errors for the unicast pass and warned about once, at once. Neither the
// pass nor the fill warns again while the write ends the same way, and the
// write after the fill over the next hop the prefix prefers ends the retry.
func TestUnicastRetryWhileAwaitingCopy(t *testing.T) {
	fromC := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::1")} // preferred to fromA and fromB
	const warn = "unicast route installed over a less preferred path"
	for _, resolves := range []bool{true, false} {
		t.Run(fmt.Sprintf("the fill resolves the preferred next hop: %v", resolves), func(t *testing.T) {
			core, logs := observer.New(zapcore.WarnLevel)
			kf := newRefusingFib()
			kf.refuse[loopback] = true
			kf.fail[hopA] = unix.ENOBUFS
			a := newUnicastApplier(t, kf, false, zap.New(core))
			r := &fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}, unfilled: true}
			a.setNextHopResolver(r)
			requests := countRetryRequests(a)
			a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
			a.Apply(unicastFrom(fromC, sharedPrefix, loopback)) // unwarned: it awaits the copy
			a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
			wantGateway(t, kf, hopB)
			pending, cause, awaiting, unwarned := unicastSets(t, a, sharedPrefix)
			if !pending || !errors.Is(cause, unix.ENOBUFS) || awaiting || unwarned || requests.Load() != 1 {
				t.Fatalf("pending %v with %v, awaiting %v, unwarned %v, %d requests; want pending with %v only, 1 request",
					pending, cause, awaiting, unwarned, requests.Load(), unix.ENOBUFS)
			}
			if w := logs.FilterMessage(warn).All(); len(w) != 1 || w[0].ContextMap()["retry"] != true {
				t.Fatalf("warnings %v, want one with retry", w)
			}
			var tw *TrackedWriteError
			if err := a.ReconcileUnicast(); !errors.As(err, &tw) || tw.Unicast != 1 {
				t.Fatalf("ReconcileUnicast = %v, want the prefix pending for the pass", err)
			}
			wantGateway(t, kf, hopB)

			r.mu.Lock()
			r.unfilled = false
			r.mu.Unlock()
			if resolves {
				r.set(loopback, router1)
			}
			if err := a.kernelRoutesChanged(netlinkwatch.MainRouteChanges{Changed: []netip.Prefix{netip.MustParsePrefix("::/0")}}); err != nil {
				t.Fatal(err)
			}
			err := a.ReconcileUnicast()
			if n := logs.FilterMessage(warn).Len(); n != 1 {
				t.Errorf("%d warnings, want the first one only: %v", n, logs.All())
			}
			if n := logs.FilterMessage("install unicast route").Len(); n != 0 {
				t.Errorf("%d install errors, want none: a route was installed each time", n)
			}
			pending, _, awaiting, unwarned = unicastSets(t, a, sharedPrefix)
			if !resolves {
				if !errors.As(err, &tw) || tw.Unicast != 1 || !pending || awaiting || unwarned {
					t.Fatalf("ReconcileUnicast = %v, pending %v, awaiting %v, unwarned %v; want pending for the pass only", err, pending, awaiting, unwarned)
				}
				wantGateway(t, kf, hopB)
				return
			}
			if err != nil || pending || awaiting || unwarned {
				t.Fatalf("ReconcileUnicast = %v, pending %v, awaiting %v, unwarned %v; want none", err, pending, awaiting, unwarned)
			}
			wantRoute(t, kf, sharedPrefix, router1)
		})
	}
}

// A prefix that awaits the copy of the main table leaves it when a path it
// gets meanwhile is installed while a preferred write fails for a reason a
// retry can get past: it is pending for the unicast pass then, which counts
// it, and its withdrawal clears it from every set.
func TestUnicastAwaitingPrefixTurnsToRetry(t *testing.T) {
	kf := newRefusingFib()
	kf.refuse[loopback], kf.refuse[hopA] = true, true
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	a.setNextHopResolver(&fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}, unfilled: true})
	requests := countRetryRequests(a)
	fromC := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::1")}
	a.Apply(unicastFrom(fromC, sharedPrefix, loopback))
	a.Apply(unicastFrom(fromA, sharedPrefix, hopA))
	if pending, _, awaiting, _ := unicastSets(t, a, sharedPrefix); !pending || !awaiting {
		t.Fatalf("pending %v, awaiting %v; want both", pending, awaiting)
	}
	if err := a.ReconcileUnicast(); err != nil || requests.Load() != 0 {
		t.Fatalf("ReconcileUnicast = %v after %d requests, want nil and none", err, requests.Load())
	}
	// Still awaiting the copy, the prefix is installed over a path it gets
	// meanwhile, after a write over hopA failed for a reason a retry can get
	// past.
	delete(kf.refuse, hopA)
	kf.fail[hopA] = unix.ENOBUFS
	a.Apply(unicastFrom(fromB, sharedPrefix, hopB))
	wantGateway(t, kf, hopB)
	if pending, cause, awaiting, unwarned := unicastSets(t, a, sharedPrefix); !pending || !errors.Is(cause, unix.ENOBUFS) || awaiting || unwarned || requests.Load() != 1 {
		t.Fatalf("pending %v with %v, awaiting %v, unwarned %v, %d requests; want pending with %v only, 1 request",
			pending, cause, awaiting, unwarned, requests.Load(), unix.ENOBUFS)
	}
	var tw *TrackedWriteError
	if err := a.ReconcileUnicast(); !errors.As(err, &tw) || tw.Unicast != 1 {
		t.Fatalf("ReconcileUnicast = %v, want the prefix counted", err)
	}
	for _, src := range []bgp.PathSource{fromA, fromB, fromC} {
		a.Apply(unicastWithdrawFrom(src, sharedPrefix))
	}
	if pending, _, awaiting, unwarned := unicastSets(t, a, sharedPrefix); pending || awaiting || unwarned || kf.has(sharedPrefix) {
		t.Fatalf("after the withdrawal: pending %v, awaiting %v, unwarned %v, route %v; want none", pending, awaiting, unwarned, kf.has(sharedPrefix))
	}
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast = %v, want nil", err)
	}
}
