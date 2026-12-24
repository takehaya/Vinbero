package bpf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// A destination whose resolution failed is resolved again by the next
// pass, with no event asking for it, until a lookup answers.
func TestEncapNeighKeeperRetriesFailedResolution(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	var walk []netip.Addr
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	var dumpErr error
	dumps := 0
	k.res.dumpMain = func() ([]netlink.Route, error) {
		dumps++
		return main, dumpErr
	}
	dumpErr = unix.ENOBUFS
	k.Notify([]netip.Addr{d})
	if err := k.pass(); err == nil {
		t.Fatal("a pass that could not read the main table reports no error")
	}
	if !k.retryPending() {
		t.Fatal("nothing left to retry after a failed resolution")
	}
	if err := k.pass(); err == nil || dumps != 2 {
		t.Fatalf("the retry: error %v after %d dumps, want a second failed resolution", err, dumps)
	}
	dumpErr = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if ts := k.dests[d]; len(ts) != 1 || ts[0].key() != "2/fe80::1" || dumps != 3 {
		t.Errorf("after the retry: next hops %v after %d dumps, want 2/fe80::1 after 3", ts, dumps)
	}
	if k.retryPending() {
		t.Error("something is left to retry after the resolution succeeded")
	}
	if err := k.pass(); err != nil || dumps != 3 {
		t.Errorf("a pass with nothing to do: %v, %d dumps; want none", err, dumps)
	}

	// A route through a nexthop object keeps the next hops but is not
	// retried: it lasts as long as the sysctl, and the resweep reads it.
	main = []netlink.Route{route("fc00:1::/32", "", 0)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if ts := k.dests[d]; len(ts) != 1 || k.retryPending() {
		t.Errorf("nexthop-object route: next hops %v, retry pending %v; want the old one kept and no retry", ts, k.retryPending())
	}
}

// A device whose neighbours could not be listed is checked again by the
// next pass, and re-probed again if its carrier had come back; a device
// that was checked is not re-probed again.
func TestEncapNeighKeeperRetriesFailedApply(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 3)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"2/fe80::1", "3/fe80::2"} {
		n := nt.entries[key]
		n.State = netlink.NUD_FAILED
		nt.entries[key] = n
	}
	ops := nt.ops()
	failDev := 2
	k.neigh.list = func(ifindex, family int) ([]netlink.Neigh, error) {
		if ifindex == failDev {
			return nil, errors.New("dump interrupted")
		}
		return ops.list(ifindex, family)
	}
	var marks []string
	k.neigh.setManaged = func(ifindex uint32, ip net.IP, proto uint8) error {
		marks = append(marks, neighKey(ifindex, ip))
		return ops.setManaged(ifindex, ip, proto)
	}
	k.carrierUp(2)
	k.carrierUp(3)
	if err := k.pass(); err == nil {
		t.Fatal("a pass that could not list a device's neighbours reports no error")
	}
	if !slices.Equal(marks, []string{"3/fe80::2"}) || !k.retryPending() {
		t.Fatalf("first pass: marked %v, retry pending %v; want 3/fe80::2 and a retry", marks, k.retryPending())
	}
	marks = nil
	failDev = 0
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(marks, []string{"2/fe80::1"}) {
		t.Errorf("the retry marked %v, want only device 2's 2/fe80::1", marks)
	}
	if k.retryPending() {
		t.Error("something is left to retry after the pass succeeded")
	}
}

// The watch retries a failed pass by itself: a destination whose lookup
// failed is resolved after the retry's wait, with no other event.
func TestEncapNeighKeeperWatchRetries(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	var walk []netip.Addr
	nt := &lockedNeighTable{nt: &fakeNeighTable{entries: map[string]netlink.Neigh{}}}
	k := NewEncapNeighKeeper(nil, zap.NewNop())
	k.walk = func() ([]netip.Addr, error) { return walk, nil }
	k.neigh = nt.ops()
	k.retryMin = 50 * time.Millisecond
	var mu sync.Mutex
	fails := 2
	k.res = resolver{
		dumpMain: func() ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			if fails > 0 {
				fails--
				return nil, unix.ENOBUFS
			}
			return main, nil
		},
		ruleGet: func(net.IP) ([]netlink.Route, error) { return nil, unix.ENETUNREACH },
	}
	routes := &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), done: make(chan struct{})}
	neighs := &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}
	links := &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); k.watch(ctx, routes, neighs, links) }()
	defer func() { cancel(); <-stopped }()

	k.Notify([]netip.Addr{d})
	deadline := time.Now().Add(5 * time.Second)
	for {
		var have bool
		nt.do(func(f *fakeNeighTable) { _, have = f.entries["2/fe80::1"] })
		if have {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the next hop is not managed 5 s after two failed resolutions")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A route message the library could not decode is a route change the watch
// did not see: the keeper resolves its whole set again.
func TestEncapNeighKeeperResolvesAgainAfterASkippedRouteMessage(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	var mu sync.Mutex
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	nt := &lockedNeighTable{nt: &fakeNeighTable{entries: map[string]netlink.Neigh{}}}
	k := NewEncapNeighKeeper(nil, zap.NewNop())
	k.walk = func() ([]netip.Addr, error) { return []netip.Addr{d}, nil }
	k.neigh = nt.ops()
	k.res = resolver{
		dumpMain: func() ([]netlink.Route, error) {
			mu.Lock()
			defer mu.Unlock()
			return main, nil
		},
		ruleGet: func(net.IP) ([]netlink.Route, error) { return nil, unix.ENETUNREACH },
	}
	routes := &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), skipped: make(chan struct{}, 1), done: make(chan struct{})}
	neighs := &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}
	links := &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); k.watch(ctx, routes, neighs, links) }()
	defer func() { cancel(); <-stopped }()

	k.Notify([]netip.Addr{d})
	managed := func(key string) func() bool {
		return func() (have bool) {
			nt.do(func(f *fakeNeighTable) { _, have = f.entries[key] })
			return have
		}
	}
	waitCond(t, "the first next hop managed", managed("2/fe80::1"))
	mu.Lock()
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2)}
	mu.Unlock()
	routes.skipped <- struct{}{}
	waitCond(t, "the changed next hop managed after a skipped route message", managed("2/fe80::2"))
}

// The retry waits min, then twice as long after each failure in a row up to
// encapNeighRetryMax, and min again once a pass succeeds.
func TestEncapNeighRetryBackoff(t *testing.T) {
	r := retryBackoff{min: encapNeighRetryMin}
	var waits []time.Duration
	for range 7 {
		r.c = nil // fired
		before := r.next
		r.settle(true)
		if before == 0 {
			before = r.min
		}
		waits = append(waits, before)
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	if !slices.Equal(waits, want) {
		t.Errorf("waits %v, want %v", waits, want)
	}
	armed := r.c
	r.settle(true)
	if r.c != armed {
		t.Error("a failure while a retry is armed armed another")
	}
	r.settle(false)
	if r.c != nil || r.next != 0 {
		t.Error("a success left the retry armed or its wait grown")
	}
}

// Run subscribes to routes, neighbours and links before its sweep reads the
// maps or a route, so a change while the sweep runs reaches the watch.
func TestEncapNeighKeeperSubscribesBeforeItReads(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	var mu sync.Mutex
	var steps []string
	step := func(s string) { mu.Lock(); steps = append(steps, s); mu.Unlock() }
	walkFn, dump := k.walk, k.res.dumpMain
	k.walk = func() ([]netip.Addr, error) { step("walk"); return walkFn() }
	k.res.dumpMain = func() ([]netlink.Route, error) { step("dump"); return dump() }
	k.subRoutes = func() (*routeSub, error) {
		step("routes")
		return &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), done: make(chan struct{})}, nil
	}
	k.subNeighs = func() (*neighSub, error) {
		step("neighbours")
		return &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}, nil
	}
	k.subLinks = func() (*linkSub, error) {
		step("links")
		return &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := k.Run(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"routes", "neighbours", "links", "walk", "dump"}; !slices.Equal(steps[:min(len(steps), 5)], want) {
		t.Errorf("Run did %v, want %v first", steps, want)
	}
}
