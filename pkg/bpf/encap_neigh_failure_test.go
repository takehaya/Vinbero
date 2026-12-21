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

	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// A rule lookup that fails keeps the next hops its destination had: the
// keeper neither drops nor gives back the next hop it found through an ip
// rule. A later complete lookup replaces them, and only then is the old one
// given back. Unprivileged: the keeper's logic with fakes.
func TestEncapNeighKeeperKeepsNexthopsOfAFailedLookup(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	main := []netlink.Route{route("fc00:2::/32", "fe80::2", 2)}
	walk := []netip.Addr{d}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	gw := "fe80::7"
	var ruleErr error
	k.res.ruleGet = func(net.IP) ([]netlink.Route, error) {
		if ruleErr != nil {
			return nil, ruleErr
		}
		return []netlink.Route{route("fc00:1::/32", gw, 4)}, nil
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	old := neighKey(4, net.ParseIP("fe80::7"))
	if _, ok := k.owned[old]; !ok {
		t.Fatalf("owned = %v, want %s", k.owned, old)
	}

	ruleErr = unix.ENOBUFS
	k.setFlag(true, false)
	if err := k.pass(); err == nil {
		t.Error("a pass whose lookup failed reports no error")
	}
	if len(nt.dels) != 0 {
		t.Errorf("released %v after a failed lookup", nt.dels)
	}
	if !slices.ContainsFunc(k.dests[d], func(n NeighTarget) bool { return n.key() == old }) {
		t.Errorf("next hops of %s = %v after a failed lookup, want %s kept", d, k.dests[d], old)
	}

	ruleErr, gw = nil, "fe80::8"
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nt.dels, []string{old}) {
		t.Errorf("released = %v after a complete lookup moved the next hop, want %s", nt.dels, old)
	}
}

// A failed dump of the main table does not stop the rule lookups: a new
// destination still gets the next hop its rule lookup finds. A dump that
// left out a route it could not decode is used, and is no failure
// (TestEncapNeighKeeperKeepsNexthopsWhileARouteIsLeftOut).
func TestEncapNeighKeeperResolvesWithoutTheMainTable(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	var dumpErr error
	k.res.dumpMain = func() ([]netlink.Route, error) {
		if dumpErr != nil {
			return nil, dumpErr
		}
		return main, &netlinksub.RoutesUndecodedError{LeftOut: 1, Err: errors.New("invalid SEG6 encap")}
	}
	k.res.ruleGet = func(net.IP) ([]netlink.Route, error) {
		return []netlink.Route{route("fc00:2::/32", "fe80::7", 4)}, nil
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}

	dumpErr = errors.New("invalid SEG6 encap")
	k.Notify([]netip.Addr{netip.MustParseAddr("fc00:2::1")})
	if err := k.pass(); err == nil {
		t.Error("a pass whose main-table dump failed reports no error")
	}
	if want := neighKey(4, net.ParseIP("fe80::7")); !slices.Contains(nt.sets, want) {
		t.Errorf("managed %v with the main table unreadable, want the rule lookup's %s", nt.sets, want)
	}

	dumpErr = nil
	k.Notify([]netip.Addr{netip.MustParseAddr("fc00:1::1")})
	if err := k.pass(); err != nil {
		t.Errorf("a dump that left out one route failed the pass: %v", err)
	}
	if want := neighKey(2, net.ParseIP("fe80::1")); !slices.Contains(nt.sets, want) {
		t.Errorf("managed %v, want the main table's %s from a dump that left out one route", nt.sets, want)
	}
}

// A main-table dump that left out a route it could not decode even without
// its encapsulation may lack a destination's longest match: what the other
// routes give is added to what the destination had, and nothing is given
// back while such a route stays, with no retry, as for a route whose next
// hops cannot be read.
func TestEncapNeighKeeperKeepsNexthopsWhileARouteIsLeftOut(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/48", "fe80::1", 2), route("fc00::/16", "fe80::9", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	k.res.dumpMain = func() ([]netlink.Route, error) { // the /48 cannot be decoded
		return main[1:], &netlinksub.RoutesUndecodedError{LeftOut: 1, Err: errors.New("invalid SEG6 encap")}
	}
	for range 2 {
		if _, err := k.Sweep(); err != nil {
			t.Fatalf("a sweep with a route left out failed: %v", err)
		}
	}
	gw := neighKey(2, net.ParseIP("fe80::1"))
	if len(nt.dels) != 0 || !nt.ours[gw] {
		t.Errorf("released %v with the route that uses %s left out of the dump", nt.dels, gw)
	}
	if k.usersKnownLocked() {
		t.Error("every user counts as known while a route is left out of the dump")
	}
	d := walk[0]
	for _, want := range []string{gw, neighKey(2, net.ParseIP("fe80::9"))} {
		if !slices.ContainsFunc(k.dests[d], func(n NeighTarget) bool { return n.key() == want }) {
			t.Errorf("next hops of %s = %v with its route left out, want %s among them", d, k.dests[d], want)
		}
	}
}

// An interrupted dump of the main table may lack a destination's longest
// match: its routes are not used, so a shorter route's next hop, which no
// lookup selects, is not made managed. The destination keeps what it had.
func TestEncapNeighKeeperIgnoresAnInterruptedMainDump(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/48", "fe80::1", 2), route("fc00::/16", "fe80::9", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	for _, dumpErr := range []error{
		netlink.ErrDumpInterrupted,
		errors.Join(&netlinksub.RoutesUndecodedError{Err: errors.New("invalid SEG6 encap")}, netlink.ErrDumpInterrupted),
	} {
		k.res.dumpMain = func() ([]netlink.Route, error) { return main[1:], dumpErr }
		nt.sets = nil
		k.setFlag(true, false)
		if err := k.pass(); err == nil {
			t.Errorf("%v: a pass whose main-table dump was interrupted reports no error", dumpErr)
		}
		gw, short := neighKey(2, net.ParseIP("fe80::1")), neighKey(2, net.ParseIP("fe80::9"))
		var keys []string
		for _, nh := range k.targetsLocked() {
			keys = append(keys, nh.key())
		}
		if slices.Contains(nt.sets, short) || !slices.Equal(keys, []string{gw}) {
			t.Errorf("%v: managed %v, next hops %v; want only %s kept", dumpErr, nt.sets, keys, gw)
		}
	}
}

// A pass that fails does not lose what it was asked: a destination written
// while the main table cannot be read, and a next hop whose entry cannot be
// set, are tried again after a wait, without another event and long before
// the resweep. Unprivileged: the subscriptions are fakes.
func TestEncapNeighKeeperRetriesAFailedPass(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 3)}
	walk := []netip.Addr{}
	lt := &lockedNeighTable{nt: &fakeNeighTable{entries: map[string]netlink.Neigh{}}}
	k, _ := newFakeKeeper(t, &main, &walk, lt.nt, zap.NewNop())
	k.neigh = lt.ops()
	var mu sync.Mutex
	dumpFails, setFails := 0, 0
	k.res.dumpMain = func() ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		if dumpFails > 0 {
			dumpFails--
			return nil, unix.ENOBUFS
		}
		return main, nil
	}
	set := k.neigh.setManaged
	k.neigh.setManaged = func(ifindex uint32, ip net.IP, how neighMark) error {
		mu.Lock()
		fail := setFails > 0
		if fail {
			setFails--
		}
		mu.Unlock()
		if fail {
			return unix.ENOMEM
		}
		return set(ifindex, ip, how)
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	sub := &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), done: make(chan struct{})}
	neighs := &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}
	links := &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go k.watch(ctx, sub, neighs, links)

	managed := func(key string) bool {
		var ok bool
		lt.do(func(nt *fakeNeighTable) { _, ok = nt.entries[key] })
		return ok
	}
	for _, c := range []struct {
		what string
		dst  string
		key  string
		fail func()
	}{
		{"the main table cannot be read", "fc00:1::1", neighKey(2, net.ParseIP("fe80::1")), func() { dumpFails = 1 }},
		{"the entry cannot be set", "fc00:2::1", neighKey(3, net.ParseIP("fe80::2")), func() { setFails = 1 }},
	} {
		mu.Lock()
		c.fail()
		mu.Unlock()
		k.Notify([]netip.Addr{netip.MustParseAddr(c.dst)})
		deadline := time.Now().Add(5 * encapNeighRetryMin)
		for !managed(c.key) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %s not managed %v after the failed pass", c.what, c.key, 5*encapNeighRetryMin)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// A sweep whose walk of the maps failed, the first one included, is run
// again after a wait instead of at the next resweep.
func TestEncapNeighKeeperRetriesAFailedWalk(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	lt := &lockedNeighTable{nt: &fakeNeighTable{entries: map[string]netlink.Neigh{}}}
	k, _ := newFakeKeeper(t, &main, &walk, lt.nt, zap.NewNop())
	k.neigh = lt.ops()
	var mu sync.Mutex
	walks := 0
	k.walk = func() ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		walks++
		if walks == 1 {
			return nil, errors.New("iterate headend_v6_map: interrupted")
		}
		return slices.Clone(walk), nil
	}
	k.subRoutes = func() (*routeSub, error) {
		return &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), done: make(chan struct{})}, nil
	}
	k.subNeighs = func() (*neighSub, error) {
		return &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}, nil
	}
	k.subLinks = func() (*linkSub, error) {
		return &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := k.Run(ctx); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	deadline := time.Now().Add(5 * encapNeighRetryMin)
	for {
		var ok bool
		lt.do(func(nt *fakeNeighTable) { _, ok = nt.entries[key] })
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s not managed %v after the first walk failed", key, 5*encapNeighRetryMin)
		}
		time.Sleep(10 * time.Millisecond)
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

// A sweep whose walk failed does not lose a write it took from the queue and
// did not see: the destination joins the set all the same.
func TestEncapNeighKeeperFailedWalkKeepsWrites(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.walk = func() ([]netip.Addr, error) { return nil, errors.New("interrupted") }
	k.Notify([]netip.Addr{netip.MustParseAddr("fc00:1::1")})
	if _, err := k.Sweep(); !errors.Is(err, errNeedsSweep) {
		t.Fatalf("sweep whose walk failed: %v, want errNeedsSweep", err)
	}
	if want := []string{neighKey(2, net.ParseIP("fe80::1"))}; !slices.Equal(nt.sets, want) {
		t.Errorf("managed %v, want %v", nt.sets, want)
	}
}

// A re-probe after a carrier came back that fails is reported and left to
// the retry; one that finds the entry flushed makes it again as vinberod's.
func TestEncapNeighKeeperReprobeFailures(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	key := neighKey(2, net.ParseIP("fe80::1"))
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	set := k.neigh.setManaged
	k.neigh.setManaged = func(uint32, net.IP, neighMark) error { return unix.ENOBUFS }
	k.carrierUp(2)
	if err := k.pass(); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("pass whose re-probe failed: %v, want ENOBUFS", err)
	}
	k.neigh.setManaged = set
	nt.sets = nil
	if err := k.retryPass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nt.sets, []string{key}) {
		t.Errorf("the retry marked %v, want %s", nt.sets, key)
	}

	list := k.neigh.list
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		out, err := list(ifindex, family)
		delete(nt.entries, key)
		delete(nt.ours, key)
		return out, err
	}
	k.carrierUp(2)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[key]; !ok || !nt.ours[key] {
		t.Errorf("an entry flushed before its re-probe: present %v, vinberod's %v; want both", ok, nt.ours[key])
	}
}

// What a pass could not finish waits for the retry: a pass another event
// asks for does not take it up, so events do not shorten the wait.
func TestEncapNeighKeeperEventsDoNotHurryTheRetry(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	dumps := 0
	k.res.dumpMain = func() ([]netlink.Route, error) { dumps++; return nil, unix.ENOBUFS }
	k.Notify([]netip.Addr{d})
	if err := k.pass(); err == nil {
		t.Fatal("the failed pass reports no error")
	}
	for range 5 {
		k.Notify([]netip.Addr{d})
		if err := k.pass(); err != nil {
			t.Fatal(err)
		}
	}
	if dumps != 1 {
		t.Errorf("writes of a known destination read the main table %d times, want 1", dumps)
	}
	if err := k.retryPass(); err == nil || dumps != 2 {
		t.Errorf("the retry: %v after %d reads, want a failure and 2", err, dumps)
	}

	var r keeperRetry
	failed := errors.New("failed")
	r.done(failed, false)
	if r.c == nil || r.wait != encapNeighRetryMin {
		t.Fatalf("after a failure: %+v, want a retry in %v", r, encapNeighRetryMin)
	}
	r.done(nil, false)
	if r.c == nil {
		t.Error("a pass for an event that succeeded cancelled the retry")
	}
	for range 10 {
		r.fired()
		r.done(failed, true)
	}
	if r.wait != encapNeighRetryMax {
		t.Errorf("wait after many failures = %v, want %v", r.wait, encapNeighRetryMax)
	}
	r.done(nil, true)
	if r != (keeperRetry{}) {
		t.Errorf("after a success: %+v, want no retry", r)
	}
}

// A destination a sweep drops, and that is written while the sweep runs, goes
// back into the set with its next hops even when a failed lookup stops the
// sweep's releases before they look at it.
func TestEncapNeighKeeperRescuesWithoutReleases(t *testing.T) {
	a, b := netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 2)}
	walk := []netip.Addr{a, b}
	gw := neighKey(2, net.ParseIP("fe80::2"))
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	walk = []netip.Addr{a}
	if _, err := k.Sweep(); err != nil { // the first miss
		t.Fatal(err)
	}
	k.res.dumpMain = func() ([]netlink.Route, error) {
		k.Notify([]netip.Addr{b}) // written while the sweep runs
		return nil, unix.ENOBUFS  // and a's lookup fails
	}
	targets, err := k.Sweep()
	if !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("sweep whose dump failed: %v, want ENOBUFS", err)
	}
	if !slices.ContainsFunc(targets, func(t NeighTarget) bool { return t.key() == gw }) {
		t.Errorf("the sweep returned %v, without the next hop %s it kept", targets, gw)
	}
	k.mu.Lock()
	got, in := k.dests[b]
	_, wanted := k.wanted[gw]
	k.mu.Unlock()
	if !in || !slices.ContainsFunc(got, func(t NeighTarget) bool { return t.key() == gw }) || !wanted {
		t.Errorf("the written destination %s: in the set %v with %v, next hop wanted %v; want it back with %s", b, in, got, wanted, gw)
	}
	if _, ok := nt.entries[gw]; !ok {
		t.Errorf("%s was given back", gw)
	}
}

// A carrier re-probe that ran on one device is not repeated because another
// device's entries could not be listed: only that device's re-probe is left
// to the retry.
func TestEncapNeighKeeperRetriesOnlyFailedReprobes(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:3::/32", "fe80::3", 3)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:3::1")}
	a, b := neighKey(2, net.ParseIP("fe80::1")), neighKey(3, net.ParseIP("fe80::3"))
	failed := func(ifindex int, ip string) netlink.Neigh {
		return netlink.Neigh{
			LinkIndex: ifindex, IP: net.ParseIP(ip), State: netlink.NUD_FAILED,
			Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED,
		}
	}
	nt := &fakeNeighTable{
		entries: map[string]netlink.Neigh{a: failed(2, "fe80::1"), b: failed(3, "fe80::3")},
		ours:    map[string]bool{a: true, b: true},
	}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	list := k.neigh.list
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		if ifindex == 3 {
			return nil, unix.ENOBUFS
		}
		return list(ifindex, family)
	}
	k.carrierUp(2)
	k.carrierUp(3)
	nt.sets = nil
	if err := k.pass(); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("pass whose list failed: %v, want ENOBUFS", err)
	}
	if !slices.Equal(nt.sets, []string{a}) {
		t.Fatalf("the pass marked %v, want %s", nt.sets, a)
	}
	k.neigh.list = list
	nt.sets = nil
	if err := k.retryPass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nt.sets, []string{b}) {
		t.Errorf("the retry marked %v, want only %s, whose device could not be listed", nt.sets, b)
	}

	// A re-probe left to the retry that another carrier event runs first is
	// not run again by the retry.
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		if ifindex == 3 {
			return nil, unix.ENOBUFS
		}
		return list(ifindex, family)
	}
	k.carrierUp(3)
	if err := k.pass(); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("pass whose list failed: %v, want ENOBUFS", err)
	}
	k.neigh.list = list
	k.carrierUp(3)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	nt.sets = nil
	if err := k.retryPass(); err != nil {
		t.Fatal(err)
	}
	if len(nt.sets) != 0 {
		t.Errorf("the retry marked %v, which a later pass had re-probed already", nt.sets)
	}
}

// A carrier re-probe reads the entry again right before it marks it: one
// that someone replaced since the list with a managed entry without
// extern_learn (the kernel keeps the protocol of the entry it replaces) is
// left as it is, so it does not become vinberod's again and is not deleted,
// and is no longer the keeper's: made again after a delete only while the
// set uses it.
func TestEncapNeighKeeperReprobeRereadsTheEntry(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	key := neighKey(2, net.ParseIP("fe80::1"))
	nt := &fakeNeighTable{
		entries: map[string]netlink.Neigh{key: {
			LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_FAILED,
			Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED,
		}},
		ours: map[string]bool{key: true},
	}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	list := k.neigh.list
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		out, err := list(ifindex, family)
		nt.entries[key] = netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1"), FlagsExt: netlink.NTF_EXT_MANAGED}
		return out, err
	}
	k.carrierUp(2)
	nt.sets = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if len(nt.sets) != 0 || nt.entries[key].Flags&netlink.NTF_EXT_LEARNED != 0 {
		t.Errorf("marked %v, entry %+v; want the replaced entry left as it is", nt.sets, nt.entries[key])
	}
	if _, owned := k.owned[key]; owned {
		t.Error("the keeper still owns the entry someone replaced")
	}
}

// A carrier re-probe that finds the entry no longer managed when it reads it
// again (flushed and learned again as a dynamic entry since the list) makes it
// managed again, as a pass does with any entry that is not managed, instead of
// counting the re-probe as done.
func TestEncapNeighKeeperReprobeRemakesAnUnmanagedEntry(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	key := neighKey(2, net.ParseIP("fe80::1"))
	nt := &fakeNeighTable{
		entries: map[string]netlink.Neigh{key: {
			LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_FAILED,
			Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED,
		}},
		ours: map[string]bool{key: true},
	}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	list := k.neigh.list
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		out, err := list(ifindex, family)
		nt.entries[key] = netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_STALE}
		delete(nt.ours, key)
		return out, err
	}
	k.carrierUp(2)
	nt.sets = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nt.sets, []string{key}) || !neighManaged(nt.entries[key]) || !nt.ours[key] {
		t.Errorf("marked %v, entry %+v; want the dynamic entry made managed and vinberod's again", nt.sets, nt.entries[key])
	}
	if _, owned := k.owned[key]; !owned {
		t.Error("the keeper does not own the entry it made managed again")
	}
}

// A destination a sweep drops and then rescues keeps the carrier re-probe of
// its next hop: the sweep took the device's carrier event and ran the
// re-probe without the destination's next hop, which the keeper does not own
// (a BUM flood slot made it), so the next pass runs it.
func TestEncapNeighKeeperRescueKeepsTheReprobe(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::3", 3)}
	a, b := netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")
	walk := []netip.Addr{a, b}
	key := neighKey(3, net.ParseIP("fe80::3"))
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{key: { // unresolved, someone else's
		LinkIndex: 3, IP: net.ParseIP("fe80::3"), State: netlink.NUD_FAILED,
		Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED,
	}}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	walk = []netip.Addr{a}
	if _, err := k.Sweep(); err != nil { // b missed once
		t.Fatal(err)
	}
	k.carrierUp(3)
	dump := k.res.dumpMain
	k.res.dumpMain = func() ([]netlink.Route, error) {
		k.Notify([]netip.Addr{b}) // written again after the walk: rescued
		return dump()
	}
	if _, err := k.Sweep(); err != nil { // b missed twice, dropped, rescued
		t.Fatal(err)
	}
	if _, in := k.dests[b]; !in {
		t.Fatal("the destination written during the sweep was not rescued")
	}
	k.res.dumpMain = dump
	if _, owned := k.owned[key]; owned || slices.Contains(nt.sets, key) {
		t.Fatalf("owned %v, marked %v: want someone else's entry, not re-probed by the sweep", owned, nt.sets)
	}
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(nt.sets, key) {
		t.Errorf("marked %v after the rescue, want %s re-probed", nt.sets, key)
	}
}

// A carrier that comes back on a device whose only next hop a route left,
// and which the keeper keeps through the release grace, re-probes that
// entry: a route that takes it back finds it managed and would not.
func TestEncapNeighKeeperReprobesAnIdleNexthop(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !k.hasNexthopsOn(2) {
		t.Fatal("a carrier coming back on the device of a kept entry is ignored")
	}
	k.carrierUp(2)
	nt.sets = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if key := neighKey(2, net.ParseIP("fe80::1")); !slices.Equal(nt.sets, []string{key}) {
		t.Errorf("marked %v after the carrier came back, want %s re-probed", nt.sets, key)
	}
}

// An entry a route left that the carrier loss flushed is made again when the
// carrier comes back, so that it is resolved through the release grace: a
// route that takes it back finds it ready.
func TestEncapNeighKeeperRemakesAFlushedIdleNexthop(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // the carrier loss flushed it
	delete(nt.ours, key)
	k.carrierUp(2)
	nt.sets = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[key]; !ok || !nt.ours[key] {
		t.Errorf("marked %v; want the flushed %s made again as the keeper's", nt.sets, key)
	}
	if _, owned := k.owned[key]; !owned {
		t.Error("the keeper does not own the entry it made again")
	}
}

// An entry a route left that the keeper still keeps through the release
// grace is made again when it is deleted with its link up: a route that takes
// the next hop back within the grace would otherwise find it unresolved.
func TestEncapNeighKeeperRemakesADeletedIdleNexthop(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // flushed, the link staying up
	delete(nt.ours, key)
	k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1")}}, nil, func() {})
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[key]; !ok || !nt.ours[key] {
		t.Errorf("want the deleted %s made again as the keeper's", key)
	}
	if _, owned := k.owned[key]; !owned {
		t.Error("the keeper does not own the entry it made again")
	}
}

// A deleted entry the set still used when the delete came is made again
// when a route change in the same pass leaves it, as one already left.
func TestEncapNeighKeeperRemakesADeletedNexthopARouteLeaves(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // flushed, the link staying up
	delete(nt.ours, key)
	k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1")}}, nil, func() {})
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // within the debounce
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[key]; !ok || !nt.ours[key] {
		t.Errorf("want the deleted %s made again as the keeper's", key)
	}
}

// After the neighbour subscription comes back, an entry a route left that
// was deleted while the subscription was down is made again.
func TestEncapNeighKeeperRemakesAnIdleNexthopDeletedWhileUnsubscribed(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	k.neighSt = netlinksub.New(zap.NewNop(), "test")
	k.subNeighs = func() (*neighSub, error) {
		return &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}, nil
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // flushed while unsubscribed: no event
	delete(nt.ours, key)
	if sub, _ := k.retryNeighSub(func() {}); sub == nil {
		t.Fatal("no subscription")
	}
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[key]; !ok || !nt.ours[key] {
		t.Errorf("want the deleted %s made again as the keeper's", key)
	}
}

// A deleted entry the set used, which the pass could not make again, is
// still made again by the retry once a route left it.
func TestEncapNeighKeeperRemakesADeletedNexthopAfterAFailedPass(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // flushed, the link staying up
	delete(nt.ours, key)
	k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1")}}, nil, func() {})
	set := k.neigh.setManaged
	k.neigh.setManaged = func(uint32, net.IP, neighMark) error { return unix.ENOBUFS }
	if err := k.pass(); err == nil {
		t.Fatal("the pass made the entry again with every change failing")
	}
	k.neigh.setManaged = set
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // before the retry
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[key]; !ok || !nt.ours[key] {
		t.Errorf("want the deleted %s made again as the keeper's", key)
	}
}

// An owned entry no destination uses that someone replaced with one that is
// not managed (a dynamic one included) is no longer the keeper's: it is
// neither taken over nor deleted.
func TestEncapNeighKeeperLeavesAReplacedIdleNexthop(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	nt.entries[key] = netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_REACHABLE}
	delete(nt.ours, key)
	clock = clock.Add(encapNeighReleaseGrace)
	k.regoneAllOwned() // the neighbour subscription came back
	k.carrierUp(2)
	k.setFlag(true, false)
	nt.sets = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(nt.sets, key) || len(nt.dels) != 0 {
		t.Errorf("marked %v, deleted %v; want the replaced %s left alone", nt.sets, nt.dels, key)
	}
	if _, owned := k.owned[key]; owned {
		t.Error("the keeper still owns the replaced entry")
	}
}

// An owned entry no destination uses whose device went is forgotten, not
// made again at every retry.
func TestEncapNeighKeeperForgetsAnIdleNexthopWhoseDeviceWent(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // device 2 went, and its entries with it
	delete(nt.ours, key)
	k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1")}}, nil, func() {})
	set := k.neigh.setManaged
	k.neigh.setManaged = func(ifindex uint32, ip net.IP, how neighMark) error {
		if ifindex == 2 {
			return unix.ENODEV
		}
		return set(ifindex, ip, how)
	}
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if _, owned := k.owned[key]; owned {
		t.Error("the keeper still owns an entry of a device that went")
	}
	if k.recheck {
		t.Error("a retry is pending for an entry of a device that went")
	}
}

// An idle kept entry found missing is made again only if it is still
// missing: a dynamic one the kernel learned since the read is not taken
// over, as the keeper would delete it once its wait ends.
func TestEncapNeighKeeperDoesNotTakeAnEntryLearnedAfterTheRead(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // flushed
	delete(nt.ours, key)
	k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1")}}, nil, func() {})
	get := k.neigh.get
	k.neigh.get = func(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
		n, ok, err := get(ifindex, ip)
		if neighKey(ifindex, ip) == key && !ok { // learned right after this read
			nt.entries[key] = netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_REACHABLE}
		}
		return n, ok, err
	}
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if nt.ours[key] {
		t.Errorf("took over the entry learned after the read: %+v", nt.entries[key])
	}
	if _, owned := k.owned[key]; owned {
		t.Error("the keeper still owns an entry someone else made")
	}
}

// A kept entry someone replaced with their own managed or static entry while
// the set used it is no longer the keeper's: once a route leaves it and its
// owner deletes it, the keeper does not make it again.
func TestEncapNeighKeeperForgetsAWantedEntrySomeoneReplaced(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.ours, key) // another controller's managed entry now
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, owned := k.owned[key]; owned {
		t.Fatal("the keeper still owns the entry someone replaced")
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // the route leaves fe80::1 on 2
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	delete(nt.entries, key) // its owner deletes it
	k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1")}}, nil, func() {})
	nt.sets = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(nt.sets, key) {
		t.Errorf("made %s again, which no destination uses and someone else made", key)
	}
}

// On an IPv6 tunnel a neighbour update carries the tunnel's remote for its
// address. A deleted entry a route left that the keeper keeps through its
// wait is still made again.
func TestEncapNeighKeeperRemakesADeletedIdleNexthopOnATunnel(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::5", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	var encapErr error
	k.linkEncap = func(ifindex int) (string, error) {
		if encapErr != nil {
			return "", encapErr
		}
		if ifindex == 2 {
			return "tunnel6", nil
		}
		return "ether", nil
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3), route("fc00:2::/32", "fe80::5", 2)} // fe80::1 left
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))                                 // flushed, the link staying up
	for i, remote := range []string{"2001:db8::9", "fe80::5", "2001:db8::9"} { // the tunnel's remote, maybe another next hop's address
		if i == 2 {
			encapErr = unix.ENOBUFS // the device's type cannot be read: counts as a tunnel
		}
		delete(nt.entries, key)
		delete(nt.ours, key)
		k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
			Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP(remote)}}, nil, func() {})
		if err := k.pass(); err != nil {
			t.Fatal(err)
		}
		if _, ok := nt.entries[key]; !ok || !nt.ours[key] {
			t.Errorf("remote %s: want the deleted %s made again as the keeper's", remote, key)
		}
	}
}

// A next hop the set keeps on a device that went (its destination's lookup
// fails, so it keeps what it had) is neither an error nor retried, and is
// dropped from the set: the device took its entries with it, and a device
// made later may take its index.
func TestEncapNeighKeeperDropsANexthopWhoseDeviceWent(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	d := netip.MustParseAddr("fc00:1::1")
	walk := []netip.Addr{d}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	delete(nt.entries, key) // device 2 went, and its entries with it
	delete(nt.ours, key)
	set, list := k.neigh.setManaged, k.neigh.list
	k.neigh.setManaged = func(ifindex uint32, ip net.IP, how neighMark) error {
		if ifindex == 2 {
			return unix.ENODEV
		}
		return set(ifindex, ip, how)
	}
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		if ifindex == 2 {
			return nil, unix.ENODEV
		}
		return list(ifindex, family)
	}
	k.res.dumpMain = func() ([]netlink.Route, error) { return nil, unix.ENOBUFS } // the destination keeps fe80::1
	k.setFlag(true, false)
	if err := k.pass(); !errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.ENODEV) {
		t.Fatalf("pass: %v, want only the failed lookup", err)
	}
	if ts := k.dests[d]; slices.ContainsFunc(ts, func(x NeighTarget) bool { return x.key() == key }) {
		t.Errorf("next hops %v: %s, on a device that went, is still in the set", ts, key)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)}
	k.res.dumpMain = func() ([]netlink.Route, error) { return main, nil }
	k.setFlag(true, false)
	if err := k.retryPass(); err != nil {
		t.Fatalf("retryPass: %v", err)
	}
	if k.recheck {
		t.Error("a retry is pending for a next hop whose device went")
	}
}

// A kept entry someone replaced just before a route left it is no longer the
// keeper's once a resolution of the whole set reads it: deleted by its new
// owner during the release grace, it is not made again.
func TestEncapNeighKeeperForgetsAnIdleEntrySomeoneReplaced(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	nt.entries[key] = netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_PERMANENT}
	delete(nt.ours, key)                                       // someone else's static entry now
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // and the route leaves it
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, owned := k.owned[key]; owned {
		t.Fatal("the keeper still owns the entry someone replaced")
	}
	delete(nt.entries, key) // its owner deletes it
	k.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1")}}, nil, func() {})
	nt.sets = nil
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(nt.sets, key) {
		t.Errorf("made %s again, which no destination uses and someone else made", key)
	}
}

// A whole resolution that cannot read an idle kept entry to see whether
// someone replaced it fails, and its retry reads it again.
func TestEncapNeighKeeperRetriesAFailedReadOfAnIdleEntry(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	key := neighKey(2, net.ParseIP("fe80::1"))
	nt.entries[key] = netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_PERMANENT}
	delete(nt.ours, key)                                       // someone else's static entry now
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 3)} // and the route leaves it
	get := k.neigh.get
	failed := false
	k.neigh.get = func(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
		if neighKey(ifindex, ip) == key && !failed {
			failed = true
			return neighEntry{}, false, unix.ENOBUFS
		}
		return get(ifindex, ip)
	}
	k.setFlag(true, false)
	if err := k.pass(); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("pass: %v, want the failed read", err)
	}
	if err := k.retryPass(); err != nil {
		t.Fatal(err)
	}
	if _, owned := k.owned[key]; owned {
		t.Error("the retry did not read the idle entry again: still owned")
	}
}
