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
// left out a route it could not decode is used as it is, and is no failure.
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
	k.neigh.setManaged = func(ifindex uint32, ip net.IP, mine bool) error {
		mu.Lock()
		fail := setFails > 0
		if fail {
			setFails--
		}
		mu.Unlock()
		if fail {
			return unix.ENOMEM
		}
		return set(ifindex, ip, mine)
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
