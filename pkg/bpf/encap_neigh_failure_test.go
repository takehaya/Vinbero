package bpf

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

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
		return main, &netlinksub.RoutesLeftOutError{LeftOut: 1, Err: errors.New("invalid SEG6 encap")}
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
