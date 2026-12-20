package bpf

import (
	"net"
	"net/netip"
	"slices"
	"testing"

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
