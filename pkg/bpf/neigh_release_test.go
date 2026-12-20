package bpf

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// runFakeKeeper runs k as Run does, on subscriptions that deliver nothing.
func runFakeKeeper(t *testing.T, k *EncapNeighKeeper) {
	t.Helper()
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
	t.Cleanup(cancel)
	if err := k.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

// A keeper that starts takes over the managed entries an earlier vinberod
// made (neighProtocol) and gives back those nothing uses: not one it uses
// itself, not one the BUM flood slots hold, not one someone else made
// managed.
func TestEncapNeighKeeperGivesBackAnEarlierRunsEntries(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	managed := func(ifindex int, ip string) netlink.Neigh {
		return netlink.Neigh{LinkIndex: ifindex, IP: net.ParseIP(ip), Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED}
	}
	used, stale, bum, foreign := "2/fe80::1", "5/fe80::9", "5/fe80::b", "5/fe80::a"
	lt := &lockedNeighTable{nt: &fakeNeighTable{
		entries: map[string]netlink.Neigh{
			used: managed(2, "fe80::1"), stale: managed(5, "fe80::9"),
			bum: managed(5, "fe80::b"), foreign: managed(5, "fe80::a"),
		},
		ours: map[string]bool{used: true, stale: true, bum: true},
	}}
	bumNeighClaims.Store(bum, struct{}{})
	t.Cleanup(func() { bumNeighClaims.Delete(bum) })
	k, _ := newFakeKeeper(t, &main, &walk, lt.nt, zap.NewNop())
	k.neigh = lt.ops()
	runFakeKeeper(t, k)
	lt.do(func(nt *fakeNeighTable) {
		if !slices.Equal(nt.dels, []string{stale}) {
			t.Errorf("gave back %v, want only the earlier run's unused %s", nt.dels, stale)
		}
	})
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.owned[used]; !ok {
		t.Errorf("owned = %v, want the earlier run's %s it uses", k.owned, used)
	}
}

// A next hop the BUM flood slots give up (ReleaseNeighResolved) is given
// back by the keeper's next pass or sweep, unless an encapsulation uses it,
// the slots claim it again first, or someone else made its entry.
func TestEncapNeighKeeperGivesBackWhatTheBUMSlotsRelease(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	managed := func(ifindex int, ip string) netlink.Neigh {
		return netlink.Neigh{LinkIndex: ifindex, IP: net.ParseIP(ip), Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED}
	}
	used, unused, again, foreign := "2/fe80::1", "5/fe80::9", "5/fe80::b", "5/fe80::a"
	nt := &fakeNeighTable{
		entries: map[string]netlink.Neigh{
			used: managed(2, "fe80::1"), unused: managed(5, "fe80::9"),
			again: managed(5, "fe80::b"), foreign: managed(5, "fe80::a"),
		},
		ours: map[string]bool{used: true, unused: true, again: true},
	}
	for _, key := range []string{used, unused, again, foreign} {
		bumNeighClaims.Store(key, struct{}{})
	}
	t.Cleanup(func() {
		for _, key := range []string{used, unused, again, foreign} {
			bumNeighClaims.Delete(key)
			bumNeighReleased.Delete(key)
		}
	})
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("gave back %v while the BUM slots hold them", nt.dels)
	}
	ReleaseNeighResolved(2, net.ParseIP("fe80::1"))
	ReleaseNeighResolved(5, net.ParseIP("fe80::9"))
	ReleaseNeighResolved(5, net.ParseIP("fe80::b"))
	ReleaseNeighResolved(5, net.ParseIP("fe80::a"))
	bumNeighClaims.Store(again, struct{}{}) // claimed again before the keeper looked
	k.setFlag(false, true)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nt.dels, []string{unused}) {
		t.Errorf("gave back %v, want only %s", nt.dels, unused)
	}
}

// The BUM sync gives up a next hop no flood slot keeps resolved any more:
// when a peer's next hop moves, and when the peer goes. A next hop a slot
// still uses is not given up.
func TestBumReleasesNexthopsNoSlotUses(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumrl-up")
	var mu sync.Mutex
	nexthop := "fd00::1"
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		mu.Lock()
		defer mu.Unlock()
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP(nexthop)}, nil
	}, zap.NewNop())
	var released []string
	s.SetNeighKeeper(func(uint32, net.IP) error { return nil })
	s.SetNeighRelease(func(ifindex uint32, ip net.IP) { released = append(released, neighKey(ifindex, ip)) })
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	createFloodPeer(t, h, 1)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if len(released) != 0 {
		t.Fatalf("released %v on the first build", released)
	}
	mu.Lock()
	nexthop = "fd00::2"
	mu.Unlock()
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if want := []string{neighKey(up, net.ParseIP("fd00::1"))}; !slices.Equal(released, want) {
		t.Errorf("released %v after the next hop moved, want %v", released, want)
	}
	released = nil
	if err := h.objs.BdPeerMap.Delete(&BdPeerKey{BdId: bumTestBD, Index: 0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if len(released) != 0 {
		t.Errorf("released %v while the other peer still uses it", released)
	}
	if err := h.objs.HeadendL2Map.Delete(&HeadendL2Key{Ifindex: 1, VlanId: 100}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if want := []string{neighKey(up, net.ParseIP("fd00::2"))}; !slices.Equal(released, want) {
		t.Errorf("released %v after the BD lost its last AC, want %v", released, want)
	}
}

// An entry made managed for vinberod carries neighProtocol, and marking it
// again without it keeps it; KeepNeighResolved's entries carry it too, and
// an entry someone else made managed does not get it.
func TestNeighManagedProtocol(t *testing.T) {
	inNewNetns(t)
	ifindex := dummyIfindex(t, "nproto0")
	l, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	proto := func(ip string) (uint8, bool) {
		t.Helper()
		neighs, err := listNeighbours(int(ifindex), netlink.FAMILY_V6)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range neighs {
			if n.IP.Equal(net.ParseIP(ip)) {
				return n.Protocol, neighManaged(n.Neigh)
			}
		}
		t.Fatalf("no entry for %s", ip)
		return 0, false
	}
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::1"), true); err != nil {
		t.Fatal(err)
	}
	if p, m := proto("fe80::1"); p != neighProtocol || !m {
		t.Errorf("vinberod's entry: protocol %d managed %v, want %d and managed", p, m, neighProtocol)
	}
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::1"), false); err != nil {
		t.Fatal(err)
	}
	if p, _ := proto("fe80::1"); p != neighProtocol {
		t.Errorf("marked again: protocol %d, want %d kept", p, neighProtocol)
	}
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::2"), false); err != nil {
		t.Fatal(err)
	}
	if p, m := proto("fe80::2"); p != 0 || !m {
		t.Errorf("someone else's entry: protocol %d managed %v, want 0 and managed", p, m)
	}
	key := neighKey(ifindex, net.ParseIP("fe80::3"))
	t.Cleanup(func() { bumNeighClaims.Delete(key) })
	if err := KeepNeighResolved(ifindex, net.ParseIP("fe80::3")); err != nil {
		t.Fatal(err)
	}
	if p, m := proto("fe80::3"); p != neighProtocol || !m {
		t.Errorf("a BUM slot's entry: protocol %d managed %v, want %d and managed", p, m, neighProtocol)
	}
}
