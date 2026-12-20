package bpf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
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
	if err := k.pass(); err != nil {        // no event asks for anything else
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
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::2"), false); !errors.Is(err, unix.ENOENT) {
		t.Errorf("marking a missing entry again: %v, want ENOENT and no entry", err)
	}
	if _, ok, err := getNeighbour(ifindex, net.ParseIP("fe80::2")); ok || err != nil {
		t.Errorf("read of a missing entry: found %v, %v", ok, err)
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex: int(ifindex), Family: netlink.FAMILY_V6, IP: net.ParseIP("fe80::2"),
		State: netlink.NUD_NONE, Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED,
	}); err != nil {
		t.Fatal(err)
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
	for ip, ours := range map[string]bool{"fe80::1": true, "fe80::2": false} {
		n, ok, err := getNeighbour(ifindex, net.ParseIP(ip))
		if err != nil || !ok || n.ours() != ours || !neighManaged(n.Neigh) || !n.IP.Equal(net.ParseIP(ip)) {
			t.Errorf("read of %s: %+v found %v, %v; want managed, vinberod's %v", ip, n, ok, err, ours)
		}
	}
	if _, ok, err := getNeighbour(1<<30, net.ParseIP("fe80::1")); ok || err != nil {
		t.Errorf("read on a device that is gone: found %v, %v", ok, err)
	}
}

// managedNeigh is a managed entry as vinberod and others make it.
func managedNeigh(ifindex int, ip string) netlink.Neigh {
	return netlink.Neigh{LinkIndex: ifindex, IP: net.ParseIP(ip), Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED}
}

// A keeper that does not know every user of its entries gives none back: at
// start, with the walk of the maps, the dump of the main table or a rule
// lookup failing, the entry of an earlier vinberod that an encapsulation
// still uses stays. Once the retry succeeds, only the unused one goes.
func TestEncapNeighKeeperHoldsReleasesUntilItKnowsTheUsers(t *testing.T) {
	const used, stale = "2/fe80::1", "5/fe80::9"
	for _, c := range []struct {
		what  string
		fail  func(k *EncapNeighKeeper)
		retry func(k *EncapNeighKeeper) error
	}{
		{"the walk fails", func(k *EncapNeighKeeper) {
			k.walk = func() ([]netip.Addr, error) { return nil, errors.New("interrupted") }
		}, func(k *EncapNeighKeeper) error { _, err := k.Sweep(); return err }},
		{"the main table cannot be read", func(k *EncapNeighKeeper) {
			k.res.dumpMain = func() ([]netlink.Route, error) { return nil, unix.ENOBUFS }
		}, (*EncapNeighKeeper).retryPass},
		{"a rule lookup fails", func(k *EncapNeighKeeper) {
			k.res.dumpMain = func() ([]netlink.Route, error) { return nil, nil }
			k.res.ruleGet = func(net.IP) ([]netlink.Route, error) { return nil, unix.ENOBUFS }
		}, (*EncapNeighKeeper).retryPass},
	} {
		t.Run(c.what, func(t *testing.T) {
			main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
			walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
			nt := &fakeNeighTable{
				entries: map[string]netlink.Neigh{used: managedNeigh(2, "fe80::1"), stale: managedNeigh(5, "fe80::9")},
				ours:    map[string]bool{used: true, stale: true},
			}
			k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
			k.unadopted = []int{netlink.FAMILY_V6}
			walkFn, res := k.walk, k.res
			c.fail(k)
			if _, err := k.Sweep(); err == nil {
				t.Fatal("the failed sweep reports no error")
			}
			if len(nt.dels) != 0 {
				t.Fatalf("gave back %v after an incomplete sweep", nt.dels)
			}
			k.walk, k.res = walkFn, res
			if err := c.retry(k); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(nt.dels, []string{stale}) {
				t.Errorf("gave back %v after the retry, want only %s", nt.dels, stale)
			}
		})
	}
}

// A failed list of an earlier vinberod's entries is made again by the next
// sweep, which the watch runs after a wait (errNeedsSweep).
func TestEncapNeighKeeperRetriesTheTakeover(t *testing.T) {
	const stale = "5/fe80::9"
	main, walk := []netlink.Route{}, []netip.Addr{}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{stale: managedNeigh(5, "fe80::9")}, ours: map[string]bool{stale: true}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.unadopted = []int{netlink.FAMILY_V6}
	list := k.neigh.list
	k.neigh.list = func(int, int) ([]neighEntry, error) { return nil, netlink.ErrDumpInterrupted }
	if _, err := k.Sweep(); !errors.Is(err, errNeedsSweep) {
		t.Fatalf("sweep whose takeover failed: %v, want errNeedsSweep", err)
	}
	k.neigh.list = list
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nt.dels, []string{stale}) {
		t.Errorf("gave back %v, want %s", nt.dels, stale)
	}
}

// An entry someone else replaced after the pass listed its device's
// neighbours is not deleted.
func TestEncapNeighKeeperKeepsAReplacedEntry(t *testing.T) {
	const used, old = "5/fe80::1", "5/fe80::9"
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 5)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{
		entries: map[string]netlink.Neigh{used: managedNeigh(5, "fe80::1"), old: managedNeigh(5, "fe80::9")},
		ours:    map[string]bool{used: true, old: true},
	}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.unadopted = []int{netlink.FAMILY_V6}
	list := k.neigh.list
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		out, err := list(ifindex, family)
		if ifindex != 0 {
			delete(nt.ours, old) // another controller's entry from here on
		}
		return out, err
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if len(nt.dels) != 0 {
		t.Errorf("deleted %v, another controller's", nt.dels)
	}
}

// A BUM flood slot that claims a next hop while the keeper is giving it back
// ends with a managed entry: the claim waits for the delete and makes the
// entry again.
func TestBumClaimDuringARelease(t *testing.T) {
	inNewNetns(t)
	ifindex := dummyIfindex(t, "nclaim0")
	l, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetARPOn(l); err != nil { // a noarp entry is static
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	ns, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	ip := net.ParseIP("fe80::9")
	t.Cleanup(func() { bumNeighClaims.Delete(neighKey(ifindex, ip)) })
	if err := setNeighManaged(ifindex, ip, true); err != nil {
		t.Fatal(err)
	}
	main, walk := []netlink.Route{}, []netip.Addr{}
	k, _ := newFakeKeeper(t, &main, &walk, &fakeNeighTable{}, zap.NewNop())
	k.neigh = kernelNeighOps()
	k.unadopted = []int{netlink.FAMILY_V6}
	claimed := make(chan error, 1)
	k.beforeReleaseDel = func(NeighTarget) {
		go func() {
			runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
			if err := netns.Set(ns); err != nil {
				claimed <- err
				return
			}
			claimed <- KeepNeighResolved(ifindex, ip)
		}()
		time.Sleep(50 * time.Millisecond) // the claim is under way
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-claimed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the keeper did not give the entry back, or the claim did not end")
	}
	if n, ok, err := getNeighbour(ifindex, ip); err != nil || !ok || !neighManaged(n.Neigh) {
		t.Errorf("the claimed next hop's entry after the release: %+v found %v, %v; want it managed", n, ok, err)
	}
}

// A lookup that fails gives no next hop back: neither that of a slot it
// leaves out, nor that of one AC of a slot another AC still resolves, in xdp
// mode and in a BD of mixed VLANs, which takes the tc path. The watch looks
// again. The answer that there is no route does give it back.
func TestBumFailedLookupReleasesNothing(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumfl-up")
	ifA, ifB := dummyIfindex(t, "bumfl-a"), dummyIfindex(t, "bumfl-b")
	shared, own := neighKey(up, net.ParseIP("fd00::1")), neighKey(up, net.ParseIP("fd00::2"))
	for _, c := range []struct {
		what        string
		vlanB       uint16
		failA       bool // ifA's lookup fails with ifB's
		wantRelease []string
	}{
		{"one AC of two", 100, false, []string{own}},
		{"every AC", 100, true, []string{shared, own}},
		{"every AC, mixed VLANs", 200, true, []string{shared, own}},
	} {
		t.Run(c.what, func(t *testing.T) {
			var fail error
			s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
				if fail != nil && (q.AC == ifB || c.failA) {
					return BumUplink{}, fail
				}
				if q.AC == ifB { // its own gateway, as an iif rule gives
					return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::2")}, nil
				}
				return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
			}, zap.NewNop())
			var released []string
			s.SetNeighKeeper(func(uint32, net.IP) error { return nil })
			s.SetNeighRelease(func(ifindex uint32, ip net.IP) { released = append(released, neighKey(ifindex, ip)) })
			src, _ := ParseIPv6("fc00::1")
			segs, n, _ := ParseSegments([]string{"fc00::200"})
			h.createHeadendL2Entry(ifA, 100, src, segs, n, bumTestBD)
			h.createHeadendL2Entry(ifB, c.vlanB, src, segs, n, bumTestBD)
			createFloodPeer(t, h, 0)
			t.Cleanup(func() {
				_ = h.objs.HeadendL2Map.Delete(&HeadendL2Key{Ifindex: ifA, VlanId: 100})
				_ = h.objs.HeadendL2Map.Delete(&HeadendL2Key{Ifindex: ifB, VlanId: c.vlanB})
				_ = h.objs.BdPeerMap.Delete(&BdPeerKey{BdId: bumTestBD, Index: 0})
			})
			if err := s.SyncBD(bumTestBD); err != nil {
				t.Fatal(err)
			}
			fail = unix.ENOMEM
			for range 2 { // what a failed pass kept outlasts the next one too
				if err := s.SyncBD(bumTestBD); err != nil {
					t.Fatal(err)
				}
			}
			if len(released) != 0 {
				t.Errorf("released %v after a failed lookup", released)
			}
			if !s.retryPending() {
				t.Error("a failed lookup is not retried")
			}
			fail = errNoUsableRoute
			if err := s.SyncBD(bumTestBD); err != nil {
				t.Fatal(err)
			}
			slices.Sort(released)
			if !slices.Equal(released, c.wantRelease) {
				t.Errorf("released %v once there is no route, want %v", released, c.wantRelease)
			}
		})
	}
}
