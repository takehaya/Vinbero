package bpf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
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

// An entry the keeper makes managed carries neighProtocol, and marking it
// again without it keeps it; KeepNeighResolved's entries carry
// bumNeighProtocol and are not the keeper's, and an entry someone else made
// managed gets no protocol.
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
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::1"), neighNew, neighProtocol); err != nil {
		t.Fatal(err)
	}
	if p, m := proto("fe80::1"); p != neighProtocol || !m {
		t.Errorf("vinberod's entry: protocol %d managed %v, want %d and managed", p, m, neighProtocol)
	}
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::1"), neighNew, neighProtocol); !errors.Is(err, unix.EEXIST) {
		t.Errorf("making an entry that exists: %v, want EEXIST", err)
	}
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::4"), neighTake, neighProtocol); !errors.Is(err, unix.ENOENT) {
		t.Errorf("taking a missing entry: %v, want ENOENT", err)
	}
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::1"), neighAgain, neighProtocol); err != nil {
		t.Fatal(err)
	}
	if p, _ := proto("fe80::1"); p != neighProtocol {
		t.Errorf("marked again: protocol %d, want %d kept", p, neighProtocol)
	}
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::2"), neighAgain, neighProtocol); !errors.Is(err, unix.ENOENT) {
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
	if err := setNeighManaged(ifindex, net.ParseIP("fe80::2"), neighAgain, neighProtocol); err != nil {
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
	if p, m := proto("fe80::3"); p != bumNeighProtocol || !m {
		t.Errorf("a BUM slot's entry: protocol %d managed %v, want %d and managed", p, m, bumNeighProtocol)
	}
	for ip, ours := range map[string]bool{"fe80::1": true, "fe80::2": false, "fe80::3": false} {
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
// still uses stays. Once the retry succeeds, the next resolution of the
// whole set gives back only the unused one.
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
			if _, err := k.Sweep(); err != nil {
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
	if err := setNeighManaged(ifindex, ip, neighNew, neighProtocol); err != nil {
		t.Fatal(err)
	}
	main, walk := []netlink.Route{}, []netip.Addr{}
	k, _ := newFakeKeeper(t, &main, &walk, &fakeNeighTable{}, zap.NewNop())
	useKernelNeighs(k)
	k.unadopted = []int{netlink.FAMILY_V6}
	claimed := make(chan error, 1)
	k.beforeReleaseDel = func(NeighTarget) {
		if bumNeighMu.TryLock() {
			bumNeighMu.Unlock()
			t.Error("a claim can get in between the check of the claims and the delete")
		}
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

// An entry of vinberod's on a device without ARP, which the kernel starts in
// NUD_NOARP, is given back like any other.
func TestEncapNeighKeeperGivesBackANoarpEntry(t *testing.T) {
	inNewNetns(t)
	ifindex := dummyIfindex(t, "nnoarp0")
	l, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("fe80::9")
	if err := setNeighManaged(ifindex, ip, neighNew, neighProtocol); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, ip); err != nil || !ok || n.State&netlink.NUD_NOARP == 0 {
		t.Skipf("the entry is not NUD_NOARP here: %+v, %v, %v", n, ok, err)
	}
	main, walk := []netlink.Route{}, []netip.Addr{}
	k, _ := newFakeKeeper(t, &main, &walk, &fakeNeighTable{}, zap.NewNop())
	useKernelNeighs(k)
	k.unadopted = []int{netlink.FAMILY_V6}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, ip); ok || err != nil {
		t.Errorf("the entry is still there: %+v, %v", n, err)
	}
}

// An entry someone else makes managed after the pass listed its device is
// neither marked vinberod's nor taken over.
func TestEncapNeighKeeperLeavesAnEntryMadeSinceTheList(t *testing.T) {
	const key = "5/fe80::1"
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 5)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	list := k.neigh.list
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		out, err := list(ifindex, family)
		nt.entries[key] = managedNeigh(5, "fe80::1")
		return out, err
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if _, owned := k.owned[key]; owned || len(nt.sets) != 0 || nt.ours[key] {
		t.Errorf("owned %v, marked %v, vinberod's %v; want someone else's entry left alone", owned, nt.sets, nt.ours[key])
	}
}

// The keeper gives back nothing while a user of it may be unknown for
// another reason than a failed lookup of its own: the BUM sync is unsure, a
// destination written since the walk is not resolved yet, one put back into
// the set was not read, or a route's next hops cannot be read.
func TestEncapNeighKeeperHoldsReleasesForUnknownUsers(t *testing.T) {
	const gw = "5/fe80::9"
	a, b := netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")
	setup := func(t *testing.T) (*EncapNeighKeeper, *fakeNeighTable, *[]netlink.Route, *[]netip.Addr) {
		main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 2)}
		walk := []netip.Addr{a}
		nt := &fakeNeighTable{entries: map[string]netlink.Neigh{gw: managedNeigh(5, "fe80::9")}, ours: map[string]bool{gw: true}}
		k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
		k.unadopted = []int{netlink.FAMILY_V6}
		return k, nt, &main, &walk
	}
	sweep := func(t *testing.T, k *EncapNeighKeeper) {
		t.Helper()
		if _, err := k.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	held := func(t *testing.T, nt *fakeNeighTable) {
		t.Helper()
		if _, ok := nt.entries[gw]; !ok {
			t.Errorf("%s was given back", gw)
		}
	}
	gone := func(t *testing.T, nt *fakeNeighTable) {
		t.Helper()
		if _, ok := nt.entries[gw]; ok {
			t.Errorf("%s was not given back once every user was known", gw)
		}
	}
	viaGw := func(net.IP) ([]netlink.Route, error) { return []netlink.Route{route("fc00:2::/32", "fe80::9", 5)}, nil }

	t.Run("the BUM sync is unsure", func(t *testing.T) {
		k, nt, _, _ := setup(t)
		known := false
		k.bumKnown = func() bool { return known }
		k.bumSettled = func() bool { return known }
		sweep(t, k)
		held(t, nt)
		known = true
		sweep(t, k)
		gone(t, nt)
	})
	t.Run("a slot gives it up while another is unsure", func(t *testing.T) {
		k, nt, _, _ := setup(t)
		known := true
		k.bumKnown = func() bool { return known }
		get := k.neigh.get
		k.neigh.get = func(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
			if ifindex == 5 && releasing() { // the entry to delete: the pass has looked already
				known = false
			}
			return get(ifindex, ip)
		}
		if _, err := k.Sweep(); !errors.Is(err, errReleaseHeld) {
			t.Fatalf("Sweep: %v, want the release held back for the retry", err)
		}
		held(t, nt)
	})
	t.Run("a destination written since the walk", func(t *testing.T) {
		k, nt, main, _ := setup(t)
		k.res.dumpMain = func() ([]netlink.Route, error) {
			k.Notify([]netip.Addr{b})
			return *main, nil
		}
		sweep(t, k)
		held(t, nt)
		rule := k.res.ruleGet
		k.res.ruleGet = func(dst net.IP) ([]netlink.Route, error) {
			if dst.Equal(net.IP(b.AsSlice())) {
				return viaGw(dst)
			}
			return rule(dst)
		}
		if err := k.pass(); err != nil {
			t.Fatal(err)
		}
		held(t, nt)
	})
	t.Run("a destination put back into the set", func(t *testing.T) {
		k, nt, main, walk := setup(t)
		*walk = []netip.Addr{a, b}
		rule := k.res.ruleGet
		ok := false
		k.res.ruleGet = func(dst net.IP) ([]netlink.Route, error) {
			if !dst.Equal(net.IP(b.AsSlice())) {
				return rule(dst)
			}
			if !ok {
				return nil, unix.ENOBUFS // its gateway is not known
			}
			return viaGw(dst)
		}
		_, _ = k.Sweep()
		*walk = []netip.Addr{a}
		_, _ = k.Sweep() // the first miss
		k.res.dumpMain = func() ([]netlink.Route, error) {
			k.Notify([]netip.Addr{b})
			return *main, nil
		}
		sweep(t, k) // the second, with a write
		held(t, nt)
		ok = true
		if err := k.pass(); err != nil {
			t.Fatal(err)
		}
		held(t, nt)
		if _, owned := k.wanted[gw]; !owned {
			t.Errorf("wanted = %v after the next pass, want the gateway %s of the destination put back", k.wanted, gw)
		}
	})
	t.Run("a route whose next hops cannot be read", func(t *testing.T) {
		k, nt, main, _ := setup(t)
		nh := route("fc00:1::/32", "", 0) // a nexthop object's ID only
		*main = []netlink.Route{nh}
		sweep(t, k)
		held(t, nt)
		*main = []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
		sweep(t, k)
		gone(t, nt)
	})
}

// The BUM sync says that it knows its next hops only once every bridge
// domain was read and every lookup answered, and a next hop it cannot keep
// resolved is tried again.
func TestBumKnowsItsNexthops(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumkn-up")
	var lookup, keep error
	failing := ""
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		if net.IP(q.Dst[:]).String() == failing {
			return BumUplink{}, unix.ENOMEM
		}
		if net.IP(q.Dst[:]).String() == "fc00:100:2::1" { // slot 1 has a next hop of its own
			return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::2")}, lookup
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, lookup
	}, zap.NewNop())
	s.SetNeighKeeper(func(uint32, net.IP) error { return keep })
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	h.bumAC(1) // builds this BD alone
	if h.mapOps.bumNeighsKnown() {
		t.Error("known before every BD was read")
	}
	lookup = unix.ENOMEM
	createFloodPeer(t, h, 0)
	for _, c := range []struct {
		what         string
		lookup, keep error
		known, retry bool
	}{
		{"a lookup failed", unix.ENOMEM, nil, false, true},
		{"there is no route", errNoUsableRoute, nil, true, true},
		{"the next hop cannot be set", nil, unix.ENOBUFS, true, true},
		{"all is well", nil, nil, true, false},
	} {
		lookup, keep = c.lookup, c.keep
		if err := s.SyncAll(); err != nil {
			t.Fatal(err)
		}
		if got := h.mapOps.bumNeighsKnown(); got != c.known {
			t.Errorf("%s: known %v, want %v", c.what, got, c.known)
		}
		if got := s.retryPending(); got != c.retry {
			t.Errorf("%s: retry %v, want %v", c.what, got, c.retry)
		}
	}

	// The order the keeper relies on: unsure before anything is given up,
	// from a sync that knew them all.
	var released []string
	s.SetNeighRelease(func(ifindex uint32, ip net.IP) {
		released = append(released, neighKey(ifindex, ip))
		if h.mapOps.bumNeighsKnown() {
			t.Error("a next hop is given up while the sync still says that it knows them all")
		}
	})
	createFloodPeer(t, h, 1)
	if !h.mapOps.bumNeighsKnown() {
		t.Fatal("not known before the rebuild that becomes unsure")
	}
	failing = "fc00:100:2::1" // slot 1 becomes unsure as slot 0 goes
	if err := h.objs.BdPeerMap.Delete(&BdPeerKey{BdId: bumTestBD, Index: 0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	s.SetNeighRelease(nil) // a rebuild at cleanup gives slot 1's up, knowing them all
	if want := []string{neighKey(up, net.ParseIP("fd00::1"))}; !slices.Equal(released, want) {
		t.Errorf("gave up %v, want slot 0's %v", released, want)
	}
	if !linkGone(1<<30) || linkGone(up) {
		t.Error("linkGone is wrong about a missing or an existing device")
	}
}

// A route message the netlink library cannot decode still says that a route
// changed.
func TestRouteSubReportsAnUndecodableRoute(t *testing.T) {
	inNewNetns(t)
	linkUp(t, "skip-up", "fd00:c::1/64")
	s := &BumDevmapSync{logger: zap.NewNop()}
	sub, err := s.subscribeRoutes()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(sub.done); go drain(sub.routes) })
	for _, c := range []struct{ in, args string }{
		{"secret\n", "sr hmac set 7 sha256"},
		{"", "-6 route add fd00:d::/64 encap seg6 mode encap segs fc00::1 hmac 7 via fd00:c::2 dev skip-up"},
	} {
		cmd := exec.Command("ip", strings.Fields(c.args)...)
		cmd.Stdin = strings.NewReader(c.in)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("ip %s: %v: %s", c.args, err, out)
		}
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-sub.skipped:
			return
		case u := <-sub.routes:
			if u.Dst != nil && u.Dst.String() == "fd00:d::/64" {
				t.Skip("the netlink library decodes a seg6 HMAC route now")
			}
		case <-deadline:
			t.Fatal("nothing said that the route changed")
		}
	}
}

// Two bridge domains that share a next hop both record that it could not be
// kept resolved, so the retry outlasts either one's slot.
func TestBumSharedNexthopFailureIsEachBDs(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumsh-up")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, nil, zap.NewNop())
	calls := 0
	s.SetNeighKeeper(func(uint32, net.IP) error { calls++; return unix.ENOBUFS })
	slots := []bumSlot{{index: 0, uplink: up, nexthop: net.ParseIP("fd00::1")}}
	seen := map[string]error{}
	s.keepNeighsLocked(1, slots, seen)
	s.keepNeighsLocked(2, slots, seen)
	if _, ok := s.neighFailed[2]; !ok || len(s.neighFailed) != 2 || calls != 1 {
		t.Errorf("failed BDs = %v after %d calls, want both after one", s.neighFailed, calls)
	}
}

// A released sync builds no devmap, yet keeps its slots' next hops resolved:
// its bridge domains replicate in tc.
func TestBumReleasedSyncKeepsNexthops(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumrs-up")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	var kept []string
	var keep error = unix.ENOBUFS
	s.SetNeighKeeper(func(ifindex uint32, ip net.IP) error { kept = append(kept, neighKey(ifindex, ip)); return keep })
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.Release(); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if want := []string{neighKey(up, net.ParseIP("fd00::1"))}; !slices.Equal(kept, want) {
		t.Errorf("kept %v, want %v", kept, want)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Errorf("a released sync installed %v", got)
	}
	if !s.retryPending() {
		t.Error("a next hop a released sync cannot keep resolved is not tried again")
	}
	keep = nil
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if s.retryPending() {
		t.Error("a released sync with nothing left to do keeps the retry going")
	}
}

// An AC whose forwarding is off has no answer about the route, so it is not
// taken for "no usable route".
func TestProbeForwardingOffIsNoAnswer(t *testing.T) {
	h := newXDPBumHelper(t)
	inNewNetns(t)
	linkUp(t, "pfwd-up", "fd00:c::1/64")
	ac, err := netlink.LinkByName("pfwd-up")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := ParseIPv6("fd00:c::1")
	dst, _ := ParseIPv6("fd00:c::2")
	other, _ := ParseIPv6("fd00:e::2")
	probe := ProbeUplinkResolver(h.objs.BumUplinkProbe)
	q := UplinkQuery{AC: uint32(ac.Attrs().Index), Src: src, Dst: other}
	if _, err := probe(q); !errors.Is(err, errNoUsableRoute) {
		t.Errorf("lookup without a route: %v, want errNoUsableRoute", err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/pfwd-up/forwarding", []byte("0"), 0); err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("0"), 0); err != nil {
		t.Skip(err)
	}
	q.Dst = dst
	if _, err := probe(q); err == nil || errors.Is(err, errNoUsableRoute) {
		t.Errorf("lookup with forwarding off: %v, want an error that is not errNoUsableRoute", err)
	}
}

// What says that an entry is still vinberod's: an entry replaced without
// extern_learn keeps protocol 240 in the kernel, and is not. On an IPv6 tunnel
// the address is the entry's, not the tunnel's remote.
func TestNeighOwnershipAfterAReplacement(t *testing.T) {
	inNewNetns(t)
	ifindex := dummyIfindex(t, "nrepl0")
	l, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetARPOn(l); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("fe80::1")
	if err := setNeighManaged(ifindex, ip, neighNew, neighProtocol); err != nil {
		t.Fatal(err)
	}
	if n, _, err := getNeighbour(ifindex, ip); err != nil || !n.ours() {
		t.Fatalf("a new entry: %+v, %v; want vinberod's", n, err)
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex: int(ifindex), Family: netlink.FAMILY_V6, IP: ip, State: netlink.NUD_NONE, FlagsExt: netlink.NTF_EXT_MANAGED,
	}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := getNeighbour(ifindex, ip); err != nil || n.ours() {
		t.Errorf("an entry someone replaced: %+v, %v; want it not vinberod's", n, err)
	}

	tun := &netlink.Ip6tnl{LinkAttrs: netlink.LinkAttrs{Name: "nrepl1"}, Local: net.ParseIP("fd00::a"), Remote: net.ParseIP("fd00::b")}
	if err := netlink.LinkAdd(tun); err != nil {
		t.Skipf("no ip6tnl here: %v", err)
	}
	tl, err := netlink.LinkByName("nrepl1")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(tl); err != nil {
		t.Fatal(err)
	}
	dev := uint32(tl.Attrs().Index)
	if err := setNeighManaged(dev, ip, neighNew, neighProtocol); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(dev, ip); err != nil || !ok || !n.IP.Equal(ip) {
		t.Errorf("an entry on an IPv6 tunnel: %+v found %v, %v; want address %s", n, ok, err, ip)
	}
}

// arpDummy is a dummy device that is up and resolves with ARP/ND, so a
// managed entry on it is not static (NUD_NOARP).
func arpDummy(t *testing.T, name string) uint32 {
	t.Helper()
	ifindex := dummyIfindex(t, name)
	l, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetARPOn(l); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	return ifindex
}

// The keeper never deletes an entry the BUM flood slots made, also once
// they give it up and at a start that takes over an earlier keeper's
// entries: a lookup from an AC, which the keeper does not make, may still
// use it. An earlier keeper's unused entry is given back.
func TestEncapNeighKeeperLeavesWhatTheBUMSlotsRelease(t *testing.T) {
	inNewNetns(t)
	ifindex := arpDummy(t, "nbumrel0")
	bum, earlier := net.ParseIP("fe80::9"), net.ParseIP("fe80::8")
	t.Cleanup(func() { bumNeighClaims.Delete(neighKey(ifindex, bum)) })
	if err := KeepNeighResolved(ifindex, bum); err != nil {
		t.Fatal(err)
	}
	if err := setNeighManaged(ifindex, earlier, neighNew, neighProtocol); err != nil {
		t.Fatal(err)
	}
	ReleaseNeighResolved(ifindex, bum)
	// The claim is gone, as after a restart: the entry's protocol alone
	// keeps it.
	if _, held := bumNeighClaims.Load(neighKey(ifindex, bum)); held {
		t.Fatal("the BUM slots still claim the entry they released")
	}
	main, walk := []netlink.Route{}, []netip.Addr{}
	k, _ := newFakeKeeper(t, &main, &walk, &fakeNeighTable{}, zap.NewNop())
	useKernelNeighs(k)
	runFakeKeeper(t, k)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, bum); err != nil || !ok || !neighManaged(n.Neigh) || n.Protocol != bumNeighProtocol {
		t.Errorf("the BUM slots' released entry: %+v found %v, %v; want it kept managed with protocol %d", n, ok, err, bumNeighProtocol)
	}
	if n, ok, err := getNeighbour(ifindex, earlier); ok || err != nil {
		t.Errorf("an earlier keeper's unused entry is still there: %+v, %v", n, err)
	}
}

// An entry the BUM flood slots make between the keeper's list of the device
// and its own read of the entry is not the keeper's: it stays when the
// slots give it up and the keeper's destination moves to another next hop.
func TestEncapNeighKeeperDoesNotOwnABUMEntryMadeSinceTheList(t *testing.T) {
	inNewNetns(t)
	ifindex := arpDummy(t, "nbumown0")
	gw := net.ParseIP("fe80::1")
	t.Cleanup(func() { bumNeighClaims.Delete(neighKey(ifindex, gw)) })
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", int(ifindex))}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	k, _ := newFakeKeeper(t, &main, &walk, &fakeNeighTable{}, zap.NewNop())
	useKernelNeighs(k)
	list := k.neigh.list
	claimed := false
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		out, err := list(ifindex, family)
		if !claimed && ifindex != 0 {
			claimed = true
			if cerr := KeepNeighResolved(uint32(ifindex), gw); cerr != nil {
				t.Error(cerr)
			}
		}
		return out, err
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if _, owned := k.owned[neighKey(ifindex, gw)]; owned {
		t.Errorf("owned = %v, want the BUM slots' entry not the keeper's", k.owned)
	}
	ReleaseNeighResolved(ifindex, gw)
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", int(ifindex))}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, gw); err != nil || !ok || !neighManaged(n.Neigh) {
		t.Errorf("the BUM slots' entry after the destination moved: %+v found %v, %v; want it kept", n, ok, err)
	}
}

// An entry the keeper made becomes the BUM flood slots' once a slot claims
// it: it carries bumNeighProtocol, and stays managed after the slot gives
// it up and the keeper's destination moves to another next hop.
func TestEncapNeighKeeperHandsAnEntryToTheBUMSlots(t *testing.T) {
	inNewNetns(t)
	ifindex := arpDummy(t, "nbumtake0")
	gw := net.ParseIP("fe80::1")
	t.Cleanup(func() { bumNeighClaims.Delete(neighKey(ifindex, gw)) })
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", int(ifindex))}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	k, _ := newFakeKeeper(t, &main, &walk, &fakeNeighTable{}, zap.NewNop())
	useKernelNeighs(k)
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, gw); err != nil || !ok || !n.ours() {
		t.Fatalf("the keeper's entry: %+v found %v, %v; want it vinberod's", n, ok, err)
	}
	if err := KeepNeighResolved(ifindex, gw); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, gw); err != nil || !ok || n.Protocol != bumNeighProtocol || !neighManaged(n.Neigh) {
		t.Fatalf("the claimed entry: %+v found %v, %v; want it managed with protocol %d", n, ok, err, bumNeighProtocol)
	}
	ReleaseNeighResolved(ifindex, gw)
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", int(ifindex))}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, gw); err != nil || !ok || !neighManaged(n.Neigh) {
		t.Errorf("the entry after the slot gave it up and the destination moved: %+v found %v, %v; want it kept", n, ok, err)
	}
}

// With its neighbour hook turned off, the BUM sync keeps nothing resolved:
// it gives up what the slots kept, and a next hop it failed to keep
// resolved before asks for no more retries.
func TestBumForgetsItsNexthopsWithoutANeighbourHook(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumnohook")
	nexthop := net.ParseIP("fd00::1")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: nexthop}, nil
	}, zap.NewNop())
	var released []string
	s.SetNeighKeeper(func(uint32, net.IP) error { return unix.ENOBUFS })
	s.SetNeighRelease(func(ifindex uint32, ip net.IP) { released = append(released, neighKey(ifindex, ip)) })
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if !s.retryPending() {
		t.Fatal("a next hop that could not be kept resolved is not retried")
	}
	s.SetNeighKeeper(nil)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if s.retryPending() {
		t.Error("a retry is pending with the neighbour hook off")
	}
	if want := []string{neighKey(up, nexthop)}; !slices.Equal(released, want) {
		t.Errorf("released %v with the neighbour hook off, want %v", released, want)
	}
}

// An entry a flood slot claims that the keeper makes again after a flush
// carries bumNeighProtocol and is not the keeper's: it stays managed after
// the slot gives it up and the keeper's destination moves away.
func TestEncapNeighKeeperRemakesAClaimedEntryForTheBUMSlots(t *testing.T) {
	inNewNetns(t)
	ifindex := arpDummy(t, "nbumflush0")
	gw := net.ParseIP("fe80::1")
	t.Cleanup(func() { bumNeighClaims.Delete(neighKey(ifindex, gw)) })
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", int(ifindex))}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	k, _ := newFakeKeeper(t, &main, &walk, &fakeNeighTable{}, zap.NewNop())
	useKernelNeighs(k)
	if err := KeepNeighResolved(ifindex, gw); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if err := netlink.NeighDel(&netlink.Neigh{LinkIndex: int(ifindex), Family: netlink.FAMILY_V6, IP: gw}); err != nil {
		t.Fatal(err)
	}
	k.setFlag(false, true)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, gw); err != nil || !ok || n.Protocol != bumNeighProtocol {
		t.Fatalf("the entry made again: %+v found %v, %v; want protocol %d", n, ok, err, bumNeighProtocol)
	}
	ReleaseNeighResolved(ifindex, gw)
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", int(ifindex))}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := getNeighbour(ifindex, gw); err != nil || !ok || !neighManaged(n.Neigh) {
		t.Errorf("the entry after the slot gave it up and the destination moved: %+v found %v, %v; want it kept", n, ok, err)
	}
}

// A full rebuild also visits a BD it knows of only from a lookup it waits
// for: one without a devmap whose ACs are gone leaves no retry pending. The
// tc path records such a BD as unserved too, which is left out here to look
// at the unsure slot alone.
func TestBumSyncAllClearsAVanishedBDsUnsureSlots(t *testing.T) {
	h := newXDPBumHelper(t)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{}, unix.ENOBUFS
	}, zap.NewNop())
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(1, 100, src, segs, n, bumTestBD)
	h.createHeadendL2Entry(2, 200, src, segs, n, bumTestBD) // VLAN IDs differ: tc path
	createFloodPeer(t, h, 0)
	_ = s.SyncBD(bumTestBD)
	if !s.retryPending() {
		t.Fatal("a slot whose lookup failed is not retried")
	}
	delete(s.unserved, bumTestBD)
	for _, key := range []HeadendL2Key{{Ifindex: 1, VlanId: 100}, {Ifindex: 2, VlanId: 200}} {
		if err := h.objs.HeadendL2Map.Delete(&key); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.SyncAll()
	if s.retryPending() {
		t.Error("a retry is still pending for a BD whose ACs are gone")
	}
}

// A claim whose entry could not be made the slots' stays when the slot
// gives it up: the entry may still carry the keeper's protocol.
func TestBumKeepsAClaimItCouldNotSettle(t *testing.T) {
	inNewNetns(t)
	const gone = 1 << 20 // no such device: the claim fails
	ip := net.ParseIP("fe80::1")
	key := neighKey(gone, ip)
	t.Cleanup(func() { bumNeighClaims.Delete(key); bumNeighUnsettled.Delete(key) })
	if err := KeepNeighResolved(gone, ip); err == nil {
		t.Fatal("a claim on a missing device reports no error")
	}
	ReleaseNeighResolved(gone, ip)
	if _, held := bumNeighClaims.Load(key); !held {
		t.Error("the claim whose entry was not settled was forgotten")
	}
}

// A claim made while its entry is flushed or replaced by a dynamic one
// makes it again, managed, rather than leave it.
func TestClaimNeighMakesAnEntryThatWentMeanwhile(t *testing.T) {
	key := neighKey(2, net.ParseIP("fe80::1"))
	for _, c := range []struct {
		what   string
		change func(nt *fakeNeighTable)
	}{
		{"flushed", func(nt *fakeNeighTable) { delete(nt.entries, key) }},
		{"replaced", func(nt *fakeNeighTable) {
			nt.entries[key] = netlink.Neigh{LinkIndex: 2, IP: net.ParseIP("fe80::1"), State: netlink.NUD_REACHABLE}
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			nt := &fakeNeighTable{entries: map[string]netlink.Neigh{key: managedNeigh(2, "fe80::1")}}
			ops := nt.ops()
			get, reads := ops.get, 0
			ops.get = func(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
				if reads++; reads == 2 { // after makeNeighManaged found it managed
					c.change(nt)
				}
				return get(ifindex, ip)
			}
			if err := claimNeigh(ops, 2, net.ParseIP("fe80::1")); err != nil {
				t.Fatal(err)
			}
			if n, ok := nt.entries[key]; !ok || !neighManaged(n) {
				t.Errorf("the entry after the claim: %+v found %v; want it managed", n, ok)
			}
		})
	}
}

// A full rebuild also visits a BD the tc path serves because its ACs
// disagree: once its ACs are gone, no retry stays pending.
func TestBumSyncAllClearsAVanishedSplitBD(t *testing.T) {
	h := newXDPBumHelper(t)
	upA, upB := dummyIfindex(t, "bumsplit-u1"), dummyIfindex(t, "bumsplit-u2")
	ifA, ifB := dummyIfindex(t, "bumsplit-a"), dummyIfindex(t, "bumsplit-b")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		up := BumUplink{Ifindex: upA, Nexthop: net.ParseIP("fd00::1")}
		if q.AC == ifB {
			up.Ifindex = upB
		}
		return up, nil
	}, zap.NewNop())
	h.bumAC(ifA)
	h.bumAC(ifB)
	createFloodPeer(t, h, 0)
	_ = s.SyncBD(bumTestBD)
	if !s.retryPending() {
		t.Fatal("a BD whose ACs disagree is not retried")
	}
	for _, ifindex := range []uint32{ifA, ifB} {
		if err := h.objs.HeadendL2Map.Delete(&HeadendL2Key{Ifindex: ifindex, VlanId: 100}); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.SyncAll()
	if s.retryPending() {
		t.Error("a retry is still pending for a BD whose ACs are gone")
	}
}
