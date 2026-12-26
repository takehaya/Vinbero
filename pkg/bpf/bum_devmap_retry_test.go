package bpf

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// newRetrySync is a sync over h whose flood peers leave through up, with a
// short retry.
func newRetrySync(t *testing.T, h *xdpTestHelper, up uint32) *BumDevmapSync {
	t.Helper()
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	s.retryPoll = 5 * time.Millisecond
	return s
}

// devmapKeys are the keys of outer[bumTestBD], sorted; nil without a devmap.
func devmapKeys(t *testing.T, outer *ebpf.Map) []uint32 {
	t.Helper()
	e := devmapEntries(t, outer, bumTestBD)
	if e == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(e))
}

// A build that fails after an AC left the BD takes the BD's devmaps out, so
// BUM takes the tc path instead of flooding to the AC that left, and the
// route watch builds it again with no event.
func TestBumFailedBuildTakesDevmapsOutAndRetries(t *testing.T) {
	h := newXDPBumHelper(t)
	ac2 := dummyIfindex(t, "bumf-ac2")
	s := newRetrySync(t, h, dummyIfindex(t, "bumf-up"))
	h.bumAC(1)
	h.bumAC(ac2)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := devmapKeys(t, h.objs.BumLocalMap); !slices.Equal(got, []uint32{1, ac2}) {
		t.Fatalf("local devmap = %v, want both ACs", got)
	}

	if err := h.mapOps.DeleteHeadendL2(ac2, 100); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	good := s.innerSpec
	bad := good.Copy()
	bad.KeySize = 3 // the kernel refuses the map, as it would on ENOMEM
	s.innerSpec = bad
	s.mu.Unlock()
	if err := s.SyncBD(bumTestBD); err == nil {
		t.Fatal("a failed build reports no error")
	}
	if f, l := devmapKeys(t, h.objs.BumFloodMap), devmapKeys(t, h.objs.BumLocalMap); f != nil || l != nil {
		t.Fatalf("after a failed build: flood devmap %v, local devmap %v; want none (tc path)", f, l)
	}
	var slots BpfBumSlots
	if err := h.objs.BumSlotsMap.Lookup(uint32(bumTestBD), &slots); err != nil || slots != (BpfBumSlots{}) {
		t.Errorf("after a failed build: flood slots %+v, %v; want none", slots, err)
	}
	if !s.retryPending() {
		t.Fatal("a failed build is not retried")
	}

	s.mu.Lock()
	s.innerSpec = good
	s.mu.Unlock()
	startWatch(t, s)
	waitUntil(t, "the failed build was not retried", func() bool { return !s.retryPending() })
	if got := devmapKeys(t, h.objs.BumLocalMap); !slices.Equal(got, []uint32{1}) {
		t.Errorf("local devmap after the retry = %v, want only the AC left", got)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got == 0 {
		t.Error("the flood slot is not back after the retry")
	}
}

// A SyncAll that cannot read the maps it builds from takes every devmap
// out, and the route watch builds them again once it can.
func TestBumFailedScanTakesDevmapsOutAndRetries(t *testing.T) {
	h := newXDPBumHelper(t)
	s := newRetrySync(t, h, dummyIfindex(t, "bums-up"))
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if devmapKeys(t, h.objs.BumFloodMap) == nil {
		t.Fatal("no flood devmap after the first build")
	}

	closed, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 8, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	objs := *h.objs
	objs.HeadendL2Map = closed // every read fails
	s.mu.Lock()
	s.objs = &objs
	s.mu.Unlock()
	if err := s.SyncAll(); err == nil {
		t.Fatal("a SyncAll that cannot read headend_l2 reports no error")
	}
	if f, l := devmapKeys(t, h.objs.BumFloodMap), devmapKeys(t, h.objs.BumLocalMap); f != nil || l != nil {
		t.Fatalf("after a failed scan: flood devmap %v, local devmap %v; want none", f, l)
	}
	if !s.retryPending() {
		t.Fatal("a failed scan is not retried")
	}

	s.mu.Lock()
	s.objs = h.objs
	s.mu.Unlock()
	startWatch(t, s)
	waitUntil(t, "the failed scan was not retried", func() bool { return !s.retryPending() })
	if got := devmapKeys(t, h.objs.BumLocalMap); !slices.Equal(got, []uint32{1}) {
		t.Errorf("local devmap after the retry = %v, want the AC", got)
	}
}

// A device that is there but cannot be added to a devmap fails the build:
// the BD takes the tc path, with its flood slots' next hops still kept
// resolved, instead of flooding without the device, and the build is
// retried.
func TestBumMemberThatCannotBeAddedFailsTheBuild(t *testing.T) {
	h := newXDPBumHelper(t)
	ac2 := dummyIfindex(t, "bumm-ac2")
	up := dummyIfindex(t, "bumm-up")
	s := newRetrySync(t, h, up)
	var kept []uint32
	s.SetNeighKeeper(func(ifindex uint32, _ net.IP) error {
		kept = append(kept, ifindex)
		return nil
	})
	h.bumAC(1)
	h.bumAC(ac2)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}

	if err := h.mapOps.DeleteHeadendL2(ac2, 100); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	good := s.egress
	s.egress = h.objs.BumUplinkProbe // not a devmap program: the kernel refuses the slot
	s.mu.Unlock()
	kept = nil
	if err := s.SyncBD(bumTestBD); err == nil {
		t.Fatal("a build that could not add a flood slot reports no error")
	}
	if f, l := devmapKeys(t, h.objs.BumFloodMap), devmapKeys(t, h.objs.BumLocalMap); f != nil || l != nil {
		t.Fatalf("after the failed build: flood devmap %v, local devmap %v; want none (tc path)", f, l)
	}
	if !slices.Equal(kept, []uint32{up}) {
		t.Errorf("next hops kept by the failed build: %v, want the slot's on %d", kept, up)
	}
	if !s.retryPending() {
		t.Fatal("the failed build is not retried")
	}

	s.mu.Lock()
	s.egress = good
	s.mu.Unlock()
	startWatch(t, s)
	waitUntil(t, "the failed build was not retried", func() bool { return !s.retryPending() })
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got != up {
		t.Errorf("flood slot after the retry on %d, want %d", got, up)
	}
}

// A BD whose ingress maps cannot be read cannot know its peers' uplinks: its
// build fails, so it takes the tc path instead of flooding to its local ACs
// only, and it is retried.
func TestBumUnreadableIngressMapFailsTheBuild(t *testing.T) {
	h := newXDPBumHelper(t)
	s := newRetrySync(t, h, dummyIfindex(t, "bumi-up"))
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}

	closed, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: uint32(h.objs.IngressPolicyMap.ValueSize()), MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	objs := *h.objs
	objs.IngressPolicyMap = closed // every read fails
	s.mu.Lock()
	s.objs = &objs
	s.mu.Unlock()
	if err := s.SyncBD(bumTestBD); err == nil {
		t.Fatal("a build that cannot read ingress_policy reports no error")
	}
	if f, l := devmapKeys(t, h.objs.BumFloodMap), devmapKeys(t, h.objs.BumLocalMap); f != nil || l != nil {
		t.Fatalf("after the failed build: flood devmap %v, local devmap %v; want none (tc path)", f, l)
	}
	if !s.retryPending() {
		t.Fatal("the failed build is not retried")
	}

	s.mu.Lock()
	s.objs = h.objs
	s.mu.Unlock()
	startWatch(t, s)
	waitUntil(t, "the failed build was not retried", func() bool { return !s.retryPending() })
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got == 0 {
		t.Error("the peer's slot is not in the devmap after the retry")
	}
}

// A flood slot's next hop that could not be made managed is tried again by
// the retry, with no other event.
func TestBumRetriesAFailedNeighbourMark(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumn-up")
	s := newRetrySync(t, h, up)
	var mu sync.Mutex
	marks, fails := 0, 1
	s.SetNeighKeeper(func(uint32, net.IP) error {
		mu.Lock()
		defer mu.Unlock()
		marks++
		if fails > 0 {
			fails--
			return unix.ENOBUFS
		}
		return nil
	})
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if !s.retryPending() {
		t.Fatal("a failed neighbour mark is not retried")
	}
	startWatch(t, s)
	waitUntil(t, "the failed neighbour mark was not retried", func() bool { return !s.retryPending() })
	mu.Lock()
	defer mu.Unlock()
	if marks < 2 {
		t.Errorf("marked %d times, want the retry to mark again", marks)
	}
}

// A next hop that cannot be kept resolved is warned about once, not on every
// rebuild that retries it, and its recovery is logged once.
func TestBumWarnsOnceWhenAFloodNextHopCannotBeKept(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumw-up")
	core, logs := observer.New(zapcore.InfoLevel)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.New(core))
	s.retryPoll = 5 * time.Millisecond
	var markErr error = unix.ENOBUFS
	s.SetNeighKeeper(func(uint32, net.IP) error { return markErr })
	h.bumAC(1)
	createFloodPeer(t, h, 0)

	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	warns := logs.FilterLevelExact(zapcore.WarnLevel).FilterMessageSnippet("cannot keep a flood slot's next hop resolved")
	if n := warns.Len(); n != 1 {
		t.Fatalf("warned %d times while the next hop kept failing, want 1", n)
	}

	markErr = nil
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	infos := logs.FilterLevelExact(zapcore.InfoLevel).FilterMessageSnippet("kept resolved again")
	if n := infos.Len(); n != 1 {
		t.Fatalf("logged the recovery %d times, want 1", n)
	}
}

// On the tc path, as a BD whose ACs use different VLAN IDs is, a failed mark
// stays to retry while a probe that fails in between leaves its slot out:
// no copy and no counter would report it, and the slot's probe is not
// retried for such a BD.
func TestBumKeepsAFailedMarkWhileItsSlotIsLeftOut(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumk-up")
	var probeErr, markErr error
	marks := 0
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		if probeErr != nil {
			return BumUplink{}, probeErr
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	s.SetNeighKeeper(func(uint32, net.IP) error { marks++; return markErr })
	h.bumAC(1)
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(1, 200, src, segs, n, bumTestBD) // another VLAN ID: tc path
	createFloodPeer(t, h, 0)

	markErr = unix.ENOBUFS
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if _, tc := s.unserved[bumTestBD]; !tc || !s.retryPending() {
		t.Fatalf("tc path %v, retry pending %v; want the BD on the tc path and its failed mark retried", tc, s.retryPending())
	}
	probeErr, markErr = errors.New("no usable route"), nil
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if !s.retryPending() {
		t.Fatal("the failed mark is not retried after a round that left its slot out")
	}
	probeErr = nil
	marksBefore := marks
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if marks == marksBefore || s.retryPending() {
		t.Errorf("marked %d times in the last round, retry pending %v; want a mark and nothing left", marks-marksBefore, s.retryPending())
	}
}

// An uplink probe that did not run says nothing about the peer's route: the
// build fails, so the BD takes the tc path instead of flooding without the
// peer, and it is retried.
func TestBumProbeThatDidNotRunFailsTheBuild(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bump-up")
	var mu sync.Mutex
	var probeErr error
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		mu.Lock()
		defer mu.Unlock()
		if probeErr != nil {
			return BumUplink{}, probeErr
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	s.retryPoll = 5 * time.Millisecond
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	createFloodPeer(t, h, 1) // the next build is a new one

	mu.Lock()
	probeErr = fmt.Errorf("%w: run it: %w", ErrUplinkProbe, unix.ENOMEM)
	mu.Unlock()
	if err := s.SyncBD(bumTestBD); !errors.Is(err, ErrUplinkProbe) {
		t.Fatalf("build: %v, want the probe's failure", err)
	}
	if f, l := devmapKeys(t, h.objs.BumFloodMap), devmapKeys(t, h.objs.BumLocalMap); f != nil || l != nil {
		t.Fatalf("after the failed build: flood devmap %v, local devmap %v; want none (tc path)", f, l)
	}
	if !s.retryPending() {
		t.Fatal("the failed build is not retried")
	}
	mu.Lock()
	probeErr = nil
	mu.Unlock()
	startWatch(t, s)
	waitUntil(t, "the failed build was not retried", func() bool { return !s.retryPending() })
	s.mu.Lock()
	defer s.mu.Unlock()
	if got := devmapKeys(t, h.objs.BumFloodMap); len(got) != 3 {
		t.Errorf("flood devmap after the retry: %v, want the AC and both peers' slots", got)
	}
}

// A failed mark that no round tries again, its peer gone, is dropped after
// bumMarkRounds rounds: the retry does not run for ever.
func TestBumDropsAFailedMarkNoPeerUses(t *testing.T) {
	h := newXDPBumHelper(t)
	s := newRetrySync(t, h, dummyIfindex(t, "bumg-up"))
	s.SetNeighKeeper(func(uint32, net.IP) error { return unix.ENOBUFS })
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if !s.retryPending() {
		t.Fatal("a failed mark is not retried")
	}
	if _, err := h.mapOps.DeleteBdPeer(bumTestBD, 0); err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= bumMarkRounds; round++ {
		if err := s.SyncAll(); err != nil {
			t.Fatal(err)
		}
		if pending := s.retryPending(); pending != (round < bumMarkRounds) {
			t.Fatalf("after %d rounds without its peer: retry pending %v", round, pending)
		}
	}
}

// A probe that did not run for one AC fails the build, and the next hops the
// other ACs' probes found, for that peer and the others, are still made
// managed: the tc path needs them.
func TestBumProbeFailureKeepsWhatOtherACsFound(t *testing.T) {
	h := newXDPBumHelper(t)
	up, ac2 := dummyIfindex(t, "bumq-up"), dummyIfindex(t, "bumq-ac2")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		if q.AC == 1 { // probed first
			return BumUplink{}, fmt.Errorf("%w: run it: %w", ErrUplinkProbe, unix.ENOMEM)
		}
		return BumUplink{Ifindex: up, Nexthop: net.IP(slices.Clone(q.Dst[:]))}, nil // on-link
	}, zap.NewNop())
	var kept []string
	s.SetNeighKeeper(func(ifindex uint32, ip net.IP) error {
		kept = append(kept, neighKey(ifindex, ip))
		return nil
	})
	h.bumAC(1)
	h.bumAC(ac2)
	createFloodPeer(t, h, 0)
	createFloodPeer(t, h, 1)
	if err := s.SyncBD(bumTestBD); !errors.Is(err, ErrUplinkProbe) {
		t.Fatalf("build: %v, want the probe's failure", err)
	}
	for _, peer := range []string{"fc00:100:1::1", "fc00:100:2::1"} {
		if want := neighKey(up, net.ParseIP(peer)); !slices.Contains(kept, want) {
			t.Errorf("next hops kept %v, want %s, which the other AC's probe found", kept, want)
		}
	}
}

// A failed mark ages in a SyncAll that cannot read the maps too: such a
// round does not try it either.
func TestBumFailedMarkAgesInAFailedScan(t *testing.T) {
	h := newXDPBumHelper(t)
	s := newRetrySync(t, h, dummyIfindex(t, "buma-up"))
	s.SetNeighKeeper(func(uint32, net.IP) error { return unix.ENOBUFS })
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	closed, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 8, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	objs := *h.objs
	objs.HeadendL2Map = closed // every read fails
	s.objs = &objs
	for range bumMarkRounds {
		if err := s.SyncAll(); err == nil {
			t.Fatal("a SyncAll that cannot read headend_l2 reports no error")
		}
	}
	if len(s.markFailed) != 0 {
		t.Errorf("failed marks %v after %d failed scans, want none", s.markFailed, bumMarkRounds)
	}
}

// An AC whose ingress VRF cannot be read fails the build, and the other
// ACs are still probed: the next hops they find are made managed.
func TestBumUnreadableACKeepsWhatOtherACsFound(t *testing.T) {
	h := newXDPBumHelper(t)
	up, ac2 := dummyIfindex(t, "bumr-up"), dummyIfindex(t, "bumr-ac2")
	s := newRetrySync(t, h, up)
	s.frontDoor = func(ac bumAC) (uint32, error) {
		if ac.ifindex == 1 { // read first
			return 0, errors.New("read ingress_vrf: interrupted")
		}
		return 0, nil
	}
	var kept []string
	s.SetNeighKeeper(func(ifindex uint32, ip net.IP) error {
		kept = append(kept, neighKey(ifindex, ip))
		return nil
	})
	h.bumAC(1)
	h.bumAC(ac2)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err == nil {
		t.Fatal("a build that could not read an AC's ingress VRF reports no error")
	}
	if want := neighKey(up, net.ParseIP("fd00::1")); !slices.Contains(kept, want) {
		t.Errorf("next hops kept %v, want %s, which the other AC's probe found", kept, want)
	}
	if !s.retryPending() {
		t.Error("the failed build is not retried")
	}
}
