package bpf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// inNewNetns moves the test onto a locked OS thread in a fresh network
// namespace with IPv6 forwarding on, restored when the test ends. The probe
// reads the thread's namespace, so a test that runs it stays on this thread.
func inNewNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Skipf("cannot read the network namespace: %v", err)
	}
	created, err := netns.New()
	if err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = orig.Close()
		_ = created.Close()
		runtime.UnlockOSThread()
	})
	for _, f := range []string{"all", "default"} {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+f+"/forwarding", []byte("1"), 0); err != nil {
			t.Skipf("cannot enable IPv6 forwarding: %v", err)
		}
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
}

// linkUp adds a dummy device, up, with addr (no DAD), and returns its index.
func linkUp(t *testing.T, name, addr string) int {
	t.Helper()
	d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(d); err != nil {
		t.Skipf("cannot create dummy link: %v", err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	a, err := netlink.ParseAddr(addr)
	if err != nil {
		t.Fatal(err)
	}
	a.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(l, a); err != nil {
		t.Fatal(err)
	}
	return l.Attrs().Index
}

func neighAdd(t *testing.T, ifindex int, ip string) {
	t.Helper()
	mac, _ := net.ParseMAC("02:00:00:00:ec:01")
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: ifindex, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP(ip), HardwareAddr: mac,
	}); err != nil {
		t.Fatal(err)
	}
}

type ecmpEnv struct {
	ac, up1, up2 int
	gw1, gw2     net.IP
	src          [IPv6AddrLen]byte
}

// newECMPEnv builds, in a new namespace, an AC and two uplinks with a
// multipath route to fc00:100::/32 through a gateway on each, permanent
// neighbours for both, and a route for each case the probe must refuse.
func newECMPEnv(t *testing.T) *ecmpEnv {
	t.Helper()
	inNewNetns(t)
	e := &ecmpEnv{
		ac:  linkUp(t, "ecmp-ac", "fd00:ac::1/64"),
		up1: linkUp(t, "ecmp-up1", "fd00:a::1/64"),
		up2: linkUp(t, "ecmp-up2", "fd00:b::1/64"),
		gw1: net.ParseIP("fd00:a::2"),
		gw2: net.ParseIP("fd00:b::2"),
	}
	e.src, _ = ParseIPv6("fc00:1::1")
	neighAdd(t, e.up1, e.gw1.String())
	neighAdd(t, e.up2, e.gw2.String())
	_, dst, _ := net.ParseCIDR("fc00:100::/32")
	if err := netlink.RouteAdd(&netlink.Route{Dst: dst, MultiPath: []*netlink.NexthopInfo{
		{LinkIndex: e.up1, Gw: e.gw1},
		{LinkIndex: e.up2, Gw: e.gw2},
	}}); err != nil {
		t.Fatalf("add multipath route: %v", err)
	}
	// On link, no gateway: the next hop is the destination itself.
	_, onlink, _ := net.ParseCIDR("fc00:200::/32")
	if err := netlink.RouteAdd(&netlink.Route{Dst: onlink, LinkIndex: e.up1}); err != nil {
		t.Fatal(err)
	}
	_, hole, _ := net.ParseCIDR("fc00:300::/32")
	if err := netlink.RouteAdd(&netlink.Route{Dst: hole, Type: unix.RTN_BLACKHOLE}); err != nil {
		t.Fatal(err)
	}
	return e
}

func ip16(s string) [IPv6AddrLen]byte {
	b, _ := ParseIPv6(s)
	return b
}

// The probe answers what the FIB answers for this AC, source and first
// segment: uplink and gateway alike, over both uplinks of a multipath
// route.
func TestUplinkProbeMatchesFIB(t *testing.T) {
	e := newECMPEnv(t)
	resolve := ProbeUplinkResolver(newXDPBumHelper(t).objs.BumUplinkProbe)

	used := map[int]int{}
	for i := range 64 {
		dst := fmt.Sprintf("fc00:100:%x::1", i)
		got, err := resolve(UplinkQuery{AC: uint32(e.ac), Src: e.src, Dst: ip16(dst)})
		if err != nil {
			t.Fatalf("probe %s: %v", dst, err)
		}
		routes, err := netlink.RouteGetWithOptions(net.ParseIP(dst), &netlink.RouteGetOptions{
			SrcAddr: net.IP(e.src[:]), IifIndex: e.ac,
		})
		if err != nil || len(routes) == 0 {
			t.Fatalf("RouteGet %s: %v", dst, err)
		}
		if int(got.Ifindex) != routes[0].LinkIndex || !got.Nexthop.Equal(routes[0].Gw) {
			t.Errorf("%s: probe answered %d/%v, kernel %d/%v", dst, got.Ifindex, got.Nexthop, routes[0].LinkIndex, routes[0].Gw)
		}
		used[int(got.Ifindex)]++
	}
	if used[e.up1] == 0 || used[e.up2] == 0 {
		t.Fatalf("64 destinations hashed to one uplink only: %v", used)
	}
}

// An uplink with no neighbour yet (NO_NEIGH) still resolves, with its next
// hop, and a destination the lookup cannot use does not. No subtests: they
// would run on another thread, outside the test's namespace.
func TestUplinkProbeAnswers(t *testing.T) {
	e := newECMPEnv(t)
	resolve := ProbeUplinkResolver(newXDPBumHelper(t).objs.BumUplinkProbe)
	ac := uint32(e.ac)

	// On link, and no neighbour for it either: the NO_NEIGH answer.
	dst := ip16("fc00:200::1")
	got, err := resolve(UplinkQuery{AC: ac, Src: e.src, Dst: dst})
	if err != nil {
		t.Fatalf("on link: %v", err)
	}
	if int(got.Ifindex) != e.up1 || !got.Nexthop.Equal(net.IP(dst[:])) {
		t.Errorf("on link: got %d/%v, want %d/%v", got.Ifindex, got.Nexthop, e.up1, net.IP(dst[:]))
	}

	for _, bad := range []string{"fc00:300::1" /* blackhole */, "2001:db8::1" /* no route */} {
		if up, err := resolve(UplinkQuery{AC: ac, Src: e.src, Dst: ip16(bad)}); err == nil {
			t.Errorf("%s: got %+v, want an error", bad, up)
		}
	}
	if up, err := resolve(UplinkQuery{AC: 12345, Src: e.src, Dst: ip16("fc00:100::1")}); err == nil {
		t.Errorf("an AC that does not exist: got %+v, want an error", up)
	}

	// Asked again after a change, the answer is the current one.
	q := UplinkQuery{AC: ac, Src: e.src, Dst: ip16("fc00:100::1")}
	_, specific, _ := net.ParseCIDR("fc00:100::1/128")
	if err := netlink.RouteAdd(&netlink.Route{Dst: specific, LinkIndex: e.up2, Gw: e.gw2}); err != nil {
		t.Fatal(err)
	}
	after, err := resolve(q)
	if err != nil {
		t.Fatal(err)
	}
	if after.Ifindex != uint32(e.up2) {
		t.Errorf("after a more specific route: uplink %d, want %d", after.Ifindex, e.up2)
	}
}

// The probe's uplink for a peer is the device the egress program's own FIB
// lookup answers, slot by slot, so a BD of peers split over both uplinks
// sends every copy and drops none as a mismatch.
func TestBumEgressFollowsTheProbe(t *testing.T) {
	e := newECMPEnv(t)
	h := newXDPBumHelper(t)
	c := &egressCase{h: h, cpu: pinCPU(t), uplinkOf: map[string]uint32{}}
	c.sync = NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, nil, nil)
	h.bumAC(1) // lo: forwarding is on for every device of the namespace
	l2 := bumFrame(t)
	resolve := ProbeUplinkResolver(h.objs.BumUplinkProbe)
	mode := vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2

	// Peers that use both uplinks, four each. The hash is random per boot,
	// so pick them by asking the probe, with the peers' source (c.peer).
	peerSrc := ip16("fc00::1")
	var segs [2][]string
	for i := 0; len(segs[0]) < 4 || len(segs[1]) < 4; i++ {
		if i == 1024 {
			t.Fatalf("1024 destinations did not cover both uplinks: %d and %d", len(segs[0]), len(segs[1]))
		}
		dst := fmt.Sprintf("fc00:100:%x::1", i)
		up, err := resolve(UplinkQuery{AC: 1, Src: peerSrc, Dst: ip16(dst)})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		if up.Ifindex == uint32(e.up2) {
			n = 1
		}
		if len(segs[n]) < 4 {
			segs[n] = append(segs[n], dst)
		}
	}
	slots := append(append([]string{}, segs[0]...), segs[1]...)
	for i, dst := range slots {
		c.peer(t, uint16(i), mode, []string{dst, lastSegment(uint16(i)).String()}, [ESILen]byte{}, false)
	}
	c.ingress(t, l2)

	wantUplink := map[uint16]uint32{}
	flood := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)
	for i := range slots {
		v, ok := flood[BumSlotKeyBase|uint32(i)]
		if !ok {
			t.Fatalf("slot %d has no devmap entry", i)
		}
		wantUplink[uint16(i)] = v.Ifindex
	}
	// One copy per slot, in ascending slot order per uplink (the plan's
	// order), through the device the slot's entry names.
	before := statCount(t, h.mapOps, "BUM_EGRESS_TX")
	for i := range slots {
		ret, out := c.egress(t, 1, wantUplink[uint16(i)], false, l2)
		if ret != XDP_PASS {
			t.Fatalf("copy %d: action = %d, want XDP_PASS (FIB disagrees with the devmap)", i, ret)
		}
		dst := net.IP(out[ethHeaderLen+24 : ethHeaderLen+24+ipv6AddrLen])
		if !dst.Equal(net.ParseIP(slots[i])) {
			t.Errorf("copy %d: destination %v, want %s", i, dst, slots[i])
		}
	}
	if n := statCount(t, h.mapOps, "BUM_UPLINK_MISMATCH"); n != 0 {
		t.Errorf("BUM_UPLINK_MISMATCH = %d, want 0", n)
	}
	if n := statCount(t, h.mapOps, "BUM_EGRESS_TX"); n != before+uint64(len(slots)) {
		t.Errorf("BUM_EGRESS_TX = %d, want %d", n, before+uint64(len(slots)))
	}
}

// The lookup input is the AC and the peer's encap source and first segment,
// for every AC; a BD whose ACs disagree is warned about once and recovers.
func TestBumResolverQueriesEachAC(t *testing.T) {
	h := newXDPBumHelper(t)
	core, logs := observer.New(zap.WarnLevel)
	var queries []UplinkQuery
	split := true
	var bdAC2 uint32
	upA, upB := dummyIfindex(t, "bumq-up1"), dummyIfindex(t, "bumq-up2")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		queries = append(queries, q)
		up := BumUplink{Ifindex: upA, Nexthop: net.ParseIP("fd00::1")}
		if split && q.AC == bdAC2 {
			up.Ifindex = upB
		}
		return up, nil
	}, zap.New(core))
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })

	ifA, ifB := dummyIfindex(t, "bumq-a"), dummyIfindex(t, "bumq-b")
	first, second := min(ifA, ifB), max(ifA, ifB)
	bdAC2 = second
	h.bumAC(ifB)
	h.bumAC(ifA)
	src, _ := ParseIPv6("fc00:1::5")
	segs, n, _ := ParseSegments([]string{"fc00:100:1::1", "fc00:ff::1"})
	if err := h.mapOps.CreateBdPeer(bumTestBD, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
		SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}

	queries = nil
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	want := []UplinkQuery{{AC: first, Src: src, Dst: segs[0]}, {AC: second, Src: src, Dst: segs[0]}}
	if !slices.Equal(queries, want) {
		t.Fatalf("queries = %+v, want %+v", queries, want)
	}
	// One devmap cannot serve the split: the BD takes the tc path, warned
	// about once, like the other BDs xdp mode cannot serve.
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Fatalf("split ACs got a flood devmap: %v", got)
	}
	warned := func() int { return logs.FilterMessageSnippet("replicates BUM in tc mode").Len() }
	if warned() != 1 {
		t.Fatalf("split ACs warned %d times, want 1", warned())
	}
	if !s.retryPending() {
		t.Error("a split BD is not retried")
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if warned() != 1 {
		t.Errorf("a rebuild warned again: %d warnings", warned())
	}

	// The ACs agree again: back in xdp mode.
	split = false
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	flood := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)
	if flood[BumSlotKeyBase].Ifindex != upA {
		t.Errorf("slot uplink = %d, want %d", flood[BumSlotKeyBase].Ifindex, upA)
	}
	if s.retryPending() {
		t.Error("nothing is left out, yet a retry is pending")
	}
	if warned() != 1 {
		t.Errorf("after the ACs agree: %d warnings, want still 1", warned())
	}
}

// ACs that pick different next hops on one uplink fit one devmap: no tc
// path, no warning, and both next hops are kept resolved.
func TestBumACsDifferingOnlyInNexthopStayInXDP(t *testing.T) {
	h := newXDPBumHelper(t)
	core, logs := observer.New(zap.WarnLevel)
	up := dummyIfindex(t, "bumn-up")
	ifA, ifB := dummyIfindex(t, "bumn-a"), dummyIfindex(t, "bumn-b")
	nhFor := map[uint32]net.IP{min(ifA, ifB): net.ParseIP("fd00::1"), max(ifA, ifB): net.ParseIP("fd00::2")}
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: nhFor[q.AC]}, nil
	}, zap.New(core))
	var kept []string
	s.SetNeighKeeper(func(_ uint32, nh net.IP) error { kept = append(kept, nh.String()); return nil })
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	h.bumAC(ifA)
	h.bumAC(ifB)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got != up {
		t.Errorf("slot uplink = %d, want %d", got, up)
	}
	if logs.Len() != 0 {
		t.Errorf("warned: %v", logs.All())
	}
	if !slices.Contains(kept, "fd00::1") || !slices.Contains(kept, "fd00::2") {
		t.Errorf("kept next hops = %v, want both", kept)
	}
}

// An AC whose device is gone does not take the peers down with it: the
// other AC answers.
func TestBumResolverSkipsFailingAC(t *testing.T) {
	h := newXDPBumHelper(t)
	var failAC uint32
	up := dummyIfindex(t, "bumf-up")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		if q.AC == failAC {
			return BumUplink{}, fmt.Errorf("bpf_fib_lookup: no device %d: %w", q.AC, unix.ENODEV)
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })

	ifA, ifB := dummyIfindex(t, "bumf-a"), dummyIfindex(t, "bumf-b")
	failAC = min(ifA, ifB) // the AC that answers first fails
	h.bumAC(ifA)
	h.bumAC(ifB)
	src, _ := ParseIPv6("fc00:1::5")
	segs, n, _ := ParseSegments([]string{"fc00:100:1::1"})
	if err := h.mapOps.CreateBdPeer(bumTestBD, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
		SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	flood := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)
	if flood[BumSlotKeyBase].Ifindex != up {
		t.Fatalf("slot 0 entry = %+v, want uplink %d from the AC that answered", flood[BumSlotKeyBase], up)
	}
}

// An AC that has no usable route, unlike one whose device is gone, is a
// split: the BD takes the tc path.
func TestBumACWithoutRouteFallsBackToTC(t *testing.T) {
	h := newXDPBumHelper(t)
	core, logs := observer.New(zap.WarnLevel)
	up := dummyIfindex(t, "bumr-up")
	var noRoute uint32
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		if q.AC == noRoute {
			return BumUplink{}, errNoUsableRoute
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.New(core))
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })

	ifA, ifB := dummyIfindex(t, "bumr-a"), dummyIfindex(t, "bumr-b")
	noRoute = max(ifA, ifB)
	h.bumAC(ifA)
	h.bumAC(ifB)
	src, _ := ParseIPv6("fc00:1::5")
	segs, n, _ := ParseSegments([]string{"fc00:100:1::1"})
	if err := h.mapOps.CreateBdPeer(bumTestBD, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
		SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Errorf("flood devmap = %v, want none", got)
	}
	if n := logs.FilterMessageSnippet("replicates BUM in tc mode").Len(); n != 1 {
		t.Errorf("warned %d times, want 1", n)
	}
}

// createFloodPeer adds flood peer index of bumTestBD.
func createFloodPeer(t *testing.T, h *xdpTestHelper, index uint16) {
	t.Helper()
	src, _ := ParseIPv6("fc00:1::5")
	segs, n, _ := ParseSegments([]string{fmt.Sprintf("fc00:100:%x::1", index+1)})
	if err := h.mapOps.CreateBdPeer(bumTestBD, index, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
		SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
}

// waitUntil polls cond for up to five seconds.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal(what)
}

// startWatch runs watchRoutes on a subscription that never delivers an
// event, so whatever the test sees came from the retry.
func startWatch(t *testing.T, s *BumDevmapSync) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.watchRoutes(ctx, &routeSub{
		routes:   make(chan netlink.RouteUpdate),
		nexthops: make(chan struct{}),
		done:     make(chan struct{}),
	}, time.Millisecond)
}

// A slot a failed lookup left out comes back with no event at all. Until it
// does, the retries neither replace the devmap nor repeat the warning, and
// once nothing is left out they stop.
func TestBumRetriesExcludedSlot(t *testing.T) {
	h := newXDPBumHelper(t)
	core, logs := observer.New(zap.WarnLevel)
	up := dummyIfindex(t, "bumx-up")
	var failing atomic.Bool
	var calls atomic.Int64
	failing.Store(true)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		calls.Add(1)
		if failing.Load() {
			return BumUplink{}, errNoUsableRoute
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.New(core))
	s.retryPoll = 5 * time.Millisecond
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if !s.retryPending() {
		t.Fatal("an excluded slot is not retried")
	}
	var innerBefore ebpf.MapID
	if err := h.objs.BumFloodMap.Lookup(uint32(bumTestBD), &innerBefore); err != nil {
		t.Fatal(err)
	}

	startWatch(t, s)
	start := calls.Load()
	waitUntil(t, "no retries while a slot is left out", func() bool { return calls.Load() >= start+5 })
	var inner ebpf.MapID
	if err := h.objs.BumFloodMap.Lookup(uint32(bumTestBD), &inner); err != nil {
		t.Fatal(err)
	}
	if inner != innerBefore {
		t.Errorf("a retry with the same result replaced the devmap: %d -> %d", innerBefore, inner)
	}
	if n := logs.FilterMessageSnippet("slot left out").Len(); n != 1 {
		t.Errorf("the persistent failure warned %d times, want 1", n)
	}

	failing.Store(false)
	// retryPending takes the rebuild's lock, so once it is false the new
	// devmap is installed and no swap can free it under the read below.
	waitUntil(t, "the slot did not come back", func() bool { return !s.retryPending() })
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got != up {
		t.Errorf("slot uplink = %d, want %d", got, up)
	}
	settled := calls.Load()
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != settled {
		t.Errorf("retried %d times with nothing left out", calls.Load()-settled)
	}
}

// A BD on the tc path because its ACs disagree returns to xdp mode with no
// event too.
func TestBumRetriesSplitACs(t *testing.T) {
	h := newXDPBumHelper(t)
	upA, upB := dummyIfindex(t, "bumy-up1"), dummyIfindex(t, "bumy-up2")
	ifA, ifB := dummyIfindex(t, "bumy-a"), dummyIfindex(t, "bumy-b")
	var split atomic.Bool
	split.Store(true)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		up := upA
		if split.Load() && q.AC == max(ifA, ifB) {
			up = upB
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	s.retryPoll = 5 * time.Millisecond
	h.bumAC(ifA)
	h.bumAC(ifB)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Fatalf("split ACs got a flood devmap: %v", got)
	}
	startWatch(t, s)
	split.Store(false)
	waitUntil(t, "the BD did not return to xdp mode", func() bool { return !s.retryPending() })
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got != upA {
		t.Errorf("slot uplink = %d, want %d", got, upA)
	}
}

// A BD on the tc path still keeps every AC's next hop resolved: the tc path
// drops a copy whose next hop is unresolved.
func TestBumSplitFallbackKeepsEveryNexthop(t *testing.T) {
	h := newXDPBumHelper(t)
	upA, upB := dummyIfindex(t, "bumk-up1"), dummyIfindex(t, "bumk-up2")
	ifA, ifB := dummyIfindex(t, "bumk-a"), dummyIfindex(t, "bumk-b")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		if q.AC == min(ifA, ifB) {
			return BumUplink{Ifindex: upA, Nexthop: net.ParseIP("fd00:a::2")}, nil
		}
		return BumUplink{Ifindex: upB, Nexthop: net.ParseIP("fd00:b::2")}, nil
	}, zap.NewNop())
	var kept []string
	s.SetNeighKeeper(func(ifindex uint32, nh net.IP) error {
		kept = append(kept, fmt.Sprintf("%d/%s", ifindex, nh))
		return nil
	})
	h.bumAC(ifA)
	h.bumAC(ifB)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Fatalf("split ACs got a flood devmap: %v", got)
	}
	for _, want := range []string{fmt.Sprintf("%d/fd00:a::2", upA), fmt.Sprintf("%d/fd00:b::2", upB)} {
		if !slices.Contains(kept, want) {
			t.Errorf("kept next hops = %v, missing %s", kept, want)
		}
	}
}

// Unregistering a device removes its entries from the devmaps, and moving
// it to another namespace and back unregisters it without changing its
// ifindex. The inputs of a rebuild are then the same as before, and the
// rebuild must put the entries back all the same (bum_tx_map too).
func TestBumRebuildRestoresEntriesTheKernelRemoved(t *testing.T) {
	h := newXDPTestHelperWithConstants(t, xdpBumNativeConstants)
	up := dummyIfindex(t, "bumr2-up")
	ac := dummyIfindex(t, "bumr2-ac")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP },
		func(UplinkQuery) (BumUplink, error) { return BumUplink{Ifindex: up}, nil }, zap.NewNop())
	s.SetNativeXDP(true)
	h.bumAC(ac)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Skipf("cannot read the network namespace: %v", err)
	}
	defer func() { _ = orig.Close() }()
	other, err := netns.New()
	if err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	defer func() { _ = other.Close() }()
	if err := netns.Set(orig); err != nil {
		t.Fatal(err)
	}
	move := func(from netns.NsHandle, to netns.NsHandle) {
		t.Helper()
		if err := netns.Set(from); err != nil {
			t.Fatal(err)
		}
		link, err := netlink.LinkByName("bumr2-ac")
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetNsFd(link, int(to)); err != nil {
			t.Fatal(err)
		}
		if err := netns.Set(orig); err != nil {
			t.Fatal(err)
		}
	}
	move(orig, other)
	if _, there := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[ac]; there {
		t.Fatal("the kernel kept the entry of an unregistered device: this test proves nothing")
	}
	move(other, orig)
	link, err := netlink.LinkByName("bumr2-ac")
	if err != nil {
		t.Fatal(err)
	}
	if uint32(link.Attrs().Index) != ac {
		t.Skipf("the device came back as ifindex %d, not %d", link.Attrs().Index, ac)
	}

	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if _, there := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[ac]; !there {
		t.Error("the AC is still missing from the flood devmap")
	}
	if _, there := devmapEntries(t, h.objs.BumLocalMap, bumTestBD)[ac]; !there {
		t.Error("the AC is still missing from the local devmap")
	}
	var v devmapVal
	if err := h.objs.BumTxMap.Lookup(ac, &v); err != nil {
		t.Errorf("the AC is still missing from bum_tx_map: %v", err)
	}
}

// A slot whose uplink device is gone cannot be added. Rebuilds with nothing
// new then neither replace the devmaps nor repeat the warning, and the slot
// comes back when the device does.
func TestBumRebuildLeavesFailedPutsAlone(t *testing.T) {
	h := newXDPBumHelper(t)
	core, logs := observer.New(zap.WarnLevel)
	const absent = uint32(54321)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP },
		func(UplinkQuery) (BumUplink, error) { return BumUplink{Ifindex: absent}, nil }, zap.New(core))
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	innerID := func() ebpf.MapID {
		t.Helper()
		var id ebpf.MapID
		if err := h.objs.BumFloodMap.Lookup(uint32(bumTestBD), &id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	first := innerID()
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := innerID(); got != first {
		t.Errorf("a rebuild with nothing new replaced the devmap: %d -> %d", first, got)
	}
	if n := logs.FilterMessageSnippet("cannot add a flood slot").Len(); n != 1 {
		t.Errorf("warned %d times, want 1", n)
	}

	d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "bumabs", Index: int(absent)}}
	if err := netlink.LinkAdd(d); err != nil {
		t.Skipf("cannot create a dummy with a chosen ifindex: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(d) })
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got != absent {
		t.Errorf("after the device appeared: slot uplink = %d, want %d", got, absent)
	}
}

// A next hop shared by many peers and BDs is looked after once per rebuild,
// also when the devmaps are unchanged.
func TestBumRebuildDedupesNexthops(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumd-up")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP },
		func(UplinkQuery) (BumUplink, error) {
			return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
		}, zap.NewNop())
	kept := 0
	s.SetNeighKeeper(func(uint32, net.IP) error { kept++; return nil })
	const otherBD = uint16(101)
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	h.bumAC(1)
	h.createHeadendL2Entry(1, 101, src, segs, n, otherBD)
	createFloodPeer(t, h, 0)
	createFloodPeer(t, h, 1)
	if err := h.mapOps.CreateBdPeer(otherBD, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
		SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	for pass, what := range []string{"first build", "unchanged"} {
		kept = 0
		if err := s.SyncAll(); err != nil {
			t.Fatal(err)
		}
		if kept != 1 {
			t.Errorf("pass %d (%s): kept %d times, want 1", pass, what, kept)
		}
	}
}

// A BD xdp mode cannot serve for its configuration does not come back by
// retrying, so its left-out slot does not keep the retry going.
func TestBumUnservableBDIsNotRetried(t *testing.T) {
	h := newXDPBumHelper(t)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP },
		func(UplinkQuery) (BumUplink, error) { return BumUplink{}, errNoUsableRoute }, zap.NewNop())
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(1, 100, src, segs, n, bumTestBD)
	h.createHeadendL2Entry(1, 200, src, segs, n, bumTestBD) // mixed VLANs
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Fatalf("flood devmap = %v, want none", got)
	}
	if s.retryPending() {
		t.Error("an unservable BD keeps the retry going")
	}
}

// A left-out slot whose peer is deleted did not recover: nothing says so.
func TestBumDeletedPeerIsNotReportedAsRecovered(t *testing.T) {
	h := newXDPBumHelper(t)
	core, logs := observer.New(zap.InfoLevel)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP },
		func(UplinkQuery) (BumUplink, error) { return BumUplink{}, errors.New("bpf_fib_lookup returned 5") }, zap.New(core))
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if err := h.objs.BdPeerMap.Delete(&BdPeerKey{BdId: bumTestBD, Index: 0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if n := logs.FilterMessageSnippet("no longer left out").Len(); n != 0 {
		t.Errorf("a deleted peer was reported as recovered %d times", n)
	}
	if s.retryPending() {
		t.Error("a deleted peer keeps the retry going")
	}
}

// A rebuild that would produce the same devmaps leaves them in place and
// only keeps the next hops resolved; a changed answer replaces them.
func TestBumRebuildSkipsUnchangedDevmaps(t *testing.T) {
	h := newXDPBumHelper(t)
	upA, upB := dummyIfindex(t, "bums-up1"), dummyIfindex(t, "bums-up2")
	cur := upA
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: cur, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	kept := 0
	s.SetNeighKeeper(func(uint32, net.IP) error { kept++; return nil })
	h.bumAC(1)
	src, _ := ParseIPv6("fc00:1::5")
	segs, n, _ := ParseSegments([]string{"fc00:100:1::1"})
	if err := h.mapOps.CreateBdPeer(bumTestBD, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
		SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	innerID := func() ebpf.MapID {
		t.Helper()
		var id ebpf.MapID
		if err := h.objs.BumFloodMap.Lookup(uint32(bumTestBD), &id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	first := innerID()
	keptBefore := kept

	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := innerID(); got != first {
		t.Errorf("devmap replaced by a rebuild with the same answers: %d -> %d", first, got)
	}
	if kept <= keptBefore {
		t.Error("the skipped rebuild did not keep the next hops resolved")
	}

	cur = upB
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if got := innerID(); got == first {
		t.Error("devmap not replaced after the uplink changed")
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex; got != upB {
		t.Errorf("slot uplink = %d, want %d", got, upB)
	}
}

// watchRebuilds runs watchRoutes on a fake subscription and returns a
// function waiting for the next rebuild.
func watchRebuilds(t *testing.T, s *BumDevmapSync, resolved chan struct{}) (sub *routeSub, wait func(string)) {
	t.Helper()
	sub = &routeSub{
		routes:   make(chan netlink.RouteUpdate, 1),
		nexthops: make(chan struct{}, 1),
		skipped:  make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.watchRoutes(ctx, sub, 10*time.Millisecond)
	return sub, func(what string) {
		t.Helper()
		select {
		case <-resolved:
		case <-time.After(5 * time.Second):
			t.Fatalf("no rebuild after %s", what)
		}
		// Drain the resolver calls of this rebuild (one per peer and AC).
		for {
			select {
			case <-resolved:
			case <-time.After(50 * time.Millisecond):
				return
			}
		}
	}
}

// A rebuild follows a route update, a nexthop object update, and a rise of
// the egress program's resync counter: everything the kernel does not send
// an event for. Without a rise a poll does nothing.
func TestBumWatchRebuilds(t *testing.T) {
	h := newXDPBumHelper(t)
	resolved := make(chan struct{}, 64)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		resolved <- struct{}{}
		return BumUplink{Ifindex: 1}, nil
	}, zap.NewNop())
	s.resyncPoll = 5 * time.Millisecond
	h.bumAC(1)
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	if err := h.mapOps.CreateBdPeer(bumTestBD, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
		SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	s.uplinkResyncRose()
	sub, wait := watchRebuilds(t, s, resolved)

	sub.routes <- netlink.RouteUpdate{}
	wait("a route update")
	sub.nexthops <- struct{}{}
	wait("a nexthop update")
	sub.skipped <- struct{}{}
	wait("a route message the library passed over")

	raise := func(n uint64) {
		t.Helper()
		perCPU := make([]uint64, possibleCPUs(t))
		perCPU[0] = n
		if err := h.objs.BumUplinkResync.Put(uint32(0), perCPU); err != nil {
			t.Fatal(err)
		}
	}
	raise(1)
	wait("the resync counter rose")
	raise(1) // no rise: a poll must not rebuild
	select {
	case <-resolved:
		t.Error("rebuilt although the counter did not rise")
	case <-time.After(100 * time.Millisecond):
	}
	raise(2)
	wait("the resync counter rose again")
}

func possibleCPUs(t *testing.T) int {
	t.Helper()
	n, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The nexthop group of RTNLGRP_NEXTHOP delivers an event for a nexthop
// object: there is no netlink library API to check this with.
func TestBumSubscribesToNexthops(t *testing.T) {
	inNewNetns(t)
	linkUp(t, "nhsub-up", "fd00:c::1/64")
	s := &BumDevmapSync{logger: zap.NewNop()}
	sub, err := s.subscribeRoutes()
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	t.Cleanup(func() { close(sub.done) })

	out, err := exec.Command("ip", "nexthop", "add", "id", "42", "dev", "nhsub-up").CombinedOutput()
	if err != nil {
		t.Skipf("cannot add a nexthop object: %v: %s", err, out)
	}
	select {
	case <-sub.nexthops:
	case <-time.After(5 * time.Second):
		t.Fatal("no event on the nexthop subscription")
	}
}

// WatchRoutes rebuilds once it is subscribed: an uplink that changed after
// the first build is followed although no event says so.
func TestBumWatchRoutesRebuildsAtStart(t *testing.T) {
	h := newXDPBumHelper(t)
	upA, upB := dummyIfindex(t, "bumw-up1"), dummyIfindex(t, "bumw-up2")
	var cur atomic.Uint32
	cur.Store(upA)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: cur.Load(), Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	cur.Store(upB) // no event announces it
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := s.WatchRoutes(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if got := bumSlotUplink(t, s, h); got != upB {
		t.Errorf("slot uplink = %d once the watch started, want %d", got, upB)
	}
}

// WatchRoutes subscribes before its first rebuild: an uplink that changes
// while that rebuild runs sends its event to the subscription. The change is
// made by the rebuild's own lookup, the only lookup once the watch starts.
func TestBumWatchRoutesSubscribesBeforeItRebuilds(t *testing.T) {
	h := newXDPBumHelper(t)
	upA, upC := dummyIfindex(t, "bumw-up4"), dummyIfindex(t, "bumw-up5")
	l, err := netlink.LinkByIndex(int(upC))
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	var cur atomic.Uint32
	var during atomic.Bool
	cur.Store(upA)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		up := cur.Load()
		if during.CompareAndSwap(true, false) { // the route moves right after this lookup
			cur.Store(upC)
			_, dst, _ := net.ParseCIDR("fd00:77::/64")
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: int(upC), Dst: dst}); err != nil {
				t.Error(err)
			}
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	during.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := s.WatchRoutes(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if during.Load() {
		t.Fatal("the watch's first rebuild made no lookup")
	}
	waitUntil(t, "a route change during the first rebuild was missed", func() bool { return bumSlotUplink(t, s, h) == upC })
}

// bumSlotUplink is the uplink of the test BD's first flood slot, read under
// the rebuild's lock: no swap frees the devmap being read.
func bumSlotUplink(t *testing.T, s *BumDevmapSync, h *xdpTestHelper) uint32 {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	return devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[BumSlotKeyBase].Ifindex
}

// A build that fails leaves no devmap of the BD's old members behind: the
// BD takes the tc path, and the watch builds it again with no event, once
// building works.
func TestBumFailedBuildClearsAndRetries(t *testing.T) {
	h := newXDPBumHelper(t)
	core, logs := observer.New(zap.WarnLevel)
	up := dummyIfindex(t, "bumf-up")
	ifA, ifB := dummyIfindex(t, "bumf-a"), dummyIfindex(t, "bumf-b")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.New(core))
	s.retryPoll = 5 * time.Millisecond
	var kept []string
	staleAtKeep := false // a devmap still in while a next hop is kept, which may wait on netlink
	s.SetNeighKeeper(func(ifindex uint32, ip net.IP) error {
		kept = append(kept, neighKey(ifindex, ip))
		staleAtKeep = staleAtKeep || devmapInstalled(h, bumTestBD)
		return nil
	})
	h.bumAC(ifA)
	h.bumAC(ifB)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if _, ok := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[ifB]; !ok {
		t.Fatal("the AC is not in the first devmap")
	}
	staleAtKeep = false

	// ifB leaves the BD, and the devmaps of the rebuild cannot be made.
	if err := h.objs.HeadendL2Map.Delete(&HeadendL2Key{Ifindex: ifB, VlanId: 100}); err != nil {
		t.Fatal(err)
	}
	s.innerSpec.KeySize = 0
	kept = nil
	if err := s.SyncBD(bumTestBD); err == nil {
		t.Fatal("a build whose devmap cannot be made reported no error")
	}
	if want := []string{neighKey(up, net.ParseIP("fd00::1"))}; !slices.Equal(kept, want) {
		t.Errorf("kept %v resolved for the tc path after the build failed, want %v", kept, want)
	}
	if staleAtKeep {
		t.Error("the devmaps of the old members were still in while the next hops were kept")
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Errorf("the devmap of the old members is still in after the build failed: %v", got)
	}
	if got := devmapEntries(t, h.objs.BumLocalMap, bumTestBD); got != nil {
		t.Errorf("the local devmap of the old members is still in after the build failed: %v", got)
	}
	if n := logs.FilterMessageSnippet("replicates BUM in tc mode").Len(); n != 1 {
		t.Errorf("warned %d times about the tc path, want 1", n)
	}
	if !s.retryPending() {
		t.Fatal("a failed build is not retried")
	}

	s.innerSpec.KeySize = 4
	startWatch(t, s)
	waitUntil(t, "the failed build was not retried", func() bool { return !s.retryPending() })
	got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)
	if _, ok := got[ifA]; !ok || len(got) != 2 || got[BumSlotKeyBase].Ifindex != up {
		t.Errorf("flood devmap after the retry = %v, want %d and the slot", got, ifA)
	}
}

// devmapInstalled reports whether bd has a flood or local devmap installed.
func devmapInstalled(h *xdpTestHelper, bd uint16) bool {
	var id uint32
	return h.objs.BumFloodMap.Lookup(uint32(bd), &id) == nil || h.objs.BumLocalMap.Lookup(uint32(bd), &id) == nil
}

// A BD that its ACs split puts on the tc path loses its devmaps before its
// next hops are kept: keeping one may wait on netlink, and the old devmaps
// still send to the BD's old members.
func TestBumSplitWithdrawsTheDevmapsFirst(t *testing.T) {
	h := newXDPBumHelper(t)
	upA, upB := dummyIfindex(t, "bumw-up1"), dummyIfindex(t, "bumw-up2")
	ifA, ifB := dummyIfindex(t, "bumw-a"), dummyIfindex(t, "bumw-b")
	split := false
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		if split && q.AC == max(ifA, ifB) {
			return BumUplink{Ifindex: upB, Nexthop: net.ParseIP("fd00:b::2")}, nil
		}
		return BumUplink{Ifindex: upA, Nexthop: net.ParseIP("fd00:a::2")}, nil
	}, zap.NewNop())
	staleAtKeep := false
	s.SetNeighKeeper(func(uint32, net.IP) error {
		staleAtKeep = staleAtKeep || devmapInstalled(h, bumTestBD)
		return nil
	})
	h.bumAC(ifA)
	h.bumAC(ifB)
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if !devmapInstalled(h, bumTestBD) {
		t.Fatal("no devmap for ACs that agree")
	}
	split, staleAtKeep = true, false
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if staleAtKeep || devmapInstalled(h, bumTestBD) {
		t.Errorf("devmap in while the next hops were kept: %v, after: %v", staleAtKeep, devmapInstalled(h, bumTestBD))
	}
}

// A rebuild of several BDs swaps every devmap in before it keeps any next
// hop: keeping one may wait on netlink, and the old devmap of a BD not yet
// swapped would still send to an AC that left it.
func TestBumRebuildSwapsEveryDevmapBeforeKeepingNexthops(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumo-up")
	a1, b1 := dummyIfindex(t, "bumo-a1"), dummyIfindex(t, "bumo-b1")
	a2, b2 := dummyIfindex(t, "bumo-a2"), dummyIfindex(t, "bumo-b2")
	const bd2 = bumTestBD + 1
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	var atFirstKeep map[uint16]map[uint32]devmapVal
	s.SetNeighKeeper(func(uint32, net.IP) error {
		if atFirstKeep == nil {
			atFirstKeep = map[uint16]map[uint32]devmapVal{
				bumTestBD: devmapEntries(t, h.objs.BumFloodMap, bumTestBD),
				bd2:       devmapEntries(t, h.objs.BumFloodMap, bd2),
			}
		}
		return nil
	})
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	h.bumAC(a1)
	h.bumAC(b1)
	h.createHeadendL2Entry(a2, 100, src, segs, n, bd2)
	h.createHeadendL2Entry(b2, 100, src, segs, n, bd2)
	createFloodPeer(t, h, 0)
	psrc, _ := ParseIPv6("fc00:1::5")
	psegs, pn, _ := ParseSegments([]string{"fc00:100:9::1"})
	if err := h.mapOps.CreateBdPeer(bd2, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: pn,
		SrcAddr: psrc, Segments: psegs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	for bd, ac := range map[uint16]uint32{bumTestBD: b1, bd2: b2} {
		if _, in := devmapEntries(t, h.objs.BumFloodMap, bd)[ac]; !in {
			t.Fatalf("AC %d is not in the first devmap of BD %d", ac, bd)
		}
	}
	for _, ac := range []uint32{b1, b2} { // both leave their BDs
		if err := h.objs.HeadendL2Map.Delete(&HeadendL2Key{Ifindex: ac, VlanId: 100}); err != nil {
			t.Fatal(err)
		}
	}
	atFirstKeep = nil
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if atFirstKeep == nil {
		t.Fatal("the rebuild kept no next hop")
	}
	for bd, ac := range map[uint16]uint32{bumTestBD: b1, bd2: b2} {
		if _, in := atFirstKeep[bd][ac]; in {
			t.Errorf("BD %d still sent to AC %d when the first next hop was kept: %v", bd, ac, atFirstKeep[bd])
		}
	}
	for bd, ac := range map[uint16]uint32{bumTestBD: a1, bd2: a2} {
		if _, in := atFirstKeep[bd][ac]; !in {
			t.Errorf("BD %d did not send to AC %d when the first next hop was kept: %v", bd, ac, atFirstKeep[bd])
		}
	}
}

// A delete of ACs in several BDs rebuilds them as one rebuild: every BD
// loses the deleted ACs before any next hop is kept, which may wait on
// netlink while a BD rebuilt later still sends to its deleted AC.
func TestBumDeleteWhereRebuildsTheBDsAsOne(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumq-up")
	a1, b1 := dummyIfindex(t, "bumq-a1"), dummyIfindex(t, "bumq-b1")
	a2, b2 := dummyIfindex(t, "bumq-a2"), dummyIfindex(t, "bumq-b2")
	const bd2 = bumTestBD + 1
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	var atFirstKeep map[uint16]map[uint32]devmapVal
	record := false
	s.SetNeighKeeper(func(uint32, net.IP) error {
		if record && atFirstKeep == nil {
			atFirstKeep = map[uint16]map[uint32]devmapVal{
				bumTestBD: devmapEntries(t, h.objs.BumFloodMap, bumTestBD),
				bd2:       devmapEntries(t, h.objs.BumFloodMap, bd2),
			}
		}
		return nil
	})
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	createFloodPeer(t, h, 0)
	psrc, _ := ParseIPv6("fc00:1::5")
	psegs, pn, _ := ParseSegments([]string{"fc00:100:9::1"})
	if err := h.mapOps.CreateBdPeer(bd2, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: pn,
		SrcAddr: psrc, Segments: psegs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	h.createHeadendL2Entry(a1, 100, src, segs, n, bumTestBD)
	h.createHeadendL2Entry(b1, 100, src, segs, n, bumTestBD)
	h.createHeadendL2Entry(a2, 100, src, segs, n, bd2)
	h.createHeadendL2Entry(b2, 100, src, segs, n, bd2)
	for bd, ac := range map[uint16]uint32{bumTestBD: b1, bd2: b2} {
		if _, in := devmapEntries(t, h.objs.BumFloodMap, bd)[ac]; !in {
			t.Fatalf("AC %d is not in the first devmap of BD %d", ac, bd)
		}
	}
	record = true
	if n, err := h.mapOps.DeleteHeadendL2Where(func(i uint32) bool { return i == b1 || i == b2 }); err != nil || n != 2 {
		t.Fatalf("DeleteHeadendL2Where = %d, %v; want 2, nil", n, err)
	}
	if atFirstKeep == nil {
		t.Fatal("the rebuild kept no next hop")
	}
	for bd, ac := range map[uint16]uint32{bumTestBD: b1, bd2: b2} {
		if _, in := atFirstKeep[bd][ac]; in {
			t.Errorf("BD %d still sent to AC %d when the first next hop was kept: %v", bd, ac, atFirstKeep[bd])
		}
	}
}

// SyncBDs builds a BD named twice once, in the order given: a second build
// would install over, or undo, what the first left.
func TestBumSyncBDsBuildsEachBDOnce(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumd-up")
	x, y := dummyIfindex(t, "bumd-x"), dummyIfindex(t, "bumd-y")
	const bd2 = bumTestBD + 1
	var queried []uint32
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		queried = append(queried, q.AC)
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	s.SetNeighKeeper(func(uint32, net.IP) error { return nil })
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(x, 100, src, segs, n, bumTestBD)
	h.createHeadendL2Entry(y, 100, src, segs, n, bd2)
	createFloodPeer(t, h, 0)
	psrc, _ := ParseIPv6("fc00:1::5")
	psegs, pn, _ := ParseSegments([]string{"fc00:100:9::1"})
	if err := h.mapOps.CreateBdPeer(bd2, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: pn,
		SrcAddr: psrc, Segments: psegs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBDs(bd2, bumTestBD, bd2, 0, bumTestBD); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(queried, []uint32{y, x}) {
		t.Errorf("looked up the ACs %v, want [%d %d]: each BD once, in order", queried, y, x)
	}
}

// A next hop an unsure slot keeps from before whose device went is dropped:
// kept, a later retry would make it managed on a device made with its index.
func TestBumDropsAKeptNexthopWhoseDeviceWent(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumg-up")
	failLookup := false
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		if failLookup {
			return BumUplink{}, errors.New("lookup failed")
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::7")}, nil
	}, zap.NewNop())
	var kept []string
	gone := false
	s.SetNeighKeeper(func(ifindex uint32, ip net.IP) error {
		kept = append(kept, neighKey(ifindex, ip))
		if gone {
			return fmt.Errorf("make neighbour %s on %d managed: %w", ip, ifindex, unix.ENODEV)
		}
		return nil
	})
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	failLookup, gone = true, true // the slot is unsure, and the uplink went
	_ = s.SyncAll()
	gone = false
	kept = nil
	_ = s.SyncAll() // the retry, the slot still unsure
	if slices.Contains(kept, neighKey(up, net.ParseIP("fd00::7"))) {
		t.Errorf("kept %v: the next hop of a device that went is still made", kept)
	}
}

// An AC moved to another BD is taken out of its old BD's devmaps, and put
// into the new BD's, before any next hop is kept: keeping one may wait on
// netlink, and meanwhile the AC would get the old BD's BUM, or miss the new
// BD's.
func TestBumMovedACLeavesItsOldBDFirst(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumv-up")
	x, y, z := dummyIfindex(t, "bumv-x"), dummyIfindex(t, "bumv-y"), dummyIfindex(t, "bumv-z")
	const bd2 = bumTestBD + 1
	var queried []uint32 // the ACs the builds look up, in order
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		queried = append(queried, q.AC)
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	var oldAtFirstKeep, newAtFirstKeep map[uint32]devmapVal
	watching := false
	s.SetNeighKeeper(func(uint32, net.IP) error {
		if watching && oldAtFirstKeep == nil {
			oldAtFirstKeep = devmapEntries(t, h.objs.BumFloodMap, bumTestBD)
			newAtFirstKeep = devmapEntries(t, h.objs.BumFloodMap, bd2)
		}
		return nil
	})
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	ac := func(ifindex uint32, bd uint16) {
		t.Helper()
		if err := h.mapOps.CreateHeadendL2(ifindex, 100, &HeadendEntry{
			Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
			SrcAddr: src, Segments: segs, BdId: bd,
		}, [ESILen]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	createFloodPeer(t, h, 0)
	psrc, _ := ParseIPv6("fc00:1::5")
	psegs, pn, _ := ParseSegments([]string{"fc00:100:9::1"})
	if err := h.mapOps.CreateBdPeer(bd2, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: pn,
		SrcAddr: psrc, Segments: psegs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	ac(x, bumTestBD)
	ac(y, bumTestBD)
	ac(z, bd2)
	if _, in := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[y]; !in {
		t.Fatal("the AC is not in its first BD's devmap")
	}
	watching, queried = true, nil
	ac(y, bd2)
	if oldAtFirstKeep == nil {
		t.Fatal("the move kept no next hop")
	}
	if len(queried) == 0 || queried[0] != x {
		t.Errorf("the builds looked up %v, want the BD the AC left (%d) first", queried, x)
	}
	if _, in := oldAtFirstKeep[y]; in {
		t.Errorf("the old BD still sent to the moved AC when the first next hop was kept: %v", oldAtFirstKeep)
	}
	if _, in := newAtFirstKeep[y]; !in {
		t.Errorf("the new BD did not send to the moved AC yet when the first next hop was kept: %v", newAtFirstKeep)
	}
	if _, in := devmapEntries(t, h.objs.BumFloodMap, bd2)[y]; !in {
		t.Error("the moved AC is not in its new BD's devmap")
	}
}

// An AC moved between bridge domains is rebuilt out of one and into the
// other as one rebuild: a next hop only the moved AC's lookup selects is not
// given up between the two, where the keeper could take it for unused.
func TestBumMovedACKeepsItsNexthopAcrossTheRebuilds(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumm-up")
	x, y, z := dummyIfindex(t, "bumm-x"), dummyIfindex(t, "bumm-y"), dummyIfindex(t, "bumm-z")
	const bd2 = bumTestBD + 1
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		if q.AC == y { // an iif rule of the moved AC selects another gateway
			return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::9")}, nil
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	s.SetNeighKeeper(func(uint32, net.IP) error { return nil })
	var released []string
	s.SetNeighRelease(func(ifindex uint32, ip net.IP) { released = append(released, neighKey(ifindex, ip)) })
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	ac := func(ifindex uint32, bd uint16) {
		t.Helper()
		if err := h.mapOps.CreateHeadendL2(ifindex, 100, &HeadendEntry{
			Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
			SrcAddr: src, Segments: segs, BdId: bd,
		}, [ESILen]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	createFloodPeer(t, h, 0)
	psrc, _ := ParseIPv6("fc00:1::5")
	psegs, pn, _ := ParseSegments([]string{"fc00:100:9::1"})
	if err := h.mapOps.CreateBdPeer(bd2, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: pn,
		SrcAddr: psrc, Segments: psegs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	ac(x, bumTestBD)
	ac(y, bumTestBD)
	ac(z, bd2)
	released = nil
	ac(y, bd2)
	if len(released) != 0 {
		t.Errorf("gave up %v while the moved AC still used it", released)
	}
}

// A BD a moved AC makes unservable (its ACs' VLAN IDs differ) keeps its next
// hops for the tc path only once the BD the AC left has its new devmaps in:
// keeping one may wait on netlink.
func TestBumMovedACIntoAnUnservableBDLeavesItsOldBDFirst(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumu-up")
	x, y, z := dummyIfindex(t, "bumu-x"), dummyIfindex(t, "bumu-y"), dummyIfindex(t, "bumu-z")
	const bd2 = bumTestBD + 1
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	var oldAtFirstKeep map[uint32]devmapVal
	watching := false
	s.SetNeighKeeper(func(uint32, net.IP) error {
		if watching && oldAtFirstKeep == nil {
			oldAtFirstKeep = devmapEntries(t, h.objs.BumFloodMap, bumTestBD)
		}
		return nil
	})
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	ac := func(ifindex uint32, vlan, bd uint16) {
		t.Helper()
		if err := h.mapOps.CreateHeadendL2(ifindex, vlan, &HeadendEntry{
			Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
			SrcAddr: src, Segments: segs, BdId: bd,
		}, [ESILen]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	createFloodPeer(t, h, 0)
	psrc, _ := ParseIPv6("fc00:1::5")
	psegs, pn, _ := ParseSegments([]string{"fc00:100:9::1"})
	if err := h.mapOps.CreateBdPeer(bd2, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: pn,
		SrcAddr: psrc, Segments: psegs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	ac(x, 100, bumTestBD)
	ac(y, 100, bumTestBD)
	ac(z, 200, bd2)
	if _, in := devmapEntries(t, h.objs.BumFloodMap, bumTestBD)[y]; !in {
		t.Fatal("the AC is not in its first BD's devmap")
	}
	watching = true
	ac(y, 100, bd2)
	if oldAtFirstKeep == nil {
		t.Fatal("the move kept no next hop")
	}
	if _, in := oldAtFirstKeep[y]; in {
		t.Errorf("the old BD still sent to the moved AC when the first next hop was kept: %v", oldAtFirstKeep)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bd2); got != nil {
		t.Errorf("the BD with mixed VLAN IDs has a devmap: %v", got)
	}
}

// A devmap that refuses an entry for a device that exists fails the build,
// and the watch retries it: left out, the AC would get no BUM and nothing
// would say so. Only a device that is gone is left out.
func TestBumRefusedEntryFailsTheBuild(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bume-up")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.bumAC(1)
	flags := s.innerSpec.Flags
	s.innerSpec.Flags |= unix.BPF_F_RDONLY // user space may not write the map
	if err := s.SyncBD(bumTestBD); !errors.Is(err, unix.EPERM) {
		t.Fatalf("a build whose only AC is refused: %v, want EPERM", err)
	}
	createFloodPeer(t, h, 0)
	if err := s.SyncBD(bumTestBD); !errors.Is(err, unix.EPERM) {
		t.Fatalf("a build whose entries are refused: %v, want EPERM", err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Errorf("a devmap without its entries is in: %v", got)
	}
	if !s.retryPending() {
		t.Error("the build is not retried")
	}
	s.innerSpec.Flags = flags

	// The AC goes in and only the slot is refused: its egress program is
	// not one a devmap takes.
	egress := s.egress
	s.egress = h.objs.VinberoMain
	if err := s.SyncBD(bumTestBD); !errors.Is(err, unix.EINVAL) || !strings.Contains(err.Error(), "flood slot") {
		t.Fatalf("a build whose slot is refused: %v, want EINVAL for the flood slot", err)
	}
	if !s.retryPending() {
		t.Error("the build whose slot is refused is not retried")
	}
	s.egress = egress
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); len(got) != 2 {
		t.Errorf("flood devmap after the retry = %v, want the AC and the slot", got)
	}
	if s.retryPending() {
		t.Error("still retrying after the build succeeded")
	}

	if deviceGone(unix.ENOMEM, 1<<30) || deviceGone(unix.EINVAL, up) || !deviceGone(unix.EINVAL, 1<<30) {
		t.Error("only EINVAL for a missing device means the device is gone")
	}
}

// While a rebuild runs, the BUM sync does not say that it knows its next
// hops: one of its lookups may fail for a next hop no slot claimed yet, and
// the keeper must not give that one back meanwhile.
func TestBumUnknownWhileItRebuilds(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumur-up")
	var during []bool
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		during = append(during, h.mapOps.bumNeighsKnown())
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	s.SetNeighKeeper(func(uint32, net.IP) error { return nil })
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	for name, sync := range map[string]func() error{
		"SyncAll": s.SyncAll,
		"SyncBD":  func() error { return s.SyncBD(bumTestBD) },
	} {
		if err := s.SyncAll(); err != nil {
			t.Fatal(err)
		}
		if !h.mapOps.bumNeighsKnown() {
			t.Fatal("not known after a rebuild that read everything")
		}
		during = nil
		if err := sync(); err != nil {
			t.Fatal(err)
		}
		if len(during) == 0 || slices.Contains(during, true) {
			t.Errorf("%s: known during its lookups: %v, want false each time", name, during)
		}
	}
}

// A SyncAll that cannot read the maps it builds from removes every installed
// devmap, as any of them may be stale, and the watch retries it.
func TestBumFailedScanClearsTheDevmaps(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumsc-up")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if devmapEntries(t, h.objs.BumFloodMap, bumTestBD) == nil {
		t.Fatal("no devmap after the first build")
	}
	listACs := s.listACs
	s.listACs = func() (map[uint16][]bumAC, error) { return nil, unix.ENOMEM }
	if err := s.SyncAll(); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("SyncAll with a failed scan: %v, want ENOMEM", err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); got != nil {
		t.Errorf("the devmap is still in after a failed scan: %v", got)
	}
	if got := devmapEntries(t, h.objs.BumLocalMap, bumTestBD); got != nil {
		t.Errorf("the local devmap is still in after a failed scan: %v", got)
	}
	if !s.retryPending() {
		t.Error("a failed scan is not retried")
	}
	s.listACs = listACs
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if got := devmapEntries(t, h.objs.BumFloodMap, bumTestBD); len(got) != 2 {
		t.Errorf("flood devmap after the retry = %v, want the AC and the slot", got)
	}
	if s.retryPending() {
		t.Error("still retrying after the scan succeeded")
	}
}

// A rebuild cannot say that the slots' next hops may be unknown while the
// keeper checks and deletes one: the keeper does both under bumNeighMu, and
// the rebuild says so under it too, so a release ends before the rebuild
// starts or sees it.
func TestBumRebuildWaitsForARelease(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumrw-up")
	var gate chan struct{} // set: a lookup says it began, then waits for it
	began := make(chan struct{}, 1)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		if gate != nil {
			select {
			case began <- struct{}{}:
			default:
			}
			<-gate
		}
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	s.SetNeighKeeper(func(uint32, net.IP) error { return nil })
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	gate = make(chan struct{})
	bumNeighMu.Lock() // a release between its check and its delete
	done := make(chan error, 1)
	go func() { done <- s.SyncAll() }()
	select {
	case <-began:
		t.Error("the rebuild got past its start while a release held bumNeighMu")
	case <-time.After(100 * time.Millisecond):
	}
	known := h.mapOps.bumNeighsKnown()
	bumNeighMu.Unlock()
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !known {
		t.Error("a rebuild withdrew what the sync knows while a release was deleting")
	}
}

// A failed scan also removes the devmaps a BD's earlier removal could not:
// the BD is no longer counted as built, only as failed.
func TestBumFailedScanClearsWhatAFailedRemovalLeft(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumsr-up")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: up, Nexthop: net.ParseIP("fd00::1")}, nil
	}, zap.NewNop())
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock() // what clearBDLocked leaves when its delete fails
	delete(s.built, bumTestBD)
	s.failed[bumTestBD] = struct{}{}
	s.mu.Unlock()
	s.listACs = func() (map[uint16][]bumAC, error) { return nil, unix.ENOMEM }
	if err := s.SyncAll(); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("SyncAll with a failed scan: %v, want ENOMEM", err)
	}
	if got := devmapEntries(t, h.objs.BumLocalMap, bumTestBD); got != nil {
		t.Errorf("the local devmap an earlier removal left is still in after a failed scan: %v", got)
	}
}

// A writer whose BUM rebuild follows its write (a bridge-domain peer
// created or rewritten, a change to the front door's classification) holds
// the keeper's releases back until the rebuild has looked the slots up, and
// first waits for a release already running (a call of the hook with no
// destination): the rebuild claims a next hop only an AC's lookup selects.
func TestBumRebuildingWritersHoldReleases(t *testing.T) {
	h := newXDPBumHelper(t)
	var lookups, held, waits int
	h.mapOps.SetEncapChangeHook(func(dsts []netip.Addr) {
		if len(dsts) == 0 {
			waits++
		}
	})
	t.Cleanup(func() { h.mapOps.SetEncapChangeHook(nil) })
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP },
		func(UplinkQuery) (BumUplink, error) {
			lookups++
			if h.mapOps.encapWritesInFlight() {
				held++
			}
			return BumUplink{Ifindex: 1}, nil
		}, zap.NewNop())
	h.bumAC(1)
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	src, _ := ParseIPv6("fc00:1::5")
	peer := func(seg string) *HeadendEntry {
		segs, n, _ := ParseSegments([]string{seg})
		return &HeadendEntry{
			Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
			SrcAddr: src, Segments: segs,
		}
	}
	for _, w := range []struct {
		name  string
		write func() error
	}{
		{"create", func() error {
			return h.mapOps.CreateBdPeerOwned(bumTestBD, 0, peer("fc00:100:1::1"), [ESILen]byte{}, [IPv6AddrLen]byte{}, false, OwnerRPC)
		}},
		{"create at a free index", func() error {
			_, err := h.mapOps.CreateBdPeerAtFreeIndexOwned(bumTestBD, peer("fc00:100:2::1"), [ESILen]byte{}, [IPv6AddrLen]byte{}, false, OwnerRPC)
			return err
		}},
		{"update", func() error {
			return errors.Join(h.mapOps.UpdateBdPeersOwned(bumTestBD, []BdPeerUpdate{{Index: 0, Entry: peer("fc00:100:3::1")}}, OwnerRPC)...)
		}},
		{"ingress VRF", func() error {
			return h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: 100}: 0})
		}},
		{"ingress policy", func() error { return h.mapOps.SetIngressPolicy(true, false, 0) }},
	} {
		lookups, held, waits = 0, 0, 0
		if err := w.write(); err != nil {
			t.Fatalf("%s: %v", w.name, err)
		}
		if lookups == 0 || held != lookups {
			t.Errorf("%s: %d of the rebuild's %d lookups ran with the releases held, want every one", w.name, held, lookups)
		}
		if waits == 0 {
			t.Errorf("%s: did not wait for a release already running", w.name)
		}
		if h.mapOps.encapWritesInFlight() {
			t.Errorf("%s: the releases are still held after the write", w.name)
		}
	}
}
