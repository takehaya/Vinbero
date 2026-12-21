package bpf

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// EncapDestinations reads the first segment of every kind of encapsulation
// from the maps, whoever wrote them: IPv4 and IPv6 headends, an MUP session,
// an ECMP path, an SR policy's first transport SID, an L2 headend circuit, a
// BD peer and an End.B6.Encaps policy. A MUP gate (no segments) adds none.
func TestEncapDestinations(t *testing.T) {
	h := newXDPTestHelper(t)
	src, _ := ParseIPv6("fc00:e01::1")
	seg := func(s string) ([10][16]byte, uint8) {
		segs, n, err := ParseSegments([]string{s, "fc00:eff::1"})
		if err != nil {
			t.Fatal(err)
		}
		return segs, n
	}
	want := []string{}
	add := func(s string) ([10][16]byte, uint8) { want = append(want, s); return seg(s) }

	s, n := add("fc00:d01::1")
	h.createHeadendEntry("10.1.0.0/24", src, [16]byte{}, s, n, true)
	s, n = add("fc00:d02::1")
	h.createHeadendEntry("2001:db8:1::/64", src, [16]byte{}, s, n, false)
	s, n = add("fc00:d03::1")
	h.createMupUplinkSession("192.0.2.1", 7, 32, src, s, n, MupArgsOffsetNone)
	h.createMupUplinkGate("192.0.2.1/32")
	s, n = add("fc00:d04::1")
	if err := h.mapOps.PutEcmpGroup(9, []EcmpPath{{Entry: &HeadendEntry{Mode: modeHEncaps, NumSegments: n, SrcAddr: src, Segments: s}, Weight: 1}}, OwnerRPC); err != nil {
		t.Fatalf("PutEcmpGroup: %v", err)
	}
	want = append(want, "fc00:d05::1")
	if err := h.mapOps.UpsertSRPolicy(5, []netip.Addr{netip.MustParseAddr("fc00:d05::1"), netip.MustParseAddr("fc00:d05::2")}); err != nil {
		t.Fatalf("UpsertSRPolicy: %v", err)
	}
	s, n = add("fc00:d06::1")
	h.createHeadendL2Entry(1, 30, src, s, n, 0)
	s, n = add("fc00:d07::1")
	if err := h.mapOps.CreateBdPeer(100, 1, &HeadendEntry{Mode: modeHEncaps, NumSegments: n, SrcAddr: src, Segments: s, BdId: 100}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatalf("CreateBdPeer: %v", err)
	}
	s, n = add("fc00:d08::1")
	h.createSidFunctionB6("fc00:b6::1/128", actionEndB6Encaps, modeHEncaps, src, s, n)

	got, err := h.mapOps.EncapDestinations()
	if err != nil {
		t.Fatalf("EncapDestinations: %v", err)
	}
	var gotS []string
	for _, a := range got {
		gotS = append(gotS, a.String())
	}
	slices.Sort(want)
	if !slices.Equal(gotS, want) {
		t.Errorf("destinations = %v, want %v", gotS, want)
	}
}

// An End.AD cache row a forward packet is rewriting (its sequence counter
// odd) is not taken for what it holds: the read reports it, so the keeper
// gives nothing back on it, and the row is read once the counter is even.
func TestEncapDestinationsWaitForAnAdCacheRowToSettle(t *testing.T) {
	h := newXDPTestHelper(t)
	da := netip.MustParseAddr("fc00:ad::1")
	row := func(seq uint64) *AdCacheVal {
		ad := &AdCacheVal{Seq: seq, HdrLen: 64, Valid: 1}
		ad.Hdr[0] = 0x60
		b := da.As16()
		copy(ad.Hdr[24:40], b[:])
		return ad
	}
	key := &ServiceIngressKey{Ifindex: 1, VlanId: 7}
	if err := h.objs.AdCacheMap.Put(key, row(3)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.mapOps.EncapDestinations(); err == nil {
		t.Error("a row being rewritten was read as settled")
	}
	if _, err := h.mapOps.seededEncapDestinations(); err == nil {
		t.Error("a row being rewritten was read as settled by the cache read")
	}
	if err := h.objs.AdCacheMap.Put(key, row(4)); err != nil {
		t.Fatal(err)
	}
	got, err := h.mapOps.seededEncapDestinations()
	if err != nil || !slices.Equal(got, []netip.Addr{da}) {
		t.Errorf("seeded = %v, %v; want %v", got, err, da)
	}
}

// encapNeighEnv is a namespace pair: this test's namespace (the PE) reaches
// the underlay gateway over a veth whose peer sits in its own namespace and
// answers Neighbor Solicitations for two addresses, gw1 and gw2. The SIDs
// (fc00:e00::/32) are routed via gw1 in the main table. The PE's tenant
// port is enslaved to a VRF whose table ends in an unreachable default. No
// neighbour entry for either gateway is installed.
type encapNeighEnv struct {
	tenant   uint32
	uplink   int
	peerMAC  net.HardwareAddr
	gw1, gw2 net.IP
	peer     *netlink.Handle // the gateway's namespace
}

// encapNeighGwAddrs are the gateway's addresses (gw1, gw2).
var encapNeighGwAddrs = []string{"fd00:e::2/64", "fd00:e::3/64"}

func newEncapNeighEnv(t *testing.T) *encapNeighEnv {
	t.Helper()
	inNewNetns(t)
	pe, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := netns.New() // switches this thread to the new namespace
	if err != nil {
		t.Skipf("cannot create the peer namespace: %v", err)
	}
	if err := netns.Set(pe); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close(); _ = pe.Close() })

	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eneigh-up"}, PeerName: "eneigh-gw"}); err != nil {
		t.Fatalf("add veth: %v", err)
	}
	gwLink, err := netlink.LinkByName("eneigh-gw")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(gwLink, int(peer)); err != nil {
		t.Fatalf("move the peer: %v", err)
	}
	ph, err := netlink.NewHandleAt(peer, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ph.Close)
	gwLink, err = ph.LinkByName("eneigh-gw")
	if err != nil {
		t.Fatal(err)
	}
	e := &encapNeighEnv{gw1: net.ParseIP("fd00:e::2"), gw2: net.ParseIP("fd00:e::3"), peerMAC: gwLink.Attrs().HardwareAddr, peer: ph}
	e.setPeerLink(t, true)

	up, err := netlink.LinkByName("eneigh-up")
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := netlink.ParseAddr("fd00:e::1/64")
	addr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(up, addr); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(up); err != nil {
		t.Fatal(err)
	}
	e.uplink = up.Attrs().Index
	e.routeSIDsVia(t, e.gw1)

	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "eneigh-vrf"}, Table: 100}); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("kernel lacks the vrf module: %v", err)
		}
		t.Fatal(err)
	}
	vrf, _ := netlink.LinkByName("eneigh-vrf")
	if err := netlink.LinkSetUp(vrf); err != nil {
		t.Fatal(err)
	}
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		_, dst, _ := net.ParseCIDR(cidr)
		if err := netlink.RouteAdd(&netlink.Route{Table: 100, Type: unix.RTN_UNREACHABLE, Dst: dst, Priority: 4278198272}); err != nil {
			t.Fatal(err)
		}
	}
	e.tenant = uint32(linkUp(t, "eneigh-ten", "fd00:f::1/64"))
	ten, _ := netlink.LinkByName("eneigh-ten")
	if err := netlink.LinkSetMaster(ten, vrf); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(ten); err != nil {
		t.Fatal(err)
	}
	return e
}

// setPeerLink takes the gateway's end of the uplink up or down, which gives
// the uplink its carrier or takes it away. Going up, the gateway's addresses
// are added (again): an IPv6 admin down drops them (keep_addr_on_down=0),
// where a real router keeps them.
func (e *encapNeighEnv) setPeerLink(t *testing.T, up bool) {
	t.Helper()
	l, err := e.peer.LinkByName("eneigh-gw")
	if err != nil {
		t.Fatal(err)
	}
	if !up {
		if err := e.peer.LinkSetDown(l); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := e.peer.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	for _, a := range encapNeighGwAddrs {
		addr, _ := netlink.ParseAddr(a)
		addr.Flags = unix.IFA_F_NODAD
		if err := e.peer.AddrReplace(l, addr); err != nil {
			t.Fatalf("peer address %s: %v", a, err)
		}
	}
}

func (e *encapNeighEnv) routeSIDsVia(t *testing.T, gw net.IP) {
	t.Helper()
	_, sids, _ := net.ParseCIDR("fc00:e00::/32")
	if err := netlink.RouteReplace(&netlink.Route{Dst: sids, Gw: gw, LinkIndex: e.uplink}); err != nil {
		t.Fatalf("route the SIDs via %s: %v", gw, err)
	}
}

func (e *encapNeighEnv) hasNeigh(ip net.IP) bool {
	_, ok := e.neigh(ip)
	return ok
}

// neigh is the uplink's neighbour entry for ip.
func (e *encapNeighEnv) neigh(ip net.IP) (netlink.Neigh, bool) {
	neighs, _ := netlink.NeighList(e.uplink, netlink.FAMILY_V6)
	for _, n := range neighs {
		if n.IP.Equal(ip) {
			return n, true
		}
	}
	return netlink.Neigh{}, false
}

// neighCount is the number of global unicast neighbour entries on the
// uplink (the kernel's own multicast and link-local entries left out).
func (e *encapNeighEnv) neighCount() int {
	neighs, _ := netlink.NeighList(e.uplink, netlink.FAMILY_V6)
	n := 0
	for _, x := range neighs {
		if x.IP.IsGlobalUnicast() {
			n++
		}
	}
	return n
}

// A tenant encapsulation from an enslaved AC, with a static underlay route
// and no neighbour entry for its gateway, cannot recover by itself: XDP
// hands the packet to the kernel, which drops it at the VRF table's
// unreachable default, so the gateway is never solicited. Once the keeper
// has swept, the kernel resolves the gateway with no other traffic, and the
// encapsulation is redirected to it. After the route moves to another
// gateway, a pass makes that one resolve and gives the first one back;
// flipping the route back and forth does not grow the neighbour table.
func TestEncapNeighKeeperResolvesTenantNexthop(t *testing.T) {
	h := newXDPTestHelper(t)
	e := newEncapNeighEnv(t)
	// The packet comes from the tenant AC, so the entry is in its VRF; the
	// keeper reads every VRF.
	h.headendVRFs = []uint32{1}

	src, _ := ParseIPv6("fc00:e01::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00:e00::1"})
	h.createHeadendEntry("10.99.0.0/24", src, [16]byte{}, segments, numSegments, true)
	if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: e.tenant}: 1}); err != nil {
		t.Fatal(err)
	}
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.98.0.1"), net.ParseIP("10.99.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	redirected := func() bool {
		ret, out := h.runOnIfindex(slices.Clone(pkt), e.tenant)
		return ret == XDP_REDIRECT && slices.Equal(out[0:6], []byte(e.peerMAC))
	}
	converges := func(what string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !redirected() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the encapsulation is not redirected to the gateway after 10s", what)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Nothing solicits the gateway on its own.
	for range 5 {
		if ret, _ := h.runOnIfindex(slices.Clone(pkt), e.tenant); ret != XDP_PASS {
			t.Fatalf("before the keeper: ret %d, want XDP_PASS (no neighbour)", ret)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if e.hasNeigh(e.gw1) {
		t.Fatalf("a neighbour entry for %s appeared without the keeper", e.gw1)
	}

	k := NewEncapNeighKeeper(h.mapOps, zap.NewNop())

	k.releaseGrace = 0 // what is given back, not when (TestEncapNeighKeeperWaitsBeforeARelease)
	targets, err := k.Sweep()
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(targets) != 1 || targets[0].Ifindex != uint32(e.uplink) || !targets[0].IP.Equal(e.gw1) {
		t.Fatalf("keeper covers %+v, want gw1 on the uplink", targets)
	}
	converges("gateway 1")

	reroute := func(gw net.IP) {
		t.Helper()
		e.routeSIDsVia(t, gw)
		k.setFlag(true, false)
		if err := k.pass(); err != nil {
			t.Fatalf("pass after the route change: %v", err)
		}
	}
	reroute(e.gw2)
	converges("gateway 2")
	if e.hasNeigh(e.gw1) {
		t.Errorf("the managed entry for %s is still there after no destination uses it", e.gw1)
	}
	for i := range 20 {
		if i%2 == 0 {
			reroute(e.gw1)
		} else {
			reroute(e.gw2)
		}
	}
	if n := e.neighCount(); n > 1 {
		neighs, _ := netlink.NeighList(e.uplink, netlink.FAMILY_V6)
		t.Errorf("%d neighbour entries on the uplink after 20 route changes, want 1: %+v", n, neighs)
	}
	converges("gateway 2 after the churn")
}

// The keeper keeps both next hops the data plane can use: the main table's
// (a tenant AC's direct lookup) and the one the ip rules select (the global
// VRF's lookup), here a rule ahead of main that sends the SIDs to table 200.
// A destination behind a blackhole route has no next hop, which is not an
// error.
func TestEncapNeighKeeperMainAndRuleNexthops(t *testing.T) {
	h := newXDPTestHelper(t)
	e := newEncapNeighEnv(t)
	_, sids, _ := net.ParseCIDR("fc00:e00::/32")
	if err := netlink.RouteAdd(&netlink.Route{Dst: sids, Gw: e.gw2, LinkIndex: e.uplink, Table: 200}); err != nil {
		t.Fatal(err)
	}
	rule := netlink.NewRule()
	rule.Family = netlink.FAMILY_V6
	rule.Dst = sids
	rule.Table = 200
	rule.Priority = 100
	if err := netlink.RuleAdd(rule); err != nil {
		t.Fatalf("RuleAdd: %v", err)
	}
	_, hole, _ := net.ParseCIDR("fc00:dead::/32")
	if err := netlink.RouteAdd(&netlink.Route{Dst: hole, Type: unix.RTN_BLACKHOLE}); err != nil {
		t.Fatal(err)
	}

	src, _ := ParseIPv6("fc00:e01::1")
	for i, sid := range []string{"fc00:e00::1", "fc00:dead::1"} {
		segs, n, _ := ParseSegments([]string{sid})
		h.createHeadendEntry(fmt.Sprintf("10.9%d.0.0/24", i), src, [16]byte{}, segs, n, true)
	}
	core, logs := observer.New(zap.WarnLevel)
	k := NewEncapNeighKeeper(h.mapOps, zap.New(core))
	k.releaseGrace = 0 // what is given back, not when (TestEncapNeighKeeperWaitsBeforeARelease)
	targets, err := k.Sweep()
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	var ips []string
	for _, tg := range targets {
		ips = append(ips, tg.IP.String())
	}
	slices.Sort(ips)
	if !slices.Equal(ips, []string{e.gw1.String(), e.gw2.String()}) {
		t.Errorf("next hops = %v, want the main table's %s and the rule's %s", ips, e.gw1, e.gw2)
	}
	if logs.Len() != 0 {
		t.Errorf("warnings for a normal configuration: %v", logs.All())
	}
}

// ===== Unprivileged: the keeper's logic with fakes =====

type fakeNeighTable struct {
	entries map[string]netlink.Neigh // "ifindex/ip"
	// ours are the entries marked vinberod's (neighProtocol).
	ours  map[string]bool
	lists int
	sets  []string
	dels  []string
}

func (f *fakeNeighTable) ops() neighOps {
	return neighOps{
		list: func(ifindex, family int) ([]neighEntry, error) {
			f.lists++
			var out []neighEntry
			for key, n := range f.entries {
				if ifindex == 0 || n.LinkIndex == ifindex {
					e := neighEntry{Neigh: n}
					if f.ours[key] {
						e.Protocol = neighProtocol
					}
					out = append(out, e)
				}
			}
			return out, nil
		},
		get: func(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
			key := neighKey(ifindex, ip)
			n, ok := f.entries[key]
			e := neighEntry{Neigh: n}
			if f.ours[key] {
				e.Protocol = neighProtocol
			}
			return e, ok, nil
		},
		setManaged: func(ifindex uint32, ip net.IP, how neighMark) error {
			key := neighKey(ifindex, ip)
			if _, ok := f.entries[key]; !ok && how != neighNew {
				return unix.ENOENT
			} else if ok && how == neighNew {
				return unix.EEXIST
			}
			f.sets = append(f.sets, key)
			f.entries[key] = netlink.Neigh{LinkIndex: int(ifindex), IP: ip, FlagsExt: netlink.NTF_EXT_MANAGED, Flags: netlink.NTF_EXT_LEARNED}
			if how != neighAgain {
				if f.ours == nil {
					f.ours = map[string]bool{}
				}
				f.ours[key] = true
			}
			return nil
		},
		del: func(n netlink.Neigh) error {
			key := neighKey(uint32(n.LinkIndex), n.IP)
			f.dels = append(f.dels, key)
			delete(f.entries, key)
			delete(f.ours, key)
			return nil
		},
	}
}

func route(cidr string, gw string, link int) netlink.Route {
	_, dst, _ := net.ParseCIDR(cidr)
	r := netlink.Route{Dst: dst, LinkIndex: link, Type: unix.RTN_UNICAST}
	if gw != "" {
		r.Gw = net.ParseIP(gw)
	}
	return r
}

// newFakeKeeper is a keeper over a fixed main table, a rule lookup that
// finds nothing, and a fake neighbour table. walk is what the maps hold.
func newFakeKeeper(t *testing.T, main *[]netlink.Route, walk *[]netip.Addr, nt *fakeNeighTable, lg *zap.Logger) (*EncapNeighKeeper, *int) {
	t.Helper()
	ruleGets := 0
	k := NewEncapNeighKeeper(nil, lg)
	k.releaseGrace = 0 // what is given back, not when (TestEncapNeighKeeperWaitsBeforeARelease)
	k.walk = func() ([]netip.Addr, error) { return slices.Clone(*walk), nil }
	k.res = resolver{
		dumpMain: func() ([]netlink.Route, error) { return *main, nil },
		ruleGet: func(net.IP) ([]netlink.Route, error) {
			ruleGets++
			return nil, unix.ENETUNREACH
		},
	}
	k.neigh = nt.ops()
	k.claim = func(ifindex uint32, ip net.IP) error { // the fake table has one protocol
		_, err := makeNeighManaged(k.neigh, ifindex, ip)
		return err
	}
	return k, &ruleGets
}

// useKernelNeighs has k keep the kernel's neighbour table.
func useKernelNeighs(k *EncapNeighKeeper) {
	k.neigh = kernelNeighOps(neighProtocol)
	k.claim = func(ifindex uint32, ip net.IP) error {
		return claimNeigh(kernelNeighOps(bumNeighProtocol), ifindex, ip)
	}
}

// A write resolves only its new destinations; the neighbour table is listed
// once per device and family per pass however many next hops it holds; a
// next hop no destination uses any more is given back, and only if the
// keeper made it: static entries, entries already managed by someone else
// and BUM next hops stay.
func TestEncapNeighKeeperIncremental(t *testing.T) {
	main := []netlink.Route{
		route("fc00:1::/32", "fe80::1", 2),
		route("fc00:2::/32", "fe80::2", 2),
		route("fc00:3::/32", "fe80::3", 2),
		route("fc00:4::/32", "fe80::4", 3),
		route("fc00:5::/32", "fe80::5", 3),
	}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{
		neighKey(3, net.ParseIP("fe80::4")): {LinkIndex: 3, IP: net.ParseIP("fe80::4"), State: netlink.NUD_PERMANENT},
		neighKey(3, net.ParseIP("fe80::5")): {LinkIndex: 3, IP: net.ParseIP("fe80::5"), FlagsExt: netlink.NTF_EXT_MANAGED},
	}}
	k, ruleGets := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())

	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if nt.lists != 1 || len(nt.sets) != 2 {
		t.Errorf("sweep: %d neighbour lists, %d sets; want 1 list (one device) and 2 sets", nt.lists, len(nt.sets))
	}

	// A write of a known destination and three new ones: only the new
	// ones are resolved.
	*ruleGets = 0
	nt.lists = 0
	k.Notify([]netip.Addr{netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:3::1"),
		netip.MustParseAddr("fc00:4::1"), netip.MustParseAddr("fc00:5::1")})
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if *ruleGets != 3 {
		t.Errorf("rule lookups = %d, want 3 (the new destinations only)", *ruleGets)
	}
	if nt.lists != 2 {
		t.Errorf("neighbour lists = %d, want 2 (one per device)", nt.lists)
	}
	if !slices.Contains(nt.sets, neighKey(2, net.ParseIP("fe80::3"))) || len(nt.sets) != 3 {
		t.Errorf("sets = %v, want fe80::3 added and the static / foreign-managed ones left", nt.sets)
	}

	// The maps no longer hold fc00:2, fc00:4 and fc00:5: fe80::2 (the
	// keeper's) goes, the static fe80::4 and the foreign fe80::5 stay. A BUM
	// next hop stays too.
	bumNeighClaims.Store(neighKey(2, net.ParseIP("fe80::3")), struct{}{})
	t.Cleanup(func() { bumNeighClaims.Delete(neighKey(2, net.ParseIP("fe80::3"))) })
	walk = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	for range sweepsBeforeRelease {
		if _, err := k.Sweep(); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
	}
	if !slices.Equal(nt.dels, []string{neighKey(2, net.ParseIP("fe80::2"))}) {
		t.Errorf("released = %v, want only the keeper's fe80::2", nt.dels)
	}
	for _, keep := range []string{"3/fe80::4", "3/fe80::5", "2/fe80::3", "2/fe80::1"} {
		if _, ok := nt.entries[keep]; !ok {
			t.Errorf("%s was removed", keep)
		}
	}
}

// A next hop that leaves the routes for a moment keeps its entry: it is
// given back only once no destination has used it for releaseGrace, counted
// again from its last use. A deleted entry would be made again unresolved,
// and a hash-threshold multipath route leaves an unresolved gateway out
// until the kernel resolves it.
func TestEncapNeighKeeperWaitsBeforeARelease(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	gw1 := neighKey(2, net.ParseIP("fe80::1"))

	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	reroute := func(gw string, after time.Duration) {
		t.Helper()
		main = []netlink.Route{route("fc00:1::/32", gw, 2)}
		clock = clock.Add(after)
		k.setFlag(true, false)
		if err := k.pass(); err != nil {
			t.Fatalf("pass: %v", err)
		}
	}

	reroute("fe80::2", time.Second) // the gateway leaves the route
	reroute("fe80::1", 5*time.Second)
	if len(nt.dels) != 0 {
		t.Fatalf("released %v for a next hop unused for 5 s, want it kept", nt.dels)
	}
	if n := slices.Index(nt.sets, gw1); n != 0 || slices.Index(nt.sets[1:], gw1) >= 0 {
		t.Errorf("sets = %v, want %s made managed once", nt.sets, gw1)
	}

	// Unused again: the wait starts over from here.
	reroute("fe80::2", encapNeighReleaseGrace)
	clock = clock.Add(encapNeighReleaseGrace - time.Nanosecond)
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("released %v before the grace ended", nt.dels)
	}
	clock = clock.Add(time.Nanosecond)
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if !slices.Equal(nt.dels, []string{gw1}) {
		t.Errorf("released = %v, want %s once unused for the grace", nt.dels, gw1)
	}
}

// Only a resolution of the whole set gives a next hop back. A pass for a
// neighbour event uses the routes as last resolved, which may be stale
// after the route subscription was down: a gateway that came back to the
// route meanwhile stays, and the next sweep finds it in use.
func TestEncapNeighKeeperReleasesOnlyAfterResolvingEveryDestination(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	// Back on fe80::1 with no route event; a neighbour event comes later.
	main = []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	clock = clock.Add(encapNeighReleaseGrace + time.Second)
	k.setFlag(false, true)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("a pass for a neighbour event released %v", nt.dels)
	}
	for range 2 {
		if _, err := k.Sweep(); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
		clock = clock.Add(encapNeighReleaseGrace)
	}
	if !slices.Equal(nt.dels, []string{neighKey(2, net.ParseIP("fe80::2"))}) {
		t.Errorf("released %v, want only fe80::2, which the sweeps found unused", nt.dels)
	}
}

// The wait before a release counts only while the keeper knows every user:
// an earlier run's entry that sweeps whose walk failed could not see in use
// is not given back at the first complete sweep that finds it unused.
func TestEncapNeighKeeperWaitsOnlyWhileItKnowsTheUsers(t *testing.T) {
	gw := neighKey(2, net.ParseIP("fe80::1"))
	main := []netlink.Route{route("fc00:1::/32", "fe80::2", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{
		entries: map[string]netlink.Neigh{gw: managedNeigh(2, "fe80::1")},
		ours:    map[string]bool{gw: true},
	}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.unadopted = []int{netlink.FAMILY_V6}
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	walkFn := k.walk
	k.walk = func() ([]netip.Addr, error) { return nil, errors.New("interrupted") }
	for range 2 {
		if _, err := k.Sweep(); err == nil {
			t.Fatal("a sweep whose walk failed reports no error")
		}
		clock = clock.Add(encapNeighResweep)
	}
	k.walk = walkFn
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("released %v at the first sweep that knew every user", nt.dels)
	}
	clock = clock.Add(encapNeighReleaseGrace)
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if !slices.Equal(nt.dels, []string{gw}) {
		t.Errorf("released %v, want %s once unused for the grace with every user known", nt.dels, gw)
	}
}

// The scheduled retry of a release that failed gives the next hop back,
// with no route change in between: it resolves the whole set again.
func TestEncapNeighKeeperRetryGivesBackAfterAFailedRelease(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	del := k.neigh.del
	k.neigh.del = func(netlink.Neigh) error { return unix.EBUSY }
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err == nil {
		t.Fatal("a pass whose release failed reports no error")
	}
	k.neigh.del = del
	if err := k.retryPass(); err != nil {
		t.Fatalf("retryPass: %v", err)
	}
	if !slices.Equal(nt.dels, []string{neighKey(2, net.ParseIP("fe80::1"))}) {
		t.Errorf("released %v after the retry, want fe80::1", nt.dels)
	}
}

// A BUM rebuild that ended unsure between two passes starts the wait before
// a release again: a flood slot may have used the next hop meanwhile.
func TestEncapNeighKeeperWaitsAgainAfterTheBUMSyncWasUnsure(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	var unknown uint64
	k.bumUnknown = func() uint64 { return unknown }
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	unknown++ // unsure, and sure again, between the keeper's passes
	clock = clock.Add(encapNeighReleaseGrace)
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("released %v right after the BUM sync was unsure", nt.dels)
	}
	clock = clock.Add(encapNeighReleaseGrace)
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if !slices.Equal(nt.dels, []string{neighKey(2, net.ParseIP("fe80::1"))}) {
		t.Errorf("released %v, want fe80::1 once unused for the grace since", nt.dels)
	}
}

// releasing reports whether a neighbour read is the one a release makes
// right before its delete (releaseLocked), the only read of a keeper pass
// made with bumNeighMu held: a check that runs earlier in the pass, on a
// read of its own, would otherwise hide whether the release checks again.
func releasing() bool {
	if bumNeighMu.TryLock() {
		bumNeighMu.Unlock()
		return false
	}
	return true
}

// A release the keeper leaves because a new destination is queued starts
// the wait again: the queued destination may use the next hop until a route
// moves it away.
func TestEncapNeighKeeperWaitsAgainAfterALeftRelease(t *testing.T) {
	for _, c := range []struct {
		what  string
		block func(k *EncapNeighKeeper, unknown *uint64)
	}{
		{"a new destination is queued", func(k *EncapNeighKeeper, _ *uint64) {
			k.Notify([]netip.Addr{netip.MustParseAddr("fc00:2::1")})
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::1", 2)}
			walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
			nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
			k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
			clock := time.Unix(1000, 0)
			k.now = func() time.Time { return clock }
			k.releaseGrace = encapNeighReleaseGrace
			var unknown uint64
			k.bumUnknown = func() uint64 { return unknown }
			if _, err := k.Sweep(); err != nil {
				t.Fatalf("Sweep: %v", err)
			}
			main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2), route("fc00:2::/32", "fe80::1", 2)}
			k.setFlag(true, false)
			if err := k.pass(); err != nil {
				t.Fatalf("pass: %v", err)
			}
			clock = clock.Add(encapNeighReleaseGrace)
			get, blocked := k.neigh.get, false
			k.neigh.get = func(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
				if !blocked && releasing() { // the release's own read
					blocked = true
					c.block(k, &unknown)
				}
				return get(ifindex, ip)
			}
			k.setFlag(true, false)
			if err := k.pass(); err != nil {
				t.Fatalf("pass: %v", err)
			}
			if len(nt.dels) != 0 {
				t.Fatalf("released %v", nt.dels)
			}
			// Checked here: the next sweep takes the queued destination, which
			// starts the waits again by itself.
			if _, waiting := k.idleSince[neighKey(2, net.ParseIP("fe80::1"))]; waiting {
				t.Error("the wait of fe80::1 goes on after its release was left")
			}
			// fc00:2::1, if queued, leaves fe80::1 before the next sweep.
			main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2), route("fc00:2::/32", "fe80::2", 2)}
			clock = clock.Add(time.Second)
			if _, err := k.Sweep(); err != nil {
				t.Fatalf("Sweep: %v", err)
			}
			if len(nt.dels) != 0 {
				t.Errorf("released %v right after the release was left", nt.dels)
			}
		})
	}
}

// A BUM rebuild that ends unsure while the keeper gives next hops back
// stops the releases that remain: their wait counted time a slot may have
// used them.
func TestEncapNeighKeeperStopsReleasesOnceTheBUMSyncWasUnsure(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	var unknown uint64
	k.bumUnknown = func() uint64 { return unknown }
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	del := k.neigh.del
	k.neigh.del = func(n netlink.Neigh) error {
		unknown++ // unsure, and sure again, right after the first release
		return del(n)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::3", 2), route("fc00:2::/32", "fe80::3", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if len(nt.dels) != 1 {
		t.Errorf("released %v, want the first only", nt.dels)
	}
}

// A BUM rebuild in progress holds a release back but does not start the
// wait again, and the retry takes the release up: a sync that rebuilds every
// 30 s, in step with the sweeps, would otherwise keep every next hop forever.
func TestEncapNeighKeeperKeepsWaitingThroughABUMRebuild(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	rebuilding := false
	k.bumKnown = func() bool { return !rebuilding }
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	clock = clock.Add(encapNeighReleaseGrace)
	rebuilding = true
	if _, err := k.Sweep(); !errors.Is(err, errReleaseHeld) {
		t.Fatalf("Sweep: %v, want the release held back for the retry", err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("released %v while the BUM sync rebuilt", nt.dels)
	}
	rebuilding = false
	clock = clock.Add(time.Second)
	if err := k.retryPass(); err != nil {
		t.Fatalf("retryPass: %v", err)
	}
	if !slices.Equal(nt.dels, []string{neighKey(2, net.ParseIP("fe80::1"))}) {
		t.Errorf("released %v after the rebuild, want fe80::1", nt.dels)
	}
}

// A new destination queued during a pass that gives nothing back starts
// the wait again too: it may use the next hop until a route moves it away.
func TestEncapNeighKeeperWaitsAgainForADestinationQueuedDuringAPass(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2), route("fc00:2::/32", "fe80::1", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	clock = clock.Add(encapNeighReleaseGrace - time.Second)
	list, queued := k.neigh.list, false
	k.neigh.list = func(ifindex, family int) ([]neighEntry, error) {
		if !queued {
			queued = true
			k.Notify([]netip.Addr{netip.MustParseAddr("fc00:2::1")})
		}
		return list(ifindex, family)
	}
	k.setFlag(false, true) // a neighbour event
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	// Checked here: the next pass resolves the new destination, which starts
	// the waits again by itself (TestEncapNeighKeeperWaitsAgainForANewDestination).
	if _, waiting := k.idleSince[neighKey(2, net.ParseIP("fe80::1"))]; waiting {
		t.Error("the wait of fe80::1 goes on with a new destination queued")
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2), route("fc00:2::/32", "fe80::2", 2)}
	clock = clock.Add(time.Second)
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Errorf("released %v right after a destination that used it was queued", nt.dels)
	}
}

// A destination new to the set starts the waits again: until a route moved
// it away before its lookup, it may have used any next hop.
func TestEncapNeighKeeperWaitsAgainForANewDestination(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2), route("fc00:2::/32", "fe80::2", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	clock = clock.Add(encapNeighReleaseGrace)
	k.Notify([]netip.Addr{netip.MustParseAddr("fc00:2::1")})
	k.setFlag(true, false) // a rule change moved it before the pass
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Errorf("released %v in the pass that resolved a new destination", nt.dels)
	}
}

// A sweep that takes a queued destination new to the set starts the waits
// again even when its walk no longer finds it: it may have used any next hop
// between its write and its removal.
func TestEncapNeighKeeperWaitsAgainForADestinationASweepTook(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2), route("fc00:2::/32", "fe80::1", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	clock = clock.Add(encapNeighReleaseGrace)
	k.Notify([]netip.Addr{netip.MustParseAddr("fc00:2::1")}) // written, and removed before the sweep
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Errorf("released %v in the sweep that took a destination that used it", nt.dels)
	}
	// The sweep keeps the destination until two sweeps miss it; its next
	// hop goes one wait after that.
	for range sweepsBeforeRelease + 1 {
		clock = clock.Add(encapNeighReleaseGrace)
		if _, err := k.Sweep(); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
	}
	if !slices.Equal(nt.dels, []string{neighKey(2, net.ParseIP("fe80::1"))}) {
		t.Errorf("released %v after another wait, want fe80::1", nt.dels)
	}
}

// A resolution of the whole set after a route or rule change reads the
// destinations the data plane wrote with no notification (the End.AD cache)
// before it gives a next hop back, and gives nothing back while it cannot
// read them: a forward packet may have seeded one that uses the next hop.
func TestEncapNeighKeeperReadsSeededDestinationsBeforeARelease(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	clock := time.Unix(1000, 0)
	k.now = func() time.Time { return clock }
	k.releaseGrace = encapNeighReleaseGrace
	var seeded []netip.Addr
	var seedErr error
	k.walkSeeded = func() ([]netip.Addr, error) { return seeded, seedErr }
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2), route("fc00:2::/32", "fe80::1", 2)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	clock = clock.Add(encapNeighReleaseGrace)
	seedErr = errors.New("cannot read")
	k.setFlag(true, false)
	if err := k.pass(); err == nil {
		t.Error("a pass that could not read the End.AD cache reports no error")
	}
	if len(nt.dels) != 0 {
		t.Fatalf("released %v while the End.AD cache could not be read", nt.dels)
	}
	// The read that failed may have hidden a user that has gone since: the
	// wait stops until a read succeeds, and starts again from there.
	if len(k.idleSince) != 0 {
		t.Errorf("waits %v go on while the End.AD cache cannot be read", k.idleSince)
	}
	seedErr = nil
	clock = clock.Add(time.Second)
	if err := k.retryPass(); err != nil {
		t.Fatalf("retryPass: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("released %v right after the End.AD cache could not be read", nt.dels)
	}
	seeded = []netip.Addr{netip.MustParseAddr("fc00:2::1")} // a forward packet seeded it
	clock = clock.Add(encapNeighReleaseGrace)
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if len(nt.dels) != 0 {
		t.Errorf("released %v, which a destination of the End.AD cache uses", nt.dels)
	}
	if _, in := k.dests[netip.MustParseAddr("fc00:2::1")]; !in {
		t.Error("the destination of the End.AD cache is not in the set")
	}
}

// The main table index picks the longest prefix and, among equal prefixes,
// the lowest metric. A reject route and a nexthop-object route have no next
// hop; the latter is warned about once, however many passes see it, and a
// reject route is not warned about at all.
func TestEncapNeighKeeperResolution(t *testing.T) {
	low := route("fc00:1::/32", "fe80::2", 2)
	low.Priority = 10
	high := route("fc00:1::/32", "fe80::3", 2)
	high.Priority = 20
	hole := route("fc00:2::/32", "", 0)
	hole.Type = unix.RTN_BLACKHOLE
	nh := route("fc00:3::/32", "", 0) // RTA_NH_ID only
	multi := route("fc00:4::/32", "", 0)
	multi.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 2, Gw: net.ParseIP("fe80::7")}, {LinkIndex: 3, Gw: net.ParseIP("fe80::8")}}
	main := []netlink.Route{route("fc00::/16", "fe80::1", 2), high, low, hole, nh, multi, route("fc00:5::/32", "", 4)}
	walk := []netip.Addr{
		netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1"), netip.MustParseAddr("fc00:3::1"),
		netip.MustParseAddr("fc00:4::1"), netip.MustParseAddr("fc00:5::1"), netip.MustParseAddr("fc00:6::1"),
	}
	core, logs := observer.New(zap.WarnLevel)
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.New(core))
	for range 3 {
		if _, err := k.Sweep(); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
	}
	got := map[string][]string{}
	for d, ts := range k.dests {
		for _, tg := range ts {
			got[d.String()] = append(got[d.String()], tg.key())
		}
		slices.Sort(got[d.String()])
	}
	want := map[string][]string{
		"fc00:1::1": {"2/fe80::2"},
		"fc00:4::1": {"2/fe80::7", "3/fe80::8"},
		"fc00:5::1": {"4/fc00:5::1"},
		"fc00:6::1": {"2/fe80::1"},
	}
	for d, w := range want {
		if !slices.Equal(got[d], w) {
			t.Errorf("%s: next hops %v, want %v", d, got[d], w)
		}
	}
	for _, d := range []string{"fc00:2::1", "fc00:3::1"} {
		if len(got[d]) != 0 {
			t.Errorf("%s: next hops %v, want none", d, got[d])
		}
	}
	if n := logs.FilterMessageSnippet("nexthop_compat_mode").Len(); n != 1 {
		t.Errorf("nexthop-object warnings = %d, want 1", n)
	}
	if logs.Len() != 1 {
		t.Errorf("warnings = %v, want only the nexthop-object one", logs.All())
	}
}

// deferredWriting returns where body defers encapWriting(...)() as one of its
// own statements, or token.NoPos: the call notifies there, before the
// writes that follow, and the deferred call of what it returns when the
// function returns, after them. Deferring encapWriting(...) itself, or the
// whole call in a closure, would notify only after; calling it without the
// defer, only before; calling it with no destination, never.
func deferredWriting(body *ast.BlockStmt) token.Pos {
	for _, st := range body.List {
		d, ok := st.(*ast.DeferStmt)
		if !ok {
			continue
		}
		inner, ok := d.Call.Fun.(*ast.CallExpr)
		if !ok {
			continue
		}
		if sel, ok := inner.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "encapWriting" && len(inner.Args) > 0 {
			return d.Pos()
		}
	}
	return token.NoPos
}

// Every function in this package that writes an encapsulation map hands the
// written destinations to the keeper before its first write and after it
// (encapWriting), or is listed here with the reason it does not. A new
// writer that forgets fails this test, and so does one that does not defer
// encapWriting(...)() itself (deferredWriting). Before, not only after: the
// data plane may use a written entry at once, and a release decides against
// the destinations notified so far (releaseLocked).
func TestEncapMapWritersNotify(t *testing.T) {
	encapMaps := map[string]bool{
		"HeadendV4Map": true, "HeadendV6Map": true, "MupUplinkV4Map": true, "MupUplinkV6Map": true,
		"EcmpPathMap": true, "SrPolicyMap": true, "HeadendL2Map": true, "BdPeerMap": true,
		"ServiceIngressMap": true, "SidAuxMap": true,
	}
	exempt := map[string]string{
		"releaseSupersededBuiltinAux": "zeroes a freed aux slot",
		"deleteSidFunctionInternal":   "zeroes the aux of a deleted SID",
		"PutPluginAux":                "plugin-defined aux; End.B6 policies are built-in aux",
		"FreePluginAux":               "zeroes a freed aux slot",
		"freeBuiltinAux":              "zeroes a freed aux slot",
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "bpf_bpfe") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			writes, firstWrite, notifyAt := "", token.NoPos, deferredWriting(fn.Body)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.SelectorExpr:
					if inner, ok := fun.X.(*ast.SelectorExpr); ok && encapMaps[inner.Sel.Name] {
						switch fun.Sel.Name {
						case "Put", "Update", "BatchUpdate":
							writes = inner.Sel.Name
							if firstWrite == token.NoPos {
								firstWrite = call.Pos()
							}
						}
					}
				case *ast.Ident:
					if fun.Name == "putMainAndOwner" || fun.Name == "putControlEntry" {
						if len(call.Args) > 0 {
							if sel, ok := call.Args[0].(*ast.SelectorExpr); ok && encapMaps[sel.Sel.Name] {
								writes = sel.Sel.Name
								if firstWrite == token.NoPos {
									firstWrite = call.Pos()
								}
							}
						}
					}
				}
				return true
			})
			if writes == "" {
				continue
			}
			checked++
			if _, ok := exempt[fn.Name.Name]; ok {
				continue
			}
			if notifyAt == token.NoPos || notifyAt > firstWrite {
				t.Errorf("%s: %s writes %s but does not call encapWriting before it", fset.Position(fn.Pos()), fn.Name.Name, writes)
			}
		}
	}
	if checked < 10 {
		t.Errorf("found %d writers, the scan is not seeing them", checked)
	}
}

// The resweep's map walk on a large table: about 100k IPv4 headend entries
// over 100 SIDs. Opt-in (VINBERO_ENCAP_SCALE=1), as it needs a large map and
// root; it reports the time of the walk and of a full sweep.
func TestEncapSweepScale(t *testing.T) {
	if os.Getenv("VINBERO_ENCAP_SCALE") == "" {
		t.Skip("set VINBERO_ENCAP_SCALE=1 to run")
	}
	const n = 100_000
	cfg := &config.Config{}
	cfg.Setting.Entries.Headendv4.Capacity = n + 1024
	objs, err := ReadCollection(nil, cfg)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	defer func() { _ = objs.Close() }()
	m := NewMapOperations(objs)
	src, _ := ParseIPv6("fc00:e01::1")
	for i := range n {
		segs, nseg, _ := ParseSegments([]string{fmt.Sprintf("fc00:%x::1", 0x100+i%100)})
		prefix := fmt.Sprintf("10.%d.%d.0/24", i/256%256, i%256)
		if i >= 65536 {
			prefix = fmt.Sprintf("11.%d.%d.0/24", (i-65536)/256%256, i%256)
		}
		if err := m.CreateHeadendV4(prefix, &HeadendEntry{Mode: modeHEncaps, NumSegments: nseg, SrcAddr: src, Segments: segs}, OwnerRPC); err != nil {
			t.Fatalf("CreateHeadendV4 %d: %v", i, err)
		}
	}
	start := time.Now()
	dsts, err := m.EncapDestinations()
	walk := time.Since(start)
	if err != nil || len(dsts) != 100 {
		t.Fatalf("EncapDestinations = %d, %v; want 100", len(dsts), err)
	}
	inNewNetns(t)
	k := NewEncapNeighKeeper(m, zap.NewNop())
	k.releaseGrace = 0 // what is given back, not when (TestEncapNeighKeeperWaitsBeforeARelease)
	start = time.Now()
	if _, err := k.Sweep(); err != nil {
		t.Logf("Sweep: %v", err)
	}
	sweep := time.Since(start)
	t.Logf("walk of %d headend entries: %v; full sweep (walk, resolution of %d destinations, neighbours): %v; resweep interval %v",
		n, walk, len(dsts), sweep, encapNeighResweep)
	if sweep > encapNeighResweep/10 {
		t.Errorf("a sweep takes %v, not small against the %v interval", sweep, encapNeighResweep)
	}
}

// When the route subscription ends (an ENOBUFS overflow), the keeper
// subscribes again, re-resolves its destinations, and keeps reacting to the
// new subscription's events. Unprivileged: the subscriptions are fakes.
func TestEncapNeighKeeperResubscribes(t *testing.T) {
	shortResubscribe(t)
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, ruleGets := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	var mu sync.Mutex
	gets := func() int { mu.Lock(); defer mu.Unlock(); return *ruleGets }
	k.res.ruleGet = func(net.IP) ([]netlink.Route, error) {
		mu.Lock()
		*ruleGets++
		mu.Unlock()
		return nil, unix.ENETUNREACH
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	newSub := func() *routeSub {
		return &routeSub{routes: make(chan netlink.RouteUpdate, 1), nexthops: make(chan struct{}, 1), done: make(chan struct{})}
	}
	subs := make(chan *routeSub, 4)
	k.subRoutes = func() (*routeSub, error) {
		s := newSub()
		subs <- s
		return s, nil
	}
	first := newSub()
	neighs := &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}
	links := &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go k.watch(ctx, first, neighs, links)

	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	base := gets()
	close(first.routes) // the subscription ended
	var second *routeSub
	select {
	case second = <-subs:
	case <-time.After(5 * time.Second):
		t.Fatal("the keeper did not subscribe again")
	}
	waitFor("a re-resolution after the resubscribe", func() bool { return gets() > base })
	select {
	case <-first.done:
	default:
		t.Error("the ended subscription was not closed")
	}
	base = gets()
	second.routes <- mainRouteChange()
	waitFor("a re-resolution after an event on the new subscription", func() bool { return gets() > base })
}

// mainRouteChange is an IPv6 route change in the main table.
func mainRouteChange() netlink.RouteUpdate {
	return netlink.RouteUpdate{Route: netlink.Route{Family: unix.AF_INET6, Table: unix.RT_TABLE_MAIN}}
}

// Only a route change a resolution could see re-resolves the set: not an
// IPv4 one, nor an IPv6 one in a table no ip rule names (a VRF's table,
// where a Pod's routes go). A change in main does; after a rule change, a
// change in a table the rules now name does; a failed read of the rules
// counts as reaching. The rules are read only when a change needs them.
// Unprivileged: the subscriptions and the rules are fakes.
func TestEncapNeighKeeperReroutesOnlyForReachedTables(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	var mu sync.Mutex
	ruleGets, ruleReads := 0, 0
	named := map[int]struct{}{}
	var readErr error
	k.res.ruleGet = func(net.IP) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		ruleGets++
		return nil, unix.ENETUNREACH
	}
	k.ruleTables = func() (map[int]struct{}, error) {
		mu.Lock()
		defer mu.Unlock()
		ruleReads++
		return maps.Clone(named), readErr
	}
	locked := func(f func()) { mu.Lock(); defer mu.Unlock(); f() }
	gets := func() (n int) { locked(func() { n = ruleGets }); return n }
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	sub := &routeSub{
		routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), skipped: make(chan struct{}), done: make(chan struct{}),
	}
	neighs := &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}
	links := &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go k.watch(ctx, sub, neighs, links)

	resolvedAfter := func(what string, send func()) {
		t.Helper()
		base := gets()
		send()
		deadline := time.Now().Add(5 * time.Second)
		for gets() == base {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the set was not resolved again", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	change := func(family, table int) func() {
		return func() { sub.routes <- netlink.RouteUpdate{Route: netlink.Route{Family: family, Table: table}} }
	}

	base := gets()
	change(unix.AF_INET, unix.RT_TABLE_MAIN)()
	change(unix.AF_INET6, 100)()
	time.Sleep(3 * encapNeighDebounce)
	if got := gets(); got != base {
		t.Fatalf("an IPv4 change and an IPv6 change in a table no rule names resolved the set again (%d lookups)", got-base)
	}
	resolvedAfter("IPv6 change in main", change(unix.AF_INET6, unix.RT_TABLE_MAIN))
	resolvedAfter("a route message the library passed over", func() { sub.skipped <- struct{}{} })

	locked(func() { named[100] = struct{}{} })
	resolvedAfter("rule change", func() { sub.nexthops <- struct{}{} })
	resolvedAfter("IPv6 change in a table a rule now names", change(unix.AF_INET6, 100))

	locked(func() { readErr = errors.New("rule dump failed") })
	resolvedAfter("rule change", func() { sub.nexthops <- struct{}{} })
	resolvedAfter("IPv6 change after a failed read of the rules", change(unix.AF_INET6, 300))

	locked(func() {
		// Once for the first change outside local, main and default, and
		// once after each rule change: never for an IPv4 or a main change.
		if ruleReads != 3 {
			t.Errorf("the rules were read %d times, want 3", ruleReads)
		}
	})
}

// routeChange is a route change in table with destination prefix dst
// ("" for a route without one, a default route).
func routeChange(family, table int, dst string) netlink.RouteUpdate {
	r := netlink.Route{Family: family, Table: table}
	if dst != "" {
		_, n, err := net.ParseCIDR(dst)
		if err != nil {
			panic(err)
		}
		r.Dst = n
	}
	return netlink.RouteUpdate{Route: r}
}

// A route change in a table a resolution reads re-resolves the set only if
// its prefix contains a destination: a default route does, a covering
// prefix does, a /128 of the destination does; a link-local prefix, a /128
// host route of another address (a veth's) and an IPv4 default do not.
// Unprivileged: the subscriptions are fakes.
func TestEncapNeighKeeperReroutesOnlyForPrefixesOfItsDestinations(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	var mu sync.Mutex
	dumps := 0
	k.res.dumpMain = func() ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		dumps++
		return main, nil
	}
	k.ruleTables = func() (map[int]struct{}, error) { return map[int]struct{}{}, nil }
	count := func() (n int) { mu.Lock(); defer mu.Unlock(); return dumps }
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	sub := &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), done: make(chan struct{})}
	neighs := &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}
	links := &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go k.watch(ctx, sub, neighs, links)

	base := count()
	for _, u := range []netlink.RouteUpdate{
		routeChange(unix.AF_INET6, unix.RT_TABLE_MAIN, "fe80::/64"),
		routeChange(unix.AF_INET6, unix.RT_TABLE_LOCAL, "fe80::abcd/128"),
		routeChange(unix.AF_INET6, unix.RT_TABLE_MAIN, "fc00:9::5/128"),
		routeChange(unix.AF_INET6, unix.RT_TABLE_MAIN, "fc00:2::/32"),
		routeChange(unix.AF_INET, unix.RT_TABLE_MAIN, ""),
	} {
		sub.routes <- u
	}
	time.Sleep(3 * encapNeighDebounce)
	if got := count(); got != base {
		t.Fatalf("changes whose prefix contains no destination resolved the set again (%d dumps)", got-base)
	}
	for _, c := range []struct {
		what string
		u    netlink.RouteUpdate
	}{
		{"a default route", routeChange(unix.AF_INET6, unix.RT_TABLE_MAIN, "")},
		{"a covering prefix", routeChange(unix.AF_INET6, unix.RT_TABLE_MAIN, "fc00::/16")},
		{"the destination's /128", routeChange(unix.AF_INET6, unix.RT_TABLE_LOCAL, "fc00:1::1/128")},
	} {
		base := count()
		sub.routes <- c.u
		deadline := time.Now().Add(5 * time.Second)
		for count() == base {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the set was not resolved again", c.what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// A destination is checked against route changes from before its
// resolution reads any route, not only once it is in the set: a change
// right after that read re-resolves it.
func TestEncapNeighKeeperWatchesWhatItResolves(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	d := netip.MustParseAddr("fc00:1::7")
	covering := routeChange(unix.AF_INET6, unix.RT_TABLE_MAIN, "fc00:1::/48")
	var during bool
	k.res.dumpMain = func() ([]netlink.Route, error) {
		during = k.routeContains(covering)
		return main, nil
	}
	if k.routeContains(covering) {
		t.Fatal("a destination never written is watched")
	}
	k.Notify([]netip.Addr{d})
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !during {
		t.Error("a destination being resolved was not watched while its routes were read")
	}
	if !k.routeContains(covering) {
		t.Error("a resolved destination is not watched")
	}
	// A link-local destination written with its zone is in its prefix.
	k.watchResolving([]netip.Addr{netip.MustParseAddr("fe80::9%eth0")})
	if !k.routeContains(routeChange(unix.AF_INET6, unix.RT_TABLE_MAIN, "fe80::/64")) {
		t.Error("a zoned link-local destination is not in fe80::/64")
	}
}

// Pruning is conservative. A walk that failed part-way removes nothing; a
// destination written while a walk runs counts as seen by it; a destination
// complete walks miss is dropped only at the second miss in a row, and a
// write in between resets the count; a write after the walk that drops a
// destination, before its next hop is given back, keeps it.
func TestEncapNeighKeeperConservativePrune(t *testing.T) {
	a, b := netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 2)}
	walk := []netip.Addr{a, b}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	bKey := neighKey(2, net.ParseIP("fe80::2"))
	kept := func(what string) {
		t.Helper()
		if _, ok := k.dests[b]; !ok {
			t.Fatalf("%s: fc00:2::1 was dropped", what)
		}
		if len(nt.dels) != 0 {
			t.Fatalf("%s: neighbours deleted: %v", what, nt.dels)
		}
	}

	// An aborted walk that returned only a.
	k.walk = func() ([]netip.Addr, error) { return []netip.Addr{a}, errors.New("iteration aborted") }
	for range 3 {
		_, _ = k.Sweep()
	}
	kept("incomplete walks")

	// Complete walks that miss b, but b is written during each of them.
	k.walk = func() ([]netip.Addr, error) {
		k.Notify([]netip.Addr{b})
		return []netip.Addr{a}, nil
	}
	for range 3 {
		if _, err := k.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	kept("walks during which b was written")

	// One complete miss, then a write, then one more miss: still kept. The
	// first sweep takes the last walk's write, queued before its own walk,
	// which counts as seen; the misses start after it.
	k.walk = func() ([]netip.Addr, error) { return []netip.Addr{a}, nil }
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if k.missed[b] != 0 {
		t.Fatalf("missed fc00:2::1 %d times right after a write", k.missed[b])
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if k.missed[b] != 1 {
		t.Fatalf("missed fc00:2::1 %d times, want 1", k.missed[b])
	}
	k.Notify([]netip.Addr{b})
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	kept("a miss, a write, a miss")

	// The second miss in a row, but b is written after the walk, while the
	// sweep resolves, before the release: kept, and back in the set.
	k.res.dumpMain = func() ([]netlink.Route, error) {
		k.Notify([]netip.Addr{b})
		return main, nil
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	kept("a miss, then a miss with a write before the release")
	if ts := k.dests[b]; len(ts) != 1 || ts[0].key() != bKey {
		t.Fatalf("fc00:2::1 next hops = %v, want %s", ts, bKey)
	}
	k.res.dumpMain = func() ([]netlink.Route, error) { return main, nil }

	// Two complete misses in a row: dropped and given back. A writer that
	// notifies b between the release check and the delete cannot get in: it
	// waits for the delete. b then comes back at the end of the sweep or with
	// the next pass, which makes its next hop again.
	var writer sync.WaitGroup
	k.beforeReleaseDel = func(tg NeighTarget) {
		if tg.key() != bKey {
			return
		}
		if k.pmu.TryLock() {
			k.pmu.Unlock()
			t.Error("a writer can notify between the release check and the delete")
		}
		writer.Add(1)
		go func() {
			defer writer.Done()
			k.Notify([]netip.Addr{b})
		}()
	}
	// The first sweep takes the write before the release above, which
	// counts as seen; the misses start after it.
	for range sweepsBeforeRelease + 1 {
		if _, err := k.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	writer.Wait()
	if !slices.Equal(nt.dels, []string{bKey}) {
		t.Errorf("released = %v, want %s", nt.dels, bKey)
	}
	sets := len(nt.sets)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.dests[b]; !ok || len(nt.sets) != sets+1 || nt.sets[sets] != bKey {
		t.Errorf("after the write that waited for the delete: in set %v, sets %v; want fc00:2::1 resolved again and %s managed", ok, nt.sets[sets:], bKey)
	}
}

// A release whose read of the entry or delete fails stays owned and is retried
// by a later pass until the entry is gone.
func TestEncapNeighKeeperRetriesRelease(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{d}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	oldKey := neighKey(2, net.ParseIP("fe80::1"))
	ops := nt.ops()
	failRead, failDel := true, true
	k.neigh.get = func(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
		if failRead {
			return neighEntry{}, false, unix.ENOBUFS
		}
		return ops.get(ifindex, ip)
	}
	k.neigh.del = func(n netlink.Neigh) error {
		if failDel {
			return unix.EBUSY
		}
		return ops.del(n)
	}
	// The next hop moves to another device: fe80::1 on 2 is no longer used.
	main = []netlink.Route{route("fc00:1::/32", "fe80::9", 3)}
	reroute := func() {
		t.Helper()
		k.setFlag(true, false)
		_ = k.pass()
	}
	reroute()
	if _, ok := k.owned[oldKey]; !ok {
		t.Fatal("ownership dropped although the read of its entry failed")
	}
	failRead = false
	reroute()
	if _, ok := k.owned[oldKey]; !ok {
		t.Fatal("ownership dropped although the delete failed")
	}
	if _, ok := nt.entries[oldKey]; !ok {
		t.Fatal("the entry is gone although the delete failed")
	}
	failDel = false
	reroute()
	if _, ok := k.owned[oldKey]; ok {
		t.Error("still owned after the delete succeeded")
	}
	if _, ok := nt.entries[oldKey]; ok {
		t.Error("the entry was not removed on the retry")
	}
}

// A sweep keeps a destination notified before its walk that the walk does
// not find: a writer notifies before it writes, and an End.B6 SID is
// published after its aux, so the entry may land after the walk. A
// destination that stays absent is dropped once two sweeps miss it.
func TestEncapNeighKeeperSweepKeepsANotifiedDestinationItsWalkMissed(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	d := netip.MustParseAddr("fc00:2::1")
	k.Notify([]netip.Addr{d}) // the entry lands after the next walk
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if _, ok := k.dests[d]; !ok {
		t.Fatalf("the sweep dropped %s, notified before its walk", d)
	}
	if _, ok := nt.entries[neighKey(2, net.ParseIP("fe80::2"))]; !ok {
		t.Errorf("the next hop of %s is not managed", d)
	}
	for range sweepsBeforeRelease {
		if _, err := k.Sweep(); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
	}
	if _, ok := k.dests[d]; ok {
		t.Errorf("%s, in no map, is still in the set after %d sweeps", d, sweepsBeforeRelease)
	}
}

// A write between its two notifications holds every release back: it may
// have been notified long before it lands (a writer waiting on a lifecycle
// lock), and its first notification may be gone from the set by then. The
// retry gives the next hop back once the write is done.
func TestEncapNeighKeeperHoldsReleasesWhileAWriteIsInFlight(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	m := &MapOperations{}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	k.writing = m.encapWritesInFlight
	if _, err := k.Sweep(); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	main = []netlink.Route{route("fc00:1::/32", "fe80::2", 2)}
	done := m.encapWriting(netip.MustParseAddr("fc00:1::1")) // a writer that waits before its write
	k.setFlag(true, false)
	if err := k.pass(); !errors.Is(err, errReleaseHeld) {
		t.Fatalf("pass: %v, want the release held back for the write", err)
	}
	if len(nt.dels) != 0 {
		t.Fatalf("released %v while a write was in flight", nt.dels)
	}
	done()
	if err := k.retryPass(); err != nil {
		t.Fatalf("retryPass: %v", err)
	}
	if !slices.Equal(nt.dels, []string{neighKey(2, net.ParseIP("fe80::1"))}) {
		t.Errorf("released %v after the write, want fe80::1", nt.dels)
	}
}

// An End.B6 install notifies its policy's destination once more after the
// SID that refers to the policy is published, and counts as a write in
// flight until then: the aux write's own notifications come before the
// data plane can use it. So does an in-place change, whose SID switches to
// the new policy last.
func TestEndB6NotifiesAfterTheSIDIsPublished(t *testing.T) {
	h := newXDPTestHelper(t)
	src, _ := ParseIPv6("fc00:e01::1")
	segs, n, err := ParseSegments([]string{"fc00:d08::1"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := buildLpmKeyV6("fc00:b6::1/128")
	if err != nil {
		t.Fatal(err)
	}
	type seen struct {
		aux      int // the SID's aux index, -1 before it is published
		inFlight bool
	}
	var at []seen
	h.mapOps.SetEncapChangeHook(func([]netip.Addr) {
		var e SidFunctionEntry
		s := seen{aux: -1, inFlight: h.mapOps.encapWrites.Load() > 0}
		if h.objs.SidFunctionMap.Lookup(key, &e) == nil {
			s.aux = int(e.AuxIndex)
		}
		at = append(at, s)
	})
	t.Cleanup(func() { h.mapOps.SetEncapChangeHook(nil) })
	h.createSidFunctionB6("fc00:b6::1/128", actionEndB6Encaps, modeHEncaps, src, segs, n)
	if len(at) == 0 || at[len(at)-1].aux < 0 || !at[len(at)-1].inFlight {
		t.Errorf("install: %+v at the notifications, want the last after the publish, in flight", at)
	}
	at = nil
	aux := NewSidAuxB6Policy(&HeadendEntry{Mode: modeHEncaps, NumSegments: n, SrcAddr: src, Segments: segs})
	idx, err := h.mapOps.UpdateSidFunctionInPlace("fc00:b6::1/128", OwnerRPC, actionEndB6Encaps, aux, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(at) == 0 || at[len(at)-1].aux != int(idx) || !at[len(at)-1].inFlight {
		t.Errorf("in-place change to aux %d: %+v at the notifications, want the last after the switch, in flight", idx, at)
	}
	if h.mapOps.encapWritesInFlight() {
		t.Error("a write is still counted in flight after the change")
	}
}
