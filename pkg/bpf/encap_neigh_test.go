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
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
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
// gateway, a pass makes that one resolve and leaves the first one's entry;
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
	if !e.hasNeigh(e.gw1) {
		t.Errorf("the managed entry for %s was removed while vinberod runs", e.gw1)
	}
	for i := range 20 {
		if i%2 == 0 {
			reroute(e.gw1)
		} else {
			reroute(e.gw2)
		}
	}
	if n := e.neighCount(); n > 2 {
		neighs, _ := netlink.NeighList(e.uplink, netlink.FAMILY_V6)
		t.Errorf("%d neighbour entries on the uplink after 20 route changes, want 2: %+v", n, neighs)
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

// A seg6 route with an HMAC TLV in the main table, which the netlink
// library cannot decode, leaves the other destinations' next hops resolved,
// and its own next hop too.
func TestEncapNeighKeeperUndecodableMainRoute(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2 for the HMAC key")
	}
	h := newXDPTestHelper(t)
	e := newEncapNeighEnv(t)
	// Run on this locked thread, so in the test's namespace.
	ip := func(stdin, args string) {
		t.Helper()
		cmd := exec.Command("ip", strings.Fields(args)...)
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("secret\n", "sr hmac set 7 sha256")
	ip("", fmt.Sprintf("-6 route add fc00:e01::/32 encap seg6 mode encap segs fc00::1 hmac 7 via %s dev eneigh-up", e.gw2))
	if _, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: mainTableID}, netlink.RT_FILTER_TABLE); err == nil {
		t.Skip("the netlink library decodes a seg6 HMAC route now")
	}
	src, _ := ParseIPv6("fc00:e01::1")
	for i, sid := range []string{"fc00:e00::1", "fc00:e01::1"} {
		segs, n, _ := ParseSegments([]string{sid})
		h.createHeadendEntry(fmt.Sprintf("10.9%d.0.0/24", i), src, [16]byte{}, segs, n, true)
	}
	k := NewEncapNeighKeeper(h.mapOps, zap.NewNop())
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
		t.Errorf("next hops = %v, want %s (plain route) and %s (HMAC route)", ips, e.gw1, e.gw2)
	}
}

// neighProtocolOf reads the protocol (NDA_PROTOCOL) of the neighbour entry
// of ip on ifindex, which the netlink library does not decode.
func neighProtocolOf(t *testing.T, ifindex int, ip net.IP) uint8 {
	t.Helper()
	req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, 0)
	req.AddData(&netlink.Ndmsg{Family: uint8(ipFamily(ip)), Index: uint32(ifindex)})
	req.AddData(nl.NewRtAttr(netlink.NDA_DST, ip.To16()))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("read the neighbour %s on %d: %d answers, %v", ip, ifindex, len(msgs), err)
	}
	attrs, err := nl.ParseRouteAttr(msgs[0][(&netlink.Ndmsg{}).Len():])
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range attrs {
		if a.Attr.Type == netlink.NDA_PROTOCOL && len(a.Value) == 1 {
			return a.Value[0]
		}
	}
	return 0
}

// The keeper's managed entries carry protocol 240 and those of the BUM flood
// slots 241. A carrier re-probe of an entry leaves its protocol, whoever
// made it.
func TestNeighProtocolTags(t *testing.T) {
	h := newXDPTestHelper(t)
	e := newEncapNeighEnv(t)
	src, _ := ParseIPv6("fc00:e01::1")
	segs, n, _ := ParseSegments([]string{"fc00:e00::1"})
	h.createHeadendEntry("10.90.0.0/24", src, [16]byte{}, segs, n, true)
	k := NewEncapNeighKeeper(h.mapOps, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if p := neighProtocolOf(t, e.uplink, e.gw1); p != neighProtocol {
		t.Errorf("the keeper's entry has protocol %d, want %d", p, neighProtocol)
	}
	if err := KeepNeighResolved(uint32(e.uplink), e.gw2); err != nil {
		t.Fatal(err)
	}
	if p := neighProtocolOf(t, e.uplink, e.gw2); p != bumNeighProtocol {
		t.Errorf("the BUM slots' entry has protocol %d, want %d", p, bumNeighProtocol)
	}
	if err := setNeighManaged(uint32(e.uplink), e.gw2, 0); err != nil {
		t.Fatal(err)
	}
	if p := neighProtocolOf(t, e.uplink, e.gw2); p != bumNeighProtocol {
		t.Errorf("after a mark that names no protocol the entry has protocol %d, want %d", p, bumNeighProtocol)
	}
	n2, ok := e.neigh(e.gw2)
	if !ok || !neighManaged(n2) || n2.Flags&netlink.NTF_EXT_LEARNED == 0 {
		t.Errorf("the BUM slots' entry %+v is not managed and extern_learn", n2)
	}
	// A mark that names no protocol re-marks an entry; one that is gone by
	// then is not made again untagged.
	gone := net.ParseIP("fd00:e::77")
	if err := setNeighManaged(uint32(e.uplink), gone, 0); err == nil {
		t.Error("a mark that names no protocol reports no error for an entry that is not there")
	}
	if n, ok := e.neigh(gone); ok {
		t.Errorf("a mark that names no protocol made the entry %+v", n)
	}
}

// ===== Unprivileged: the keeper's logic with fakes =====

// A next hop the keeper makes managed gets its protocol; a carrier re-probe
// of an entry someone else made managed names none, so the entry keeps its
// own, and an entry gone by then is made by the next pass, with the
// keeper's protocol.
func TestEncapNeighKeeperMarksWithItsProtocol(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")}
	bum := neighKey(2, net.ParseIP("fe80::2"))
	nt := &fakeNeighTable{
		entries: map[string]netlink.Neigh{bum: {LinkIndex: 2, IP: net.ParseIP("fe80::2"), State: netlink.NUD_FAILED,
			Flags: netlink.NTF_EXT_LEARNED, FlagsExt: netlink.NTF_EXT_MANAGED}},
		protos: map[string]uint8{bum: bumNeighProtocol},
	}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	k.carrierUp(2)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(nt.sets, bum) {
		t.Fatalf("marked %v, want the failed BUM entry re-probed", nt.sets)
	}
	if got := nt.protos; got["2/fe80::1"] != neighProtocol || got[bum] != bumNeighProtocol {
		t.Errorf("protocols %v, want the keeper's entry %d and the BUM entry still %d", got, neighProtocol, bumNeighProtocol)
	}

	// The entry is deleted between the pass's dump and its re-probe.
	n := nt.entries[bum]
	n.State = netlink.NUD_FAILED
	nt.entries[bum] = n
	ops := nt.ops()
	k.neigh.list = func(ifindex, family int) ([]netlink.Neigh, error) {
		out, err := ops.list(ifindex, family)
		delete(nt.entries, bum)
		delete(nt.protos, bum)
		return out, err
	}
	k.carrierUp(2)
	if err := k.pass(); err == nil || !k.retryPending() {
		t.Fatalf("a re-probe of an entry gone: error %v, retry pending %v; want an error and a retry", err, k.retryPending())
	}
	if _, ok := nt.entries[bum]; ok {
		t.Fatal("the re-probe made the entry that was gone")
	}
	k.neigh.list = ops.list
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[bum]; !ok || nt.protos[bum] != neighProtocol {
		t.Errorf("after the retry: entry made %v, protocol %d; want it made with %d", ok, nt.protos[bum], neighProtocol)
	}
}

type fakeNeighTable struct {
	entries map[string]netlink.Neigh // "ifindex/ip"
	protos  map[string]uint8         // NDA_PROTOCOL, kept when a mark names none
	lists   int
	sets    []string
}

func (f *fakeNeighTable) ops() neighOps {
	return neighOps{
		list: func(ifindex, family int) ([]netlink.Neigh, error) {
			f.lists++
			var out []netlink.Neigh
			for _, n := range f.entries {
				if n.LinkIndex == ifindex {
					out = append(out, n)
				}
			}
			return out, nil
		},
		setManaged: func(ifindex uint32, ip net.IP, proto uint8) error {
			key := neighKey(ifindex, ip)
			f.sets = append(f.sets, key)
			if _, ok := f.entries[key]; !ok && proto == 0 {
				return unix.ENOENT // no NLM_F_CREATE
			}
			f.entries[key] = netlink.Neigh{LinkIndex: int(ifindex), IP: ip, FlagsExt: netlink.NTF_EXT_MANAGED, Flags: netlink.NTF_EXT_LEARNED}
			if proto != 0 {
				if f.protos == nil {
					f.protos = map[string]uint8{}
				}
				f.protos[key] = proto
			}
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
	k.walk = func() ([]netip.Addr, error) { return slices.Clone(*walk), nil }
	k.res = resolver{
		dumpMain: func() ([]netlink.Route, error) { return *main, nil },
		ruleGet: func(net.IP) ([]netlink.Route, error) {
			ruleGets++
			return nil, unix.ENETUNREACH
		},
	}
	k.neigh = nt.ops()
	return k, &ruleGets
}

// A write resolves only its new destinations; the neighbour table is read
// once per device and family per pass however many next hops it holds;
// static entries and entries already managed by someone else are left as
// they are. A next hop no destination uses any more keeps its entry, the
// keeper's included, and is no longer made again.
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

	// The maps no longer hold fc00:2, fc00:3, fc00:4 and fc00:5: every
	// entry stays, the keeper's fe80::2 and fe80::3 included, and the keeper
	// stops making them again.
	walk = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	for range sweepsBeforeDrop {
		if _, err := k.Sweep(); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
	}
	for _, keep := range []string{"3/fe80::4", "3/fe80::5", "2/fe80::3", "2/fe80::2", "2/fe80::1"} {
		if _, ok := nt.entries[keep]; !ok {
			t.Errorf("%s was removed", keep)
		}
	}
	if k.keepsNeigh(2, net.ParseIP("fe80::2")) || !k.keepsNeigh(2, net.ParseIP("fe80::1")) {
		t.Errorf("made again after a delete: fe80::2 %v (want false), fe80::1 %v (want true)",
			k.keepsNeigh(2, net.ParseIP("fe80::2")), k.keepsNeigh(2, net.ParseIP("fe80::1")))
	}
	if got := slices.Sorted(maps.Keys(k.owned)); !slices.Equal(got, []string{"2/fe80::1"}) {
		t.Errorf("owned = %v, want only the next hop still used", got)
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

// Every function in this package that writes an encapsulation map hands the
// written destinations to the keeper (encapWrote), or is listed here with
// the reason it does not. A new writer that forgets fails this test.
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
		"freePluginAuxLocked":         "zeroes a freed aux slot",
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
			writes, notifies := "", false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.SelectorExpr:
					if fun.Sel.Name == "encapWrote" {
						notifies = true
					}
					if inner, ok := fun.X.(*ast.SelectorExpr); ok && encapMaps[inner.Sel.Name] {
						switch fun.Sel.Name {
						case "Put", "Update", "BatchUpdate":
							writes = inner.Sel.Name
						}
					}
				case *ast.Ident:
					if fun.Name == "putMainAndOwner" || fun.Name == "putControlEntry" {
						if len(call.Args) > 0 {
							if sel, ok := call.Args[0].(*ast.SelectorExpr); ok && encapMaps[sel.Sel.Name] {
								writes = sel.Sel.Name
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
			if !notifies {
				t.Errorf("%s: %s writes %s but does not call encapWrote", fset.Position(fn.Pos()), fn.Name.Name, writes)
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
	sub := &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), done: make(chan struct{})}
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
// destination puts it back with the next pass. No entry is removed.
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

	// One complete miss, then a write, then one more miss: still kept.
	k.walk = func() ([]netip.Addr, error) { return []netip.Addr{a}, nil }
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	k.Notify([]netip.Addr{b})
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	kept("a miss, a write, a miss")

	// The second miss in a row: dropped, its entry left. A write after the
	// walk puts it back with the next pass.
	k.res.dumpMain = func() ([]netlink.Route, error) {
		k.Notify([]netip.Addr{b})
		return main, nil
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.dests[b]; ok {
		t.Fatal("fc00:2::1 kept after two complete misses in a row")
	}
	if _, ok := nt.entries[bKey]; !ok {
		t.Fatalf("%s was removed with the destination", bKey)
	}
	k.res.dumpMain = func() ([]netlink.Route, error) { return main, nil }
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if ts := k.dests[b]; len(ts) != 1 || ts[0].key() != bKey || !k.hasNexthopsOn(2) || !k.keepsNeigh(2, net.ParseIP("fe80::2")) {
		t.Errorf("after the write: fc00:2::1 next hops %v, want %s, kept again", ts, bKey)
	}
}

// The keeper deletes no entry while it runs: a next hop a route change
// leaves keeps its managed entry, is no longer the keeper's, and is not made
// again when someone deletes it.
func TestEncapNeighKeeperLeavesUnusedNexthops(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{d}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	oldKey := neighKey(2, net.ParseIP("fe80::1"))
	main = []netlink.Route{route("fc00:1::/32", "fe80::9", 3)}
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if _, ok := nt.entries[oldKey]; !ok {
		t.Error("the entry of the next hop the route left was removed")
	}
	if _, ok := nt.entries["3/fe80::9"]; !ok {
		t.Error("the new next hop is not managed")
	}
	if _, ok := k.owned[oldKey]; ok {
		t.Error("the keeper still owns the next hop the route left")
	}
	if k.keepsNeigh(2, net.ParseIP("fe80::1")) {
		t.Error("the keeper would make the left next hop again after a delete")
	}
}

// A destination whose rule lookup fails keeps the next hops it had besides
// those the main table gives, so the watch still makes them again and
// re-probes them; once the lookup answers again, its answer replaces them. A
// route through a nexthop object, whose next hops cannot be read, keeps them
// the same way.
func TestEncapNeighKeeperKeepsNexthopsOfAFailedLookup(t *testing.T) {
	d := netip.MustParseAddr("fc00:1::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{d}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	var ruleErr error
	ruleRoute := route("fc00:1::/32", "fe80::9", 3)
	k.res.ruleGet = func(net.IP) ([]netlink.Route, error) {
		if ruleErr != nil {
			return nil, ruleErr
		}
		return []netlink.Route{ruleRoute}, nil
	}
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	keys := func() []string {
		var out []string
		for _, tg := range k.dests[d] {
			out = append(out, tg.key())
		}
		slices.Sort(out)
		return out
	}
	both := []string{"2/fe80::1", "3/fe80::9"}
	if got := keys(); !slices.Equal(got, both) {
		t.Fatalf("next hops = %v, want %v", got, both)
	}

	ruleErr = unix.ENOBUFS
	k.setFlag(true, false)
	if err := k.pass(); err == nil {
		t.Error("a pass whose rule lookup failed reports no error")
	}
	if got := keys(); !slices.Equal(got, both) {
		t.Errorf("after a failed rule lookup: next hops = %v, want %v", got, both)
	}
	if !k.keepsNeigh(3, net.ParseIP("fe80::9")) || !k.hasNexthopsOn(3) {
		t.Error("the rule's next hop is no longer followed after its lookup failed")
	}
	if _, err := k.Sweep(); err == nil {
		t.Error("a sweep whose rule lookup failed reports no error")
	}
	if got := keys(); !slices.Equal(got, both) {
		t.Errorf("after a sweep whose rule lookup failed: next hops = %v, want %v", got, both)
	}

	ruleErr = nil
	ruleRoute = route("fc00:1::/32", "fe80::8", 3)
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if got, want := keys(), []string{"2/fe80::1", "3/fe80::8"}; !slices.Equal(got, want) {
		t.Errorf("after the lookup answered again: next hops = %v, want %v", got, want)
	}

	ruleRoute = route("fc00:1::/32", "", 0) // RTA_NH_ID only
	k.setFlag(true, false)
	if err := k.pass(); err != nil {
		t.Fatal(err)
	}
	if got, want := keys(), []string{"2/fe80::1", "3/fe80::8"}; !slices.Equal(got, want) {
		t.Errorf("after the route became a nexthop object: next hops = %v, want %v", got, want)
	}
}

// A main table that cannot be read leaves the rule lookups: a new
// destination gets the rule's next hop, and a known one keeps the main
// table's besides.
func TestEncapNeighKeeperMainTableUnreadable(t *testing.T) {
	a, b := netip.MustParseAddr("fc00:1::1"), netip.MustParseAddr("fc00:2::1")
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2), route("fc00:2::/32", "fe80::2", 2)}
	walk := []netip.Addr{a}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	if _, err := k.Sweep(); err != nil {
		t.Fatal(err)
	}
	k.res.dumpMain = func() ([]netlink.Route, error) { return nil, unix.ENOBUFS }
	k.res.ruleGet = func(net.IP) ([]netlink.Route, error) {
		return []netlink.Route{route("fc00::/16", "fe80::9", 3)}, nil
	}
	k.Notify([]netip.Addr{b})
	k.setFlag(true, false)
	if err := k.pass(); err == nil {
		t.Error("a pass that could not read the main table reports no error")
	}
	for d, want := range map[netip.Addr][]string{a: {"2/fe80::1", "3/fe80::9"}, b: {"3/fe80::9"}} {
		var got []string
		for _, tg := range k.dests[d] {
			got = append(got, tg.key())
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: next hops %v, want %v", d, got, want)
		}
	}
	if _, ok := nt.entries["3/fe80::9"]; !ok {
		t.Error("the rule's next hop was not made managed")
	}
}

// A lasting failure to resolve several destinations is logged once, not
// again by every retry pass and resweep: each builds its destinations from
// a map range, and the joined error followed that order.
func TestKeeperLogsALastingResolveFailureOnce(t *testing.T) {
	var main []netlink.Route
	var walk []netip.Addr
	for i := range 8 {
		walk = append(walk, netip.MustParseAddr(fmt.Sprintf("fc00:%x::1", i+1)))
	}
	core, logs := observer.New(zap.WarnLevel)
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.New(core))
	// Every rule lookup fails the same way (not a reject route), so every
	// destination stays unresolved and is tried again.
	k.res.ruleGet = func(net.IP) ([]netlink.Route, error) { return nil, unix.ENOBUFS }
	count := func() int {
		return logs.FilterMessage("cannot resolve the next hop of some encapsulation destinations").Len()
	}
	_, _ = k.Sweep()
	if len(k.unresolved) != len(walk) {
		t.Fatalf("unresolved = %d, want %d", len(k.unresolved), len(walk))
	}
	for range 20 {
		_ = k.pass()
		_, _ = k.Sweep()
	}
	if count() != 1 {
		t.Errorf("the same lasting failure was logged %d times, want once", count())
	}
}

// A directly connected underlay resolves the outer destination itself.
// The combined DA is different from both the service and the transport.
func TestEncapFoldedDestination(t *testing.T) {
	h := newXDPTestHelper(t)
	e := foldRoute("fd00:1:3:4::", 2, 0x42)
	f := PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}
	var notified []netip.Addr
	h.mapOps.SetEncapChangeHook(func(dsts []netip.Addr) { notified = append(notified, dsts...) })
	installFold(t, h, e, f, "fd00:1:1:2::")
	want := netip.MustParseAddr("fd00:1:1:2:3:4::")
	if !slices.Contains(notified, want) {
		t.Errorf("write missed %s: %v", want, notified)
	}
	second := foldRoute("fd00:1:7:8::", 2, 0x42)
	if err := h.mapOps.PutEcmpGroup(17, []EcmpPath{{Entry: &second, Weight: 1}}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.UpsertSRPolicyWithFold(1, []netip.Addr{netip.MustParseAddr("fd00:1:5:6::")}, f); err != nil {
		t.Fatal(err)
	}
	got, err := h.mapOps.EncapDestinations()
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got, want) || !slices.Contains(got, netip.MustParseAddr("fd00:1:5:6:3:4::")) ||
		!slices.Contains(got, netip.MustParseAddr("fd00:1:5:6:7:8::")) {
		t.Fatalf("resweep after replacement: %v", got)
	}
}
