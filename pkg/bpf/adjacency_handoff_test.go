package bpf

import (
	"encoding/binary"
	"net"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Forwarding over a configured adjacency (uA, End.X(REP), End.X-family USD)
// when the adjacency lookup does not resolve (src/endpoint/srv6_endpoint_core.h,
// endpoint_resolve_adjacency and endpoint_adj_hand_over): an unresolved
// neighbour hands the packet to tc with the lookup's own egress and next hop,
// and any other result drops it. The test run's ingress is lo; the adjacency
// fixture (adjacencyEnv) is a veth with fd00:ad::/64 and IPv6 forwarding on.

const (
	adjUnresolved = "fd00:ad::99"   // in the veth's /64, no neighbour entry: NO_NEIGH
	adjUnroutable = "fd00:dead::99" // no route at all: NOT_FWDED
)

// requireScratchNetns fails a test that would change the machine's own
// network namespace. pkg/bpf runs in one of its own (main_test.go); this
// keeps a test that builds veths, routes and sysctls from ever running
// outside it.
func requireScratchNetns(t *testing.T) {
	t.Helper()
	self, err := os.Readlink("/proc/thread-self/ns/net")
	must(t, "read this thread's network namespace", err)
	init1, err := os.Readlink("/proc/1/ns/net")
	must(t, "read PID 1's network namespace", err)
	if self == init1 {
		t.Fatalf("running in the host's network namespace (%s)", self)
	}
}

// statDelta returns a function that reports how much each named counter
// grew since statDelta was called.
func statDelta(t *testing.T, h *xdpTestHelper) func(name string) uint64 {
	t.Helper()
	read := func() map[string]uint64 {
		all, err := h.mapOps.ReadStats()
		must(t, "read stats", err)
		m := map[string]uint64{}
		for _, s := range all {
			m[s.Name] = s.Packets
		}
		return m
	}
	before := read()
	return func(name string) uint64 { return read()[name] - before[name] }
}

type adjPath struct {
	name string
	// install creates the SID with the adjacency nh, reached on oif when
	// that is not 0 (a link-local adjacency).
	install func(h *xdpTestHelper, nh [16]byte, oif uint32)
	build   func() ([]byte, error)
	sid     net.IP // the packet's DA on arrival
	// What leaves: the (shifted) DA of a forwarded packet, or the inner
	// destination of a decapsulated one, and its hop limit (TTL for IPv4).
	wantDA  net.IP
	decap   bool
	inner4  bool
	wantHop uint8
}

func adjPaths() []adjPath {
	ua := net.ParseIP("fd00:aaaa:ffff:cccc::")
	endx := net.ParseIP("fd00:1:100::e1")
	repl := replDA(0x11112222, 0)
	uaUSD := func(h *xdpTestHelper, nh [16]byte, oif uint32) {
		h.createAdjacencySID("fd00:aaaa:ffff:cccc::/64", actionEndUa, flavorUSD, NewSidAuxUsid(nh, usidBlockLenBytes), oif)
	}
	endxUSD := func(h *xdpTestHelper, nh [16]byte, oif uint32) {
		h.createAdjacencySID("fd00:1:100::e1/128", actionEndX, flavorUSD, NewSidAuxNexthop(nh), oif)
	}
	src := net.ParseIP("fd00:1:1::1")
	in6s, in6d := net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
	in4s, in4d := net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4()
	return []adjPath{
		{
			name: "uA",
			install: func(h *xdpTestHelper, nh [16]byte, oif uint32) {
				h.createAdjacencySID("fd00:aaaa:ffff:cccc::/64", actionEndUa, 0, NewSidAuxUsid(nh, usidBlockLenBytes), oif)
			},
			build:  func() ([]byte, error) { return buildUsidIPv6Packet(src, net.ParseIP("fd00:aaaa:ffff:cccc:dddd::"), 64) },
			sid:    net.ParseIP("fd00:aaaa:ffff:cccc:dddd::"),
			wantDA: net.ParseIP("fd00:aaaa:dddd::"), wantHop: 63,
		},
		{
			name: "End.X(REP)",
			install: func(h *xdpTestHelper, nh [16]byte, oif uint32) {
				h.createAdjacencySID("fd00:aabb:ccdd:1111:2222::/80", actionEndXReplace, 0, NewSidAuxReplace(nh, replBlockBytes, 4), oif)
			},
			build: func() ([]byte, error) {
				segs := []net.IP{mkContainer32(0, 0, 0, 0), mkContainer32(0x510500aa, 0x510500bb, 0x510500cc, 0x510500dd)}
				return buildSRv6Packet(src, replDA(0x11112222, 2), segs, 1)
			},
			sid:    replDA(0x11112222, 2),
			wantDA: replDA(0x510500bb, 1), wantHop: 63,
		},
		{
			name: "uA USD no SRH", install: uaUSD,
			build:  func() ([]byte, error) { return buildEncapsulatedPacketNoSRH(src, ua, in6s, in6d, innerTypeIPv6) },
			sid:    ua,
			wantDA: in6d, decap: true, wantHop: 63,
		},
		{
			name: "End.X USD SRH inner IPv6", install: endxUSD,
			build: func() ([]byte, error) {
				return buildEncapsulatedPacket(src, endx, []net.IP{endx}, 0, in6s, in6d, innerTypeIPv6)
			},
			sid:    endx,
			wantDA: in6d, decap: true, wantHop: 63,
		},
		{
			name: "End.X USD SRH inner IPv4", install: endxUSD,
			build: func() ([]byte, error) {
				return buildEncapsulatedPacket(src, endx, []net.IP{endx}, 0, in4s, in4d, innerTypeIPv4)
			},
			sid:    endx,
			wantDA: in4d, decap: true, inner4: true, wantHop: 63,
		},
		{
			name: "End.X USD no SRH inner IPv6", install: endxUSD,
			build:  func() ([]byte, error) { return buildEncapsulatedPacketNoSRH(src, endx, in6s, in6d, innerTypeIPv6) },
			sid:    endx,
			wantDA: in6d, decap: true, wantHop: 63,
		},
		{
			name: "End.X USD no SRH inner IPv4", install: endxUSD,
			build:  func() ([]byte, error) { return buildEncapsulatedPacketNoSRH(src, endx, in4s, in4d, innerTypeIPv4) },
			sid:    endx,
			wantDA: in4d, decap: true, inner4: true, wantHop: 63,
		},
		{
			name: "End.X(REP) USD SRH terminal",
			install: func(h *xdpTestHelper, nh [16]byte, oif uint32) {
				h.createAdjacencySID("fd00:aabb:ccdd:1111:2222::/80", actionEndXReplace, flavorUSD, NewSidAuxReplace(nh, replBlockBytes, 4), oif)
			},
			build: func() ([]byte, error) {
				return buildEncapsulatedPacket(src, repl, []net.IP{repl}, 0, in6s, in6d, innerTypeIPv6)
			},
			sid:    repl,
			wantDA: in6d, decap: true, wantHop: 63,
		},
	}
}

// createAdjacencySID installs a SID of the End.X family with aux, whose
// adjacency is reached on oif when that is not 0.
func (h *xdpTestHelper) createAdjacencySID(prefix string, action, flavor uint8, aux *SidAuxEntry, oif uint32) {
	h.t.Helper()
	entry := &SidFunctionEntry{Action: action, Flavor: flavor}
	if err := h.mapOps.CreateSidFunction(prefix, entry, SidAuxSetAdjacencyOif(aux, oif), OwnerRPC); err != nil {
		h.t.Fatalf("create %s: %v", prefix, err)
	}
}

// classicEndXPath is classic End.X: one segment advanced, then sent via
// the adjacency.
func classicEndXPath() adjPath {
	sid, final := net.ParseIP("fd00:1:100::e2"), net.ParseIP("2001:db8:f::1")
	return adjPath{
		name: "End.X",
		install: func(h *xdpTestHelper, nh [16]byte, oif uint32) {
			h.createAdjacencySID("fd00:1:100::e2/128", actionEndX, 0, NewSidAuxNexthop(nh), oif)
		},
		build: func() ([]byte, error) {
			return buildSRv6Packet(net.ParseIP("fd00:1:1::1"), sid, []net.IP{final, sid}, 1)
		},
		sid:    sid,
		wantDA: final, wantHop: 63,
	}
}

// checkLeaving checks the frame that leaves: its destination and hop limit,
// and for a decapsulated IPv4 packet the EtherType and header checksum.
func (p adjPath) checkLeaving(t *testing.T, frame []byte) {
	t.Helper()
	if !p.inner4 {
		if got := outPktDA(t, frame); !got.Equal(p.wantDA) {
			t.Errorf("DA = %v, want %v", got, p.wantDA)
		}
		if got := outPktHopLimit(t, frame); got != p.wantHop {
			t.Errorf("hop limit = %d, want %d", got, p.wantHop)
		}
		return
	}
	if len(frame) < ethHeaderLen+20 || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		t.Fatalf("not an IPv4 frame: % x", frame[:min(len(frame), ethHeaderLen+20)])
	}
	ip4 := frame[ethHeaderLen : ethHeaderLen+20]
	if got := net.IP(ip4[16:20]); !got.Equal(p.wantDA) {
		t.Errorf("inner destination = %v, want %v", got, p.wantDA)
	}
	if ip4[8] != p.wantHop {
		t.Errorf("TTL = %d, want %d", ip4[8], p.wantHop)
	}
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip4[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	if sum != 0xffff {
		t.Errorf("IPv4 header checksum does not verify after the TTL change")
	}
}

// An unresolved adjacency neighbour no longer drops the packet: it goes to
// tc with the adjacency lookup's answer (the veth and the adjacency itself),
// already processed as for a redirect -- shifted or decapsulated, hop limit
// spent once.
func TestXDPProgAdjacencyNoNeighHandsOver(t *testing.T) {
	requireScratchNetns(t)
	adjacencyEnv(t)
	veth, err := netlink.LinkByName("uadj-a")
	must(t, "uadj-a", err)
	var nh [16]byte
	copy(nh[:], net.ParseIP(adjUnresolved).To16())
	for _, p := range adjPaths() {
		t.Run(p.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			p.install(h, nh, 0)
			pkt, err := p.build()
			must(t, "build", err)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("got %d, want XDP_PASS with the hand-over", ret)
			}
			meta, frame := splitDecapMeta(t, out, decapKindAdj)
			if meta.ifindex != uint32(veth.Attrs().Index) || meta.family != unix.AF_INET6 ||
				!meta.nexthop.Equal(net.ParseIP(adjUnresolved)) {
				t.Errorf("hand-over = %+v, want egress %d and next hop %s (the adjacency)",
					meta, veth.Attrs().Index, adjUnresolved)
			}
			p.checkLeaving(t, frame)
			for name, want := range map[string]uint64{"ADJ_HANDED": 1, "ADJ_DROP": 0, "ADJ_META_FAIL": 0, "DECAP_KERNEL": 0} {
				if got := delta(name); got != want {
					t.Errorf("%s +%d, want +%d", name, got, want)
				}
			}
		})
	}
}

// An adjacency with no route at all still drops, and is counted; a
// decapsulating path drops before the decap, leaving the packet untouched.
func TestXDPProgAdjacencyUnroutableDrops(t *testing.T) {
	requireScratchNetns(t)
	adjacencyEnv(t)
	var nh [16]byte
	copy(nh[:], net.ParseIP(adjUnroutable).To16())
	for _, p := range adjPaths() {
		t.Run(p.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			p.install(h, nh, 0)
			pkt, err := p.build()
			must(t, "build", err)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != XDP_DROP {
				t.Fatalf("got %d, want XDP_DROP", ret)
			}
			if p.decap {
				if got := outPktDA(t, out); !got.Equal(p.sid) {
					t.Errorf("outer DA = %v, want %v (dropped before the decap)", got, p.sid)
				}
			}
			for name, want := range map[string]uint64{"ADJ_DROP": 1, "ADJ_HANDED": 0} {
				if got := delta(name); got != want {
					t.Errorf("%s +%d, want +%d", name, got, want)
				}
			}
		})
	}
}

// Classic End.X is left as it was: an adjacency it cannot resolve, whatever
// the reason, goes to the kernel with no hand-over and the hop limit given
// back, and the kernel forwards it by the DA (the next segment), not via
// the adjacency. This is a known difference from the kernel's own End.X
// (docs/design/ja/forwarding_model.md); changing it would stop traffic that
// the DA's route delivers today.
func TestXDPProgEndXClassicUnresolvedPassesToKernel(t *testing.T) {
	requireScratchNetns(t)
	adjacencyEnv(t)
	for _, nexthop := range []string{adjUnresolved, adjUnroutable} {
		t.Run(nexthop, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			var nh [16]byte
			copy(nh[:], net.ParseIP(nexthop).To16())
			h.createSidFunctionWithNexthop("fd00:1:100::e2/128", actionEndX, nh)
			final := net.ParseIP("2001:db8:f::1")
			pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:100::e2"),
				[]net.IP{final, net.ParseIP("fd00:1:100::e2")}, 1)
			must(t, "build", err)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("got %d, want XDP_PASS", ret)
			}
			if binary.NativeEndian.Uint32(out[4:8]) == decapMetaMarker {
				t.Fatalf("classic End.X wrote a hand-over: % x", out[:decapMetaLen])
			}
			if got := outPktDA(t, out); !got.Equal(final) {
				t.Errorf("DA = %v, want %v (advanced)", got, final)
			}
			if got := outPktHopLimit(t, out); got != 64 {
				t.Errorf("hop limit = %d, want 64 (given back for the kernel's own decrement)", got)
			}
			for _, name := range []string{"ADJ_HANDED", "ADJ_DROP", "ADJ_META_FAIL"} {
				if got := delta(name); got != 0 {
					t.Errorf("%s +%d, want +0 (classic End.X is not counted)", name, got)
				}
			}
		})
	}
}

// A link-local adjacency, named with its egress device: bpf_fib_lookup never
// answers for a link-local address, so every packet on every path, classic
// End.X included, goes to tc with that device and the link-local next hop,
// already processed as for a redirect. No neighbour entry or route is
// involved. Before, classic End.X passed the packet to the kernel, which
// routed it by the DA, and every other path dropped it.
func TestXDPProgAdjacencyLinkLocalHandsOver(t *testing.T) {
	requireScratchNetns(t)
	adjacencyEnv(t)
	veth, err := netlink.LinkByName("uadj-a")
	must(t, "uadj-a", err)
	oif := uint32(veth.Attrs().Index)
	const linkLocal = "fe80::99"
	var nh [16]byte
	copy(nh[:], net.ParseIP(linkLocal).To16())
	for _, p := range append(adjPaths(), classicEndXPath()) {
		t.Run(p.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			p.install(h, nh, oif)
			pkt, err := p.build()
			must(t, "build", err)
			for i := 0; i < 2; i++ {
				delta := statDelta(t, h)
				ret, out := h.run(pkt)
				if ret != XDP_PASS {
					t.Fatalf("packet %d: got %d, want XDP_PASS with the hand-over", i, ret)
				}
				meta, frame := splitDecapMeta(t, out, decapKindAdj)
				if meta.ifindex != oif || meta.family != unix.AF_INET6 || !meta.nexthop.Equal(net.ParseIP(linkLocal)) {
					t.Errorf("hand-over = %+v, want egress %d and next hop %s", meta, oif, linkLocal)
				}
				p.checkLeaving(t, frame)
				for name, want := range map[string]uint64{"ADJ_HANDED": 1, "ADJ_DROP": 0, "ADJ_META_FAIL": 0} {
					if got := delta(name); got != want {
						t.Errorf("packet %d: %s +%d, want +%d", i, name, got, want)
					}
				}
			}
		})
	}
}
