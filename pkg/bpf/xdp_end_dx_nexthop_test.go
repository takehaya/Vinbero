package bpf

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// End.DX4 and End.DX6 with a configured nexthop send the decapsulated
// packet to that adjacency J (RFC 8986 Sec.4.5 and 4.4, S03), with and
// without an SRH: End.DX4 to an IPv4 adjacency, End.DX6 to an IPv6 one,
// a link-local one with its interface. The inner destinations have no
// route here, so a packet that leaves went there because of the SID.
// Before, the nexthop was not kept and the inner packet was looked up on
// the ingress interface.
func TestXDPProgEndDXNexthop(t *testing.T) {
	requireScratchNetns(t)
	enableIPForwarding(t)
	nexthop6, mac := adjacencyEnv(t)
	linkA, err := netlink.LinkByName("uadj-a")
	must(t, "uadj-a", err)
	a4, _ := netlink.ParseAddr("10.99.0.1/24")
	must(t, "IPv4 address", netlink.AddrAdd(linkA, a4))
	nexthop4 := net.ParseIP("10.99.0.2").To4()
	must(t, "IPv4 neighbour", netlink.NeighAdd(&netlink.Neigh{LinkIndex: linkA.Attrs().Index, Family: netlink.FAMILY_V4,
		State: netlink.NUD_PERMANENT, IP: nexthop4, HardwareAddr: mac}))
	oif := uint32(linkA.Attrs().Index)

	src := net.ParseIP("fd00:1:1::1")
	sid := net.ParseIP("fd00:1:100::d1")
	in6s, in6d := net.ParseIP("2001:db8:77::1"), net.ParseIP("2001:db8:77::2")
	in4s, in4d := net.ParseIP("10.0.0.1").To4(), net.ParseIP("198.51.100.7").To4()
	dx6 := func(nh string, oif uint32) func(*xdpTestHelper) {
		return func(h *xdpTestHelper) {
			var a [16]byte
			copy(a[:], net.ParseIP(nh).To16())
			h.createAdjacencySID(sid.String()+"/128", actionEndDX6, 0, NewSidAuxNexthop(a), oif)
		}
	}
	dx4 := func(nh string) func(*xdpTestHelper) {
		return func(h *xdpTestHelper) {
			h.createAdjacencySID(sid.String()+"/128", actionEndDX4, 0, NewSidAuxDx4Nexthop([4]byte(net.ParseIP(nh).To4())), 0)
		}
	}
	srh6 := func() ([]byte, error) {
		return buildEncapsulatedPacket(src, sid, []net.IP{sid}, 0, in6s, in6d, innerTypeIPv6)
	}
	red6 := func() ([]byte, error) { return buildEncapsulatedPacketNoSRH(src, sid, in6s, in6d, innerTypeIPv6) }
	srh4 := func() ([]byte, error) {
		return buildEncapsulatedPacket(src, sid, []net.IP{sid}, 0, in4s, in4d, innerTypeIPv4)
	}
	red4 := func() ([]byte, error) { return buildEncapsulatedPacketNoSRH(src, sid, in4s, in4d, innerTypeIPv4) }

	for _, c := range []struct {
		name    string
		install func(*xdpTestHelper)
		build   func() ([]byte, error)
		inner4  bool
		// handed: the hand-over's egress and next hop; nil for a redirect.
		handedTo  net.IP
		handedDev uint32
	}{
		{name: "End.DX6 SRH", install: dx6(nexthop6.String(), 0), build: srh6},
		{name: "End.DX6 no SRH", install: dx6(nexthop6.String(), 0), build: red6},
		{name: "End.DX4 SRH", install: dx4(nexthop4.String()), build: srh4, inner4: true},
		{name: "End.DX4 no SRH", install: dx4(nexthop4.String()), build: red4, inner4: true},
		{name: "End.DX6 unresolved", install: dx6(adjUnresolved, 0), build: srh6,
			handedTo: net.ParseIP(adjUnresolved), handedDev: oif},
		{name: "End.DX4 unresolved", install: dx4("10.99.0.99"), build: red4, inner4: true,
			handedTo: net.ParseIP("10.99.0.99").To4(), handedDev: oif},
		{name: "End.DX6 link-local", install: dx6("fe80::99", oif), build: red6,
			handedTo: net.ParseIP("fe80::99"), handedDev: oif},
		{name: "End.DX6 link-local SRH", install: dx6("fe80::99", oif), build: srh6,
			handedTo: net.ParseIP("fe80::99"), handedDev: oif},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			c.install(h)
			pkt, err := c.build()
			must(t, "build", err)
			ret, out := h.run(pkt)
			wantDA := in6d
			if c.inner4 {
				wantDA = in4d
			}
			leaving := adjPath{wantDA: wantDA, inner4: c.inner4, wantHop: 63}
			if c.handedTo == nil {
				if ret != XDP_REDIRECT {
					fatalNoRedirect(t, ret)
				}
				if got := net.HardwareAddr(out[0:6]); got.String() != mac.String() {
					t.Errorf("eth dst = %v, want %v (the adjacency)", got, mac)
				}
				leaving.checkLeaving(t, out)
				return
			}
			if ret != XDP_PASS {
				t.Fatalf("got %d, want XDP_PASS with the hand-over", ret)
			}
			meta, frame := splitDecapMeta(t, out, decapKindAdj)
			family := uint32(unix.AF_INET6)
			if c.handedTo.To4() != nil {
				family = unix.AF_INET
			}
			if meta.ifindex != c.handedDev || meta.family != family || !meta.nexthop.Equal(c.handedTo) {
				t.Errorf("hand-over = %+v, want egress %d and next hop %s", meta, c.handedDev, c.handedTo)
			}
			leaving.checkLeaving(t, frame)
		})
	}

	// The other inner family, and an adjacency without a route, are
	// dropped before the decap.
	for _, c := range []struct {
		name    string
		install func(*xdpTestHelper)
		build   func() ([]byte, error)
		stat    string
	}{
		{"End.DX4 inner IPv6", dx4(nexthop4.String()), srh6, "DECAP_PROTO_DROP"},
		{"End.DX4 inner IPv6 no SRH", dx4(nexthop4.String()), red6, "DECAP_PROTO_DROP"},
		{"End.DX6 inner IPv4", dx6(nexthop6.String(), 0), srh4, "DECAP_PROTO_DROP"},
		{"End.DX6 unroutable", dx6(adjUnroutable, 0), srh6, "ADJ_DROP"},
		{"End.DX4 unroutable", dx4("203.0.113.9"), red4, "ADJ_DROP"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			c.install(h)
			pkt, err := c.build()
			must(t, "build", err)
			delta := statDelta(t, h)
			if ret, out := h.run(pkt); ret != XDP_DROP {
				t.Fatalf("got %d, want XDP_DROP", ret)
			} else if got := outPktDA(t, out); !got.Equal(sid) {
				t.Errorf("outer DA = %v, want %v (dropped before the decap)", got, sid)
			}
			if got := delta(c.stat); got != 1 {
				t.Errorf("%s +%d, want +1", c.stat, got)
			}
		})
	}
}

// A packet whose Segments Left is not 0 is not the SID's to decapsulate: a
// nexthop does not change what End.DX4 and End.DX6 do with it.
func TestXDPProgEndDXNexthopKeepsSegmentsLeft(t *testing.T) {
	requireScratchNetns(t)
	enableIPForwarding(t)
	nexthop6, _ := adjacencyEnv(t)
	src, sid, final := net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:100::d1"), net.ParseIP("fd00:9::1")
	for _, c := range []struct {
		name   string
		action uint8
		aux    *SidAuxEntry
		inner  innerPacketType
		inSrc  net.IP
		in     net.IP
	}{
		{"End.DX6", actionEndDX6, func() *SidAuxEntry {
			var a [16]byte
			copy(a[:], nexthop6.To16())
			return NewSidAuxNexthop(a)
		}(), innerTypeIPv6, net.ParseIP("2001:db8:77::1"), net.ParseIP("2001:db8:77::2")},
		{"End.DX4", actionEndDX4, NewSidAuxDx4Nexthop([4]byte{10, 99, 0, 2}), innerTypeIPv4,
			net.ParseIP("10.0.0.1").To4(), net.ParseIP("198.51.100.7").To4()},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkt, err := buildEncapsulatedPacket(src, sid, []net.IP{final, sid}, 1, c.inSrc, c.in, c.inner)
			must(t, "build", err)
			plain := newXDPTestHelper(t)
			plain.createSidFunction(sid.String()+"/128", c.action)
			wantRet, wantOut := plain.run(pkt)
			h := newXDPTestHelper(t)
			h.createAdjacencySID(sid.String()+"/128", c.action, 0, c.aux, 0)
			ret, out := h.run(pkt)
			if ret != wantRet || string(out) != string(wantOut) {
				t.Errorf("with a nexthop: %d, % x; without: %d, % x", ret, out[:min(len(out), 64)], wantRet, wantOut[:min(len(wantOut), 64)])
			}
		})
	}
}
