package bpf

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Resolve the shifted destinations through the same neighbour used by uA.
// This also gives local SIDs and VRF-bound SIDs a usable main-table route:
// a missing guard would pass them too.
func csidHopEnv(t *testing.T) (*xdpTestHelper, [16]byte) {
	t.Helper()
	h := newXDPTestHelperWithStats(t)
	nh, _ := adjacencyEnv(t)
	for _, prefix := range []string{"fd10::/16", "fd00:aabb:ccdd::/48"} {
		_, dst, err := net.ParseCIDR(prefix)
		must(t, "parse prefix", err)
		route := &netlink.Route{Dst: dst, Gw: nh}
		must(t, "add transit route", netlink.RouteAdd(route))
		t.Cleanup(func() { _ = netlink.RouteDel(route) })
	}
	return h, [16]byte(nh)
}

func checkCSIDHop(t *testing.T, h *xdpTestHelper, pkt []byte, want net.IP, sl byte) {
	t.Helper()
	for _, hl := range []byte{0, 1, 2} {
		setPktHopLimit(t, pkt, hl)
		delta := statDelta(t, h)
		ret, out := h.run(pkt)
		wantRet, wantHL, pass := uint32(XDP_PASS), hl, uint64(1)
		if hl == 2 {
			wantRet, wantHL, pass = XDP_REDIRECT, 1, 0
		}
		if ret != wantRet || !outPktDA(t, out).Equal(want) || pktHopLimit(t, out) != wantHL {
			t.Fatalf("HL %d: got action %d DA %v HL %d, want %d %v %d", hl, ret, outPktDA(t, out), pktHopLimit(t, out), wantRet, want, wantHL)
		}
		if out[ethHeaderLen+6] == unix.IPPROTO_ROUTING && out[ethHeaderLen+ipv6HeaderLen+3] != sl {
			t.Fatalf("HL %d: want Segments Left %d", hl, sl)
		}
		if delta("HOP_LIMIT_PASS") != pass || delta("HOP_LIMIT_DROP") != 0 {
			t.Fatalf("HL %d: pass/drop +%d/%d, want +%d/0", hl, delta("HOP_LIMIT_PASS"), delta("HOP_LIMIT_DROP"), pass)
		}
	}
}

func TestCSIDHopNext(t *testing.T) {
	for _, f := range []struct {
		name                     string
		block, csid              uint8
		un, ua, unDA, uaDA, want string
	}{
		{"F3216", 4, 2, "fd10:1:a::/48", "fd10:1:a:b::/64", "fd10:1:a:c:d::", "fd10:1:a:b:c:d::", "fd10:1:c:d::"},
		{"F4816", 6, 2, "fd10:1:2:a::/64", "fd10:1:2:a:b::/80", "fd10:1:2:a:c:d::", "fd10:1:2:a:b:c:d::", "fd10:1:2:c:d::"},
		{"F3232", 4, 4, "fd10:1:a:a::/64", "fd10:1:a:a:b:b::/96", "fd10:1:a:a:c:d::", "fd10:1:a:a:b:b:c:d", "fd10:1:c:d::"},
	} {
		t.Run(f.name, func(t *testing.T) {
			h, nh := csidHopEnv(t)
			must(t, "uN", h.mapOps.CreateSidFunction(f.un, &SidFunctionEntry{Action: actionEndUn}, NewSidAuxUsidWithCSID([16]byte{}, f.block, f.csid), OwnerRPC))
			must(t, "uA", h.mapOps.CreateSidFunction(f.ua, &SidFunctionEntry{Action: actionEndUa}, NewSidAuxUsidWithCSID(nh, f.block, f.csid), OwnerRPC))
			src := net.ParseIP(dlSnd6)
			for _, da := range []string{f.unDA, f.uaDA} {
				dst := net.ParseIP(da)
				pkt, err := buildUsidIPv6Packet(src, dst, 1)
				must(t, "no SRH", err)
				checkCSIDHop(t, h, pkt, net.ParseIP(f.want), 0)
				pkt, err = buildSRv6Packet(src, dst, []net.IP{dst}, 1)
				must(t, "SRH", err)
				checkCSIDHop(t, h, pkt, net.ParseIP(f.want), 1)
			}
		})
	}
}

func TestCSIDHopReplace(t *testing.T) {
	h, _ := csidHopEnv(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	src := net.ParseIP(dlSnd6)
	for _, tc := range []struct {
		idx  byte
		segs []net.IP
		want net.IP
		sl   byte
	}{
		{2, []net.IP{net.IPv6zero, mkContainer32(0, 0x33334444, 0, 0)}, replDA(0x33334444, 1), 1},
		{0, []net.IP{mkContainer32(0, 0, 0, 0x33334444)}, replDA(0x33334444, 3), 0},
		{2, []net.IP{net.ParseIP("fd10:1:c::"), net.IPv6zero}, net.ParseIP("fd10:1:c::"), 0},
	} {
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, tc.idx), tc.segs, 1)
		must(t, "REPLACE", err)
		checkCSIDHop(t, h, pkt, tc.want, tc.sl)
	}
}

func TestCSIDHopGuards(t *testing.T) {
	h, _ := csidHopEnv(t)
	h.createSidFunctionUsid("fd10:1:a::/48", actionEndUn, 0, [16]byte{}, 4)
	h.createSidFunctionUsidVrf("fd10:1:b::/48", 0, 42, 4)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	src := net.ParseIP(dlSnd6)
	drop := func(pkt []byte) {
		t.Helper()
		delta := statDelta(t, h)
		if ret, _ := h.run(pkt); ret != XDP_DROP || delta("HOP_LIMIT_DROP") != 1 || delta("HOP_LIMIT_PASS") != 0 {
			t.Fatalf("%v: action %d, pass/drop +%d/%d", outPktDA(t, pkt), ret, delta("HOP_LIMIT_PASS"), delta("HOP_LIMIT_DROP"))
		}
	}
	for _, da := range []string{"fd10:1:a:a:c::", "fd10:1:a:b:c::", "fd10:1:b:c::"} {
		pkt, err := buildUsidIPv6Packet(src, net.ParseIP(da), 1)
		must(t, "NEXT", err)
		drop(pkt)
	}
	pkt, err := buildSRv6Packet(src, replDA(0x11112222, 0), []net.IP{mkContainer32(0, 0, 0, 0x11112222)}, 1)
	must(t, "local REPLACE", err)
	setPktHopLimit(t, pkt, 1)
	drop(pkt)
	h.createSidFunctionTReplace("fd00:aabb:ccdd:3333:4444::/80", 0, 42, 4)
	pkt, err = buildSRv6Packet(src, replDA(0x33334444, 0), []net.IP{mkContainer32(0, 0, 0, 0x55556666)}, 1)
	must(t, "VRF REPLACE", err)
	setPktHopLimit(t, pkt, 1)
	drop(pkt)

	for _, dst := range []net.IP{net.ParseIP("fd10:1:a::"), replDA(0x11112222, 2)} {
		pkt, err := buildUsidIPv6Packet(src, dst, 1)
		must(t, "terminal", err)
		delta := statDelta(t, h)
		ret, out := h.run(pkt)
		if ret != XDP_PASS || !outPktDA(t, out).Equal(dst) || delta("HOP_LIMIT_PASS") != 0 {
			t.Fatalf("terminal %v: action %d DA %v", dst, ret, outPktDA(t, out))
		}
	}
	// The first local shift spends one hop. The second must leave the
	// remaining hop for the kernel, even in the same tail-call slot.
	pkt, err = buildUsidIPv6Packet(src, net.ParseIP("fd10:1:a:a:c::"), 2)
	must(t, "two shifts", err)
	delta := statDelta(t, h)
	ret, out := h.run(pkt)
	if ret != XDP_PASS || !outPktDA(t, out).Equal(net.ParseIP("fd10:1:c::")) || pktHopLimit(t, out) != 1 || delta("HOP_LIMIT_PASS") != 1 {
		t.Fatalf("two shifts: action %d DA %v HL %d, passes %d", ret, outPktDA(t, out), pktHopLimit(t, out), delta("HOP_LIMIT_PASS"))
	}

	setSysctl(t, "/proc/sys/net/ipv6/conf/all/forwarding", "0")
	pkt, err = buildUsidIPv6Packet(src, net.ParseIP("fd10:1:a:c::"), 1)
	must(t, "forwarding disabled", err)
	drop(pkt)
}

func TestCSIDHopEmptyBucket(t *testing.T) {
	h, _ := csidHopEnv(t)
	h.createSidFunctionUsid("fd10:1:a::/48", actionEndUn, 0, [16]byte{}, 4)
	pkt, err := buildUsidIPv6Packet(net.ParseIP(dlSnd6), net.ParseIP("fd10:1:a:c::"), 1)
	must(t, "NEXT", err)
	if ret, _ := h.run(pkt); ret != XDP_PASS {
		t.Fatalf("full bucket: action %d", ret)
	}
	var full []uint64
	must(t, "read bucket", h.objs.CsidHopBucket.Lookup(uint32(0), &full))
	used := 0
	for _, deadline := range full {
		if deadline != 0 {
			used++
		}
	}
	if used != 1 {
		t.Fatalf("one pass consumed a token on %d CPUs, want 1", used)
	}

	// Put the refill time far in the future on every CPU so scheduling
	// cannot decide whether the next packet gets a token.
	for i := range full {
		full[i] = 1 << 62
	}
	must(t, "empty bucket", h.objs.CsidHopBucket.Put(uint32(0), full))
	delta := statDelta(t, h)
	if ret, _ := h.run(pkt); ret != XDP_DROP || delta("HOP_LIMIT_DROP") != 1 || delta("HOP_LIMIT_PASS") != 0 {
		t.Fatalf("empty bucket: action %d, pass/drop +%d/%d", ret, delta("HOP_LIMIT_PASS"), delta("HOP_LIMIT_DROP"))
	}
	setPktHopLimit(t, pkt, 2)
	if ret, _ := h.run(pkt); ret != XDP_REDIRECT {
		t.Fatalf("HL 2 with empty bucket: action %d", ret)
	}
}

func TestCSIDHopIngress(t *testing.T) {
	for _, name := range []string{"VRF", "IRB"} {
		t.Run(name, func(t *testing.T) {
			irb := name == "IRB"
			h, _ := csidHopEnv(t)
			h.createSidFunctionUsid("fd10:1:a::/48", actionEndUn, 0, [16]byte{}, 4)
			dst := net.ParseIP("fd10:1:a:c::")
			want := uint32(XDP_PASS) // tenant headend miss, original DA
			if irb {
				src, segs := setupIRBEnv(t, h, 100, 0, 7, dlMACi)
				h.createHeadendEntry("fd10:1:a::/48", src, [16]byte{}, segs, 1, false)
				want = XDP_DROP // IRB spends the hop.
			} else {
				must(t, "ingress policy", h.mapOps.SetIngressPolicy(true, false, 0))
				must(t, "tenant AC", h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1}: 7}))
			}
			pkt := buildIRBEthIPv6(t, dlMACs, dlMACi, 0, net.ParseIP(dlSnd6), dst, 1)
			delta := statDelta(t, h)
			ret, out := h.runOnIfindex(pkt, 1)
			if ret != want || !outPktDA(t, out).Equal(dst) || delta("HOP_LIMIT_PASS") != 0 {
				t.Fatalf("IRB %t: action %d DA %v", irb, ret, outPktDA(t, out))
			}
		})
	}
}

// The ingress port has a forwarding route, but the kernel would look up
// a tagged packet on the VLAN device, which can belong to a different VRF.
func TestCSIDHopTaggedIngress(t *testing.T) {
	h, _ := csidHopEnv(t)
	h.createSidFunctionUsid("fd10:1:a::/48", actionEndUn, 0, [16]byte{}, 4)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	src := net.ParseIP(dlSnd6)
	next, err := buildUsidIPv6Packet(src, net.ParseIP("fd10:1:a:c::"), 1)
	must(t, "NEXT", err)
	rep, err := buildSRv6Packet(src, replDA(0x11112222, 0), []net.IP{mkContainer32(0, 0, 0, 0x33334444)}, 1)
	must(t, "REPLACE", err)
	setPktHopLimit(t, rep, 1)
	for _, pkt := range [][]byte{next, rep} {
		for _, off := range []int{18, 22} {
			delta := statDelta(t, h)
			ret, _ := h.run(wrapForL3Off(pkt, off))
			if ret != XDP_DROP || delta("HOP_LIMIT_DROP") != 1 || delta("HOP_LIMIT_PASS") != 0 {
				t.Errorf("%v offset %d: action %d, pass/drop +%d/%d", outPktDA(t, pkt), off, ret, delta("HOP_LIMIT_PASS"), delta("HOP_LIMIT_DROP"))
			}
		}
	}
}
