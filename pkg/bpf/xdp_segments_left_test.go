package bpf

import (
	"bytes"
	"net"
	"testing"
)

// A SID that ends the segment list (a decapsulation or a cross-connect)
// discards a packet whose SRH still has Segments Left above 0 (RFC 8986
// Sec.4.4-4.12, S02-S04), and counts it. Passing it would have the kernel
// forward it unchanged, or advance its segment list as an End would.
func TestXDPProgTerminalSIDDropsSegmentsLeft(t *testing.T) {
	const sid = "fd00:1:5e::10"
	segs := []net.IP{net.ParseIP("fd00:1:5e::20"), net.ParseIP(sid)}
	l3 := func(inner innerPacketType) func(t *testing.T) []byte {
		return func(t *testing.T) []byte {
			src, dst := net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100")
			if inner == innerTypeIPv6 {
				src, dst = net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:2::1")
			}
			pkt, err := buildEncapsulatedPacket(net.ParseIP("fd00:1:1::1"), net.ParseIP(sid), segs, 1, src, dst, inner)
			must(t, "build the packet", err)
			return pkt
		}
	}
	l2 := func(t *testing.T) []byte {
		pkt, err := buildL2EncapsulatedPacket(net.ParseIP("fd00:1:1::1"), net.ParseIP(sid), segs, 1, 100,
			net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100"), true)
		must(t, "build the packet", err)
		return pkt
	}

	for _, c := range []struct {
		name    string
		install func(h *xdpTestHelper)
		build   func(t *testing.T) []byte
	}{
		{"End.DX4", func(h *xdpTestHelper) { h.createSidFunction(sid+"/128", actionEndDX4) }, l3(innerTypeIPv4)},
		{"End.DX6", func(h *xdpTestHelper) { h.createSidFunction(sid+"/128", actionEndDX6) }, l3(innerTypeIPv6)},
		{"End.DT4", func(h *xdpTestHelper) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT4, 0) }, l3(innerTypeIPv4)},
		{"End.DT6", func(h *xdpTestHelper) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT6, 0) }, l3(innerTypeIPv6)},
		{"End.DT46", func(h *xdpTestHelper) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT46, 0) }, l3(innerTypeIPv4)},
		{"End.DX2", func(h *xdpTestHelper) { h.createSidFunctionWithOIF(sid+"/128", actionEndDX2, 1) }, l2},
		{"End.DX2V", func(h *xdpTestHelper) {
			h.createSidFunctionWithTableID(sid+"/128", actionEndDX2V, 10)
			h.createDx2vVlanEntry(10, 100, 1)
		}, l2},
		{"End.DT2", func(h *xdpTestHelper) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2, 100) }, l2},
		{"End.DT2M", func(h *xdpTestHelper) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2M, 100) }, l2},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			c.install(h)
			pkt := c.build(t)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != XDP_DROP {
				t.Fatalf("action = %d, want XDP_DROP", ret)
			}
			if got := delta("SEGMENTS_LEFT_DROP"); got != 1 {
				t.Errorf("SEGMENTS_LEFT_DROP grew by %d, want 1", got)
			}
			if !bytes.Equal(out[:len(pkt)], pkt) {
				t.Errorf("the dropped packet was changed")
			}
		})
	}
}

// Without an SRH, End.DT2, End.DT2M and End.DX2V take an Ethernet frame
// only. Another tunnel payload (IPv4 or IPv6 behind the IPv6 header) is
// dropped as with an SRH, and as the L3 decapsulations drop a payload of
// the other family.
func TestXDPProgL2SIDDropsAnL3PayloadWithoutSRH(t *testing.T) {
	const sid = "fd00:1:5e::30"
	for _, c := range []struct {
		name    string
		install func(h *xdpTestHelper)
	}{
		{"End.DT2", func(h *xdpTestHelper) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2, 100) }},
		{"End.DT2M", func(h *xdpTestHelper) { h.createSidFunctionWithBD(sid+"/128", actionEndDT2M, 100) }},
		{"End.DX2V", func(h *xdpTestHelper) { h.createSidFunctionWithTableID(sid+"/128", actionEndDX2V, 10) }},
	} {
		for _, inner := range []innerPacketType{innerTypeIPv4, innerTypeIPv6} {
			t.Run(c.name, func(t *testing.T) {
				h := newXDPTestHelperWithStats(t)
				c.install(h)
				src, dst := net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100")
				if inner == innerTypeIPv6 {
					src, dst = net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:2::1")
				}
				pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("fd00:1:1::1"), net.ParseIP(sid), src, dst, inner)
				must(t, "build the packet", err)
				delta := statDelta(t, h)
				if ret, _ := h.run(pkt); ret != XDP_DROP {
					t.Fatalf("inner %v: action = %d, want XDP_DROP", inner, ret)
				}
				if got := delta("DECAP_PROTO_DROP"); got != 1 {
					t.Errorf("inner %v: DECAP_PROTO_DROP grew by %d, want 1", inner, got)
				}
			})
		}
	}
}
