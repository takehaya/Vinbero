package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
)

// ICMPv6 message types the tests below send.
const (
	icmp6EchoRequest = 128
	icmp6MLDDone     = 132
	icmp6RouterSol   = 133
	icmp6RouterAdv   = 134
	icmp6NeighSol    = 135
	icmp6NeighAdv    = 136
	icmp6Redirect    = 137
	icmp6RouterRenum = 138
)

// IPv6 extension headers the tests put in front of an ICMPv6 header.
const (
	ip6HopByHop = 0
	ip6DstOpts  = 60
)

// buildICMPv6To is buildPlainIPv6To with the ICMPv6 type set to typ. The
// checksum is left as it was: the data plane does not read it.
func buildICMPv6To(t *testing.T, dst string, typ uint8) []byte {
	t.Helper()
	pkt := buildPlainIPv6To(t, dst)
	pkt[ethHeaderLen+ipv6HeaderLen] = typ
	return pkt
}

// extHdr is an IPv6 extension header of type typ and size bytes (a
// multiple of 8), filled with one PadN option.
type extHdr struct {
	typ  uint8
	size int
}

// buildICMPv6BehindExts is buildICMPv6To with the extension headers exts
// between the IPv6 and the ICMPv6 headers, in that order.
func buildICMPv6BehindExts(t *testing.T, dst string, typ uint8, exts ...extHdr) []byte {
	t.Helper()
	pkt := buildICMPv6To(t, dst, typ)
	l4 := ethHeaderLen + ipv6HeaderLen
	out := append([]byte{}, pkt[:l4]...)
	nexthdr := &out[ethHeaderLen+6]
	total := 0
	for _, e := range exts {
		*nexthdr = e.typ
		hdr := make([]byte, e.size)
		hdr[1] = uint8(e.size/8 - 1)
		hdr[2], hdr[3] = 1, uint8(e.size-4) // PadN over the rest
		out = append(out, hdr...)
		nexthdr = &out[len(out)-e.size]
		total += e.size
	}
	*nexthdr = 58 // ICMPv6
	out = append(out, pkt[l4:]...)
	plen := binary.BigEndian.Uint16(out[ethHeaderLen+4:])
	binary.BigEndian.PutUint16(out[ethHeaderLen+4:], plen+uint16(total))
	return out
}

// buildICMPv6BehindExt puts one 8-byte extension header of type ext in
// front of the ICMPv6 header.
func buildICMPv6BehindExt(t *testing.T, dst string, typ, ext uint8) []byte {
	t.Helper()
	return buildICMPv6BehindExts(t, dst, typ, extHdr{ext, 8})
}

// buildICMPv6NoPayload is buildICMPv6To with an IPv6 payload length of
// zero: the ICMPv6 bytes are left in the frame as if they were padding.
func buildICMPv6NoPayload(t *testing.T, dst string, typ uint8) []byte {
	t.Helper()
	pkt := buildICMPv6To(t, dst, typ)
	binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], 0)
	return pkt
}

// kernelBoundCase is one packet a covering headend entry must leave to the
// kernel (pass) or encapsulate (!pass).
type kernelBoundCase struct {
	name string
	pkt  func(t *testing.T) []byte
	pass bool
}

// TestXDPProgHeadendLeavesLinkTrafficToKernel: a default-route headend entry
// (::/0, 0.0.0.0/0) must not encapsulate a packet for this node's kernel:
// Neighbor Discovery (to any destination, including a unicast global one,
// and behind Hop-by-Hop or Destination Options), multicast and link-local
// destinations, and the IPv4 limited broadcast. Ordinary unicast to the
// same entry is still encapsulated, from the global VRF and from a tenant
// AC alike.
func TestXDPProgHeadendLeavesLinkTrafficToKernel(t *testing.T) {
	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})

	v6 := []kernelBoundCase{
		{"NS to solicited-node multicast", func(t *testing.T) []byte { return buildICMPv6To(t, "ff02::1:ff00:1", icmp6NeighSol) }, true},
		{"unicast NS to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6NeighSol) }, true},
		{"unicast NA to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6NeighAdv) }, true},
		{"RS to all-routers", func(t *testing.T) []byte { return buildICMPv6To(t, "ff02::2", icmp6RouterSol) }, true},
		{"Redirect to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6Redirect) }, true},
		{"echo to global multicast", func(t *testing.T) []byte { return buildICMPv6To(t, "ff0e::1", icmp6EchoRequest) }, true},
		{"echo to link-local", func(t *testing.T) []byte { return buildICMPv6To(t, "fe80::1", icmp6EchoRequest) }, true},
		{"echo to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6EchoRequest) }, false},
		{"echo to fec0::1 (not link-local)", func(t *testing.T) []byte { return buildICMPv6To(t, "fec0::1", icmp6EchoRequest) }, false},
		{"unicast RS to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6RouterSol) }, true},
		{"unicast RA to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6RouterAdv) }, true},
		{"type 132 to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6MLDDone) }, false},
		{"type 138 to a global address", func(t *testing.T) []byte { return buildICMPv6To(t, "2001:db8:99::1", icmp6RouterRenum) }, false},
		{"echo to febf::1 (link-local)", func(t *testing.T) []byte { return buildICMPv6To(t, "febf::1", icmp6EchoRequest) }, true},
		{"unicast NS behind Destination Options", func(t *testing.T) []byte {
			return buildICMPv6BehindExt(t, "2001:db8:99::1", icmp6NeighSol, ip6DstOpts)
		}, true},
		{"unicast NA behind Hop-by-Hop", func(t *testing.T) []byte {
			return buildICMPv6BehindExt(t, "2001:db8:99::1", icmp6NeighAdv, ip6HopByHop)
		}, true},
		{"echo behind Destination Options", func(t *testing.T) []byte {
			return buildICMPv6BehindExt(t, "2001:db8:99::1", icmp6EchoRequest, ip6DstOpts)
		}, false},
		{"NA type byte past the payload length", func(t *testing.T) []byte {
			return buildICMPv6NoPayload(t, "2001:db8:99::1", icmp6NeighAdv)
		}, false},
		{"unicast NS behind 16-byte Hop-by-Hop and Destination Options", func(t *testing.T) []byte {
			return buildICMPv6BehindExts(t, "2001:db8:99::1", icmp6NeighSol, extHdr{ip6HopByHop, 16}, extHdr{ip6DstOpts, 8})
		}, true},
		{"NA type byte past the payload length behind Destination Options", func(t *testing.T) []byte {
			pkt := buildICMPv6BehindExt(t, "2001:db8:99::1", icmp6NeighAdv, ip6DstOpts)
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], 8) // the options header only
			return pkt
		}, false},
		{"NS type byte past the payload length behind two headers", func(t *testing.T) []byte {
			pkt := buildICMPv6BehindExts(t, "2001:db8:99::1", icmp6NeighSol, extHdr{ip6HopByHop, 16}, extHdr{ip6DstOpts, 8})
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], 24) // both headers only
			return pkt
		}, false},
		{"NS type byte at the end of the payload behind two headers", func(t *testing.T) []byte {
			pkt := buildICMPv6BehindExts(t, "2001:db8:99::1", icmp6NeighSol, extHdr{ip6HopByHop, 16}, extHdr{ip6DstOpts, 8})
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], 25) // and the type byte
			return pkt
		}, true},
		{"NS type byte at the end of the frame behind two headers", func(t *testing.T) []byte {
			pkt := buildICMPv6BehindExts(t, "2001:db8:99::1", icmp6NeighSol, extHdr{ip6HopByHop, 16}, extHdr{ip6DstOpts, 8})
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], 25) // both headers and the type byte
			return pkt[:ethHeaderLen+ipv6HeaderLen+25]
		}, true},
		{"UDP from source port 0x8700 (first byte 135)", func(t *testing.T) []byte {
			pkt, err := buildUDPIPv6Packet(net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8:99::1"), 0x8700, 53)
			if err != nil {
				t.Fatal(err)
			}
			return pkt
		}, false},
	}
	v4pkt := func(dst string) func(t *testing.T) []byte {
		return func(t *testing.T) []byte {
			t.Helper()
			pkt, err := buildSimpleIPv4Packet(net.ParseIP("192.0.2.1").To4(), net.ParseIP(dst).To4())
			if err != nil {
				t.Fatal(err)
			}
			return pkt
		}
	}
	v4 := []kernelBoundCase{
		{"to 224.0.0.5 (OSPF routers)", v4pkt("224.0.0.5"), true},
		{"multicast 239.1.1.1", v4pkt("239.1.1.1"), true},
		{"limited broadcast", v4pkt("255.255.255.255"), true},
		{"unicast 198.51.100.1", v4pkt("198.51.100.1"), false},
		{"class E unicast 240.0.0.1", v4pkt("240.0.0.1"), false},
	}

	// vrf 0 is a packet from a port without an AC; vrf 1 one from a
	// tenant AC, looked up in the tenant's own table.
	run := func(t *testing.T, vrf uint32, prefix string, isIPv4 bool, cases []kernelBoundCase) {
		h := newXDPTestHelper(t)
		if vrf != 0 {
			if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
				t.Fatalf("SetIngressPolicy: %v", err)
			}
			if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1}: vrf}); err != nil {
				t.Fatalf("SetIngressVrf: %v", err)
			}
			h.headendVRFs = []uint32{vrf}
		}
		h.createHeadendEntry(prefix, srcAddr, [16]byte{}, segments, numSegments, isIPv4)
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				pkt := c.pkt(t)
				ret, out := h.run(pkt)
				if ret != XDP_PASS {
					t.Fatalf("expected XDP_PASS, got %d", ret)
				}
				if c.pass {
					if !bytes.Equal(out[:len(pkt)], pkt) {
						t.Fatalf("the packet was modified: the headend encapsulated it")
					}
					return
				}
				if !verifyOuterIPv6Header(t, out, srcAddr, segments[0]) {
					t.Fatalf("the packet was not encapsulated")
				}
			})
		}
	}
	for _, vrf := range []uint32{0, 1} {
		t.Run(fmt.Sprintf("vrf %d IPv6 ::/0", vrf), func(t *testing.T) { run(t, vrf, "::/0", false, v6) })
		t.Run(fmt.Sprintf("vrf %d IPv4 0.0.0.0/0", vrf), func(t *testing.T) { run(t, vrf, "0.0.0.0/0", true, v4) })
	}
}

// TestXDPProgServiceReturnPassesUnicastND: on an IPv6 service-proxy circuit,
// a Neighbor Solicitation or Advertisement to the gateway's global address
// (neighbour reachability confirmation) reaches the kernel like a
// multicast one, instead of entering the proxy chain. An IPv4 circuit keeps
// passing every destination from 224.0.0.0 up.
func TestXDPProgServiceReturnPassesUnicastND(t *testing.T) {
	srcAddr, _ := ParseIPv6("fc00:2::100")
	segments, numSegments, _ := ParseSegments([]string{"fc00:3::3"})
	circuit := func(t *testing.T, mask uint8) *xdpTestHelper {
		t.Helper()
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, &ServiceIngressEntry{
			Behavior:      SvcRetAS,
			InnerTypeMask: mask,
			Encap: HeadendEntry{
				Mode:        modeHEncaps,
				NumSegments: numSegments,
				SrcAddr:     srcAddr,
				Segments:    segments,
			},
		}); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		t.Cleanup(func() { _ = h.mapOps.DeleteServiceIngress(1, 0) })
		return h
	}
	expectPass := func(t *testing.T, h *xdpTestHelper, name string, pkt []byte) {
		t.Helper()
		ret, out := h.runOnIfindex(pkt, 1)
		if ret != XDP_PASS {
			t.Fatalf("%s: expected XDP_PASS, got %d", name, ret)
		}
		if !bytes.Equal(out[:len(pkt)], pkt) {
			t.Fatalf("%s: the frame was modified", name)
		}
	}
	// The circuit's payload enters the chain: the AS return re-encapsulates,
	// then fails closed on the FIB miss of the test namespace.
	expectChain := func(t *testing.T, h *xdpTestHelper, name string, pkt []byte) {
		t.Helper()
		ret, out := h.runOnIfindex(pkt, 1)
		if ret != XDP_DROP {
			t.Fatalf("%s: expected XDP_DROP from the AS return, got %d", name, ret)
		}
		if !verifyOuterIPv6Header(t, out, srcAddr, segments[0]) {
			t.Fatalf("%s: not re-encapsulated by the AS return", name)
		}
	}

	t.Run("IPv6", func(t *testing.T) {
		h := circuit(t, SvcInnerIPv6)
		for _, typ := range []uint8{icmp6NeighSol, icmp6NeighAdv} {
			expectPass(t, h, fmt.Sprintf("ICMPv6 type %d", typ), buildICMPv6To(t, "fc00:99::1", typ))
		}
		expectPass(t, h, "NS behind Destination Options",
			buildICMPv6BehindExt(t, "fc00:99::1", icmp6NeighSol, ip6DstOpts))
		expectChain(t, h, "echo", buildICMPv6To(t, "fc00:99::1", icmp6EchoRequest))
	})
	t.Run("IPv4", func(t *testing.T) {
		h := circuit(t, SvcInnerIPv4)
		v4 := func(dst string) []byte {
			pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.9").To4(), net.ParseIP(dst).To4())
			if err != nil {
				t.Fatal(err)
			}
			return pkt
		}
		for _, dst := range []string{"224.0.0.5", "240.0.0.1", "255.255.255.255"} {
			expectPass(t, h, dst, v4(dst))
		}
		expectChain(t, h, "172.0.2.1", v4("172.0.2.1"))
	})
}
