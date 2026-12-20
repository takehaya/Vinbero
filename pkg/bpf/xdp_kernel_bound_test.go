package bpf

import (
	"bytes"
	"net"
	"testing"
)

// ICMPv6 message types the tests below send.
const (
	icmp6EchoRequest = 128
	icmp6RouterSol   = 133
	icmp6NeighSol    = 135
	icmp6NeighAdv    = 136
	icmp6Redirect    = 137
)

// buildICMPv6To is buildPlainIPv6To with the ICMPv6 type set to typ. The
// checksum is left as it was: the data plane does not read it.
func buildICMPv6To(t *testing.T, dst string, typ uint8) []byte {
	t.Helper()
	pkt := buildPlainIPv6To(t, dst)
	pkt[ethHeaderLen+ipv6HeaderLen] = typ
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
// (::/0, 0.0.0.0/0) must not encapsulate a packet that never leaves its
// link: Neighbor Discovery (to any destination, including a unicast global
// one), multicast and link-local destinations, and the IPv4 limited
// broadcast. Ordinary unicast to the same entry is still encapsulated.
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
		{"OSPF hello to 224.0.0.5", v4pkt("224.0.0.5"), true},
		{"multicast 239.1.1.1", v4pkt("239.1.1.1"), true},
		{"limited broadcast", v4pkt("255.255.255.255"), true},
		{"unicast 198.51.100.1", v4pkt("198.51.100.1"), false},
		{"class E unicast 240.0.0.1", v4pkt("240.0.0.1"), false},
	}

	run := func(t *testing.T, prefix string, isIPv4 bool, cases []kernelBoundCase) {
		h := newXDPTestHelper(t)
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
	t.Run("IPv6 ::/0", func(t *testing.T) { run(t, "::/0", false, v6) })
	t.Run("IPv4 0.0.0.0/0", func(t *testing.T) { run(t, "0.0.0.0/0", true, v4) })
}

// TestXDPProgServiceReturnPassesUnicastND: on an IPv6 service-proxy circuit,
// a Neighbor Solicitation or Advertisement to the gateway's global address
// (neighbour reachability confirmation) reaches the kernel like a
// multicast one, instead of entering the proxy chain.
func TestXDPProgServiceReturnPassesUnicastND(t *testing.T) {
	srcAddr, _ := ParseIPv6("fc00:2::100")
	segments, numSegments, _ := ParseSegments([]string{"fc00:3::3"})
	h := newXDPTestHelper(t)
	if _, err := h.mapOps.CreateServiceIngress(1, 0, &ServiceIngressEntry{
		Behavior:      SvcRetAS,
		InnerTypeMask: SvcInnerIPv6,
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
	for _, typ := range []uint8{icmp6NeighSol, icmp6NeighAdv} {
		pkt := buildICMPv6To(t, "fc00:99::1", typ)
		ret, out := h.runOnIfindex(pkt, 1)
		if ret != XDP_PASS {
			t.Fatalf("ICMPv6 type %d: expected XDP_PASS, got %d", typ, ret)
		}
		if !bytes.Equal(out[:len(pkt)], pkt) {
			t.Fatalf("ICMPv6 type %d: the frame was modified", typ)
		}
	}
	// An echo to the same address is the circuit's payload and enters the
	// chain (the AS return re-encapsulates, then fails closed on the FIB
	// miss of the test namespace).
	pkt := buildICMPv6To(t, "fc00:99::1", icmp6EchoRequest)
	if ret, _ := h.runOnIfindex(pkt, 1); ret != XDP_DROP {
		t.Fatalf("echo: expected XDP_DROP from the AS return, got %d", ret)
	}
}
