package bpf

import (
	"net"
	"testing"
)

// tagFrame inserts an 802.1Q tag with vid after the MAC addresses of an
// untagged frame.
func tagFrame(pkt []byte, vid uint16) []byte {
	out := make([]byte, 0, len(pkt)+4)
	out = append(out, pkt[:12]...)
	out = append(out, 0x81, 0x00, byte(vid>>8), byte(vid))
	return append(out, pkt[12:]...)
}

// A decapsulating SID on a VLAN-tagged underlay strips the tag with the
// outer headers; the Ethernet header it puts back must carry the inner
// packet's EtherType, not the tag's.
func TestXDPProgDecapOnTaggedUnderlaySetsEtherType(t *testing.T) {
	src := net.ParseIP("fd00:1::1")
	in6s, in6d := net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
	in4s, in4d := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")
	for _, c := range []struct {
		name    string
		install func(h *xdpTestHelper, sid string)
		inner   innerPacketType
		noSRH   bool
	}{
		{"End.DT6", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT6, 0) }, innerTypeIPv6, false},
		{"End.DT46 inner IPv6", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT46, 0) }, innerTypeIPv6, false},
		{"End.DX6", func(h *xdpTestHelper, sid string) { h.createSidFunction(sid+"/128", actionEndDX6) }, innerTypeIPv6, false},
		{"End USD inner IPv6", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithFlavor(sid+"/128", actionEnd, flavorUSD) }, innerTypeIPv6, false},
		{"End.DT6 without an SRH", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT6, 0) }, innerTypeIPv6, true},
		{"End.DT4", func(h *xdpTestHelper, sid string) { h.createSidFunctionWithVRF(sid+"/128", actionEndDT4, 0) }, innerTypeIPv4, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			sid := "fc00:d::1"
			c.install(h, sid)
			s, d := in6s, in6d
			if c.inner == innerTypeIPv4 {
				s, d = in4s, in4d
			}
			var pkt []byte
			var err error
			if c.noSRH {
				pkt, err = buildEncapsulatedPacketNoSRH(src, net.ParseIP(sid), s, d, c.inner)
			} else {
				pkt, err = buildEncapsulatedPacket(src, net.ParseIP(sid), []net.IP{net.ParseIP(sid)}, 0, s, d, c.inner)
			}
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(tagFrame(pkt, 100))
			if ret == XDP_DROP || ret == XDP_ABORTED {
				t.Fatalf("expected the decapsulated packet to be forwarded or passed, got %d", ret)
			}
			verifyDecapsulated(t, out, s, d, c.inner == innerTypeIPv4)
		})
	}
}
