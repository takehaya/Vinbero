package bpf

import (
	"bytes"
	"net"
	"testing"
)

// A USD SID decapsulates a tunnelled payload (IPv4 or IPv6) at its last
// segment and leaves every other upper-layer header to the kernel, as a SID
// without USD does (RFC 8986 Sec.4.16.3). An ICMPv6 echo request to the SID,
// behind an SRH with Segments Left 0, must reach the kernel unchanged so that
// the node answers the ping: End, End.T and End.X, and uN and uA, which
// fall through to them at the end of their container.
func TestXDPProgUSDHandsNonTunnelPayloadToKernel(t *testing.T) {
	src := net.ParseIP("fd00:1:1::1")
	var nh [16]byte
	copy(nh[:], net.ParseIP("fe80::1").To16())

	cases := []struct {
		name   string
		sid    string
		create func(h *xdpTestHelper)
	}{
		{"End", "fd00:1:100::e", func(h *xdpTestHelper) {
			h.createSidFunctionWithFlavor("fd00:1:100::e/128", actionEnd, flavorUSD)
		}},
		{"End.T", "fd00:1:100::7", func(h *xdpTestHelper) {
			h.createSidFunctionWithFlavor("fd00:1:100::7/128", actionEndT, flavorUSD)
		}},
		{"End.X", "fd00:1:100::e1", func(h *xdpTestHelper) {
			entry := &SidFunctionEntry{Action: actionEndX, Flavor: flavorUSD}
			if err := h.mapOps.CreateSidFunction("fd00:1:100::e1/128", entry, NewSidAuxNexthop(nh), OwnerRPC); err != nil {
				h.t.Fatalf("CreateSidFunction: %v", err)
			}
		}},
		{"uN", "fd00:aaaa:dddd::", func(h *xdpTestHelper) {
			h.createSidFunctionUsid("fd00:aaaa:dddd::/48", actionEndUn, flavorUSD, [16]byte{}, usidBlockLenBytes)
		}},
		{"uA", "fd00:aaaa:ffff:cccc::", func(h *xdpTestHelper) {
			h.createSidFunctionUsid("fd00:aaaa:ffff:cccc::/64", actionEndUa, flavorUSD, nh, usidBlockLenBytes)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			tc.create(h)
			sid := net.ParseIP(tc.sid)
			pkt, err := buildSRv6Packet(src, sid, []net.IP{sid}, 0)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("expected XDP_PASS for an ICMPv6 payload at SL=0, got %d", ret)
			}
			if !bytes.Equal(out[:len(pkt)], pkt) {
				t.Fatalf("the packet was modified: DA %v", outPktDA(t, out))
			}
		})
	}
}
