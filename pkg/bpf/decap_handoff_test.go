package bpf

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The hand-over of a packet to tc (src/core/decap_meta.h).
const (
	decapMetaLen    = 32
	decapMetaMarker = 0x564E4448 // "VNDH"
	// DECAP_META_KIND_*, the byte at offset 28: which lookup wrote it.
	decapKindDecap = 1
	decapKindAdj   = 2
)

// decapHandOver is struct decap_meta: the egress device and next hop the
// lookup chose.
type decapHandOver struct {
	ifindex uint32
	family  uint32
	nexthop net.IP
}

// splitDecapMeta reads the hand-over of kind (decapKind*) BPF_PROG_TEST_RUN
// returns in front of the frame (the run's output starts at data_meta) and
// returns it with the frame.
func splitDecapMeta(t *testing.T, out []byte, kind byte) (decapHandOver, []byte) {
	t.Helper()
	if len(out) < decapMetaLen || binary.NativeEndian.Uint32(out[4:8]) != decapMetaMarker {
		t.Fatalf("no hand-over metadata in front of the frame: % x", out[:min(len(out), decapMetaLen)])
	}
	if out[28] != kind {
		t.Fatalf("hand-over kind %d, want %d: % x", out[28], kind, out[:decapMetaLen])
	}
	h := decapHandOver{
		ifindex: binary.NativeEndian.Uint32(out[0:4]),
		family:  binary.NativeEndian.Uint32(out[8:12]),
	}
	if h.family == unix.AF_INET6 {
		h.nexthop = net.IP(append([]byte(nil), out[12:28]...))
	} else {
		h.nexthop = net.IP(append([]byte(nil), out[12:16]...))
	}
	return h, out[decapMetaLen:]
}

// A service proxy in FIB mode sends the payload towards its service only:
// an unresolved service-facing next hop goes to the kernel to resolve, and
// every other miss drops, even where the kernel would deliver the packet
// locally (core/decap_fib.h, the *_neigh_only variants). The test run's
// ingress is lo, so the lookup runs on the ingress port.
func TestXDPProgEndASForwardFIBMode(t *testing.T) {
	enableIPForwarding(t) // else every lookup answers FWD_DISABLED
	dum := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "asfib-dum0"}}
	if err := netlink.LinkAdd(dum); err != nil {
		t.Fatalf("dummy add: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(dum) })
	if err := netlink.LinkSetUp(dum); err != nil {
		t.Fatalf("dummy up: %v", err)
	}
	addr, _ := netlink.ParseAddr("172.31.3.1/24") // 172.31.3.2: connected, never resolved
	if err := netlink.AddrAdd(dum, addr); err != nil {
		t.Fatalf("addr add: %v", err)
	}
	_, unreach, _ := net.ParseCIDR("172.31.4.0/24")
	if err := netlink.RouteAdd(&netlink.Route{Dst: unreach, Type: unix.RTN_UNREACHABLE}); err != nil {
		t.Fatalf("unreachable route: %v", err)
	}
	t.Cleanup(func() { _ = netlink.RouteDel(&netlink.Route{Dst: unreach, Type: unix.RTN_UNREACHABLE}) })

	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionEndAS("fc00:aaaa::1/128", &SidAuxService{
		IfaceOut: uint32(dum.Attrs().Index), IfaceIn: 999, InnerType: SvcInnerIPv4,
	})
	stat := func(name string) uint64 {
		t.Helper()
		all, err := h.mapOps.ReadStats()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range all {
			if s.Name == name {
				return s.Packets
			}
		}
		t.Fatalf("no counter %s", name)
		return 0
	}
	for _, tc := range []struct {
		name, dst string
		want      uint32
		counter   string
	}{
		{"unresolved service next hop goes to the kernel", "172.31.3.2", XDP_PASS, "DECAP_KERNEL"},
		{"a local destination drops", "127.0.0.1", XDP_DROP, "DECAP_NOT_HANDED"},
		{"an unreachable route drops", "172.31.4.1", XDP_DROP, "DECAP_FIB_DROP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:aaaa::1")}
			pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:aaaa::1"),
				segments, 1, net.ParseIP("10.0.0.1"), net.ParseIP(tc.dst))
			if err != nil {
				t.Fatal(err)
			}
			before := stat(tc.counter)
			ret, out := h.run(pkt)
			if ret != tc.want {
				t.Fatalf("got %d, want %d", ret, tc.want)
			}
			if d := stat(tc.counter) - before; d != 1 {
				t.Errorf("%s +%d, want +1", tc.counter, d)
			}
			if ret == XDP_PASS && !verifyDecapsulated(t, out, net.ParseIP("10.0.0.1"), net.ParseIP(tc.dst), true) {
				t.Error("passed without a decapsulated frame at data (metadata in front?)")
			}
		})
	}
}
