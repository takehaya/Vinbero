package bpf

import (
	"net"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

// Plugin slots no test registers a program in.
const (
	emptyEndpointSlot = 60
	emptyHeadendSlot  = 30
)

// slotEmptyEnv builds, in a new namespace with forwarding on, a port with
// fd00:5e::1/64 and 10.95.0.1/24, and routes the kernel would forward
// through it: 2001:db8:5e::/48 and fd00:5e:5e::/48 via fd00:5e::2, and
// 198.51.100.0/24 via 10.95.0.2. Returns the port's ifindex.
func slotEmptyEnv(t *testing.T) uint32 {
	t.Helper()
	inNewNetns(t)
	for _, f := range []string{"all", "default"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+f+"/forwarding", []byte("1"), 0); err != nil {
			t.Skipf("cannot enable IPv4 forwarding: %v", err)
		}
	}
	port := linkUp(t, "slot-port", "fd00:5e::1/64")
	link, err := netlink.LinkByIndex(port)
	must(t, "find the port", err)
	a4, err := netlink.ParseAddr("10.95.0.1/24")
	must(t, "parse the IPv4 address", err)
	must(t, "add the IPv4 address", netlink.AddrAdd(link, a4))
	for _, r := range []struct{ dst, gw string }{
		{"2001:db8:5e::/48", "fd00:5e::2"},
		{"fd00:5e:5e::/48", "fd00:5e::2"},
		{"198.51.100.0/24", "10.95.0.2"},
	} {
		_, dst, err := net.ParseCIDR(r.dst)
		must(t, "parse "+r.dst, err)
		must(t, "route "+r.dst, netlink.RouteAdd(&netlink.Route{
			LinkIndex: port, Dst: dst, Gw: net.ParseIP(r.gw),
		}))
	}
	return uint32(port)
}

// A SID or headend entry whose slot has no program (a plugin slot before
// its plugin is registered, or one whose plugin failed to load again after a
// restart) does not run. The packet the kernel would forward as it arrived
// is dropped: a headend packet would leave outside its tunnel, a SID packet
// would go back towards the route covering the SID. The kernel keeps what it
// would not forward: an address of its own and a destination it has no
// route for.
func TestXDPProgEmptySlot_DropsWhatTheKernelWouldForward(t *testing.T) {
	port := slotEmptyEnv(t)
	h := newXDPTestHelperWithStats(t)
	var src [16]byte
	copy(src[:], net.ParseIP("fd00:5e::1").To16())
	segs := [10][16]byte{}
	copy(segs[0][:], net.ParseIP("fd00:5e:5e::99").To16())

	h.createHeadendEntryWithMode("2001:db8:5e::/48", src, [16]byte{}, segs, 1, false, emptyHeadendSlot)
	h.createHeadendEntryWithMode("fd00:5e::1/128", src, [16]byte{}, segs, 1, false, emptyHeadendSlot)
	h.createHeadendEntryWithMode("2001:db8:7f::/48", src, [16]byte{}, segs, 1, false, emptyHeadendSlot)
	h.createHeadendEntryWithMode("198.51.100.0/24", src, [16]byte{}, segs, 1, true, emptyHeadendSlot)
	h.createHeadendEntryWithMode("10.95.0.1/32", src, [16]byte{}, segs, 1, true, emptyHeadendSlot)
	for _, sid := range []string{"fd00:5e:5e::7/128", "fd00:5e::1/128", "fd00:7f::7/128"} {
		h.createSidFunction(sid, emptyEndpointSlot)
		t.Cleanup(func() { _ = h.mapOps.DeleteSidFunction(sid, OwnerRPC) })
	}

	ip6 := func(dst string) []byte {
		pkt, err := buildSimpleIPv6Packet(net.ParseIP("2001:db8:1::1"), net.ParseIP(dst))
		must(t, "build "+dst, err)
		return pkt
	}
	ip4 := func(dst string) []byte {
		pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.1.1.1"), net.ParseIP(dst))
		must(t, "build "+dst, err)
		return pkt
	}
	srh := func(dst string) []byte {
		segs := []net.IP{net.ParseIP("fd00:1::9"), net.ParseIP(dst)}
		pkt, err := buildSRv6Packet(net.ParseIP("2001:db8:1::1"), net.ParseIP(dst), segs, 1)
		must(t, "build "+dst, err)
		return pkt
	}
	tunnel := func(dst string) []byte {
		pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("2001:db8:1::1"), net.ParseIP(dst),
			net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), innerTypeIPv4)
		must(t, "build "+dst, err)
		return pkt
	}

	for _, c := range []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"headend v6, routed destination", ip6("2001:db8:5e::1"), XDP_DROP},
		{"headend v6, the node's own address", ip6("fd00:5e::1"), XDP_PASS},
		{"headend v6, no route", ip6("2001:db8:7f::1"), XDP_PASS},
		{"headend v4, routed destination", ip4("198.51.100.1"), XDP_DROP},
		{"headend v4, the node's own address", ip4("10.95.0.1"), XDP_PASS},
		{"SID with an SRH, routed", srh("fd00:5e:5e::7"), XDP_DROP},
		{"SID with an SRH, the kernel's own address", srh("fd00:5e::1"), XDP_PASS},
		{"SID with an SRH, no route", srh("fd00:7f::7"), XDP_PASS},
		{"SID without an SRH, routed", tunnel("fd00:5e:5e::7"), XDP_DROP},
		{"SID without an SRH, the kernel's own address", tunnel("fd00:5e::1"), XDP_PASS},
	} {
		// Not a subtest: the namespace belongs to this goroutine's thread.
		before := readStatPackets(t, h)["SLOT_EMPTY_DROP"]
		ret, _ := h.runOnIfindex(c.pkt, port)
		if ret != c.want {
			t.Errorf("%s: action = %d, want %d", c.name, ret, c.want)
			continue
		}
		want := before
		if c.want == XDP_DROP {
			want++
		}
		if got := readStatPackets(t, h)["SLOT_EMPTY_DROP"]; got != want {
			t.Errorf("%s: SLOT_EMPTY_DROP = %d, want %d", c.name, got, want)
		}
	}
}

// A headend entry of a tenant VRF whose slot has no program leaves the
// packet to the kernel, which routes it in that VRF. The lookup here would
// run on the ingress port, which for a tagged AC is not the VLAN device in
// the VRF, and would read the main table instead: a CE's packet to an
// address of the PE in its VRF would be dropped for the main table's route.
func TestXDPProgEmptySlot_TenantVRFGoesToTheKernel(t *testing.T) {
	port := slotEmptyEnv(t)
	h := newXDPTestHelperWithStats(t)
	const tenant = 7
	must(t, "SetIngressPolicy", h.mapOps.SetIngressPolicy(true, false, 0))
	must(t, "SetIngressVrf", h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: port}: tenant}))
	t.Cleanup(func() {
		_ = h.mapOps.SetIngressVrf(map[IngressACKey]uint32{})
		_ = h.mapOps.SetIngressPolicy(false, false, 0)
	})
	var src [16]byte
	copy(src[:], net.ParseIP("fd00:5e::1").To16())
	segs := [10][16]byte{}
	copy(segs[0][:], net.ParseIP("fd00:5e:5e::99").To16())
	entry := &HeadendEntry{Mode: emptyHeadendSlot, NumSegments: 1, SrcAddr: src, Segments: segs}
	must(t, "create the tenant's entry", h.mapOps.CreateHeadendV4In(tenant, "198.51.100.0/24", entry, OwnerRPC))
	t.Cleanup(func() { _ = h.mapOps.DeleteHeadendV4In(tenant, "198.51.100.0/24", OwnerRPC) })

	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.1.1.1"), net.ParseIP("198.51.100.1"))
	must(t, "build the packet", err)
	before := readStatPackets(t, h)["SLOT_EMPTY_DROP"]
	if ret, _ := h.runOnIfindex(pkt, port); ret != XDP_PASS {
		t.Errorf("action = %d, want XDP_PASS (the main table routes the destination)", ret)
	}
	if got := readStatPackets(t, h)["SLOT_EMPTY_DROP"]; got != before {
		t.Errorf("SLOT_EMPTY_DROP = %d, want %d", got, before)
	}
}
