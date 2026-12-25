package bpf

import (
	"errors"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The data plane's IPv6 FIB lookups for a packet it forwards pass the
// packet's flow label as flowinfo, which the kernel feeds into the multipath
// hash of a route with several next hops, as it does for a packet it forwards
// itself (src/core/ip_hop.h, ipv6_flow_label). Without it, every flow of one
// source and destination pair takes the same next hop.

const (
	flowECMPDst  = "2001:db8:f1::/48"    // transit, decap and encap destinations
	flowECMPUsid = "fd00:aaaa:cccc::/48" // the uN shift's next locator
)

// flowECMPEnv adds two ports, each with a resolved gateway at its own MAC,
// and multipath routes over both; it returns the two MACs.
func flowECMPEnv(t *testing.T) map[string]string {
	t.Helper()
	enableIPForwarding(t)
	macs := map[string]string{}
	var hops []*netlink.NexthopInfo
	for i, name := range []string{"flow-a", "flow-b"} {
		mac := net.HardwareAddr{0x02, 0xf1, 0, 0, 0, byte(0xa + i)}
		portMAC := net.HardwareAddr{0x02, 0xf1, 0, 0, 1, byte(0xa + i)}
		must(t, "add "+name, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: portMAC}}))
		port, err := netlink.LinkByName(name)
		must(t, name, err)
		t.Cleanup(func() { _ = netlink.LinkDel(port) })
		must(t, name+" up", netlink.LinkSetUp(port))
		local := net.ParseIP("fd00:f1::1")
		local[5] = byte(0xa + i)
		must(t, name+" addr", netlink.AddrAdd(port, &netlink.Addr{
			IPNet: &net.IPNet{IP: local, Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_NODAD,
		}))
		gw := net.ParseIP("fd00:f1::2")
		gw[5] = byte(0xa + i)
		must(t, name+" neigh", netlink.NeighAdd(&netlink.Neigh{
			LinkIndex: port.Attrs().Index, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
			IP: gw, HardwareAddr: mac,
		}))
		hops = append(hops, &netlink.NexthopInfo{LinkIndex: port.Attrs().Index, Gw: gw})
		macs[mac.String()] = name
	}
	for _, d := range []string{flowECMPDst, flowECMPUsid} {
		_, dst, _ := net.ParseCIDR(d)
		route := &netlink.Route{Dst: dst, MultiPath: hops}
		if err := netlink.RouteAdd(route); err != nil {
			if errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("kernel lacks IPv6 multipath routes: %v", err)
			}
			t.Fatalf("multipath route %s: %v", d, err)
		}
		t.Cleanup(func() { _ = netlink.RouteDel(route) })
	}
	return macs
}

// setFlowLabel writes a 20-bit flow label into the IPv6 header at off.
func setFlowLabel(pkt []byte, off int, label uint32) {
	pkt[off+1] = pkt[off+1]&0xf0 | byte(label>>16)&0x0f
	pkt[off+2] = byte(label >> 8)
	pkt[off+3] = byte(label)
}

// spread sends n packets that differ only in what the flow label carries and
// returns how many of the two next hops they were redirected to.
func spread(t *testing.T, h *xdpTestHelper, macs map[string]string, n int, build func(i int) []byte) int {
	t.Helper()
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		ret, out := h.run(build(i))
		if ret != XDP_REDIRECT {
			t.Fatalf("packet %d: ret %d, want XDP_REDIRECT", i, ret)
		}
		name, ok := macs[net.HardwareAddr(out[0:6]).String()]
		if !ok {
			t.Fatalf("packet %d: redirected to an unknown next hop %v", i, net.HardwareAddr(out[0:6]))
		}
		seen[name] = true
	}
	return len(seen)
}

// 32 flows over two equal next hops all land on one of them with a chance
// of 2^-31 when the hash takes the flow label in.
const flowCount = 32

func TestXDPProgForwardingLookupsHashTheFlowLabel(t *testing.T) {
	macs := flowECMPEnv(t)
	src := net.ParseIP("fd00:1:1::1")
	transitDA := net.ParseIP("2001:db8:f1::1")

	t.Run("End", func(t *testing.T) {
		h := newXDPTestHelper(t)
		sid := net.ParseIP("fd00:1:100::2")
		h.createSidFunction(sid.String()+"/128", actionEnd)
		got := spread(t, h, macs, flowCount, func(i int) []byte {
			pkt, err := buildSRv6Packet(src, sid, []net.IP{transitDA, sid}, 1)
			must(t, "build", err)
			setFlowLabel(pkt, ethHeaderLen, uint32(0x10000+i*0x1357))
			return pkt
		})
		if got != 2 {
			t.Errorf("%d flows took %d of the 2 next hops, want both", flowCount, got)
		}
	})

	t.Run("uN", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionUsid("fd00:aaaa:bbbb::/48", actionEndUn, 0, [16]byte{}, usidBlockLenBytes)
		got := spread(t, h, macs, flowCount, func(i int) []byte {
			pkt, err := buildUsidIPv6Packet(src, net.ParseIP("fd00:aaaa:bbbb:cccc::"), 64)
			must(t, "build", err)
			setFlowLabel(pkt, ethHeaderLen, uint32(0x10000+i*0x1357))
			return pkt
		})
		if got != 2 {
			t.Errorf("%d flows took %d of the 2 next hops, want both", flowCount, got)
		}
	})

	t.Run("End.DT6 inner packet", func(t *testing.T) {
		h := newXDPTestHelper(t)
		sid := net.ParseIP("fd00:1:100::d6")
		h.createSidFunction(sid.String()+"/128", actionEndDT6)
		got := spread(t, h, macs, flowCount, func(i int) []byte {
			pkt, err := buildEncapsulatedPacket(src, sid, []net.IP{sid}, 0,
				net.ParseIP("2001:db8:41::1"), transitDA, innerTypeIPv6)
			must(t, "build", err)
			setFlowLabel(pkt, innerOffset(t, pkt), uint32(0x10000+i*0x1357))
			return pkt
		})
		if got != 2 {
			t.Errorf("%d flows took %d of the 2 next hops, want both", flowCount, got)
		}
	})

	// The headend labels the outer header with the inner flow's hash; its
	// outer lookup has to pass that label on.
	t.Run("H.Encaps outer header", func(t *testing.T) {
		h := newXDPTestHelper(t)
		var srcAddr [16]byte
		copy(srcAddr[:], src.To16())
		h.createHeadendEntry(hopHeadendDst6, srcAddr, [16]byte{}, hopHeadendSegments(transitDA), 1, false)
		got := spread(t, h, macs, flowCount, func(i int) []byte {
			pkt := buildPlainIPv6To(t, hopHeadendTo6)
			pkt[ethHeaderLen+8+15] = byte(i + 1) // the inner source, a different flow each
			return pkt
		})
		if got != 2 {
			t.Errorf("%d flows took %d of the 2 next hops, want both", flowCount, got)
		}
	})
}
