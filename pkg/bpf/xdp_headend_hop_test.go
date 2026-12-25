package bpf

import (
	"net"
	"testing"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A headend's built-in L3 encapsulation routes the packet it encapsulates,
// so the packet spends one hop of its lifetime there, as in an IP router's
// forwarding (src/headend/tailcall_headend.c,
// headend_spend_hop_v4/v6). The outer header's routes are vrfSelectEnv's main
// table: the SID resolves through vsel-m, and fd00:5e:f::99 is on its link
// without a neighbour entry.

const (
	hopHeadendDst4 = "203.0.113.0/24" // buildPlainIPv4's destination
	hopHeadendDst6 = "2001:db8:77::/64"
	hopHeadendTo6  = "2001:db8:77::2"
	hopNoNeighSID  = "fd00:5e:f::99"
)

func hopHeadendSegments(sid net.IP) [10][16]byte {
	var segs [10][16]byte
	copy(segs[0][:], sid.To16())
	return segs
}

type hopHeadendRow struct {
	name   string
	mode   vinberov1.Srv6HeadendBehavior
	inner4 bool
	insert bool // the packet itself is forwarded: no inner header
}

func hopHeadendRows() []hopHeadendRow {
	return []hopHeadendRow{
		{"H.Encaps IPv4", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS, true, false},
		{"H.Encaps.Red IPv4", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED, true, false},
		{"H.Encaps IPv6", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS, false, false},
		{"H.Encaps.Red IPv6", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED, false, false},
		{"H.Insert", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT, false, true},
		{"H.Insert.Red", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED, false, true},
	}
}

func (r hopHeadendRow) install(h *xdpTestHelper, sid net.IP) {
	var src [16]byte
	copy(src[:], net.ParseIP("fd00:1:1::1").To16())
	prefix := hopHeadendDst6
	if r.inner4 {
		prefix = hopHeadendDst4
	}
	h.createHeadendEntryWithMode(prefix, src, [16]byte{}, hopHeadendSegments(sid), 1, r.inner4, r.mode)
}

func (r hopHeadendRow) packet(t *testing.T) []byte {
	if r.inner4 {
		return buildPlainIPv4(t)
	}
	return buildPlainIPv6To(t, hopHeadendTo6)
}

// forwardedOffset is where the forwarded packet's IP header is in out: the
// inner header of an encapsulation, the packet itself for an insertion.
func (r hopHeadendRow) forwardedOffset(t *testing.T, out []byte) int {
	if r.insert {
		return ethHeaderLen
	}
	return innerOffset(t, out)
}

func checkLifetimeAt(t *testing.T, pkt []byte, off int, inner4 bool, want uint8) {
	t.Helper()
	if got := ipLifetime(pkt, off); got != want {
		t.Errorf("lifetime of the forwarded packet = %d, want %d", got, want)
	}
	if inner4 && ipv4HeaderSum(pkt[off:off+ipv4HeaderLen]) != 0xffff {
		t.Errorf("IPv4 header checksum does not verify after the TTL change")
	}
}

// Encapsulated (or inserted) and redirected: one hop spent.
func TestXDPProgHeadendSpendsAHop(t *testing.T) {
	e := newVrfSelectEnv(t)
	for i, r := range hopHeadendRows() {
		t.Run(r.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			r.install(h, vrfSelSID(300+i))
			ret, out := h.run(r.packet(t))
			if got := e.table(ret, out); got != "main" {
				t.Fatalf("ret %d, next hop from %s, want XDP_REDIRECT to the main next hop", ret, got)
			}
			checkLifetimeAt(t, out, r.forwardedOffset(t, out), r.inner4, 63)
		})
	}
}

// The built-in programs spend the hop themselves, so a built-in registered in
// a plugin slot (or reached by a plugin's tail call, the same jump) spends it
// too.
func TestXDPProgHeadendSpendsAHopInAPluginSlot(t *testing.T) {
	e := newVrfSelectEnv(t)
	for i, r := range hopHeadendRows() {
		t.Run(r.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			progs, prog := h.objs.HeadendV6Progs, map[vinberov1.Srv6HeadendBehavior]*ebpf.Program{
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS:     h.objs.TailcallHeadendV6H_encaps,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED: h.objs.TailcallHeadendV6H_encapsRed,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT:     h.objs.TailcallHeadendV6H_insert,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED: h.objs.TailcallHeadendV6H_insertRed,
			}[r.mode]
			if r.inner4 {
				progs, prog = h.objs.HeadendV4Progs, map[vinberov1.Srv6HeadendBehavior]*ebpf.Program{
					vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS:     h.objs.TailcallHeadendV4H_encaps,
					vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED: h.objs.TailcallHeadendV4H_encapsRed,
				}[r.mode]
			}
			must(t, "register the built-in in the plugin slot", progs.Put(slotHeadendPlugin, prog))
			t.Cleanup(func() { _ = progs.Delete(slotHeadendPlugin) })
			r.mode = vinberov1.Srv6HeadendBehavior(slotHeadendPlugin)
			r.install(h, vrfSelSID(320+i))
			ret, out := h.run(r.packet(t))
			if got := e.table(ret, out); got != "main" {
				t.Fatalf("ret %d, next hop from %s, want XDP_REDIRECT to the main next hop", ret, got)
			}
			checkLifetimeAt(t, out, r.forwardedOffset(t, out), r.inner4, 63)
		})
	}
}

// A packet that would expire is not encapsulated. When the kernel's table
// for the ingress has a route with a next hop for its destination, or the
// destination is local, it goes to the kernel unchanged, and the kernel
// answers with the Time Exceeded or delivers it; when the route is an error
// route (the kernel would answer with an unreachable, ending a traceroute
// there), it is dropped and counted.
func TestXDPProgHeadendExpiringPacket(t *testing.T) {
	newVrfSelectEnv(t)
	port, err := netlink.LinkByName("vsel-m-p")
	must(t, "vsel-m-p", err)
	for _, kernel := range []string{"an unreachable route", "a route", "a local address"} {
		var undo []func()
		switch kernel {
		case "an unreachable route":
			for _, d := range []string{hopHeadendDst4, hopHeadendDst6} {
				_, dst, _ := net.ParseCIDR(d)
				route := &netlink.Route{Dst: dst, Type: unix.RTN_UNREACHABLE}
				must(t, "unreachable "+d, netlink.RouteAdd(route))
				undo = append(undo, func() { _ = netlink.RouteDel(route) })
			}
		case "a route":
			for _, r := range []struct{ dst, gw string }{
				{hopHeadendDst4, "10.250.15.2"}, {hopHeadendDst6, "fd00:5e:f::2"},
			} {
				_, dst, _ := net.ParseCIDR(r.dst)
				route := &netlink.Route{LinkIndex: port.Attrs().Index, Dst: dst, Gw: net.ParseIP(r.gw)}
				must(t, "route "+r.dst, netlink.RouteAdd(route))
				undo = append(undo, func() { _ = netlink.RouteDel(route) })
			}
		case "a local address":
			for _, a := range []string{"203.0.113.2/32", hopHeadendTo6 + "/128"} {
				addr, err := netlink.ParseAddr(a)
				must(t, a, err)
				addr.Flags = unix.IFA_F_NODAD
				must(t, "address "+a, netlink.AddrAdd(port, addr))
				undo = append(undo, func() { _ = netlink.AddrDel(port, addr) })
			}
		}
		for i, r := range hopHeadendRows() {
			t.Run(r.name+" to "+kernel, func(t *testing.T) {
				h := newXDPTestHelperWithStats(t)
				r.install(h, vrfSelSID(310+i))
				pkt := r.packet(t)
				setIPLifetime(pkt, ethHeaderLen, 1)
				want := append([]byte(nil), pkt...)
				delta := statDelta(t, h)
				ret, out := h.run(pkt)
				wantRet, wantDrops := uint32(XDP_PASS), uint64(0)
				if kernel == "an unreachable route" {
					wantRet, wantDrops = XDP_DROP, 1
				}
				if ret != wantRet {
					t.Fatalf("ret %d, want %d", ret, wantRet)
				}
				if got := delta("HOP_LIMIT_DROP"); got != wantDrops {
					t.Errorf("HOP_LIMIT_DROP +%d, want +%d", got, wantDrops)
				}
				if got := out[:len(want)]; string(got) != string(want) {
					t.Errorf("the packet changed:\n got % x\nwant % x", got, want)
				}
			})
		}
		for _, f := range undo {
			f()
		}
	}
}

// On a tenant AC enslaved to a VRF device the check looks the VRF's table up,
// as the kernel would: a VRF route hands the packet to the kernel, and the
// VRF's unreachable default (which vinberod installs) drops it, whatever the
// main table holds.
func TestXDPProgHeadendExpiringPacketInAVRF(t *testing.T) {
	newVrfSelectEnv(t)
	port, err := netlink.LinkByName("vsel-a-p")
	must(t, "vsel-a-p", err)
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		route := &netlink.Route{Family: fam, Table: 111, Type: unix.RTN_UNREACHABLE, Priority: 4278198272}
		if fam == netlink.FAMILY_V4 {
			route.Dst = &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
		} else {
			route.Dst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		}
		must(t, "unreachable default", netlink.RouteAdd(route))
		t.Cleanup(func() { _ = netlink.RouteDel(route) })
	}
	const tenantVRF = 7
	for i, c := range []struct {
		name   string
		inner4 bool
		dst    string // vrfSelDst* is routed in VRF A; the others are not
		want   uint32
	}{
		{"IPv4 with a VRF route", true, vrfSelDst4, XDP_PASS},
		{"IPv4 to the unreachable default", true, "203.0.113.2", XDP_DROP},
		{"IPv6 with a VRF route", false, vrfSelDst6, XDP_PASS},
		{"IPv6 to the unreachable default", false, hopHeadendTo6, XDP_DROP},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			must(t, "ingress policy", h.mapOps.SetIngressPolicy(true, false, 0))
			must(t, "tenant AC", h.mapOps.SetIngressVrf(map[IngressACKey]uint32{
				{Ifindex: uint32(port.Attrs().Index), VlanId: 0}: tenantVRF,
			}))
			h.headendVRFs = []uint32{tenantVRF}
			var src [16]byte
			copy(src[:], net.ParseIP("fd00:1:1::1").To16())
			prefix := c.dst + "/128"
			var pkt []byte
			if c.inner4 {
				prefix = c.dst + "/32"
				pkt, err = buildSimpleIPv4Packet(net.ParseIP("192.0.2.1"), net.ParseIP(c.dst))
				must(t, "build", err)
			} else {
				pkt = buildPlainIPv6To(t, c.dst)
			}
			h.createHeadendEntryWithMode(prefix, src, [16]byte{}, hopHeadendSegments(vrfSelSID(340+i)), 1, c.inner4,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
			setIPLifetime(pkt, ethHeaderLen, 1)
			want := append([]byte(nil), pkt...)
			delta := statDelta(t, h)
			ret, out := h.runOnIfindex(pkt, uint32(port.Attrs().Index))
			if ret != c.want {
				t.Fatalf("ret %d, want %d", ret, c.want)
			}
			wantDrops := uint64(0)
			if c.want == XDP_DROP {
				wantDrops = 1
			}
			if got := delta("HOP_LIMIT_DROP"); got != wantDrops {
				t.Errorf("HOP_LIMIT_DROP +%d, want +%d", got, wantDrops)
			}
			if got := out[:len(want)]; string(got) != string(want) {
				t.Errorf("the packet changed:\n got % x\nwant % x", got, want)
			}
		})
	}
}

// An outer next hop with no neighbour entry: the encapsulated packet goes to
// the kernel, which forwards the outer header, so the inner packet's hop
// stands; an inserted packet is the one the kernel forwards, so its hop is
// given back for the kernel's own decrement.
func TestXDPProgHeadendUnresolvedOuterNextHop(t *testing.T) {
	newVrfSelectEnv(t)
	for _, r := range hopHeadendRows() {
		t.Run(r.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			r.install(h, net.ParseIP(hopNoNeighSID))
			ret, out := h.run(r.packet(t))
			if ret != XDP_PASS {
				t.Fatalf("ret %d, want XDP_PASS", ret)
			}
			want := uint8(63)
			if r.insert {
				want = 64
			}
			checkLifetimeAt(t, out, r.forwardedOffset(t, out), r.inner4, want)
		})
	}
}

// A VLAN-tagged packet that would expire goes to the kernel unchanged even
// with no route on the port: the kernel receives it on the port's VLAN
// device, whose table the lookup on the port cannot name. It is counted
// under HOP_LIMIT_KERNEL, as the kernel drops it without a trace when the
// AC has no VLAN device.
func TestXDPProgHeadendExpiringTaggedPacket(t *testing.T) {
	newVrfSelectEnv(t)
	for i, r := range hopHeadendRows() {
		t.Run(r.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			r.install(h, vrfSelSID(330+i))
			pkt := withVlanTag(r.packet(t), 100)
			setIPLifetime(pkt, ethHeaderLen+4, 1)
			want := append([]byte(nil), pkt...)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("ret %d, want XDP_PASS", ret)
			}
			if got := delta("HOP_LIMIT_DROP"); got != 0 {
				t.Errorf("HOP_LIMIT_DROP +%d, want +0", got)
			}
			if got := delta("HOP_LIMIT_KERNEL"); got != 1 {
				t.Errorf("HOP_LIMIT_KERNEL +%d, want +1", got)
			}
			if got := out[:len(want)]; string(got) != string(want) {
				t.Errorf("the packet changed:\n got % x\nwant % x", got, want)
			}
		})
	}
}
