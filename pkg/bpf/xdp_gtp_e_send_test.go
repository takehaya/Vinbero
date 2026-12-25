package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// gtpESendEnv is a dummy device whose subnets hold the gNBs of the End.M.GTP
// .E tests: gtpEGNB4 and gtpEGNB6 are connected and never resolved
// (NO_NEIGH), gtpELocal4 and gtpELocal6 are the device's own addresses
// (NOT_FWDED). It returns the device's ifindex.
const (
	gtpEGNB4   = "172.31.6.2"
	gtpELocal4 = "172.31.6.1"
	gtpEGNB6   = "fd00:6e::2"
	gtpELocal6 = "fd00:6e::1"
)

func gtpESendEnv(t *testing.T) int {
	t.Helper()
	requireScratchNetns(t)
	enableIPForwarding(t) // else every lookup answers FWD_DISABLED
	dum := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "gtpe-dum0"}}
	must(t, "dummy add", netlink.LinkAdd(dum))
	t.Cleanup(func() { _ = netlink.LinkDel(dum) })
	must(t, "dummy up", netlink.LinkSetUp(dum))
	for _, a := range []string{gtpELocal4 + "/24", gtpELocal6 + "/64"} {
		addr, err := netlink.ParseAddr(a)
		must(t, "parse "+a, err)
		addr.Flags = unix.IFA_F_NODAD
		must(t, "addr add "+a, netlink.AddrAdd(dum, addr))
	}
	return dum.Attrs().Index
}

// gtpEPath is one End.M.GTP.E SID and the packet that reaches it.
type gtpEPath struct {
	name  string
	gtp4  bool
	nosrh bool
}

var gtpEPaths = []gtpEPath{
	{"GTP4.E", true, false},
	{"GTP4.E without an SRH", true, true},
	{"GTP6.E", false, false},
	{"GTP6.E without an SRH", false, true},
}

const gtpETEID = 0x01020304

// install creates the SID for a gNB at gnb and returns the packet's
// destination: GTP4 carries the gNB in its arguments, GTP6 has it in aux.
func (p gtpEPath) install(h *xdpTestHelper, gnb net.IP) net.IP {
	if p.gtp4 {
		h.createSidFunctionGTP4E("fc00:1::/56", [4]byte{10, 0, 0, 1}, 7)
		da := net.ParseIP("fc00:1::").To16()
		copy(da[7:11], gnb.To4())
		da[11] = 9 << 2
		binary.BigEndian.PutUint32(da[12:], gtpETEID)
		return da
	}
	src, _ := ParseIPv6("2001:db8::1")
	var dst [16]byte
	copy(dst[:], gnb.To16())
	h.createSidFunctionGTP6E("fc00:2::/64", 8, src, dst)
	da := net.ParseIP("fc00:2::").To16()
	da[8] = 9 << 2
	binary.BigEndian.PutUint32(da[9:], gtpETEID)
	return da
}

func (p gtpEPath) build(t *testing.T, da net.IP) []byte {
	t.Helper()
	inner4, inner4d := net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4()
	var pkt []byte
	var err error
	if p.nosrh {
		pkt, err = buildEncapsulatedPacketNoSRH(net.ParseIP("fc00::1"), da, inner4, inner4d, innerTypeIPv4)
	} else {
		pkt, err = buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), da, []net.IP{da}, 0, inner4, inner4d)
	}
	must(t, "build", err)
	return pkt
}

// checkFrame checks the GTP-U frame End.M.GTP.E built: the received frame's
// MAC addresses, the outer header's EtherType, destination and TEID.
func (p gtpEPath) checkFrame(t *testing.T, in, out []byte, gnb net.IP) {
	t.Helper()
	if !bytes.Equal(out[:12], in[:12]) {
		t.Errorf("MAC addresses % x, want the received frame's % x", out[:12], in[:12])
	}
	et, ipLen, dst := uint16(0x0800), 20, out[ethHeaderLen+16:ethHeaderLen+20]
	if !p.gtp4 {
		et, ipLen, dst = 0x86DD, 40, out[ethHeaderLen+24:ethHeaderLen+40]
	}
	if got := etherTypeOf(out); got != et {
		t.Fatalf("EtherType %#04x, want %#04x", got, et)
	}
	if !net.IP(dst).Equal(gnb) {
		t.Errorf("outer destination %v, want the gNB %v", net.IP(dst), gnb)
	}
	gtp := ethHeaderLen + ipLen + 8
	if teid := binary.BigEndian.Uint32(out[gtp+4:]); teid != gtpETEID {
		t.Errorf("TEID %#x, want %#x", teid, gtpETEID)
	}
}

// End.M.GTP4.E and End.M.GTP6.E hand a GTP-U packet whose gNB has no
// neighbour entry to tc with the lookup's answer, which sends it with
// bpf_redirect_neigh. XDP_PASS alone left it to the kernel with the bytes
// of the removed IPv6 header as its destination MAC, and the kernel dropped
// a frame not addressed to it, so the gNB was never resolved.
func TestXDPProgEndMGtpEUnresolvedGNBHandsOver(t *testing.T) {
	ifindex := gtpESendEnv(t)
	for _, p := range gtpEPaths {
		t.Run(p.name, func(t *testing.T) {
			gnb, family := net.ParseIP(gtpEGNB6), uint32(unix.AF_INET6)
			if p.gtp4 {
				gnb, family = net.ParseIP(gtpEGNB4).To4(), unix.AF_INET
			}
			h := newXDPTestHelperWithStats(t)
			pkt := p.build(t, p.install(h, gnb))
			in := append([]byte(nil), pkt...)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("got %d, want XDP_PASS with the hand-over", ret)
			}
			meta, frame := splitDecapMeta(t, out, decapKindDecap)
			if meta.ifindex != uint32(ifindex) || meta.family != family || !meta.nexthop.Equal(gnb) {
				t.Errorf("hand-over = %+v, want egress %d, family %d and next hop %v (the gNB)",
					meta, ifindex, family, gnb)
			}
			p.checkFrame(t, in, frame, gnb)
			for name, want := range map[string]uint64{"ENCAP_NO_NEIGH_PASS": 1, "GTP_DROP": 0} {
				if got := delta(name); got != want {
					t.Errorf("%s +%d, want +%d", name, got, want)
				}
			}
		})
	}
}

// A GTP-U packet the lookup does not forward (here: the gNB is an address
// of this node) goes to the kernel with the received frame's addresses, so
// the kernel takes it as addressed to this node, and with no hand-over.
func TestXDPProgEndMGtpENotForwardedKeepsReceivedMACs(t *testing.T) {
	gtpESendEnv(t)
	for _, p := range gtpEPaths {
		t.Run(p.name, func(t *testing.T) {
			gnb := net.ParseIP(gtpELocal6)
			if p.gtp4 {
				gnb = net.ParseIP(gtpELocal4).To4()
			}
			h := newXDPTestHelperWithStats(t)
			pkt := p.build(t, p.install(h, gnb))
			in := append([]byte(nil), pkt...)
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("got %d, want XDP_PASS", ret)
			}
			if len(out) >= decapMetaLen && binary.NativeEndian.Uint32(out[4:8]) == decapMetaMarker {
				t.Fatalf("wrote a hand-over: % x", out[:decapMetaLen])
			}
			p.checkFrame(t, in, out, gnb)
		})
	}
}
