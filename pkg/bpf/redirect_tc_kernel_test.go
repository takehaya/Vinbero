package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Live redirects to devices that take no redirect from native XDP
// (src/core/xdp_redirect.h, redirect_tc_dev_map): a sender namespace sends
// single SRv6 frames to the node's port, which runs vinbero_main in native
// or generic XDP and vinbero_tc_ingress on TCX. End.DX2 sends the inner frame
// to a bridge or to a VLAN device, End.DT4 routes the inner packet out of the
// VLAN device. A capture namespace holds the far ends of the bridge port and
// of the VLAN device's lower veth. Native XDP cannot send to either device
// (no ndo_xdp_xmit); the frames are handed to tc, which sends them.

const (
	rhSIDBridge = "fc00:d2::b"
	rhSIDVlan   = "fc00:d2::a"
	rhSIDDT4    = "fc00:d2::4"
	rhVlan      = 100
	rhDst4      = "10.200.0.2"
)

var (
	rhMACi    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x01} // node port
	rhMACs    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x02} // sender
	rhMACv    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x03} // node VLAN lower veth
	rhMACvp   = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x04} // its far end, the IPv4 next hop
	rhMACb    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x05} // node bridge port
	rhMACbp   = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x06} // its far end
	rhMACinnS = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x07} // inner frame source
)

type redirectTCLive struct {
	e        *decapLive
	sndFd    int
	sndIfidx int
	brFd     int
	vlanFd   int
}

func newRedirectTCLive(t *testing.T, xdpMode link.XDPAttachFlags) *redirectTCLive {
	t.Helper()
	e := newLiveNode(t)
	l := &redirectTCLive{e: e}
	snd, sndH := e.makeNS()
	capNS, capH := e.makeNS()
	port := e.vethTo("rh-i", rhMACi, "rh-s", rhMACs, snd)
	bport := e.vethTo("rh-b", rhMACb, "rh-bp", rhMACbp, capNS)
	lower := e.vethTo("rh-v", rhMACv, "rh-vp", rhMACvp, capNS)
	for _, p := range []struct {
		h    *netlink.Handle
		name string
	}{{sndH, "rh-s"}, {capH, "rh-bp"}, {capH, "rh-vp"}} {
		pl, err := p.h.LinkByName(p.name)
		must(t, "look up "+p.name, err)
		must(t, "up "+p.name, p.h.LinkSetUp(pl))
	}

	must(t, "add bridge", netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "rh-br"}}))
	br, err := netlink.LinkByName("rh-br")
	must(t, "look up the bridge", err)
	t.Cleanup(func() { _ = netlink.LinkDel(br) })
	must(t, "enslave the bridge port", netlink.LinkSetMaster(bport, br))
	must(t, "up the bridge", netlink.LinkSetUp(br))

	must(t, "add VLAN device", netlink.LinkAdd(&netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: "rh-v.100", ParentIndex: lower.Attrs().Index}, VlanId: rhVlan,
	}))
	vlan, err := netlink.LinkByName("rh-v.100")
	must(t, "look up the VLAN device", err)
	t.Cleanup(func() { _ = netlink.LinkDel(vlan) })
	must(t, "up the VLAN device", netlink.LinkSetUp(vlan))
	addAddr(t, netlinkHandle(t), vlan, "10.200.0.1/24")
	must(t, "neighbour of the IPv4 next hop", netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: vlan.Attrs().Index, Family: netlink.FAMILY_V4, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP(rhDst4), HardwareAddr: rhMACvp,
	}))

	x, err := link.AttachXDP(link.XDPOptions{Program: e.h.objs.VinberoMain, Interface: port.Attrs().Index, Flags: xdpMode})
	must(t, "attach XDP to the port", err)
	t.Cleanup(func() { _ = x.Close() })
	tc, err := link.AttachTCX(link.TCXOptions{
		Program: e.h.objs.VinberoTcIngress, Attach: ebpf.AttachTCXIngress, Interface: port.Attrs().Index,
	})
	must(t, "attach TCX ingress to the port", err)
	t.Cleanup(func() { _ = tc.Close() })

	e.h.createSidFunctionWithOIF(rhSIDBridge+"/128", actionEndDX2, uint32(br.Attrs().Index))
	e.h.createSidFunctionWithOIF(rhSIDVlan+"/128", actionEndDX2, uint32(vlan.Attrs().Index))
	e.h.createSidFunction(rhSIDDT4+"/128", actionEndDT4)
	// What the control plane writes from the devices' xdp_features
	// (pkg/vinbero/redirect_tc.go).
	bits := map[uint32]uint64{}
	for _, d := range []netlink.Link{br, vlan} {
		i := uint32(d.Attrs().Index)
		bits[i/64] |= 1 << (i % 64)
	}
	for w, b := range bits {
		must(t, "redirect_tc_dev_map", e.h.mapOps.SetRedirectTCWord(w, b))
	}

	l.sndFd, l.sndIfidx = rhPacketSocket(t, e, snd, "rh-s")
	l.brFd, _ = rhPacketSocket(t, e, capNS, "rh-bp")
	l.vlanFd, _ = rhPacketSocket(t, e, capNS, "rh-vp")
	return l
}

func rhPacketSocket(t *testing.T, e *decapLive, ns netns.NsHandle, ifname string) (int, int) {
	t.Helper()
	var fd, ifidx int
	e.inNS(ns, func() {
		lk, err := netlink.LinkByName(ifname)
		must(t, ifname, err)
		ifidx = lk.Attrs().Index
		proto := int(htons(unix.ETH_P_ALL))
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, proto)
		must(t, "packet socket", err)
		must(t, "PACKET_AUXDATA", unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1))
		must(t, "bind", unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: ifidx}))
	})
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd, ifidx
}

// send sends an SRv6 frame without SRH from the sender to sid, carrying
// payload as next header nh.
func (l *redirectTCLive) send(t *testing.T, sid string, nh uint8, payload []byte) {
	t.Helper()
	f := append(append(append([]byte{}, rhMACi...), rhMACs...), 0x86, 0xdd)
	ip6 := make([]byte, ipv6HeaderLen)
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(payload)))
	ip6[6], ip6[7] = nh, 64
	copy(ip6[8:24], net.ParseIP("fc00:d2::99").To16())
	copy(ip6[24:40], net.ParseIP(sid).To16())
	f = append(append(f, ip6...), payload...)
	must(t, "send from the sender", unix.Sendto(l.sndFd, f, 0,
		&unix.SockaddrLinklayer{Ifindex: l.sndIfidx, Halen: 6}))
}

// rhRecv returns the first frame the capture socket fd sees that match
// accepts, with the VLAN tag the kernel kept outside the packet put back in.
func rhRecv(t *testing.T, fd int, match func([]byte) bool) []byte {
	t.Helper()
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		f := bytes.Clone(buf[:n])
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		must(t, "parse control messages", err)
		for _, m := range msgs {
			if m.Header.Level != unix.SOL_PACKET || m.Header.Type != unix.PACKET_AUXDATA || len(m.Data) < 20 {
				continue
			}
			if binary.NativeEndian.Uint32(m.Data[0:4])&unix.TP_STATUS_VLAN_VALID != 0 && len(f) >= 12 {
				tag := []byte{0x81, 0x00, 0, 0}
				binary.BigEndian.PutUint16(tag[2:], binary.NativeEndian.Uint16(m.Data[16:18]))
				f = append(append(append([]byte{}, f[:12]...), tag...), f[12:]...)
			}
		}
		if match(f) {
			return f
		}
	}
	return nil
}

func rhInnerFrame(marker byte) []byte {
	f := append(append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, rhMACinnS...), 0x88, 0xb5)
	return append(f, bytes.Repeat([]byte{marker}, 46)...)
}

func rhIPv4(marker byte) []byte {
	p := make([]byte, 20+26)
	p[0], p[8], p[9] = 0x45, 64, 253
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[12:16], net.ParseIP("10.200.9.9").To4())
	copy(p[16:20], net.ParseIP(rhDst4).To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	for i := 20; i < len(p); i++ {
		p[i] = marker
	}
	return p
}

func TestRedirectToDeviceWithoutXDPXmitLive(t *testing.T) {
	for _, m := range []struct {
		name string
		mode link.XDPAttachFlags
	}{{"native", link.XDPDriverMode}, {"generic", link.XDPGenericMode}} {
		t.Run(m.name, func(t *testing.T) {
			l := newRedirectTCLive(t, m.mode)
			stats := func() string { return (&tcBumVlanLive{e: l.e}).stats() }

			inner := rhInnerFrame(0xb1)
			l.send(t, rhSIDBridge, 143, inner)
			if got := rhRecv(t, l.brFd, func(f []byte) bool { return bytes.Equal(f, inner) }); got == nil {
				t.Errorf("End.DX2 to the bridge: frame not out of the bridge port; %s", stats())
			}

			inner = rhInnerFrame(0xb2)
			tagged := append(append(append([]byte{}, inner[:12]...), 0x81, 0x00, 0, rhVlan), inner[12:]...)
			l.send(t, rhSIDVlan, 143, inner)
			if got := rhRecv(t, l.vlanFd, func(f []byte) bool { return bytes.Equal(f, tagged) }); got == nil {
				t.Errorf("End.DX2 to the VLAN device: frame not out with tag %d; %s", rhVlan, stats())
			}

			pkt := rhIPv4(0xb3)
			l.send(t, rhSIDDT4, 4, pkt)
			got := rhRecv(t, l.vlanFd, func(f []byte) bool {
				return len(f) == 18+len(pkt) && f[len(f)-1] == 0xb3
			})
			switch {
			case got == nil:
				t.Errorf("End.DT4 out of the VLAN device: packet not out; %s", stats())
			case !bytes.Equal(got[0:6], rhMACvp) || !bytes.Equal(got[6:12], rhMACv) ||
				binary.BigEndian.Uint16(got[14:16])&0xfff != rhVlan:
				t.Errorf("End.DT4 out of the VLAN device: % x", got[:27])
			}
			for _, c := range []string{"REDIRECT_TC_HANDED", "REDIRECT_TC_TX"} {
				if n := l.e.stat(c); n != 3 {
					t.Errorf("%s = %d, want 3; %s", c, n, stats())
				}
			}
		})
	}
}
