package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Live xdp-mode BUM broadcasts (src/l2vpn/bum_xdp.h, bum_egress.c): CE
// namespaces send into the ports xb-ac and xb-ac2 of the node, which run
// vinbero_main in native or generic XDP, and the BD's flood peers sit
// behind the uplink xb-up. The broadcast includes the ingress device; the
// egress program drops the copy back to the source AC. No circuit gets its
// own frame back, and devices stacked on the source port neither stop the
// broadcast nor are left out of it.

const (
	xbSIDs = "fc00:b20::/64"
	xbBD   = uint16(320)
	xbBD2  = uint16(321)
)

var (
	xbMACac  = net.HardwareAddr{0x02, 0xb2, 0, 0, 0, 0x01}
	xbMACce  = net.HardwareAddr{0x02, 0xb2, 0, 0, 0, 0x02}
	xbMACac2 = net.HardwareAddr{0x02, 0xb2, 0, 0, 0, 0x03}
	xbMACce2 = net.HardwareAddr{0x02, 0xb2, 0, 0, 0, 0x04}
	xbMACup  = net.HardwareAddr{0x02, 0xb2, 0, 0, 0, 0x05}
	xbMACrm  = net.HardwareAddr{0x02, 0xb2, 0, 0, 0, 0x06}
)

type xdpBcastLive struct {
	t           *testing.T
	e           *decapLive
	native      bool
	ac, ac2, up netlink.Link
	ceFd, ce2Fd int
	rmFd        int
	ceIfidx     int
	sync        *BumDevmapSync
	src         [16]byte
}

func newXDPBcastLive(t *testing.T, mode link.XDPAttachFlags) *xdpBcastLive {
	t.Helper()
	consts := map[string]any{}
	for k, v := range xdpBumConstants {
		consts[k] = v
	}
	native := mode == link.XDPDriverMode
	if native {
		consts["bum_xdp_native"] = uint8(1)
	}
	e := newLiveNodeWith(t, newXDPTestHelperWithConstants(t, consts))
	l := &xdpBcastLive{t: t, e: e, native: native}
	ce, ceH := e.makeNS()
	ce2, ce2H := e.makeNS()
	rm, rmH := e.makeNS()
	l.ac = e.vethTo("xb-ac", xbMACac, "xb-ce", xbMACce, ce)
	l.ac2 = e.vethTo("xb-ac2", xbMACac2, "xb-ce2", xbMACce2, ce2)
	l.up = e.vethTo("xb-up", xbMACup, "xb-rm", xbMACrm, rm)
	for _, p := range []struct {
		ns   netns.NsHandle
		h    *netlink.Handle
		name string
	}{{ce, ceH, "xb-ce"}, {ce2, ce2H, "xb-ce2"}, {rm, rmH, "xb-rm"}} {
		pl, err := p.h.LinkByName(p.name)
		must(t, "look up "+p.name, err)
		must(t, "up "+p.name, p.h.LinkSetUp(pl))
		// A native XDP redirect into a veth needs the peer's NAPI.
		nsExec(t, p.ns, "ethtool", "-K", p.name, "gro", "on")
	}

	addAddr(t, netlinkHandle(t), l.up, "fd00:b2::1/64")
	nh := net.ParseIP("fd00:b2::2")
	must(t, "neighbour of the uplink next hop", netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: l.up.Attrs().Index, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
		IP: nh, HardwareAddr: xbMACrm,
	}))
	_, sids, _ := net.ParseCIDR(xbSIDs)
	must(t, "route to the SIDs", netlink.RouteAdd(&netlink.Route{Dst: sids, Gw: nh, LinkIndex: l.up.Attrs().Index}))

	for _, dev := range []netlink.Link{l.ac, l.ac2, l.up} {
		x, err := link.AttachXDP(link.XDPOptions{Program: e.h.objs.VinberoMain, Interface: dev.Attrs().Index, Flags: mode})
		must(t, "attach XDP to "+dev.Attrs().Name, err)
		t.Cleanup(func() { _ = x.Close() })
	}
	l.src, _ = ParseIPv6("fc00:b2f::1")
	l.sync = NewBumDevmapSync(e.h.objs, func(uint16) uint8 { return BumModeXDP }, nil, nil)
	l.sync.SetNativeXDP(native)

	l.ceFd, l.ceIfidx = l.socket(ce, "xb-ce")
	l.ce2Fd, _ = l.socket(ce2, "xb-ce2")
	l.rmFd, _ = l.socket(rm, "xb-rm")
	return l
}

// socket opens a packet socket on ifname in ns that reports the VLAN tag
// the kernel keeps outside the packet.
func (l *xdpBcastLive) socket(ns netns.NsHandle, ifname string) (int, int) {
	t := l.t
	t.Helper()
	var fd, ifidx int
	l.e.inNS(ns, func() {
		ifi, err := net.InterfaceByName(ifname)
		must(t, "look up "+ifname, err)
		ifidx = ifi.Index
		proto := int(htons(unix.ETH_P_ALL))
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, proto)
		must(t, "packet socket", err)
		must(t, "PACKET_AUXDATA", unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1))
		must(t, "bind", unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: ifidx}))
	})
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd, ifidx
}

// circuit adds the AC {dev, vlan} to bd.
func (l *xdpBcastLive) circuit(dev netlink.Link, vlan, bd uint16) {
	l.t.Helper()
	segs, n, err := ParseSegments([]string{"fc00:b20::1"})
	must(l.t, "segments", err)
	l.e.h.createHeadendL2Entry(uint32(dev.Attrs().Index), vlan, l.src, segs, n, bd)
}

// peer adds the flood peer index of bd, the SID sid behind the uplink.
func (l *xdpBcastLive) peer(bd, index uint16, sid string) {
	l.t.Helper()
	segs, n, err := ParseSegments([]string{sid})
	must(l.t, "segments", err)
	p := &HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
		NumSegments: n, SrcAddr: l.src, Segments: segs,
	}
	must(l.t, "CreateBdPeer", l.e.h.mapOps.CreateBdPeer(bd, index, p, [ESILen]byte{}, [IPv6AddrLen]byte{}, false))
}

func (l *xdpBcastLive) build(bds ...uint16) {
	l.t.Helper()
	for _, bd := range bds {
		must(l.t, fmt.Sprintf("build the devmaps of bd %d", bd), l.sync.SyncBD(bd))
	}
	if !l.sync.Released() {
		l.t.Cleanup(func() { _ = l.sync.Release() })
	}
}

// xbFrame is what a socket received from src: the VLAN tag (0 for none),
// whether the kernel kept it outside the packet, and for an SRv6 copy its
// destination.
type xbFrame struct {
	vid uint16
	sid net.IP
}

// recv drains fd for wait and returns the frames from src that arrived
// (not the ones the socket's own end sent), also inside an SRv6 copy.
func recvFrom(t *testing.T, fd int, src net.HardwareAddr, wait time.Duration) []xbFrame {
	t.Helper()
	var got []xbFrame
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	innerOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		f := buf[:n]
		var fr xbFrame
		if n >= innerOff+ethHeaderLen && binary.BigEndian.Uint16(f[12:14]) == unix.ETH_P_IPV6 && f[ethHeaderLen+6] == 43 {
			fr.sid = net.IP(bytes.Clone(f[ethHeaderLen+24 : ethHeaderLen+40]))
			f = f[innerOff:]
		}
		if len(f) < 14 || !bytes.Equal(f[6:12], src) {
			continue
		}
		if binary.BigEndian.Uint16(f[12:14]) == unix.ETH_P_8021Q {
			fr.vid = binary.BigEndian.Uint16(f[14:16]) & 0xfff
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		must(t, "parse control messages", err)
		for _, m := range msgs {
			if m.Header.Level == unix.SOL_PACKET && m.Header.Type == unix.PACKET_AUXDATA && len(m.Data) >= 20 &&
				binary.NativeEndian.Uint32(m.Data[0:4])&unix.TP_STATUS_VLAN_VALID != 0 {
				fr.vid = binary.NativeEndian.Uint16(m.Data[16:18]) & 0xfff
			}
		}
		got = append(got, fr)
	}
	return got
}

// send sends a broadcast ARP request from src out of the CE on xb-ac,
// tagged with vid unless it is 0.
func (l *xdpBcastLive) send(src net.HardwareAddr, vid uint16) {
	l.t.Helper()
	var f []byte
	if vid == 0 {
		f = tqFrame(src)
	} else {
		f = tqFrame(src, [2]uint16{unix.ETH_P_8021Q, vid})
	}
	must(l.t, "send from the CE", unix.Sendto(l.ceFd, f, 0,
		&unix.SockaddrLinklayer{Ifindex: l.ceIfidx, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}))
}

// vlanOn adds the VLAN device name with vid on parent, up.
func vlanOn(t *testing.T, parent netlink.Link, name string, vid int) netlink.Link {
	t.Helper()
	must(t, "add "+name, netlink.LinkAdd(&netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: parent.Attrs().Index}, VlanId: vid,
	}))
	l, err := netlink.LinkByName(name)
	must(t, "look up "+name, err)
	t.Cleanup(func() { _ = netlink.LinkDel(l) })
	must(t, "up "+name, netlink.LinkSetUp(l))
	return l
}

func (l *xdpBcastLive) stats() string { return (&tcBumVlanLive{e: l.e}).stats() }

var xbModes = []struct {
	name  string
	flags link.XDPAttachFlags
}{{"generic", link.XDPGenericMode}, {"native", link.XDPDriverMode}}

// Nine VLAN devices on the source port, more than the kernel can exclude
// as upper devices of the ingress device (get_upper_ifindexes): the flood
// still reaches the other AC and the peer, and the source AC gets nothing
// back. In generic XDP one of the VLAN devices is another AC of the BD and
// gets its copy, which leaves the port with its tag; native XDP cannot send
// to a VLAN device.
func TestXDPBumBroadcastWithUpperDevicesOnTheSourcePortLive(t *testing.T) {
	for _, m := range xbModes {
		t.Run(m.name, func(t *testing.T) {
			l := newXDPBcastLive(t, m.flags)
			var tenant netlink.Link
			for i := 1; i <= 9; i++ {
				v := vlanOn(t, l.ac, fmt.Sprintf("xb-ac.%d", 100+i), 100+i)
				if i == 1 {
					tenant = v
				}
			}
			l.circuit(l.ac, 0, xbBD)
			l.circuit(l.ac2, 0, xbBD)
			if !l.native {
				l.circuit(tenant, 0, xbBD)
			}
			l.peer(xbBD, 0, "fc00:b20::1")
			l.build(xbBD)

			src := net.HardwareAddr{0x02, 0xce, 0, 0, 0xb2, 0x01}
			l.send(src, 0)
			rm := recvFrom(t, l.rmFd, src, time.Second)
			ce2 := recvFrom(t, l.ce2Fd, src, 200*time.Millisecond)
			ce := recvFrom(t, l.ceFd, src, 200*time.Millisecond)
			if len(rm) != 1 || !rm[0].sid.Equal(net.ParseIP("fc00:b20::1")) {
				t.Errorf("copies at the peer: %+v, want one to fc00:b20::1\n%s", rm, l.stats())
			}
			if len(ce2) != 1 || ce2[0].vid != 0 {
				t.Errorf("copies at the other AC: %+v, want one untagged\n%s", ce2, l.stats())
			}
			want := []xbFrame{}
			if !l.native {
				want = append(want, xbFrame{vid: 101})
			}
			if len(ce) != len(want) || (len(ce) == 1 && (ce[0].vid != 101 || ce[0].sid != nil)) {
				t.Errorf("frames back at the source port: %+v, want %+v (the VLAN device AC's copy only)\n%s", ce, want, l.stats())
			}
		})
	}
}

// Two circuits on one port, VLANs 10 and 20, each in a BD of its own with
// a circuit on another port: a frame of VLAN 10 reaches its BD's other AC
// and peer, and the port gets nothing back, on neither VLAN.
func TestXDPBumBroadcastTwoVLANsOnOnePortLive(t *testing.T) {
	for _, m := range xbModes {
		t.Run(m.name, func(t *testing.T) {
			l := newXDPBcastLive(t, m.flags)
			l.circuit(l.ac, 10, xbBD)
			l.circuit(l.ac2, 10, xbBD)
			l.circuit(l.ac, 20, xbBD2)
			l.circuit(l.ac2, 20, xbBD2)
			l.peer(xbBD, 0, "fc00:b20::1")
			l.peer(xbBD2, 0, "fc00:b20::2")
			l.build(xbBD, xbBD2)

			src := net.HardwareAddr{0x02, 0xce, 0, 0, 0xb2, 0x02}
			l.send(src, 10)
			rm := recvFrom(t, l.rmFd, src, time.Second)
			ce2 := recvFrom(t, l.ce2Fd, src, 200*time.Millisecond)
			ce := recvFrom(t, l.ceFd, src, 200*time.Millisecond)
			if len(rm) != 1 || !rm[0].sid.Equal(net.ParseIP("fc00:b20::1")) {
				t.Errorf("copies at the peers: %+v, want one to fc00:b20::1\n%s", rm, l.stats())
			}
			if len(ce2) != 1 || ce2[0].vid != 10 {
				t.Errorf("copies at the other port: %+v, want one on VLAN 10\n%s", ce2, l.stats())
			}
			if len(ce) != 0 {
				t.Errorf("frames back at the source port: %+v, want none\n%s", ce, l.stats())
			}
		})
	}
}
