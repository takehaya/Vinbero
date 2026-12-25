package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
	rhSIDVeth   = "fc00:d2::c"
	rhSIDDT4x   = "fc00:d2::5" // End.DT4 in rhTable, rh-x's VRF
	rhTable     = 3201
	rhVlanIn    = 300 // the sender's VLAN device, in skb->vlan_tci on the node
	rhVlan      = 100
	rhDst4      = "10.200.0.2"
	rhDst4x     = "10.201.0.2" // the peer port, with no neighbour entry on the node
)

var (
	rhMACi    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x01} // node port
	rhMACs    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x02} // sender
	rhMACv    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x03} // node VLAN lower veth
	rhMACvp   = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x04} // its far end, the IPv4 next hop
	rhMACb    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x05} // node bridge port
	rhMACbp   = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x06} // its far end
	rhMACinnS = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x07} // inner frame source
	rhMACx    = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x08} // node veth to the peer port
	rhMACxp   = net.HardwareAddr{0x02, 0xd2, 0, 0, 0, 0x09} // the peer port
)

type redirectTCLive struct {
	e        *decapLive
	sndFd    int
	sndIfidx int
	brFd     int
	vlanFd   int
	// The sender's VLAN device: veth's TX VLAN offload leaves its tag in
	// skb->vlan_tci, as a NIC's RX VLAN offload does.
	sndVlanFd, sndVlanIfidx int
	// The peer port: the far end of a veth a redirect is handed to tc for,
	// with a tc program that counts the hand-overs it still sees.
	peerFd   int
	peerMeta *ebpf.Map
	// native: the port runs native XDP, so redirects to the devices in
	// redirect_tc_dev_map are handed to tc; generic XDP sends them itself.
	native bool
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
	xdev := e.vethTo("rh-x", rhMACx, "rh-xp", rhMACxp, capNS)
	for _, p := range []struct {
		h    *netlink.Handle
		name string
	}{{sndH, "rh-s"}, {capH, "rh-bp"}, {capH, "rh-vp"}, {capH, "rh-xp"}} {
		pl, err := p.h.LinkByName(p.name)
		must(t, "look up "+p.name, err)
		must(t, "up "+p.name, p.h.LinkSetUp(pl))
	}
	sl, err := sndH.LinkByName("rh-s")
	must(t, "look up rh-s", err)
	must(t, "add the sender's VLAN device", sndH.LinkAdd(&netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: "rh-s.300", ParentIndex: sl.Attrs().Index}, VlanId: rhVlanIn,
	}))
	sv, err := sndH.LinkByName("rh-s.300")
	must(t, "look up the sender's VLAN device", err)
	must(t, "up the sender's VLAN device", sndH.LinkSetUp(sv))
	l.peerMeta = rhAttachMetaCounter(t, e, capNS, "rh-xp")
	// rh-x in a VRF: a lookup there that finds no neighbour is handed to
	// tc (src/core/decap_meta.h), which sends it with bpf_redirect_neigh.
	ensureL3mdevRules(t)
	must(t, "add VRF", netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "rh-vrf"}, Table: rhTable}))
	vrf, err := netlink.LinkByName("rh-vrf")
	must(t, "look up the VRF", err)
	t.Cleanup(func() { _ = netlink.LinkDel(vrf) })
	must(t, "up the VRF", netlink.LinkSetUp(vrf))
	must(t, "enslave rh-x", netlink.LinkSetMaster(xdev, vrf))
	addAddr(t, netlinkHandle(t), xdev, "10.201.0.1/24")
	xp, err := capH.LinkByName("rh-xp")
	must(t, "look up rh-xp", err)
	addAddr(t, capH, xp, rhDst4x+"/24")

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
	e.h.createSidFunctionWithOIF(rhSIDVeth+"/128", actionEndDX2, uint32(xdev.Attrs().Index))
	e.h.createSidFunctionWithVRF(rhSIDDT4x+"/128", actionEndDT4, uint32(vrf.Attrs().Index))
	// What the control plane writes from the devices' xdp_features
	// (pkg/vinbero/redirect_tc.go); rh-x's peer has no XDP program and no
	// GRO.
	bits := map[uint32]uint64{}
	for _, d := range []netlink.Link{br, vlan, xdev} {
		i := uint32(d.Attrs().Index)
		bits[i/64] |= 1 << (i % 64)
	}
	for w, b := range bits {
		must(t, "redirect_tc_dev_map", e.h.mapOps.SetRedirectTCWord(w, b))
	}
	// What the control plane writes for a port it attached in native XDP
	// (pkg/vinbero/device.go): only redirects from such a port go to tc.
	l.native = xdpMode == link.XDPDriverMode
	must(t, "redirect_native_in_map", e.h.mapOps.SetRedirectNativeIngress(port.Attrs().Index, l.native))

	l.sndFd, l.sndIfidx = rhPacketSocket(t, e, snd, "rh-s")
	l.brFd, _ = rhPacketSocket(t, e, capNS, "rh-bp")
	l.vlanFd, _ = rhPacketSocket(t, e, capNS, "rh-vp")
	l.sndVlanFd, l.sndVlanIfidx = rhPacketSocket(t, e, snd, "rh-s.300")
	l.peerFd, _ = rhPacketSocket(t, e, capNS, "rh-xp")
	return l
}

// rhAttachMetaCounter puts a tc program on ifname in ns that counts the
// packets arriving with the marker of a hand-over in their metadata
// (src/core/decap_meta.h), and returns its counter.
func rhAttachMetaCounter(t *testing.T, e *decapLive, ns netns.NsHandle, ifname string) *ebpf.Map {
	t.Helper()
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	must(t, "counter map", err)
	t.Cleanup(func() { _ = m.Close() })
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 140, asm.Word), // data_meta
			asm.LoadMem(asm.R3, asm.R1, 76, asm.Word),  // data
			asm.Mov.Reg(asm.R4, asm.R2),
			asm.Add.Imm(asm.R4, 32),
			asm.JGT.Reg(asm.R4, asm.R3, "out"),
			asm.LoadMem(asm.R5, asm.R2, 4, asm.Word),
			asm.JNE.Imm(asm.R5, 0x564E4448, "out"), // DECAP_META_MARKER
			asm.Mov.Imm(asm.R1, 0),
			asm.StoreMem(asm.RFP, -4, asm.R1, asm.Word),
			asm.LoadMapPtr(asm.R1, m.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "out"),
			asm.Mov.Imm(asm.R1, 1),
			asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
			asm.Mov.Imm(asm.R0, -1).WithSymbol("out"), // TCX_NEXT
			asm.Return(),
		},
	})
	must(t, "load the counter program", err)
	t.Cleanup(func() { _ = prog.Close() })
	e.inNS(ns, func() {
		lk, err := netlink.LinkByName(ifname)
		must(t, ifname, err)
		tl, err := link.AttachTCX(link.TCXOptions{Program: prog, Attach: ebpf.AttachTCXIngress, Interface: lk.Attrs().Index})
		must(t, "attach the counter program", err)
		t.Cleanup(func() { _ = tl.Close() })
	})
	return m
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

// rhSRv6Frame is an SRv6 frame without SRH from the sender to sid,
// carrying payload as next header nh.
func rhSRv6Frame(sid string, nh uint8, payload []byte) []byte {
	f := append(append(append([]byte{}, rhMACi...), rhMACs...), 0x86, 0xdd)
	ip6 := make([]byte, ipv6HeaderLen)
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(payload)))
	ip6[6], ip6[7] = nh, 64
	copy(ip6[8:24], net.ParseIP("fc00:d2::99").To16())
	copy(ip6[24:40], net.ParseIP(sid).To16())
	return append(append(f, ip6...), payload...)
}

// send sends rhSRv6Frame from the sender.
func (l *redirectTCLive) send(t *testing.T, sid string, nh uint8, payload []byte) {
	t.Helper()
	l.sendOn(t, l.sndFd, l.sndIfidx, sid, nh, payload)
}

func (l *redirectTCLive) sendOn(t *testing.T, fd, ifidx int, sid string, nh uint8, payload []byte) {
	t.Helper()
	must(t, "send from the sender", unix.Sendto(fd, rhSRv6Frame(sid, nh, payload), 0,
		&unix.SockaddrLinklayer{Ifindex: ifidx, Halen: 6}))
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
	return rhIPv4To(rhDst4, marker)
}

func rhIPv4To(dst string, marker byte) []byte {
	p := make([]byte, 20+26)
	p[0], p[8], p[9] = 0x45, 64, 253
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[12:16], net.ParseIP("10.200.9.9").To4())
	copy(p[16:20], net.ParseIP(dst).To4())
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
			// An inner frame with a tag of its own keeps it under the VLAN
			// device's tag: the VLAN device writes its tag into
			// skb->vlan_tci, so the frame's tag has to be in the packet.
			inner = rhInnerFrame(0xb9)
			own := append(append(append([]byte{}, inner[:12]...), 0x81, 0x00, 0, 200), inner[12:]...)
			l.send(t, rhSIDVlan, 143, own)
			want := append(append(append([]byte{}, own[:12]...), 0x81, 0x00, 0, rhVlan), own[12:]...)
			got = rhRecv(t, l.vlanFd, func(f []byte) bool { return len(f) > 0 && f[len(f)-1] == 0xb9 })
			if !bytes.Equal(got, want) {
				t.Errorf("End.DX2 to the VLAN device of a frame tagged 200: got % x, want % x; %s", got, want, stats())
			}

			// An inner frame with three tags of its own keeps them all.
			inner = rhInnerFrame(0xb8)
			var tags []byte
			for _, vid := range []byte{10, 20, 30} {
				tags = append(tags, 0x81, 0x00, 0, vid)
			}
			tagged3 := append(append(append([]byte{}, inner[:12]...), tags...), inner[12:]...)
			l.send(t, rhSIDBridge, 143, tagged3)
			got = rhRecv(t, l.brFd, func(f []byte) bool { return len(f) > 0 && f[len(f)-1] == 0xb8 })
			if !bytes.Equal(got, tagged3) {
				t.Errorf("End.DX2 to the bridge of a frame with three tags: got % x, want % x; %s", got, tagged3, stats())
			}

			// A tag the ingress frame carried in skb->vlan_tci, which XDP
			// did not see: it does not go out of the bridge port.
			inner = rhInnerFrame(0xb4)
			// Generic XDP redirects the skb itself, with skb->vlan_tci, as
			// before.
			l.sendOn(t, l.sndVlanFd, l.sndVlanIfidx, rhSIDBridge, 143, inner)
			got = rhRecv(t, l.brFd, func(f []byte) bool { return len(f) > 0 && f[len(f)-1] == 0xb4 })
			if l.native && !bytes.Equal(got, inner) {
				t.Errorf("End.DX2 to the bridge from a tag in skb->vlan_tci: got % x, want the inner frame; %s", got, stats())
			}

			// The same tag on a packet End.DT4 hands to tc for its
			// neighbour (bpf_redirect_neigh): it does not go out either.
			pkt = rhIPv4To(rhDst4x, 0xb6)
			l.sendOn(t, l.sndVlanFd, l.sndVlanIfidx, rhSIDDT4x, 4, pkt)
			got = rhRecv(t, l.peerFd, func(f []byte) bool { return len(f) > 0 && f[len(f)-1] == 0xb6 })
			switch {
			case got == nil:
				t.Errorf("End.DT4 to a next hop without a neighbour: packet not out; %s", stats())
			case len(got) != 14+len(pkt) || binary.BigEndian.Uint16(got[12:14]) != 0x0800:
				t.Errorf("End.DT4 to a next hop without a neighbour from a tag in skb->vlan_tci: % x", got[:18])
			}

			// The hand-over does not go on with the frame: the far end of
			// the veth sees no marker.
			inner = rhInnerFrame(0xb5)
			l.send(t, rhSIDVeth, 143, inner)
			if got := rhRecv(t, l.peerFd, func(f []byte) bool { return bytes.Equal(f, inner) }); got == nil {
				t.Errorf("End.DX2 to the veth: frame not out of its peer; %s", stats())
			}
			var key uint32
			var marked uint64
			must(t, "read the peer's counter", l.peerMeta.Lookup(&key, &marked))
			if marked != 0 {
				t.Errorf("%d frames reached the veth's peer with the hand-over's marker", marked)
			}

			// Native XDP hands its seven redirects to tc. Generic XDP
			// sends them itself: a frame tc redirected would not pass the
			// generic XDP program of a veth peer that runs one.
			wantHanded := uint64(0)
			if l.native {
				wantHanded = 7
			}
			for _, c := range []string{"REDIRECT_TC_HANDED", "REDIRECT_TC_TX"} {
				if n := l.e.stat(c); n != wantHanded {
					t.Errorf("%s = %d, want %d; %s", c, n, wantHanded, stats())
				}
			}
		})
	}
}

// With xdp-mode BUM in native XDP every redirect goes through bum_tx_map
// (src/core/xdp_redirect.h). A device in it that takes no XDP redirect is
// still handed to tc: the devmap would send the frame with the same
// ndo_xdp_xmit the device lacks.
func TestRedirectToTCBeforeBumTxMap(t *testing.T) {
	h := newXDPTestHelperWithConstants(t, xdpBumNativeConstants)
	ifindex := dummyIfindex(t, "rh-bumtx")
	must(t, "bum_tx_map", h.objs.BumTxMap.Put(ifindex, devmapVal{Ifindex: ifindex}))
	h.createSidFunctionWithOIF(rhSIDBridge+"/128", actionEndDX2, ifindex)
	must(t, "redirect_tc_dev_map", h.mapOps.SetRedirectTCWord(ifindex/64, 1<<(ifindex%64)))
	// The test run's ingress is lo.
	must(t, "redirect_native_in_map", h.mapOps.SetRedirectNativeIngress(1, true))

	e := &decapLive{t: t, h: h}
	handed := e.stat("REDIRECT_TC_HANDED")
	ret, _ := h.run(rhSRv6Frame(rhSIDBridge, 143, rhInnerFrame(0xb7)))
	if ret != XDP_PASS || e.stat("REDIRECT_TC_HANDED") != handed+1 {
		t.Fatalf("End.DX2 to a device in bum_tx_map that takes no XDP redirect: action %d, REDIRECT_TC_HANDED +%d; want XDP_PASS, +1",
			ret, e.stat("REDIRECT_TC_HANDED")-handed)
	}
}

// A known local unicast of an xdp-mode BD sends the frame on as it
// arrived: its hand-over to tc tells tc to keep skb->vlan_tci, where a tag
// of its own may be (a priority tag the NIC took off).
func TestRedirectToTCKeepsTheTagsOfAFrameAsItArrived(t *testing.T) {
	h := newXDPBumHelper(t)
	h.bumAC(1)
	installFloodDevmaps(t, h.objs)
	oif := dummyIfindex(t, "rh-l2uc")
	must(t, "redirect_tc_dev_map", h.mapOps.SetRedirectTCWord(oif/64, 1<<(oif%64)))
	must(t, "redirect_native_in_map", h.mapOps.SetRedirectNativeIngress(1, true))
	dst := net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x02}
	h.createFdbEntry(bumTestBD, dst, oif)

	in := vlanFrame(t, dst)
	out := &xdpMdCtx{}
	opts := ebpf.RunOptions{
		Data: in, DataOut: make([]byte, 1600),
		Context:    xdpMdCtx{DataEnd: uint32(len(in)), IngressIfindex: 1},
		ContextOut: out,
	}
	ret, err := h.objs.VinberoMain.Run(&opts)
	must(t, "run", err)
	if ret != XDP_PASS || out.Data != 32 {
		t.Fatalf("known local unicast to a device that takes no XDP redirect: action %d, %d bytes of metadata; want XDP_PASS, 32", ret, out.Data)
	}
	meta := opts.DataOut[:32]
	if kind, tags := meta[28], meta[29]; kind != 3 || tags != 0xff {
		t.Fatalf("hand-over kind %d, tags %#x; want 3 (redirect), 0xff (keep skb->vlan_tci)", kind, tags)
	}
}

// A redirect from a port in generic XDP is not handed to tc: generic XDP
// sends to any device, and a frame tc redirected to a veth would skip the
// generic XDP program of its peer.
func TestRedirectFromGenericPortStaysInXDP(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	ifindex := dummyIfindex(t, "rh-gen")
	h.createSidFunctionWithOIF(rhSIDBridge+"/128", actionEndDX2, ifindex)
	must(t, "redirect_tc_dev_map", h.mapOps.SetRedirectTCWord(ifindex/64, 1<<(ifindex%64)))
	e := &decapLive{t: t, h: h}
	frame := rhSRv6Frame(rhSIDBridge, 143, rhInnerFrame(0xba))
	if ret, _ := h.run(frame); ret != XDP_REDIRECT || e.stat("REDIRECT_TC_HANDED") != 0 {
		t.Fatalf("from a port not in native XDP: action %d, REDIRECT_TC_HANDED %d; want XDP_REDIRECT, 0", ret, e.stat("REDIRECT_TC_HANDED"))
	}
	must(t, "redirect_native_in_map", h.mapOps.SetRedirectNativeIngress(1, true))
	if ret, _ := h.run(frame); ret != XDP_PASS || e.stat("REDIRECT_TC_HANDED") != 1 {
		t.Fatalf("from a port in native XDP: action %d, REDIRECT_TC_HANDED %d; want XDP_PASS, 1", ret, e.stat("REDIRECT_TC_HANDED"))
	}
}

// A port beyond redirect_native_in_map is refused with an error, which
// vinberod logs; clearing one is a no-op.
func TestSetRedirectNativeIngressBeyondTheMap(t *testing.T) {
	h := newXDPTestHelper(t)
	if err := h.mapOps.SetRedirectNativeIngress(RedirectTCMaxIfindex, true); err == nil {
		t.Fatal("an ifindex beyond the map set without an error")
	}
	if err := h.mapOps.SetRedirectNativeIngress(RedirectTCMaxIfindex, false); err != nil {
		t.Fatalf("clearing an ifindex beyond the map: %v", err)
	}
}
