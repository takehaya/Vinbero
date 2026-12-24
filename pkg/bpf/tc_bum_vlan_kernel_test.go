package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Live tc-mode BUM copies of tagged frames (src/l2vpn/tc_bum.h): a CE
// namespace sends broadcast frames into the circuits {tq-ac, 100} and
// {tq-ac, 0} of a tc-mode BD on the node, whose port runs vinbero_main in
// native XDP and vinbero_tc_ingress on TCX. The stack moves the frame's
// outer tag out of the packet before tc, so the tc path has to put it back.
// The BD's one peer is behind an uplink to a remote namespace, which
// captures the copies together with any VLAN tag the kernel carries outside
// the packet (PACKET_AUXDATA).

const (
	tqBD   = uint16(310)
	tqVlan = 100
	tqSID  = "fc00:b10::1"
)

var (
	tqMACac = net.HardwareAddr{0x02, 0xb1, 0, 0, 0, 0x01} // node port
	tqMACce = net.HardwareAddr{0x02, 0xb1, 0, 0, 0, 0x02} // CE
	tqMACup = net.HardwareAddr{0x02, 0xb1, 0, 0, 0, 0x03} // node uplink
	tqMACrm = net.HardwareAddr{0x02, 0xb1, 0, 0, 0, 0x04} // remote
)

type tcBumVlanLive struct {
	t        *testing.T
	e        *decapLive
	ce, rm   netns.NsHandle
	ceFd     int
	ceIfidx  int
	rmFd     int
	segments [10][16]byte
}

func newTCBumVlanLive(t *testing.T) *tcBumVlanLive {
	t.Helper()
	e := newLiveNode(t)
	l := &tcBumVlanLive{t: t, e: e}
	var ceH, rmH *netlink.Handle
	l.ce, ceH = e.makeNS()
	l.rm, rmH = e.makeNS()
	ac := e.vethTo("tq-ac", tqMACac, "tq-ce", tqMACce, l.ce)
	up := e.vethTo("tq-up", tqMACup, "tq-rm", tqMACrm, l.rm)
	for _, p := range []struct {
		h    *netlink.Handle
		name string
	}{{ceH, "tq-ce"}, {rmH, "tq-rm"}} {
		pl, err := p.h.LinkByName(p.name)
		must(t, "look up "+p.name, err)
		must(t, "up "+p.name, p.h.LinkSetUp(pl))
	}

	// The SID is behind the remote end of the uplink.
	addAddr(t, netlinkHandle(t), up, "fd00:b1::1/64")
	nh := net.ParseIP("fd00:b1::2")
	must(t, "neighbour of the uplink next hop", netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: up.Attrs().Index, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
		IP: nh, HardwareAddr: tqMACrm,
	}))
	_, sids, _ := net.ParseCIDR("fc00:b10::/64")
	must(t, "route to the SID", netlink.RouteAdd(&netlink.Route{Dst: sids, Gw: nh, LinkIndex: up.Attrs().Index}))

	x, err := link.AttachXDP(link.XDPOptions{
		Program: e.h.objs.VinberoMain, Interface: ac.Attrs().Index, Flags: link.XDPDriverMode,
	})
	must(t, "attach XDP (native) to the port", err)
	t.Cleanup(func() { _ = x.Close() })
	tc, err := link.AttachTCX(link.TCXOptions{
		Program: e.h.objs.VinberoTcIngress, Attach: ebpf.AttachTCXIngress, Interface: ac.Attrs().Index,
	})
	must(t, "attach TCX ingress to the port", err)
	t.Cleanup(func() { _ = tc.Close() })

	src, _ := ParseIPv6("fc00:b0::1")
	segs, n, err := ParseSegments([]string{tqSID})
	must(t, "segments", err)
	l.segments = segs
	e.h.createHeadendL2Entry(uint32(ac.Attrs().Index), tqVlan, src, segs, n, tqBD)
	e.h.createHeadendL2Entry(uint32(ac.Attrs().Index), 0, src, segs, n, tqBD)
	peer := &HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
		NumSegments: n, SrcAddr: src, Segments: segs,
	}
	must(t, "CreateBdPeer", e.h.mapOps.CreateBdPeer(tqBD, 0, peer, [ESILen]byte{}, [IPv6AddrLen]byte{}, false))

	l.ceFd, l.ceIfidx = l.packetSocket(l.ce, "tq-ce", false)
	l.rmFd, _ = l.packetSocket(l.rm, "tq-rm", true)
	return l
}

// packetSocket opens a raw packet socket on ifname in ns; with auxdata it
// reports the VLAN tag the kernel keeps outside the packet.
func (l *tcBumVlanLive) packetSocket(ns netns.NsHandle, ifname string, auxdata bool) (int, int) {
	t := l.t
	t.Helper()
	var fd, ifidx int
	l.e.inNS(ns, func() {
		lk, err := netlink.LinkByName(ifname)
		must(t, ifname, err)
		ifidx = lk.Attrs().Index
		proto := int(htons(unix.ETH_P_ALL))
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, proto)
		must(t, "packet socket", err)
		if auxdata {
			must(t, "PACKET_AUXDATA", unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1))
		}
		must(t, "bind", unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: ifidx}))
	})
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd, ifidx
}

// send sends frame from the CE; t is the running (sub)test.
func (l *tcBumVlanLive) send(t *testing.T, frame []byte) {
	t.Helper()
	must(t, "send from the CE", unix.Sendto(l.ceFd, frame, 0,
		&unix.SockaddrLinklayer{Ifindex: l.ceIfidx, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}))
}

// tqCopy is a BUM copy the remote end received: the inner frame, the
// outer IPv6 Payload Length, and the VLAN tag the kernel carried outside the
// packet (outerTagged).
type tqCopy struct {
	inner       []byte
	payloadLen  int
	outerTagged bool
	outerTCI    uint16
}

// copies drains the remote socket until the copy of the frame from the
// source MAC until arrived or wait passed, and returns every copy to the SID
// it saw; t is the running (sub)test.
func (l *tcBumVlanLive) copies(t *testing.T, until net.HardwareAddr, wait time.Duration) []tqCopy {
	t.Helper()
	sid := net.ParseIP(tqSID)
	innerOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
	var got []tqCopy
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		n, oobn, _, _, err := unix.Recvmsg(l.rmFd, buf, oob, 0)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		f := buf[:n]
		if n < innerOff+ethHeaderLen || binary.BigEndian.Uint16(f[12:14]) != unix.ETH_P_IPV6 ||
			!net.IP(f[ethHeaderLen+24:ethHeaderLen+40]).Equal(sid) {
			continue
		}
		c := tqCopy{
			inner:      bytes.Clone(f[innerOff:]),
			payloadLen: int(binary.BigEndian.Uint16(f[ethHeaderLen+4 : ethHeaderLen+6])),
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		must(t, "parse control messages", err)
		for _, m := range msgs {
			if m.Header.Level == unix.SOL_PACKET && m.Header.Type == unix.PACKET_AUXDATA && len(m.Data) >= 20 {
				status := binary.NativeEndian.Uint32(m.Data[0:4])
				c.outerTagged = status&unix.TP_STATUS_VLAN_VALID != 0
				c.outerTCI = binary.NativeEndian.Uint16(m.Data[16:18])
			}
		}
		got = append(got, c)
		if bytes.Equal(c.inner[6:12], until) {
			return got
		}
	}
	return got
}

// stats lists the non-zero data-plane counters, for a failure message.
func (l *tcBumVlanLive) stats() string {
	all, err := l.e.h.mapOps.ReadStats()
	if err != nil {
		return err.Error()
	}
	var b strings.Builder
	for _, s := range all {
		if s.Packets != 0 {
			fmt.Fprintf(&b, "%s=%d ", s.Name, s.Packets)
		}
	}
	return b.String()
}

// tqFrame is a broadcast ARP request from src with the given tags, each a
// TPID and a TCI, outermost first.
func tqFrame(src net.HardwareAddr, tags ...[2]uint16) []byte {
	f := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, src...)
	for _, tag := range tags {
		f = binary.BigEndian.AppendUint16(f, tag[0])
		f = binary.BigEndian.AppendUint16(f, tag[1])
	}
	f = binary.BigEndian.AppendUint16(f, unix.ETH_P_ARP)
	arp := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	arp = append(arp, src...)
	arp = append(arp, 10, 99, 0, 1, 0, 0, 0, 0, 0, 0, 10, 99, 0, 2)
	return append(f, arp...)
}

// A tc-mode BUM copy carries the frame with the tags it arrived with, in
// its inner frame: the circuit's tag with its priority, a priority tag
// (VID 0) on the untagged circuit, and the inner tag of a QinQ frame, which
// the stack moves out of the packet when the outer one is popped. The copy's SRv6 packet leaves the uplink untagged. A frame
// with more than two tags is not copied, rather than sent with its third
// tag on the SRv6 packet.
func TestTCBumCopyKeepsTheFrameTagsLive(t *testing.T) {
	l := newTCBumVlanLive(t)
	const (
		q  = unix.ETH_P_8021Q
		ad = unix.ETH_P_8021AD
	)
	for i, tt := range []struct {
		name string
		tags [][2]uint16
	}{
		{"802.1Q with priority 5", [][2]uint16{{q, 5<<13 | tqVlan}}},
		{"priority tag on the untagged circuit", [][2]uint16{{q, 5 << 13}}},
		{"QinQ 802.1Q over 802.1Q", [][2]uint16{{q, tqVlan}, {q, 200}}},
		{"QinQ 802.1ad over 802.1Q with priorities and DEI", [][2]uint16{{ad, 3<<13 | 1<<12 | tqVlan}, {q, 6<<13 | 1<<12 | 200}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := net.HardwareAddr{0x02, 0xce, 0, 0, 0, byte(i + 1)}
			frame := tqFrame(src, tt.tags...)
			l.send(t, frame)
			got := l.copies(t, src, 3*time.Second)
			if len(got) == 0 || !bytes.Equal(got[len(got)-1].inner[6:12], src) {
				t.Fatalf("no copy of the frame reached the peer\n%s", l.stats())
			}
			c := got[len(got)-1]
			if c.outerTagged {
				t.Errorf("the SRv6 packet left the uplink with VLAN tag 0x%04x", c.outerTCI)
			}
			if !bytes.Equal(c.inner, frame) {
				t.Errorf("inner frame\n got %x\nwant %x", c.inner, frame)
			}
			if want := srhBaseLen + ipv6AddrLen + len(frame); c.payloadLen != want {
				t.Errorf("outer Payload Length %d, want %d (SRH and the inner frame)", c.payloadLen, want)
			}
		})
	}

	t.Run("three tags", func(t *testing.T) {
		three := net.HardwareAddr{0x02, 0xce, 0, 0, 0, 0x33}
		after := net.HardwareAddr{0x02, 0xce, 0, 0, 0, 0x34}
		l.send(t, tqFrame(three, [2]uint16{q, tqVlan}, [2]uint16{q, 200}, [2]uint16{q, 300}))
		l.send(t, tqFrame(after, [2]uint16{q, tqVlan}, [2]uint16{q, 200}))
		got := l.copies(t, after, 3*time.Second)
		if len(got) == 0 || !bytes.Equal(got[len(got)-1].inner[6:12], after) {
			t.Fatalf("no copy of the QinQ frame sent after it reached the peer\n%s", l.stats())
		}
		// Keep listening a little, should a copy of the first frame come
		// after that of the second.
		got = append(got, l.copies(t, nil, 200*time.Millisecond)...)
		for _, c := range got {
			if bytes.Equal(c.inner[6:12], three) {
				t.Errorf("a frame with three tags was copied (outer tag %v 0x%04x): %x", c.outerTagged, c.outerTCI, c.inner)
			}
		}
	})
}
