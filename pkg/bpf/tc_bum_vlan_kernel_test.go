package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os/exec"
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
	// tqSIDs holds every SID behind the uplink.
	tqSIDs = "fc00:b10::/64"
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
	ac       netlink.Link
	src      [16]byte
	segments [10][16]byte
	nsegs    uint8
}

func newTCBumVlanLive(t *testing.T, xdpMode link.XDPAttachFlags, copyDev bool) *tcBumVlanLive {
	t.Helper()
	l := newTCBumLive(t, xdpMode, copyDev)
	l.e.h.createHeadendL2Entry(uint32(l.ac.Attrs().Index), tqVlan, l.src, l.segments, l.nsegs, tqBD)
	l.e.h.createHeadendL2Entry(uint32(l.ac.Attrs().Index), 0, l.src, l.segments, l.nsegs, tqBD)
	l.addPeer(tqBD, 0)
	return l
}

// addPeer adds the flood peer index of bd: the SID behind the uplink.
func (l *tcBumVlanLive) addPeer(bd, index uint16) {
	l.t.Helper()
	peer := &HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
		NumSegments: l.nsegs, SrcAddr: l.src, Segments: l.segments,
	}
	must(l.t, "CreateBdPeer", l.e.h.mapOps.CreateBdPeer(bd, index, peer, [ESILen]byte{}, [IPv6AddrLen]byte{}, false))
}

// newTCBumLive builds the namespaces and the node's port (vinbero_main in
// the XDP mode xdpMode, vinbero_tc_ingress on TCX) and uplink, with no
// circuit. With copyDev the copies go through a copy device, as vinberod
// sets one up (pkg/vinbero/bum_copy_dev.go): one end of a veth pair whose
// other end is down, with vinbero_tc_ingress on TCX; without, each copy is
// cloned back into the port.
func newTCBumLive(t *testing.T, xdpMode link.XDPAttachFlags, copyDev bool) *tcBumVlanLive {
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
	_, sids, _ := net.ParseCIDR(tqSIDs)
	must(t, "route to the SID", netlink.RouteAdd(&netlink.Route{Dst: sids, Gw: nh, LinkIndex: up.Attrs().Index}))

	x, err := link.AttachXDP(link.XDPOptions{
		Program: e.h.objs.VinberoMain, Interface: ac.Attrs().Index, Flags: xdpMode,
	})
	must(t, "attach XDP to the port", err)
	t.Cleanup(func() { _ = x.Close() })
	tc, err := link.AttachTCX(link.TCXOptions{
		Program: e.h.objs.VinberoTcIngress, Attach: ebpf.AttachTCXIngress, Interface: ac.Attrs().Index,
	})
	must(t, "attach TCX ingress to the port", err)
	t.Cleanup(func() { _ = tc.Close() })
	if copyDev {
		must(t, "add the copy device", netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "tq-cp"}, PeerName: "tq-cpp",
		}))
		cp, err := netlink.LinkByName("tq-cp")
		must(t, "look up the copy device", err)
		t.Cleanup(func() { _ = netlink.LinkDel(cp) })
		must(t, "up the copy device", netlink.LinkSetUp(cp))
		ctc, err := link.AttachTCX(link.TCXOptions{
			Program: e.h.objs.VinberoTcIngress, Attach: ebpf.AttachTCXIngress, Interface: cp.Attrs().Index,
		})
		must(t, "attach TCX ingress to the copy device", err)
		t.Cleanup(func() { _ = ctc.Close() })
		must(t, "name the copy device", e.h.mapOps.SetTCBumCopyDevice(uint32(cp.Attrs().Index)))
	}

	l.ac = ac
	l.src, _ = ParseIPv6("fc00:b0::1")
	segs, n, err := ParseSegments([]string{tqSID})
	must(t, "segments", err)
	l.segments, l.nsegs = segs, n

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
	sid         net.IP
	inner       []byte
	payloadLen  int
	outerTagged bool
	outerTCI    uint16
}

// copies drains the remote socket until the copy of the frame from the
// source MAC until arrived or wait passed, and returns every copy to a SID
// behind the uplink it saw; t is the running (sub)test.
func (l *tcBumVlanLive) copies(t *testing.T, until net.HardwareAddr, wait time.Duration) []tqCopy {
	t.Helper()
	_, sids, _ := net.ParseCIDR(tqSIDs)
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
			!sids.Contains(net.IP(f[ethHeaderLen+24:ethHeaderLen+40])) {
			continue
		}
		c := tqCopy{
			sid:        bytes.Clone(f[ethHeaderLen+24 : ethHeaderLen+40]),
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
	for _, m := range []struct {
		name    string
		flags   link.XDPAttachFlags
		copyDev bool
	}{
		{"native", link.XDPDriverMode, false},
		{"native with a copy device", link.XDPDriverMode, true},
		{"generic with a copy device", link.XDPGenericMode, true},
	} {
		t.Run(m.name, func(t *testing.T) {
			testTCBumCopyKeepsTheFrameTags(t, newTCBumVlanLive(t, m.flags, m.copyDev))
		})
	}
}

func testTCBumCopyKeepsTheFrameTags(t *testing.T, l *tcBumVlanLive) {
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

// The copies of a frame on a tagged circuit of a tc-mode BD reach the peer
// in generic XDP as in native XDP, with default-deny on and no untagged
// circuit on the port. Through the copy device they do not pass
// vinbero_main again: the stack has moved their tag out of the packet by
// then, so vinbero_main would take them for frames of the port's untagged
// circuit, which default-deny drops, or which another customer's circuit
// {port, 0} with no BD would encapsulate to its own peer.
func TestTCBumCopyOfTaggedCircuitLive(t *testing.T) {
	for _, m := range []struct {
		name  string
		flags link.XDPAttachFlags
	}{{"generic", link.XDPGenericMode}, {"native", link.XDPDriverMode}} {
		t.Run(m.name, func(t *testing.T) {
			l := newTCBumLive(t, m.flags, true)
			ac := uint32(l.ac.Attrs().Index)
			l.e.h.createHeadendL2Entry(ac, tqVlan, l.src, l.segments, l.nsegs, tqBD)
			l.addPeer(tqBD, 0)
			must(t, "ingress VRF of the circuit", l.e.h.mapOps.SetIngressVrf(map[IngressACKey]uint32{
				{Ifindex: ac, VlanId: tqVlan}: 0,
			}))
			must(t, "default-deny", l.e.h.mapOps.SetIngressPolicy(true, true, 0))

			check := func(t *testing.T, src net.HardwareAddr) {
				t.Helper()
				frame := tqFrame(src, [2]uint16{unix.ETH_P_8021Q, tqVlan})
				l.send(t, frame)
				got := l.copies(t, src, 3*time.Second)
				got = append(got, l.copies(t, nil, 200*time.Millisecond)...)
				var n int
				for _, c := range got {
					if !bytes.Equal(c.inner[6:12], src) {
						continue
					}
					n++
					if !c.sid.Equal(net.ParseIP(tqSID)) {
						t.Errorf("a copy went to %s, not to the BD's peer %s", c.sid, tqSID)
						continue
					}
					if c.outerTagged {
						t.Errorf("the SRv6 packet left the uplink with VLAN tag 0x%04x", c.outerTCI)
					}
					if !bytes.Equal(c.inner, frame) {
						t.Errorf("inner frame\n got %x\nwant %x", c.inner, frame)
					}
				}
				if n != 1 {
					t.Errorf("%d copies of the frame reached the uplink, want 1\n%s", n, l.stats())
				}
			}
			t.Run("default-deny", func(t *testing.T) {
				check(t, net.HardwareAddr{0x02, 0xce, 0, 0, 1, 1})
			})

			// Another customer's point-to-point circuit on {port, 0}, to a
			// SID of its own behind the same uplink.
			other, n, err := ParseSegments([]string{"fc00:b10::2"})
			must(t, "segments", err)
			l.e.h.createHeadendL2Entry(ac, 0, l.src, other, n, 0)
			must(t, "ingress VRF of both circuits", l.e.h.mapOps.SetIngressVrf(map[IngressACKey]uint32{
				{Ifindex: ac, VlanId: tqVlan}: 0, {Ifindex: ac, VlanId: 0}: 0,
			}))
			t.Run("untagged circuit of another customer", func(t *testing.T) {
				check(t, net.HardwareAddr{0x02, 0xce, 0, 0, 1, 2})
			})
		})
	}
}

// A tc-mode BUM clone that bpf_clone_redirect does not make is counted in
// BUM_TC_CLONE_FAIL, once per flood peer: here the copy device named to
// the data plane is gone.
func TestTCBumCloneFailIsCountedLive(t *testing.T) {
	l := newTCBumVlanLive(t, link.XDPDriverMode, false)
	l.addPeer(tqBD, 1)
	must(t, "name a copy device that is not there", l.e.h.mapOps.SetTCBumCopyDevice(0x7ffffff0))
	// The CE's own stack sends BUM frames too (MLD, router solicitations),
	// each counted the same way, so the test frame adds at least 2.
	before := l.e.stat("BUM_TC_CLONE_FAIL")
	src := net.HardwareAddr{0x02, 0xce, 0, 0, 0xcf, 0x01}
	l.send(t, tqFrame(src))
	deadline := time.Now().Add(3 * time.Second)
	for l.e.stat("BUM_TC_CLONE_FAIL")-before < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := l.e.stat("BUM_TC_CLONE_FAIL") - before; n < 2 {
		t.Errorf("BUM_TC_CLONE_FAIL rose by %d, want at least 2 (one per flood peer)\n%s", n, l.stats())
	}
}

// A TCP stream to the AC's address is also an unknown unicast flood. Only
// the CE's source MAC is learned. Every remote copy must carry the length
// of its own IPv6 payload, including the one-segment SRH.
func TestTCBumCopyWithGRO(t *testing.T) {
	t.Run("native", func(t *testing.T) {
		testTCBumCopyWithGRO(t, link.XDPDriverMode, "off")
	})
	// Generic XDP runs after GRO. Drop aggregated copies even when the
	// uplink veth could pass them to its peer without segmenting them.
	for _, tso := range []string{"off", "on"} {
		t.Run("generic/tso-"+tso, func(t *testing.T) {
			testTCBumCopyWithGRO(t, link.XDPGenericMode, tso)
		})
	}
}

func testTCBumCopyWithGRO(t *testing.T, mode link.XDPAttachFlags, uplinkTSO string) {
	l := newTCBumVlanLive(t, mode, true)
	addAddr(t, netlinkHandle(t), l.ac, "192.0.2.1/24")
	nsExec(t, l.ce, "ip", "addr", "add", "192.0.2.2/24", "dev", "tq-ce")
	nsExec(t, l.ce, "ip", "neigh", "replace", "192.0.2.1", "lladdr", tqMACac.String(), "dev", "tq-ce", "nud", "permanent")
	// Leave room for the outer headers even on a full-sized segment.
	nsExec(t, l.rm, "ip", "link", "set", "tq-rm", "mtu", "2000")
	up, err := netlink.LinkByName("tq-up")
	must(t, "uplink", err)
	must(t, "uplink MTU", netlink.LinkSetMTU(up, 2000))
	if mode == link.XDPGenericMode {
		nsExec(t, l.ce, "ethtool", "-K", "tq-ce", "tso", "on")
	}
	for _, args := range [][]string{{"-K", "tq-ac", "gro", "on"}, {"-K", "tq-up", "tso", uplinkTSO}} {
		if out, err := exec.Command("ethtool", args...).CombinedOutput(); err != nil {
			t.Fatalf("ethtool %v: %v: %s", args, err, out)
		}
	}

	ln, err := net.Listen("tcp4", "192.0.2.1:0")
	must(t, "listen", err)
	defer ln.Close()
	var conn net.Conn
	l.e.inNS(l.ce, func() {
		conn, err = net.DialTimeout("tcp4", ln.Addr().String(), 3*time.Second)
		must(t, "connect", err)
	})
	defer conn.Close()
	peer, err := ln.Accept()
	must(t, "accept", err)
	defer peer.Close()
	const size = 48 << 10
	must(t, "write deadline", conn.SetWriteDeadline(time.Now().Add(3*time.Second)))
	must(t, "read deadline", peer.SetReadDeadline(time.Now().Add(3*time.Second)))
	before := l.e.stat("BUM_TC_COPY_DROP")
	_, err = conn.Write(make([]byte, size))
	must(t, "write", err)
	_, err = io.CopyN(io.Discard, peer, size)
	must(t, "read", err)

	copies := l.copies(t, nil, 500*time.Millisecond)
	if mode == link.XDPGenericMode {
		after := l.e.stat("BUM_TC_COPY_DROP")
		if after <= before {
			t.Errorf("BUM_TC_COPY_DROP did not rise (before %d, after %d)\n%s", before, after, l.stats())
		}
	}
	seen, copied := 0, 0
	for _, c := range copies {
		ip := c.inner[ethHeaderLen:]
		if !bytes.Equal(c.inner[:6], tqMACac) || len(ip) < 40 || ip[9] != unix.IPPROTO_TCP {
			continue
		}
		seen++
		if want := srhBaseLen + ipv6AddrLen + len(c.inner); c.payloadLen != want {
			t.Fatalf("IPv6 Payload Length = %d, received %d bytes", c.payloadLen, want)
		}
		if len(ip) > 1500 {
			t.Fatalf("unsegmented copy of %d IP bytes", len(ip))
		}
		// Both ends use IPv4 without options. TCP's data offset includes its options.
		copied += len(ip) - 20 - int(ip[20+12]>>4)*4
	}
	if seen == 0 {
		t.Fatalf("no remote TCP copies, expected at least the SYN\n%s", l.stats())
	}
	if mode == link.XDPDriverMode && copied < size {
		t.Fatalf("remote copies carried %d of %d TCP bytes\n%s", copied, size, l.stats())
	}
}
