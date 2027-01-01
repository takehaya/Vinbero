package bpf

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Live traffic over a configured adjacency whose neighbour the node has not
// resolved (src/endpoint/srv6_endpoint_core.h, endpoint_adj_hand_over). The
// node (this package's namespace) runs vinbero_main in native XDP and
// vinbero_tc_ingress on TCX on its uplink al-i. A sender namespace sends to a
// uA SID and, encapsulated with kernel seg6 routes, to an End.X SID with USD
// (with an SRH, and reduced without one). Both SIDs name the adjacency
// fd00:ad::2 in the adjacency namespace; every destination, the shifted DA
// included, is routed by the node to a third namespace (the DA path), so a
// packet that reaches the adjacency went there because of the SID.

const (
	alAdj      = "fd00:ad::2"
	alDAGw     = "fd00:dd::2"
	alSIDuA    = "fd00:aaaa:ffff:cccc:dddd::" // uA fd00:aaaa:ffff:cccc::/64, then a uN
	alShifted  = "fd00:aaaa:dddd::"
	alSIDEndX  = "fd00:1:100::e1"
	alSnd4     = "10.100.1.3"
	alSnd6     = "2001:db8:1::3"
	alSRH6     = "2001:db8:2::3" // encapsulated with an SRH
	alSRH4     = "10.100.2.3"
	alRed6     = "2001:db8:3::3" // encapsulated reduced: no SRH
	alRed4     = "10.100.3.3"
	alSenderLL = "fc00:a1::2"
)

var (
	alMACi = net.HardwareAddr{0x02, 0xa1, 0, 0, 0, 0x01} // node uplink
	alMACs = net.HardwareAddr{0x02, 0xa1, 0, 0, 0, 0x02} // sender
	alMACa = net.HardwareAddr{0x02, 0xa1, 0, 0, 0, 0x03} // node, adjacency side
	alMACb = net.HardwareAddr{0x02, 0xa1, 0, 0, 0, 0x04} // the adjacency
	alMACc = net.HardwareAddr{0x02, 0xa1, 0, 0, 0, 0x05} // node, DA path side
	alMACd = net.HardwareAddr{0x02, 0xa1, 0, 0, 0, 0x06} // the DA path
)

type adjLive struct {
	*decapLive
	adj, dap   netns.NsHandle
	adjH, dapH *netlink.Handle
	adjLink    netlink.Link // al-a, the node's side towards the adjacency
}

func newAdjLive(t *testing.T) *adjLive {
	t.Helper()
	e := &adjLive{decapLive: newLiveNode(t)}
	e.snd, e.sndH = e.makeNS()
	e.adj, e.adjH = e.makeNS()
	e.dap, e.dapH = e.makeNS()
	e.uplink = e.vethTo("al-i", alMACi, "al-s", alMACs, e.snd)
	e.adjLink = e.vethTo("al-a", alMACa, "al-b", alMACb, e.adj)
	daLink := e.vethTo("al-c", alMACc, "al-d", alMACd, e.dap)

	// Replies from the adjacency's side come back on al-a while the node
	// routes those addresses to the DA path. A new namespace inherits the
	// host's IPv4 reverse-path filter, which drops them even in loose mode
	// (TcpExt IPReversePathFilter), so it is off here.
	setSysctl(t, "/proc/sys/net/ipv4/conf/all/rp_filter", "0")
	setSysctl(t, "/proc/sys/net/ipv4/conf/al-a/rp_filter", "0")
	addAddr(t, netlinkHandle(t), e.adjLink, "fd00:ad::1/64")
	addAddr(t, netlinkHandle(t), daLink, "fd00:dd::1/64")
	must(t, "DA path neighbour", netlink.NeighSet(&netlink.Neigh{LinkIndex: daLink.Attrs().Index,
		Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT, IP: net.ParseIP(alDAGw), HardwareAddr: alMACd}))
	// Everything the sender reaches is routed to the DA path: the shifted
	// uA DA and the inner destinations. Replies go back to the sender.
	for _, r := range []struct{ dst, via string }{
		{"fd00:aaaa:dddd::/48", alDAGw}, {"2001:db8:2::/47", alDAGw}, {"10.100.2.0/23", alDAGw},
	} {
		_, dst, _ := net.ParseCIDR(r.dst)
		route := &netlink.Route{LinkIndex: daLink.Attrs().Index, Dst: dst}
		if dst.IP.To4() != nil {
			route.Via = &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: net.ParseIP(r.via)}
		} else {
			route.Gw = net.ParseIP(r.via)
		}
		must(t, "node route "+r.dst, netlink.RouteAdd(route))
	}
	up := e.uplink.Attrs().Index
	must(t, "node route to the sender", netlink.RouteAdd(&netlink.Route{LinkIndex: up, Dst: hostNet(alSnd4), Scope: netlink.SCOPE_LINK}))
	must(t, "node route to the sender", netlink.RouteAdd(&netlink.Route{LinkIndex: up, Dst: hostNet(alSnd6)}))
	for _, ip := range []string{alSnd4, alSnd6} {
		must(t, "node neighbour "+ip, netlink.NeighSet(&netlink.Neigh{LinkIndex: up, Family: familyOf(ip),
			State: netlink.NUD_PERMANENT, IP: net.ParseIP(ip), HardwareAddr: alMACs}))
	}
	e.attach()

	var nh [16]byte
	copy(nh[:], net.ParseIP(alAdj).To16())
	e.h.createSidFunctionUsid("fd00:aaaa:ffff:cccc::/64", actionEndUa, 0, nh, usidBlockLenBytes)
	entry := &SidFunctionEntry{Action: actionEndX, Flavor: flavorUSD}
	must(t, "End.X USD", e.h.mapOps.CreateSidFunction(alSIDEndX+"/128", entry, NewSidAuxNexthop(nh), OwnerRPC))

	e.peer(e.adjH, e.adj, "al-b", alAdj+"/64", alSRH6+"/128", alSRH4+"/32", alRed6+"/128", alRed4+"/32")
	e.peer(e.dapH, e.dap, "al-d", alDAGw+"/64")
	e.adjSender()
	return e
}

func netlinkHandle(t *testing.T) *netlink.Handle {
	h, err := netlink.NewHandle()
	must(t, "netlink handle", err)
	t.Cleanup(h.Close)
	return h
}

// peer brings up a receiving namespace: its addresses, GRO (a native XDP
// redirect into a veth reaches the peer only through the peer's NAPI) and
// the way back to the sender through the node.
func (e *adjLive) peer(h *netlink.Handle, ns netns.NsHandle, name string, cidrs ...string) {
	t := e.t
	t.Helper()
	l, err := h.LinkByName(name)
	must(t, name, err)
	lo, err := h.LinkByName("lo")
	must(t, "lo", err)
	must(t, "lo up", h.LinkSetUp(lo))
	must(t, name+" up", h.LinkSetUp(l))
	addAddr(t, h, l, cidrs[0])
	for _, c := range cidrs[1:] {
		addAddr(t, h, lo, c)
	}
	nsExec(t, ns, "ethtool", "-K", name, "gro", "on")
	for _, d := range []string{"0.0.0.0/0", "::/0"} {
		_, dst, _ := net.ParseCIDR(d)
		must(t, "default "+d, h.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK}))
	}
	for _, ip := range []string{alSnd4, alSnd6} {
		mac := alMACa
		if name == "al-d" {
			mac = alMACc
		}
		must(t, "neighbour "+ip, h.NeighSet(&netlink.Neigh{LinkIndex: l.Attrs().Index, Family: familyOf(ip),
			State: netlink.NUD_PERMANENT, IP: net.ParseIP(ip), HardwareAddr: mac}))
	}
}

// adjSender routes the uA SID plainly and encapsulates the inner
// destinations towards the End.X SID: with an SRH for alSRH*, reduced (one
// SID, no SRH) for alRed*. Offloads are off as in the decap fixture.
func (e *adjLive) adjSender() {
	t := e.t
	t.Helper()
	h := e.sndH
	s, err := h.LinkByName("al-s")
	must(t, "sender link", err)
	lo, err := h.LinkByName("lo")
	must(t, "sender lo", err)
	must(t, "sender lo up", h.LinkSetUp(lo))
	must(t, "sender up", h.LinkSetUp(s))
	addAddr(t, h, s, alSenderLL+"/64")
	addAddr(t, h, lo, alSnd4+"/32")
	addAddr(t, h, lo, alSnd6+"/128")
	for _, sid := range []string{alSIDuA, alSIDEndX} {
		must(t, "sender SID neighbour", h.NeighSet(&netlink.Neigh{LinkIndex: s.Attrs().Index, Family: netlink.FAMILY_V6,
			State: netlink.NUD_PERMANENT, IP: net.ParseIP(sid), HardwareAddr: alMACi}))
		must(t, "sender SID route", h.RouteAdd(&netlink.Route{LinkIndex: s.Attrs().Index, Dst: hostNet(sid)}))
	}
	for dst, mode := range map[string]string{
		"2001:db8:2::/48": "encap", "10.100.2.0/24": "encap",
		"2001:db8:3::/48": "encap.red", "10.100.3.0/24": "encap.red",
	} {
		fam := "-6"
		if net.ParseIP(dst[:len(dst)-3]).To4() != nil {
			fam = "-4"
		}
		nsExec(t, e.snd, "ip", fam, "route", "add", dst, "encap", "seg6", "mode", mode,
			"segs", alSIDEndX, "dev", "al-s", "mtu", "1400")
	}
	nsExec(t, e.snd, "ethtool", "-K", "al-s", "tso", "off", "gso", "off", "tx", "off")
}

// capture records the frames on ifname in ns by destination: their hop
// limit (TTL for IPv4) and, for IPv6, the next header.
type capture struct {
	fd      int
	seen    map[string][]uint8
	nexthdr map[string][]uint8
}

func (e *adjLive) capture(ns netns.NsHandle, ifname string) *capture {
	t := e.t
	t.Helper()
	c := &capture{seen: map[string][]uint8{}, nexthdr: map[string][]uint8{}}
	e.inNS(ns, func() {
		l, err := netlink.LinkByName(ifname)
		must(t, ifname, err)
		proto := int(htons(unix.ETH_P_ALL))
		c.fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, proto)
		must(t, "packet socket", err)
		must(t, "bind", unix.Bind(c.fd, &unix.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: l.Attrs().Index}))
	})
	t.Cleanup(func() { _ = unix.Close(c.fd) })
	return c
}

func (c *capture) drain() {
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			return
		}
		f := buf[:n]
		if len(f) < 14+20 {
			continue
		}
		switch binary.BigEndian.Uint16(f[12:14]) {
		case unix.ETH_P_IPV6:
			if len(f) >= 14+40 {
				dst := net.IP(f[14+24 : 14+40]).String()
				c.seen[dst] = append(c.seen[dst], f[14+7])
				c.nexthdr[dst] = append(c.nexthdr[dst], f[14+6])
			}
		case unix.ETH_P_IP:
			dst := net.IP(f[14+16 : 14+20]).String()
			c.seen[dst] = append(c.seen[dst], f[14+8])
		}
	}
}

// waitFor drains until n frames to dst arrived or wait passed, and returns
// their hop limits.
func (c *capture) waitFor(dst string, n int, wait time.Duration) []uint8 {
	key := net.ParseIP(dst).String()
	deadline := time.Now().Add(wait)
	for {
		c.drain()
		if len(c.seen[key]) >= n || time.Now().After(deadline) {
			return c.seen[key]
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *adjLive) sendUDP(to string, n int) {
	t := e.t
	t.Helper()
	src := alSnd4
	if familyOf(to) == netlink.FAMILY_V6 {
		src = alSnd6
	}
	from := e.listenUDP(e.snd, src)
	for i := 0; i < n; i++ {
		if _, err := from.WriteToUDP([]byte(fmt.Sprintf("datagram %d", i)), &net.UDPAddr{IP: net.ParseIP(to), Port: 9}); err != nil {
			t.Fatalf("send to %s: %v", to, err)
		}
	}
}

func (e *adjLive) forgetAdjacency() {
	e.t.Helper()
	index := e.adjLink.Attrs().Index
	err := netlink.NeighDel(&netlink.Neigh{LinkIndex: index, Family: netlink.FAMILY_V6, IP: net.ParseIP(alAdj)})
	if err != nil && !errors.Is(err, unix.ENOENT) {
		e.t.Fatalf("delete adjacency neighbour: %v\n%s", err, e.dump())
	}
	if neighValid(e.t, index, alAdj) {
		e.t.Fatalf("adjacency neighbour still resolved after deletion\n%s", e.dump())
	}
}

// Each adjacency path, with the node holding no neighbour entry for the
// adjacency: the first packet is handed to tc, which sends it with
// bpf_redirect_neigh to the adjacency and so resolves it; the next packets
// take the XDP redirect. Nothing goes the DA's way. Every packet leaves with
// one hop spent (a uA shift spends the outer hop limit, a USD decap the
// inner one). Before the hand-over, XDP dropped them all and nothing ever
// solicited the adjacency.
func TestAdjacencyNoNeighHandOverLive(t *testing.T) {
	e := newAdjLive(t)
	// What the sender puts behind the outer IPv6 header: the SRH, or for a
	// reduced encapsulation the inner packet itself.
	for _, c := range []struct {
		name, to, arrives, sid string
		outerNext              uint8
	}{
		{"uA", alSIDuA, alShifted, alSIDuA, unix.IPPROTO_UDP},
		{"End.X USD with SRH, IPv6", alSRH6, alSRH6, alSIDEndX, unix.IPPROTO_ROUTING},
		{"End.X USD with SRH, IPv4", alSRH4, alSRH4, alSIDEndX, unix.IPPROTO_ROUTING},
		{"End.X USD without SRH, IPv6", alRed6, alRed6, alSIDEndX, unix.IPPROTO_IPV6},
		{"End.X USD without SRH, IPv4", alRed4, alRed4, alSIDEndX, unix.IPPROTO_IPIP},
	} {
		t.Run(c.name, func(t *testing.T) {
			e.t = t
			e.forgetAdjacency()
			atAdj, atDA, sent := e.capture(e.adj, "al-b"), e.capture(e.dap, "al-d"), e.capture(e.snd, "al-s")
			handed0, tc0, drop0 := e.stat("ADJ_HANDED"), e.stat("ADJ_TC_NEIGH"), e.stat("ADJ_DROP")
			e.sendUDP(c.to, 1)
			if hops := atAdj.waitFor(c.arrives, 1, 5*time.Second); len(hops) != 1 || hops[0] != 63 {
				t.Fatalf("first packet at the adjacency: hop limits %v, want [63]\n%s", hops, e.dump())
			}
			if d1, d2 := e.stat("ADJ_HANDED")-handed0, e.stat("ADJ_TC_NEIGH")-tc0; d1 != 1 || d2 != 1 {
				t.Errorf("first packet: ADJ_HANDED +%d, ADJ_TC_NEIGH +%d, want +1 each", d1, d2)
			}
			if !neighValid(t, e.adjLink.Attrs().Index, alAdj) {
				t.Error("the adjacency is not resolved after the hand-over")
			}
			handed1, redirect1 := e.stat("ADJ_HANDED"), e.stat("REDIRECT")
			e.sendUDP(c.to, 5)
			if hops := atAdj.waitFor(c.arrives, 6, 5*time.Second); len(hops) != 6 {
				t.Fatalf("%d of 6 packets at the adjacency\n%s", len(hops), e.dump())
			} else if !bytes.Equal(hops, []byte{63, 63, 63, 63, 63, 63}) {
				t.Errorf("hop limits at the adjacency %v, want 63 each", hops)
			}
			if d := e.stat("REDIRECT") - redirect1; d != 5 || e.stat("ADJ_HANDED") != handed1 {
				t.Errorf("later packets: REDIRECT +%d (want +5), ADJ_HANDED +%d (want +0)", d, e.stat("ADJ_HANDED")-handed1)
			}
			if got := atDA.waitFor(c.arrives, 1, 200*time.Millisecond); len(got) != 0 {
				t.Errorf("%d packets went the DA's way", len(got))
			}
			if d := e.stat("ADJ_DROP") - drop0; d != 0 {
				t.Errorf("ADJ_DROP +%d", d)
			}
			sent.drain()
			if nh := sent.nexthdr[net.ParseIP(c.sid).String()]; len(nh) == 0 || nh[0] != c.outerNext {
				t.Errorf("the sender's outer next headers %v, want %d (the path under test)", nh, c.outerNext)
			}
		})
	}
}

// A link-local adjacency, named with its egress device al-a: every packet
// of a uA SID and of a classic End.X SID is handed to tc, and
// bpf_redirect_neigh resolves fe80::b on al-a and sends it there, with one
// hop spent. The shifted uA DA and the End.X SID's next segment are routed
// by the node to the DA path, where the packets went before (classic End.X
// passed them to the kernel; uA dropped them).
func TestAdjacencyLinkLocalLive(t *testing.T) {
	e := newAdjLive(t)
	const (
		linkLocal = "fe80::b"
		sidUA     = "fd00:aaaa:ffff:eeee:dddd::" // uA fd00:aaaa:ffff:eeee::/64, then a uN
		sidEndX   = "fd00:1:100::e3"
		next      = "2001:db8:2::77" // the End.X SID's next segment
		inner     = "2001:db8:6::3"  // encapsulated towards End.X by the sender
	)
	nsExec(t, e.adj, "ip", "-6", "addr", "add", linkLocal+"/64", "dev", "al-b", "nodad")
	var nh [16]byte
	copy(nh[:], net.ParseIP(linkLocal).To16())
	oif := uint32(e.adjLink.Attrs().Index)
	must(t, "uA", e.h.mapOps.CreateSidFunction("fd00:aaaa:ffff:eeee::/64", &SidFunctionEntry{Action: actionEndUa},
		SidAuxSetAdjacencyOif(NewSidAuxUsid(nh, usidBlockLenBytes), oif), OwnerRPC))
	must(t, "End.X", e.h.mapOps.CreateSidFunction(sidEndX+"/128", &SidFunctionEntry{Action: actionEndX},
		SidAuxSetAdjacencyOif(NewSidAuxNexthop(nh), oif), OwnerRPC))
	s, err := e.sndH.LinkByName("al-s")
	must(t, "sender link", err)
	for _, sid := range []string{sidUA, sidEndX} {
		must(t, "sender SID neighbour", e.sndH.NeighSet(&netlink.Neigh{LinkIndex: s.Attrs().Index, Family: netlink.FAMILY_V6,
			State: netlink.NUD_PERMANENT, IP: net.ParseIP(sid), HardwareAddr: alMACi}))
		must(t, "sender SID route", e.sndH.RouteAdd(&netlink.Route{LinkIndex: s.Attrs().Index, Dst: hostNet(sid)}))
	}
	nsExec(t, e.snd, "ip", "-6", "route", "add", "2001:db8:6::/48", "encap", "seg6", "mode", "encap",
		"segs", sidEndX+","+next, "dev", "al-s", "mtu", "1400")
	for _, c := range []struct{ name, to, arrives string }{
		{"uA", sidUA, alShifted},
		{"End.X", inner, next},
	} {
		t.Run(c.name, func(t *testing.T) {
			e.t = t
			atAdj, atDA := e.capture(e.adj, "al-b"), e.capture(e.dap, "al-d")
			handed0, tc0 := e.stat("ADJ_HANDED"), e.stat("ADJ_TC_NEIGH")
			e.sendUDP(c.to, 3)
			if hops := atAdj.waitFor(c.arrives, 3, 5*time.Second); !bytes.Equal(hops, []byte{63, 63, 63}) {
				t.Fatalf("hop limits at the adjacency %v, want 63 for each of 3\n%s", hops, e.dump())
			}
			if d1, d2 := e.stat("ADJ_HANDED")-handed0, e.stat("ADJ_TC_NEIGH")-tc0; d1 != 3 || d2 != 3 {
				t.Errorf("ADJ_HANDED +%d, ADJ_TC_NEIGH +%d, want +3 each", d1, d2)
			}
			if got := atDA.waitFor(c.arrives, 1, 200*time.Millisecond); len(got) != 0 {
				t.Errorf("%d packets went the DA's way", len(got))
			}
		})
	}
	if !neighValid(t, e.adjLink.Attrs().Index, linkLocal) {
		t.Error("the node has no neighbour entry for the link-local adjacency")
	}
}

// A TCP flow through End.X USD whose adjacency the node forgets before
// each burst. GRO on the uplink merges the decapsulated segments that
// carry the same hand-over, tc hands each merged skb to bpf_redirect_neigh,
// and every byte arrives at the far end of the adjacency.
func TestAdjacencyHandOverTCPWithGRO(t *testing.T) {
	e := newAdjLive(t)
	if out, err := exec.Command("ethtool", "-K", "al-i", "gro", "on").CombinedOutput(); err != nil {
		t.Fatalf("GRO on the uplink: %v: %s", err, out)
	}
	var ln net.Listener
	e.inNS(e.adj, func() {
		var err error
		ln, err = net.Listen("tcp4", alSRH4+":0")
		must(t, "listen", err)
	})
	t.Cleanup(func() { _ = ln.Close() })
	var conn net.Conn
	e.inNS(e.snd, func() {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(alSnd4)}, Timeout: 5 * time.Second}
		var err error
		conn, err = d.Dial("tcp4", ln.Addr().String())
		must(t, "connect", err)
	})
	t.Cleanup(func() { _ = conn.Close() })
	peer, err := ln.Accept()
	must(t, "accept", err)
	t.Cleanup(func() { _ = peer.Close() })

	data := make([]byte, 16<<20)
	_, _ = rand.Read(data)
	handed0, tc0 := e.stat("ADJ_HANDED"), e.stat("ADJ_TC_NEIGH")
	got := transferGROBursts(t, conn, peer, data, e.forgetAdjacency, e.dump)
	if !bytes.Equal(got, data) {
		t.Fatalf("the far end read different bytes\n%s", e.dump())
	}
	handed, tc := e.stat("ADJ_HANDED")-handed0, e.stat("ADJ_TC_NEIGH")-tc0
	t.Logf("%d segments handed over, %d skbs to bpf_redirect_neigh", handed, tc)
	if tc == 0 {
		t.Fatalf("nothing went through the hand-over\n%s", e.dump())
	}
	if tc >= handed {
		t.Fatalf("GRO merged no handed-over segments\n%s", e.dump())
	}
}

// Under RTNL contention a timed deletion can finish after the entire transfer.
// On the same connection, wait for forget to verify the neighbour is unresolved
// before each burst and drain that burst before deleting the entry again.
func transferGROBursts(t *testing.T, conn, peer net.Conn, data []byte, forget func(), dump func() string) []byte {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	must(t, "write deadline", conn.SetWriteDeadline(deadline))
	must(t, "read deadline", peer.SetReadDeadline(deadline))
	got := make([]byte, len(data))
	const burst = 1 << 20
	for off := 0; off < len(data); off += burst {
		forget()
		end := min(off+burst, len(data))
		written := make(chan error, 1)
		go func() {
			n, err := conn.Write(data[off:end])
			if err == nil && n != end-off {
				err = io.ErrShortWrite
			}
			written <- err
		}()
		_, readErr := io.ReadFull(peer, got[off:end])
		if readErr != nil {
			_ = conn.Close()
		}
		if writeErr := <-written; readErr != nil || writeErr != nil {
			t.Fatalf("burst at %d: read %v, write %v\n%s", off, readErr, writeErr, dump())
		}
	}
	return got
}

type groBurstWriter struct {
	net.Conn
	writes int
}

func (c *groBurstWriter) Write(p []byte) (int, error) {
	c.writes++
	return c.Conn.Write(p)
}

// Let any runnable writer reach the pipe while neighbour deletion is
// blocked, as it can be on RTNL. Only earlier bursts may have started.
func TestGROBurstsWaitForNeighbourDeletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer func() { _ = conn.Close() }()
		defer func() { _ = peer.Close() }()
		writer := &groBurstWriter{Conn: conn}
		deletions := 0
		forget := func() {
			synctest.Wait()
			if writer.writes != deletions {
				t.Fatalf("%d writes after %d completed deletions", writer.writes, deletions)
			}
			deletions++
		}
		transferGROBursts(t, writer, peer, make([]byte, 2<<20), forget, func() string { return "" })
		if deletions < 2 || writer.writes != deletions {
			t.Fatalf("got %d writes and %d deletions, want a deletion before each burst", writer.writes, deletions)
		}
	})
}

// dump describes the fixture for a failure message: the non-zero counters
// and the node's neighbours and routes.
func (e *adjLive) dump() string {
	var b bytes.Buffer
	if all, err := e.h.mapOps.ReadStats(); err == nil {
		for _, s := range all {
			if s.Packets != 0 {
				fmt.Fprintf(&b, "%s=%d ", s.Name, s.Packets)
			}
		}
	}
	b.WriteString("\n")
	for _, c := range [][]string{{"ip", "neigh", "show"}, {"ip", "-6", "route", "show"}, {"ip", "-s", "link", "show", "al-a"}} {
		out, _ := exec.Command(c[0], c[1:]...).CombinedOutput()
		fmt.Fprintf(&b, "$ %s\n%s", c, out)
	}
	return b.String()
}
