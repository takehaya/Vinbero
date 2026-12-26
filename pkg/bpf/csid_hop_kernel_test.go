package bpf

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A sender on a veth sends one probe through vinbero_main. Only the
// shifted destination has a route on the node.
func csidHopProbe(t *testing.T) (*decapLive, int, int, []byte) {
	t.Helper()
	e := newLiveNode(t)
	e.snd, e.sndH = e.makeNS()
	e.uplink = e.vethTo("dl-i", dlMACi, "dl-s", dlMACs, e.snd)
	s, err := e.sndH.LinkByName("dl-s")
	must(t, "sender", err)
	must(t, "sender up", e.sndH.LinkSetUp(s))
	addAddr(t, e.sndH, s, dlSnd6+"/64")
	addAddr(t, netlinkHandle(t), e.uplink, "2001:db8:1::1/64")
	idx := e.uplink.Attrs().Index
	must(t, "sender neighbour", netlink.NeighSet(&netlink.Neigh{LinkIndex: idx, Family: unix.AF_INET6, State: netlink.NUD_PERMANENT, IP: net.ParseIP(dlSnd6), HardwareAddr: dlMACs}))
	must(t, "next hop", netlink.RouteAdd(&netlink.Route{LinkIndex: idx, Dst: hostNet("fd10:1:c::")}))
	e.h.createSidFunctionUsid("fd10:1:a::/48", actionEndUn, 0, [16]byte{}, 4)
	e.attach()
	fd, ifidx := rhPacketSocket(t, e, e.snd, "dl-s")
	pkt, err := buildUsidIPv6Packet(net.ParseIP(dlSnd6), net.ParseIP("fd10:1:a:c::"), 1)
	must(t, "probe", err)
	copy(pkt, dlMACi)
	copy(pkt[6:], dlMACs)
	return e, fd, ifidx, pkt
}

func TestCSIDHopTimeExceeded(t *testing.T) {
	e, fd, ifidx, pkt := csidHopProbe(t)
	must(t, "send probe", unix.Sendto(fd, pkt, 0, &unix.SockaddrLinklayer{Ifindex: ifidx, Halen: 6}))
	const icmp = ethHeaderLen + ipv6HeaderLen
	const quote = icmp + 8
	reply := rhRecv(t, fd, func(f []byte) bool {
		return len(f) >= quote+ipv6HeaderLen && f[ethHeaderLen+6] == unix.IPPROTO_ICMPV6 && f[icmp] == 3 && f[icmp+1] == 0
	})
	if reply == nil {
		t.Fatalf("no Time Exceeded, HOP_LIMIT_PASS=%d HOP_LIMIT_DROP=%d", e.stat("HOP_LIMIT_PASS"), e.stat("HOP_LIMIT_DROP"))
	}
	if got := net.IP(reply[quote+24 : quote+40]); !got.Equal(net.ParseIP("fd10:1:c::")) || reply[quote+7] != 1 {
		t.Fatalf("quoted DA %v HL %d, want fd10:1:c:: HL 1", got, reply[quote+7])
	}
	if got := net.IP(reply[ethHeaderLen+8 : ethHeaderLen+24]); !got.Equal(net.ParseIP("2001:db8:1::1")) || e.stat("HOP_LIMIT_PASS") != 1 {
		t.Fatalf("reply source %v, HOP_LIMIT_PASS=%d", got, e.stat("HOP_LIMIT_PASS"))
	}
}
