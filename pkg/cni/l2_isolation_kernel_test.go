package cni

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const isolationPort = 5005

// isolationEnv is a node with a bridge domain of two pods and a UDP service
// on the wildcard address.
type isolationEnv struct {
	podNS string
	br    netlink.Link
	// ports are the host veths of the pod interfaces net1 and net2.
	ports  [2]string
	nodeIP netip.Addr
	node6  netip.Addr
	// svc4 and svc6 are the service's sockets, on the wildcard addresses.
	svc4, svc6 int
	seq        int
}

func newIsolationEnv(t *testing.T) *isolationEnv {
	t.Helper()
	e := &isolationEnv{
		podNS:  withHostAndPodNetns(t),
		nodeIP: netip.MustParseAddr("192.0.2.1"), node6: netip.MustParseAddr("2001:db8::1"),
	}
	// The weakest settings a node can have: only the isolation protects it.
	for _, c := range []string{"all", "default"} {
		for k, v := range map[string]string{"ipv4/conf/" + c + "/rp_filter": "0", "ipv6/conf/" + c + "/accept_dad": "0", "ipv6/conf/" + c + "/forwarding": "1"} {
			if err := os.WriteFile("/proc/sys/net/"+k, []byte(v), 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, l := range []netlink.Link{
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "node0"}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}},
	} {
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	node0, err := netlink.LinkByName("node0")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"192.0.2.1/24", "2001:db8::1/64"} {
		addr, _ := netlink.ParseAddr(a)
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(node0, addr); err != nil {
			t.Fatal(err)
		}
	}
	br, err := netlink.LinkByName("br-l2")
	if err != nil {
		t.Fatal(err)
	}
	k := kernelNetops{}
	for i, ifName := range []string{"net1", "net2"} {
		host, tmp := vethNames("iso", ifName)
		if _, err := k.CreateVeth(e.podNS, ifName, host, tmp, 1422); err != nil {
			t.Fatal(err)
		}
		l, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetMaster(l, br); err != nil {
			t.Fatal(err)
		}
		if err := k.LinkUp(host); err != nil {
			t.Fatal(err)
		}
		if err := k.ConfigurePodL2(PodL2Config{Netns: e.podNS, IfName: ifName, Address: netip.MustParsePrefix(fmt.Sprintf("10.20%d.1.5/24", i))}); err != nil {
			t.Fatal(err)
		}
		e.ports[i] = host
	}
	waitOperUp(t, e.ports[0], e.ports[1])
	// The bridge has taken a port's MAC.
	if e.br, err = netlink.LinkByName("br-l2"); err != nil {
		t.Fatal(err)
	}
	e.svc4 = listenUDP(t, unix.AF_INET, &unix.SockaddrInet4{Port: isolationPort})
	e.svc6 = listenUDP(t, unix.AF_INET6, &unix.SockaddrInet6{Port: isolationPort})
	return e
}

// listenUDP opens a UDP socket. net.ListenUDP does not do for IPv6: it takes
// a namespace whose lo is down for one without IPv6.
func listenUDP(t *testing.T, family int, addr unix.Sockaddr) int {
	t.Helper()
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if family == unix.AF_INET6 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Bind(fd, addr); err != nil {
		t.Fatal(err)
	}
	return fd
}

// podFrame is one way a pod can address a frame to the node.
type podFrame struct {
	name     string
	dstMAC   net.HardwareAddr
	src, dst netip.Addr
	// tagged puts a priority tag (VLAN 0) on the frame, which the kernel
	// takes off again.
	tagged bool
}

// build returns the frame, a UDP packet to the service with payload.
func (f podFrame) build(payload string) []byte {
	udp := binary.BigEndian.AppendUint16(nil, 40000)
	udp = binary.BigEndian.AppendUint16(udp, isolationPort)
	udp = binary.BigEndian.AppendUint16(udp, uint16(8+len(payload)))
	udp = append(udp, 0, 0)
	udp = append(udp, payload...)
	addrs := append(f.src.AsSlice(), f.dst.AsSlice()...)
	pseudo := onesSum(append(addrs, 0, unix.IPPROTO_UDP, udp[4], udp[5]), 0)
	binary.BigEndian.PutUint16(udp[6:], foldSum(onesSum(udp, pseudo)))

	frame := append(append([]byte{}, f.dstMAC...), 0x02, 0x00, 0x5e, 0x10, 0x20, 0x40)
	if f.tagged {
		frame = append(frame, 0x81, 0x00, 0x00, 0x00)
	}
	if f.dst.Is6() {
		frame = append(frame, 0x86, 0xdd, 0x60, 0, 0, 0)
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(udp)))
		frame = append(frame, unix.IPPROTO_UDP, 64)
		frame = append(frame, addrs...)
		return append(frame, udp...)
	}
	ip := []byte{0x45, 0}
	ip = binary.BigEndian.AppendUint16(ip, uint16(20+len(udp)))
	ip = append(ip, 0, 0, 0, 0, 64, unix.IPPROTO_UDP, 0, 0)
	ip = append(ip, addrs...)
	binary.BigEndian.PutUint16(ip[10:], foldSum(onesSum(ip, 0)))
	return append(append(append(frame, 0x08, 0x00), ip...), udp...)
}

func foldSum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// send sends the frame out of the pod's interface.
func (e *isolationEnv) send(t *testing.T, ifName string, frame []byte) {
	t.Helper()
	_, err := inNetns(e.podNS, func() (struct{}, error) {
		l, err := netlink.LinkByName(ifName)
		if err != nil {
			return struct{}{}, err
		}
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return struct{}{}, err
		}
		defer func() { _ = unix.Close(fd) }()
		return struct{}{}, unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: l.Attrs().Index, Halen: 6})
	})
	if err != nil {
		t.Fatalf("send from %s: %v", ifName, err)
	}
}

// reaches sends the frame from net1 and reports whether the node's UDP
// service receives it.
func (e *isolationEnv) reaches(t *testing.T, f podFrame, wait time.Duration) bool {
	t.Helper()
	e.seq++
	want := fmt.Sprintf("frame-%d", e.seq)
	e.send(t, "net1", f.build(want))
	svc := e.svc4
	if f.dst.Is6() {
		svc = e.svc6
	}
	return receives(t, svc, want, wait)
}

// receives reads from fd for at most wait, until what it reads ends with
// want.
func receives(t *testing.T, fd int, want string, wait time.Duration) bool {
	t.Helper()
	buf := make([]byte, 2048)
	for deadline := time.Now().Add(wait); ; {
		left := unix.NsecToTimeval(int64(max(time.Until(deadline), time.Millisecond)))
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &left); err != nil {
			t.Fatal(err)
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == nil && bytes.HasSuffix(buf[:n], []byte(want)) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// A port that DEL has taken down hands nothing to the node any more, also
// once it is out of its bridge.
func TestL2PortDownDuringTeardown(t *testing.T) {
	e := newIsolationEnv(t)
	k := kernelNetops{}
	port, err := netlink.LinkByName(e.ports[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNoMaster(port); err != nil {
		t.Fatal(err)
	}
	toPort := podFrame{"to the port's MAC", port.Attrs().HardwareAddr, netip.MustParseAddr("10.200.1.5"), e.nodeIP, false}
	if !e.reaches(t, toPort, 2*time.Second) {
		t.Error("control: a port that is up and out of its bridge does not hand the frame to the node")
	}
	if err := k.LinkDown(e.ports[0]); err != nil {
		t.Fatal(err)
	}
	if e.reaches(t, toPort, 200*time.Millisecond) {
		t.Error("a port that is down hands the frame to the node")
	}
	if err := k.LinkDown("vbnosuchlink"); err != nil {
		t.Errorf("LinkDown of a missing interface: %v", err)
	}
}
