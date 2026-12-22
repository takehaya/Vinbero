package cni

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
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

func setBridgeSTP(t *testing.T, br netlink.Link, on uint32) {
	t.Helper()
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(br.Attrs().Index)
	req.AddData(msg)
	info := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
	info.AddRtAttr(nl.IFLA_INFO_KIND, nl.NonZeroTerminated("bridge"))
	info.AddRtAttr(nl.IFLA_INFO_DATA, nil).AddRtAttr(nl.IFLA_BR_STP_STATE, nl.Uint32Attr(on))
	req.AddData(info)
	if _, err := req.Execute(unix.NETLINK_ROUTE, 0); err != nil {
		t.Fatalf("set STP to %d: %v", on, err)
	}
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

func (e *isolationEnv) frames() []podFrame {
	lldp := net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	lacp := net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x02}
	stp := net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	zero, pod := netip.IPv4Unspecified(), netip.MustParseAddr("10.200.1.5")
	pod6 := netip.MustParseAddr("2001:db8:1::5")
	all := netip.MustParseAddr("255.255.255.255")
	return []podFrame{
		{"zero source to broadcast", bcast, zero, all, false},
		{"zero source to all hosts", net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}, zero, netip.MustParseAddr("224.0.0.1"), false},
		{"to the bridge's MAC", e.br.Attrs().HardwareAddr, pod, e.nodeIP, false},
		{"IPv6 to the bridge's MAC", e.br.Attrs().HardwareAddr, pod6, e.node6, false},
		{"node address over the LLDP group", lldp, pod, e.nodeIP, false},
		{"node address over the LLDP group, priority tag", lldp, pod, e.nodeIP, true},
		{"node address over the LACP group", lacp, pod, e.nodeIP, false},
		{"zero source to broadcast over the LLDP group", lldp, zero, all, false},
		{"IPv6 over the LLDP group", lldp, pod6, e.node6, false},
		{"node address over the STP group", stp, pod, e.nodeIP, false},
	}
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

// No frame of an L2 pod reaches the node's IP stack once ADD has hardened
// the bridge and the port, whatever addresses it has, and the bridge still
// carries the pod's frames to the other pods.
func TestL2PodDoesNotReachTheNode(t *testing.T) {
	e := newIsolationEnv(t)
	k := kernelNetops{}
	for _, f := range e.frames() {
		if !e.reaches(t, f, 2*time.Second) {
			t.Errorf("control: %s does not reach the node without the isolation", f.name)
		}
	}
	if err := k.CheckBridgeHardening("br-l2", 0); err == nil {
		t.Error("CheckBridgeHardening passed before HardenBridge")
	}
	for range 2 { // every ADD hardens the bridge again
		if err := k.HardenBridge("br-l2", 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.CheckBridgeHardening("br-l2", 0); err != nil {
		t.Error(err)
	}
	// The filter alone is missing.
	if err := netlink.QdiscDel(&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: e.br.Attrs().Index, Parent: netlink.HANDLE_CLSACT, Handle: netlink.MakeHandle(0xffff, 0),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckBridgeHardening("br-l2", 0); err == nil || !strings.Contains(err.Error(), inputDropName) {
		t.Errorf("CheckBridgeHardening without the filter = %v", err)
	}
	runAllLocked(t, 4, func() error { return kernelNetops{}.HardenBridge("br-l2", 0) })
	if filters, err := netlink.FilterList(e.br, netlink.HANDLE_MIN_INGRESS); err != nil || len(filters) != 1 {
		t.Errorf("filters on the bridge = %v, %v; want one", filters, err)
	}
	for _, port := range e.ports {
		if err := k.ForwardReservedGroups(port); err != nil {
			t.Fatal(err)
		}
		if err := k.CheckL2Host(port, "br-l2"); err != nil {
			t.Error(err)
		}
	}
	for _, f := range e.frames() {
		if e.reaches(t, f, 200*time.Millisecond) {
			t.Errorf("%s reaches the node", f.name)
		}
	}
	// With STP on, the bridge keeps the STP group to itself but for the
	// port's setting.
	setBridgeSTP(t, e.br, 1)
	port, err := netlink.LinkByName(e.ports[0])
	if err != nil {
		t.Fatal(err)
	}
	if state, err := bridgePortAttr(port, nl.IFLA_BRPORT_STATE); err != nil || len(state) != 1 || state[0] != 3 {
		t.Fatalf("port state with STP on = %v, %v; want forwarding (3)", state, err)
	}
	for _, f := range e.frames() {
		if e.reaches(t, f, 200*time.Millisecond) {
			t.Errorf("%s reaches the node with STP on", f.name)
		}
	}
	setBridgeSTP(t, e.br, 0)

	// Pod to pod, over the same bridge.
	other, err := inNetns(e.podNS, func() (int, error) {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
		if err != nil {
			return 0, err
		}
		l, err := netlink.LinkByName("net2")
		if err != nil {
			return 0, err
		}
		return fd, unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: l.Attrs().Index, Protocol: htons(unix.ETH_P_ALL)})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(other) }()
	for _, f := range e.frames() {
		if f.dstMAC[0]&1 == 0 {
			continue // to the bridge itself
		}
		e.seq++
		want := fmt.Sprintf("frame-%d", e.seq)
		e.send(t, "net1", f.build(want))
		if !receives(t, other, want, time.Second) {
			t.Errorf("%s does not reach the other pod", f.name)
		}
	}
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

// runAllLocked runs fn n times at once in the calling thread's namespace.
func runAllLocked(t *testing.T, n int, fn func() error) {
	t.Helper()
	ns := fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())
	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := inNetns(ns, func() (struct{}, error) { return struct{}{}, fn() })
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// A port that DEL takes down in its bridge hands nothing to the node any
// more, also once it has left the bridge.
func TestL2PortDownDuringTeardown(t *testing.T) {
	e := newIsolationEnv(t)
	k := kernelNetops{}
	port, err := netlink.LinkByName(e.ports[0])
	if err != nil {
		t.Fatal(err)
	}
	release := func() {
		t.Helper()
		if err := netlink.LinkSetNoMaster(port); err != nil {
			t.Fatal(err)
		}
	}
	toPort := podFrame{"to the port's MAC", port.Attrs().HardwareAddr, netip.MustParseAddr("10.200.1.5"), e.nodeIP, false}
	release()
	if !e.reaches(t, toPort, 2*time.Second) {
		t.Error("control: a port that is up and out of its bridge does not hand the frame to the node")
	}
	if err := netlink.LinkSetMaster(port, e.br); err != nil {
		t.Fatal(err)
	}
	if err := k.ForwardReservedGroups(e.ports[0]); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckL2Host(e.ports[0], "br-l2"); err != nil {
		t.Error(err)
	}
	if err := k.LinkDown(e.ports[0]); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckL2Host(e.ports[0], "br-l2"); err == nil || !strings.Contains(err.Error(), "is down") {
		t.Errorf("CheckL2Host of a port that is down = %v", err)
	}
	for _, where := range []string{"in its bridge", "out of its bridge"} {
		for _, f := range append(e.frames(), toPort) {
			if e.reaches(t, f, 50*time.Millisecond) {
				t.Errorf("%s reaches the node from a port that is down %s", f.name, where)
			}
		}
		release()
	}
	if err := k.LinkDown("vbnosuchlink"); err != nil {
		t.Errorf("LinkDown of a missing interface: %v", err)
	}
}

// Devices that are not what their name says are left alone.
func TestL2LeavesOtherDevicesAlone(t *testing.T) {
	_ = withHostAndPodNetns(t)
	k := kernelNetops{}
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "taken"}}); err != nil {
		t.Fatal(err)
	}
	l, err := netlink.LinkByName("taken")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	if err := k.HardenBridge("taken", 0); err == nil || !strings.Contains(err.Error(), "not a bridge") {
		t.Errorf("HardenBridge of a dummy = %v", err)
	}
	if dropped, err := bridgeInputDropped(l); err != nil || dropped {
		t.Errorf("filter on a device that is no bridge: %v, %v", dropped, err)
	}
	if err := k.LinkDown("taken"); err != nil {
		t.Error(err)
	}
	if l, err = netlink.LinkByName("taken"); err != nil || l.Attrs().Flags&net.FlagUp == 0 {
		t.Errorf("LinkDown took a device down that is no veth: %v", err)
	}

	// A bridge made again under the name of the one vinberod has is left
	// alone too: vinberod still watches and redirects to the old ifindex.
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}}); err != nil {
		t.Fatal(err)
	}
	br, err := netlink.LinkByName("br-l2")
	if err != nil {
		t.Fatal(err)
	}
	old := uint32(br.Attrs().Index)
	if err := netlink.LinkDel(br); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}}); err != nil {
		t.Fatal(err)
	}
	if br, err = netlink.LinkByName("br-l2"); err != nil || uint32(br.Attrs().Index) == old {
		t.Fatalf("bridge made again: %v, ifindex %d", err, old)
	}
	if err := k.HardenBridge("br-l2", old); err == nil || !strings.Contains(err.Error(), "made again outside Vinbero") {
		t.Errorf("HardenBridge of a bridge made again = %v", err)
	}
	if dropped, err := bridgeInputDropped(br); err != nil || dropped {
		t.Errorf("filter on a bridge made again: %v, %v", dropped, err)
	}
	if err := k.CheckBridgeHardening("br-l2", old); err == nil || !strings.Contains(err.Error(), "made again outside Vinbero") {
		t.Errorf("CheckBridgeHardening of a bridge made again = %v", err)
	}
	if err := k.HardenBridge("br-l2", uint32(br.Attrs().Index)); err != nil {
		t.Fatalf("HardenBridge of the bridge vinberod has: %v", err)
	}
	if err := k.CheckBridgeHardening("br-l2", uint32(br.Attrs().Index)); err != nil {
		t.Errorf("CheckBridgeHardening of the bridge vinberod has: %v", err)
	}
	if err := netlink.LinkDel(br); err != nil {
		t.Fatal(err)
	}

	// A filter of somebody else in the same place stays, and ADD fails.
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}}); err != nil {
		t.Fatal(err)
	}
	if br, err = netlink.LinkByName("br-l2"); err != nil {
		t.Fatal(err)
	}
	if err := dropBridgeInput(br); err != nil {
		t.Fatal(err)
	}
	filters, err := netlink.FilterList(br, netlink.HANDLE_MIN_INGRESS)
	if err != nil || len(filters) != 1 {
		t.Fatalf("filters = %v, %v", filters, err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prog.Close() }()
	other := *filters[0].(*netlink.BpfFilter)
	other.Fd, other.Name = prog.FD(), "somebody_else"
	if err := netlink.FilterReplace(&other); err != nil {
		t.Fatal(err)
	}
	if err := k.HardenBridge("br-l2", 0); !errors.Is(err, unix.EEXIST) {
		t.Errorf("HardenBridge over another filter = %v, want EEXIST", err)
	}
	if filters, err = netlink.FilterList(br, netlink.HANDLE_MIN_INGRESS); err != nil || len(filters) != 1 || filters[0].(*netlink.BpfFilter).Name != "somebody_else" {
		t.Errorf("filters after it = %v, %v", filters, err)
	}
}
