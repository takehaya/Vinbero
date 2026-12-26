package cni

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/containernetworking/cni/pkg/skel"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The headend encapsulates what a pod sends, in XDP on the pod's host veth.
// Whatever checksum the pod leaves for the device to finish stays
// unfinished in the bytes on the underlay: a NIC there cannot find the inner
// transport header, and the receiving pod drops the packet. A veth underlay
// hides this, since the receiving stack trusts the skb's checksum state, so
// these tests read the bytes off the underlay and check the inner checksums
// themselves.
//
// Topology: pod (net1, made by ADD's veth step) -- node (host veth with the
// headend in generic XDP, the default deviceMode; csdp-ul0) -- wire
// (csdp-ul1, where an AF_PACKET socket reads the encapsulated frames, and
// which decapsulates with seg6local End.DX4/End.DX6) -- rcv (the receiver
// addresses, behind csdp-r0/csdp-r1). End.DX6 does not deliver locally, so
// the receivers sit one hop further. Replies go back as plain IP.

const (
	csdpPodV4  = "10.100.1.5"
	csdpPodV6  = "fd10:1::5"
	csdpNodeV6 = "fd00:99::1"
	csdpWireV6 = "fd00:99::2"
	csdpNodeV4 = "192.168.99.1"
	csdpWireV4 = "192.168.99.2"
	csdpR0V4   = "192.168.98.1"
	csdpR1V4   = "192.168.98.2"
	csdpR0V6   = "fd00:98::1"
	csdpR1V6   = "fd00:98::2"
	csdpUDP    = 9100
	csdpTCP    = 9101
)

// csdpTarget is one receiver address, the SID its headend entry carries and
// the encapsulation that entry uses.
type csdpTarget struct {
	dst   string
	sid   string
	encap string
	mode  vinberov1.Srv6HeadendBehavior
}

var csdpTargets = []csdpTarget{
	{"10.100.2.2", "fc00:2::42", "H.Encaps", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS},
	{"10.100.2.3", "fc00:2::43", "H.Encaps.Red", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED},
	{"fd10:2::2", "fc00:2::62", "H.Encaps", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS},
	{"fd10:2::3", "fc00:2::63", "H.Encaps.Red", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED},
}

// TestKernelEncapInnerChecksum sends UDP and TCP from a pod through the
// headend, for IPv4 and IPv6 inner packets and both encapsulations, and
// checks every inner checksum on the underlay. With the default network
// configuration all are complete. With txChecksumOffload the pod leaves them
// to the device and they reach the underlay unfinished: that subtest is the
// checker's positive control and shows what the opt-out costs on a NIC.
func TestKernelEncapInnerChecksum(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("txChecksumOffload=%v", keep), func(t *testing.T) {
			env := newCsdpEnv(t, keep)
			for _, tg := range csdpTargets {
				env.sendUDP(t, tg.dst, 3)
				env.sendTCP(t, tg.dst, 3000)
			}
			frames := env.capture.stop(t)
			sum := summarize(frames)
			t.Logf("inner checksums on the underlay:\n%s", sum.String())
			for _, tg := range csdpTargets {
				for _, proto := range []string{"UDP", "TCP"} {
					k := csdpKey{tg.encap, familyOf(tg.dst), proto}
					c := sum[k]
					if c.ok+c.partial == 0 {
						t.Errorf("%v: no frame captured", k)
						continue
					}
					if !keep && c.partial > 0 {
						t.Errorf("%v: %d of %d frames left the headend with an unfinished inner checksum", k, c.partial, c.ok+c.partial)
					}
					if keep && proto == "UDP" && c.partial == 0 {
						t.Errorf("%v: offload kept but no unfinished checksum seen: the checker is blind", k)
					}
				}
			}
		})
	}
}

// TestKernelEncapPodTSO writes 64 KiB over TCP from the pod and reports the
// largest frame on the underlay and whether the transfer completed, with the
// pod's offload kept (TSO on) and turned off (the default).
func TestKernelEncapPodTSO(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("txChecksumOffload=%v", keep), func(t *testing.T) {
			env := newCsdpEnv(t, keep)
			before := env.tcpCounters(t)
			env.sendTCP(t, csdpTargets[0].dst, 64<<10)
			frames := env.capture.stop(t)
			counters := env.tcpCounters(t)
			for name, v := range before {
				counters[name] -= v
			}
			retrans := counters["RetransSegs"]
			maxLen, n := 0, 0
			for _, f := range frames {
				if f.proto == "TCP" {
					n++
					maxLen = max(maxLen, f.frameLen)
				}
			}
			t.Logf("64 KiB: %d TCP frames on the underlay, largest %d bytes, TCP counters %v", n, maxLen, counters)
			if maxLen > 1514 {
				t.Errorf("a %d-byte frame left on a 1500-byte underlay", maxLen)
			}
			// A tail loss probe can repeat data or a FIN before the ACK
			// reaches the pod. Even a real loss after the underlay tap
			// shows up twice there. In this single connection, require
			// the receiver to have seen a duplicate for every retransmit.
			if !keep && retrans != counters["TCPDSACKOldSent"] {
				t.Errorf("TSO off: pod retransmissions (%d) differ from receiver duplicate reports (%d)", retrans, counters["TCPDSACKOldSent"])
			}
		})
	}
}

type csdpEnv struct {
	podNS, wireNS, rcvNS string
	capture              *csdpCapture
}

func newCsdpEnv(t *testing.T, keepOffload bool) *csdpEnv {
	t.Helper()
	env := newCsdpNode(t, keepOffload)
	env.wireNS = newNamedNetns(t, fmt.Sprintf("vbcni-wire-%d", os.Getpid()))
	env.rcvNS = newNamedNetns(t, fmt.Sprintf("vbcni-rcv-%d", os.Getpid()))
	ulMAC := env.addUnderlay(t)
	ul0 := mustLink(t, nil, "csdp-ul0")
	r1MAC := env.addReceiver(t)
	env.addWire(t, ul0.Attrs().HardwareAddr, r1MAC)
	// The SIDs via the wire with a permanent neighbour, so the headend's FIB
	// lookup resolves and it redirects.
	mustRoute(t, nil, &netlink.Route{LinkIndex: ul0.Attrs().Index, Dst: mustCIDR("fc00:2::/48"), Gw: net.ParseIP(csdpWireV6)})
	mustNeigh(t, nil, ul0.Attrs().Index, csdpWireV6, ulMAC)
	env.capture = startCapture(t, env.wireNS, "csdp-ul1")
	return env
}

// newCsdpNode makes the pod and the node: the pod's veth, the routes back
// to the pod, and the headend entries with the program in generic XDP on
// the host veth. The route to the SIDs is the caller's.
func newCsdpNode(t *testing.T, keepOffload bool) *csdpEnv {
	t.Helper()
	podNS := withHostAndPodNetns(t)
	// Replies come back over the underlay from addresses the node has no
	// route to, so no reverse-path filter (a new namespace may inherit one).
	for f, v := range map[string]string{
		"ipv6/conf/all/forwarding": "1", "ipv6/conf/default/forwarding": "1", "ipv4/ip_forward": "1",
		"ipv4/conf/all/rp_filter": "0", "ipv4/conf/default/rp_filter": "0",
	} {
		if err := os.WriteFile("/proc/sys/net/"+f, []byte(v), 0); err != nil {
			t.Skipf("cannot set %s: %v", f, err)
		}
	}
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("cannot load the BPF collection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	env := &csdpEnv{podNS: podNS}
	host, podMAC := env.addPod(t, keepOffload)
	hostLink := mustLink(t, nil, host)
	mustRoute(t, nil, &netlink.Route{LinkIndex: hostLink.Attrs().Index, Dst: hostPrefix(csdpPodV4)})
	mustRoute(t, nil, &netlink.Route{LinkIndex: hostLink.Attrs().Index, Dst: hostPrefix(csdpPodV6)})
	mustNeigh(t, nil, hostLink.Attrs().Index, csdpPodV4, podMAC)
	mustNeigh(t, nil, hostLink.Attrs().Index, csdpPodV6, podMAC)

	ops := bpf.NewMapOperations(objs)
	src, _ := bpf.ParseIPv6(csdpNodeV6)
	for _, tg := range csdpTargets {
		segs, n, err := bpf.ParseSegments([]string{tg.sid})
		if err != nil {
			t.Fatal(err)
		}
		e := &bpf.HeadendEntry{Mode: uint8(tg.mode), NumSegments: n, SrcAddr: src, Segments: segs}
		if familyOf(tg.dst) == "v4" {
			err = ops.CreateHeadendV4In(0, tg.dst+"/32", e, bpf.OwnerRPC)
		} else {
			err = ops.CreateHeadendV6In(0, tg.dst+"/128", e, bpf.OwnerRPC)
		}
		if err != nil {
			t.Fatalf("headend %s: %v", tg.dst, err)
		}
	}
	xl, err := link.AttachXDP(link.XDPOptions{Program: objs.VinberoMain, Interface: hostLink.Attrs().Index, Flags: link.XDPGenericMode})
	if err != nil {
		t.Fatalf("attach XDP to %s: %v", host, err)
	}
	t.Cleanup(func() { _ = xl.Close() })
	return env
}

// addPod makes the pod's veth with ADD's own step, so the network
// configuration decides the pod's offload exactly as in ADD, and gives the
// pod an IPv4 and an IPv6 address.
func (e *csdpEnv) addPod(t *testing.T, keepOffload bool) (host string, podMAC net.HardwareAddr) {
	t.Helper()
	extra := ""
	if keepOffload {
		extra = `,"txChecksumOffload":true`
	}
	conf, err := ParseConf(fmt.Appendf(nil, `{"cniVersion":"1.0.0","name":"csdp","type":"vinbero","vrf":"tenant-a","tableId":100,"ipam":{"type":"host-local"}%s}`, extra))
	if err != nil {
		t.Fatal(err)
	}
	host, tmp := vethNames("c1", "net1")
	a := &Attachment{ContainerID: "c1", IfName: "net1", HostVeth: host}
	p := &Plugin{Net: kernelNetops{}}
	args := &skel.CmdArgs{ContainerID: "c1", Netns: e.podNS, IfName: "net1"}
	veth, err := p.createVeth(&Store{Dir: t.TempDir()}, conf, args, a, tmp)
	if err != nil {
		t.Fatalf("createVeth: %v", err)
	}
	if err := (kernelNetops{}).ConfigurePod(PodConfig{
		Netns: e.podNS, IfName: "net1", Address: netip.MustParseAddr(csdpPodV4),
		Routes: []netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")}, GwMAC: veth.HostMAC,
	}); err != nil {
		t.Fatalf("ConfigurePod: %v", err)
	}
	pod, closeNS, err := openNetns(e.podNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNS()
	if err := pod.LinkSetUp(mustLink(t, pod, "lo")); err != nil {
		t.Fatal(err)
	}
	net1, err := pod.LinkByName("net1")
	if err != nil {
		t.Fatal(err)
	}
	mustAddr(t, pod, net1, csdpPodV6+"/128")
	mustRoute(t, pod, &netlink.Route{LinkIndex: net1.Attrs().Index, Dst: mustCIDR("fd10:2::/64"), Scope: netlink.SCOPE_LINK})
	for _, tg := range csdpTargets {
		if familyOf(tg.dst) == "v6" {
			mustNeigh(t, pod, net1.Attrs().Index, tg.dst, veth.HostMAC)
		}
	}
	hl, err := netlink.LinkByName(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(hl); err != nil {
		t.Fatal(err)
	}
	return host, veth.PodMAC
}

// addUnderlay makes csdp-ul0 (node) -- csdp-ul1 (wire) and returns
// csdp-ul1's MAC.
func (e *csdpEnv) addUnderlay(t *testing.T) net.HardwareAddr {
	t.Helper()
	wns, err := netns.GetFromPath(e.wireNS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wns.Close() }()
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "csdp-ul0", MTU: 1500}, PeerName: "csdp-ul1", PeerNamespace: netlink.NsFd(wns),
	}); err != nil {
		t.Fatalf("underlay veth: %v", err)
	}
	ul0, _ := netlink.LinkByName("csdp-ul0")
	mustAddr(t, nil, ul0, csdpNodeV6+"/64")
	mustAddr(t, nil, ul0, csdpNodeV4+"/24")
	if err := netlink.LinkSetUp(ul0); err != nil {
		t.Fatal(err)
	}
	w, closeNS, err := openNetns(e.wireNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNS()
	ul1, err := w.LinkByName("csdp-ul1")
	if err != nil {
		t.Fatal(err)
	}
	return ul1.Attrs().HardwareAddr
}

// addWire gives the wire its receiver addresses, the decapsulating SIDs and
// plain routes back to the pod.
func (e *csdpEnv) addWire(t *testing.T, nodeMAC, rcvMAC net.HardwareAddr) {
	t.Helper()
	w, closeNS, err := openNetns(e.wireNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNS()
	setSysctls(t, e.wireNS, map[string]string{
		"ipv6/conf/all/forwarding": "1", "ipv4/ip_forward": "1",
		"ipv6/conf/all/seg6_enabled": "1", "ipv6/conf/csdp-ul1/seg6_enabled": "1",
		"ipv4/conf/all/rp_filter": "0", "ipv4/conf/csdp-ul1/rp_filter": "0", "ipv4/conf/csdp-r0/rp_filter": "0",
	})
	ul1 := mustLink(t, w, "csdp-ul1")
	r0 := mustLink(t, w, "csdp-r0")
	mustAddr(t, w, ul1, csdpWireV6+"/64")
	mustAddr(t, w, ul1, csdpWireV4+"/24")
	mustAddr(t, w, r0, csdpR0V6+"/64")
	mustAddr(t, w, r0, csdpR0V4+"/24")
	for _, l := range []netlink.Link{mustLink(t, w, "lo"), ul1, r0} {
		if err := w.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	mustNeigh(t, w, r0.Attrs().Index, csdpR1V4, rcvMAC)
	mustNeigh(t, w, r0.Attrs().Index, csdpR1V6, rcvMAC)
	for _, tg := range csdpTargets {
		enc := &netlink.SEG6LocalEncap{}
		if familyOf(tg.dst) == "v4" {
			enc.Action = nl.SEG6_LOCAL_ACTION_END_DX4
			enc.InAddr = net.ParseIP(csdpR1V4).To4()
		} else {
			enc.Action = nl.SEG6_LOCAL_ACTION_END_DX6
			enc.In6Addr = net.ParseIP(csdpR1V6)
		}
		enc.Flags[nl.SEG6_LOCAL_ACTION] = true
		if enc.InAddr != nil {
			enc.Flags[nl.SEG6_LOCAL_NH4] = true
		} else {
			enc.Flags[nl.SEG6_LOCAL_NH6] = true
		}
		if err := w.RouteAdd(&netlink.Route{LinkIndex: r0.Attrs().Index, Dst: hostPrefix(tg.sid), Encap: enc}); err != nil {
			if errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("no seg6local support: %v", err)
			}
			t.Fatalf("seg6local route %s: %v", tg.sid, err)
		}
	}
	// Permanent neighbours: the fixture does not depend on ARP or ND.
	mustNeigh(t, w, ul1.Attrs().Index, csdpNodeV4, nodeMAC)
	mustNeigh(t, w, ul1.Attrs().Index, csdpNodeV6, nodeMAC)
	mustRoute(t, w, &netlink.Route{Dst: hostPrefix(csdpPodV4), Gw: net.ParseIP(csdpNodeV4)})
	mustRoute(t, w, &netlink.Route{Dst: hostPrefix(csdpPodV6), Gw: net.ParseIP(csdpNodeV6)})
}

// addReceiver makes csdp-r0 (wire) -- csdp-r1 (rcv), puts the receiver
// addresses on csdp-r1 and routes the pod's prefixes back through the wire.
// It returns csdp-r1's MAC.
func (e *csdpEnv) addReceiver(t *testing.T) net.HardwareAddr {
	t.Helper()
	rns, err := netns.GetFromPath(e.rcvNS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rns.Close() }()
	w, closeW, err := openNetns(e.wireNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeW()
	if err := w.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "csdp-r0"}, PeerName: "csdp-r1", PeerNamespace: netlink.NsFd(rns),
	}); err != nil {
		t.Fatalf("receiver veth: %v", err)
	}
	r, closeR, err := openNetns(e.rcvNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeR()
	setSysctls(t, e.rcvNS, map[string]string{"ipv4/conf/all/rp_filter": "0", "ipv4/conf/csdp-r1/rp_filter": "0"})
	r1 := mustLink(t, r, "csdp-r1")
	mustAddr(t, r, r1, csdpR1V4+"/24")
	mustAddr(t, r, r1, csdpR1V6+"/64")
	for _, tg := range csdpTargets {
		if familyOf(tg.dst) == "v4" {
			mustAddr(t, r, r1, tg.dst+"/32")
		} else {
			mustAddr(t, r, r1, tg.dst+"/128")
		}
	}
	for _, l := range []netlink.Link{mustLink(t, r, "lo"), r1} {
		if err := r.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	r0MAC := mustLink(t, w, "csdp-r0").Attrs().HardwareAddr
	mustNeigh(t, r, r1.Attrs().Index, csdpR0V4, r0MAC)
	mustNeigh(t, r, r1.Attrs().Index, csdpR0V6, r0MAC)
	mustRoute(t, r, &netlink.Route{Dst: hostPrefix(csdpPodV4), Gw: net.ParseIP(csdpR0V4)})
	mustRoute(t, r, &netlink.Route{Dst: hostPrefix(csdpPodV6), Gw: net.ParseIP(csdpR0V6)})
	return r1.Attrs().HardwareAddr
}

func (e *csdpEnv) sendUDP(t *testing.T, dst string, n int) {
	t.Helper()
	ln, err := inNetns(e.rcvNS, func() (net.PacketConn, error) {
		return net.ListenPacket("udp", net.JoinHostPort(dst, fmt.Sprint(csdpUDP)))
	})
	if err != nil {
		t.Fatalf("udp listen on %s: %v", dst, err)
	}
	defer func() { _ = ln.Close() }()
	c, err := inNetns(e.podNS, func() (net.Conn, error) {
		return net.Dial("udp", net.JoinHostPort(dst, fmt.Sprint(csdpUDP)))
	})
	if err != nil {
		t.Fatalf("udp to %s: %v", dst, err)
	}
	defer func() { _ = c.Close() }()
	for range n {
		if _, err := c.Write(make([]byte, 64)); err != nil {
			t.Fatalf("udp write to %s: %v", dst, err)
		}
	}
}

// sendTCP connects from the pod to dst through the headend and writes size
// bytes, which the receiver reads to the end.
func (e *csdpEnv) sendTCP(t *testing.T, dst string, size int) {
	t.Helper()
	ln, err := inNetns(e.rcvNS, func() (net.Listener, error) {
		return net.Listen("tcp", net.JoinHostPort(dst, fmt.Sprint(csdpTCP)))
	})
	if err != nil {
		t.Fatalf("listen on %s: %v", dst, err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- -1
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		got <- n
	}()
	c, err := inNetns(e.podNS, func() (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		return d.Dial("tcp", net.JoinHostPort(dst, fmt.Sprint(csdpTCP)))
	})
	if err != nil {
		t.Fatalf("tcp to %s: %v", dst, err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Errorf("tcp write to %s: %v", dst, err)
	}
	_ = c.Close()
	if n := <-got; n != int64(size) {
		t.Errorf("tcp to %s: the receiver got %d of %d bytes", dst, n, size)
	}
}

// tcpCounters reads the sender's TCP statistics and the receiver's
// duplicate reports. Use the calling thread's view in each namespace.
func (e *csdpEnv) tcpCounters(t *testing.T) map[string]uint64 {
	t.Helper()
	counters := make(map[string]uint64)
	read := func(ns, file, group string, names ...string) {
		t.Helper()
		raw, err := inNetns(ns, func() ([]byte, error) {
			return os.ReadFile("/proc/thread-self/net/" + file)
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := readTCPFields(raw, group, names, counters); err != nil {
			t.Fatalf("%s %s: %v", ns, file, err)
		}
	}
	read(e.podNS, "snmp", "Tcp:", "RetransSegs")
	read(e.podNS, "netstat", "TcpExt:", "TCPLossProbes", "TCPTimeouts", "TCPDSACKRecv",
		"TCPSpuriousRTOs", "TCPFastRetrans", "TCPLostRetransmit", "TCPSynRetrans")
	read(e.rcvNS, "netstat", "TcpExt:", "TCPDSACKOldSent")
	return counters
}

func readTCPFields(raw []byte, group string, names []string, counters map[string]uint64) error {
	var header []string
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != group {
			continue
		}
		if header == nil {
			header = fields
			continue
		}
		for _, name := range names {
			i := slices.Index(header, name)
			if i < 0 || i >= len(fields) {
				return fmt.Errorf("%s missing %s", group, name)
			}
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return fmt.Errorf("%s %s: %w", group, name, err)
			}
			counters[name] = v
		}
		return nil
	}
	return fmt.Errorf("missing %s counters", group)
}

// inNetns runs fn on a thread in the namespace at path. A socket fn makes
// stays in that namespace. The thread is never unlocked: it ends with the
// goroutine.
func inNetns[T any](path string, fn func() (T, error)) (T, error) {
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		ns, err := netns.GetFromPath(path)
		if err == nil {
			err = netns.Set(ns)
			_ = ns.Close()
		}
		if err != nil {
			var zero T
			done <- result{zero, err}
			return
		}
		v, err := fn()
		done <- result{v, err}
	}()
	r := <-done
	return r.v, r.err
}

// setSysctls writes /proc/sys/net entries in the namespace at path. Reverse
// path filters go off because replies come from addresses a hop has no
// route back to, and a new namespace may inherit a loose filter.
func setSysctls(t *testing.T, path string, kv map[string]string) {
	t.Helper()
	if _, err := inNetns(path, func() (struct{}, error) {
		for f, v := range kv {
			if err := os.WriteFile("/proc/sys/net/"+f, []byte(v), 0); err != nil {
				return struct{}{}, fmt.Errorf("%s: %w", f, err)
			}
		}
		return struct{}{}, nil
	}); err != nil {
		t.Skipf("sysctls in %s: %v", path, err)
	}
}

// newNamedNetns makes a named namespace and keeps the calling thread where
// it was.
func newNamedNetns(t *testing.T, name string) string {
	t.Helper()
	cur, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cur.Close() }()
	ns, err := netns.NewNamed(name)
	if err != nil {
		t.Skipf("cannot create namespace %s: %v", name, err)
	}
	_ = ns.Close()
	if err := netns.Set(cur); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netns.DeleteNamed(name) })
	return "/var/run/netns/" + name
}

func mustAddr(t *testing.T, h *netlink.Handle, l netlink.Link, cidr string) {
	t.Helper()
	a, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatal(err)
	}
	a.Flags = unix.IFA_F_NODAD
	if h == nil {
		err = netlink.AddrAdd(l, a)
	} else {
		err = h.AddrAdd(l, a)
	}
	if err != nil {
		t.Fatalf("address %s: %v", cidr, err)
	}
}

func mustRoute(t *testing.T, h *netlink.Handle, r *netlink.Route) {
	t.Helper()
	var err error
	if h == nil {
		err = netlink.RouteAdd(r)
	} else {
		err = h.RouteAdd(r)
	}
	if err != nil {
		t.Fatalf("route %v: %v", r, err)
	}
}

func mustNeigh(t *testing.T, h *netlink.Handle, ifindex int, ip string, mac net.HardwareAddr) {
	t.Helper()
	n := &netlink.Neigh{LinkIndex: ifindex, IP: net.ParseIP(ip), HardwareAddr: mac, State: netlink.NUD_PERMANENT}
	if familyOf(ip) == "v6" {
		n.Family = unix.AF_INET6
	} else {
		n.Family = unix.AF_INET
	}
	var err error
	if h == nil {
		err = netlink.NeighSet(n)
	} else {
		err = h.NeighSet(n)
	}
	if err != nil {
		t.Fatalf("neighbour %s: %v", ip, err)
	}
}

func mustLink(t *testing.T, h *netlink.Handle, name string) netlink.Link {
	t.Helper()
	var l netlink.Link
	var err error
	if h == nil {
		l, err = netlink.LinkByName(name)
	} else {
		l, err = h.LinkByName(name)
	}
	if err != nil {
		t.Fatalf("link %s: %v", name, err)
	}
	return l
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func hostPrefix(ip string) *net.IPNet {
	a := netip.MustParseAddr(ip)
	return prefixToIPNet(netip.PrefixFrom(a, a.BitLen()))
}

func familyOf(ip string) string {
	if strings.Contains(ip, ":") {
		return "v6"
	}
	return "v4"
}

// ---- the checker ----

type csdpFrame struct {
	encap, family, proto string
	complete             bool
	frameLen             int
	l4Off                int // offset of the inner L4 header in the frame
}

type csdpKey struct{ encap, family, proto string }

type csdpCount struct{ ok, partial int }

type csdpSummary map[csdpKey]csdpCount

func summarize(frames []csdpFrame) csdpSummary {
	s := csdpSummary{}
	for _, f := range frames {
		k := csdpKey{f.encap, f.family, f.proto}
		c := s[k]
		if f.complete {
			c.ok++
		} else {
			c.partial++
		}
		s[k] = c
	}
	return s
}

func (s csdpSummary) String() string {
	var b strings.Builder
	for _, tg := range csdpTargets {
		for _, proto := range []string{"UDP", "TCP"} {
			k := csdpKey{tg.encap, familyOf(tg.dst), proto}
			c := s[k]
			fmt.Fprintf(&b, "  %-12s %s %s: %d complete, %d unfinished\n", k.encap, k.family, k.proto, c.ok, c.partial)
		}
	}
	return b.String()
}

type csdpCapture struct {
	fd     int
	mu     sync.Mutex
	frames []csdpFrame
	done   chan struct{}
}

// startCapture reads every frame csdp-ul1 receives, in the wire namespace.
func startCapture(t *testing.T, wireNS, ifname string) *csdpCapture {
	t.Helper()
	fd, err := inNetns(wireNS, func() (int, error) {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
		if err != nil {
			return -1, err
		}
		ifi, err := net.InterfaceByName(ifname)
		if err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		return fd, nil
	})
	if err != nil {
		t.Fatalf("capture on %s: %v", ifname, err)
	}
	tv := unix.Timeval{Usec: 100000}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	c := &csdpCapture{fd: fd, done: make(chan struct{})}
	go c.loop()
	return c
}

func (c *csdpCapture) loop() {
	buf := make([]byte, 65536)
	for {
		select {
		case <-c.done:
			return
		default:
		}
		n, from, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			continue
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if f, ok := parseEncapFrame(buf[:n]); ok {
			c.mu.Lock()
			c.frames = append(c.frames, f)
			c.mu.Unlock()
		}
	}
}

func (c *csdpCapture) stop(t *testing.T) []csdpFrame {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	close(c.done)
	time.Sleep(150 * time.Millisecond)
	_ = unix.Close(c.fd)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.frames
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// parseEncapFrame reads an Ethernet frame carrying outer IPv6, an optional
// SRH, and an inner IPv4 or IPv6 packet with UDP or TCP, and checks the
// inner checksum against the inner pseudo-header.
func parseEncapFrame(b []byte) (csdpFrame, bool) {
	f := csdpFrame{frameLen: len(b), encap: "H.Encaps.Red"}
	if len(b) < 14+40 || binary.BigEndian.Uint16(b[12:14]) != unix.ETH_P_IPV6 {
		return f, false
	}
	outer := b[14:]
	if outer[24] != 0xfc { // the SIDs are in fc00:2::/48
		return f, false
	}
	nh, off := outer[6], 40
	if nh == unix.IPPROTO_ROUTING {
		if len(outer) < off+8 {
			return f, false
		}
		nh = outer[off]
		off += (int(outer[off+1]) + 1) * 8
		f.encap = "H.Encaps"
	}
	if len(outer) < off {
		return f, false
	}
	inner := outer[off:]
	f.l4Off = 14 + off
	var proto byte
	var l4, pseudo []byte
	switch nh {
	case unix.IPPROTO_IPIP:
		if len(inner) < 20 {
			return f, false
		}
		ihl, total := int(inner[0]&0x0f)*4, int(binary.BigEndian.Uint16(inner[2:4]))
		if total > len(inner) || ihl > total {
			return f, false
		}
		f.family, proto, l4 = "v4", inner[9], inner[ihl:total]
		f.l4Off += ihl
		pseudo = append(append([]byte{}, inner[12:20]...), 0, proto, byte(len(l4)>>8), byte(len(l4)))
	case unix.IPPROTO_IPV6:
		if len(inner) < 40 {
			return f, false
		}
		plen := int(binary.BigEndian.Uint16(inner[4:6]))
		if 40+plen > len(inner) {
			return f, false
		}
		f.family, proto, l4 = "v6", inner[6], inner[40:40+plen]
		f.l4Off += 40
		pseudo = append(append([]byte{}, inner[8:40]...), 0, 0, byte(len(l4)>>8), byte(len(l4)), 0, 0, 0, proto)
	default:
		return f, false
	}
	switch proto {
	case unix.IPPROTO_UDP:
		f.proto = "UDP"
	case unix.IPPROTO_TCP:
		f.proto = "TCP"
	default:
		return f, false
	}
	f.complete = onesSum(pseudo, onesSum(l4, 0)) == 0xffff
	return f, true
}

func onesSum(b []byte, sum uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return sum
}
