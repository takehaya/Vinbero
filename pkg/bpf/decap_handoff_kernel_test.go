package bpf

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Live traffic through the decap hand-over (src/core/decap_fib.h,
// src/core/decap_meta.h): a sender namespace encapsulates with a kernel seg6
// route towards End.DT4/DT6 SIDs on the node (this package's isolated
// namespace), whose uplink veth runs vinbero_main in native XDP and
// vinbero_tc_ingress on TCX; a pod namespace sits behind a host veth, in a VRF
// or not. Nothing writes a neighbour entry for the pod: the node has to
// resolve it, as for a Pod whose CNI did not (or not yet) write one.

const (
	dlTable   = 3101
	dlSID4    = "fd00:d4::4"
	dlSID6    = "fd00:d4::6"
	dlPod4    = "10.100.2.3"
	dlPod4Via = "10.100.2.4" // routed via the pod's IPv6 link-local address
	dlForged  = "10.100.7.7" // only a forged hand-over could deliver it
	dlSnd4    = "10.100.1.3"
	dlPod6    = "2001:db8:2::3"
	dlSnd6    = "2001:db8:1::3"
	dlPodLL   = "fe80::3"
	dlVRFAddr = "10.100.2.1" // the VRF device's own address
	dlLocal   = "10.100.9.1" // the node's own address in the main table
)

var (
	dlMACi = net.HardwareAddr{0x02, 0xd4, 0, 0, 0, 0x01} // node uplink
	dlMACs = net.HardwareAddr{0x02, 0xd4, 0, 0, 0, 0x02} // sender
	dlMACh = net.HardwareAddr{0x02, 0xd4, 0, 0, 0, 0x03} // node host veth
	dlMACp = net.HardwareAddr{0x02, 0xd4, 0, 0, 0, 0x04} // pod
)

type decapLive struct {
	t        *testing.T
	h        *xdpTestHelper
	snd, pod netns.NsHandle
	sndH     *netlink.Handle
	podH     *netlink.Handle
	inNS     func(ns netns.NsHandle, fn func())
	makeNS   func() (netns.NsHandle, *netlink.Handle)
	uplink   netlink.Link // dl-i, the node's uplink (XDP + TCX)
	host     netlink.Link // dl-h, the pod's host veth
	vrf      netlink.Link // nil without a VRF
	// generic attaches vinbero_main to the uplink in generic XDP; native
	// otherwise.
	generic bool
}

// newDecapLive builds the three namespaces. inVRF puts the host veth in a VRF
// (table dlTable, with vinberod's unreachable defaults) and binds the SIDs to
// it; otherwise the pod routes are in the main table and the SIDs have no
// VRF, so the inner lookup runs on the uplink.
func newDecapLive(t *testing.T, inVRF bool) *decapLive {
	t.Helper()
	return newDecapLiveMode(t, inVRF, false)
}

// newDecapLiveMode is newDecapLive with vinbero_main on the uplink in
// generic XDP when generic is set.
func newDecapLiveMode(t *testing.T, inVRF, generic bool) *decapLive {
	t.Helper()
	e := newLiveNode(t)
	e.generic = generic
	e.snd, e.sndH = e.makeNS()
	e.pod, e.podH = e.makeNS()

	e.uplink = e.vethTo("dl-i", dlMACi, "dl-s", dlMACs, e.snd)
	e.host = e.vethTo("dl-h", dlMACh, "dl-p", dlMACp, e.pod)
	table := unix.RT_TABLE_MAIN
	if inVRF {
		table = dlTable
		e.addVRF()
	}
	e.nodeRoutes(table)
	e.attach()
	if inVRF {
		e.h.createSidFunctionWithVRF(dlSID4+"/128", actionEndDT4, uint32(e.vrf.Attrs().Index))
		e.h.createSidFunctionWithVRF(dlSID6+"/128", actionEndDT6, uint32(e.vrf.Attrs().Index))
	} else {
		e.h.createSidFunction(dlSID4+"/128", actionEndDT4)
		e.h.createSidFunction(dlSID6+"/128", actionEndDT6)
	}
	e.sender()
	e.podSide()
	return e
}

// newLiveNode prepares the node (this package's namespace: forwarding on,
// no DAD) and the helpers that make other namespaces and run code in them.
func newLiveNode(t *testing.T) *decapLive {
	t.Helper()
	requireScratchNetns(t)
	return newLiveNodeWith(t, newXDPTestHelperWithStats(t))
}

// newLiveNodeWith is newLiveNode on the collection of h.
func newLiveNodeWith(t *testing.T, h *xdpTestHelper) *decapLive {
	t.Helper()
	requireScratchNetns(t)
	e := &decapLive{t: t, h: h}
	setSysctl(t, "/proc/sys/net/ipv6/conf/default/accept_dad", "0")
	enableIPForwarding(t)

	home, err := netns.Get()
	must(t, "open the node's namespace", err)
	t.Cleanup(func() { _ = home.Close() })
	// Both helpers lock the calling goroutine to its thread while it is in
	// another namespace: subtests run on goroutines of their own. A thread
	// that cannot go back stays locked and ends with its goroutine.
	back := func() {
		if err := netns.Set(home); err != nil {
			t.Error("restore the node's network namespace:", err)
			return
		}
		runtime.UnlockOSThread()
	}
	e.inNS = func(ns netns.NsHandle, fn func()) {
		t.Helper()
		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			runtime.UnlockOSThread()
			t.Fatal(err)
		}
		defer back()
		fn()
	}
	e.makeNS = func() (netns.NsHandle, *netlink.Handle) {
		t.Helper()
		var ns netns.NsHandle
		func() {
			runtime.LockOSThread()
			defer back()
			var err error
			ns, err = netns.New()
			must(t, "new namespace", err)
			writeProc(t, "/proc/sys/net/ipv6/conf/default/accept_dad", "0")
			writeProc(t, "/proc/sys/net/ipv6/conf/all/accept_dad", "0")
		}()
		t.Cleanup(func() { _ = ns.Close() })
		h, err := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
		must(t, "netlink handle", err)
		t.Cleanup(h.Close)
		return ns, h
	}
	return e
}

func writeProc(t *testing.T, path, val string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(val), 0); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// setSysctl writes path in the node's namespace and restores it.
func setSysctl(t *testing.T, path, val string) {
	t.Helper()
	prev, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	writeProc(t, path, val)
	t.Cleanup(func() { _ = os.WriteFile(path, prev, 0) })
}

func must(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// vethTo makes a veth pair in the node's namespace and moves the peer to ns.
func (e *decapLive) vethTo(name string, mac net.HardwareAddr, peer string, peerMAC net.HardwareAddr, ns netns.NsHandle) netlink.Link {
	t := e.t
	t.Helper()
	must(t, "add veth "+name, netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: mac},
		PeerName:  peer, PeerHardwareAddr: peerMAC,
	}))
	l, err := netlink.LinkByName(name)
	must(t, "look up "+name, err)
	t.Cleanup(func() { _ = netlink.LinkDel(l) })
	p, err := netlink.LinkByName(peer)
	must(t, "look up "+peer, err)
	must(t, "move "+peer, netlink.LinkSetNsFd(p, int(ns)))
	must(t, "up "+name, netlink.LinkSetUp(l))
	return l
}

func (e *decapLive) addVRF() {
	t := e.t
	t.Helper()
	must(t, "add VRF", netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "dl-vrf"}, Table: dlTable}))
	vrf, err := netlink.LinkByName("dl-vrf")
	must(t, "look up the VRF", err)
	e.vrf = vrf
	t.Cleanup(func() { _ = netlink.LinkDel(vrf) })
	must(t, "VRF up", netlink.LinkSetUp(vrf))
	must(t, "enslave the host veth", netlink.LinkSetMaster(e.host, vrf))
	ensureL3mdevRules(t)
	// vinberod's unreachable defaults (netresource).
	for _, d := range []string{"0.0.0.0/0", "::/0"} {
		_, dst, _ := net.ParseCIDR(d)
		r := &netlink.Route{Dst: dst, Table: dlTable, Type: unix.RTN_UNREACHABLE, Priority: 4278198272}
		must(t, "unreachable default "+d, netlink.RouteAdd(r))
		// They have no device, so deleting the VRF leaves them behind.
		t.Cleanup(func() { _ = netlink.RouteDel(r) })
	}
	addr, _ := netlink.ParseAddr(dlVRFAddr + "/32")
	must(t, "VRF address", netlink.AddrAdd(vrf, addr))
}

// ensureL3mdevRules makes sure the namespace has the l3mdev rules. The kernel
// adds them with the first VRF of a namespace only, and a test that removes
// them puts them back, so later tests still find them.
func ensureL3mdevRules(t *testing.T) {
	t.Helper()
	for _, fam := range []string{"-4", "-6"} {
		out, err := exec.Command("ip", fam, "rule", "show", "pref", "1000").CombinedOutput()
		must(t, "list the l3mdev rule", err)
		if strings.Contains(string(out), "l3mdev") {
			continue
		}
		if out, err := exec.Command("ip", fam, "rule", "add", "pref", "1000", "l3mdev", "protocol", "kernel").CombinedOutput(); err != nil {
			t.Fatalf("add the l3mdev rule (%s): %v: %s", fam, err, out)
		}
	}
}

func (e *decapLive) nodeRoutes(table int) {
	t := e.t
	t.Helper()
	host := e.host.Attrs().Index
	up := e.uplink.Attrs().Index
	for _, r := range []netlink.Route{
		{LinkIndex: host, Dst: hostNet(dlPod4), Table: table, Scope: netlink.SCOPE_LINK},
		{LinkIndex: host, Dst: hostNet(dlPod6), Table: table},
		{LinkIndex: host, Dst: hostNet(dlForged), Table: table, Scope: netlink.SCOPE_LINK},
		{LinkIndex: host, Dst: hostNet(dlPod4Via), Table: table,
			Via: &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: net.ParseIP(dlPodLL)}},
		// Replies leave through the uplink.
		{LinkIndex: up, Dst: hostNet(dlSnd4), Table: table, Scope: netlink.SCOPE_LINK},
		{LinkIndex: up, Dst: hostNet(dlSnd6), Table: table},
	} {
		must(t, fmt.Sprintf("node route %v", r.Dst), netlink.RouteAdd(&r))
	}
	for _, ip := range []string{dlSnd4, dlSnd6} {
		must(t, "node neighbour "+ip, netlink.NeighSet(&netlink.Neigh{
			LinkIndex: up, Family: familyOf(ip), State: netlink.NUD_PERMANENT,
			IP: net.ParseIP(ip), HardwareAddr: dlMACs,
		}))
	}
}

// hostNet is ip as a host prefix.
func hostNet(ip string) *net.IPNet {
	a := net.ParseIP(ip)
	if a4 := a.To4(); a4 != nil {
		return &net.IPNet{IP: a4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: a, Mask: net.CIDRMask(128, 128)}
}

func familyOf(ip string) int {
	if net.ParseIP(ip).To4() != nil {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

func (e *decapLive) attach() {
	t := e.t
	t.Helper()
	mode := link.XDPDriverMode
	if e.generic {
		mode = link.XDPGenericMode
	}
	x, err := link.AttachXDP(link.XDPOptions{
		Program: e.h.objs.VinberoMain, Interface: e.uplink.Attrs().Index, Flags: mode,
	})
	must(t, "attach XDP to the uplink", err)
	t.Cleanup(func() { _ = x.Close() })
	tc, err := link.AttachTCX(link.TCXOptions{
		Program: e.h.objs.VinberoTcIngress, Attach: ebpf.AttachTCXIngress, Interface: e.uplink.Attrs().Index,
	})
	must(t, "attach TCX ingress to the uplink", err)
	t.Cleanup(func() { _ = tc.Close() })
}

// sender encapsulates everything for the pods towards the SIDs, with segment
// offloads off so the node's XDP sees wire-sized frames, and a route MTU that
// leaves room for the outer headers.
func (e *decapLive) sender() {
	t := e.t
	t.Helper()
	h := e.sndH
	s, err := h.LinkByName("dl-s")
	must(t, "sender link", err)
	lo, err := h.LinkByName("lo")
	must(t, "sender lo", err)
	must(t, "sender lo up", h.LinkSetUp(lo))
	must(t, "sender up", h.LinkSetUp(s))
	addAddr(t, h, s, "fc00:d4::2/64")
	addAddr(t, h, lo, dlSnd4+"/32")
	addAddr(t, h, lo, dlSnd6+"/128")
	for _, sid := range []string{dlSID4, dlSID6} {
		must(t, "sender SID neighbour", h.NeighSet(&netlink.Neigh{
			LinkIndex: s.Attrs().Index, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
			IP: net.ParseIP(sid), HardwareAddr: dlMACi,
		}))
	}
	_, sids, _ := net.ParseCIDR("fd00:d4::/64")
	must(t, "sender SID route", h.RouteAdd(&netlink.Route{LinkIndex: s.Attrs().Index, Dst: sids}))
	for dst, sid := range map[string]string{"10.100.0.0/16": dlSID4, "2001:db8:2::/48": dlSID6} {
		_, d, _ := net.ParseCIDR(dst)
		must(t, "sender encap route "+dst, h.RouteAdd(&netlink.Route{
			LinkIndex: s.Attrs().Index, Dst: d, MTU: 1400,
			Encap: &netlink.SEG6Encap{Mode: nl.SEG6_IPTUN_MODE_ENCAP, Segments: []net.IP{net.ParseIP(sid)}},
		}))
	}
	// Checksum offload off as well: a veth hands the checksum to its peer
	// unfinished (CHECKSUM_PARTIAL), which survives the kernel path but not
	// a native XDP redirect, whose frame becomes a new skb on the far side.
	// On a wire the checksum is always complete.
	nsExec(t, e.snd, "ethtool", "-K", "dl-s", "tso", "off", "gso", "off", "tx", "off")
}

func addAddr(t *testing.T, h *netlink.Handle, l netlink.Link, cidr string) {
	t.Helper()
	a, err := netlink.ParseAddr(cidr)
	must(t, "parse "+cidr, err)
	a.Flags = unix.IFA_F_NODAD
	must(t, "address "+cidr, h.AddrAdd(l, a))
}

// nsPath is nsenter's option for ns. The path names this process's own
// descriptor: an *os.File made from it would close it when collected.
func nsPath(ns netns.NsHandle) string {
	return fmt.Sprintf("--net=/proc/%d/fd/%d", os.Getpid(), int(ns))
}

// nsExec runs a command in ns.
func nsExec(t *testing.T, ns netns.NsHandle, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command("nsenter", append([]string{nsPath(ns), name}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

// podSide gives the pod its addresses, a default route to the host veth
// and the host veth as its neighbour for the sender, as a CNI would.
func (e *decapLive) podSide() {
	t := e.t
	t.Helper()
	h := e.podH
	p, err := h.LinkByName("dl-p")
	must(t, "pod link", err)
	lo, err := h.LinkByName("lo")
	must(t, "pod lo", err)
	must(t, "pod lo up", h.LinkSetUp(lo))
	// The node must not learn the gateway fe80::3 before the IPv4-via-IPv6
	// case resolves it, and it learns every address the pod sends a Router
	// or Neighbor Solicitation from (the node forwards, so it takes an RS as
	// a router does, RFC 4861 6.2.6). The pod sends both from one of its
	// link-local addresses, fe80::3 or the one the kernel adds: which one
	// depends on the order they were set up in and on the kernel version.
	// So the pod sends no RS
	// here, and below it gets the node's link-local address as a permanent
	// neighbour, so it never probes it with an NS either.
	nsExec(t, e.pod, "sysctl", "-qw", "net.ipv6.conf.dl-p.router_solicitations=0")
	must(t, "pod up", h.LinkSetUp(p))
	for _, a := range []string{dlPod4 + "/32", dlPod4Via + "/32", dlForged + "/32", dlPod6 + "/128", dlPodLL + "/64"} {
		addAddr(t, h, p, a)
	}
	// A native XDP redirect into a veth reaches the peer only through the
	// peer's NAPI, which GRO turns on.
	nsExec(t, e.pod, "ethtool", "-K", "dl-p", "gro", "on")
	for _, d := range []string{"0.0.0.0/0", "::/0"} {
		_, dst, _ := net.ParseCIDR(d)
		must(t, "pod default "+d, h.RouteAdd(&netlink.Route{LinkIndex: p.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK}))
	}
	for _, ip := range []string{dlSnd4, dlSnd6, eui64LinkLocal(dlMACh).String()} {
		must(t, "pod neighbour "+ip, h.NeighSet(&netlink.Neigh{
			LinkIndex: p.Attrs().Index, Family: familyOf(ip), State: netlink.NUD_PERMANENT,
			IP: net.ParseIP(ip), HardwareAddr: dlMACh,
		}))
	}
}

// listenUDP opens a UDP socket on ip in ns.
func (e *decapLive) listenUDP(ns netns.NsHandle, ip string) *net.UDPConn {
	t := e.t
	t.Helper()
	var c *net.UDPConn
	e.inNS(ns, func() {
		var err error
		c, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
		must(t, "listen on "+ip, err)
	})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// send sends n datagrams from the sender to (ip, port), and returns how
// many to reads arrived within wait.
func (e *decapLive) send(to *net.UDPConn, ip string, n int, wait time.Duration) int {
	t := e.t
	t.Helper()
	src := dlSnd4
	if familyOf(ip) == netlink.FAMILY_V6 {
		src = dlSnd6
	}
	from := e.listenUDP(e.snd, src)
	dst := &net.UDPAddr{IP: net.ParseIP(ip), Port: to.LocalAddr().(*net.UDPAddr).Port}
	for i := 0; i < n; i++ {
		if _, err := from.WriteToUDP([]byte(fmt.Sprintf("datagram %d", i)), dst); err != nil {
			t.Fatalf("send to %s: %v", ip, err)
		}
	}
	got := 0
	buf := make([]byte, 2048)
	deadline := time.Now().Add(wait)
	for got < n {
		_ = to.SetReadDeadline(deadline)
		if _, _, err := to.ReadFromUDP(buf); err != nil {
			break
		}
		got++
	}
	return got
}

// sendOnly sends one datagram from the sender to ip, port 9, expecting
// nothing back.
func (e *decapLive) sendOnly(ip string) {
	t := e.t
	t.Helper()
	src := dlSnd4
	if familyOf(ip) == netlink.FAMILY_V6 {
		src = dlSnd6
	}
	from := e.listenUDP(e.snd, src)
	if _, err := from.WriteToUDP([]byte("dropped"), &net.UDPAddr{IP: net.ParseIP(ip), Port: 9}); err != nil {
		t.Fatalf("send to %s: %v", ip, err)
	}
}

func (e *decapLive) stat(name string) uint64 {
	e.t.Helper()
	all, err := e.h.mapOps.ReadStats()
	must(e.t, "read stats", err)
	for _, s := range all {
		if s.Name == name {
			return s.Packets
		}
	}
	e.t.Fatalf("no counter %s", name)
	return 0
}

// dump describes the fixture's state for a failure message: the non-zero
// counters, the node's neighbours and the veth queue statistics.
func (e *decapLive) dump() string {
	var b strings.Builder
	if all, err := e.h.mapOps.ReadStats(); err == nil {
		for _, s := range all {
			if s.Packets != 0 {
				fmt.Fprintf(&b, "%s=%d ", s.Name, s.Packets)
			}
		}
	}
	b.WriteString("\n")
	for _, c := range [][]string{{"ip", "neigh", "show"}, {"ip", "route", "show", "table", "all"}, {"ip", "-s", "link", "show", "dl-h"}, {"ethtool", "-S", "dl-h"}, {"nstat", "-asz"}} {
		out, _ := exec.Command(c[0], c[1:]...).CombinedOutput()
		fmt.Fprintf(&b, "$ %s\n%s", strings.Join(c, " "), out)
	}
	for _, c := range [][]string{{"ethtool", "-S", "dl-p"}, {"cat", "/proc/net/snmp"}} {
		out, _ := exec.Command("nsenter", append([]string{nsPath(e.pod)}, c...)...).CombinedOutput()
		fmt.Fprintf(&b, "$ (pod) %s\n%s", strings.Join(c, " "), out)
	}
	return b.String()
}

// eui64LinkLocal is the link-local address the kernel gives a link with
// the MAC address mac (addr_gen_mode eui64, the default).
func eui64LinkLocal(mac net.HardwareAddr) net.IP {
	return net.IP{0xfe, 0x80, 0, 0, 0, 0, 0, 0, mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]}
}

// forgetNeigh deletes the node's neighbour entry for ip on the link
// ifindex, if there is one: a case that needs the neighbour unresolved makes
// it so rather than assume that nothing on the link has resolved it yet.
func forgetNeigh(t *testing.T, ifindex int, ip string) {
	t.Helper()
	err := netlink.NeighDel(&netlink.Neigh{LinkIndex: ifindex, Family: familyOf(ip), IP: net.ParseIP(ip)})
	if err != nil && !errors.Is(err, unix.ENOENT) {
		t.Fatalf("delete the neighbour entry for %s: %v", ip, err)
	}
}

// neighValid reports whether the node has a usable neighbour entry for ip on
// the link ifindex.
func neighValid(t *testing.T, ifindex int, ip string) bool {
	t.Helper()
	ns, err := netlink.NeighList(ifindex, familyOf(ip))
	must(t, "list neighbours", err)
	for _, n := range ns {
		if n.IP.Equal(net.ParseIP(ip)) {
			return n.State&(netlink.NUD_REACHABLE|netlink.NUD_STALE|netlink.NUD_DELAY|netlink.NUD_PROBE|netlink.NUD_PERMANENT) != 0
		}
	}
	return false
}

// A pod with no neighbour entry on the node gets its traffic after the
// kernel resolves it, for End.DT4 and End.DT6 into a VRF: the first packet is
// handed to tc, which hands it to bpf_redirect_neigh with the VRF lookup's
// next hop; once the neighbour is resolved, the next packets take the XDP
// redirect. Before the hand-over, XDP dropped every packet and nothing ever
// solicited the neighbour.
func TestDecapNoNeighHandOverInVRF(t *testing.T) {
	e := newDecapLive(t, true)
	for _, pod := range []string{dlPod4, dlPod6} {
		t.Run(pod, func(t *testing.T) {
			e.t = t
			forgetNeigh(t, e.host.Attrs().Index, pod)
			if neighValid(t, e.host.Attrs().Index, pod) {
				t.Fatalf("the node already has a neighbour entry for %s", pod)
			}
			rx := e.listenUDP(e.pod, pod)
			kernel0, tc0 := e.stat("DECAP_KERNEL"), e.stat("DECAP_TC_NEIGH")
			if got := e.send(rx, pod, 1, 5*time.Second); got != 1 {
				t.Fatalf("the first packet to %s did not arrive\n%s", pod, e.dump())
			}
			if !neighValid(t, e.host.Attrs().Index, pod) {
				t.Errorf("no resolved neighbour for %s after the hand-over", pod)
			}
			if e.stat("DECAP_KERNEL") == kernel0 || e.stat("DECAP_TC_NEIGH") == tc0 {
				t.Errorf("the first packet did not go through the hand-over (DECAP_KERNEL %d->%d, DECAP_TC_NEIGH %d->%d)",
					kernel0, e.stat("DECAP_KERNEL"), tc0, e.stat("DECAP_TC_NEIGH"))
			}
			kernel1, redirect1 := e.stat("DECAP_KERNEL"), e.stat("DECAP_REDIRECT")
			if got := e.send(rx, pod, 5, 5*time.Second); got != 5 {
				t.Fatalf("%d of 5 later packets arrived\n%s", got, e.dump())
			}
			if d := e.stat("DECAP_REDIRECT") - redirect1; d != 5 || e.stat("DECAP_KERNEL") != kernel1 {
				t.Errorf("later packets: DECAP_REDIRECT +%d (want +5), DECAP_KERNEL +%d (want +0)",
					d, e.stat("DECAP_KERNEL")-kernel1)
			}
		})
	}
	// An IPv4 route whose next hop is an IPv6 link-local gateway: the lookup
	// answers with an IPv6 next hop for an IPv4 packet.
	t.Run("IPv4 via an IPv6 gateway", func(t *testing.T) {
		e.t = t
		forgetNeigh(t, e.host.Attrs().Index, dlPodLL)
		if neighValid(t, e.host.Attrs().Index, dlPodLL) {
			t.Fatalf("the node already has a neighbour entry for %s", dlPodLL)
		}
		rx := e.listenUDP(e.pod, dlPod4Via)
		tc0 := e.stat("DECAP_TC_NEIGH")
		if got := e.send(rx, dlPod4Via, 1, 5*time.Second); got != 1 {
			t.Fatalf("the packet routed via the IPv6 gateway did not arrive\n%s", e.dump())
		}
		if e.stat("DECAP_TC_NEIGH") == tc0 {
			t.Error("the packet did not go through the hand-over")
		}
		if !neighValid(t, e.host.Attrs().Index, dlPodLL) {
			t.Errorf("no resolved neighbour for the gateway %s", dlPodLL)
		}
	})
	// What the hand-over does not take: a deliberate drop (the VRF's
	// unreachable default) and a VRF lookup that is not forwarded (the VRF
	// device's own address: the kernel would deliver it in the VRF; known,
	// not handed over). Both drop and are counted.
	t.Run("drops counted", func(t *testing.T) {
		e.t = t
		fib0, not0 := e.stat("DECAP_FIB_DROP"), e.stat("DECAP_NOT_HANDED")
		e.sendOnly("10.100.3.1")
		e.sendOnly(dlVRFAddr)
		deadline := time.Now().Add(3 * time.Second)
		for (e.stat("DECAP_FIB_DROP") == fib0 || e.stat("DECAP_NOT_HANDED") == not0) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if d := e.stat("DECAP_FIB_DROP") - fib0; d != 1 {
			t.Errorf("unreachable destination: DECAP_FIB_DROP +%d, want +1", d)
		}
		if d := e.stat("DECAP_NOT_HANDED") - not0; d != 1 {
			t.Errorf("the VRF's own address: DECAP_NOT_HANDED +%d, want +1", d)
		}
	})
}

// Without a VRF the lookup runs on the uplink itself, so the first packet
// is passed to the kernel without a hand-over (no metadata): the kernel's
// own lookup is the same one, and it resolves the neighbour.
func TestDecapNoNeighPassNoVRF(t *testing.T) {
	e := newDecapLive(t, false)
	for _, pod := range []string{dlPod4, dlPod6} {
		t.Run(pod, func(t *testing.T) {
			e.t = t
			rx := e.listenUDP(e.pod, pod)
			kernel0, tc0 := e.stat("DECAP_KERNEL"), e.stat("DECAP_TC_NEIGH")
			if got := e.send(rx, pod, 1, 5*time.Second); got != 1 {
				t.Fatalf("the first packet to %s did not arrive\n%s", pod, e.dump())
			}
			if e.stat("DECAP_KERNEL") != kernel0+1 || e.stat("DECAP_TC_NEIGH") != tc0 {
				t.Errorf("first packet: DECAP_KERNEL +%d (want +1), DECAP_TC_NEIGH +%d (want +0)",
					e.stat("DECAP_KERNEL")-kernel0, e.stat("DECAP_TC_NEIGH")-tc0)
			}
			redirect1 := e.stat("DECAP_REDIRECT")
			if got := e.send(rx, pod, 5, 5*time.Second); got != 5 {
				t.Fatalf("%d of 5 later packets arrived\n%s", got, e.dump())
			}
			if d := e.stat("DECAP_REDIRECT") - redirect1; d != 5 {
				t.Errorf("later packets: DECAP_REDIRECT +%d, want +5", d)
			}
		})
	}
}

// foreignHandOver loads an XDP program that writes a forged hand-over in
// front of every frame (struct decap_meta: the marker, the egress ifindex and
// the IPv4 next hop nh), points the frame at the node's uplink and redirects
// it to the sender's veth, so it arrives on the uplink carrying that
// metadata, as a frame from another native XDP program would.
func foreignHandOver(t *testing.T, ifindex uint32, nh net.IP, out int) *ebpf.Program {
	t.Helper()
	imm := func(b []byte) int64 {
		if len(b) == 2 {
			return int64(int16(binary.NativeEndian.Uint16(b)))
		}
		return int64(int32(binary.NativeEndian.Uint32(b)))
	}
	u32 := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.Mov.Imm(asm.R2, -decapMetaLen),
		asm.FnXdpAdjustMeta.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),
		asm.LoadMem(asm.R2, asm.R6, 8, asm.Word), // data_meta
		asm.LoadMem(asm.R3, asm.R6, 0, asm.Word), // data
		asm.LoadMem(asm.R4, asm.R6, 4, asm.Word), // data_end
		asm.Mov.Reg(asm.R5, asm.R2),
		asm.Add.Imm(asm.R5, decapMetaLen),
		asm.JGT.Reg(asm.R5, asm.R3, "pass"),
		asm.Mov.Reg(asm.R5, asm.R3),
		asm.Add.Imm(asm.R5, 6),
		asm.JGT.Reg(asm.R5, asm.R4, "pass"),
		asm.StoreImm(asm.R2, 0, imm(u32(ifindex)), asm.Word),
		asm.StoreImm(asm.R2, 4, imm(u32(decapMetaMarker)), asm.Word),
		asm.StoreImm(asm.R2, 8, unix.AF_INET, asm.Word),
		asm.StoreImm(asm.R2, 12, imm(nh.To4()), asm.Word),
		asm.StoreImm(asm.R2, 16, 0, asm.Word),
		asm.StoreImm(asm.R2, 20, 0, asm.Word),
		asm.StoreImm(asm.R2, 24, 0, asm.Word),
		asm.StoreImm(asm.R2, 28, 0, asm.Word),
		asm.StoreImm(asm.R3, 0, imm(dlMACi[0:4]), asm.Word),
		asm.StoreImm(asm.R3, 4, imm(dlMACi[4:6]), asm.Half),
		asm.Mov.Imm(asm.R1, int32(out)),
		asm.Mov.Imm(asm.R2, 0),
		asm.FnRedirect.Call(),
		asm.Return(),
		asm.Mov.Imm(asm.R0, int32(XDP_PASS)).WithSymbol("pass"),
		asm.Return(),
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, Instructions: insns, License: "GPL"})
	must(t, "load the forging program", err)
	t.Cleanup(func() { _ = prog.Close() })
	return prog
}

// A frame that arrives with another program's metadata in the hand-over's
// format gets no bpf_redirect_neigh. In native XDP vinbero_main clears the
// metadata of every frame on entry. In generic XDP it cannot see it: the
// veth turns the redirected frame into an skb that keeps the metadata's
// length, and vinbero_main writes 4 bytes of its own on entry, which
// replace it. The forged hand-over names the pod's host veth and a pod
// address (dlForged) that the node routes in the VRF only, so honouring it
// would deliver the frame; the kernel, routing it in the uplink's table, has
// no route for it.
func TestDecapHandOverIgnoresForeignMetadata(t *testing.T) {
	for _, generic := range []bool{false, true} {
		t.Run(map[bool]string{false: "native", true: "generic"}[generic], func(t *testing.T) {
			testDecapHandOverIgnoresForeignMetadata(t, generic)
		})
	}
}

func testDecapHandOverIgnoresForeignMetadata(t *testing.T, generic bool) {
	e := newDecapLiveMode(t, true, generic)
	if generic {
		// The redirected frame reaches the uplink through its NAPI.
		if out, err := exec.Command("ethtool", "-K", "dl-i", "gro", "on").CombinedOutput(); err != nil {
			t.Fatalf("GRO on the uplink: %v: %s", err, out)
		}
	}
	h := e.sndH
	must(t, "add the forging veth", h.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "dl-f"}, PeerName: "dl-g",
	}))
	f, err := h.LinkByName("dl-f")
	must(t, "dl-f", err)
	g, err := h.LinkByName("dl-g")
	must(t, "dl-g", err)
	s, err := h.LinkByName("dl-s")
	must(t, "dl-s", err)
	must(t, "dl-f up", h.LinkSetUp(f))
	must(t, "dl-g up", h.LinkSetUp(g))
	nsExec(t, e.snd, "ethtool", "-K", "dl-f", "tx", "off")
	prog := foreignHandOver(t, uint32(e.host.Attrs().Index), net.ParseIP(dlForged), s.Attrs().Index)
	e.inNS(e.snd, func() {
		x, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: g.Attrs().Index, Flags: link.XDPDriverMode})
		must(t, "attach the forging program", err)
		t.Cleanup(func() { _ = x.Close() })
	})
	must(t, "forged route", h.RouteAdd(&netlink.Route{LinkIndex: f.Attrs().Index, Dst: hostNet(dlForged), Scope: netlink.SCOPE_LINK}))
	must(t, "forged neighbour", h.NeighSet(&netlink.Neigh{
		LinkIndex: f.Attrs().Index, Family: netlink.FAMILY_V4, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP(dlForged), HardwareAddr: g.Attrs().HardwareAddr,
	}))

	rx := e.listenUDP(e.pod, dlForged)
	noRoute0, tc0 := ipExtCounter(t, "InNoRoutes"), e.stat("DECAP_TC_NEIGH")
	if got := e.send(rx, dlForged, 3, time.Second); got != 0 {
		t.Errorf("%d of 3 frames with a forged hand-over reached the pod", got)
	}
	// The kernel routed every forged frame in the uplink's table, where it
	// has no route: the frames did arrive, and were not handed over.
	if d := ipExtCounter(t, "InNoRoutes") - noRoute0; d != 3 {
		t.Errorf("the kernel routed %d of the 3 forged frames, want 3\n%s", d, e.dump())
	}
	if e.stat("DECAP_TC_NEIGH") != tc0 {
		t.Errorf("tc handed %d forged frames to bpf_redirect_neigh", e.stat("DECAP_TC_NEIGH")-tc0)
	}
}

// ipExtCounter reads one IpExt counter of the node's namespace. It reads the
// calling thread's view: /proc/net is the thread group leader's, and the main
// thread need not be in the node's namespace (a goroutine that exits locked
// to it leaves it wherever that goroutine took it).
func ipExtCounter(t *testing.T, name string) uint64 {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	raw, err := os.ReadFile("/proc/thread-self/net/netstat")
	must(t, "read /proc/net/netstat", err)
	var names []string
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "IpExt:" {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		for i, n := range names {
			if n == name && i < len(f) {
				var v uint64
				_, err := fmt.Sscan(f[i], &v)
				must(t, "parse "+name, err)
				return v
			}
		}
	}
	t.Fatalf("no IpExt counter %s", name)
	return 0
}

// A TCP flow whose segments are handed over in bursts: the node forgets
// the pod's neighbour every few milliseconds during a transfer, and the
// segments the sender sends in a burst (ACK-clocked, from softirq) reach
// the uplink's NAPI poll together. GRO on the uplink merges the passed
// segments, which carry the same hand-over, and tc hands each merged skb to
// bpf_redirect_neigh, which queues it until the neighbour resolves. Every
// byte arrives, at the pod in the VRF.
func TestDecapHandOverTCPWithGRO(t *testing.T) {
	e := newDecapLive(t, true)
	if out, err := exec.Command("ethtool", "-K", "dl-i", "gro", "on").CombinedOutput(); err != nil {
		t.Fatalf("GRO on the uplink: %v: %s", err, out)
	}
	var ln net.Listener
	e.inNS(e.pod, func() {
		var err error
		ln, err = net.Listen("tcp4", dlPod4+":0")
		must(t, "listen", err)
	})
	t.Cleanup(func() { _ = ln.Close() })
	var conn net.Conn
	e.inNS(e.snd, func() {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(dlSnd4)}, Timeout: 5 * time.Second}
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
	kernel0, tc0 := e.stat("DECAP_KERNEL"), e.stat("DECAP_TC_NEIGH")
	written := make(chan error, 1)
	go func() { _, err := conn.Write(data); written <- err }()
	read := make(chan error, 1)
	got := make([]byte, len(data))
	go func() {
		_ = peer.SetReadDeadline(time.Now().Add(60 * time.Second))
		_, err := io.ReadFull(peer, got)
		read <- err
	}()
	forget := &netlink.Neigh{LinkIndex: e.host.Attrs().Index, Family: netlink.FAMILY_V4, IP: net.ParseIP(dlPod4)}
	for done := false; !done; {
		select {
		case err := <-read:
			must(t, "read", err)
			done = true
		case <-time.After(2 * time.Millisecond):
			_ = netlink.NeighDel(forget) // absent between resolutions
		}
	}
	must(t, "write", <-written)
	if !bytes.Equal(got, data) {
		t.Fatal("the pod read different bytes")
	}
	kernel, tc := e.stat("DECAP_KERNEL")-kernel0, e.stat("DECAP_TC_NEIGH")-tc0
	t.Logf("%d segments handed over, %d skbs to bpf_redirect_neigh", kernel, tc)
	if tc == 0 {
		t.Fatalf("nothing went through the hand-over\n%s", e.dump())
	}
	if tc >= kernel {
		t.Fatalf("GRO merged no handed-over segments\n%s", e.dump())
	}
}

// The SIDs are bound to a VRF device, so their lookup reads the VRF's table
// only and needs no l3mdev rule (the kernel adds it with the first VRF of a
// namespace only). Without the rule the packet still reaches the pod, and
// the next hop the hand-over carries is the VRF's, not the main table's.
func TestDecapHandOverWithoutL3mdevRule(t *testing.T) {
	e := newDecapLive(t, true)
	t.Cleanup(func() { ensureL3mdevRules(t) })
	for _, fam := range []string{"-4", "-6"} {
		if out, err := exec.Command("ip", fam, "rule", "del", "pref", "1000", "l3mdev").CombinedOutput(); err != nil {
			t.Fatalf("delete the l3mdev rule (%s): %v: %s", fam, err, out)
		}
	}
	rx := e.listenUDP(e.pod, dlPod4)

	t.Run("main table without a route", func(t *testing.T) {
		e.t = t
		// The main table has no route to the pod; the VRF's has.
		tc0 := e.stat("DECAP_TC_NEIGH")
		if got := e.send(rx, dlPod4, 1, 5*time.Second); got != 1 {
			t.Fatalf("the packet did not arrive without the l3mdev rule\n%s", e.dump())
		}
		if e.stat("DECAP_TC_NEIGH") != tc0+1 {
			t.Errorf("DECAP_TC_NEIGH +%d, want +1 (the pod's neighbour was unresolved)\n%s", e.stat("DECAP_TC_NEIGH")-tc0, e.dump())
		}
	})
	t.Run("main table default via an unresolved gateway", func(t *testing.T) {
		e.t = t
		// A main default the lookup would end in through the ip rules.
		must(t, "add a main-table device", netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dl-m"}}))
		m, err := netlink.LinkByName("dl-m")
		must(t, "dl-m", err)
		t.Cleanup(func() { _ = netlink.LinkDel(m) })
		must(t, "dl-m up", netlink.LinkSetUp(m))
		addr, _ := netlink.ParseAddr("10.100.8.1/24")
		must(t, "dl-m address", netlink.AddrAdd(m, addr))
		_, def, _ := net.ParseCIDR("0.0.0.0/0")
		must(t, "main default", netlink.RouteAdd(&netlink.Route{Dst: def, Gw: net.ParseIP("10.100.8.2"), LinkIndex: m.Attrs().Index}))
		if got := e.send(rx, dlPod4, 1, 5*time.Second); got != 1 {
			t.Fatalf("the packet did not arrive without the l3mdev rule\n%s", e.dump())
		}
		ns, err := netlink.NeighList(m.Attrs().Index, netlink.FAMILY_V4)
		must(t, "list dl-m neighbours", err)
		for _, n := range ns {
			if n.IP.Equal(net.ParseIP("10.100.8.2")) {
				t.Errorf("a neighbour entry for the main default's gateway: a packet went there")
			}
		}
	})
}
