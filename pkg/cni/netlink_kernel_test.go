package cni

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// withHostAndPodNetns runs the test with the calling thread in a fresh
// "host" namespace and returns the path of a named "pod" namespace. Needs
// root.
func withHostAndPodNetns(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (netns, veth and VRF devices)")
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	podName := fmt.Sprintf("vbcni-test-%d", os.Getpid())
	pod, err := netns.NewNamed(podName) // switches the thread into it
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	host, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = netns.DeleteNamed(podName)
		_ = pod.Close()
		_ = host.Close()
		_ = orig.Close()
		runtime.UnlockOSThread()
	})
	return "/var/run/netns/" + podName
}

func TestKernelNetopsLifecycle(t *testing.T) {
	podNS := withHostAndPodNetns(t)
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	k := kernelNetops{}
	host, tmp := vethNames("c1", "net1")
	veth, err := k.CreateVeth(podNS, "net1", host, tmp, 1436)
	if err != nil {
		t.Fatalf("CreateVeth: %v", err)
	}
	if _, err := k.CreateVeth(podNS, "net1", host, tmp, 1436); err == nil {
		t.Error("CreateVeth over an existing pod interface succeeded")
	}
	podIP := netip.MustParseAddr("10.100.1.5")
	pc := PodConfig{
		Netns: podNS, IfName: "net1", Address: podIP,
		Routes: []netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")}, GwMAC: veth.HostMAC,
	}
	if err := k.ConfigurePod(pc); err != nil {
		t.Fatalf("ConfigurePod: %v", err)
	}
	if err := k.ConfigurePod(pc); err == nil {
		t.Error("ConfigurePod over an existing route succeeded; a conflict must not be replaced")
	}
	hc := HostConfig{Veth: host, VRF: "tenant-a", TableID: 100, PodIP: podIP, PodMAC: veth.PodMAC}
	if err := k.CheckHost(hc); err == nil {
		t.Error("CheckHost before setup succeeded")
	}
	if err := k.EnslaveHost(host, "tenant-a", 100); err != nil {
		t.Fatalf("EnslaveHost: %v", err)
	}
	for range 2 {
		if err := k.AddHostRoute(hc); err != nil {
			t.Fatalf("AddHostRoute: %v", err)
		}
	}
	if err := k.CheckPod(pc); err != nil {
		t.Errorf("CheckPod: %v", err)
	}
	if err := k.CheckHost(hc); err != nil {
		t.Errorf("CheckHost: %v", err)
	}

	// Pod side: /32, a permanent gateway neighbour, the subnet via it.
	h, closeNS, err := openNetns(podNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNS()
	pl, err := h.LinkByName("net1")
	if err != nil {
		t.Fatal(err)
	}
	if pl.Attrs().MTU != 1436 {
		t.Errorf("pod MTU = %d", pl.Attrs().MTU)
	}
	addrs, _ := h.AddrList(pl, unix.AF_INET)
	if len(addrs) != 1 || addrs[0].IPNet.String() != "10.100.1.5/32" {
		t.Errorf("pod addresses = %v", addrs)
	}
	neighs, _ := h.NeighList(pl.Attrs().Index, unix.AF_INET)
	if len(neighs) != 1 || neighs[0].State != netlink.NUD_PERMANENT || neighs[0].HardwareAddr.String() != veth.HostMAC.String() {
		t.Errorf("pod neighbours = %v", neighs)
	}
	routes, _ := h.RouteList(pl, unix.AF_INET)
	var subnet bool
	for _, r := range routes {
		if r.Dst != nil && r.Dst.String() == "10.100.0.0/16" && r.Gw.Equal(net.IP(podGateway.AsSlice())) {
			subnet = true
		}
	}
	if !subnet {
		t.Errorf("pod routes = %v", routes)
	}

	// Host side: the static /32 in the VRF table and a permanent neighbour.
	hl, _ := netlink.LinkByName(host)
	rs, _ := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE)
	if len(rs) != 1 || rs[0].Protocol != unix.RTPROT_STATIC || rs[0].LinkIndex != hl.Attrs().Index {
		t.Errorf("table 100 = %v", rs)
	}
	hn, _ := netlink.NeighList(hl.Attrs().Index, unix.AF_INET)
	if len(hn) != 1 || hn[0].State != netlink.NUD_PERMANENT {
		t.Errorf("host neighbours = %v", hn)
	}

	for range 2 {
		if err := k.DelHostRoute(hc); err != nil {
			t.Fatalf("DelHostRoute: %v", err)
		}
	}
	if err := k.CheckHost(hc); err == nil {
		t.Error("CheckHost after DelHostRoute succeeded")
	}
	for range 2 {
		if err := k.DeleteVeth(host); err != nil {
			t.Fatalf("DeleteVeth: %v", err)
		}
	}
	if _, err := netlink.LinkByName(host); err == nil {
		t.Error("host veth survived DeleteVeth")
	}
	if err := k.DelHostRoute(hc); err != nil {
		t.Errorf("DelHostRoute without the veth: %v", err)
	}

	// A veth another plugin owns under the pod interface name survives a
	// conflicting ADD and its rollback.
	if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "net1"}, PeerName: "other0"}); err != nil {
		t.Fatalf("add foreign veth: %v", err)
	}
	if _, err := k.CreateVeth(podNS, "net1", host, tmp, 1436); err == nil {
		t.Fatal("CreateVeth over a foreign interface succeeded")
	}
	if err := k.DeleteVeth(host); err != nil {
		t.Fatalf("DeleteVeth: %v", err)
	}
	if _, err := h.LinkByName("net1"); err != nil {
		t.Errorf("rollback removed the foreign veth: %v", err)
	}
}

func TestKernelNetopsL2Lifecycle(t *testing.T) {
	podNS := withHostAndPodNetns(t)
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatalf("add bridge: %v", err)
	}
	brLink, err := netlink.LinkByName("br-l2")
	if err != nil {
		t.Fatalf("lookup bridge: %v", err)
	}
	if err := netlink.LinkSetUp(brLink); err != nil {
		t.Fatalf("bridge up: %v", err)
	}

	k := kernelNetops{}
	if err := k.CheckBridgeHardening("br-l2", 0); err == nil {
		t.Error("CheckBridgeHardening before HardenBridge succeeded")
	}
	for range 2 {
		if err := k.HardenBridge("br-l2", 0); err != nil {
			t.Fatalf("HardenBridge: %v", err)
		}
	}
	if err := k.CheckBridgeHardening("br-l2", 0); err != nil {
		t.Errorf("CheckBridgeHardening: %v", err)
	}

	host, tmp := vethNames("c1-l2", "net1")
	veth, err := k.CreateVeth(podNS, "net1", host, tmp, 1422)
	if err != nil {
		t.Fatalf("CreateVeth: %v", err)
	}
	if err := k.CheckL2Host(host, "br-l2"); err == nil {
		t.Error("CheckL2Host before bridge enslavement succeeded")
	}
	hostLink, err := netlink.LinkByName(host)
	if err != nil {
		t.Fatalf("lookup host veth: %v", err)
	}
	if err := netlink.LinkSetMaster(hostLink, brLink); err != nil {
		t.Fatalf("enslave host veth to bridge: %v", err)
	}
	if err := k.LinkUp(host); err != nil {
		t.Fatalf("LinkUp: %v", err)
	}
	if err := k.CheckL2Host(host, "br-l2"); err == nil {
		t.Error("CheckL2Host passed before ForwardReservedGroups")
	}
	if err := k.ForwardReservedGroups(host); err != nil {
		t.Fatalf("ForwardReservedGroups: %v", err)
	}
	if err := k.CheckL2Host(host, "br-l2"); err != nil {
		t.Errorf("CheckL2Host: %v", err)
	}

	for range 2 {
		if err := k.AddStaticFDB(host, veth.PodMAC); err != nil {
			t.Fatalf("AddStaticFDB: %v", err)
		}
	}
	fdbEntries, err := netlink.NeighList(hostLink.Attrs().Index, unix.AF_BRIDGE)
	if err != nil {
		t.Fatalf("list bridge FDB: %v", err)
	}
	var foundFDB bool
	for _, n := range fdbEntries {
		if n.HardwareAddr.String() == veth.PodMAC.String() &&
			n.State&netlink.NUD_NOARP != 0 &&
			n.State&netlink.NUD_PERMANENT == 0 {
			foundFDB = true
			break
		}
	}
	if !foundFDB {
		t.Errorf("non-local static FDB (NUD_NOARP) for %s not found in %+v", veth.PodMAC, fdbEntries)
	}

	pc := PodL2Config{Netns: podNS, IfName: "net1", Address: netip.MustParsePrefix("10.200.1.5/16")}
	if err := k.ConfigurePodL2(pc); err != nil {
		t.Fatalf("ConfigurePodL2: %v", err)
	}
	if err := k.CheckPodL2(pc); err != nil {
		t.Errorf("CheckPodL2: %v", err)
	}

	h, closeNS, err := openNetns(podNS)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNS()
	pl, err := h.LinkByName("net1")
	if err != nil {
		t.Fatal(err)
	}
	if pl.Attrs().MTU != 1422 {
		t.Errorf("pod MTU = %d, want 1422", pl.Attrs().MTU)
	}
	addrs, _ := h.AddrList(pl, unix.AF_INET)
	if len(addrs) != 1 || addrs[0].IPNet.String() != "10.200.1.5/16" {
		t.Errorf("pod addresses = %v, want [10.200.1.5/16]", addrs)
	}

	for range 2 {
		if err := k.DelStaticFDB(host, veth.PodMAC); err != nil {
			t.Fatalf("DelStaticFDB: %v", err)
		}
	}
	if err := k.DeleteVeth(host); err != nil {
		t.Fatalf("DeleteVeth: %v", err)
	}
	if err := k.DelStaticFDB(host, veth.PodMAC); err != nil {
		t.Errorf("DelStaticFDB without the veth: %v", err)
	}
}

// readAddrAssignType reads /sys/class/net/<ifname>/addr_assign_type inside ns
// by mounting a private sysfs in a short-lived goroutine locked to its own OS
// thread (which exits without unlocking so CLONE_NEWNS never returns to the
// runtime thread pool).
func readAddrAssignType(t *testing.T, ns netns.NsHandle, ifname string) int {
	t.Helper()
	sysDir := t.TempDir()
	type result struct {
		val int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			ch <- result{err: fmt.Errorf("enter netns: %w", err)}
			return
		}
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			ch <- result{err: fmt.Errorf("unshare CLONE_NEWNS: %w", err)}
			return
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			ch <- result{err: fmt.Errorf("make mounts private: %w", err)}
			return
		}
		if err := unix.Mount("sysfs", sysDir, "sysfs", 0, ""); err != nil {
			ch <- result{err: fmt.Errorf("mount sysfs: %w", err)}
			return
		}
		defer func() { _ = unix.Unmount(sysDir, 0) }()
		raw, err := os.ReadFile(filepath.Join(sysDir, "class", "net", ifname, "addr_assign_type"))
		if err != nil {
			ch <- result{err: err}
			return
		}
		v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil {
			ch <- result{err: fmt.Errorf("parse addr_assign_type %q: %w", string(raw), err)}
			return
		}
		ch <- result{val: v}
	}()
	res := <-ch
	if res.err != nil {
		t.Fatalf("read addr_assign_type for %s: %v", ifname, res.err)
	}
	return res.val
}

// TestCreateVethHostMACSurvivesUdevPolicy verifies that CreateVeth registers
// the host veth with an explicit locally-administered unicast MAC
// (addr_assign_type == NET_ADDR_SET) so systemd-udev's MACAddressPolicy=persistent
// leaves it alone and packets sent from the pod through the permanent
// 169.254.1.1 gateway neighbour still reach the host through the kernel path
// (not dropped at ip_rcv_core as OTHERHOST).
func TestCreateVethHostMACSurvivesUdevPolicy(t *testing.T) {
	const (
		netAddrRandom = 1 // NET_ADDR_RANDOM
		netAddrStolen = 2 // NET_ADDR_STOLEN
		netAddrSet    = 3 // NET_ADDR_SET
	)
	podNSPath := withHostAndPodNetns(t)
	hostNS, err := netns.Get()
	if err != nil {
		t.Fatalf("get host netns: %v", err)
	}
	defer func() { _ = hostNS.Close() }()
	podNS, err := netns.GetFromPath(podNSPath)
	if err != nil {
		t.Fatalf("open pod netns: %v", err)
	}
	defer func() { _ = podNS.Close() }()

	vrfDev := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}
	if err := netlink.LinkAdd(vrfDev); err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	if err := netlink.LinkSetUp(vrfDev); err != nil {
		t.Fatalf("VRF up: %v", err)
	}
	hostIP := netip.MustParseAddr("10.100.0.1")
	if err := netlink.AddrAdd(vrfDev, &netlink.Addr{IPNet: prefixToIPNet(netip.PrefixFrom(hostIP, 32))}); err != nil {
		t.Fatalf("assign host VRF IP: %v", err)
	}

	k := kernelNetops{}
	hostIf, tmpIf := vethNames("c-udev", "net1")
	veth, err := k.CreateVeth(podNSPath, "net1", hostIf, tmpIf, 1436)
	if err != nil {
		t.Fatalf("CreateVeth: %v", err)
	}
	podIP := netip.MustParseAddr("10.100.1.5")
	if err := k.ConfigurePod(PodConfig{
		Netns:   podNSPath,
		IfName:  "net1",
		Address: podIP,
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")},
		GwMAC:   veth.HostMAC,
	}); err != nil {
		t.Fatalf("ConfigurePod: %v", err)
	}
	if err := k.EnslaveHost(hostIf, "tenant-a", 100); err != nil {
		t.Fatalf("EnslaveHost: %v", err)
	}
	if err := k.AddHostRoute(HostConfig{
		Veth: hostIf, VRF: "tenant-a", TableID: 100, PodIP: podIP, PodMAC: veth.PodMAC,
	}); err != nil {
		t.Fatalf("AddHostRoute: %v", err)
	}

	// Simulate systemd-udev's link_generate_new_hw_addr() under
	// MACAddressPolicy=persistent: any link whose addr_assign_type is not
	// NET_ADDR_SET or NET_ADDR_STOLEN gets a new MAC.
	hostAssignType := readAddrAssignType(t, hostNS, hostIf)
	if hostAssignType != netAddrSet && hostAssignType != netAddrStolen {
		hl, err := netlink.LinkByName(hostIf)
		if err != nil {
			t.Fatalf("LinkByName(%s): %v", hostIf, err)
		}
		newMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
		if bytes.Equal(hl.Attrs().HardwareAddr, newMAC) {
			newMAC[5] ^= 0x01
		}
		if err := netlink.LinkSetHardwareAddr(hl, newMAC); err != nil {
			t.Fatalf("simulate udev MAC rewrite on %s: %v", hostIf, err)
		}
	}

	// Listen on the host VRF IP (kernel path, no XDP) and send a UDP datagram
	// from the pod via 169.254.1.1.
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "tenant-a")
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", hostIP.String()+":0")
	if err != nil {
		t.Fatalf("listen UDP on VRF tenant-a: %v", err)
	}
	defer func() { _ = pc.Close() }()
	dstAddr := pc.LocalAddr().(*net.UDPAddr)

	var (
		sendWG  sync.WaitGroup
		sendErr error
	)
	sendWG.Add(1)
	go func(pNS netns.NsHandle) {
		defer sendWG.Done()
		runtime.LockOSThread()
		// Keep this short-lived goroutine locked to its OS thread until exit
		// so a pod-netns thread is never returned to the Go runtime pool.
		if err := netns.Set(pNS); err != nil {
			sendErr = err
			return
		}
		conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IP(podIP.AsSlice())}, dstAddr)
		if err != nil {
			sendErr = err
			return
		}
		defer func() { _ = conn.Close() }()
		_, sendErr = conn.Write([]byte("hello-kernel-path"))
	}(podNS)
	sendWG.Wait()
	if sendErr != nil {
		t.Fatalf("pod UDP send: %v", sendErr)
	}

	if err := pc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("host VRF did not receive pod UDP packet through kernel path (host addr_assign_type=%d; stale gateway MAC causes OTHERHOST drop): %v",
			hostAssignType, err)
	}
	if got := string(buf[:n]); got != "hello-kernel-path" {
		t.Fatalf("received %q, want %q", got, "hello-kernel-path")
	}

	if hostAssignType != netAddrSet {
		t.Errorf("host veth %s addr_assign_type = %d, want %d (NET_ADDR_SET)", hostIf, hostAssignType, netAddrSet)
	}
	if len(veth.HostMAC) != 6 || veth.HostMAC[0]&0x03 != 0x02 {
		t.Errorf("host veth MAC = %s, want 6-byte locally-administered unicast address", veth.HostMAC)
	}
	if podAssignType := readAddrAssignType(t, podNS, "net1"); podAssignType != netAddrRandom {
		t.Errorf("pod veth net1 addr_assign_type = %d, want %d (NET_ADDR_RANDOM)", podAssignType, netAddrRandom)
	}
}

func TestRandomLocalUnicastMAC(t *testing.T) {
	seen := make(map[string]struct{}, 32)
	for range 32 {
		mac, err := randomLocalUnicastMAC()
		if err != nil {
			t.Fatalf("randomLocalUnicastMAC: %v", err)
		}
		if len(mac) != 6 {
			t.Fatalf("len(mac) = %d, want 6", len(mac))
		}
		if mac[0]&0x01 != 0 {
			t.Errorf("mac %s has multicast bit set", mac)
		}
		if mac[0]&0x02 == 0 {
			t.Errorf("mac %s lacks locally-administered bit", mac)
		}
		seen[mac.String()] = struct{}{}
	}
	if len(seen) < 2 {
		t.Errorf("generated only %d distinct MACs across 32 calls", len(seen))
	}
}
