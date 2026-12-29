package cni

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func assertHostLinkAbsent(t *testing.T, name string) {
	t.Helper()
	if _, err := netlink.LinkByName(name); err == nil {
		t.Errorf("host link %s unexpectedly exists", name)
	} else if !isNotFound(err) {
		t.Errorf("lookup host link %s: %v", name, err)
	}
}

func assertPodLinkAbsent(t *testing.T, podNS, name string) {
	t.Helper()
	h, closeNS, err := openNetns(podNS)
	if err != nil {
		t.Fatalf("open pod netns: %v", err)
	}
	defer closeNS()
	if _, err := h.LinkByName(name); err == nil {
		t.Errorf("pod link %s unexpectedly exists", name)
	} else if !isNotFound(err) {
		t.Errorf("lookup pod link %s: %v", name, err)
	}
}

func TestCreateVethPeerFailures(t *testing.T) {
	t.Run("pod_interface_exists", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		h, closeNS, err := openNetns(podNS)
		if err != nil {
			t.Fatal(err)
		}
		defer closeNS()
		if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "net1"}, PeerName: "foreign0"}); err != nil {
			t.Fatalf("add foreign veth: %v", err)
		}
		orig, err := h.LinkByName("net1")
		if err != nil {
			t.Fatal(err)
		}

		host, tmp := vethNames("peer-exist", "net1")
		_, err = (kernelNetops{}).CreateVeth(podNS, "net1", host, tmp, 1436)
		if err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("CreateVeth error = %v, want already exists", err)
		}
		after, err := h.LinkByName("net1")
		if err != nil {
			t.Fatalf("foreign pod link removed: %v", err)
		}
		if after.Attrs().Index != orig.Attrs().Index || after.Attrs().HardwareAddr.String() != orig.Attrs().HardwareAddr.String() {
			t.Errorf("foreign pod link changed: got index=%d mac=%s, want index=%d mac=%s",
				after.Attrs().Index, after.Attrs().HardwareAddr, orig.Attrs().Index, orig.Attrs().HardwareAddr)
		}
		assertHostLinkAbsent(t, host)
	})

	t.Run("live_pair_survives_conflict", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		k := kernelNetops{}
		host, tmp := vethNames("live-pair", "net1")
		first, err := k.CreateVeth(podNS, "net1", host, tmp, 1436)
		if err != nil {
			t.Fatalf("first CreateVeth: %v", err)
		}
		origHost, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatal(err)
		}
		h, closeNS, err := openNetns(podNS)
		if err != nil {
			t.Fatal(err)
		}
		defer closeNS()
		origPod, err := h.LinkByName("net1")
		if err != nil {
			t.Fatal(err)
		}

		if _, err := k.CreateVeth(podNS, "net1", host, tmp, 1436); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("second CreateVeth error = %v, want already exists", err)
		}
		hl, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatalf("live host link removed: %v", err)
		}
		if hl.Attrs().Index != origHost.Attrs().Index || hl.Attrs().HardwareAddr.String() != first.HostMAC.String() {
			t.Errorf("live host link changed: got index=%d mac=%s, want index=%d mac=%s",
				hl.Attrs().Index, hl.Attrs().HardwareAddr, origHost.Attrs().Index, first.HostMAC)
		}
		pl, err := h.LinkByName("net1")
		if err != nil {
			t.Fatalf("live pod link removed: %v", err)
		}
		if pl.Attrs().Index != origPod.Attrs().Index || pl.Attrs().HardwareAddr.String() != first.PodMAC.String() {
			t.Errorf("live pod link changed: got index=%d mac=%s, want index=%d mac=%s",
				pl.Attrs().Index, pl.Attrs().HardwareAddr, origPod.Attrs().Index, first.PodMAC)
		}
	})

	t.Run("stale_legacy_host_pair_recovered", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		host, tmp := vethNames("stale-host", "net1")
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: host}, PeerName: tmp}); err != nil {
			t.Fatalf("add stale legacy veth: %v", err)
		}
		k := kernelNetops{}
		veth, err := k.CreateVeth(podNS, "net1", host, tmp, 1436)
		if err != nil {
			t.Fatalf("CreateVeth over stale legacy host veth: %v", err)
		}
		assertHostLinkAbsent(t, tmp)
		hl, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatalf("lookup host link: %v", err)
		}
		if hl.Attrs().MTU != 1436 || hl.Attrs().HardwareAddr.String() != veth.HostMAC.String() {
			t.Errorf("host link mtu=%d mac=%s, want mtu=1436 mac=%s", hl.Attrs().MTU, hl.Attrs().HardwareAddr, veth.HostMAC)
		}
		h, closeNS, err := openNetns(podNS)
		if err != nil {
			t.Fatal(err)
		}
		defer closeNS()
		pl, err := h.LinkByName("net1")
		if err != nil {
			t.Fatalf("lookup pod link: %v", err)
		}
		if pl.Attrs().MTU != 1436 || pl.Attrs().HardwareAddr.String() != veth.PodMAC.String() {
			t.Errorf("pod link mtu=%d mac=%s, want mtu=1436 mac=%s", pl.Attrs().MTU, pl.Attrs().HardwareAddr, veth.PodMAC)
		}
	})

	t.Run("stale_legacy_moved_pair_recovered", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		host, tmp := vethNames("stale-moved", "net1")
		ns, err := netns.GetFromPath(podNS)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ns.Close() }()
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs:     netlink.LinkAttrs{Name: host},
			PeerName:      tmp,
			PeerNamespace: netlink.NsFd(ns),
		}); err != nil {
			t.Fatalf("add stale moved veth: %v", err)
		}
		k := kernelNetops{}
		veth, err := k.CreateVeth(podNS, "net1", host, tmp, 1436)
		if err != nil {
			t.Fatalf("CreateVeth over stale moved veth: %v", err)
		}
		assertPodLinkAbsent(t, podNS, tmp)
		h, closeNS, err := openNetns(podNS)
		if err != nil {
			t.Fatal(err)
		}
		defer closeNS()
		pl, err := h.LinkByName("net1")
		if err != nil {
			t.Fatalf("lookup pod link: %v", err)
		}
		if pl.Attrs().MTU != 1436 || pl.Attrs().HardwareAddr.String() != veth.PodMAC.String() {
			t.Errorf("pod link mtu=%d mac=%s, want mtu=1436 mac=%s", pl.Attrs().MTU, pl.Attrs().HardwareAddr, veth.PodMAC)
		}
	})

	t.Run("foreign_host_veth_preserved", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		host, tmp := vethNames("foreign-host", "net1")
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: host}, PeerName: "foreignpeer0"}); err != nil {
			t.Fatalf("add foreign host veth: %v", err)
		}
		orig, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatal(err)
		}
		_, err = (kernelNetops{}).CreateVeth(podNS, "net1", host, tmp, 1436)
		if err == nil {
			t.Fatal("CreateVeth over foreign host veth succeeded")
		}
		after, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatalf("foreign host veth was removed: %v", err)
		}
		if after.Attrs().Index != orig.Attrs().Index {
			t.Errorf("foreign host veth index changed: got %d, want %d", after.Attrs().Index, orig.Attrs().Index)
		}
		if _, err := netlink.LinkByName("foreignpeer0"); err != nil {
			t.Errorf("foreign host peer was removed: %v", err)
		}
		assertPodLinkAbsent(t, podNS, "net1")
	})

	t.Run("other_namespace_live_veth_preserved", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		// Create a second live namespace holding a veth pair with the same hostIf.
		hostNS, err := netns.Get()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hostNS.Close() }()
		otherName := fmt.Sprintf("vbcni-other-%d", os.Getpid())
		otherNS, err := netns.NewNamed(otherName)
		if err != nil {
			t.Fatal(err)
		}
		if err := netns.Set(hostNS); err != nil {
			_ = netns.DeleteNamed(otherName)
			_ = otherNS.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = netns.DeleteNamed(otherName)
			_ = otherNS.Close()
		})

		host, tmp := vethNames("other-ns", "net1")
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs:     netlink.LinkAttrs{Name: host},
			PeerName:      tmp,
			PeerNamespace: netlink.NsFd(otherNS),
		}); err != nil {
			t.Fatalf("add veth in other netns: %v", err)
		}
		orig, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatal(err)
		}
		// Targeting podNS (not otherNS) must not delete otherNS's pair even
		// when its peer happens to be named tmp.
		if _, err := (kernelNetops{}).CreateVeth(podNS, "net1", host, tmp, 1436); err == nil {
			t.Fatal("CreateVeth deleted a live veth whose peer lives in another namespace")
		}
		after, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatalf("other namespace host veth was removed: %v", err)
		}
		if after.Attrs().Index != orig.Attrs().Index {
			t.Errorf("other namespace host veth index changed: got %d, want %d", after.Attrs().Index, orig.Attrs().Index)
		}
		assertPodLinkAbsent(t, podNS, "net1")
	})

	t.Run("host_name_taken_by_non_veth", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		host, tmp := vethNames("host-dummy", "net1")
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: host}}); err != nil {
			t.Fatalf("add dummy link: %v", err)
		}
		_, err := (kernelNetops{}).CreateVeth(podNS, "net1", host, tmp, 1436)
		if err == nil {
			t.Fatal("CreateVeth over non-veth host link succeeded")
		}
		l, err := netlink.LinkByName(host)
		if err != nil {
			t.Fatalf("non-veth host link was removed: %v", err)
		}
		if _, ok := l.(*netlink.Dummy); !ok {
			t.Errorf("host link type = %T, want *netlink.Dummy", l)
		}
		assertPodLinkAbsent(t, podNS, "net1")
	})

	t.Run("invalid_netns_file", func(t *testing.T) {
		_ = withHostAndPodNetns(t)
		notNS := filepath.Join(t.TempDir(), "not-a-netns")
		if err := os.WriteFile(notNS, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		host, tmp := vethNames("bad-ns-file", "net1")
		if _, err := (kernelNetops{}).CreateVeth(notNS, "net1", host, tmp, 1436); err == nil {
			t.Fatal("CreateVeth with non-netns file succeeded")
		}
		assertHostLinkAbsent(t, host)
	})

	t.Run("invalid_peer_name", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		host, tmp := vethNames("bad-peer-name", "net1")
		longPeer := strings.Repeat("p", 20)
		if _, err := (kernelNetops{}).CreateVeth(podNS, longPeer, host, tmp, 1436); err == nil {
			t.Fatal("CreateVeth with overlong peer name succeeded")
		}
		assertHostLinkAbsent(t, host)
	})
}

func withNamedPodNetns(t *testing.T, podName string) (string, func()) {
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
	podHandle, err := netns.NewNamed(podName)
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	hostNS, err := netns.New()
	if err != nil {
		_ = netns.Set(orig)
		_ = netns.DeleteNamed(podName)
		_ = podHandle.Close()
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	podDeleted := false
	deletePod := func() {
		if podDeleted {
			return
		}
		if err := netns.DeleteNamed(podName); err != nil {
			t.Fatalf("DeleteNamed(%s): %v", podName, err)
		}
		_ = podHandle.Close()
		podDeleted = true
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		if !podDeleted {
			_ = netns.DeleteNamed(podName)
			_ = podHandle.Close()
		}
		_ = hostNS.Close()
		_ = orig.Close()
		runtime.UnlockOSThread()
	})
	return "/var/run/netns/" + podName, deletePod
}

func TestNamespaceGone(t *testing.T) {
	podName := fmt.Sprintf("vbcni-gone-%d", os.Getpid())
	podPath, deletePod := withNamedPodNetns(t, podName)

	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
		t.Skipf("no VRF support: %v", err)
	}

	// Plugin.Add against a nonexistent namespace fails cleanly and releases IPAM.
	gonePath := filepath.Join(t.TempDir(), "missing-netns")
	p, r, dir := newKernelTestPlugin(t, "10.100.1.4/16")
	missingArgs := testArgs("gone-create", "tenant-a", 100, "")
	missingArgs.Netns = gonePath
	if _, err := p.Add(missingArgs); err == nil || !strings.Contains(err.Error(), "open netns") {
		t.Fatalf("Plugin.Add on missing netns error = %v, want open netns error", err)
	}
	hostMissing, _ := vethNames("gone-create", "net1")
	assertHostLinkAbsent(t, hostMissing)
	if _, ok, err := (&Store{Dir: dir}).Get("gone-create", "net1"); err != nil || ok {
		t.Errorf("store record survived failed ADD: ok=%v err=%v", ok, err)
	}
	if len(r.ipamDels) != 1 {
		t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
	}

	// Create a full attachment through Plugin.Add, then delete the pod namespace
	// and verify Plugin.Check fails while Plugin.Del succeeds cleanly.
	p2, r2, dir2 := newKernelTestPlugin(t, "10.100.1.7/16")
	args := testArgs("gone-del", "tenant-a", 100, "")
	args.Netns = podPath
	if _, err := p2.Add(args); err != nil {
		t.Fatalf("Plugin.Add: %v", err)
	}
	host, _ := vethNames("gone-del", "net1")
	if err := p2.Check(args); err != nil {
		t.Fatalf("Plugin.Check before namespace removal: %v", err)
	}

	deletePod()

	if err := p2.Check(args); err == nil {
		t.Error("Plugin.Check succeeded after pod namespace was removed")
	}
	if err := p2.Del(args); err != nil {
		t.Errorf("Plugin.Del after pod namespace removed: %v", err)
	}
	assertHostLinkAbsent(t, host)
	if _, ok, err := (&Store{Dir: dir2}).Get("gone-del", "net1"); err != nil || ok {
		t.Errorf("store record survived DEL: ok=%v err=%v", ok, err)
	}
	if len(r2.ipamDels) != 1 {
		t.Errorf("ipamDels = %v, want 1 release", r2.ipamDels)
	}
	routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("RouteListFiltered: %v", err)
	}
	if len(routes) != 0 {
		t.Errorf("routes remaining in table 100 after DEL = %v", routes)
	}
}

func TestReplacedNamespaceDoesNotTouchUnrelatedInterface(t *testing.T) {
	podName := fmt.Sprintf("vbcni-rebind-%d", os.Getpid())
	podPath, deletePod := withNamedPodNetns(t, podName)

	k := kernelNetops{}
	host, tmp := vethNames("rebind", "net1")
	veth, err := k.CreateVeth(podPath, "net1", host, tmp, 1436)
	if err != nil {
		t.Fatalf("CreateVeth: %v", err)
	}

	// Replace the named namespace at the same path with a fresh namespace whose
	// unrelated eth0 sits at the same numeric ifindex that net1 held.
	deletePod()
	hostNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hostNS.Close() }()
	replacement, err := netns.NewNamed(podName)
	if err != nil {
		t.Fatalf("NewNamed replacement: %v", err)
	}
	if err := netns.Set(hostNS); err != nil {
		_ = netns.DeleteNamed(podName)
		_ = replacement.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = netns.DeleteNamed(podName)
		_ = replacement.Close()
	})

	h, closeNS, err := openNetns(podPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNS()
	if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}); err != nil {
		t.Fatalf("add eth0 in replacement netns: %v", err)
	}

	err = k.ConfigurePod(PodConfig{
		Netns:   podPath,
		IfName:  "net1",
		Address: netip.MustParseAddr("10.100.1.9"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")},
		GwMAC:   veth.HostMAC,
	})
	if err == nil {
		t.Fatal("ConfigurePod succeeded on replaced namespace without net1")
	}
	err = k.ConfigurePodL2(PodL2Config{
		Netns:   podPath,
		IfName:  "net1",
		Address: netip.MustParsePrefix("10.200.1.9/16"),
	})
	if err == nil {
		t.Fatal("ConfigurePodL2 succeeded on replaced namespace without net1")
	}

	eth0, err := h.LinkByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	if eth0.Attrs().Flags&unix.IFF_UP != 0 {
		t.Errorf("unrelated eth0 was brought UP: flags=%v", eth0.Attrs().Flags)
	}
	addrs, err := h.AddrList(eth0, unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 0 {
		t.Errorf("unrelated eth0 received addresses: %v", addrs)
	}
}

func newKernelTestPlugin(t *testing.T, ip string) (*Plugin, *recorder, string) {
	t.Helper()
	p, r, dir := newTestPlugin(t, ip)
	p.Net = kernelNetops{}
	p.Daemon("").(*fakeDaemon).ifindexOf = func(vrf string) uint32 {
		l, err := netlink.LinkByName(vrf)
		if err != nil {
			return 0
		}
		return uint32(l.Attrs().Index)
	}
	return p, r, dir
}

func TestPluginAddRollbackLeavesNothingBehind(t *testing.T) {
	t.Run("configure_pod_route_conflict", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
			t.Skipf("no VRF support: %v", err)
		}
		// Install a conflicting subnet route in the pod netns so CreateVeth
		// succeeds and ConfigurePod fails on RouteAdd.
		h, closeNS, err := openNetns(podNS)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}); err != nil {
			closeNS()
			t.Fatalf("add dummy eth0: %v", err)
		}
		eth0, err := h.LinkByName("eth0")
		if err != nil {
			closeNS()
			t.Fatal(err)
		}
		if err := h.LinkSetUp(eth0); err != nil {
			closeNS()
			t.Fatal(err)
		}
		if err := h.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: prefixToIPNet(netip.MustParsePrefix("10.100.0.0/16"))}); err != nil {
			closeNS()
			t.Fatalf("add conflicting route: %v", err)
		}
		closeNS()

		p, r, dir := newKernelTestPlugin(t, "10.100.1.5/16")
		args := testArgs("rb-pod", "tenant-a", 100, "")
		args.Netns = podNS
		if _, err := p.Add(args); err == nil {
			t.Fatal("Add succeeded despite conflicting pod route")
		}
		host, _ := vethNames("rb-pod", "net1")
		assertHostLinkAbsent(t, host)
		assertPodLinkAbsent(t, podNS, "net1")
		if _, ok, err := (&Store{Dir: dir}).Get("rb-pod", "net1"); err != nil || ok {
			t.Errorf("store record survived rollback: ok=%v err=%v", ok, err)
		}
		if len(r.ipamDels) != 1 {
			t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
		}
	})

	t.Run("daemon_add_ac_failure", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
			t.Skipf("no VRF support: %v", err)
		}
		p, r, dir := newKernelTestPlugin(t, "10.100.1.6/16")
		r.fail = "rpc ac-add"
		args := testArgs("rb-ac", "tenant-a", 100, "")
		args.Netns = podNS
		if _, err := p.Add(args); err == nil {
			t.Fatal("Add succeeded despite daemon AddAC failure")
		}
		host, _ := vethNames("rb-ac", "net1")
		assertHostLinkAbsent(t, host)
		assertPodLinkAbsent(t, podNS, "net1")
		if _, ok, err := (&Store{Dir: dir}).Get("rb-ac", "net1"); err != nil || ok {
			t.Errorf("store record survived rollback: ok=%v err=%v", ok, err)
		}
		if len(r.ipamDels) != 1 {
			t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
		}
	})

	t.Run("peer_creation_conflict_preserves_foreign_iface", func(t *testing.T) {
		podNS := withHostAndPodNetns(t)
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
			t.Skipf("no VRF support: %v", err)
		}
		h, closeNS, err := openNetns(podNS)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "net1"}, PeerName: "foreign1"}); err != nil {
			closeNS()
			t.Fatalf("add foreign veth: %v", err)
		}
		closeNS()

		p, r, dir := newKernelTestPlugin(t, "10.100.1.8/16")
		args := testArgs("rb-foreign", "tenant-a", 100, "")
		args.Netns = podNS
		if _, err := p.Add(args); err == nil {
			t.Fatal("Add succeeded over foreign pod interface")
		}
		host, _ := vethNames("rb-foreign", "net1")
		assertHostLinkAbsent(t, host)
		h, closeNS, err = openNetns(podNS)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.LinkByName("net1"); err != nil {
			closeNS()
			t.Errorf("rollback removed foreign net1: %v", err)
		}
		closeNS()
		if _, ok, err := (&Store{Dir: dir}).Get("rb-foreign", "net1"); err != nil || ok {
			t.Errorf("store record survived rollback: ok=%v err=%v", ok, err)
		}
		if len(r.ipamDels) != 1 {
			t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
		}
	})
}

func assertNoHostTeardownRPCs(t *testing.T, calls []string) {
	t.Helper()
	for _, c := range calls {
		for _, bad := range []string{"rpc device-detach", "rpc ac-remove", "rpc hl2-delete", "rpc bridge-member-remove"} {
			if strings.HasPrefix(c, bad) {
				t.Errorf("unexpected host teardown RPC %q in %v", c, calls)
			}
		}
	}
}

func TestDelL2AfterHostMACChange(t *testing.T) {
	args := testArgsL2("changed-mac", "")
	args.Netns = withHostAndPodNetns(t)
	p, r, dir := newKernelTestPlugin(t, "10.200.1.5/24")
	host, tmp := vethNames(args.ContainerID, args.IfName)
	a := Attachment{ContainerID: args.ContainerID, IfName: args.IfName, Mode: ModeL2, HostVeth: host, VRF: "tenant-l2"}
	if _, err := p.createVeth(&Store{Dir: dir}, &NetConf{MTU: 1422, TxChecksumOffload: true}, args, &a, tmp); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(host)
	if err != nil {
		t.Fatal(err)
	}
	mac := link.Attrs().HardwareAddr
	mac[5] ^= 1
	if err := netlink.LinkSetHardwareAddr(link, mac); err != nil {
		t.Fatal(err)
	}
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	assertHostLinkAbsent(t, host)
	assertPodLinkAbsent(t, args.Netns, args.IfName)
	if callIndex(r.calls, "rpc hl2-delete "+host) < 0 || len(r.ipamDels) != 1 {
		t.Errorf("DEL did not remove the circuit and release the lease: %v", r.calls)
	}
}

func TestPluginAddPreservesForeignHostVeth(t *testing.T) {
	for _, mode := range []string{"l3", "l2"} {
		t.Run(mode+"_same_netns_foreign_veth", func(t *testing.T) {
			podNS := withHostAndPodNetns(t)
			if mode == "l3" {
				if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
					t.Skipf("no VRF support: %v", err)
				}
			} else {
				if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}}); err != nil {
					t.Fatalf("add bridge: %v", err)
				}
			}
			cid := "rb-fhost-" + mode
			host, _ := vethNames(cid, "net1")
			if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: host}, PeerName: "foreignpeer1"}); err != nil {
				t.Fatalf("add foreign host veth: %v", err)
			}
			orig, err := netlink.LinkByName(host)
			if err != nil {
				t.Fatal(err)
			}

			p, r, dir := newKernelTestPlugin(t, "10.100.1.9/16")
			args := testArgs(cid, "tenant-a", 100, "")
			if mode == "l2" {
				args = testArgsL2(cid, "")
			}
			args.Netns = podNS
			if _, err := p.Add(args); err == nil {
				t.Fatal("Plugin.Add succeeded over foreign host veth")
			}

			after, err := netlink.LinkByName(host)
			if err != nil {
				t.Fatalf("Plugin.Add rollback deleted foreign host veth: %v", err)
			}
			if after.Attrs().Index != orig.Attrs().Index {
				t.Errorf("foreign host veth index changed: got %d, want %d", after.Attrs().Index, orig.Attrs().Index)
			}
			if _, err := netlink.LinkByName("foreignpeer1"); err != nil {
				t.Errorf("foreign host peer was removed: %v", err)
			}
			assertPodLinkAbsent(t, podNS, "net1")
			assertNoHostTeardownRPCs(t, r.calls)
			if _, ok, err := (&Store{Dir: dir}).Get(cid, "net1"); err != nil || ok {
				t.Errorf("store record survived rollback: ok=%v err=%v", ok, err)
			}
			if len(r.ipamDels) != 1 {
				t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
			}
		})

		t.Run(mode+"_other_netns_live_veth", func(t *testing.T) {
			podNS := withHostAndPodNetns(t)
			if mode == "l3" {
				if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
					t.Skipf("no VRF support: %v", err)
				}
			} else {
				if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}}); err != nil {
					t.Fatalf("add bridge: %v", err)
				}
			}
			hostNS, err := netns.Get()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hostNS.Close() }()
			otherName := fmt.Sprintf("vbcni-other-%s-%d", mode, os.Getpid())
			otherNS, err := netns.NewNamed(otherName)
			if err != nil {
				t.Fatal(err)
			}
			if err := netns.Set(hostNS); err != nil {
				_ = netns.DeleteNamed(otherName)
				_ = otherNS.Close()
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = netns.DeleteNamed(otherName)
				_ = otherNS.Close()
			})

			cid := "rb-other-" + mode
			host, tmp := vethNames(cid, "net1")
			if err := netlink.LinkAdd(&netlink.Veth{
				LinkAttrs:     netlink.LinkAttrs{Name: host},
				PeerName:      tmp,
				PeerNamespace: netlink.NsFd(otherNS),
			}); err != nil {
				t.Fatalf("add other-netns veth: %v", err)
			}
			orig, err := netlink.LinkByName(host)
			if err != nil {
				t.Fatal(err)
			}

			p, r, dir := newKernelTestPlugin(t, "10.100.1.10/16")
			args := testArgs(cid, "tenant-a", 100, "")
			if mode == "l2" {
				args = testArgsL2(cid, "")
			}
			args.Netns = podNS
			if _, err := p.Add(args); err == nil {
				t.Fatal("Plugin.Add succeeded over live veth in another namespace")
			}

			after, err := netlink.LinkByName(host)
			if err != nil {
				t.Fatalf("Plugin.Add rollback deleted other-netns host veth: %v", err)
			}
			if after.Attrs().Index != orig.Attrs().Index {
				t.Errorf("other-netns host veth index changed: got %d, want %d", after.Attrs().Index, orig.Attrs().Index)
			}
			assertPodLinkAbsent(t, podNS, "net1")
			assertNoHostTeardownRPCs(t, r.calls)
			if _, ok, err := (&Store{Dir: dir}).Get(cid, "net1"); err != nil || ok {
				t.Errorf("store record survived rollback: ok=%v err=%v", ok, err)
			}
			if len(r.ipamDels) != 1 {
				t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
			}
		})
	}
}

func TestPluginAddL2PreCreateFailurePreservesForeignHostVeth(t *testing.T) {
	cases := []struct {
		name      string
		failRPC   string
		extraConf string
		addBridge bool
	}{
		{
			name:      "ensure_bridge_domain",
			failRPC:   "rpc bd-verify",
			addBridge: true,
		},
		{
			name:      "ensure_binding",
			failRPC:   "rpc vrf-bgp-bind",
			extraConf: `,"rd":"65100:1","rts":[{"family":"evpn","rt":"65000:100"}],"locator":"LOC1"`,
			addBridge: true,
		},
		{
			name:      "harden_bridge",
			addBridge: false, // missing bridge makes kernelNetops.HardenBridge fail
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			podNS := withHostAndPodNetns(t)
			if tc.addBridge {
				if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-l2"}}); err != nil {
					t.Fatalf("add bridge: %v", err)
				}
			}
			cid := "rb-l2pre-" + tc.name
			host, _ := vethNames(cid, "net1")
			if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: host}, PeerName: "foreignl2pre"}); err != nil {
				t.Fatalf("add foreign host veth: %v", err)
			}
			orig, err := netlink.LinkByName(host)
			if err != nil {
				t.Fatal(err)
			}

			p, r, dir := newKernelTestPlugin(t, "10.200.1.11/24")
			r.fail = tc.failRPC
			args := testArgsL2(cid, tc.extraConf)
			args.Netns = podNS
			if _, err := p.Add(args); err == nil {
				t.Fatalf("Plugin.Add succeeded despite pre-create failure (%s)", tc.name)
			}

			after, err := netlink.LinkByName(host)
			if err != nil {
				t.Fatalf("Plugin.Add rollback deleted foreign host veth: %v", err)
			}
			if after.Attrs().Index != orig.Attrs().Index {
				t.Errorf("foreign host veth index changed: got %d, want %d", after.Attrs().Index, orig.Attrs().Index)
			}
			if _, err := netlink.LinkByName("foreignl2pre"); err != nil {
				t.Errorf("foreign host peer was removed: %v", err)
			}
			assertPodLinkAbsent(t, podNS, "net1")
			assertNoHostTeardownRPCs(t, r.calls)
			if _, ok, err := (&Store{Dir: dir}).Get(cid, "net1"); err != nil || ok {
				t.Errorf("store record survived rollback: ok=%v err=%v", ok, err)
			}
			if len(r.ipamDels) != 1 {
				t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
			}
		})
	}
}
