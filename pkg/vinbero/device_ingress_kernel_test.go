package vinbero

import (
	"errors"
	"maps"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func addTap(t *testing.T, name string) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: name}, Mode: netlink.TUNTAP_MODE_TAP}); err != nil {
		t.Fatalf("add tap %s: %v", name, err)
	}
	if err := netlink.LinkSetUp(kernelLink(t, name)); err != nil {
		t.Fatal(err)
	}
}

func kernelLink(t *testing.T, name string) netlink.Link {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func newKernelIngress(t *testing.T) (*Vinbero, *vrf.Manager) {
	t.Helper()
	v := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = v.Close() })
	m := vrf.NewManager()
	v.SetDeviceVRFs(m)
	v.SetACRenamer(m.RenameRuntimeACsLater)
	m.SetPortCheck(v.HoldsPort)
	return v, m
}

func addKernelAC(t *testing.T, v *Vinbero, m *vrf.Manager, tenant, name string) uint32 {
	t.Helper()
	ac := vrf.AC{Interface: name}
	if _, err := m.AddAC(tenant, ac); err != nil {
		t.Fatal(err)
	}
	m.MarkRuntimeAC(tenant, ac, false)
	reconcileKernel(t, v, m)
	id, _ := m.IDForName(tenant)
	return id
}

func reconcileKernel(t *testing.T, v *Vinbero, m *vrf.Manager) {
	t.Helper()
	if err := m.Reconcile(vrf.ResolveByName, v.mapOps); err != nil {
		t.Fatal(err)
	}
}

// ingressOf returns the VRF of ifindex's untagged packets in the live map.
func ingressOf(t *testing.T, v *Vinbero, ifindex int) (id uint32, mapped bool) {
	t.Helper()
	err := v.obj.IngressVrfMap.Lookup(bpf.IngressACKey{Ifindex: uint32(ifindex)}, &id)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatal(err)
	}
	return id, err == nil
}

// kernelMasters is the master of every interface, by ifindex.
func kernelMasters(t *testing.T) map[int]int {
	t.Helper()
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[int]int, len(links))
	for _, l := range links {
		out[l.Attrs().Index] = l.Attrs().MasterIndex
	}
	return out
}

// attachKeepingMasters attaches name and fails if any interface of the
// host changed its master meanwhile.
func attachKeepingMasters(t *testing.T, v *Vinbero, name string) Device {
	t.Helper()
	before := kernelMasters(t)
	d := attachIngress(t, v, name)
	if after := kernelMasters(t); !maps.Equal(before, after) {
		t.Fatalf("attaching %s changed masters: %v, before %v", name, after, before)
	}
	return d
}

// joinTenantA records tap0 as a member of tenant-a's bridge or VRF device
// and returns the master the operator sees in warnings.
func joinTenantA(t *testing.T, v *Vinbero, m *vrf.Manager, kind string) string {
	t.Helper()
	var err error
	master := "tenant-a"
	if kind == "bridge" {
		master = "br-a"
		_, err = m.AttachBridge("tenant-a", vrf.Bridge{Name: master, BdID: 100, Members: []string{"tap0"}}, v.resMgr)
	} else {
		_, err = m.CreateDevice("tenant-a", vrf.Device{TableID: 101, Members: []string{"tap0"}}, v.resMgr)
	}
	if err != nil {
		t.Fatal(err)
	}
	return master
}

// Only an RPC and the start-up reconcile move a port between masters. A
// record of the port's former bridge or VRF device says nothing about whose
// port it is now, so an attach must leave the port where it finds it.
func TestDeviceAttachKeepsMaster(t *testing.T) {
	for _, kind := range []string{"vrf", "bridge"} {
		for _, now := range []string{"same tenant", "other tenant", "taken out"} {
			t.Run(kind+"/"+now, func(t *testing.T) { testAttachKeepsMaster(t, kind, now) })
		}
	}
}

func testAttachKeepsMaster(t *testing.T, kind, now string) {
	withKernelNetns(t)
	addTap(t, "tap0")
	v, m := newKernelIngress(t)
	master := joinTenantA(t, v, m, kind)
	want := addKernelAC(t, v, m, "tenant-a", "tap0")
	old := attachKeepingMasters(t, v, "tap0")

	if now != "same tenant" {
		if err := v.DetachDevice("tap0"); err != nil {
			t.Fatal(err)
		}
		m.RemoveAC("tenant-a", vrf.AC{Interface: "tap0"})
		reconcileKernel(t, v, m)
		want = 0
	}
	if now == "taken out" {
		if err := netlink.LinkSetNoMaster(kernelLink(t, "tap0")); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := netlink.LinkDel(kernelLink(t, "tap0")); err != nil {
			t.Fatal(err)
		}
		addTap(t, "tap0")
	}
	if now == "other tenant" {
		want = addKernelAC(t, v, m, "tenant-b", "tap0")
	}

	core, logs := observer.New(zap.WarnLevel)
	m.SetLogger(zap.New(core))
	d := attachKeepingMasters(t, v, "tap0")
	if xdp, _ := attachedPrograms(t, "tap0"); !xdp {
		t.Fatal("XDP is not on tap0")
	}
	if got, _ := ingressOf(t, v, d.Ifindex); got != want {
		t.Fatalf("tap0 is in VRF %d, want %d", got, want)
	}
	if id, mapped := ingressOf(t, v, old.Ifindex); mapped && old.Ifindex != d.Ifindex {
		t.Fatalf("the deleted tap0 (%d) is still in VRF %d", old.Ifindex, id)
	}
	warned := logs.FilterField(zap.String("interface", "tap0")).FilterField(zap.String("recorded_master", master))
	if warned.Len() != 1 {
		t.Fatalf("want one warning about the missing master %s, got %v", master, logs.All())
	}
	attachKeepingMasters(t, v, "tap0")
	if warned := logs.FilterField(zap.String("recorded_master", master)); warned.Len() != 1 {
		t.Fatalf("a repeated attach warned again: %v", warned.All())
	}
}
