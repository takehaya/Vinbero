package vinbero

import (
	"errors"
	"maps"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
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
	core, logs := observer.New(zap.WarnLevel)
	m.SetLogger(zap.New(core))
	old := attachKeepingMasters(t, v, "tap0")
	if logs.Len() != 0 {
		t.Fatalf("attaching a port that has its master warned: %v", logs.All())
	}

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

	_ = logs.TakeAll()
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

// A start reads the same records. It joins the port to its former tenant only
// if the config does not say that it is another one's.
func TestStartKeepsPortInItsTenant(t *testing.T) {
	const tap = "tap0"
	for _, kind := range []string{"vrf", "bridge"} {
		for name, tc := range map[string]struct {
			tenantB config.VRFConfig
			joined  bool
		}{
			"another tenant's AC":   {tenantB: config.VRFConfig{Name: "tenant-b", ACs: []config.VRFACConfig{{Interface: tap}}}},
			"another tenant's VLAN": {tenantB: config.VRFConfig{Name: "tenant-b", ACs: []config.VRFACConfig{{Interface: tap, VLAN: 7}}}, joined: true},
			"no AC":                 {joined: true},
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				withKernelNetns(t)
				addTap(t, tap)
				v, m := newKernelIngress(t)
				master := kernelLink(t, joinTenantA(t, v, m, kind)).Attrs().Index
				if err := netlink.LinkDel(kernelLink(t, tap)); err != nil {
					t.Fatal(err)
				}
				addTap(t, tap)
				v.cfg.VRFs.Entries = []config.VRFConfig{tc.tenantB}
				if err := v.InitResourceManager(); err != nil {
					t.Fatal(err)
				}
				if got := kernelLink(t, tap).Attrs().MasterIndex; (got == master) != tc.joined || !tc.joined && got != 0 {
					t.Errorf("tap0 has master %d after the start; tenant-a's is %d", got, master)
				}
			})
		}
	}
}

// The port of tenant-a's record belongs to tenant-b now, but an AC of
// tenant-a still names its frames too. With ACs of both tenants on the port's
// own names the start fails later, and the port must not be left behind in
// tenant-a.
func TestStartLeavesPortOfTwoTenants(t *testing.T) {
	addVLAN := func(t *testing.T) {
		addTap(t, "trunk")
		if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "tap0", ParentIndex: kernelLink(t, "trunk").Attrs().Index}, VlanId: 7}); err != nil {
			t.Skipf("VLAN device: %v", err)
		}
	}
	for name, tc := range map[string]struct {
		port   func(*testing.T)
		a, b   vrf.AC
		refuse bool // the ACs, by the reconcile that follows
	}{
		"VLAN of tenant-a, untagged AC of tenant-b": {port: addVLAN, a: vrf.AC{Interface: "trunk", VLAN: 7}, b: vrf.AC{Interface: "tap0"}},
		"VLAN of tenant-b, untagged AC of tenant-a": {port: addVLAN, a: vrf.AC{Interface: "tap0"}, b: vrf.AC{Interface: "trunk", VLAN: 7}},
		"altname of tenant-a": {a: vrf.AC{Interface: "tap0"}, b: vrf.AC{Interface: "tapb"}, refuse: true, port: func(t *testing.T) {
			addTap(t, "tapb")
			if err := netlink.LinkAddAltName(kernelLink(t, "tapb"), "tap0"); err != nil {
				t.Skipf("altnames: %v", err)
			}
		}},
	} {
		for _, kind := range []string{"vrf", "bridge"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				withKernelNetns(t)
				addTap(t, "tap0")
				v, m := newKernelIngress(t)
				joinTenantA(t, v, m, kind)
				if err := netlink.LinkDel(kernelLink(t, "tap0")); err != nil {
					t.Fatal(err)
				}
				tc.port(t)
				v.cfg.VRFs.Entries = nil
				for tenant, ac := range map[string]vrf.AC{"tenant-a": tc.a, "tenant-b": tc.b} {
					v.cfg.VRFs.Entries = append(v.cfg.VRFs.Entries, config.VRFConfig{Name: tenant, ACs: []config.VRFACConfig{{Interface: ac.Interface, VLAN: ac.VLAN}}})
				}
				if err := v.InitResourceManager(); err != nil {
					t.Fatal(err)
				}
				next := vrf.NewManager()
				for tenant, ac := range map[string]vrf.AC{"tenant-a": tc.a, "tenant-b": tc.b} {
					if _, err := next.AddAC(tenant, ac); err != nil {
						t.Fatal(err)
					}
				}
				if err := next.Reconcile(vrf.ResolveByName, v.mapOps); (err != nil) != tc.refuse {
					t.Errorf("reconcile of the ACs = %v, want an error: %t", err, tc.refuse)
				}
				if got := kernelLink(t, "tap0").Attrs().MasterIndex; got != 0 {
					t.Errorf("tap0 has master %d after the start", got)
				}
			})
		}
	}
}

// The port of tenant-a's record is gone, and one of tenant-b has its name while
// the daemon runs: made again, or renamed, when the AC of the config keeps the
// old name and the map has the port by its ifindex. A repeated create of
// tenant-a's device does not take it, so the kernel does not switch or route
// in tenant-a what XDP classifies into tenant-b.
func TestCreateAgainLeavesPortOfAnotherTenant(t *testing.T) {
	for _, kind := range []string{"vrf", "bridge"} {
		for _, how := range []string{"made again", "renamed"} {
			t.Run(kind+"/"+how, func(t *testing.T) { testCreateAgainLeavesPort(t, kind, how == "renamed") })
		}
	}
}

func testCreateAgainLeavesPort(t *testing.T, kind string, renamed bool) {
	withKernelNetns(t)
	addTap(t, "tap0")
	addTap(t, "tap1")
	v, m := newKernelIngress(t)
	v.resMgr.SetACLookup(m.TenantsOf)
	v.resMgr.StartComplete()
	master := kernelLink(t, joinTenantA(t, v, m, kind)).Attrs().Index
	if err := netlink.LinkDel(kernelLink(t, "tap0")); err != nil {
		t.Fatal(err)
	}
	name := "tap0"
	if renamed {
		name = "tapb"
	}
	addTap(t, name)
	tenantB := addKernelAC(t, v, m, "tenant-b", name)
	port := attachIngress(t, v, name)
	if renamed {
		l := kernelLink(t, name)
		if err := errors.Join(netlink.LinkSetDown(l), netlink.LinkSetName(l, "tap0"), netlink.LinkSetUp(l)); err != nil {
			t.Fatal(err)
		}
		reconcileKernel(t, v, m)
	}
	var err error
	if kind == "bridge" {
		_, err = m.AttachBridge("tenant-a", vrf.Bridge{Name: "br-a", BdID: 100, Members: []string{"tap1"}}, v.resMgr)
	} else {
		_, err = m.CreateDevice("tenant-a", vrf.Device{TableID: 101, Members: []string{"tap1"}}, v.resMgr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := ingressOf(t, v, int(port.Ifindex)); id != tenantB {
		t.Errorf("tap0 is classified into VRF %d, want %d", id, tenantB)
	}
	if got := kernelLink(t, "tap0").Attrs().MasterIndex; got != 0 {
		t.Errorf("tap0 of tenant-b has master %d, tenant-a's device is %d", got, master)
	}
	if got := kernelLink(t, "tap1").Attrs().MasterIndex; got != master {
		t.Errorf("tap1 has master %d, want %d", got, master)
	}
}

// A bridge member the config names is moved into its bridge at every start.
func TestStartMovesConfigBridgeMember(t *testing.T) {
	withKernelNetns(t)
	addTap(t, "tap0")
	v, m := newKernelIngress(t)
	master := kernelLink(t, joinTenantA(t, v, m, "bridge"))
	other := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-op"}}
	if err := netlink.LinkAdd(other); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMaster(kernelLink(t, "tap0"), other); err != nil {
		t.Fatal(err)
	}
	v.cfg.VRFs.Entries = []config.VRFConfig{{Name: "tenant-a",
		Bridge: &config.VRFBridgeConfig{Name: "br-a", BdID: 100, Members: []string{"tap0"}}}}
	if err := v.InitResourceManager(); err != nil {
		t.Fatal(err)
	}
	if got := kernelLink(t, "tap0").Attrs().MasterIndex; got != master.Attrs().Index {
		t.Errorf("tap0 has master %d, want br-a (%d)", got, master.Attrs().Index)
	}
}

type hookedProgrammer struct {
	vrf.Programmer
	afterMap func()
}

func (p *hookedProgrammer) SetIngressVrf(mapping map[bpf.IngressACKey]uint32) error {
	err := p.Programmer.SetIngressVrf(mapping)
	if f := p.afterMap; f != nil {
		p.afterMap = nil
		f()
	}
	return err
}

// The names move from one attached port to another before the watcher
// follows them. A reconcile then resolves the AC to the second port, and the
// watcher moves it back to the first one while the map is being written.
func TestReconcileClearsPortWhoseACFollowedRename(t *testing.T) {
	withKernelNetns(t)
	for _, name := range []string{"kp4", "ku0", "kq"} {
		addTap(t, name)
	}
	v, m := newKernelIngress(t)
	tenant := addKernelAC(t, v, m, "tenant", "kp4")
	first, second := attachIngress(t, v, "kp4"), attachIngress(t, v, "ku0")
	for _, r := range [][2]string{{"kp4", "kold4"}, {"ku0", "kp4"}} {
		if err := netlink.LinkSetName(kernelLink(t, r[0]), r[1]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.AddAC("other", vrf.AC{Interface: "kq"}); err != nil {
		t.Fatal(err)
	}
	prog := &hookedProgrammer{Programmer: v.mapOps, afterMap: func() {
		present, _ := v.linkOps().links()
		v.pruneDevices(present, v.linkOps())
	}}
	if err := m.Reconcile(vrf.ResolveByName, prog); err != nil {
		t.Fatal(err)
	}
	if got, mapped := ingressOf(t, v, second.Ifindex); mapped {
		t.Errorf("kp4 (%d) has no AC but is in VRF %d: %+v", second.Ifindex, got, m.List())
	}
	if got, _ := ingressOf(t, v, first.Ifindex); got != tenant {
		t.Errorf("kold4 (%d) is in VRF %d, want %d", first.Ifindex, got, tenant)
	}
}

func renameLinks(t *testing.T, renames ...[2]string) {
	t.Helper()
	for _, r := range renames {
		if err := netlink.LinkSetName(kernelLink(t, r[0]), r[1]); err != nil {
			t.Fatal(err)
		}
	}
}

// follow has the watcher read the names there are now.
func follow(v *Vinbero) {
	present, _ := v.linkOps().links()
	v.pruneDevices(present, v.linkOps())
}

// Two ports of one VRF end up with each other's name while the map is being
// written, after a reconcile resolved one of the names to a third port. The
// ACs follow, and the third port must leave the VRF. In the second case
// another VRF's AC waits for the name one of the ports has in between, so the
// map has that port in the other VRF.
func TestReconcileClearsPortWhoseNameWasSwappedAway(t *testing.T) {
	for name, tc := range map[string]struct {
		other         string
		before, after [][2]string
	}{
		"two ports": {before: [][2]string{{"kp4", "ktmp"}, {"ku0", "kp4"}}, after: [][2]string{{"kp4", "ku0"}, {"kp5", "kp4"}, {"ktmp", "kp5"}}},
		"another VRF's name in between": {other: "kt5", before: [][2]string{{"kp4", "ktmp"}, {"kp5", "kt5"}, {"ku0", "kp4"}},
			after: [][2]string{{"kp4", "ku0"}, {"kt5", "kp4"}, {"ktmp", "kp5"}}},
	} {
		t.Run(name, func(t *testing.T) {
			withKernelNetns(t)
			for _, name := range []string{"kp4", "kp5", "ku0"} {
				addTap(t, name)
			}
			v, m := newKernelIngress(t)
			tenant := addKernelAC(t, v, m, "tenant", "kp4")
			addKernelAC(t, v, m, "tenant", "kp5")
			if tc.other != "" {
				if _, err := m.AddAC("other", vrf.AC{Interface: tc.other}); err != nil {
					t.Fatal(err)
				}
				m.MarkRuntimeAC("other", vrf.AC{Interface: tc.other}, false)
				reconcileKernel(t, v, m)
			}
			first, second, third := attachIngress(t, v, "kp4"), attachIngress(t, v, "kp5"), attachIngress(t, v, "ku0")
			renameLinks(t, tc.before...)
			prog := &hookedProgrammer{Programmer: v.mapOps, afterMap: func() {
				renameLinks(t, tc.after...)
				follow(v)
			}}
			if err := m.Reconcile(vrf.ResolveByName, prog); err != nil {
				t.Fatal(err)
			}
			if got, mapped := ingressOf(t, v, third.Ifindex); mapped {
				t.Errorf("ku0 (%d) has no AC but is in VRF %d: %+v", third.Ifindex, got, m.List())
			}
			for _, d := range []Device{first, second} {
				if got, _ := ingressOf(t, v, d.Ifindex); got != tenant {
					t.Errorf("%s (%d) is in VRF %d, want %d", d.Name, d.Ifindex, got, tenant)
				}
			}
		})
	}
}
