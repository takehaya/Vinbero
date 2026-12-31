package vinbero

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/link"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Capture the classification at the instant XDP starts receiving frames.
type ingressLinks struct {
	*fakeLinkOps
	mapping   map[bpf.IngressACKey]uint32
	got       []uint32
	writeErr  error
	policyErr error
	onXDP     func()
	onWrite   func()
}

func (o *ingressLinks) attachXDP(index int, flags link.XDPAttachFlags) (link.Link, error) {
	if o.onXDP != nil {
		o.onXDP()
	}
	o.got = append(o.got, o.mapping[bpf.IngressACKey{Ifindex: uint32(index)}])
	return o.fakeLinkOps.attachXDP(index, flags)
}

func (o *ingressLinks) lookup(index uint32) (vrf.Links, error) {
	name, err := o.name(int(index))
	if err != nil {
		return nil, err
	}
	info := vrf.LinkInfo{Name: name}
	for n, alt := range o.altnames {
		if alt && o.ifindexes[n] == int(index) {
			info.AltNames = append(info.AltNames, n)
		}
	}
	return vrf.Links{index: info}, nil
}

func (o *ingressLinks) resolve(name string) (uint32, error) {
	i, err := o.ifindex(name)
	if errors.Is(err, ErrNoInterface) {
		return 0, vrf.ErrInterfaceGone
	}
	return uint32(i), err
}

func (o *ingressLinks) SetIngressVrf(mapping map[bpf.IngressACKey]uint32) error {
	if o.writeErr != nil {
		return o.writeErr
	}
	if o.onWrite != nil {
		o.onWrite()
	}
	o.mapping = mapping
	return nil
}
func (o *ingressLinks) SetIngressPolicy(bool, bool, uint8) error             { return o.policyErr }
func (*ingressLinks) SetIrbGateways(map[bpf.BdIrbGwKey]bpf.BdIrbGwVal) error { return nil }
func (*ingressLinks) SetIrbPolicy(bool) error                                { return nil }

func newIngressDevice(t *testing.T) (*Vinbero, *vrf.Manager, *ingressLinks) {
	t.Helper()
	return newIngressDeviceWithState(t, filepath.Join(t.TempDir(), "state.json"))
}

func newIngressDeviceWithState(t *testing.T, path string) (*Vinbero, *vrf.Manager, *ingressLinks) {
	t.Helper()
	ops := &ingressLinks{fakeLinkOps: newFakeLinkOps("p4")}
	v := newTestVinbero(t, ops.fakeLinkOps, path)
	v.devOps = ops
	m := vrf.NewManagerWithIfindexCheck(func(idx uint32) (bool, error) {
		_, err := ops.name(int(idx))
		if errors.Is(err, ErrNoInterface) {
			return false, nil
		}
		return err == nil, err
	})
	if v.resMgr != nil {
		m.SetStore(vrfStateIn{v.resMgr})
	}
	v.SetACRenamer(m.RenameRuntimeACsLater)
	m.SetPortCheck(v.HoldsPort)
	v.SetDeviceVRFs(m)
	v.ingress.prog, v.ingress.resolve, v.ingress.lookup = ops, ops.resolve, ops.lookup
	return v, m, ops
}

func addIngressAC(t *testing.T, m *vrf.Manager, ops *ingressLinks, name string, vlan uint16, runtime bool) uint32 {
	t.Helper()
	ac := vrf.AC{Interface: name, VLAN: vlan}
	if _, err := m.AddAC("tenant", ac); err != nil {
		t.Fatal(err)
	}
	if runtime {
		m.MarkRuntimeAC("tenant", ac, false)
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	id, _ := m.IDForName("tenant")
	return id
}

func attachIngress(t *testing.T, v *Vinbero, name string) Device {
	t.Helper()
	d, err := v.AttachDevice(name, "")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRecreatedDeviceIngress(t *testing.T) {
	for _, runtime := range []bool{false, true} {
		t.Run(fmt.Sprintf("runtime=%t", runtime), func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			id := addIngressAC(t, m, ops, "p4", 0, runtime)
			addIngressAC(t, m, ops, "p4", 42, runtime)
			attachIngress(t, v, "p4")
			ops.ifindexes["p4"] = 99
			attachIngress(t, v, "p4")
			if len(ops.got) != 2 || ops.got[1] != id || ops.mapping[bpf.IngressACKey{Ifindex: 99, VlanId: 42}] != id || len(ops.mapping) != 2 {
				t.Fatalf("VRFs at XDP attach = %v, mapping %v; want VRF %d on ifindex 99 for both VLANs", ops.got, ops.mapping, id)
			}
		})
	}
}

func TestDeviceIngressReusedIfindex(t *testing.T) {
	for _, name := range []string{"p4", "alt4", "uplink", "after-watch"} {
		t.Run(name, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			id := addIngressAC(t, m, ops, "p4", 0, true)
			addIngressAC(t, m, ops, "p4", 42, true)
			attachIngress(t, v, "p4")
			ops.reused = map[int]bool{10: true}
			want := 2
			switch name {
			case "alt4": // The replacement took both the name and the ifindex.
				ops.ifindexes[name] = 10
				ops.altnames = map[string]bool{name: true}
			case "uplink", "after-watch":
				if name == "after-watch" {
					if err := m.Reconcile(ops.resolve, ops); err != nil {
						t.Fatal(err)
					}
					delete(ops.ifindexes, "p4")
					v.linkDeleted(10)
					ops.ifindexes[name] = 10
				} else {
					renameIface(ops.fakeLinkOps, "p4", name)
				}
				id, want = 0, 0
			}
			d := attachIngress(t, v, name)
			if d.Name != name || len(ops.got) != 2 || ops.got[1] != id || len(ops.mapping) != want {
				t.Fatalf("VRFs at attach %v, map %v; want %s in VRF %d with %d entries", ops.got, ops.mapping, name, id, want)
			}
		})
	}
}

func TestDeviceIngressRecreatedAfterSkip(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	id := addIngressAC(t, m, ops, "p4", 0, true)
	delete(ops.ifindexes, "p4")
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	ops.ifindexes["p4"] = 22
	ops.ifindexes["alt4"] = 22
	ops.altnames = map[string]bool{"alt4": true}
	ops.writeErr = errors.New("map full")
	if _, err := v.AttachDevice("alt4", ""); !errors.Is(err, ops.writeErr) || ops.live() != 0 || len(stateDevices(v)) != 0 {
		t.Fatalf("failed map write: err %v, links %v, records %v", err, ops.calls, stateDevices(v))
	}
	ops.writeErr = nil
	attachIngress(t, v, "alt4")
	if len(ops.got) != 1 || ops.got[0] != id {
		t.Fatalf("VRFs at attach %v, want [%d]", ops.got, id)
	}
}

// A port may change again between the boot reconcile and device replay.
func TestDeviceIngressAtRestart(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, true)
	if err := v.resMgr.AddDevice("p4", "driver"); err != nil {
		t.Fatal(err)
	}
	// A replacement between the two lookups must not erase the record.
	v.ingress.lookup = func(uint32) (vrf.Links, error) {
		ops.ifindexes["p4"] = 19
		return vrf.Links{}, nil
	}
	if err := v.ReconcileDevices(); err != nil || len(stateDevices(v)) != 1 || len(ops.got) != 0 {
		t.Fatalf("moving port at replay: err=%v, state=%v, VRFs=%v", err, stateDevices(v), ops.got)
	}
	v.ingress.lookup = ops.lookup
	if err := v.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if len(ops.got) != 1 || ops.got[0] == 0 {
		t.Fatalf("VRFs at replay %v", ops.got)
	}
}

func TestDeviceIngressIncompletePolicy(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	ops.ifindexes["p5"], ops.ifindexes["q1"] = 99, 30
	if _, err := m.AddAC("other", vrf.AC{Interface: "p5"}); err != nil {
		t.Fatal(err)
	}
	addIngressAC(t, m, ops, "p4", 0, true)
	delete(ops.ifindexes, "p5")
	ops.ifindexes["p4"] = 99
	ops.policyErr = errors.New("policy write failed")
	for range 2 {
		if _, err := v.AttachDevice("p4", ""); !errors.Is(err, ops.policyErr) || ops.live() != 0 {
			t.Fatalf("attachment after partial reconcile: err=%v links=%v", err, ops.calls)
		}
	}
	ops.policyErr = nil
	// Repairing the policy for another port must not replay two owners of 99.
	attachIngress(t, v, "q1")
	attachIngress(t, v, "p4")
}

func TestDeviceIngressDisappearsDuringRepair(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, true)
	m.MarkRuntimeAC("tenant", vrf.AC{Interface: "p4"}, true)
	ops.ifindexes["p4"] = 99
	v.ingress.resolve = func(string) (uint32, error) { return 0, vrf.ErrInterfaceGone }
	if _, err := v.AttachDevice("p4", ""); !errors.Is(err, vrf.ErrIngressChanged) || ops.live() != 0 {
		t.Fatalf("target disappeared during attach: err=%v links=%v", err, ops.calls)
	}
	v.ingress.resolve = ops.resolve
	attachIngress(t, v, "p4")
	if len(ops.got) != 1 || ops.got[0] == 0 {
		t.Fatalf("lost marked AC on retry: %v", ops.got)
	}
}

func TestDeviceIngressTargetReusedDuringRepair(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, true)
	ops.ifindexes["p4"], ops.ifindexes["other"] = 99, 30
	v.ingress.resolve = func(name string) (uint32, error) {
		index, err := ops.resolve(name)
		if name == "p4" && err == nil {
			// The lookup saw p4, but q now has its ifindex. A different
			// port can attach immediately. Only q must wait for repair.
			renameIface(ops.fakeLinkOps, "p4", "q")
			attachIngress(t, v, "other")
			v.devMu.Lock()
			_, attachErr := v.attachOnceLocked("q", "")
			v.devMu.Unlock()
			var stale *staleIngress
			if !errors.As(attachErr, &stale) {
				t.Errorf("attached q during p4 repair: %v", attachErr)
			}
		}
		return index, err
	}
	if _, err := v.AttachDevice("p4", ""); !errors.Is(err, vrf.ErrIngressChanged) {
		t.Errorf("repair on reused ifindex: %v", err)
	}
	if _, ok := ops.mapping[bpf.IngressACKey{Ifindex: 99}]; ok {
		t.Fatalf("wrote p4's AC to q: %v", ops.mapping)
	}
	attachIngress(t, v, "q")
	if !slices.Equal(ops.got, []uint32{0, 0}) {
		t.Fatalf("VRFs at attach %v", ops.got)
	}
}

func TestDeviceIngressConfigOnForeignBridge(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "p4", "peer4")
	v := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"))
	defer func() { _ = v.Close() }()
	if _, err := v.resMgr.CreateBridge("br1", 21, nil, "tenant"); err != nil {
		t.Fatal(err)
	}
	if err := v.resMgr.AddBridgeMember("br1", "p4"); err != nil {
		t.Fatal(err)
	}
	port, err := netlink.LinkByName("p4")
	if err != nil {
		t.Fatal(err)
	}
	other := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br2"}}
	if err := netlink.LinkAdd(other); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNoMaster(port); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMaster(port, other); err != nil {
		t.Fatal(err)
	}
	// A former member can also have become a bridge itself. The
	// kernel rejects bridge-on-bridge, but the port can still run XDP.
	addVeth(t, "p6", "peer6")
	if err := v.resMgr.AddBridgeMember("br1", "p6"); err != nil {
		t.Fatal(err)
	}
	old, err := netlink.LinkByName("p6")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(old); err != nil {
		t.Fatal(err)
	}
	replacement := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "p6"}}
	if err := netlink.LinkAdd(replacement); err != nil {
		t.Fatal(err)
	}
	v.cfg.InternalConfig.Devices = []string{"p4", "p6"}
	v.devices = []net.Interface{{Name: "p4", Index: port.Attrs().Index}, {Name: "p6", Index: replacement.Index}}
	if err := v.InitResourceManager(); err != nil {
		t.Fatal(err)
	}
	br, _ := v.resMgr.GetBridgeByName("br1")
	m := vrf.NewManager()
	if _, err := m.SetBridge("tenant", vrf.Bridge{Name: br.Name, BdID: br.BdID, Ifindex: br.Ifindex, Members: br.RuntimeMembers}); err != nil {
		t.Fatal(err)
	}
	v.SetDeviceVRFs(m)
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("configured attachment: %v", err)
	}
	for _, name := range []string{"p4", "p6"} {
		if xdp, tc := attachedPrograms(t, name); !xdp || tc == 0 || len(br.RuntimeMembers) != 1 || br.RuntimeMembers[0] != "p6" {
			t.Fatalf("%s: XDP=%v TC=%d former members=%v", name, xdp, tc, br.RuntimeMembers)
		}
	}
}

func TestDeviceIngressSameVRFReusedIfindexThenRename(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	ops.ifindexes["p5"] = 11
	id := addIngressAC(t, m, ops, "p4", 0, true)
	addIngressAC(t, m, ops, "p5", 0, true)
	delete(ops.ifindexes, "p4")
	ops.ifindexes["p5"] = 10
	attachIngress(t, v, "p5")
	renameIface(ops.fakeLinkOps, "p5", "p6")
	attachIngress(t, v, "p6")
	m.RemoveAC("tenant", vrf.AC{Interface: "p4"})
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	if got := ops.mapping[bpf.IngressACKey{Ifindex: 10}]; got != id {
		t.Fatalf("AC did not follow p5 to p6: VRF %d, want %d", got, id)
	}
}

func TestDeviceIngressRenamedWhileDetached(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	id := addIngressAC(t, m, ops, "p4", 0, true)
	ops.ifindexes["q1"] = 30
	addIngressAC(t, m, ops, "q1", 0, false)
	renameIface(ops.fakeLinkOps, "p4", "p5")
	check := func() {
		t.Helper()
		before := len(ops.got)
		_, err := v.AttachDevice("p5", "")
		if !errors.Is(err, vrf.ErrIngressChanged) || len(ops.got) != before || ops.mapping[bpf.IngressACKey{Ifindex: 10}] != id {
			t.Fatalf("renamed port: err=%v, VRFs at XDP attach=%v, map=%v", err, ops.got, ops.mapping)
		}
	}
	check()
	ops.ifindexes["q1"] = 31
	attachIngress(t, v, "q1")
	check()
	// A full reconcile forgets the detached port's old name.
	addIngressAC(t, m, ops, "q1", 42, true)
	attachIngress(t, v, "p5")
	if got := ops.got[len(ops.got)-1]; got != 0 {
		t.Fatalf("after full reconcile: VRF %d, want global", got)
	}
}

func TestDeviceIngressConfigRenameAfterDetach(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, false)
	attachIngress(t, v, "p4")
	renameIface(ops.fakeLinkOps, "p4", "p5")
	if err := v.DetachDevice("p5"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AttachDevice("p5", ""); !errors.Is(err, vrf.ErrIngressChanged) {
		t.Fatalf("config AC still names p4: %v", err)
	}
	id := addIngressAC(t, m, ops, "p5", 0, true)
	attachIngress(t, v, "p5")
	if got := ops.got[len(ops.got)-1]; got != id {
		t.Fatalf("after registering p5: VRF %d, want %d", got, id)
	}
}

func TestDeviceIngressFormerPortOnRepair(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	id := addIngressAC(t, m, ops, "p4", 0, true)
	// The old ifindex is still present. It might be a renamed port or
	// a different interface. Repairing p4 must leave both entries intact.
	ops.ifindexes["p4"], ops.ifindexes["other"] = 99, 10
	attachIngress(t, v, "p4")
	if ops.mapping[bpf.IngressACKey{Ifindex: 10}] != id || ops.got[0] != id {
		t.Fatalf("per-port repair: %v, VRFs at XDP attach %v", ops.mapping, ops.got)
	}
	_, err := v.AttachDevice("other", "")
	if !errors.Is(err, vrf.ErrIngressChanged) || !strings.Contains(err.Error(), "rename") ||
		!strings.Contains(err.Error(), "reuse") || !strings.Contains(err.Error(), "p4") ||
		!strings.Contains(err.Error(), "other") || strings.Contains(err.Error(), "remove the old AC") {
		t.Fatalf("expected guidance for both causes of the mismatch, got %v", err)
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	attachIngress(t, v, "other")
	if !slices.Equal(ops.got, []uint32{id, 0}) || ops.mapping[bpf.IngressACKey{Ifindex: 99}] != id {
		t.Fatalf("after full reconcile: %v, VRFs at XDP attach %v", ops.mapping, ops.got)
	}
}

func TestDeviceIngressUnrelatedReconcile(t *testing.T) {
	for _, phase := range []string{"config", "reuse", "resolve", "write"} {
		t.Run(phase, func(t *testing.T) { testUnrelatedReconcile(t, phase) })
	}
}

func testUnrelatedReconcile(t *testing.T, phase string) {
	runtime := phase == "resolve" || phase == "write"
	v, m, ops := newIngressDevice(t)
	ops.ifindexes["q1"] = 30
	id := addIngressAC(t, m, ops, "p4", 0, runtime)
	attachIngress(t, v, "p4")
	renameIface(ops.fakeLinkOps, "p4", "still-live")
	ops.ifindexes["p4"] = 99
	if _, err := m.AddAC("other", vrf.AC{Interface: "q1"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	if ops.mapping[bpf.IngressACKey{Ifindex: 30}] == 0 {
		t.Fatal("unrelated AC missing")
	}
	attachIngress(t, v, "p4")
	if runtime {
		rename := func() {
			ops.onWrite = nil
			renameIface(ops.fakeLinkOps, "p4", "p6")
			attachIngress(t, v, "p6")
		}
		resolve := ops.resolve
		if phase == "write" {
			ops.onWrite = rename
		} else {
			resolve = func(name string) (uint32, error) {
				idx, err := ops.resolve(name)
				if name == "p4" {
					rename()
				}
				return idx, err
			}
		}
		if err := m.Reconcile(resolve, ops); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []uint32{10, 99} {
		if ops.mapping[bpf.IngressACKey{Ifindex: idx}] != id {
			t.Fatalf("lost tenant on ifindex %d after name reuse: %v", idx, ops.mapping)
		}
	}
	if phase == "reuse" {
		ops.reused = map[int]bool{10: true}
		renameIface(ops.fakeLinkOps, "still-live", "replacement")
		attachIngress(t, v, "replacement")
		if _, kept := ops.mapping[bpf.IngressACKey{Ifindex: 10}]; kept {
			t.Fatal("replacement inherited the former port's tenant")
		}
		return
	}
	if err := v.DetachDevice("still-live"); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	if _, kept := ops.mapping[bpf.IngressACKey{Ifindex: 10}]; kept {
		t.Fatalf("former port still classified after detach: %v", ops.mapping)
	}
}

func TestDeviceIngressUnlockBeforeAttach(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, true)
	ops.ifindexes["p4"] = 99
	nic := nicOn()
	nic.onSet = func() {
		if mu := m.MutationLock(); mu.TryLock() {
			mu.Unlock()
		} else {
			t.Error("VRF mutation lock held during RX VLAN change or XDP attach")
		}
	}
	ops.onXDP = nic.onSet
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{99: nic}}, nil)
	attachIngress(t, v, "p4")
	if nic.anyOn() || len(ops.got) == 0 {
		t.Fatal("RX VLAN or XDP probe did not run")
	}
}

func TestDeviceIngressUnrelatedWriteBeforeXDP(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, true)
	ops.ifindexes["q"] = 30
	// The last check before XDP can overlap a write for a different port.
	ops.onWrite = func() {
		a := &deviceAttachment{Device: Device{Name: "p4", Ifindex: 10}}
		if _, err := v.checkIngressLocked(a); err != nil {
			t.Errorf("unchanged port during write: %v", err)
		}
		a.Name, a.Ifindex = "q", 30
		if _, err := v.checkIngressLocked(a); !errors.Is(err, vrf.ErrIngressChanged) {
			t.Errorf("new AC still being written: %v", err)
		}
		// Once q changes name the old map looks complete for that port,
		// even though the write is about to put it into a tenant.
		renameIface(ops.fakeLinkOps, "q", "r")
		a.Name = "r"
		if _, err := v.checkIngressLocked(a); !errors.Is(err, vrf.ErrIngressChanged) {
			t.Errorf("port renamed during the first write of its AC: %v", err)
		}
	}
	addIngressAC(t, m, ops, "q", 0, true)
}

func TestDeviceIngressReturnDuringResolution(t *testing.T) {
	for _, phase := range []string{"missing", "moved"} {
		t.Run(phase, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			id := addIngressAC(t, m, ops, "p4", 0, true)
			renameIface(ops.fakeLinkOps, "p4", "p5")
			if phase == "moved" {
				ops.ifindexes["p4"] = 99
			}
			// The lookup saw no XDP link. Return the name and start an
			// attach before reconciliation can publish the new mapping.
			checked := false
			m.SetPortCheck(func(idx uint32) (bool, error) {
				held, err := v.HoldsPort(idx)
				if checked || idx != 10 {
					return held, err
				}
				checked = true
				renameIface(ops.fakeLinkOps, "p5", "p4")
				v.devMu.Lock()
				_, attachErr := v.attachOnceLocked("p4", "")
				v.devMu.Unlock()
				var stale *staleIngress
				if !errors.As(attachErr, &stale) || ops.live() != 0 {
					t.Errorf("attach must wait for repair: err=%v, links=%v", attachErr, ops.calls)
				}
				return held, err
			})
			if err := m.Reconcile(ops.resolve, ops); err != nil {
				t.Fatal(err)
			}
			if !checked || ops.mapping[bpf.IngressACKey{Ifindex: 10}] != 0 {
				t.Fatalf("expected removal of the old entry, got %v", ops.mapping)
			}
			attachIngress(t, v, "p4")
			if ops.mapping[bpf.IngressACKey{Ifindex: 10}] != id || !slices.Equal(ops.got, []uint32{id}) {
				t.Fatalf("map %v, VRFs at XDP attach %v, want [%d]", ops.mapping, ops.got, id)
			}
		})
	}
}

func TestDeviceIngressReturnDuringMapWrite(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	id := addIngressAC(t, m, ops, "p4", 0, true)
	renameIface(ops.fakeLinkOps, "p4", "p5")
	// Full reconciliation saw no p4 and is about to remove its entry.
	// If the name returns now, both the cached entry and AC look right.
	ops.onWrite = func() {
		ops.onWrite = nil
		renameIface(ops.fakeLinkOps, "p5", "p4")
		a := &deviceAttachment{Device: Device{Name: "p4", Ifindex: 10}}
		if _, err := v.checkIngressLocked(a); !errors.Is(err, vrf.ErrIngressChanged) {
			t.Fatalf("clearing the entry while XDP starts: %v", err)
		}
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	if len(ops.mapping) != 0 {
		t.Fatalf("expected removal of the missing port, got %v", ops.mapping)
	}
	attachIngress(t, v, "p4")
	if !slices.Equal(ops.got, []uint32{id}) {
		t.Fatalf("VRFs at XDP attach %v, want [%d]", ops.got, id)
	}
}

func TestDeviceIngressRenameBeforeXDP(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, true)
	nic := nicOn()
	nic.afterSet = func() {
		nic.afterSet = nil
		renameIface(ops.fakeLinkOps, "p4", "p5")
	}
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	_, err := v.AttachDevice("p4", "")
	if !errors.Is(err, vrf.ErrIngressChanged) || !slices.Equal(ops.calls, []string{"attach tc:10"}) || ops.live() != 0 {
		t.Fatalf("rename during setup: err=%v links=%v live=%d", err, ops.calls, ops.live())
	}
}

func TestDeviceIngressRetryLinkRead(t *testing.T) {
	for _, failures := range []int{1, 2} {
		v, _, ops := newIngressDevice(t)
		reads := 0
		v.ingress.lookup = func(idx uint32) (vrf.Links, error) {
			reads++
			if reads <= failures {
				return nil, unix.EINTR
			}
			return ops.lookup(idx)
		}
		_, err := v.AttachDevice("p4", "")
		if failures == 1 && (err != nil || ops.attaches != 1) {
			t.Fatalf("transient read failure: %v, calls %v", err, ops.calls)
		}
		if failures == 2 && (!errors.Is(err, unix.EINTR) || reads != 2 || ops.live() != 0) {
			t.Fatalf("persistent read failure: %v, reads %d, calls %v", err, reads, ops.calls)
		}
	}
}

// The interface loses the name after it was looked up: the attach would
// record it under another interface's name.
func TestDeviceIngressNameMovesDuringLookup(t *testing.T) {
	v, _, ops := newIngressDevice(t)
	v.ingress.lookup = func(idx uint32) (vrf.Links, error) {
		renameIface(ops.fakeLinkOps, "p4", "p5")
		return ops.lookup(idx)
	}
	if _, err := v.AttachDevice("p4", ""); !errors.Is(err, vrf.ErrIngressChanged) || ops.attaches != 0 || ops.live() != 0 {
		t.Fatalf("attach = %v, calls %v; want it refused without a program", err, ops.calls)
	}
}

// A port whose name and altname are ACs of two VRFs on one VLAN has no single
// tenant, so its attach is refused.
func TestDeviceIngressTwoVRFsClaimThePort(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	delete(ops.ifindexes, "p4")
	addIngressAC(t, m, ops, "other", 0, true)
	for tenant, name := range map[string]string{"tenant": "p4", "tenant-b": "alt4"} {
		if _, err := m.AddAC(tenant, vrf.AC{Interface: name}); err != nil {
			t.Fatal(err)
		}
		m.MarkRuntimeAC(tenant, vrf.AC{Interface: name}, false)
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	ops.ifindexes["p4"], ops.ifindexes["alt4"] = 10, 10
	ops.altnames = map[string]bool{"alt4": true}
	_, err := v.AttachDevice("p4", "")
	if err == nil || !strings.Contains(err.Error(), "already claimed by vrf_id") || ops.attaches != 0 {
		t.Fatalf("attach = %v, calls %v; want it refused without a program", err, ops.calls)
	}
}

func TestDeviceIngressRenameDuringReconcile(t *testing.T) {
	for _, phase := range []string{"repair", "full", "detached", "old-name"} {
		t.Run(phase, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			id := addIngressAC(t, m, ops, "p4", 0, true)
			attachIngress(t, v, "p4")
			ops.ifindexes["q"], ops.ifindexes["r"] = 20, 30
			addIngressAC(t, m, ops, "q", 0, true)
			addIngressAC(t, m, ops, "r", 0, true)
			rename := func(name string) (uint32, error) {
				index, err := ops.resolve(name)
				if _, still := ops.ifindexes["p4"]; still {
					renameIface(ops.fakeLinkOps, "p4", "p5")
					attachIngress(t, v, "p5")
				}
				return index, err
			}
			if phase != "repair" {
				if err := m.Reconcile(rename, ops); err != nil {
					t.Fatal(err)
				}
				if phase == "old-name" {
					if _, err := m.AddAC("tenant", vrf.AC{Interface: "p4"}); err != nil {
						t.Fatal(err)
					}
					if err := m.Reconcile(ops.resolve, ops); !errors.Is(err, vrf.ErrInterfaceGone) {
						t.Fatalf("new AC inherited the port of a renamed AC: %v", err)
					}
					return
				}
				if phase == "detached" {
					if err := v.DetachDevice("p5"); err != nil {
						t.Fatal(err)
					}
					renameIface(ops.fakeLinkOps, "p5", "p6")
					if _, err := v.AttachDevice("p6", ""); !errors.Is(err, vrf.ErrIngressChanged) {
						t.Fatalf("lost detached tenant: %v, %v", err, ops.got)
					}
					return
				}
			} else {
				ops.ifindexes["q"] = 21
				v.ingress.resolve = rename
				attachIngress(t, v, "q")
			}
			ops.ifindexes["r"] = 31
			attachIngress(t, v, "r")
			if ops.mapping[bpf.IngressACKey{Ifindex: 10}] != id {
				t.Fatalf("unrelated repair lost the live port: %v", ops.mapping)
			}
		})
	}
}

func TestDeviceIngressReuseBeforeOldLinkDropped(t *testing.T) {
	for _, replacement := range []string{"p4", "p5", "unchanged", "during-resolve"} {
		t.Run(replacement, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			addIngressAC(t, m, ops, "p4", 0, true)
			attachIngress(t, v, "p4")
			ops.reused = map[int]bool{10: true}
			if replacement == "unchanged" || replacement == "during-resolve" {
				resolve := ops.resolve
				if replacement == "during-resolve" {
					resolve = func(name string) (uint32, error) {
						delete(ops.ifindexes, "p4")
						v.linkDeleted(10)
						ops.ifindexes["p4"] = 10
						return ops.resolve(name)
					}
				}
				replacement = "p4"
				if err := m.Reconcile(resolve, ops); err != nil {
					t.Fatal(err)
				}
			} else {
				m.RemoveAC("tenant", vrf.AC{Interface: "p4"})
				if err := m.Reconcile(ops.resolve, ops); err != nil {
					t.Fatal(err)
				}
				if replacement != "p4" {
					renameIface(ops.fakeLinkOps, "p4", replacement)
				}
				addIngressAC(t, m, ops, replacement, 0, true)
			}
			renameIface(ops.fakeLinkOps, replacement, "p6")
			if _, err := v.AttachDevice("p6", ""); !errors.Is(err, vrf.ErrIngressChanged) {
				t.Fatalf("deleted link erased the replacement's AC: err=%v, VRFs at XDP attach=%v", err, ops.got)
			}
		})
	}
}

func TestDeviceIngressReplacesVanishedMarkedAC(t *testing.T) {
	for _, owner := range []string{"tenant", vrf.GlobalVRFName} {
		t.Run(owner, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			ops.ifindexes["p5"], ops.ifindexes["q"] = 11, 20
			ac := vrf.AC{Interface: "p4"}
			if _, err := m.AddAC(owner, ac); err != nil {
				t.Fatal(err)
			}
			m.MarkRuntimeAC(owner, ac, true)
			if _, err := m.AddAC("other", vrf.AC{Interface: "p5"}); err != nil {
				t.Fatal(err)
			}
			addIngressAC(t, m, ops, "q", 0, true)
			delete(ops.ifindexes, "p4")
			ops.ifindexes["p5"] = 10
			attachIngress(t, v, "p5")
			ops.ifindexes["q"] = 21
			attachIngress(t, v, "q")
			id, _ := m.IDForName("other")
			if ops.mapping[bpf.IngressACKey{Ifindex: 10}] != id {
				t.Fatalf("replacement lost its tenant: %v", ops.mapping)
			}
		})
	}
}

// Two attached ports are renamed before the watcher follows, and a reconcile
// for another port resolves the old name to the second one. The watcher then
// moves the AC back to the first port while the map is being written.
func TestReconcileWhileACFollowsRename(t *testing.T) {
	for _, owner := range []string{"", "other"} {
		t.Run("second port in VRF "+owner, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			ops.ifindexes["u0"], ops.ifindexes["q"] = 99, 30
			var want uint32
			if owner != "" {
				if _, err := m.AddAC(owner, vrf.AC{Interface: "u0"}); err != nil {
					t.Fatal(err)
				}
				m.MarkRuntimeAC(owner, vrf.AC{Interface: "u0"}, true)
				want, _ = m.IDForName(owner)
			}
			tenant := addIngressAC(t, m, ops, "p4", 0, true)
			attachIngress(t, v, "p4")
			attachIngress(t, v, "u0")
			renameIface(ops.fakeLinkOps, "p4", "old4")
			renameIface(ops.fakeLinkOps, "u0", "p4")
			ops.onWrite = func() {
				ops.onWrite = nil
				v.pruneDevices(map[string]int{"old4": 10, "p4": 99, "q": 30}, ops)
			}
			addIngressAC(t, m, ops, "q", 0, true)
			if got := ops.mapping[bpf.IngressACKey{Ifindex: 99}]; got != want {
				t.Errorf("p4 is in VRF %d, want %d: %+v", got, want, m.List())
			}
			if got := ops.mapping[bpf.IngressACKey{Ifindex: 10}]; got != tenant {
				t.Errorf("old4 is in VRF %d, want %d: %+v", got, tenant, m.List())
			}
			if stale, err := m.CheckDevice(99, vrf.LinkInfo{Name: "p4"}); stale || err != nil {
				t.Errorf("p4 still needs a repair: %t, %v", stale, err)
			}
		})
	}
}

func TestDeviceIngressNameRotation(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	ops.ifindexes["p5"], ops.ifindexes["p6"] = 11, 12
	addIngressAC(t, m, ops, "p4", 0, true)
	if _, err := m.AddAC("other", vrf.AC{Interface: "p6"}); err != nil {
		t.Fatal(err)
	}
	id := addIngressAC(t, m, ops, "p5", 0, true)
	ops.ifindexes["p4"], ops.ifindexes["p5"], ops.ifindexes["p6"] = 12, 10, 11
	for _, name := range []string{"p5", "p6", "p4"} {
		attachIngress(t, v, name)
	}
	other, _ := m.IDForName("other")
	if !slices.Equal(ops.got, []uint32{id, other, id}) {
		t.Fatalf("tenant IDs at attach: %v", ops.got)
	}
}

func TestDeviceIngressRemovedNameCannotInheritPort(t *testing.T) {
	_, m, ops := newIngressDevice(t)
	ac := vrf.AC{Interface: "p4"}
	addIngressAC(t, m, ops, "p4", 0, true)
	m.MarkRuntimeAC("tenant", ac, true)
	ops.ifindexes["p5"] = 11
	addIngressAC(t, m, ops, "p5", 0, true)
	delete(ops.ifindexes, "p4")
	ops.ifindexes["p5"] = 10
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	if added, err := m.AddAC("tenant", ac); err != nil || !added {
		t.Fatalf("re-add AC: added=%t, err=%v", added, err)
	}
	if err := m.Reconcile(ops.resolve, ops); !errors.Is(err, vrf.ErrInterfaceGone) {
		t.Fatalf("missing name inherited replacement's AC: %v", err)
	}
}

type reattachDuringLookup struct {
	*countingLinkLookup
	reattach func()
}

func (l reattachDuringLookup) LinkByIndex(index int) (netlink.Link, error) {
	link, err := l.countingLinkLookup.LinkByIndex(index)
	l.reattach()
	return link, err
}

func TestDeviceIngressDelayedDelete(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	id := addIngressAC(t, m, ops, "p4", 0, true)
	attachIngress(t, v, "p4")
	ops.reused = map[int]bool{10: true}
	h := reattachDuringLookup{&countingLinkLookup{}, func() {
		attachIngress(t, v, "p4")
		delete(ops.reused, 10)
	}}
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "p4", 10))
	renameIface(ops.fakeLinkOps, "p4", "p5")
	attachIngress(t, v, "p5")
	if !slices.Equal(ops.got, []uint32{id, id}) {
		t.Fatalf("delayed delete dropped the replacement: %v", ops.got)
	}
}

func TestDeviceIngressDeletionAndReuse(t *testing.T) {
	for _, deletion := range []string{"after", "during", "first-write", "first-tenant"} {
		t.Run(deletion, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			m.SetPolicy(vrf.Policy{DefaultDeny: true})
			owner := vrf.GlobalVRFName
			if deletion == "first-tenant" {
				owner = "tenant"
			}
			first := deletion == "first-write" || deletion == "first-tenant"
			if first {
				attachIngress(t, v, "p4")
			}
			if _, err := m.AddAC(owner, vrf.AC{Interface: "p4"}); err != nil {
				t.Fatal(err)
			}
			if !first {
				if err := m.Reconcile(ops.resolve, ops); err != nil {
					t.Fatal(err)
				}
				renameIface(ops.fakeLinkOps, "p4", "p5")
				attachIngress(t, v, "p5")
				if id, ok := ops.mapping[bpf.IngressACKey{Ifindex: 10}]; !ok || id != 0 {
					t.Fatalf("explicit global AC lost under default-deny: %v", ops.mapping)
				}
				renameIface(ops.fakeLinkOps, "p5", "p4")
			}
			if deletion != "after" {
				ops.onWrite = func() {
					ops.onWrite = nil
					delete(ops.ifindexes, "p4")
					v.linkDeleted(10)
				}
			}
			if err := m.Reconcile(ops.resolve, ops); err != nil {
				t.Fatal(err)
			}
			if deletion != "after" {
				ops.ifindexes["p6"] = 10
			} else {
				ops.reused = map[int]bool{10: true}
				renameIface(ops.fakeLinkOps, "p4", "p6")
			}
			attachIngress(t, v, "p6")
			if len(ops.mapping) != 0 {
				t.Fatalf("replacement inherited %s AC: %v", owner, ops.mapping)
			}
		})
	}
}

func TestDeviceIngressRepairAfterNameMoves(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	addIngressAC(t, m, ops, "p4", 0, true)
	attachIngress(t, v, "p4")
	renameIface(ops.fakeLinkOps, "p4", "p5")
	ops.ifindexes["p4"], ops.ifindexes["alt4"] = 99, 99
	ops.altnames = map[string]bool{"alt4": true}
	ops.onWrite = func() {
		ops.onWrite = nil
		attachIngress(t, v, "p5")
	}
	if _, err := v.AttachDevice("alt4", ""); !errors.Is(err, vrf.ErrIngressChanged) {
		t.Fatalf("AC moved during attach: %v", err)
	}
	delete(ops.ifindexes, "p4")
	delete(ops.ifindexes, "alt4")
	if _, err := m.AddAC("tenant", vrf.AC{Interface: "p4"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(ops.resolve, ops); !errors.Is(err, vrf.ErrInterfaceGone) {
		t.Fatalf("new AC inherited an obsolete name during repair: %v", err)
	}
}

func TestDeviceIngressRenameChainDuringWrite(t *testing.T) {
	v, m, ops := newIngressDevice(t)
	ops.ifindexes["p5"], ops.ifindexes["q"] = 11, 30
	id := addIngressAC(t, m, ops, "p4", 0, true)
	addIngressAC(t, m, ops, "p5", 0, true)
	addIngressAC(t, m, ops, "q", 0, true)
	attachIngress(t, v, "p4")
	attachIngress(t, v, "p5")
	ops.onWrite = func() {
		ops.onWrite = nil
		renameIface(ops.fakeLinkOps, "p5", "p6")
		attachIngress(t, v, "p6")
		renameIface(ops.fakeLinkOps, "p4", "p5")
		attachIngress(t, v, "p5")
	}
	if err := m.Reconcile(ops.resolve, ops); err != nil {
		t.Fatal(err)
	}
	ops.ifindexes["q"] = 31
	attachIngress(t, v, "q")
	for _, idx := range []uint32{10, 11} {
		if ops.mapping[bpf.IngressACKey{Ifindex: idx}] != id {
			t.Fatalf("lost a renamed port on unrelated repair: %v", ops.mapping)
		}
	}
}

func TestDeviceIngressDeletedFormerPort(t *testing.T) {
	for _, phase := range []string{"during-move", "after-move", "after-detach", "detach-during-move"} {
		t.Run(phase, func(t *testing.T) {
			v, m, ops := newIngressDevice(t)
			m.SetPolicy(vrf.Policy{DefaultDeny: true})
			if _, err := m.AddAC(vrf.GlobalVRFName, vrf.AC{Interface: "p4"}); err != nil {
				t.Fatal(err)
			}
			if err := m.Reconcile(ops.resolve, ops); err != nil {
				t.Fatal(err)
			}
			attachIngress(t, v, "p4")
			renameIface(ops.fakeLinkOps, "p4", "p5")
			attachIngress(t, v, "p5")
			ops.ifindexes["p4"] = 99
			if phase == "after-move" || phase == "after-detach" {
				if err := m.Reconcile(ops.resolve, ops); err != nil {
					t.Fatal(err)
				}
			}
			ops.onWrite = func() {
				ops.onWrite = nil
				if phase == "after-detach" || phase == "detach-during-move" {
					if err := v.DetachDevice("p5"); err != nil {
						t.Fatal(err)
					}
				}
				delete(ops.ifindexes, "p5")
				v.linkDeleted(10)
			}
			if phase == "after-detach" {
				ops.onWrite()
			} else if err := m.Reconcile(ops.resolve, ops); err != nil {
				t.Fatal(err)
			}
			ops.ifindexes["p6"] = 10
			attachIngress(t, v, "p6")
			if _, ok := ops.mapping[bpf.IngressACKey{Ifindex: 10}]; ok {
				t.Fatalf("replacement inherited former port's global AC: %v", ops.mapping)
			}
		})
	}
}
