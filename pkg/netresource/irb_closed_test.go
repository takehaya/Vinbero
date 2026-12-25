package netresource_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// irbTestLinks makes a bridge and an L3 VRF device in the test's netns.
func irbTestLinks(t *testing.T, bridge string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: bridge}}); err != nil {
		t.Fatalf("add bridge %s: %v", bridge, err)
	}
	if _, err := netlink.LinkByName("tenant-a"); err != nil {
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
			t.Fatalf("add vrf: %v", err)
		}
	}
	br, err := netlink.LinkByName(bridge)
	if err != nil {
		t.Fatal(err)
	}
	return br
}

// closeLikeCNI puts on the bridge the drop filter the CNI plugin's L2 ADD
// puts there (pkg/cni dropBridgeInput) and turns IPv6 off on it, as its
// hardening does.
func closeLikeCNI(t *testing.T, br netlink.Link) {
	t.Helper()
	idx := br.Attrs().Index
	if err := netlink.QdiscAdd(&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: idx, Parent: netlink.HANDLE_CLSACT, Handle: netlink.MakeHandle(0xffff, 0),
	}}); err != nil {
		t.Fatalf("add clsact: %v", err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: netresource.CNIBridgeDropFilter, Type: ebpf.SchedCLS,
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()},
	})
	if err != nil {
		t.Fatalf("load drop program: %v", err)
	}
	defer func() { _ = prog.Close() }()
	if err := netlink.FilterAdd(&netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: idx, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 1, Priority: 1, Protocol: unix.ETH_P_ALL,
		},
		Fd: prog.FD(), Name: netresource.CNIBridgeDropFilter, DirectAction: true,
	}); err != nil {
		t.Fatalf("add drop filter: %v", err)
	}
	setDisableIPv6(t, br.Attrs().Name, "1")
}

func setDisableIPv6(t *testing.T, bridge, v string) {
	t.Helper()
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+bridge+"/disable_ipv6", []byte(v+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// An IRB attach on the bridge of a CNI L2 network, or with an anycast IPv6
// address on a bridge with IPv6 off, is refused before it changes the
// bridge, with an error that names the bridge.
func TestConfigureIRBRefusesClosedBridge(t *testing.T) {
	enterTestNetns(t)
	m, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	cni := irbTestLinks(t, "br-cni")
	closeLikeCNI(t, cni)
	noV6 := irbTestLinks(t, "br-nov6")
	setDisableIPv6(t, "br-nov6", "1")

	for _, tc := range []struct {
		bridge, v4, v6 string
		link           netlink.Link
		want           string
	}{
		{"br-cni", "10.10.0.1/24", "", cni, "vinbero_cni_drop"},
		{"br-cni", "10.10.0.1/24", "2001:db8:10::1/64", cni, "vinbero_cni_drop"},
		{"br-nov6", "10.20.0.1/24", "2001:db8:20::1/64", noV6, "disable_ipv6=1"},
	} {
		err := m.ConfigureIRB(tc.bridge, "tenant-a", "00:00:5e:00:01:01", tc.v4, tc.v6, "evi-100", "", false)
		if !errors.Is(err, netresource.ErrIRBBridgeClosed) {
			t.Fatalf("ConfigureIRB(%s, v6 %q) = %v, want ErrIRBBridgeClosed", tc.bridge, tc.v6, err)
		}
		if msg := err.Error(); !strings.Contains(msg, tc.bridge) || !strings.Contains(msg, tc.want) {
			t.Errorf("error %q does not name the bridge %s and %q", msg, tc.bridge, tc.want)
		}
		after, _ := netlink.LinkByName(tc.bridge)
		if after.Attrs().MasterIndex != 0 || after.Attrs().HardwareAddr.String() == "00:00:5e:00:01:01" {
			t.Errorf("refused attach changed bridge %s: master %d, MAC %s", tc.bridge, after.Attrs().MasterIndex, after.Attrs().HardwareAddr)
		}
		if _, ok := m.GetIRBByBridge(tc.bridge); ok {
			t.Errorf("refused attach recorded an IRB on %s", tc.bridge)
		}
	}

	// IPv4 only on a bridge with IPv6 off is a working gateway.
	if err := m.ConfigureIRB("br-nov6", "tenant-a", "00:00:5e:00:01:01", "10.20.0.1/24", "", "evi-100", "", false); err != nil {
		t.Fatalf("IPv4-only IRB on a bridge with IPv6 off: %v", err)
	}
}

// A start whose recorded IRB is on a bridge a CNI L2 network has closed
// since logs an error that names the bridge and goes on, and keeps the
// record for a detach.
func TestReconcileGoesOnPastIRBOnClosedBridge(t *testing.T) {
	enterTestNetns(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	m, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	br := irbTestLinks(t, "br-irb")
	if err := m.ConfigureIRB("br-irb", "tenant-a", "00:00:5e:00:01:01", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "", false); err != nil {
		t.Fatalf("ConfigureIRB: %v", err)
	}
	// The CNI hardening takes the anycast IPv6 address with IPv6 off.
	closeLikeCNI(t, br)

	core, logs := observer.New(zap.ErrorLevel)
	m2, err := netresource.NewResourceManager(statePath, zap.New(core))
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile stopped the start: %v", err)
	}
	if _, ok := m2.GetIRBByBridge("br-irb"); !ok {
		t.Errorf("Reconcile dropped the IRB record of br-irb")
	}
	found := false
	for _, e := range logs.All() {
		if e.ContextMap()["bridge"] == "br-irb" && strings.Contains(e.ContextMap()["error"].(string), "vinbero_cni_drop") {
			found = true
		}
	}
	if !found {
		t.Errorf("no error log that names br-irb and the CNI filter; logs: %v", logs.All())
	}
	// The detach still works.
	if err := m2.TeardownIRB("br-irb"); err != nil {
		t.Errorf("TeardownIRB after the skipped reconcile: %v", err)
	}
}
