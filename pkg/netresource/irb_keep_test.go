package netresource

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// irbTestSetup makes the VRF tenant-a, the bridge br100 and an IRB on it
// with both anycast addresses, in a network namespace of the test's own.
func irbTestSetup(t *testing.T) (*ResourceManager, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	m, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateVrf("tenant-a", 100, nil, nil, false); err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br100", 100, nil, "evi-100"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:01:00", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "asymmetric", true); err != nil {
		t.Fatalf("ConfigureIRB: %v", err)
	}
	// That attach set the anycast MAC (the bridge had a random one), which
	// the kernel records as NET_ADDR_SET. /sys/class/net is the host's in
	// the test's namespace, so the later attaches and starts are told so.
	stubMACAssignType(t, netAddrSet)
	return m, statePath
}

// restart is the resource manager of the next start, reconciled.
func restart(t *testing.T, statePath string) (*ResourceManager, error) {
	t.Helper()
	m, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return m, m.Reconcile()
}

// A start, and an attach that changes nothing, keep the permanent SVI
// neighbours the EVPN applier wrote on the bridge: the anycast MAC the
// bridge already has is not set again (a MAC set flushes the device's
// neighbours, permanent ones too).
func TestIRB_StartAndReattachKeepPermanentSVINeighbours(t *testing.T) {
	m, statePath := irbTestSetup(t)
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	hw, _ := net.ParseMAC("02:aa:bb:cc:dd:01")
	for _, ip := range []string{"10.10.0.50", "2001:db8:10::50"} {
		n := &netlink.Neigh{
			LinkIndex: br.Attrs().Index, IP: net.ParseIP(ip), HardwareAddr: hw,
			State: netlink.NUD_PERMANENT, Flags: netlink.NTF_EXT_LEARNED,
		}
		if err := netlink.NeighSet(n); err != nil {
			t.Fatalf("NeighSet %s: %v", ip, err)
		}
	}
	count := func() (n int) {
		for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
			list, err := netlink.NeighList(br.Attrs().Index, fam)
			if err != nil {
				t.Fatalf("NeighList: %v", err)
			}
			for _, e := range list {
				if e.State&netlink.NUD_PERMANENT != 0 && e.HardwareAddr.String() == hw.String() {
					n++
				}
			}
		}
		return n
	}
	if got := count(); got != 2 {
		t.Fatalf("setup: %d permanent neighbours, want 2", got)
	}
	for run := 1; run <= 2; run++ {
		if _, err := restart(t, statePath); err != nil {
			t.Fatalf("start %d: Reconcile: %v", run, err)
		}
		if got := count(); got != 2 {
			t.Fatalf("after start %d: %d permanent SVI neighbours, want 2", run, got)
		}
	}
	if err := m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:01:00", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "asymmetric", true); err != nil {
		t.Fatalf("ConfigureIRB again: %v", err)
	}
	if got := count(); got != 2 {
		t.Fatalf("after an unchanged attach: %d permanent SVI neighbours, want 2", got)
	}
	// A failed address read must leave the MAC untouched. Setting it
	// back after a change would still lose permanent neighbours.
	orig := addrDump
	t.Cleanup(func() { addrDump = orig })
	addrDump = func(int, int) ([]netlink.Addr, error) { return nil, netlink.ErrDumpInterrupted }
	err = m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:01:01", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "asymmetric", true)
	if !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Fatalf("attach with interrupted address dump: %v", err)
	}
	if got := count(); got != 2 {
		t.Fatalf("after a failed address read: %d permanent SVI neighbours, want 2", got)
	}
	br, _ = netlink.LinkByName("br100")
	if br.Attrs().HardwareAddr.String() != "02:00:00:00:01:00" {
		t.Fatalf("bridge MAC %s, want the anycast MAC", br.Attrs().HardwareAddr)
	}
}

func TestIRB_StartFailsWhenBridgeVanishesBeforeIPv6Add(t *testing.T) {
	m, _ := irbTestSetup(t)
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	params, err := parseIRBNetlinkParams("02:00:00:00:01:00", "", "2001:db8:10::1/64")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(br); err != nil {
		t.Fatal(err)
	}
	var undo []func()
	if err := m.replaceIRBAddrs(br, params, nil, "", "", true, &undo); !errors.Is(err, unix.ENODEV) {
		t.Fatalf("IPv6 add on a vanished bridge: got %v, want ENODEV", err)
	}
}

func linkAddrs(t *testing.T, name string, family int) []string {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", name, err)
	}
	list, err := netlink.AddrList(l, family)
	if err != nil {
		t.Fatalf("AddrList %s: %v", name, err)
	}
	var out []string
	for _, a := range list {
		if !a.IP.IsLinkLocalUnicast() {
			out = append(out, a.IPNet.String())
		}
	}
	return out
}

func hasAddr(addrs []string, want string) bool {
	for _, a := range addrs {
		if a == want {
			return true
		}
	}
	return false
}

// failIPv6 makes the kernel refuse an IPv6 address on the link: an MTU
// below IPv6's minimum (1280) takes the link's IPv6 device away, and an
// address add then fails. That is past checkIRBBridgeOpen, which refuses a
// bridge with disable_ipv6 set before anything changes.
func failIPv6(t *testing.T, name string) {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMTU(l, 1000); err != nil {
		t.Fatalf("set the MTU of %s: %v", name, err)
	}
}

// A start whose IRB reconcile fails after the IPv4 step (the record's anycast
// IPv6 address is one the kernel refuses) leaves the anycast IPv4 address the
// previous run put there.
func TestIRB_FailedStartKeepsTheAddressThatWasThere(t *testing.T) {
	m, statePath := irbTestSetup(t)
	m.mu.Lock()
	m.state.IRBs[0].AnycastIPv6 = "ff00::1/64" // multicast: the kernel refuses it
	m.mu.Unlock()
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if !hasAddr(linkAddrs(t, "br100", netlink.FAMILY_V4), "10.10.0.1/24") {
		t.Fatal("setup: the anycast IPv4 address is not on the bridge")
	}
	if _, err := restart(t, statePath); err == nil {
		t.Fatal("Reconcile succeeded with an anycast IPv6 address the kernel refuses")
	}
	if got := linkAddrs(t, "br100", netlink.FAMILY_V4); !hasAddr(got, "10.10.0.1/24") {
		t.Fatalf("the failed start removed 10.10.0.1/24, which was on the bridge before it: %v", got)
	}
}

// A bridge whose MTU is below IPv6's minimum (1280) has no IPv6 device, so
// the kernel refuses IPv6 addresses on it and takes off those it had. One
// such bridge must not stop the start: the IRB goes on without its anycast
// IPv6 address, with a warning, and its detach removes the record and lets
// the VRF go.
func TestIRB_StartOnBridgeWithoutIPv6(t *testing.T) {
	_, statePath := irbTestSetup(t)
	failIPv6(t, "br100")
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	// As after a reboot: the bridge is out of its VRF, with the anycast IPv4
	// address the previous run left.
	if err := netlink.LinkSetNoMaster(br); err != nil {
		t.Fatal(err)
	}
	if !hasAddr(linkAddrs(t, "br100", netlink.FAMILY_V4), "10.10.0.1/24") {
		t.Fatal("setup: the anycast IPv4 address is not on the bridge")
	}
	m, err := restart(t, statePath)
	if err != nil {
		t.Fatalf("Reconcile on a bridge without IPv6: %v", err)
	}
	if _, had := m.GetIRBByBridge("br100"); !had {
		t.Fatal("the start dropped the IRB record")
	}
	vrf, _ := netlink.LinkByName("tenant-a")
	br, _ = netlink.LinkByName("br100")
	if br.Attrs().MasterIndex != vrf.Attrs().Index {
		t.Errorf("br100 is not in tenant-a after the start")
	}
	if got := linkAddrs(t, "br100", netlink.FAMILY_V4); !hasAddr(got, "10.10.0.1/24") {
		t.Errorf("the start removed the anycast IPv4 address: %v", got)
	}
	if got := linkAddrs(t, "br100", netlink.FAMILY_V6); len(got) != 0 {
		t.Errorf("br100 has IPv6 addresses though it has no IPv6 device: %v", got)
	}
	if err := m.TeardownIRB("br100"); err != nil {
		t.Fatalf("detach on a bridge without IPv6: %v", err)
	}
	if _, had := m.GetIRBByBridge("br100"); had {
		t.Fatal("the detach left the IRB record")
	}
	if err := m.DeleteVrf("tenant-a"); err != nil {
		t.Fatalf("delete the VRF after the detach: %v", err)
	}
}

// A first attach over a bridge that has the anycast IPv4 address already
// (the operator's) leaves it there when a later step fails.
func TestIRB_FailedFirstAttachKeepsTheOperatorsAddress(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateVrf("tenant-a", 100, nil, nil, false); err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br100", 100, nil, "evi-100"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	v4, _ := netlink.ParseAddr("10.10.0.1/24")
	if err := netlink.AddrAdd(br, v4); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
	failIPv6(t, "br100")
	if err := m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:01:00", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "symmetric", false); err == nil {
		t.Fatal("ConfigureIRB succeeded on a bridge that refuses IPv6 addresses")
	}
	if got := linkAddrs(t, "br100", netlink.FAMILY_V4); !hasAddr(got, "10.10.0.1/24") {
		t.Fatalf("the failed attach removed the operator's 10.10.0.1/24: %v", got)
	}
	if _, had := m.GetIRBByBridge("br100"); had {
		t.Fatal("the failed attach left an IRB record")
	}
}

// A changed attach that also moves the bridge to another L3 VRF, and whose
// state write fails, leaves the bridge in the first VRF with its prior
// anycast addresses, the IPv6 one included (the VRF driver's cycle of the
// bridge takes IPv6 addresses off), and takes the new ones off.
func TestIRB_FailedChangeRestoresThePriorAddresses(t *testing.T) {
	m, _ := irbTestSetup(t)
	if _, err := m.CreateVrf("tenant-b", 200, nil, nil, false); err != nil {
		t.Fatalf("CreateVrf tenant-b: %v", err)
	}
	vrfA, err := netlink.LinkByName("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	writeHook(t, func([]byte) error { return errors.New("disk full") })
	if err := m.ConfigureIRB("br100", "tenant-b", "02:00:00:00:01:00", "10.20.0.1/24", "2001:db8:20::1/64", "evi-100", "asymmetric", true); err == nil {
		t.Fatal("ConfigureIRB succeeded with the state write failing")
	}
	master, _, got := irbOnBridge(t)
	if master != vrfA.Attrs().Index {
		t.Fatalf("bridge master %d after the failed change, want tenant-a (%d)", master, vrfA.Attrs().Index)
	}
	if !hasAddr(got, "10.10.0.1/24") || !hasAddr(got, "2001:db8:10::1/64") || hasAddr(got, "10.20.0.1/24") || hasAddr(got, "2001:db8:20::1/64") {
		t.Fatalf("after the failed change: %v, want the prior anycast addresses only", got)
	}
}

// An IPv6 address the operator put on the bridge stays through the IRB
// attach and detach, which move the bridge into the L3 VRF and out again.
func TestIRB_AttachAndDetachKeepTheOperatorsIPv6Address(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateVrf("tenant-a", 100, nil, nil, false); err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br100", 100, nil, "evi-100"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := netlink.ParseAddr("2001:db8:99::1/64")
	a.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(br, a); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
	if err := m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:01:00", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "symmetric", false); err != nil {
		t.Fatalf("ConfigureIRB: %v", err)
	}
	if got := linkAddrs(t, "br100", netlink.FAMILY_V6); !hasAddr(got, "2001:db8:99::1/64") || !hasAddr(got, "2001:db8:10::1/64") {
		t.Fatalf("after the attach: %v", got)
	}
	if err := m.TeardownIRB("br100"); err != nil {
		t.Fatalf("TeardownIRB: %v", err)
	}
	if got := linkAddrs(t, "br100", netlink.FAMILY_V6); !hasAddr(got, "2001:db8:99::1/64") || hasAddr(got, "2001:db8:10::1/64") {
		t.Fatalf("after the detach: %v, want the operator's address only", got)
	}
}

// irbOnBridge reports the bridge's master, MAC and non-link-local addresses.
func irbOnBridge(t *testing.T) (master int, mac string, addrs []string) {
	t.Helper()
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	return br.Attrs().MasterIndex, br.Attrs().HardwareAddr.String(), linkAddrs(t, "br100", netlink.FAMILY_ALL)
}

// An IRB attach whose record cannot be written leaves the bridge and the
// record in memory as they were before it, so no later save writes the
// record of an attach that was reported as failed.
func TestIRB_FailedWriteUndoesTheAttach(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateVrf("tenant-a", 100, nil, nil, false); err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br100", 100, nil, "evi-100"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	master, mac, addrs := irbOnBridge(t)
	fail := true
	writeHook(t, func([]byte) error {
		if fail {
			return errors.New("disk full")
		}
		return nil
	})
	if err := m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:01:00", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "symmetric", false); err == nil {
		t.Fatal("ConfigureIRB succeeded with the state write failing")
	}
	if _, had := m.GetIRBByBridge("br100"); had {
		t.Fatal("the failed attach left its record in memory")
	}
	gotMaster, gotMAC, gotAddrs := irbOnBridge(t)
	if gotMaster != master || gotMAC != mac || len(gotAddrs) != len(addrs) {
		t.Fatalf("bridge after the failed attach: master %d MAC %s addresses %v, want %d %s %v",
			gotMaster, gotMAC, gotAddrs, master, mac, addrs)
	}
	fail = false
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if irbs := newManagerAt(t, m.statePath).ListIRBs(); len(irbs) != 0 {
		t.Fatalf("the next save wrote the failed attach's record: %+v", irbs)
	}
}

// A changed attach whose record cannot be written keeps the previous record
// and the previous addresses on the bridge.
func TestIRB_FailedWriteKeepsThePreviousIRB(t *testing.T) {
	m, _ := irbTestSetup(t)
	before, _ := m.GetIRBByBridge("br100")
	writeHook(t, func([]byte) error { return errors.New("disk full") })
	if err := m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:02:00", "10.20.0.1/24", "2001:db8:20::1/64", "evi-100", "asymmetric", true); err == nil {
		t.Fatal("ConfigureIRB succeeded with the state write failing")
	}
	if after, _ := m.GetIRBByBridge("br100"); after != before {
		t.Fatalf("record after the failed change: %+v, want %+v", after, before)
	}
	_, mac, addrs := irbOnBridge(t)
	if mac != "02:00:00:00:01:00" || !hasAddr(addrs, "10.10.0.1/24") || !hasAddr(addrs, "2001:db8:10::1/64") ||
		hasAddr(addrs, "10.20.0.1/24") || hasAddr(addrs, "2001:db8:20::1/64") {
		t.Fatalf("bridge after the failed change: MAC %s addresses %v", mac, addrs)
	}
}

// A detach whose record deletion cannot be written keeps the record and
// puts the IRB back on the bridge.
func TestIRB_FailedWriteUndoesTheDetach(t *testing.T) {
	m, _ := irbTestSetup(t)
	vrfLink, err := netlink.LinkByName("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	writeHook(t, func([]byte) error { return errors.New("disk full") })
	if err := m.TeardownIRB("br100"); err == nil {
		t.Fatal("TeardownIRB succeeded with the state write failing")
	}
	if _, had := m.GetIRBByBridge("br100"); !had {
		t.Fatal("the failed detach dropped the record in memory")
	}
	master, mac, addrs := irbOnBridge(t)
	if master != vrfLink.Attrs().Index || mac != "02:00:00:00:01:00" || !hasAddr(addrs, "10.10.0.1/24") || !hasAddr(addrs, "2001:db8:10::1/64") {
		t.Fatalf("bridge after the failed detach: master %d MAC %s addresses %v", master, mac, addrs)
	}
}

func newManagerAt(t *testing.T, statePath string) *ResourceManager {
	t.Helper()
	m, err := NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The bridge and the L3 VRF of an IRB record cannot be deleted until the
// IRB is detached: the record would stop the next start.
func TestIRB_DeleteRefusedWhileAnIRBNamesTheDevice(t *testing.T) {
	m, _ := irbTestSetup(t)
	for _, del := range []struct {
		name string
		fn   func(string) error
	}{{"br100", m.DeleteBridge}, {"tenant-a", m.DeleteVrf}} {
		err := del.fn(del.name)
		if !errors.Is(err, ErrIRBInUse) || !strings.Contains(err.Error(), "vrf irb-detach --vrf evi-100") {
			t.Fatalf("delete %s with an IRB on it: %v, want ErrIRBInUse naming the detach", del.name, err)
		}
		if _, err := netlink.LinkByName(del.name); err != nil {
			t.Fatalf("the refused delete removed %s: %v", del.name, err)
		}
	}
	if err := m.TeardownIRB("br100"); err != nil {
		t.Fatalf("TeardownIRB: %v", err)
	}
	if err := m.DeleteBridge("br100"); err != nil {
		t.Fatalf("DeleteBridge after the detach: %v", err)
	}
	if err := m.DeleteVrf("tenant-a"); err != nil {
		t.Fatalf("DeleteVrf after the detach: %v", err)
	}
}

// A start with an IRB record whose bridge is gone (an older vinberod let
// the bridge be deleted) drops the record with a warning and goes on.
func TestIRB_StartDropsTheIRBOfAGoneBridge(t *testing.T) {
	m, statePath := irbTestSetup(t)
	m.mu.Lock()
	m.state.Bridges = nil
	m.mu.Unlock()
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(br); err != nil {
		t.Fatalf("LinkDel: %v", err)
	}
	m2, err := restart(t, statePath)
	if err != nil {
		t.Fatalf("Reconcile with the IRB's bridge gone: %v", err)
	}
	if irbs := m2.ListIRBs(); len(irbs) != 0 {
		t.Fatalf("IRB records after the start: %+v, want none", irbs)
	}
	if irbs := newManagerAt(t, statePath).ListIRBs(); len(irbs) != 0 {
		t.Fatalf("the state file keeps the IRB of the gone bridge: %+v", irbs)
	}
}

// The anycast MAC is set when it differs, or when the bridge has it from a
// port (not locked); a bridge whose MAC was set, or whose assign type
// cannot be read, is left alone.
func TestIRB_NeedMACSet(t *testing.T) {
	a, _ := net.ParseMAC("02:00:00:00:01:00")
	b, _ := net.ParseMAC("02:00:00:00:02:00")
	for _, c := range []struct {
		name    string
		cur     net.HardwareAddr
		assign  int
		readErr error
		wantSet bool
	}{
		{"differs", b, netAddrSet, nil, true},
		{"same, set", a, netAddrSet, nil, false},
		{"same, from a port", a, 0, nil, true},
		{"same, unreadable", a, 0, errors.New("no sysfs"), false},
	} {
		old := macAssignType
		macAssignType = func(string, int) (int, error) { return c.assign, c.readErr }
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br100", HardwareAddr: c.cur}}
		got := (&ResourceManager{logger: zap.NewNop()}).needMACSet(br, a)
		macAssignType = old
		if got != c.wantSet {
			t.Errorf("%s: needMACSet = %v, want %v", c.name, got, c.wantSet)
		}
	}
}

// An unchanged re-attach that repairs the bridge keeps the repair when a
// write fails: the record on disk already names this IRB, and the write
// that failed held another change.
func TestIRB_UnchangedReattachKeepsItsRepairOnAFailedWrite(t *testing.T) {
	m, _ := irbTestSetup(t)
	writeHook(t, func([]byte) error { return errors.New("disk full") })
	if err := m.Save(); err == nil {
		t.Fatal("Save succeeded with the state write failing")
	}
	br, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatal(err)
	}
	v4, _ := netlink.ParseAddr("10.10.0.1/24")
	if err := netlink.AddrDel(br, v4); err != nil {
		t.Fatalf("AddrDel: %v", err)
	}
	if err := m.ConfigureIRB("br100", "tenant-a", "02:00:00:00:01:00", "10.10.0.1/24", "2001:db8:10::1/64", "evi-100", "asymmetric", true); err == nil {
		t.Fatal("ConfigureIRB succeeded with the state write failing")
	}
	if got := linkAddrs(t, "br100", netlink.FAMILY_V4); !hasAddr(got, "10.10.0.1/24") {
		t.Fatalf("the failed write took the repaired address off again: %v", got)
	}
}

func stubMACAssignType(t *testing.T, assign int) {
	t.Helper()
	old := macAssignType
	macAssignType = func(string, int) (int, error) { return assign, nil }
	t.Cleanup(func() { macAssignType = old })
}

// macAssignType reads the kernel's addr_assign_type: lo's MAC is the
// device's own (NET_ADDR_PERM, 0).
func TestIRB_MACAssignTypeReadsSysfs(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo/addr_assign_type"); err != nil {
		t.Skipf("no sysfs: %v", err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := macAssignType("lo", lo.Attrs().Index); err != nil || got != 0 {
		t.Fatalf("macAssignType(lo) = %d, %v, want 0", got, err)
	}
	if _, err := macAssignType("lo", lo.Attrs().Index+1000); err == nil {
		t.Fatal("macAssignType accepted the sysfs entry of another ifindex")
	}
}
