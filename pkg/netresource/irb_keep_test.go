package netresource

import (
	"net"
	"os"
	"path/filepath"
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
	br, _ = netlink.LinkByName("br100")
	if br.Attrs().HardwareAddr.String() != "02:00:00:00:01:00" {
		t.Fatalf("bridge MAC %s, want the anycast MAC", br.Attrs().HardwareAddr)
	}
}
