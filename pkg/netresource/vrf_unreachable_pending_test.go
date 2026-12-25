package netresource

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// crashAtRouteAdd keeps the state file as it is on disk when the first
// unreachable default goes in, and returns a restart that puts that file
// back and reconciles from it: the process ended right after the add.
func crashAtRouteAdd(t *testing.T, path string) (restart func() *ResourceManager) {
	t.Helper()
	var onDisk []byte
	routeAdd = func(r *netlink.Route) error {
		err := netlink.RouteAdd(r)
		if err == nil && onDisk == nil {
			data, rerr := os.ReadFile(path)
			if rerr != nil && !os.IsNotExist(rerr) {
				t.Fatal(rerr)
			}
			onDisk = append([]byte{}, data...)
		}
		return err
	}
	t.Cleanup(func() { routeAdd = netlink.RouteAdd })
	return func() *ResourceManager {
		t.Helper()
		routeAdd = netlink.RouteAdd
		if onDisk == nil {
			t.Fatal("no route was added")
		}
		if err := os.WriteFile(path, onDisk, 0o644); err != nil {
			t.Fatal(err)
		}
		m, err := NewResourceManager(path, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Reconcile(); err != nil {
			t.Fatalf("Reconcile after the crash: %v", err)
		}
		return m
	}
}

func wantOwns(t *testing.T, m *ResourceManager, name string, want []string) {
	t.Helper()
	got, _ := m.GetVrfByName(name)
	if !slices.Equal(got.UnreachableDefaultAdded, want) {
		t.Errorf("%s owns %v, want %v", name, got.UnreachableDefaultAdded, want)
	}
}

// A start that fails at a later VRF saves what it did to the earlier ones:
// the routes it added to a VRF whose opt-out the config took away stay that
// VRF's, and the delete after the repair removes them.
func TestReconcileFailureKeepsTheRoutesItAdded(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-a", 100, true)
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "port-b"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateVrf("vrf-b", 200, []string{"port-b"}, nil, false); err != nil {
		t.Fatalf("CreateVrf vrf-b: %v", err)
	}
	port, err := netlink.LinkByName("port-b")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(port); err != nil {
		t.Fatal(err)
	}

	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m2.SetConfigUnreachableDefault(map[string]bool{"vrf-a": false})
	if err := m2.Reconcile(); err == nil {
		t.Fatal("Reconcile with a member gone: want an error")
	}
	wantUnreachable(t, 100, 1)

	m3, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	wantOwns(t, m3, "vrf-a", []string{familyIPv4, familyIPv6})
	if err := m3.DeleteVrf("vrf-a"); err != nil {
		t.Fatalf("DeleteVrf vrf-a: %v", err)
	}
	wantUnreachable(t, 100, 0)
}

// A create that ends right after its routes went in, before its record was
// saved, leaves no route to the operator: the next start removes the routes
// of a create without a record, and gives those of an adopt to the VRF's
// record.
func TestCreateVrfCrashAfterRouteAdd(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-keep", 900, false)

	restart := crashAtRouteAdd(t, m.statePath)
	createVrfOrSkip(t, m, "vrf-new", 100, false)
	m = restart()
	wantUnreachable(t, 100, 0)
	if _, ok := m.GetVrfByName("vrf-new"); ok {
		t.Error("the create that never saved its record has one")
	}

	// A tracked VRF that did not own the routes: the operator's were there at
	// its create and went later.
	addOperatorUnreachable(t, 200)
	createVrfOrSkip(t, m, "vrf-adopt", 200, false)
	wantOwns(t, m, "vrf-adopt", nil)
	if err := m.removeUnreachableFamilies(200, []string{familyIPv4, familyIPv6}); err != nil {
		t.Fatal(err)
	}
	restart = crashAtRouteAdd(t, m.statePath)
	createVrfOrSkip(t, m, "vrf-adopt", 200, false)
	m = restart()
	wantOwns(t, m, "vrf-adopt", []string{familyIPv4, familyIPv6})
	if err := m.DeleteVrf("vrf-adopt"); err != nil {
		t.Fatalf("DeleteVrf: %v", err)
	}
	wantUnreachable(t, 200, 0)
	if st, _ := os.ReadFile(m.statePath); strings.Contains(string(st), "unreachable_default_pending") {
		t.Errorf("state still has pending routes: %s", st)
	}
}

// A start that ends right after it added a VRF's routes leaves them that
// VRF's.
func TestReconcileCrashAfterRouteAdd(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-r", 100, true)

	restart := crashAtRouteAdd(t, m.statePath)
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m2.SetConfigUnreachableDefault(map[string]bool{"vrf-r": false})
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	m3 := restart()
	wantOwns(t, m3, "vrf-r", []string{familyIPv4, familyIPv6})
	if err := m3.DeleteVrf("vrf-r"); err != nil {
		t.Fatalf("DeleteVrf: %v", err)
	}
	wantUnreachable(t, 100, 0)
}

// A start that ends while it adds one VRF's routes does not give another
// VRF the operator's routes on its table: only the VRF being reconciled has
// anything pending.
func TestReconcileCrashClaimsNothingOfAnotherVrf(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-y", 100, false)
	addOperatorUnreachable(t, 200)
	createVrfOrSkip(t, m, "vrf-x", 200, false)
	wantOwns(t, m, "vrf-x", nil)
	if err := m.removeUnreachableFamilies(100, []string{familyIPv4, familyIPv6}); err != nil {
		t.Fatal(err)
	}

	restart := crashAtRouteAdd(t, m.statePath) // at vrf-y's add
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	m3 := restart()
	wantOwns(t, m3, "vrf-x", nil)
	if err := m3.DeleteVrf("vrf-x"); err != nil {
		t.Fatalf("DeleteVrf: %v", err)
	}
	wantUnreachable(t, 200, 1) // the operator's
}

// failRouteDel makes the removal of the unreachable defaults of table fail.
func failRouteDel(t *testing.T, table uint32) {
	t.Helper()
	routeDel = func(r *netlink.Route) error {
		if r.Table == int(table) {
			return unix.EPERM
		}
		return netlink.RouteDel(r)
	}
	t.Cleanup(func() { routeDel = netlink.RouteDel })
}

// A failed create whose routes cannot be removed again keeps them pending,
// and the next start removes them. A create of the VRF after a start that
// could not remove them takes them as its own.
func TestCreateVrfFailedRollbackKeepsRoutesPending(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := netlink.LinkByName("lo"); err != nil {
		t.Fatal(err)
	}
	failRouteDel(t, 300)
	if _, err := m.CreateVrf("vrf-f", 300, []string{"lo"}, nil, false); err == nil {
		t.Fatal("CreateVrf with lo as a member: want an error")
	}
	wantUnreachable(t, 300, 1)
	if st, _ := os.ReadFile(m.statePath); !strings.Contains(string(st), `"vrf": "vrf-f"`) {
		t.Fatalf("state = %s, want the routes left pending for vrf-f", st)
	}

	// The next start cannot remove them either: they stay pending, and the
	// create of the VRF takes them.
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-f"}, Table: 300}); err != nil {
		t.Fatal(err)
	}
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	routeDel = netlink.RouteDel
	createVrfOrSkip(t, m2, "vrf-f", 300, false)
	wantOwns(t, m2, "vrf-f", []string{familyIPv4, familyIPv6})
	if err := m2.DeleteVrf("vrf-f"); err != nil {
		t.Fatalf("DeleteVrf: %v", err)
	}
	wantUnreachable(t, 300, 0)

	// Without a create, the next start that can remove them does.
	failRouteDel(t, 400)
	if _, err := m2.CreateVrf("vrf-g", 400, []string{"lo"}, nil, false); err == nil {
		t.Fatal("CreateVrf with lo as a member: want an error")
	}
	routeDel = netlink.RouteDel
	m3, err := NewResourceManager(m2.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := m3.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 400, 0)
}

// A delete whose IPv6 removal fails keeps only the IPv6 route recorded, so
// the check of the tables does not add the removed IPv4 route back.
func TestDeleteVrfPartialRemovalKeepsOnlyWhatIsLeft(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-p", 500, false)
	routeDel = func(r *netlink.Route) error {
		if r.Table == 500 && r.Dst.IP.To4() == nil {
			return unix.EPERM
		}
		return netlink.RouteDel(r)
	}
	t.Cleanup(func() { routeDel = netlink.RouteDel })
	if err := m.DeleteVrf("vrf-p"); err == nil {
		t.Fatal("DeleteVrf with the IPv6 removal failing: want an error")
	}
	wantOwns(t, m, "vrf-p", []string{familyIPv6})
	if n := m.KeepUnreachableDefaults(); n != 0 {
		t.Errorf("the check put back %d routes after the partial delete, want 0", n)
	}
	if n := unreachableCount(t, 500); n[netlink.FAMILY_V4] != 0 || n[netlink.FAMILY_V6] != 1 {
		t.Errorf("table 500: %v, want only the IPv6 route left", n)
	}
}

// A start that fails saves the routes it gave up before: a VRF the config
// opted out is recorded as opted out, without the routes it removed.
func TestReconcileFailureSavesTheRoutesItRemoved(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-o", 100, false)
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "port-c"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateVrf("vrf-c", 200, []string{"port-c"}, nil, false); err != nil {
		t.Fatalf("CreateVrf vrf-c: %v", err)
	}
	port, err := netlink.LinkByName("port-c")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(port); err != nil {
		t.Fatal(err)
	}

	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m2.SetConfigUnreachableDefault(map[string]bool{"vrf-o": true})
	if err := m2.Reconcile(); err == nil {
		t.Fatal("Reconcile with a member gone: want an error")
	}
	wantUnreachable(t, 100, 0)
	m3, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m3.GetVrfByName("vrf-o"); !got.OptedOut() || len(got.UnreachableDefaultAdded) != 0 {
		t.Errorf("saved record = %+v, want it opted out without the routes it removed", got)
	}
}

// An opted-out create does not take routes an earlier run left pending for
// the VRF: they stay pending, and the next start removes them.
func TestOptedOutCreateLeavesStaleRoutesPending(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	failRouteDel(t, 600)
	if _, err := m.CreateVrf("vrf-s", 600, []string{"lo"}, nil, false); err == nil {
		t.Fatal("CreateVrf with lo as a member: want an error")
	}
	routeDel = netlink.RouteDel
	createVrfOrSkip(t, m, "vrf-s", 600, true)
	wantOwns(t, m, "vrf-s", nil)
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 600, 0)
}
