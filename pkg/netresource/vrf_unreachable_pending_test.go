package netresource

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/netlinksub"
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

// A start marks what its VRF pass may add as pending before the pass, in one
// save for every VRF. When the pass fails at its first VRF, the entries of
// the two later VRFs are settled too: the pass added nothing for them, and
// the next start marks them again if it needs to.
func TestReconcileFailureSettlesPendingOfLaterVrfs(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	tables := []uint32{100, 200, 300}
	names := []string{"vrf-a", "vrf-b", "vrf-c"}
	for i, name := range names {
		createVrfOrSkip(t, m, name, tables[i], false)
	}
	// As a record of an older version, or a create that ended before its
	// record was saved: no record owns the routes, and the tables have none.
	m.mu.Lock()
	for i := range m.state.VRFs {
		m.state.VRFs[i].UnreachableDefaultAdded = nil
	}
	m.mu.Unlock()
	for _, table := range tables {
		for _, family := range []string{familyIPv4, familyIPv6} {
			if err := netlink.RouteDel(unreachableDefault(table, family)); err != nil {
				t.Fatalf("delete the %s unreachable default of table %d: %v", family, table, err)
			}
		}
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	// The first VRF's device is another kind of link now, so the pass fails
	// at it and never reaches the other two.
	first, err := netlink.LinkByName(names[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(first); err != nil {
		t.Fatal(err)
	}
	addTestDummy(t, names[0])

	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.Reconcile(); err == nil {
		t.Fatal("Reconcile with the first VRF's device replaced: want an error")
	}
	s, err := loadState(m.statePath, m.logger)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.UnreachablePending) != 0 {
		t.Errorf("the failed start left pending entries %+v, want none", s.UnreachablePending)
	}
	for _, table := range tables[1:] {
		wantUnreachable(t, table, 0)
	}
}

// restartManager starts again from m's state file.
func restartManager(t *testing.T, m *ResourceManager) *ResourceManager {
	t.Helper()
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return m2
}

// A create that ends right after its routes went in, before its record was
// saved, leaves no route to the operator. Without a record, the routes stay
// while the VRF device is on the table, which keeps its ports' lookups
// closed, and the first start after the device has gone removes them. The
// routes of an adopt go to the VRF's record.
func TestCreateVrfCrashAfterRouteAdd(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-keep", 900, false)

	restart := crashAtRouteAdd(t, m.statePath)
	addTestDummy(t, "port-x")
	if _, err := m.CreateVrf("vrf-new", 100, []string{"port-x"}, nil, false); err != nil {
		t.Fatalf("CreateVrf vrf-new: %v", err)
	}
	m = restart()
	if _, ok := m.GetVrfByName("vrf-new"); ok {
		t.Error("the create that never saved its record has one")
	}
	wantUnreachable(t, 100, 1)
	m = restartManager(t, m) // the device is still there
	wantUnreachable(t, 100, 1)
	dev, err := netlink.LinkByName("vrf-new")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(dev); err != nil {
		t.Fatal(err)
	}
	m = restartManager(t, m)
	wantUnreachable(t, 100, 0)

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

// pendingOnSharedTable leaves on table the routes of a create of vrf-y that
// ended before its record was saved, with vrf-y's device still there, on the
// table of the tracked vrf-x, which does not own them; vrf-x opts out when
// optOut is set.
func pendingOnSharedTable(t *testing.T, m *ResourceManager, table uint32, optOut bool) {
	t.Helper()
	createVrfOrSkip(t, m, "vrf-x", table, optOut)
	if optOut {
		addOperatorUnreachable(t, table) // the routes vrf-y's create added
	}
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-y"}, Table: table}); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.state.VRFs[0].UnreachableDefaultAdded = nil
	m.state.UnreachablePending = []PendingUnreachable{{VRF: "vrf-y", TableID: table, Families: []string{familyIPv4, familyIPv6}}}
	m.mu.Unlock()
	if err := m.persist(); err != nil {
		t.Fatal(err)
	}
}

// Routes pending without a record on a table another tracked VRF uses go to
// that VRF's record, also while the device of the create that left them is
// on the table: they close the table for that VRF anyway, and the start can
// open it for an L2 headend circuit only if a record owns them.
func TestPendingRoutesOnASharedTableGoToTheTrackedVrf(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	pendingOnSharedTable(t, m, 700, false)
	m = restartManager(t, m)
	wantOwns(t, m, "vrf-x", []string{familyIPv4, familyIPv6})
	if st, _ := os.ReadFile(m.statePath); strings.Contains(string(st), "unreachable_default_pending") {
		t.Errorf("state still has pending routes: %s", st)
	}
}

// When the config opts that VRF out, the routes stay pending while the
// device is there, as on a table no tracked VRF uses.
func TestPendingRoutesStayWhenTheSharedVrfOptsOut(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	pendingOnSharedTable(t, m, 710, false)
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m2.SetConfigUnreachableDefault(map[string]bool{"vrf-x": true})
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 710, 1)
	wantOwns(t, m2, "vrf-x", nil)
	if st, _ := os.ReadFile(m2.statePath); !strings.Contains(string(st), `"vrf": "vrf-y"`) {
		t.Errorf("state = %s, want the routes still pending for vrf-y", st)
	}
}

// Nor when the record of that VRF opts out and the config takes the opt-out
// away: the routes are never removed during the start.
func TestPendingRoutesStayWhenTheSharedVrfOptsIn(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	pendingOnSharedTable(t, m, 720, true)
	routeDel = func(r *netlink.Route) error {
		if r.Table == 720 {
			t.Errorf("the start removed %v from table 720", r.Dst)
		}
		return netlink.RouteDel(r)
	}
	t.Cleanup(func() { routeDel = netlink.RouteDel })
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m2.SetConfigUnreachableDefault(map[string]bool{"vrf-x": false})
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 720, 1)
	if st, _ := os.ReadFile(m2.statePath); !strings.Contains(string(st), `"vrf": "vrf-y"`) {
		t.Errorf("state = %s, want the routes still pending for vrf-y", st)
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

// stateAtFirstRouteAdd returns the state file as it was on disk when the
// first unreachable default went in.
func stateAtFirstRouteAdd(t *testing.T, path string) func() *ManagedState {
	t.Helper()
	var onDisk *ManagedState
	routeAdd = func(r *netlink.Route) error {
		err := netlink.RouteAdd(r)
		if err == nil && onDisk == nil {
			s, lerr := loadState(path, zap.NewNop())
			if lerr != nil {
				t.Fatal(lerr)
			}
			onDisk = s
		}
		return err
	}
	t.Cleanup(func() { routeAdd = netlink.RouteAdd })
	return func() *ManagedState {
		t.Helper()
		routeAdd = netlink.RouteAdd
		if onDisk == nil {
			t.Fatal("no route was added")
		}
		return onDisk
	}
}

func addTestDummy(t *testing.T, name string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// wantFoundAsItWas checks a state file a start wrote before it succeeded:
// the bridge's runtime member it could not find and the ifindex of the VRF
// device it made again are as the start found them.
func wantFoundAsItWas(t *testing.T, what string, s *ManagedState, vrf string, ifindex uint32) {
	t.Helper()
	i := slices.IndexFunc(s.Bridges, func(b ManagedBridge) bool { return b.Name == "br-r" })
	if i < 0 || !slices.Equal(s.Bridges[i].RuntimeMembers, []string{"late0"}) {
		t.Errorf("%s: bridges = %+v, want br-r with its runtime member late0", what, s.Bridges)
	}
	j := slices.IndexFunc(s.VRFs, func(v ManagedVrf) bool { return v.Name == vrf })
	if j < 0 || s.VRFs[j].Ifindex != ifindex {
		t.Errorf("%s: VRFs = %+v, want %s with ifindex %d", what, s.VRFs, vrf, ifindex)
	}
}

// A start that fails saves only the route ownership: the routes it added
// are recorded, while a bridge's runtime member it could not find and the
// ifindex of a VRF device it made again stay in the file as they were, also
// in the file written before its routes went in. The start after it, with
// the ports back, has the member in the bridge.
func TestReconcileFailureSavesOnlyTheRouteOwnership(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	late := addTestDummy(t, "late0")
	if _, err := m.CreateBridge("br-r", 10, nil, ""); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	if err := m.AddBridgeMember("br-r", "late0"); err != nil {
		t.Fatalf("AddBridgeMember: %v", err)
	}
	ifindex := createVrfOrSkip(t, m, "vrf-a", 100, true)
	portB := addTestDummy(t, "port-b")
	if _, err := m.CreateVrf("vrf-b", 200, []string{"port-b"}, nil, false); err != nil {
		t.Fatalf("CreateVrf vrf-b: %v", err)
	}
	// The host comes up again without late0, port-b and vrf-a's device.
	vrfA, err := netlink.LinkByName("vrf-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []netlink.Link{late, portB, vrfA} {
		if err := netlink.LinkDel(l); err != nil {
			t.Fatal(err)
		}
	}

	atAdd := stateAtFirstRouteAdd(t, m.statePath)
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m2.SetConfigUnreachableDefault(map[string]bool{"vrf-a": false})
	if err := m2.Reconcile(); err == nil {
		t.Fatal("Reconcile with port-b gone: want an error")
	}
	wantFoundAsItWas(t, "file at vrf-a's route add", atAdd(), "vrf-a", ifindex)
	after, err := loadState(m.statePath, m.logger)
	if err != nil {
		t.Fatal(err)
	}
	wantFoundAsItWas(t, "file after the failed start", after, "vrf-a", ifindex)
	m3, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m3.GetVrfByName("vrf-a"); got.OptedOut() || !slices.Equal(got.UnreachableDefaultAdded, []string{familyIPv4, familyIPv6}) {
		t.Errorf("saved vrf-a = %+v, want it to own the routes the start added", got)
	}

	addTestDummy(t, "late0")
	addTestDummy(t, "port-b")
	if err := m3.Reconcile(); err != nil {
		t.Fatalf("Reconcile with the ports back: %v", err)
	}
	if b, _ := m3.GetBridgeByName("br-r"); !slices.Equal(b.RuntimeMembers, []string{"late0"}) {
		t.Errorf("br-r runtime members = %v, want [late0]", b.RuntimeMembers)
	}
	port, err := netlink.LinkByName("late0")
	if err != nil {
		t.Fatal(err)
	}
	br, err := netlink.LinkByName("br-r")
	if err != nil {
		t.Fatal(err)
	}
	if port.Attrs().MasterIndex != br.Attrs().Index {
		t.Errorf("late0 has master %d, want br-r (%d)", port.Attrs().MasterIndex, br.Attrs().Index)
	}
	vrfA, err = netlink.LinkByName("vrf-a")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m3.GetVrfByName("vrf-a"); got.Ifindex != uint32(vrfA.Attrs().Index) {
		t.Errorf("vrf-a ifindex = %d, want the device's %d", got.Ifindex, vrfA.Attrs().Index)
	}
}

// crashAtRouteAddTry is crashAtRouteAdd at the first add tried, whether it
// adds the route or finds one there.
func crashAtRouteAddTry(t *testing.T, path string) (restart func() *ResourceManager) {
	t.Helper()
	var onDisk []byte
	tried := false
	routeAdd = func(r *netlink.Route) error {
		if !tried {
			tried = true
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				t.Fatal(rerr)
			}
			onDisk = data
		}
		return netlink.RouteAdd(r)
	}
	t.Cleanup(func() { routeAdd = netlink.RouteAdd })
	return func() *ResourceManager {
		t.Helper()
		routeAdd = netlink.RouteAdd
		if !tried {
			t.Fatal("no route add was tried")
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

// A start or a create that ends while it adopts a VRF whose table already
// has the operator's unreachable defaults does not make them Vinbero's: a
// route the table holds is not marked pending. The operator's routes stay
// after the VRF is deleted, or after its device has gone.
func TestCrashAtOperatorRoutesClaimsNothing(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	addOperatorUnreachable(t, 100)
	createVrfOrSkip(t, m, "vrf-op", 100, false)
	wantOwns(t, m, "vrf-op", nil)

	restart := crashAtRouteAddTry(t, m.statePath) // at vrf-op's adds
	restartManager(t, m)
	m = restart()
	wantOwns(t, m, "vrf-op", nil)
	if err := m.DeleteVrf("vrf-op"); err != nil {
		t.Fatalf("DeleteVrf: %v", err)
	}
	wantUnreachable(t, 100, 1)

	// The operator's device, port and routes, which a create was adopting.
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-dev"}, Table: 300}); err != nil {
		t.Fatal(err)
	}
	dev, err := netlink.LinkByName("vrf-dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMaster(addTestDummy(t, "port-op"), dev); err != nil {
		t.Fatal(err)
	}
	addOperatorUnreachable(t, 300)
	restart = crashAtRouteAddTry(t, m.statePath)
	createVrfOrSkip(t, m, "vrf-dev", 300, false)
	m = restart()
	if err := netlink.LinkDel(dev); err != nil {
		t.Fatal(err)
	}
	restartManager(t, m)
	wantUnreachable(t, 300, 1)
}

// A start writes the state file the same number of times whatever the
// number of VRFs: once with what the VRFs may add pending, once at the end.
func TestReconcileWritesStateTwice(t *testing.T) {
	withTestNetns(t)
	for _, n := range []int{2, 12} {
		m := newTestManager(t)
		for i := range n {
			table := uint32(1000 + 100*n + i)
			opted := i%2 == 0 // the start below adds its routes
			if !opted {
				addOperatorUnreachable(t, table)
			}
			createVrfOrSkip(t, m, fmt.Sprintf("w%d-%d", n, i), table, opted)
		}
		m2, err := NewResourceManager(m.statePath, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		cfg := map[string]bool{}
		for i := range n {
			cfg[fmt.Sprintf("w%d-%d", n, i)] = false
		}
		m2.SetConfigUnreachableDefault(cfg)
		writes := 0
		writeStateFile = func(p string, d []byte) error {
			writes++
			return writeFileAtomic(p, d)
		}
		t.Cleanup(func() { writeStateFile = writeFileAtomic })
		err = m2.Reconcile()
		writeStateFile = writeFileAtomic
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if writes != 2 {
			t.Errorf("a start with %d VRFs wrote the state file %d times, want 2", n, writes)
		}
	}
}

// A failed create that added a route it had not marked pending, because the
// table had one at the check, keeps the route it could not remove pending.
func TestCreateVrfFailureKeepsUnmarkedRoutePending(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	listTableRoutesNoEncap = func(family int, table uint32) ([]netlink.Route, error) {
		r := unreachableDefault(table, familyIPv4)
		if family == netlink.FAMILY_V6 {
			r = unreachableDefault(table, familyIPv6)
		}
		return []netlink.Route{*r}, nil // there at the check, gone before the add
	}
	t.Cleanup(func() { listTableRoutesNoEncap = netlinksub.ListTableRoutesNoEncap })
	failRouteDel(t, 800)
	if _, err := m.CreateVrf("vrf-u", 800, []string{"lo"}, nil, false); err == nil {
		t.Fatal("CreateVrf with lo as a member: want an error")
	}
	listTableRoutesNoEncap = netlinksub.ListTableRoutesNoEncap
	wantUnreachable(t, 800, 1)
	if st, _ := os.ReadFile(m.statePath); !strings.Contains(string(st), `"vrf": "vrf-u"`) {
		t.Fatalf("state = %s, want the routes left pending for vrf-u", st)
	}
}
