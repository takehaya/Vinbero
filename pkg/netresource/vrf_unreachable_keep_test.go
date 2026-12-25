package netresource

import (
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// A closed table whose unreachable defaults were flushed by hand gets them
// back, and a lookup in the VRF no longer reaches the main table. The routes
// of a VRF that opted out, the operator's own, another route at the metric,
// a table the boot holds open and tables left open are not touched.
func TestKeepUnreachableDefaults(t *testing.T) {
	withTestNetns(t)
	mainRoutes(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-k", 100, false)
	createVrfOrSkip(t, m, "vrf-o", 200, true)
	addOperatorUnreachable(t, 300)
	createVrfOrSkip(t, m, "vrf-p", 300, false) // the operator's routes, not owned
	flush := func(table uint32) {
		t.Helper()
		for _, f := range []string{familyIPv4, familyIPv6} {
			if err := netlink.RouteDel(unreachableDefault(table, f)); err != nil {
				t.Fatalf("flush table %d %s: %v", table, f, err)
			}
		}
	}

	if n := m.KeepUnreachableDefaults(); n != 0 {
		t.Errorf("nothing gone: put back %d routes, want 0", n)
	}
	flush(100)
	flush(300)
	if !reachesInVrf(t, "vrf-k", "198.51.100.1") {
		t.Fatal("the flushed table does not reach main: the test cannot tell")
	}
	if n := m.KeepUnreachableDefaults(); n != 2 {
		t.Errorf("put back %d routes, want 2", n)
	}
	wantUnreachable(t, 100, 1)
	wantUnreachable(t, 200, 0)
	wantUnreachable(t, 300, 0)
	for _, dst := range []string{"198.51.100.1", "2001:db8:100::1"} {
		if reachesInVrf(t, "vrf-k", dst) {
			t.Errorf("%s resolves in vrf-k after the check: the lookup reached the main table", dst)
		}
	}

	// Another route at the metric stays as it is.
	if err := netlink.RouteDel(unreachableDefault(100, familyIPv4)); err != nil {
		t.Fatal(err)
	}
	other := unreachableDefault(100, familyIPv4)
	other.Type = unix.RTN_BLACKHOLE
	if err := netlink.RouteAdd(other); err != nil {
		t.Fatal(err)
	}
	if n := m.KeepUnreachableDefaults(); n != 0 {
		t.Errorf("another route at the metric: put back %d routes, want 0", n)
	}
	if d := tableDefaults(t, 100)[netlink.FAMILY_V4]; len(d) != 1 || d[0].Type != unix.RTN_BLACKHOLE {
		t.Errorf("IPv4 defaults of table 100 = %+v, want the blackhole kept", d)
	}
	if err := netlink.RouteDel(other); err != nil {
		t.Fatal(err)
	}

	// A table the boot holds open, and tables left open, are not closed.
	m.heldMu.Lock()
	m.wantOpen = map[uint32]L2CircuitOnTable{100: {Port: "eth0", VRF: "vrf-k"}}
	m.heldMu.Unlock()
	if n := m.KeepUnreachableDefaults(); n != 0 {
		t.Errorf("table held open: put back %d routes, want 0", n)
	}
	m.heldMu.Lock()
	m.wantOpen = nil
	m.heldMu.Unlock()
	m.SetTablesClosed(false)
	if n := m.KeepUnreachableDefaults(); n != 0 {
		t.Errorf("tables open: put back %d routes, want 0", n)
	}
	m.SetTablesClosed(true)
	if n := m.KeepUnreachableDefaults(); n != 1 {
		t.Errorf("put back %d routes, want the IPv4 one", n)
	}
	wantUnreachable(t, 100, 1)

	// A failure is logged once until the add works again.
	core, logs := observer.New(zap.WarnLevel)
	m2, err := NewResourceManager(m.statePath, zap.New(core))
	if err != nil {
		t.Fatal(err)
	}
	routeAdd = func(*netlink.Route) error { return unix.EPERM }
	t.Cleanup(func() { routeAdd = netlink.RouteAdd })
	for range 2 {
		if n := m2.KeepUnreachableDefaults(); n != 0 {
			t.Errorf("failing add: put back %d routes, want 0", n)
		}
	}
	if n := logs.FilterMessageSnippet("cannot add back").Len(); n != 2 {
		t.Errorf("logged %d failures over two checks, want one per family", n)
	}
}
