package netresource

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// circuitGuard is a TableCloseGuard that finds an L2 headend circuit on
// the given tables.
func circuitGuard(tables ...uint32) TableCloseGuard {
	return func(table uint32, _ map[string]string) (*L2CircuitOnTable, error) {
		for _, t := range tables {
			if t == table {
				return &L2CircuitOnTable{Port: "eth6", VLAN: 0, VRF: "vrf-a"}, nil
			}
		}
		return nil, nil
	}
}

// A table with an L2 headend circuit on a port is not closed. At boot,
// where nothing can be refused, it is held open: Reconcile (here for a VRF
// whose opt-out the config removes) adds no route, gives back the routes a
// previous run added, warns once naming the table and the circuit, and
// lists the table in TablesHeldOpen; a boot-time create on it adds nothing
// either. After FinishBoot, a create that would close a table under a
// circuit is refused and leaves nothing behind.
func TestTableHeldOpenForL2Circuit(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-b", 600, true)
	wantUnreachable(t, 600, 0)

	// The opt-out removed in the config, with a circuit on the table.
	core, logs := observer.New(zap.WarnLevel)
	m2, err := NewResourceManager(m.statePath, zap.New(core))
	if err != nil {
		t.Fatal(err)
	}
	m2.SetConfigUnreachableDefault(map[string]bool{"vrf-b": false})
	m2.SetTableCloseGuard(circuitGuard(600))
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 600, 0)
	if c := m2.TablesHeldOpen()[600]; !strings.Contains(c, "{eth6, vlan 0}") {
		t.Errorf("TablesHeldOpen()[600] = %q, want the circuit on eth6", c)
	}
	warned := logs.FilterMessageSnippet("VRF table left open").All()
	if len(warned) != 1 || warned[0].ContextMap()["table_id"] != uint32(600) || warned[0].ContextMap()["port"] != "eth6" {
		t.Errorf("warnings = %v, want one naming table 600 and eth6", logs.All())
	}
	if _, err := m2.CreateVrf("vrf-d", 600, nil, nil, false); err != nil {
		t.Fatalf("boot-time create on the held table: %v", err)
	}
	wantUnreachable(t, 600, 0)

	// Without the circuit the next start closes the table; with it back,
	// the start after gives the routes Vinbero added back.
	m3, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := m3.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 600, 1)
	m4, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m4.SetTableCloseGuard(circuitGuard(600, 700))
	if err := m4.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 600, 0)
	for _, name := range []string{"vrf-b", "vrf-d"} {
		if got, _ := m4.GetVrfByName(name); len(got.UnreachableDefaultAdded) != 0 {
			t.Errorf("%s still records %v", name, got.UnreachableDefaultAdded)
		}
	}

	// Running: refused, and the failed create leaves no device.
	m4.FinishBoot()
	if _, err := m4.CreateVrf("vrf-c", 700, nil, nil, false); err == nil || !strings.Contains(err.Error(), "L2 headend circuit {eth6, vlan 0}") {
		t.Errorf("CreateVrf on table 700 = %v, want the refusal naming the circuit", err)
	}
	if _, err := netlink.LinkByName("vrf-c"); err == nil {
		t.Error("the refused create left vrf-c behind")
	}
	wantUnreachable(t, 700, 0)
	if _, err := m4.CreateVrf("vrf-e", 800, nil, nil, false); err != nil {
		t.Fatalf("CreateVrf on a table without a circuit: %v", err)
	}
	wantUnreachable(t, 800, 1)
}

// memberGuard is a TableCloseGuard that finds an L2 headend circuit on the
// given ports when they are among the members it is asked about.
func memberGuard(ports ...string) TableCloseGuard {
	return func(_ uint32, members map[string]string) (*L2CircuitOnTable, error) {
		for _, p := range ports {
			if vrf, ok := members[p]; ok {
				return &L2CircuitOnTable{Port: p, VRF: vrf}, nil
			}
		}
		return nil, nil
	}
}

// A table is checked once, over every port that will be on it, before any
// VRF on it is processed: the member an opted-out VRF records but does not
// hold right now, and the member the config gives a VRF the state does not
// track yet, hold the table open whichever VRF on it comes first. A port
// enslaved into a VRF on a closed table is checked as a close is.
func TestTableCheckedOverEveryMember(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	for _, name := range []string{"kvh6", "kvh7", "kvh8"} {
		addDummy(t, name)
	}
	createVrfOrSkip(t, m, "vrf-a", 600, false)
	if _, err := m.CreateVrf("vrf-b", 600, []string{"kvh6"}, nil, true); err != nil {
		t.Fatal(err)
	}
	kvh6, err := netlink.LinkByName("kvh6")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNoMaster(kvh6); err != nil {
		t.Fatal(err)
	}
	createVrfOrSkip(t, m, "vrf-c", 610, false)
	wantUnreachable(t, 600, 1)
	wantUnreachable(t, 610, 1)

	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m2.SetTableCloseGuard(memberGuard("kvh6", "kvh7", "kvh8"))
	m2.SetConfigVrfDevices([]ConfigVrfDevice{{Name: "vrf-d", TableID: 610, Members: []string{"kvh7"}}})
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 600, 0)
	wantUnreachable(t, 610, 0)
	held := m2.TablesHeldOpen()
	if !strings.Contains(held[600], "{kvh6, vlan 0}") || !strings.Contains(held[610], "{kvh7, vlan 0}") {
		t.Errorf("TablesHeldOpen = %v, want 600 for kvh6 and 610 for kvh7", held)
	}

	m2.FinishBoot()
	createVrfOrSkip(t, m2, "vrf-e", 620, false)
	_, err = m2.CreateVrf("vrf-f", 620, []string{"kvh8"}, nil, true)
	if err == nil || !strings.Contains(err.Error(), "{kvh8, vlan 0}") {
		t.Errorf("an opted-out create enslaving kvh8 on closed table 620 = %v, want the refusal", err)
	}
	if l, err := netlink.LinkByName("kvh8"); err != nil || l.Attrs().MasterIndex != 0 {
		t.Errorf("kvh8 was enslaved (%v)", err)
	}
}

// A table counts as held open only once its unreachable defaults are gone.
// When the removal of the one Vinbero added fails, the table stays closed:
// it is not in TablesHeldOpen, one error is logged, the record keeps the
// route, and the next start removes it and holds the table open.
func TestTableHeldOpenRemovalFails(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	createVrfOrSkip(t, m, "vrf-h", 630, false)
	wantUnreachable(t, 630, 1)

	routeDel = func(r *netlink.Route) error {
		if r.Dst.IP.To4() == nil {
			return unix.EPERM
		}
		return netlink.RouteDel(r)
	}
	t.Cleanup(func() { routeDel = netlink.RouteDel })
	core, logs := observer.New(zap.WarnLevel)
	m2, err := NewResourceManager(m.statePath, zap.New(core))
	if err != nil {
		t.Fatal(err)
	}
	m2.SetTableCloseGuard(circuitGuard(630))
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if n := unreachableCount(t, 630); n[netlink.FAMILY_V4] != 0 || n[netlink.FAMILY_V6] != 1 {
		t.Fatalf("table 630: %v, want only the IPv6 default left", n)
	}
	if c, held := m2.TablesHeldOpen()[630]; held {
		t.Errorf("table 630 reported open (%s) with its IPv6 unreachable default still there", c)
	}
	if errs := logs.FilterMessageSnippet("cannot leave a VRF table open").All(); len(errs) != 1 || errs[0].Level != zap.ErrorLevel {
		t.Errorf("logs = %v, want one error", logs.All())
	}
	if got, _ := m2.GetVrfByName("vrf-h"); len(got.UnreachableDefaultAdded) != 1 || got.UnreachableDefaultAdded[0] != familyIPv6 {
		t.Errorf("vrf-h records %v, want [ipv6] kept", got.UnreachableDefaultAdded)
	}

	routeDel = netlink.RouteDel
	m3, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m3.SetTableCloseGuard(circuitGuard(630))
	if err := m3.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantUnreachable(t, 630, 0)
	if _, held := m3.TablesHeldOpen()[630]; !held {
		t.Error("table 630 not held open once the route is removed")
	}
}

// A dump the kernel interrupts (a route changed while it ran) is tried
// again, so one does not leave an open table counted as closed.
// Unprivileged.
func TestUnreachableDefaultLeftRetriesInterruptedDump(t *testing.T) {
	calls := 0
	orig := listTableRoutes
	t.Cleanup(func() { listTableRoutes = orig })
	listTableRoutes = func(uint32, int) ([]netlink.Route, error) {
		calls++
		if calls <= 2 {
			return nil, netlink.ErrDumpInterrupted
		}
		return nil, nil
	}
	if err := unreachableDefaultLeft(600); err != nil {
		t.Errorf("unreachableDefaultLeft after two interrupted dumps = %v, want nil", err)
	}
	listTableRoutes = func(uint32, int) ([]netlink.Route, error) { return nil, netlink.ErrDumpInterrupted }
	if err := unreachableDefaultLeft(600); !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Errorf("unreachableDefaultLeft with every dump interrupted = %v, want the error", err)
	}
}

// A create whose record cannot be saved returns the device's ifindex with
// the error: the device and its routes are there.
func TestCreateVrfUnsavedReturnsIfindex(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m.statePath = filepath.Join(blocker, "state.json")
	ifindex, err := m.CreateVrf("vrf-u", 640, nil, nil, false)
	if err == nil {
		t.Skip("the state was saved; cannot make the persist fail here")
	}
	if ifindex == 0 {
		t.Errorf("CreateVrf with the persist failing = 0, %v; want the device's ifindex", err)
	}
	wantUnreachable(t, 640, 1)
}

// openHeldTablesLocked removes, per table the boot wants open, every family
// each record on the table added, and keeps in the record the families whose
// removal failed. A table already held open is not touched again. The error
// for a table that cannot be opened is logged on the first failure only;
// the warning is logged when the table ends open. Unprivileged.
func TestOpenHeldTablesLocked(t *testing.T) {
	type del struct {
		table  uint32
		family string
	}
	var dels []del
	failV6On600 := true
	origDel, origList := routeDel, listTableRoutes
	t.Cleanup(func() { routeDel, listTableRoutes = origDel, origList })
	routeDel = func(r *netlink.Route) error {
		family := familyIPv4
		if r.Dst.IP.To4() == nil {
			family = familyIPv6
		}
		dels = append(dels, del{uint32(r.Table), family})
		if failV6On600 && r.Table == 600 && family == familyIPv6 {
			return unix.EPERM
		}
		return nil
	}
	ipv6UnreachableEverywhere(t)
	left := map[uint32]bool{}
	listTableRoutes = func(table uint32, family int) ([]netlink.Route, error) {
		if left[table] && family == netlink.FAMILY_V4 {
			return []netlink.Route{*unreachableDefault(table, familyIPv4)}, nil
		}
		return nil, nil
	}

	core, logs := observer.New(zap.WarnLevel)
	m, err := NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.New(core))
	if err != nil {
		t.Fatal(err)
	}
	m.state.VRFs = []ManagedVrf{
		{Name: "vrf-a", TableID: 600, UnreachableDefaultAdded: []string{familyIPv4, familyIPv6}},
		{Name: "vrf-b", TableID: 700, UnreachableDefaultAdded: []string{familyIPv4}},
		{Name: "vrf-c", TableID: 600},
		{Name: "vrf-d", TableID: 600, UnreachableDefaultAdded: []string{familyIPv6, familyIPv4}},
	}
	m.wantOpen = map[uint32]L2CircuitOnTable{
		600: {Port: "eth6", VRF: "vrf-a"},
		700: {Port: "eth7", VLAN: 7, VRF: "vrf-b"},
	}
	count := func(snippet string) int { return len(logs.FilterMessageSnippet(snippet).All()) }
	dels600 := func() []del {
		var out []del
		for _, d := range dels {
			if d.table == 600 {
				out = append(out, d)
			}
		}
		return out
	}
	wantDels := func(step string, got, want []del) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: route deletes %v, want %v", step, got, want)
		}
	}

	// 600 fails on IPv6 (both records keep it); 700 is opened.
	m.openHeldTablesLocked()
	wantDels("first call", dels600(), []del{{600, familyIPv4}, {600, familyIPv6}, {600, familyIPv6}, {600, familyIPv4}})
	if got := m.state.VRFs[0].UnreachableDefaultAdded; !slices.Equal(got, []string{familyIPv6}) {
		t.Errorf("vrf-a records %v, want [ipv6]", got)
	}
	if got := m.state.VRFs[3].UnreachableDefaultAdded; !slices.Equal(got, []string{familyIPv6}) {
		t.Errorf("vrf-d records %v, want [ipv6]", got)
	}
	if got := m.state.VRFs[1].UnreachableDefaultAdded; got != nil {
		t.Errorf("vrf-b records %v, want nil", got)
	}
	errs := logs.FilterMessageSnippet("cannot leave a VRF table open").All()
	if len(errs) != 1 || errs[0].Level != zap.ErrorLevel || errs[0].ContextMap()["table_id"] != uint32(600) ||
		!strings.Contains(errs[0].ContextMap()["error"].(string), "operation not permitted") {
		t.Fatalf("first call: errors %v, want one for table 600 with the removal error", errs)
	}
	warns := logs.FilterMessageSnippet("VRF table left open").All()
	if len(warns) != 1 || warns[0].ContextMap()["table_id"] != uint32(700) || warns[0].ContextMap()["vlan"] != uint16(7) ||
		warns[0].ContextMap()["circuit"] != "L2 headend circuit {eth7, vlan 7} on a port of VRF vrf-b" {
		t.Fatalf("first call: warnings %v, want one for table 700", warns)
	}
	if held := m.TablesHeldOpen(); len(held) != 1 || held[700] == "" {
		t.Errorf("first call: held %v, want only 700", held)
	}

	// Fails again: no second error; 700, held, is not touched.
	dels = nil
	m.openHeldTablesLocked()
	wantDels("second call", dels, []del{{600, familyIPv6}, {600, familyIPv6}})
	if count("cannot leave a VRF table open") != 1 || count("VRF table left open") != 1 {
		t.Errorf("second call logged again: %v", logs.All())
	}

	// The removals succeed but another unreachable default is in the
	// table: still closed, and still no second error.
	failV6On600 = false
	left[600] = true
	dels = nil
	m.openHeldTablesLocked()
	wantDels("third call", dels, []del{{600, familyIPv6}, {600, familyIPv6}})
	if m.state.VRFs[0].UnreachableDefaultAdded != nil || m.state.VRFs[3].UnreachableDefaultAdded != nil {
		t.Errorf("third call: records keep %v / %v, want none", m.state.VRFs[0].UnreachableDefaultAdded, m.state.VRFs[3].UnreachableDefaultAdded)
	}
	if _, held := m.TablesHeldOpen()[600]; held || count("cannot leave a VRF table open") != 1 {
		t.Errorf("third call: table 600 held or logged again: %v", logs.All())
	}

	// Nothing left: 600 is held open with one warning; a further call
	// does nothing.
	left[600] = false
	dels = nil
	m.openHeldTablesLocked()
	m.openHeldTablesLocked()
	wantDels("fourth call", dels, nil)
	if c := m.TablesHeldOpen()[600]; c != "L2 headend circuit {eth6, vlan 0} on a port of VRF vrf-a" {
		t.Errorf("fourth call: held[600] = %q", c)
	}
	if count("VRF table left open") != 2 || count("cannot leave a VRF table open") != 1 {
		t.Errorf("fourth call: logs %v", logs.All())
	}
}

// The check that a table is open reads past a route on the host that the
// netlink library cannot decode (a seg6 encapsulation with an HMAC TLV), and
// a table the kernel does not have is open.
func TestUnreachableDefaultLeftReadsPastAnHMACRoute(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2 for the HMAC key")
	}
	withTestNetns(t)
	// Run on this locked thread, so in the test's namespace.
	ip := func(stdin, args string) {
		t.Helper()
		cmd := exec.Command("ip", strings.Fields(args)...)
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("", "link add d0 type dummy")
	ip("", "link set d0 up")
	ip("secret\n", "sr hmac set 7 sha256")
	ip("", "-6 route add fc00:5::/64 encap seg6 mode encap segs fc00::1 hmac 7 via fe80::6 dev d0 table 610")
	ip("", "-6 route add fc00:5::/64 encap seg6 mode encap segs fc00::1 hmac 7 via fe80::6 dev d0")
	if _, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: 610}, netlink.RT_FILTER_TABLE); err == nil {
		t.Skip("the netlink library decodes a seg6 HMAC route now")
	}
	addOperatorUnreachable(t, 610)
	if err := unreachableDefaultLeft(610); err == nil || !strings.Contains(err.Error(), "still has an unreachable default") {
		t.Errorf("unreachableDefaultLeft with the routes there = %v, want them found", err)
	}
	for _, f := range []string{familyIPv4, familyIPv6} {
		if err := netlink.RouteDel(unreachableDefault(610, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := unreachableDefaultLeft(610); err != nil {
		t.Errorf("unreachableDefaultLeft with the routes gone = %v, want nil", err)
	}
	if err := unreachableDefaultLeft(611); err != nil {
		t.Errorf("unreachableDefaultLeft of a table the kernel does not have = %v, want nil", err)
	}
}
