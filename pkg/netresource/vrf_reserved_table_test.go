package netresource

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

var reservedTables = []uint32{unix.RT_TABLE_DEFAULT, unix.RT_TABLE_MAIN, unix.RT_TABLE_LOCAL}

// wantHostReaches checks that the host's own lookups still get to the routes
// of the main table (mainRoutes).
func wantHostReaches(t *testing.T) {
	t.Helper()
	for _, dst := range []string{"198.51.100.1", "2001:db8:100::1"} {
		if _, err := netlink.RouteGet(net.ParseIP(dst)); err != nil {
			t.Errorf("the host's lookup of %s: %v, want the main table's route", dst, err)
		}
	}
}

func wantNoLink(t *testing.T, name string) {
	t.Helper()
	if _, err := netlink.LinkByName(name); !errors.As(err, &netlink.LinkNotFoundError{}) {
		t.Errorf("LinkByName(%s) = %v, want no such device", name, err)
	}
}

// A VRF on a table the kernel reserves is refused, with and without the
// unreachable default, for a new device and for one that is already there.
// Nothing is created, added or recorded, and the host keeps its routes.
func TestCreateVrfRefusesReservedTables(t *testing.T) {
	for _, table := range reservedTables {
		for _, noUnreachable := range []bool{false, true} {
			t.Run(strconv.Itoa(int(table))+"/opt-out="+strconv.FormatBool(noUnreachable), func(t *testing.T) {
				withTestNetns(t)
				mainRoutes(t)
				m := newTestManager(t)
				refused := func(name string) {
					t.Helper()
					ifindex, err := m.CreateVrf(name, table, nil, nil, noUnreachable)
					if err == nil || !strings.Contains(err.Error(), "reserved by the kernel") || ifindex != 0 {
						t.Errorf("CreateVrf %s on table %d = %d, %v, want it refused as reserved", name, table, ifindex, err)
					}
				}

				refused("vrf-new")
				wantNoLink(t, "vrf-new")

				if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-op"}, Table: table}); err != nil {
					if errors.Is(err, unix.EOPNOTSUPP) {
						t.Skipf("kernel lacks the vrf module: %v", err)
					}
					t.Fatal(err)
				}
				refused("vrf-op")

				wantUnreachable(t, table, 0)
				wantHostReaches(t)
				if got := m.ListVrfs(); len(got) != 0 {
					t.Errorf("records = %+v, want none", got)
				}
			})
		}
	}
}

// A state file that already records a VRF on a reserved table fails the
// boot, naming the VRF and the table, before any device or route is added,
// also for the valid records next to it. The routes an earlier run added to
// the table are removed, so the host gets its own routes back.
func TestReconcileRefusesReservedTables(t *testing.T) {
	for _, table := range reservedTables {
		for _, leftover := range []bool{false, true} {
			t.Run(strconv.Itoa(int(table))+"/leftover="+strconv.FormatBool(leftover), func(t *testing.T) {
				withTestNetns(t)
				mainRoutes(t)
				addDummy(t, "port0")
				id := strconv.Itoa(int(table))
				added := ""
				if leftover {
					added = `,"no_unreachable_default":false,"unreachable_default_added":["ipv4","ipv6"]`
					for _, family := range []string{familyIPv4, familyIPv6} {
						if err := netlink.RouteAdd(unreachableDefault(table, family)); err != nil {
							t.Fatalf("add the %s route of the earlier run: %v", family, err)
						}
					}
					wantUnreachable(t, table, 1)
				}
				path := filepath.Join(t.TempDir(), "state.json")
				state := `{"bridges":[{"name":"br-ok","bd_id":10,"members":[],"ifindex":0}],"vrfs":[` +
					`{"name":"vrf-shares","table_id":` + id + `,"members":[],"enable_l3mdev_rule":false,"ifindex":0,"no_unreachable_default":true},` +
					`{"name":"vrf-ok","table_id":100,"members":[],"enable_l3mdev_rule":false,"ifindex":0},` +
					`{"name":"vrf-res","table_id":` + id + `,"members":["port0"],"enable_l3mdev_rule":false,"ifindex":0` + added + `}]}`
				if err := os.WriteFile(path, []byte(state), 0o644); err != nil {
					t.Fatal(err)
				}
				m, err := NewResourceManager(path, zap.NewNop())
				if err != nil {
					t.Fatal(err)
				}

				err = m.Reconcile()
				if err == nil || !strings.Contains(err.Error(), "vrf vrf-res") || !strings.Contains(err.Error(), "table "+id+" is reserved") {
					t.Errorf("Reconcile = %v, want it to refuse vrf-res on table %s", err, id)
				}
				for _, name := range []string{"br-ok", "vrf-ok", "vrf-shares", "vrf-res"} {
					wantNoLink(t, name)
				}
				wantUnreachable(t, 100, 0)
				wantUnreachable(t, table, 0)
				wantHostReaches(t)

				// The removed routes are no longer recorded as Vinbero's.
				m2, err := NewResourceManager(path, zap.NewNop())
				if err != nil {
					t.Fatal(err)
				}
				if got, ok := m2.GetVrfByName("vrf-res"); !ok || len(got.UnreachableDefaultAdded) != 0 {
					t.Errorf("saved record = %+v (found %t), want it without added routes", got, ok)
				}

				// The repair: with another table_id in the state file the
				// next start creates the VRFs there.
				saved, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				repaired := regexp.MustCompile(`("table_id": *)`+id+`\b`).ReplaceAll(saved, []byte("${1}200"))
				if err := os.WriteFile(path, repaired, 0o644); err != nil {
					t.Fatal(err)
				}
				m3, err := NewResourceManager(path, zap.NewNop())
				if err != nil {
					t.Fatal(err)
				}
				if err := m3.Reconcile(); err != nil {
					if errors.Is(err, unix.EOPNOTSUPP) {
						t.Skipf("kernel lacks the vrf module: %v", err)
					}
					t.Fatalf("Reconcile after the repair: %v", err)
				}
				if got, ok := m3.GetVrfByName("vrf-res"); !ok || got.TableID != 200 || got.Ifindex == 0 {
					t.Errorf("repaired record = %+v (found %t), want a device on table 200", got, ok)
				}
				if got, _ := m3.GetVrfByName("vrf-res"); masterOf(t, "port0") != int(got.Ifindex) {
					t.Errorf("port0 is not in the recreated vrf-res")
				}
				wantUnreachable(t, 200, 1)
				wantUnreachable(t, table, 0)
				wantHostReaches(t)
			})
		}
	}
}

// The error names every refused record, and a route whose removal failed,
// which stays recorded so the next start tries again.
func TestReconcileReservedTableRemovalFails(t *testing.T) {
	withTestNetns(t) // without the refusal Reconcile would close tables 253 and 255
	old := routeDel
	t.Cleanup(func() { routeDel = old })
	routeDel = func(r *netlink.Route) error {
		if r.Table == unix.RT_TABLE_LOCAL {
			return unix.EPERM
		}
		return nil
	}
	ipv6UnreachableEverywhere(t)
	path := filepath.Join(t.TempDir(), "state.json")
	state := `{"bridges":[],"vrfs":[` +
		`{"name":"vrf-d","table_id":253,"members":[],"enable_l3mdev_rule":false,"ifindex":0,"unreachable_default_added":["ipv4","ipv6"]},` +
		`{"name":"vrf-l","table_id":255,"members":[],"enable_l3mdev_rule":false,"ifindex":0,"unreachable_default_added":["ipv4","ipv6"]}]}`
	if err := os.WriteFile(path, []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	err = m.Reconcile()
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("Reconcile = %v, want the failed removal", err)
	}
	for _, want := range []string{"vrf vrf-d", "vrf vrf-l", "remove unreachable default 0.0.0.0/0 from table 255", "remove unreachable default ::/0 from table 255"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Reconcile = %v, want it to contain %q", err, want)
		}
	}
	m2, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m2.GetVrfByName("vrf-d"); len(got.UnreachableDefaultAdded) != 0 {
		t.Errorf("vrf-d still records %v", got.UnreachableDefaultAdded)
	}
	if got, _ := m2.GetVrfByName("vrf-l"); len(got.UnreachableDefaultAdded) != 2 {
		t.Errorf("vrf-l records %v, want both routes, which are still there", got.UnreachableDefaultAdded)
	}
}
