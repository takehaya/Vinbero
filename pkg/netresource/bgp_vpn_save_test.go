package netresource

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"testing"
)

func TestBgpVpnChangeMatchesFullSave(t *testing.T) {
	m, full := newCommitManager(t), newCommitManager(t)
	read := func(m *ResourceManager) []byte {
		data, err := os.ReadFile(m.StatePath())
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	row := func(rd, prefix string) ManagedBgpVpnRoute {
		return ManagedBgpVpnRoute{Family: "vpnv4", RD: rd, Prefix: prefix, RouteTargets: []string{rd}}
	}
	a := row("65000:1", "10.0.0.0/24")
	b := row("65000:1", "10.0.1.0/24")
	c := row("65000:2", "10.0.0.0/24")
	d := row("65000:1", "2001:db8::/64")
	d.Family = "vpnv6"
	updated := b
	updated.SRv6SID = "fd00::2"
	updated.RouteTargets = []string{"65000:3", "65000:4"}
	other := []ManagedBgpUnicastRoute{{Prefix: "192.0.2.0/24"}}
	base, err := m.SaveBgpRouteSnapshot(&ManagedBgpRoutes{VPN: []ManagedBgpVpnRoute{d, c, a}, Unicast: other})
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("save refused")
	fail := false
	writeHook(t, func([]byte) error {
		if fail {
			return refused
		}
		return nil
	})
	for _, tc := range []struct {
		row    ManagedBgpVpnRoute
		remove bool
		want   []ManagedBgpVpnRoute
	}{
		{b, false, []ManagedBgpVpnRoute{c, b, d, a}},
		{updated, false, []ManagedBgpVpnRoute{a, c, updated, d}},
		{updated, true, []ManagedBgpVpnRoute{c, a, d}},
		{b, false, []ManagedBgpVpnRoute{b, c, a, d}}, // insert with spare capacity
		{d, true, []ManagedBgpVpnRoute{b, a, c}},
		{a, true, []ManagedBgpVpnRoute{c, b}},
		{b, true, []ManagedBgpVpnRoute{c}},
		{c, true, nil},
	} {
		before, disk := m.RuntimeBgpRoutes(), read(m)
		fail = true
		if _, applied, err := m.SaveBgpVpnChange(base, tc.row, tc.remove); !applied || !errors.Is(err, refused) {
			t.Fatalf("failed save of %v, applied %v, err %v", tc.row, applied, err)
		}
		if !reflect.DeepEqual(before, m.RuntimeBgpRoutes()) || !bytes.Equal(disk, read(m)) {
			t.Fatalf("failed save changed memory or file for %v", tc.row)
		}
		fail = false
		next, applied, err := m.SaveBgpVpnChange(base, tc.row, tc.remove)
		if err != nil || !applied {
			t.Fatalf("retry of %v, applied %v, err %v", tc.row, applied, err)
		}
		if err := full.SaveRuntimeBgpRoutes(&ManagedBgpRoutes{VPN: tc.want, Unicast: other}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(read(full), read(m)) || !reflect.DeepEqual(full.RuntimeBgpRoutes(), m.RuntimeBgpRoutes()) {
			t.Fatalf("incremental save differs for %v: %s", tc.row, read(m))
		}
		if _, applied, err := m.SaveBgpVpnChange(base, a, false); applied || err != nil {
			t.Fatalf("accepted stale snapshot, applied %v, err %v", applied, err)
		}
		base = next
	}
}

func TestBgpVpnChangeOwnsTargetsAndClearsLastRoute(t *testing.T) {
	m := newCommitManager(t)
	r := ManagedBgpVpnRoute{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24"}
	base, err := m.SaveBgpRouteSnapshot(&ManagedBgpRoutes{VPN: []ManagedBgpVpnRoute{r}})
	if err != nil {
		t.Fatal(err)
	}
	r.RouteTargets = []string{"65000:2"}
	base, ok, err := m.SaveBgpVpnChange(base, r, false)
	if err != nil || !ok {
		t.Fatalf("update: %v, %v", ok, err)
	}
	r.RouteTargets[0] = "65000:3"
	if got := m.RuntimeBgpRoutes().VPN[0].RouteTargets[0]; got != "65000:2" {
		t.Fatalf("stored target aliases caller: %s", got)
	}
	if _, ok, err := m.SaveBgpVpnChange(base, r, true); err != nil || !ok || m.RuntimeBgpRoutes() != nil {
		t.Fatalf("remove last: %v, %v", ok, err)
	}
	state, err := loadState(m.StatePath())
	if err != nil || state.RuntimeBgpRoutes != nil {
		t.Fatalf("file after last removal: %+v, %v", state, err)
	}
}

// Rename can expose the new bytes before syncing the directory fails.
// Returning a save error makes the route server undo the advertisement,
// so the file has to contain the old advertisement too.
func TestBgpVpnChangeDirectorySyncFailure(t *testing.T) {
	m := newCommitManager(t)
	r := ManagedBgpVpnRoute{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24", SRv6SID: "fd00::1"}
	base, err := m.SaveBgpRouteSnapshot(&ManagedBgpRoutes{VPN: []ManagedBgpVpnRoute{r}})
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(m.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	first := true
	writeHook(t, func(data []byte) error {
		if !first {
			return nil
		}
		first = false
		if err := writeFileAtomic(m.StatePath(), data); err != nil {
			return err
		}
		return errStateRenamed
	})
	r.SRv6SID = "fd00::2"
	if _, ok, err := m.SaveBgpVpnChange(base, r, false); !ok || !errors.Is(err, errStateRenamed) {
		t.Fatalf("directory sync failure: %v, %v", ok, err)
	}
	after, err := os.ReadFile(m.StatePath())
	if err != nil || !bytes.Equal(before, after) || m.RuntimeBgpRoutes().VPN[0].SRv6SID != "fd00::1" {
		t.Fatalf("memory and file must both roll back: %s, %v", after, err)
	}
}

// After a failed withdrawal BGP still advertises the route. The previous
// save removed it, so restoring that save on error would lose the route.
func TestBgpVpnChangeReinsertFailure(t *testing.T) {
	for _, failure := range []error{errors.New("write refused"), errStateRenamed} {
		t.Run(failure.Error(), func(t *testing.T) {
			m := newCommitManager(t)
			r := ManagedBgpVpnRoute{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24"}
			live := &ManagedBgpRoutes{VPN: []ManagedBgpVpnRoute{r}}
			rev, err := m.SaveBgpRouteSnapshot(live)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok, err := m.SaveBgpVpnChange(rev, r, true); err != nil || !ok {
				t.Fatalf("save deletion: %v, %v", ok, err)
			}
			first := true
			writeHook(t, func(data []byte) error {
				if !first {
					return nil
				}
				first = false
				if errors.Is(failure, errStateRenamed) {
					if err := writeFileAtomic(m.StatePath(), data); err != nil {
						return err
					}
				}
				return failure
			})
			if err := m.SaveReinsertedBgpRoutes(live); !errors.Is(err, failure) {
				t.Fatalf("reinsert error: %v", err)
			}
			disk, err := loadState(m.StatePath())
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(disk.RuntimeBgpRoutes, live) || !reflect.DeepEqual(m.RuntimeBgpRoutes(), live) {
				t.Fatalf("live route lost: memory %+v, file %+v", m.RuntimeBgpRoutes(), disk.RuntimeBgpRoutes)
			}
		})
	}
}
