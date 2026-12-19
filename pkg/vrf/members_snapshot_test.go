package vrf

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
)

// asNetlink turns the fixture's links back into what the kernel reports.
func asNetlink(links Links) map[uint32]netlink.Link {
	out := map[uint32]netlink.Link{}
	for i, l := range links {
		a := netlink.LinkAttrs{Index: int(i), Name: l.Name, MasterIndex: int(l.Master)}
		if l.XDP {
			a.Xdp = &netlink.LinkXdp{Attached: true}
		}
		switch {
		case l.VLANOf != 0:
			a.ParentIndex = int(l.VLANOf)
			out[i] = &netlink.Vlan{LinkAttrs: a, VlanId: int(l.VLANID)}
		case l.IsVrf:
			out[i] = &netlink.Vrf{LinkAttrs: a, Table: l.VrfTable}
		default:
			out[i] = &netlink.Dummy{LinkAttrs: a}
		}
	}
	return out
}

type fakeKernel struct {
	links   map[uint32]netlink.Link
	filters bool // the link dump honours IFLA_MASTER
	byIndex []int
}

func (k *fakeKernel) ports(master uint32) ([]netlink.Link, error) {
	var out []netlink.Link
	for _, l := range k.links {
		if !k.filters || uint32(l.Attrs().MasterIndex) == master {
			out = append(out, l)
		}
	}
	return out, nil
}

func (k *fakeKernel) get(i int) (netlink.Link, error) {
	k.byIndex = append(k.byIndex, i)
	if l, ok := k.links[uint32(i)]; ok {
		return l, nil
	}
	return nil, netlink.LinkNotFoundError{}
}

func uncovered(m *Manager, links Links, name string) []MemberWithoutAC {
	return m.MembersWithoutAC(links, name)
}

// Reading one VRF's ports and their VLAN parents gives the member check the
// same answer as reading every link, whether or not the kernel filters the
// dump, and when a VLAN's parent is gone. Only a parent that is not itself
// a port is read by its ifindex.
func TestSnapshotMembersMatchesFullSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		filters    bool
		dropParent bool
	}{
		{"kernel filters by master", true, false},
		{"kernel ignores the filter", false, false},
		{"VLAN parent gone", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, full := membersFixture(t)
			if tc.dropParent {
				delete(full, 1) // eth1, parent of eth1.100 and eth1.200
			}
			k := &fakeKernel{links: asNetlink(full), filters: tc.filters}
			device := Links{10: full[10]} // as SnapshotLink("vrf-a") reads it
			ifindex, closed := m.ClosedDevice("vrf-a", device)
			if !closed || ifindex != 10 {
				t.Fatalf("ClosedDevice(vrf-a) = %d, %v; want 10, true", ifindex, closed)
			}
			got, err := snapshotMembers(ifindex, k.ports, k.get)
			if err != nil {
				t.Fatal(err)
			}
			want := uncovered(m, full, "vrf-a")
			if len(want) == 0 {
				t.Fatal("the fixture reports no member: nothing is compared")
			}
			// The check sees the ports with the device, as the server adds it.
			withDevice := maps.Clone(got)
			maps.Copy(withDevice, device)
			if have := uncovered(m, withDevice, "vrf-a"); !slices.Equal(have, want) {
				t.Errorf("members without AC = %v, want %v as from every link", have, want)
			}
			if !slices.Equal(k.byIndex, []int{1}) {
				t.Errorf("read by ifindex %v, want only eth1 (1)", k.byIndex)
			}
			for i, l := range got {
				if l.Master != 10 && i != 1 {
					t.Errorf("snapshot holds %s, neither a port of vrf-a nor a VLAN parent", l.Name)
				}
			}
		})
	}
}

// A VRF that opted out of the unreachable default, or that has no device,
// has no closed device: the check reads nothing for it.
func TestClosedDeviceOnlyForClosedVRFs(t *testing.T) {
	m, full := membersFixture(t)
	for _, name := range []string{"vrf-open", "vrf-none"} {
		if i, ok := m.ClosedDevice(name, full); ok {
			t.Errorf("ClosedDevice(%s) = %d, want none", name, i)
		}
		if m.ClosedTableOf(name) {
			t.Errorf("ClosedTableOf(%s) = true, want false", name)
		}
	}
	if !m.ClosedTableOf("vrf-a") {
		t.Error("ClosedTableOf(vrf-a) = false, want true")
	}
	m.SetTablesClosed(false)
	if m.ClosedTableOf("vrf-a") {
		t.Error("ClosedTableOf(vrf-a) with the tables open = true, want false")
	}
	if i, ok := m.ClosedDevice("vrf-a", full); ok {
		t.Errorf("ClosedDevice(vrf-a) with the tables open = %d, want none", i)
	}
}

// A failed read of a VLAN parent is an error, not a parent left out.
func TestSnapshotMembersParentReadError(t *testing.T) {
	_, full := membersFixture(t)
	k := &fakeKernel{links: asNetlink(full), filters: true}
	boom := errors.New("boom")
	_, err := snapshotMembers(10, k.ports, func(int) (netlink.Link, error) { return nil, boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the read error", err)
	}
}
