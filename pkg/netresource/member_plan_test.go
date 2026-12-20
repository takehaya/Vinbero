package netresource

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A create or adopt that fails gives every port back to the master it had,
// whatever made it fail: a member that does not exist, or one the kernel
// refuses (lo, which no bridge or VRF takes) after others were moved. A
// device the call made is gone.
func TestFailedCreateGivesMembersBack(t *testing.T) {
	create := map[string]func(m *ResourceManager, name string, members []string) error{
		"vrf": func(m *ResourceManager, name string, members []string) error {
			_, err := m.CreateVrf(name, 300, members, nil, false)
			return err
		},
		"bridge": func(m *ResourceManager, name string, members []string) error {
			_, err := m.CreateBridge(name, 300, members, "evi-new")
			return err
		},
	}
	device := map[string]func(name string) netlink.Link{
		"vrf": func(name string) netlink.Link {
			return &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: name}, Table: 300}
		},
		"bridge": func(name string) netlink.Link {
			return &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}
		},
	}
	for kind, do := range create {
		for _, bad := range []string{"nosuchif0", "lo"} {
			for _, adopt := range []bool{false, true} {
				name := kind + " create with " + bad
				if adopt {
					name = kind + " adopt with " + bad
				}
				t.Run(name, func(t *testing.T) {
					withTestNetns(t)
					m := newTestManager(t)
					addDummy(t, "mv-a0")
					addDummy(t, "mv-free0")
					old, err := m.CreateBridge("br-old", 100, []string{"mv-a0"}, "evi-old")
					if err != nil {
						t.Fatalf("CreateBridge: %v", err)
					}
					if adopt {
						if err := netlink.LinkAdd(device[kind]("dev-new")); errors.Is(err, unix.EOPNOTSUPP) {
							t.Skipf("kernel lacks the vrf module: %v", err)
						} else if err != nil {
							t.Fatal(err)
						}
					}

					if err := do(m, "dev-new", []string{"mv-a0", "mv-free0", bad}); err == nil {
						t.Fatal("want an error")
					} else if errors.Is(err, unix.EOPNOTSUPP) && bad != "lo" {
						t.Skipf("kernel lacks the vrf module: %v", err)
					}
					if got := masterOf(t, "mv-a0"); got != int(old) {
						t.Errorf("mv-a0 has master %d after the failure, want br-old (%d)", got, old)
					}
					if got := masterOf(t, "mv-free0"); got != 0 {
						t.Errorf("mv-free0 has master %d after the failure, want none", got)
					}
					if _, err := netlink.LinkByName("dev-new"); (err == nil) != adopt {
						t.Errorf("dev-new after the failure: lookup error %v, adopt %v", err, adopt)
					}
					if len(m.ListVrfs()) != 0 || len(m.ListBridges()) != 1 {
						t.Errorf("the failed call left a record: vrfs %+v bridges %+v", m.ListVrfs(), m.ListBridges())
					}
				})
			}
		}
	}
}

// The port the kernel refuses is given back too: it has already lost its
// master by then. A bridge cannot be the port of another bridge.
func TestFailedCreateGivesRefusedPortBack(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-port"}}); err != nil {
		t.Fatal(err)
	}
	vrf, err := m.CreateVrf("vrf-old", 100, []string{"br-port"}, nil, false)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks the vrf module: %v", err)
	}
	if err != nil {
		t.Fatalf("CreateVrf: %v", err)
	}
	if _, err := m.CreateBridge("br-new", 100, []string{"br-port"}, "evi-new"); err == nil {
		t.Fatal("a bridge as a bridge port: want an error")
	}
	if got := masterOf(t, "br-port"); got != int(vrf) {
		t.Errorf("br-port has master %d after the failure, want vrf-old (%d)", got, vrf)
	}
}
