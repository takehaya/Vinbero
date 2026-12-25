package vinbero

import (
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// vrfStateIn keeps a vrf.Manager's state in the resource manager's state
// file, as vinberod does.
type vrfStateIn struct{ res *netresource.ResourceManager }

func (s vrfStateIn) StageVRFState(st vrf.State) func() error {
	objs := netresource.ManagedVrfObjects{NextVrfID: st.NextID}
	for _, p := range st.VRFs {
		e := netresource.ManagedVrfObject{Name: p.Name, VrfID: p.ID}
		for _, ac := range p.RuntimeACs {
			e.RuntimeACs = append(e.RuntimeACs, netresource.ManagedAC{Interface: ac.Interface, VLAN: ac.VLAN})
		}
		objs.Entries = append(objs.Entries, e)
	}
	return s.res.SaveVrfObjectsLater(objs)
}

func (s vrfStateIn) Synced() func() error { return s.res.Synced() }

// savedACs reads the runtime ACs per VRF from the state file at path.
func savedACs(t *testing.T, path string) (map[string][]string, []netresource.ManagedDevice) {
	t.Helper()
	rm, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	if objs := rm.VrfObjects(); objs != nil {
		for _, e := range objs.Entries {
			for _, ac := range e.RuntimeACs {
				got[e.Name] = append(got[e.Name], ac.Interface)
			}
		}
	}
	return got, rm.ListDevices()
}

// A followed rename of an attached interface renames the runtime ACs that
// name it, in the state file too, so the next start attaches the port and
// finds it in its VRF. The ACs are recorded before the device's new name:
// a write that holds the device under its new name holds the ACs so too.
// The sweep, the link update and a device of internal.devices all do it.
func TestFollowedRenameRenamesTheRuntimeACs(t *testing.T) {
	for _, path := range []string{"sweep", "link update", "config device"} {
		t.Run(path, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			ops := newFakeLinkOps("veth1")
			var config []string
			if path == "config device" {
				config = []string{"veth1"}
			}
			v := newTestVinbero(t, ops, statePath, config...)
			if path == "config device" {
				if err := v.AttachConfigDevices(); err != nil {
					t.Fatal(err)
				}
			} else if _, err := v.AttachDevice("veth1", ""); err != nil {
				t.Fatal(err)
			}
			m := vrf.NewManager()
			m.SetStore(vrfStateIn{v.resMgr})
			if _, err := m.AddAC("tenant", vrf.AC{Interface: "veth1"}); err != nil {
				t.Fatal(err)
			}
			m.MarkRuntimeAC("tenant", vrf.AC{Interface: "veth1"}, false)
			if err := m.Save(); err != nil {
				t.Fatal(err)
			}
			var asked []map[string]vrf.InterfaceRename
			var devicesThen []netresource.ManagedDevice
			v.SetACRenamer(func(renames map[string]vrf.InterfaceRename) func() error {
				asked = append(asked, maps.Clone(renames))
				devicesThen = v.resMgr.ListDevices()
				return m.RenameRuntimeACsLater(renames)
			})

			renameIface(ops, "veth1", "cust1")
			if path == "link update" {
				h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{
					10: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "cust1", Index: 10}},
				}}
				v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_NEWLINK, "cust1", 10))
			} else {
				present, _ := ops.links()
				v.pruneDevices(present, ops)
			}

			if len(asked) != 1 || !maps.Equal(asked[0], map[string]vrf.InterfaceRename{"veth1": {Name: "cust1", Ifindex: 10}}) {
				t.Fatalf("AC renames asked = %v, want veth1 to cust1 once", asked)
			}
			wantThen, wantDevices := []netresource.ManagedDevice{{Name: "veth1", Mode: "driver"}}, []netresource.ManagedDevice{{Name: "cust1", Mode: "driver"}}
			if path == "config device" {
				wantThen, wantDevices = nil, nil
			}
			if !slices.Equal(devicesThen, wantThen) {
				t.Errorf("device records when the ACs were renamed = %v, want %v (the ACs first)", devicesThen, wantThen)
			}
			acs, devices := savedACs(t, statePath)
			if !slices.Equal(acs["tenant"], []string{"cust1"}) || !slices.Equal(devices, wantDevices) {
				t.Errorf("state file: ACs %v, devices %v; want tenant's AC and the device record as cust1", acs, devices)
			}
		})
	}
}
