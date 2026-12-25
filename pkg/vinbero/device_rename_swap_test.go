package vinbero

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Two attached interfaces swap names and one follow sees the result. Then
// one of them is deleted, and a detach names it as it was last called: the
// other, working one must stay attached, whichever attachment the follow
// took first, and the name of the deleted one answers for no attachment.
func TestSwapThenDeleteThenDetachKeepsTheOther(t *testing.T) {
	for _, tc := range []struct{ first, deleted int }{{10, 11}, {11, 11}, {10, 10}, {11, 10}} {
		t.Run(fmt.Sprintf("follow %d first, delete %d", tc.first, tc.deleted), func(t *testing.T) {
			ops := newFakeLinkOps("veth1", "veth2")
			v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
			if _, err := v.AttachDevice("veth1", "driver"); err != nil {
				t.Fatal(err)
			}
			if _, err := v.AttachDevice("veth2", "generic"); err != nil {
				t.Fatal(err)
			}
			ops.ifindexes["veth1"], ops.ifindexes["veth2"] = 11, 10

			v.devMu.Lock()
			f := newDeviceFollow(ops)
			if _, err := v.followLocked(v.byIfindex[tc.first], f); err != nil {
				v.devMu.Unlock()
				t.Fatal(err)
			}
			saved := v.saveFollowLocked(f)
			v.devMu.Unlock()
			saved()

			gone, kept, keptName := "veth1", 10, "veth2"
			if tc.deleted == 10 {
				gone, kept, keptName = "veth2", 11, "veth1"
			}
			delete(ops.ifindexes, gone)
			v.linkDeleted(tc.deleted)
			if idx, ok := v.AttachedIfindex(gone); ok {
				t.Errorf("AttachedIfindex(%s) = %d after its interface was deleted, want none", gone, idx)
			}
			if err := v.DetachDevice(gone); err != nil {
				t.Fatalf("DetachDevice(%s) = %v", gone, err)
			}
			if a, ok := v.byIfindex[kept]; !ok || a.Name != keptName || len(v.attached) != 1 {
				t.Fatalf("attachments = %v, want only ifindex %d as %s", v.attached, kept, keptName)
			}
			if ops.live() != 2 {
				t.Errorf("links %v, want the two of ifindex %d open", ops.open, kept)
			}
			mode := map[string]string{"veth1": "generic", "veth2": "driver"}[keptName]
			want := []netresource.ManagedDevice{{Name: keptName, Mode: mode}}
			if got := stateDevices(v); !slices.Equal(got, want) {
				t.Errorf("state devices = %v, want %v", got, want)
			}
		})
	}
}

// An attached interface is renamed and followed, and another interface
// takes its old name and is deleted before vinberod follows that: an
// attached one renamed onto it (which the follow finds gone), or one never
// attached. Its link updates name it so, and a detach under the name must
// leave the first interface attached.
func TestDetachNameAnotherInterfaceTookLeavesTheRenamedOne(t *testing.T) {
	for _, tc := range []struct {
		why     string
		ifindex int
		updates []uint16
	}{
		{"attached one renamed onto it", 11, []uint16{unix.RTM_NEWLINK}},
		{"attached one, deletion only", 11, []uint16{unix.RTM_DELLINK}},
		{"one never attached", 12, []uint16{unix.RTM_NEWLINK, unix.RTM_DELLINK}},
	} {
		t.Run(tc.why, func(t *testing.T) {
			ops := newFakeLinkOps("veth1", "veth2")
			v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
			for _, n := range []string{"veth1", "veth2"} {
				if _, err := v.AttachDevice(n, "generic"); err != nil {
					t.Fatal(err)
				}
			}
			renameIface(ops, "veth1", "eth9")
			h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{
				10: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth9", Index: 10}},
			}}
			v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_NEWLINK, "eth9", 10))
			if idx, ok := v.AttachedIfindex("veth1"); !ok || idx != 10 {
				t.Fatalf("AttachedIfindex(veth1) = %d, %t after the follow, want 10", idx, ok)
			}

			// veth2 is renamed veth1 and deleted, or another interface
			// is created as veth1 and deleted; the updates come after.
			delete(ops.ifindexes, "veth2")
			for _, typ := range tc.updates {
				v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, typ, "veth1", tc.ifindex))
			}
			v.linkDeleted(11)
			if idx, ok := v.AttachedIfindex("veth1"); ok {
				t.Errorf("AttachedIfindex(veth1) = %d, want none: another interface had the name last", idx)
			}
			if err := v.DetachDevice("veth1"); err != nil {
				t.Fatalf("DetachDevice(veth1) = %v", err)
			}
			if a, ok := v.byIfindex[10]; !ok || a.Name != "eth9" {
				t.Errorf("attachments = %v, want ifindex 10 still attached as eth9", v.attached)
			}
		})
	}
}
