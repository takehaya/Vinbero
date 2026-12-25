package vinbero

import (
	"errors"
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

// racingOps answers name with names, so that an ifindex can look as if its
// interface had changed names between two lookups.
type racingOps struct {
	*fakeLinkOps
	names map[int]string
}

func (r *racingOps) name(ifindex int) (string, error) {
	if n, ok := r.names[ifindex]; ok {
		return n, nil
	}
	return r.fakeLinkOps.name(ifindex)
}

// An attach under a name another interface has, while the attached
// interface looks as if it still had the name (the names changed between
// the lookups), fails instead of leaving the attachment behind under its
// ifindex only.
func TestAttachFailsWhenNamesChangeDuringTheLookup(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	ops.ifindexes["veth1"] = 20
	v.devOps = &racingOps{fakeLinkOps: ops, names: map[int]string{10: "veth1"}}
	if _, err := v.AttachDevice("veth1", ""); err == nil {
		t.Fatal("attach succeeded while the names changed")
	}
	if a := v.attached["veth1"]; a == nil || a.Ifindex != 10 || v.byIfindex[10] != a || len(v.byIfindex) != 1 || ops.live() != 2 {
		t.Errorf("attachments %v by ifindex %v, links %v; want the first one kept as it was", v.attached, v.byIfindex, ops.open)
	}
}

// A rename that an attach follows reaches the state file also when the
// attach then fails and records nothing of its own.
func TestFailedAttachAfterARenameSavesTheRename(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, statePath)
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	ops.ifindexes["veth1"] = 20
	ops.xdpErr = errors.New("no XDP on this one")
	if _, err := v.AttachDevice("veth1", ""); err == nil {
		t.Fatal("AttachDevice succeeded without XDP")
	}
	rm, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got := rm.ListDevices(); len(got) != 1 || got[0].Name != "cust1" {
		t.Errorf("state file devices = %v, want cust1", got)
	}
}

// An interface that took the ifindex of a deleted attached one (as one
// moved in from another network namespace can) is not a rename: the XDP
// link is off it, so the sweep forgets the attachment and its record, and
// so does a deletion event that the lookup by ifindex would not confirm.
func TestReusedIfindexIsNotARename(t *testing.T) {
	for _, via := range []string{"sweep", "deletion"} {
		t.Run(via, func(t *testing.T) {
			ops := newFakeLinkOps("veth9")
			v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
			if _, err := v.AttachDevice("veth9", ""); err != nil {
				t.Fatal(err)
			}
			renameIface(ops, "veth9", "net1")
			ops.reused = map[int]bool{10: true}
			if via == "sweep" {
				present, _ := ops.links()
				v.pruneDevices(present, ops)
			} else {
				h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{
					10: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "net1", Index: 10}},
				}}
				v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "veth9", 10))
			}
			if len(v.attached) != 0 || len(v.byIfindex) != 0 || len(v.resMgr.ListDevices()) != 0 {
				t.Errorf("attachments %v, state %v; want veth9 forgotten", v.attached, v.resMgr.ListDevices())
			}
		})
	}
}

// AttachedIfindex answers for the name an interface had before a rename
// vinberod followed, until another attachment has the name or the device
// is detached.
func TestAttachedIfindexOfAFormerName(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	present, _ := ops.links()
	v.pruneDevices(present, ops)
	if idx, ok := v.AttachedIfindex("veth1"); !ok || idx != 10 {
		t.Errorf("AttachedIfindex(veth1) after the rename = (%d, %v), want (10, true)", idx, ok)
	}
	if err := v.DetachDevice("cust1"); err != nil {
		t.Fatal(err)
	}
	if idx, ok := v.AttachedIfindex("veth1"); ok {
		t.Errorf("AttachedIfindex(veth1) after the detach = (%d, %v), want (0, false)", idx, ok)
	}
}

// A detach under the name an interface had before a rename vinberod
// followed takes the device off the data plane, as it did before the
// rename was followed: no interface has that name now.
func TestDetachFormerNameAfterTheWatchFollowed(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	present, _ := ops.links()
	v.pruneDevices(present, ops)
	if err := v.DetachDevice("veth1"); err != nil {
		t.Fatalf("DetachDevice(veth1) = %v", err)
	}
	if len(v.attached) != 0 || len(v.byIfindex) != 0 || ops.live() != 0 {
		t.Errorf("attachments %v, links %v; want none", v.attached, ops.open)
	}
	if got := stateDevices(v); len(got) != 0 {
		t.Errorf("state devices = %v, want none", got)
	}
	if idx, ok := v.AttachedIfindex("veth1"); ok {
		t.Errorf("AttachedIfindex(veth1) = (%d, true), want false", idx)
	}
}

// An interface renamed again between two lookups of one pass is renamed
// once in what the pass saves, from the name it had when the pass began,
// so two interfaces never meet on one name: X a->n->m, then Y b->n.
func TestFollowTwiceInOnePassRenamesFromTheFirstName(t *testing.T) {
	ops := newFakeLinkOps("vetha", "vethb")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("vetha", "driver"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AttachDevice("vethb", "generic"); err != nil {
		t.Fatal(err)
	}
	x, y := v.attached["vetha"], v.attached["vethb"]
	var asked map[string]vrf.InterfaceRename
	v.SetACRenamer(func(renames map[string]vrf.InterfaceRename) func() error {
		asked = renames
		return func() error { return nil }
	})
	v.devMu.Lock()
	f := newDeviceFollow(ops)
	renameIface(ops, "vetha", "n")
	if _, err := v.followLocked(x, f); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "n", "m")
	renameIface(ops, "vethb", "n")
	if _, err := v.followLocked(y, f); err != nil {
		t.Fatal(err)
	}
	saved := v.saveFollowLocked(f)
	v.devMu.Unlock()
	saved()

	wantAC := map[string]vrf.InterfaceRename{"vetha": {Name: "m", Ifindex: uint32(x.Ifindex)}, "vethb": {Name: "n", Ifindex: uint32(y.Ifindex)}}
	if !maps.Equal(asked, wantAC) {
		t.Errorf("AC renames = %v, want %v", asked, wantAC)
	}
	want := []netresource.ManagedDevice{{Name: "m", Mode: "driver"}, {Name: "n", Mode: "generic"}}
	if got := stateDevices(v); !slices.Equal(got, want) {
		t.Errorf("state devices = %v, want %v", got, want)
	}
}

// An interface followed in a pass and then found gone in it leaves the
// state under the name it had when the pass began, with no rename: X a->n
// and deleted, then Y b->n.
func TestFollowedThenGoneInOnePassKeepsNoRename(t *testing.T) {
	ops := newFakeLinkOps("vetha", "vethb")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("vetha", "driver"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AttachDevice("vethb", "generic"); err != nil {
		t.Fatal(err)
	}
	x, y := v.attached["vetha"], v.attached["vethb"]
	var asked map[string]vrf.InterfaceRename
	v.SetACRenamer(func(renames map[string]vrf.InterfaceRename) func() error {
		asked = renames
		return func() error { return nil }
	})
	v.devMu.Lock()
	f := newDeviceFollow(ops)
	renameIface(ops, "vetha", "n")
	if _, err := v.followLocked(x, f); err != nil {
		t.Fatal(err)
	}
	delete(ops.ifindexes, "n")
	renameIface(ops, "vethb", "n")
	if _, err := v.followLocked(y, f); err != nil {
		t.Fatal(err)
	}
	saved := v.saveFollowLocked(f)
	v.devMu.Unlock()
	saved()

	wantAC := map[string]vrf.InterfaceRename{"vethb": {Name: "n", Ifindex: uint32(y.Ifindex)}}
	if !maps.Equal(asked, wantAC) {
		t.Errorf("AC renames = %v, want %v", asked, wantAC)
	}
	want := []netresource.ManagedDevice{{Name: "n", Mode: "generic"}}
	if got := stateDevices(v); !slices.Equal(got, want) {
		t.Errorf("state devices = %v, want %v", got, want)
	}
}
