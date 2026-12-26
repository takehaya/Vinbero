package vinbero

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func renameIface(ops *fakeLinkOps, from, to string) {
	ops.ifindexes[to] = ops.ifindexes[from]
	delete(ops.ifindexes, from)
}

func stateDevices(v *Vinbero) []netresource.ManagedDevice {
	got := v.resMgr.ListDevices()
	slices.SortFunc(got, func(a, b netresource.ManagedDevice) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return got
}

// An attached interface that is renamed keeps its links: the sweep follows
// the new name in the attachment and the state record, and a new interface
// that takes the old name is attached on its own.
func TestPruneDevicesFollowsRename(t *testing.T) {
	ops := newFakeLinkOps("veth1", "eth0")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"), "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")

	if got := v.ListDevices(); len(got) != 2 || got[1].Name != "veth1" || got[1].Ifindex != 10 {
		t.Errorf("ListDevices before the sweep = %+v, want eth0 and veth1 on ifindex 10", got)
	}
	present, _ := ops.links()
	v.pruneDevices(present, ops)
	if a, ok := v.attached["cust1"]; !ok || a.Ifindex != 10 || a.Name != "cust1" {
		t.Fatalf("attachments after the sweep = %v, want veth1's under cust1", v.attached)
	}
	if _, ok := v.attached["veth1"]; ok {
		t.Error("the old name is still attached")
	}
	if ops.live() != 4 {
		t.Errorf("links %v, want both devices' still open", ops.open)
	}
	if got := stateDevices(v); len(got) != 1 || got[0] != (netresource.ManagedDevice{Name: "cust1", Mode: "driver"}) {
		t.Errorf("state devices = %v, want cust1 only", got)
	}
	if got := v.ListDevices(); len(got) != 2 || got[0].Name != "cust1" {
		t.Errorf("ListDevices after the sweep = %+v, want cust1 and eth0", got)
	}
	if idx, ok := v.AttachedIfindex("cust1"); !ok || idx != 10 {
		t.Errorf("AttachedIfindex(cust1) = (%d, %v), want (10, true)", idx, ok)
	}

	// A new interface takes the old name: a device of its own.
	ops.ifindexes["veth1"] = 20
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	if len(v.attached) != 3 || v.attached["cust1"].Ifindex != 10 || v.attached["veth1"].Ifindex != 20 || ops.live() != 6 {
		t.Errorf("attachments %v, links %v; want cust1, veth1 and eth0 attached", v.attached, ops.open)
	}
	if got := stateDevices(v); len(got) != 2 || got[0].Name != "cust1" || got[1].Name != "veth1" {
		t.Errorf("state devices = %v, want cust1 and veth1", got)
	}
}

// Two attached interfaces that swap names keep their links, and each state
// record keeps the mode of its interface.
func TestPruneDevicesFollowsSwappedNames(t *testing.T) {
	ops := newFakeLinkOps("veth1", "veth2")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", "driver"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AttachDevice("veth2", "generic"); err != nil {
		t.Fatal(err)
	}
	ops.ifindexes["veth1"], ops.ifindexes["veth2"] = 11, 10

	present, _ := ops.links()
	v.pruneDevices(present, ops)
	if a, b := v.attached["veth1"], v.attached["veth2"]; a == nil || b == nil || a.Ifindex != 11 || b.Ifindex != 10 ||
		a.Mode != "generic" || b.Mode != "driver" || len(v.attached) != 2 || len(v.byIfindex) != 2 {
		t.Fatalf("attachments = %v, want them swapped with their modes", v.attached)
	}
	if ops.live() != 4 {
		t.Errorf("links %v, want all four open", ops.open)
	}
	want := []netresource.ManagedDevice{{Name: "veth1", Mode: "generic"}, {Name: "veth2", Mode: "driver"}}
	if got := stateDevices(v); !slices.Equal(got, want) {
		t.Errorf("state devices = %v, want %v", got, want)
	}
}

// An interface renamed to the name of an attached one that is gone takes
// its place: the gone one's links close once and its record goes, and the
// renamed one keeps the record, whichever of the two the sweep looks at
// first (map order, so it runs many times).
func TestPruneDevicesRenameOntoGoneName(t *testing.T) {
	for range 50 {
		ops := newFakeLinkOps("veth1", "veth2")
		v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
		if _, err := v.AttachDevice("veth1", "generic"); err != nil {
			t.Fatal(err)
		}
		if _, err := v.AttachDevice("veth2", "driver"); err != nil {
			t.Fatal(err)
		}
		delete(ops.ifindexes, "veth2")
		renameIface(ops, "veth1", "veth2")

		present, _ := ops.links()
		v.pruneDevices(present, ops)
		if a := v.attached["veth2"]; a == nil || a.Ifindex != 10 || len(v.attached) != 1 || len(v.byIfindex) != 1 {
			t.Fatalf("attachments = %v, want veth1's interface under veth2", v.attached)
		}
		if ops.live() != 2 || ops.open["xdp:10"] != 1 || ops.open["xdp:11"] != 0 || ops.open["tc:11"] != 0 {
			t.Fatalf("links %v, want only ifindex 10's, and 11's closed once", ops.open)
		}
		want := []netresource.ManagedDevice{{Name: "veth2", Mode: "generic"}}
		if got := stateDevices(v); !slices.Equal(got, want) {
			t.Fatalf("state devices = %v, want %v", got, want)
		}
	}
}

// The link update of a rename moves the attachment at once, and a deletion
// reported under the new name forgets it.
func TestHandleLinkUpdateFollowsRename(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{
		10: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "cust1", Index: 10}},
	}}
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_NEWLINK, "cust1", 10))
	if a := v.attached["cust1"]; a == nil || len(v.attached) != 1 || ops.live() != 2 {
		t.Fatalf("attachments %v, links %v; want veth1's under cust1", v.attached, ops.open)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "cust1" {
		t.Errorf("state devices = %v, want cust1", got)
	}

	delete(ops.ifindexes, "cust1")
	delete(h.byIndex, 10)
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "cust1", 10))
	if len(v.attached) != 0 || len(v.byIfindex) != 0 || ops.live() != 0 || len(v.resMgr.ListDevices()) != 0 {
		t.Errorf("after the deletion: attachments %v, links %v, state %v", v.attached, ops.open, v.resMgr.ListDevices())
	}
}

// An attach under a name an attached interface had before its rename,
// which a new interface has now, leaves the renamed one attached.
func TestAttachOldNameAfterRename(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	ops.ifindexes["veth1"] = 20
	d, err := v.AttachDevice("veth1", "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Ifindex != 20 || v.attached["cust1"] == nil || v.attached["cust1"].Ifindex != 10 || ops.live() != 4 {
		t.Errorf("attachments %v, links %v; want cust1 on 10 and veth1 on 20", v.attached, ops.open)
	}
	if got := stateDevices(v); len(got) != 2 || got[0].Name != "cust1" || got[1].Name != "veth1" {
		t.Errorf("state devices = %v, want cust1 and veth1", got)
	}
}

// A device of internal.devices that is renamed stays attached under its new
// name, still owned by the config, with nothing in the state file.
func TestRenamedConfigDeviceStaysAttached(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"), "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "eth0", "uplink0")
	present, _ := ops.links()
	v.pruneDevices(present, ops)
	if a := v.attached["uplink0"]; a == nil || !a.Config || ops.live() != 2 {
		t.Fatalf("attachments %v, links %v; want eth0's under uplink0", v.attached, ops.open)
	}
	if got := v.resMgr.ListDevices(); len(got) != 0 {
		t.Errorf("state devices = %v, want none", got)
	}
}

// An attachment made under an altname is not a renamed interface: the
// sweep, whose dump has only the interfaces' names, leaves it as it is.
func TestPruneDevicesKeepsAltname(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	ops.ifindexes["alt1"] = 10
	ops.altnames = map[string]bool{"alt1": true}
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("alt1", ""); err != nil {
		t.Fatal(err)
	}
	present, _ := ops.links()
	v.pruneDevices(present, ops)
	if a := v.attached["alt1"]; a == nil || len(v.attached) != 1 || ops.live() != 2 {
		t.Fatalf("attachments %v, links %v; want alt1 kept", v.attached, ops.open)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "alt1" {
		t.Errorf("state devices = %v, want alt1", got)
	}
}

// An attach under an altname of an attached interface returns the
// attachment there is: under graceful restart a second one would take over
// the first's pinned links, and a detach under either name would unpin them
// while the other's links keep XDP on the interface. A detach under the
// altname detaches the device.
func TestAttachAltnameOfAttachedInterface(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	ops.ifindexes["alt1"] = 10
	ops.altnames = map[string]bool{"alt1": true}
	pins := newFakePins(ops)
	v := newPinnedVinbero(t, ops, pins, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	d, err := v.AttachDevice("alt1", "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "eth1" || d.Ifindex != 10 || len(v.attached) != 1 || ops.attaches != 1 || ops.live() != 2 {
		t.Fatalf("attach under the altname = %+v, attachments %v, links %v; want eth1's", d, v.attached, ops.open)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "eth1" {
		t.Errorf("state devices = %v, want eth1", got)
	}
	if _, err := v.AttachDevice("alt1", "generic"); !errors.Is(err, ErrModeConflict) {
		t.Errorf("attach under the altname in another mode = %v, want ErrModeConflict", err)
	}

	if err := v.DetachDevice("alt1"); err != nil {
		t.Fatal(err)
	}
	if got := pins.attached(); len(got) != 0 || len(v.attached) != 0 || len(v.byIfindex) != 0 {
		t.Errorf("after the detach under the altname: attached %v, attachments %v", got, v.attached)
	}
	if got := v.resMgr.ListDevices(); len(got) != 0 {
		t.Errorf("state devices = %v, want none", got)
	}
}

// An attach under the name an attached interface was renamed to, before
// the device watch saw the rename, returns the attachment under that name.
func TestAttachNewNameBeforeTheWatchFollows(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	d, err := v.AttachDevice("cust1", "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "cust1" || v.attached["cust1"] == nil || len(v.attached) != 1 || ops.attaches != 1 {
		t.Fatalf("attach under the new name = %+v, attachments %v; want veth1's under cust1", d, v.attached)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "cust1" {
		t.Errorf("state devices = %v, want cust1", got)
	}
}

// A state file in which an earlier build recorded one interface under two
// of its names attaches it once and keeps one record.
func TestReconcileDevicesDropsTheSecondNameOfAnInterface(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1")
	ops.ifindexes["alt1"] = 10
	ops.altnames = map[string]bool{"alt1": true}
	v := newTestVinbero(t, ops, statePath)
	for _, n := range []string{"eth1", "alt1"} {
		if err := v.resMgr.AddDevice(n, "driver"); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if len(v.attached) != 1 || ops.attaches != 1 || v.attached["eth1"] == nil {
		t.Errorf("attachments %v after %d attaches, want eth1 once", v.attached, ops.attaches)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "eth1" {
		t.Errorf("state devices = %v, want eth1", got)
	}
}

// A detach under a name that a new interface has now, while the attached
// interface that had it was renamed and the device watch has not followed
// yet, leaves the renamed one attached: the new interface is not attached.
func TestDetachOldNameAfterRename(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	ops.ifindexes["veth1"] = 20
	if err := v.DetachDevice("veth1"); !errors.Is(err, ErrNotAttached) {
		t.Errorf("DetachDevice(veth1) = %v, want ErrNotAttached", err)
	}
	if a := v.attached["cust1"]; a == nil || a.Ifindex != 10 || ops.live() != 2 {
		t.Errorf("attachments %v, links %v; want veth1's under cust1", v.attached, ops.open)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "cust1" {
		t.Errorf("state devices = %v, want cust1", got)
	}
}

// A rename that an attach follows reaches the state file also when the
// attach itself records nothing: here it fails with a mode conflict.
func TestFailedAttachSavesTheRenameItFollowed(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, statePath)
	if _, err := v.AttachDevice("veth1", "driver"); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	if _, err := v.AttachDevice("cust1", "generic"); !errors.Is(err, ErrModeConflict) {
		t.Fatalf("AttachDevice in another mode = %v, want ErrModeConflict", err)
	}
	rm, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got := rm.ListDevices(); len(got) != 1 || got[0].Name != "cust1" {
		t.Errorf("state file devices = %v, want cust1", got)
	}
}

// An attach under the name of an interface that took the ifindex of a
// deleted attached one attaches it anew instead of returning the stale
// attachment, and the stale record goes.
func TestAttachOnAReusedIfindex(t *testing.T) {
	ops := newFakeLinkOps("veth9")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth9", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth9", "net1")
	ops.reused = map[int]bool{10: true}
	d, err := v.AttachDevice("net1", "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "net1" || ops.attaches != 2 || len(v.attached) != 1 || v.attached["net1"] == nil {
		t.Errorf("attach = %+v after %d attaches, attachments %v; want net1 attached anew", d, ops.attaches, v.attached)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "net1" {
		t.Errorf("state devices = %v, want net1", got)
	}
}

// The same with the name unchanged: a new interface took both the name and
// the ifindex of a deleted one, so the recorded attachment's XDP link is off
// that ifindex. The device is attached anew rather than reported attached
// without a program.
func TestAttachSameNameOnAReusedIfindex(t *testing.T) {
	ops := newFakeLinkOps("veth9")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth9", ""); err != nil {
		t.Fatal(err)
	}
	// The interface was deleted and another took its name and ifindex.
	ops.reused = map[int]bool{10: true}
	d, err := v.AttachDevice("veth9", "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "veth9" || ops.attaches != 2 || len(v.attached) != 1 || v.attached["veth9"] == nil {
		t.Errorf("attach = %+v after %d attaches, attachments %v; want veth9 attached anew", d, ops.attaches, v.attached)
	}
	if got := stateDevices(v); len(got) != 1 || got[0].Name != "veth9" {
		t.Errorf("state devices = %v, want veth9", got)
	}
}

// A detach under the new name of a renamed interface, before the device
// watch followed the rename, whose state write fails is retried under that
// name: the retry writes the state, so no record of the old name is left
// for a new interface of that name to be attached by at the next start.
func TestDetachNewNameRetryAfterPersistFailure(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, statePath)
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	renameIface(ops, "veth1", "cust1")
	// Renaming the new state onto a directory fails, also for root.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := v.DetachDevice("cust1"); err == nil {
		t.Fatal("detach with an unwritable state file succeeded")
	}
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := v.DetachDevice("cust1"); err != nil {
		t.Fatalf("retried detach: %v", err)
	}
	rm, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got := rm.ListDevices(); len(got) != 0 {
		t.Errorf("state on disk = %v, want none", got)
	}
}
