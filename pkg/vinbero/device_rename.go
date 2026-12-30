package vinbero

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// An attachment is the interface it was made on, which is its ifindex: a
// rename (ip link set eth1 name cust1) keeps the ifindex and the XDP and
// TCX links on it, so the data plane keeps forwarding. vinberod follows the
// new name: the attachment and the state record of a runtime device take
// it, so that the device watch does not take the interface for gone, and
// the next start attaches it under the name it has.

// nameLookup looks interfaces up: name gives the name an ifindex has now,
// and ifindex the interface a name (also an altname) is of now; both return
// ErrNoInterface when there is none.
type nameLookup interface {
	name(ifindex int) (string, error)
	ifindex(name string) (int, error)
}

// deviceFollow is one pass that follows renames with look, and what the
// pass changes in the state file: the runtime devices renamed (old name to
// new), every device renamed, whose runtime ACs follow, and the
// records of the runtime devices forgotten because their interface is
// gone (and another may have taken their name). The renames and the records
// go by the name an attachment had when the pass began (origin).
type deviceFollow struct {
	look      nameLookup
	renames   map[string]string
	acRenames map[string]vrf.InterfaceRename
	origin    map[*deviceAttachment]string
	gone      []string
}

func newDeviceFollow(look nameLookup) *deviceFollow {
	return &deviceFollow{look: look, renames: map[string]string{}, acRenames: map[string]vrf.InterfaceRename{},
		origin: map[*deviceAttachment]string{}}
}

// forget records that a, dropped because its interface is gone, leaves the
// state file under the name it had when the pass began, and without the
// rename the pass noted for it: a rename that a gone interface was followed
// by before its deletion must not take its record onto a name another
// interface has.
func (f *deviceFollow) forget(a *deviceAttachment) {
	name := a.Name
	if from, seen := f.origin[a]; seen {
		name = from
		delete(f.renames, from)
		delete(f.acRenames, from)
	}
	if !a.Config {
		f.gone = append(f.gone, name)
	}
}

// note records that a, named old, has the name cur now. An attachment
// followed twice in one pass (its interface renamed again between two
// lookups) is renamed once, from the name it had when the pass began: two
// renames that each give a name to a different interface never meet on
// one name in the state file.
func (f *deviceFollow) note(a *deviceAttachment, old, cur string) {
	from, seen := f.origin[a]
	if !seen {
		from = old
		f.origin[a] = old
	}
	delete(f.renames, from)
	delete(f.acRenames, from)
	if from == cur {
		return
	}
	f.acRenames[from] = vrf.InterfaceRename{Name: cur, Ifindex: uint32(a.Ifindex)}
	if !a.Config {
		f.renames[from] = cur
	}
}

// watchLookup is the device watch's nameLookup: it asks with the watch's
// handle, which is in the network namespace the watch watches, whatever
// thread runs it.
type watchLookup struct{ h linkLookup }

func (w watchLookup) name(ifindex int) (string, error) {
	l, err := w.h.LinkByIndex(ifindex)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return "", fmt.Errorf("%w: ifindex %d", ErrNoInterface, ifindex)
	}
	if err != nil {
		return "", fmt.Errorf("look up interface %d: %w", ifindex, err)
	}
	return l.Attrs().Name, nil
}

func (w watchLookup) ifindex(name string) (int, error) {
	l, err := w.h.LinkByName(name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return 0, fmt.Errorf("%w: %s", ErrNoInterface, name)
	}
	if err != nil {
		return 0, fmt.Errorf("look up interface %s: %w", name, err)
	}
	return l.Attrs().Index, nil
}

// stillNamed reports whether a's name, which is not the name of its
// interface, still is another name (altname) of it: an attachment made
// under an altname keeps it.
func (f *deviceFollow) stillNamed(a *deviceAttachment) (bool, error) {
	idx, err := f.look.ifindex(a.Name)
	if errors.Is(err, ErrNoInterface) {
		return false, nil
	}
	return err == nil && idx == a.Ifindex, err
}

// followLocked gives a the name its interface has now, unless a's name is
// still another name of the interface (an altname). It reports false
// when the interface is gone, and returns the error of a lookup that says
// nothing about that. An attachment under the new name belongs to an
// interface that no longer has it: it follows its own interface first (two
// interfaces swapped names) or, when that is gone, is dropped. Each
// attachment is taken out of the name map before it looks for its new name,
// so a chain of renames ends. Caller holds v.devMu.
func (v *Vinbero) followLocked(a *deviceAttachment, f *deviceFollow) (bool, error) {
	cur, err := f.look.name(a.Ifindex)
	if errors.Is(err, ErrNoInterface) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Another interface may have taken a deleted one's ifindex (one moved
	// in from another network namespace keeps its own): it is a's only
	// while a's XDP link is on it.
	if on, err := v.linkOnLocked(a); !on || err != nil {
		return false, err
	}
	if cur == a.Name {
		return true, nil
	}
	if named, err := f.stillNamed(a); named || err != nil {
		return named, err
	}
	old := a.Name
	delete(v.attached, old)
	if err := v.vacateForLocked(cur, f); err != nil {
		v.attached[old] = a
		return false, err
	}
	a.Name = cur
	v.attached[cur] = a
	v.noteFormerNameLocked(a, old)
	f.note(a, old, cur)
	if a.Config {
		v.logger.Warn("A device of internal.devices was renamed; it stays attached under its new name, "+
			"and the next start does not find it until internal.devices names it so",
			zap.String("was", old), zap.String("device", cur), zap.Int("ifindex", a.Ifindex))
		return true, nil
	}
	v.logger.Info("Attached device follows its interface", zap.String("was", old), zap.String("device", cur),
		zap.Int("ifindex", a.Ifindex))
	return true, nil
}

// linkOnLocked reports whether a's XDP link is still on a's ifindex: the
// kernel takes it off an interface that is deleted. Caller holds v.devMu.
func (v *Vinbero) linkOnLocked(a *deviceAttachment) (bool, error) {
	if a.xdp == nil {
		return true, nil
	}
	var revision uint64
	if v.ingress != nil {
		revision = v.ingress.mgr.IngressRevision()
	}
	on, err := v.linkOps().xdpLinkOn(a.xdp, a.Ifindex)
	if on && err == nil {
		a.ingressRevision = revision
	}
	return on, err
}

// HoldsPort reports whether vinberod's XDP is on interface ifindex: an
// attachment of it is recorded and its XDP link is still on it, or a
// detach, rollback or reconcile of it failed (AttachedIfindex). An AC
// whose interface has another name keeps its port only then
// (vrf.Manager.SetPortCheck): an interface that took the ifindex of a
// deleted one is another port.
func (v *Vinbero) HoldsPort(ifindex uint32) (bool, error) {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	if a, ok := v.byIfindex[int(ifindex)]; ok {
		return v.linkOnLocked(a)
	}
	return slices.Contains(slices.Collect(maps.Values(v.uncertainAttach)), ifindex), nil
}

// noteFormerNameLocked remembers that a had the name old before its
// interface was renamed, so that AttachedIfindex still answers for it
// (an AC that names the interface so). A former name points only at the
// attachment that last had it, and never while one has it: an attachment
// that takes a name clears it (putAttachedLocked on an attach), the one
// that leaves it records it unless another attachment has it by then (two
// interfaces swapped names), a link update of another interface under the
// name clears it (nameSeenLocked), and it goes with the attachment it
// points at (removeAttachedLocked). Caller holds v.devMu.
func (v *Vinbero) noteFormerNameLocked(a *deviceAttachment, old string) {
	delete(v.formerNames, a.Name)
	if _, taken := v.attached[old]; taken {
		return
	}
	if v.formerNames == nil {
		v.formerNames = make(map[string]*deviceAttachment)
	}
	v.formerNames[old] = a
	if !slices.Contains(a.formerNames, old) {
		a.formerNames = append(a.formerNames, old)
	}
}

// nameSeenLocked forgets name as a former name when a link update says
// that the interface ifindex, another than the one that had it, has or had
// it: the update names the interface as it was then, so it holds also for
// one deleted since, or never attached. Caller holds v.devMu.
func (v *Vinbero) nameSeenLocked(ifindex int, name string) {
	if a, ok := v.formerNames[name]; ok && a.Ifindex != ifindex {
		delete(v.formerNames, name)
	}
}

// vacateForLocked moves the attachment under name, whose interface no
// longer has it, out of the way: it follows its interface's new name, or is
// dropped when that is gone. Caller holds v.devMu.
func (v *Vinbero) vacateForLocked(name string, f *deviceFollow) error {
	b, ok := v.attached[name]
	if !ok {
		return nil
	}
	alive, err := v.followLocked(b, f)
	if err != nil {
		return err
	}
	if !alive {
		v.dropLocked(b, "interface is gone; another interface has its name")
		f.forget(b)
		return nil
	}
	if v.attached[name] == b {
		// The names changed again between the two lookups.
		return fmt.Errorf("interface %s changed its name while its attachment was renamed", name)
	}
	return nil
}

// acRenamer renames the runtime ACs of renamed interfaces (old name to the
// new name and the ifindex), records the change and returns the wait for
// its write.
type acRenamer = func(renames map[string]vrf.InterfaceRename) func() error

// SetACRenamer sets what renames the runtime ACs that name a device whose
// rename vinberod follows (vrf.Manager.RenameRuntimeACsLater), one of
// internal.devices too: once the config names it so, the next start finds
// its ACs under the new name. fn records the change before it returns and
// returns the wait for the write.
func (v *Vinbero) SetACRenamer(fn acRenamer) {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	v.renameACs = fn
}

// saveFollowLocked writes what f changed to the state file: the ACs of the
// renamed devices go first, so a write that holds a device's new name holds
// its ACs' too, and a stop in between never leaves a port the next start
// attaches without the AC that keeps it in its VRF. The forgotten records
// go before the renamed ones, so a rename to a forgotten name keeps its
// own. Caller holds v.devMu and calls saved after letting go of it.
func (v *Vinbero) saveFollowLocked(f *deviceFollow) (saved func()) {
	var waits []func() error
	if v.renameACs != nil && len(f.acRenames) > 0 {
		waits = append(waits, v.renameACs(f.acRenames))
	}
	if v.resMgr != nil && (len(f.renames) > 0 || len(f.gone) > 0) {
		waits = append(waits, v.resMgr.RemoveDevicesLater(f.gone...), v.resMgr.RenameDevicesLater(f.renames))
	}
	return func() {
		for _, wait := range waits {
			if err := wait(); err != nil {
				v.logger.Warn("persist state after following renamed devices", zap.Error(err))
			}
		}
	}
}

// vacateNameLocked moves a, whose name another interface has now, out of
// the way of an attach or detach under that name: an interface renamed
// while attached keeps its links under its new name, and the links of one
// that is gone are closed. A lookup that fails, or names that changed again
// meanwhile, fail the call, which must not take a working device off the
// data plane. The caller waits for the state file (stateSynced). Caller
// holds v.devMu.
func (v *Vinbero) vacateNameLocked(a *deviceAttachment) error {
	name := a.Name
	f := newDeviceFollow(v.linkOps())
	alive, err := v.followLocked(a, f)
	if err != nil {
		return fmt.Errorf("check whether the interface attached as %s was renamed: %w", name, err)
	}
	if !alive {
		// The interface was deleted and a new one took its name. The old
		// links point at a device that no longer exists; the record of
		// the name stays, for the new interface.
		v.dropLocked(a, "interface was recreated")
	}
	_ = v.saveFollowLocked(f)
	if v.attached[name] == a {
		return fmt.Errorf("the names of interface %s changed while it was looked up; try again", name)
	}
	return nil
}

// stateSynced returns the wait for what is staged in the state file so far,
// for a call that may have staged a followed rename without a record of its
// own to wait for. Caller holds v.devMu and waits after letting go of it.
func (v *Vinbero) stateSynced() func() error {
	if v.resMgr == nil {
		return func() error { return nil }
	}
	return v.resMgr.Synced()
}

// followRenamedLocked follows the renames of the attached interfaces that
// do not have the name present (name to ifindex, older than the lock) gives
// them, and drops those whose interface is gone (f.forget) at once: a
// rename onto the name of one of them, later in the loop, must find the
// name free and keep the record it takes over. A lookup that fails leaves
// the attachment as it is, for the next sweep. Caller holds v.devMu.
func (v *Vinbero) followRenamedLocked(present map[string]int, f *deviceFollow) {
	for _, a := range slices.Collect(maps.Values(v.attached)) {
		if idx, ok := present[a.Name]; ok && idx == a.Ifindex || v.byIfindex[a.Ifindex] != a {
			continue // as the dump says, or dropped by a follow before
		}
		alive, err := v.followLocked(a, f)
		switch {
		case err != nil:
			v.logger.Debug("device watch: look up an attached interface", zap.String("device", a.Name), zap.Error(err))
		case !alive:
			v.dropLocked(a, "interface is gone")
			f.forget(a)
		}
	}
}

// followRename follows a rename of the attached interface ifindex that a
// link update reports. A deleted interface is left to the deletion.
func (v *Vinbero) followRename(h linkLookup, ifindex int, name string) {
	v.devMu.Lock()
	v.nameSeenLocked(ifindex, name)
	a, ok := v.byIfindex[ifindex]
	if !ok || a.Name == name {
		v.devMu.Unlock()
		return
	}
	f := newDeviceFollow(watchLookup{h})
	if _, err := v.followLocked(a, f); err != nil {
		v.logger.Warn("device watch: follow a renamed interface", zap.String("device", a.Name), zap.Error(err))
	}
	saved := v.saveFollowLocked(f)
	v.devMu.Unlock()
	saved()
}
