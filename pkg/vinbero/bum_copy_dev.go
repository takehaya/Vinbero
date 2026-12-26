package vinbero

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// The copy device: every tc-mode BUM copy is cloned into its ingress
// (src/l2vpn/tc_bum.h, tc_bum_copy_dev_map), where vinbero_tc_ingress
// encapsulates it and sends it to the uplink. It carries no XDP program, so
// a copy does not pass vinbero_main a second time. Cloned back into its
// source AC, as without the device, a copy passes vinbero_main again under
// generic XDP, after the stack has moved its VLAN tag out of the packet: a
// copy from a tagged circuit is then taken for a frame of the port's
// untagged circuit, dropped by default-deny or encapsulated to the peer of
// another circuit.
//
// It is one end of a veth pair whose other end stays down, so the device
// has no carrier, sends nothing of its own and takes nothing but the copies.
//
// vinberod marks the device it makes with an interface alias, and uses only
// a veth that carries the alias and no XDP program. A device whose tc
// ingress carries another TCX program as well (a second vinberod in the
// namespace) is not used, and the device is deleted only when no TCX
// program is left on it.
const (
	bumCopyDevName  = "vinbero-bum"
	bumCopyPeerName = "vinbero-bum-p"
	bumCopyDevAlias = "vinberod tc BUM copy device"
)

// bumCopyDev is the copy device and the TCX link of vinbero_tc_ingress on
// it. taken marks a link an earlier process pinned and this one took over
// (graceful restart); pinned that the link stays attached when the process
// stops; unusable that the device stopped being fit for the copies after
// the setup (down, an XDP program, its peer moved to another namespace, or
// the TCX link detached from it), so they go back into their AC meanwhile.
type bumCopyDev struct {
	ifindex  int
	tc       link.Link
	taken    bool
	pinned   bool
	unusable bool
	// detached: the TCX link is no longer attached to the device, as the
	// last sweep read it.
	detached bool
}

// bumCopyDev returns the copy device's ifindex, making the veth pair when
// there is none, and brings it up with its peer down. created reports a pair
// made here, which the caller removes again when the rest of the setup
// fails.
func (k kernelLinkOps) bumCopyDev() (ifindex int, created bool, err error) {
	l, err := netlink.LinkByName(bumCopyDevName)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		if l, err = addBumCopyDev(); err != nil {
			return 0, false, err
		}
		created = true
	} else if err != nil {
		return 0, false, fmt.Errorf("look up %s: %w", bumCopyDevName, err)
	}
	if err := ownBumCopyDev(l); err != nil {
		return 0, false, err
	}
	err = bumCopyPeerDown(l)
	if err == nil {
		err = netlink.LinkSetUp(l)
	}
	if err != nil {
		if created {
			_ = netlink.LinkDel(l)
		}
		return 0, false, fmt.Errorf("set %s up: %w", bumCopyDevName, err)
	}
	return l.Attrs().Index, created, nil
}

// bumCopyLinkByName is netlink.LinkByName; a test replaces it to fail the
// lookup that follows the veth create.
var bumCopyLinkByName = netlink.LinkByName

// addBumCopyDev makes the copy device's veth pair and marks it. The kernel
// takes no alias in the request that makes a device, so the alias is set
// right after, on a veth that has none yet.
func addBumCopyDev() (netlink.Link, error) {
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: bumCopyDevName}, PeerName: bumCopyPeerName}
	if err := netlink.LinkAdd(veth); err != nil {
		return nil, fmt.Errorf("add veth %s: %w", bumCopyDevName, err)
	}
	l, err := bumCopyLinkByName(bumCopyDevName)
	if err != nil {
		// The veth is there, but without its alias nothing owns it: every
		// later start would refuse it and fall back to the source AC.
		_ = netlink.LinkDel(veth)
		return nil, fmt.Errorf("look up %s: %w", bumCopyDevName, err)
	}
	if l.Type() != "veth" || l.Attrs().Alias != "" {
		return nil, fmt.Errorf("%s was replaced while vinberod made it", bumCopyDevName)
	}
	if err := netlink.LinkSetAlias(l, bumCopyDevAlias); err != nil {
		_ = netlink.LinkDel(l)
		return nil, fmt.Errorf("mark %s: %w", bumCopyDevName, err)
	}
	l.Attrs().Alias = bumCopyDevAlias
	return l, nil
}

// ownBumCopyDev refuses a device of the copy device's name that vinberod
// did not make, or that carries an XDP program, which the copies must not
// pass.
func ownBumCopyDev(l netlink.Link) error {
	if l.Type() != "veth" || l.Attrs().Alias != bumCopyDevAlias {
		return fmt.Errorf("%s exists and is not the copy device vinberod makes (a %s device, alias %q)",
			bumCopyDevName, l.Type(), l.Attrs().Alias)
	}
	if bumCopyDevXDP(l) {
		return fmt.Errorf("%s carries an XDP program", bumCopyDevName)
	}
	return nil
}

func bumCopyDevXDP(l netlink.Link) bool {
	x := l.Attrs().Xdp
	return x != nil && x.Attached
}

// bumCopyPeerDown keeps the copy device's peer down, so the device takes
// nothing but the copies; a reused device's peer may have been brought up.
// A peer in another namespace is refused: its ifindex names nothing here.
func bumCopyPeerDown(l netlink.Link) error {
	if _, ok := l.(*netlink.Veth); !ok {
		return fmt.Errorf("%s is not a veth", bumCopyDevName)
	}
	if l.Attrs().NetNsID >= 0 {
		return fmt.Errorf("the peer of %s is in another network namespace", bumCopyDevName)
	}
	p, err := netlink.LinkByIndex(l.Attrs().ParentIndex)
	if err != nil {
		return fmt.Errorf("look up the peer of %s: %w", bumCopyDevName, err)
	}
	if p.Attrs().Name != bumCopyPeerName || p.Attrs().ParentIndex != l.Attrs().Index {
		return fmt.Errorf("the peer of %s is %s, not %s", bumCopyDevName, p.Attrs().Name, bumCopyPeerName)
	}
	if p.Attrs().Flags&net.FlagUp == 0 {
		return nil
	}
	if err := netlink.LinkSetDown(p); err != nil {
		return fmt.Errorf("keep the peer of %s down: %w", bumCopyDevName, err)
	}
	return nil
}

// bumCopyDevMarked reports whether ifindex is a copy device, this
// process's or another vinberod's: a veth of the name with the alias.
func (k kernelLinkOps) bumCopyDevMarked(ifindex int) bool {
	l, err := netlink.LinkByIndex(ifindex)
	return err == nil && l.Attrs().Name == bumCopyDevName && l.Type() == "veth" && l.Attrs().Alias == bumCopyDevAlias
}

// bumCopyLinkAttached reports whether the TCX link l is still attached to
// ifindex. It reads the link through its own fd, so it does not depend on
// the calling thread's namespace.
func (k kernelLinkOps) bumCopyLinkAttached(l link.Link, ifindex int) (bool, error) {
	info, err := l.Info()
	if err != nil {
		return false, fmt.Errorf("read the TCX link of %s: %w", bumCopyDevName, err)
	}
	tcx := info.TCX()
	return tcx != nil && int(tcx.Ifindex) == ifindex, nil
}

// bumCopyDevPrograms counts the TCX programs on the copy device's ingress.
func (k kernelLinkOps) bumCopyDevPrograms(ifindex int) (int, error) {
	r, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: ebpf.AttachTCXIngress})
	if err != nil {
		return 0, fmt.Errorf("query the TCX programs of %s: %w", bumCopyDevName, err)
	}
	return len(r.Programs), nil
}

func (k kernelLinkOps) removeBumCopyDev(ifindex int) error {
	l, err := netlink.LinkByIndex(ifindex)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up the copy device: %w", err)
	}
	if l.Attrs().Name != bumCopyDevName || l.Type() != "veth" || l.Attrs().Alias != bumCopyDevAlias {
		return nil
	}
	// Deleting a veth deletes its peer too, which was moved to another
	// namespace.
	if l.Attrs().NetNsID >= 0 {
		return nil
	}
	// Another vinberod's TCX program still runs on it.
	if n, err := k.bumCopyDevPrograms(ifindex); err != nil || n > 0 {
		return err
	}
	return netlink.LinkDel(l)
}

// openBumCopyDevLocked sets up the copy device: makes it, attaches (or
// takes over) vinbero_tc_ingress on it, and names it to the data plane.
// Without it the copies go back into their AC, and the start goes on with
// a warning. Caller holds v.devMu.
func (v *Vinbero) openBumCopyDevLocked() {
	if err := v.openBumCopyDevErrLocked(); err != nil {
		v.logger.Warn("tc BUM copies are cloned back into their source AC: under generic XDP the copies "+
			"of a tagged circuit's frames then pass the XDP program again without their tag, and are "+
			"dropped by default-deny or taken by the port's untagged circuit (for a QinQ frame, by the circuit of its "+
			"inner tag)",
			zap.String("copy_device", bumCopyDevName), zap.Error(err))
	}
}

// openBumCopyDevErrLocked is openBumCopyDevLocked. A link taken over from
// an earlier process still runs its program, with its maps: the device is
// named to the data plane right before this process's program replaces it
// (takeOverBumCopyDevLocked), and until then the copies of this process's
// TC programs go back into their AC. Under graceful restart a link that
// cannot be pinned is not used: the devices' pinned programs would outlive
// it after a crash and clone into a device nothing encapsulates on. Caller
// holds v.devMu.
func (v *Vinbero) openBumCopyDevErrLocked() error {
	ops := v.linkOps()
	ifindex, created, err := ops.bumCopyDev()
	if err != nil {
		return err
	}
	l, taken, pinned, err := v.openLink(pinTCX, ifindex, "", func() bool { return true }, func() (link.Link, error) {
		return ops.attachTC(ifindex)
	})
	if err == nil {
		err = v.checkBumCopyLink(l, ifindex, taken, pinned)
	}
	if err != nil {
		if created {
			if rerr := ops.removeBumCopyDev(ifindex); rerr != nil {
				v.logger.Warn("remove the copy device made for this start", zap.Error(rerr))
			}
		}
		return fmt.Errorf("attach TC program to %s: %w", bumCopyDevName, err)
	}
	v.bumDev = &bumCopyDev{ifindex: ifindex, tc: l, taken: taken, pinned: pinned}
	if taken {
		return nil
	}
	return v.nameBumCopyDev(uint32(ifindex))
}

// checkBumCopyLink refuses the copy device's new link l when graceful
// restart could not pin it, or when another program runs next to it on the
// device, and then closes l.
func (v *Vinbero) checkBumCopyLink(l link.Link, ifindex int, taken, pinned bool) error {
	var err error
	if v.pins != nil && !pinned {
		err = errors.New("graceful restart: its link could not be pinned")
	} else if n, qerr := v.linkOps().bumCopyDevPrograms(ifindex); qerr != nil {
		err = qerr
	} else if n != 1 {
		err = fmt.Errorf("%d programs on its tc ingress: another vinberod uses it", n)
	}
	if err == nil {
		return nil
	}
	// A taken-over pin is the earlier process's; the sweep of unattached
	// pins detaches it.
	if cerr := v.closeLink(l, pinned && !taken); cerr != nil {
		v.logger.Warn("close the copy device's link", zap.Error(cerr))
	}
	return err
}

// nameBumCopyDev writes the copy device's ifindex for the data plane; 0
// sends the copies back into their AC. bumNamed keeps the value written.
func (v *Vinbero) nameBumCopyDev(ifindex uint32) error {
	if v.mapOps != nil {
		if err := v.mapOps.SetTCBumCopyDevice(ifindex); err != nil {
			return err
		}
	}
	v.bumNamed = ifindex
	return nil
}

// takeOverBumCopyDevLocked names the copy device to the data plane, then
// puts this process's TC program on the device's link taken over from an
// earlier process. Named first: the earlier programs on the ACs still clone
// into the device, and this process's program there takes a copy only on
// the device its map names (src/l2vpn/tc_bum.h). No TC program of this
// process clones into the device before it is named
// (takeOverBumCopyDevFirstLocked). When the replacement fails, the name is
// taken back and the link is detached and attached anew; when that fails
// too, the copies stay in their AC. Caller holds v.devMu.
func (v *Vinbero) takeOverBumCopyDevLocked() error {
	d := v.bumDev
	if d == nil || !d.taken {
		return nil
	}
	var nameErr error
	if !d.unusable {
		nameErr = v.nameBumCopyDev(uint32(d.ifindex))
	}
	err := v.linkOps().replace(d.tc, pinTCX)
	if err == nil {
		d.taken = false
		return nameErr
	}
	if v.bumNamed != 0 {
		if uerr := v.nameBumCopyDev(0); uerr != nil {
			v.logger.Warn("send the tc BUM copies back into their AC", zap.Error(uerr))
		}
	}
	v.logger.Warn("graceful restart: replacing the TC program of the copy device failed; attaching it again",
		zap.String("device", bumCopyDevName), zap.Error(err))
	// The name is taken back (above) until openBumCopyDevErrLocked names
	// the new link: the copies are in their AC meanwhile.
	v.bumDev = nil
	if cerr := v.closeLink(d.tc, true); cerr != nil {
		return fmt.Errorf("graceful restart: detach the copy device's link taken over: %w", cerr)
	}
	if oerr := v.openBumCopyDevErrLocked(); oerr != nil {
		return fmt.Errorf("graceful restart: the copy device %s could not be attached again: %w", bumCopyDevName, oerr)
	}
	if v.bumDev.taken {
		// The earlier link is still pinned after its detach: leave the
		// copies in their AC rather than with the earlier program.
		_ = v.bumDev.tc.Close()
		v.bumDev = nil
		return errors.New("graceful restart: the copy device's link taken over is still pinned after its detach")
	}
	return nil
}

// takeOverBumCopyDevFirstLocked takes the copy device over before a TC
// program of this process starts on a device during a graceful restart (a
// device attached anew, or one whose XDP mode changed): that program's
// copies need the copy device, which TakeOverPrograms would only name later.
// Caller holds v.devMu.
func (v *Vinbero) takeOverBumCopyDevFirstLocked() {
	if v.bumDev == nil || !v.bumDev.taken {
		return
	}
	if err := v.takeOverBumCopyDevLocked(); err != nil {
		v.logger.Warn("graceful restart: taking the copy device over before a device's new TC program", zap.Error(err))
	}
}

// bumCopyDevDeleted forgets the copy device when its interface is deleted
// (device watch): the copies go back into their AC rather than to an
// ifindex a new interface may take.
func (v *Vinbero) bumCopyDevDeleted(ifindex int) bool {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	d := v.bumDev
	if d == nil || d.ifindex != ifindex {
		return false
	}
	v.bumDev = nil
	if err := v.nameBumCopyDev(0); err != nil {
		v.logger.Warn("send the tc BUM copies back into their AC", zap.Error(err))
	}
	if err := v.closeLink(d.tc, d.pinned); err != nil {
		v.logger.Warn("close the deleted copy device's tc link", zap.Error(err))
	}
	v.logger.Warn("the copy device was deleted: tc BUM copies are cloned back into their source AC until "+
		"vinberod restarts, and under generic XDP the copies of a tagged circuit's frames are lost",
		zap.String("copy_device", bumCopyDevName))
	return true
}

// bumCopyDevChanged follows a change of the copy device (device watch); see
// checkBumCopyDev.
func (v *Vinbero) bumCopyDevChanged(l netlink.Link) {
	v.checkBumCopyDev(l, false)
}

// checkBumCopyDev decides from l, the copy device's link, and, with
// readLink, from vinberod's TCX link on it, whether it can take the copies:
// not while it is down, carries an XDP program, has its peer in another
// namespace, or lost the TCX link. The TCX link is read under v.devMu, so a
// takeover cannot close or replace it meanwhile. The
// copies go back into their AC until it can again. An interface that holds
// the ifindex but is not the copy device (renamed, or deleted and the
// ifindex taken) is a deletion. The map is written until it holds what the
// device's state asks for, so a failed write is retried by the next change
// or sweep.
func (v *Vinbero) checkBumCopyDev(l netlink.Link, readLink bool) {
	v.devMu.Lock()
	d := v.bumDev
	if d == nil || d.ifindex != l.Attrs().Index {
		v.devMu.Unlock()
		return
	}
	if l.Attrs().Name != bumCopyDevName || l.Attrs().Alias != bumCopyDevAlias {
		v.devMu.Unlock()
		v.bumCopyDevDeleted(d.ifindex)
		return
	}
	defer v.devMu.Unlock()
	if readLink {
		ok, err := v.linkOps().bumCopyLinkAttached(d.tc, d.ifindex)
		if err != nil {
			v.logger.Warn("device watch: read the copy device's TCX link", zap.Error(err))
		} else {
			d.detached = !ok
		}
	}
	unusable := l.Attrs().Flags&net.FlagUp == 0 || bumCopyDevXDP(l) || l.Attrs().NetNsID >= 0 || d.detached
	if unusable != d.unusable {
		d.unusable = unusable
		if unusable {
			v.logger.Warn("the copy device is down, carries an XDP program, has its peer in another namespace or "+
				"lost vinberod's TCX link: tc BUM copies are cloned back into their source AC, where "+
				"under generic XDP the copies of a tagged circuit's frames are dropped by default-deny or taken "+
				"by the port's untagged circuit (for a QinQ frame, by the circuit of its inner tag)", zap.String("copy_device", bumCopyDevName))
		} else {
			v.logger.Info("the copy device takes the tc BUM copies again", zap.String("copy_device", bumCopyDevName))
		}
	}
	if d.taken {
		return // named once taken over
	}
	want := uint32(d.ifindex)
	if unusable {
		want = 0
	}
	if want == v.bumNamed {
		return
	}
	if err := v.nameBumCopyDev(want); err != nil {
		v.logger.Warn("name the copy device to the data plane", zap.Uint32("ifindex", want), zap.Error(err))
	}
}

// linkSetDowner is the part of *netlink.Handle that brings a link down.
type linkSetDowner interface {
	LinkSetDown(link netlink.Link) error
}

// bumCopyPeerChanged brings the copy device's peer, l, down again when
// something brought it up (device watch), through h, the watch's handle in
// its namespace.
func (v *Vinbero) bumCopyPeerChanged(h linkLookup, l netlink.Link) {
	if l.Type() != "veth" || l.Attrs().NetNsID >= 0 || l.Attrs().Flags&net.FlagUp == 0 {
		return
	}
	v.devMu.Lock()
	peer := v.bumDev != nil && v.bumDev.ifindex == l.Attrs().ParentIndex
	v.devMu.Unlock()
	if !peer {
		return
	}
	v.logger.Warn("the copy device's peer was brought up: bringing it down again", zap.String("peer", l.Attrs().Name))
	sd, ok := h.(linkSetDowner)
	if !ok {
		return
	}
	if err := sd.LinkSetDown(l); err != nil {
		v.logger.Warn("keep the copy device's peer down", zap.Error(err))
	}
}

// sweepBumCopyDev checks the copy device in the device watch's sweep, which
// catches a deletion or a change the subscription missed.
func (v *Vinbero) sweepBumCopyDev(h linkLookup) {
	v.devMu.Lock()
	ifindex := 0
	if v.bumDev != nil {
		ifindex = v.bumDev.ifindex
	} else if v.bumNamed != 0 {
		// The clear after a deletion failed: retry it.
		if err := v.nameBumCopyDev(0); err != nil {
			v.logger.Warn("send the tc BUM copies back into their AC", zap.Error(err))
		}
	}
	v.devMu.Unlock()
	if ifindex == 0 {
		return
	}
	l, err := h.LinkByIndex(ifindex)
	switch {
	case errors.As(err, &netlink.LinkNotFoundError{}):
		v.bumCopyDevDeleted(ifindex)
	case err != nil:
		v.logger.Warn("device watch: look up the copy device", zap.Error(err))
	default:
		v.checkBumCopyDev(l, true)
		if l.Attrs().NetNsID < 0 {
			if p, err := h.LinkByIndex(l.Attrs().ParentIndex); err == nil {
				v.bumCopyPeerChanged(h, p)
			}
		}
	}
}

// isBumCopyDevLocked reports whether ifindex is a copy device, which
// DeviceService does not attach: this process's, or one another vinberod in
// the namespace marked, under whatever name it was asked for. Another
// interface named vinbero-bum is attached as before. Caller holds v.devMu.
func (v *Vinbero) isBumCopyDevLocked(ifindex int) bool {
	if v.bumDev != nil && v.bumDev.ifindex == ifindex {
		return true
	}
	return v.linkOps().bumCopyDevMarked(ifindex)
}

// closeBumCopyDevLocked closes the copy device's link after the devices'
// links (closeAllDevices). A pinned link stays attached for the next
// process (graceful restart). An unpinned one detaches, and the copies of
// the programs that stay attached go back into their AC first. Without
// graceful restart the device goes too. Caller holds v.devMu.
func (v *Vinbero) closeBumCopyDevLocked() error {
	d := v.bumDev
	if d == nil {
		return nil
	}
	v.bumDev = nil
	var errs []error
	if !d.pinned {
		if err := v.nameBumCopyDev(0); err != nil {
			errs = append(errs, err)
		}
	}
	if err := v.closeLink(d.tc, false); err != nil {
		errs = append(errs, fmt.Errorf("close TC link of %s: %w", bumCopyDevName, err))
	}
	if v.pins == nil {
		if err := v.linkOps().removeBumCopyDev(d.ifindex); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", bumCopyDevName, err))
		}
	}
	return errors.Join(errs...)
}
