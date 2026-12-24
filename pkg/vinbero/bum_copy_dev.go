package vinbero

import (
	"errors"
	"fmt"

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
// vinberod marks the device it makes with an interface alias, and reuses or
// deletes only a veth that carries it and no XDP program.
const (
	bumCopyDevName  = "vinbero-bum"
	bumCopyPeerName = "vinbero-bum-p"
	bumCopyDevAlias = "vinberod tc BUM copy device"
)

// bumCopyDev is the copy device and the TCX link of vinbero_tc_ingress on
// it. taken marks a link an earlier process pinned and this one took over
// (graceful restart); pinned that the link stays attached when the process
// stops.
type bumCopyDev struct {
	ifindex int
	tc      link.Link
	taken   bool
	pinned  bool
}

// bumCopyDev returns the copy device's ifindex, making the veth pair when
// there is none, and brings it up. created reports a pair made here, which
// the caller removes again when the rest of the setup fails.
func (k kernelLinkOps) bumCopyDev() (ifindex int, created bool, err error) {
	l, err := netlink.LinkByName(bumCopyDevName)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: bumCopyDevName}, PeerName: bumCopyPeerName}
		if err := netlink.LinkAdd(veth); err != nil {
			return 0, false, fmt.Errorf("add veth %s: %w", bumCopyDevName, err)
		}
		if l, err = netlink.LinkByName(bumCopyDevName); err == nil {
			created = true
			err = netlink.LinkSetAlias(l, bumCopyDevAlias)
			l.Attrs().Alias = bumCopyDevAlias
		}
		if err != nil {
			_ = netlink.LinkDel(veth)
			return 0, false, fmt.Errorf("set up veth %s: %w", bumCopyDevName, err)
		}
	} else if err != nil {
		return 0, false, fmt.Errorf("look up %s: %w", bumCopyDevName, err)
	}
	if err := ownBumCopyDev(l); err != nil {
		return 0, false, err
	}
	if err := netlink.LinkSetUp(l); err != nil {
		if created {
			_ = netlink.LinkDel(l)
		}
		return 0, false, fmt.Errorf("set %s up: %w", bumCopyDevName, err)
	}
	return l.Attrs().Index, created, nil
}

// ownBumCopyDev refuses a device of the copy device's name that vinberod
// did not make, or that carries an XDP program, which the copies must not
// pass.
func ownBumCopyDev(l netlink.Link) error {
	if l.Type() != "veth" || l.Attrs().Alias != bumCopyDevAlias {
		return fmt.Errorf("%s exists and is not the copy device vinberod makes (a %s device, alias %q)",
			bumCopyDevName, l.Type(), l.Attrs().Alias)
	}
	if x := l.Attrs().Xdp; x != nil && x.Attached {
		return fmt.Errorf("%s carries an XDP program", bumCopyDevName)
	}
	return nil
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
			"dropped by default-deny or taken by the port's untagged circuit",
			zap.String("copy_device", bumCopyDevName), zap.Error(err))
	}
}

// openBumCopyDevErrLocked is openBumCopyDevLocked. A link taken over from
// an earlier process still runs its program, with its maps: the device is
// named to the data plane once this process's program runs on it
// (takeOverBumCopyDevLocked), and until then the copies of this process's
// TC programs go back into their AC. Caller holds v.devMu.
func (v *Vinbero) openBumCopyDevErrLocked() error {
	ops := v.linkOps()
	ifindex, created, err := ops.bumCopyDev()
	if err != nil {
		return err
	}
	l, taken, pinned, err := v.openLink(pinTCX, ifindex, "", func() bool { return true }, func() (link.Link, error) {
		return ops.attachTC(ifindex)
	})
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

// nameBumCopyDev writes the copy device's ifindex for the data plane; 0
// sends the copies back into their AC.
func (v *Vinbero) nameBumCopyDev(ifindex uint32) error {
	if v.mapOps == nil {
		return nil
	}
	return v.mapOps.SetTCBumCopyDevice(ifindex)
}

// takeOverBumCopyDevLocked puts this process's TC program on the copy
// device's link taken over from an earlier process, then names the device
// to the data plane. When the replacement fails, the link is detached and
// attached anew; when that fails too, the copies stay in their AC. Caller
// holds v.devMu.
func (v *Vinbero) takeOverBumCopyDevLocked() error {
	d := v.bumDev
	if d == nil || !d.taken {
		return nil
	}
	err := v.linkOps().replace(d.tc, pinTCX)
	if err == nil {
		d.taken = false
		return v.nameBumCopyDev(uint32(d.ifindex))
	}
	v.logger.Warn("graceful restart: replacing the TC program of the copy device failed; attaching it again",
		zap.String("device", bumCopyDevName), zap.Error(err))
	// Not named to the data plane yet (openBumCopyDevErrLocked): the
	// copies are in their AC meanwhile.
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

// isBumCopyDevLocked reports whether ifindex is the copy device, which
// DeviceService does not attach. Caller holds v.devMu.
func (v *Vinbero) isBumCopyDevLocked(ifindex int) bool {
	return v.bumDev != nil && v.bumDev.ifindex == ifindex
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
