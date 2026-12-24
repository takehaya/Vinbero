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
const (
	bumCopyDevName  = "vinbero-bum"
	bumCopyPeerName = "vinbero-bum-p"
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
// there is none, and brings it up.
func (k kernelLinkOps) bumCopyDev() (int, error) {
	l, err := netlink.LinkByName(bumCopyDevName)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		err = netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: bumCopyDevName}, PeerName: bumCopyPeerName})
		if err != nil {
			return 0, fmt.Errorf("add veth %s: %w", bumCopyDevName, err)
		}
		l, err = netlink.LinkByName(bumCopyDevName)
	}
	if err != nil {
		return 0, fmt.Errorf("look up %s: %w", bumCopyDevName, err)
	}
	if l.Type() != "veth" {
		return 0, fmt.Errorf("%s is a %s device, not the veth vinberod makes", bumCopyDevName, l.Type())
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return 0, fmt.Errorf("set %s up: %w", bumCopyDevName, err)
	}
	return l.Attrs().Index, nil
}

func (k kernelLinkOps) removeBumCopyDev(ifindex int) error {
	l, err := netlink.LinkByIndex(ifindex)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up the copy device: %w", err)
	}
	if l.Attrs().Name != bumCopyDevName || l.Type() != "veth" {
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

func (v *Vinbero) openBumCopyDevErrLocked() error {
	ops := v.linkOps()
	ifindex, err := ops.bumCopyDev()
	if err != nil {
		return err
	}
	l, taken, pinned, err := v.openLink(pinTCX, ifindex, "", func() bool { return true }, func() (link.Link, error) {
		return ops.attachTC(ifindex)
	})
	if err != nil {
		return fmt.Errorf("attach TC program to %s: %w", bumCopyDevName, err)
	}
	v.bumDev = &bumCopyDev{ifindex: ifindex, tc: l, taken: taken, pinned: pinned}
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
// device's link taken over from an earlier process. When that fails, the
// link is detached and attached anew; when that fails too, the copies go
// back into their AC. Caller holds v.devMu.
func (v *Vinbero) takeOverBumCopyDevLocked() error {
	d := v.bumDev
	if d == nil || !d.taken {
		return nil
	}
	err := v.linkOps().replace(d.tc, pinTCX)
	if err == nil {
		d.taken = false
		return nil
	}
	v.logger.Warn("graceful restart: replacing the TC program of the copy device failed; attaching it again",
		zap.String("device", bumCopyDevName), zap.Error(err))
	if nerr := v.nameBumCopyDev(0); nerr != nil {
		v.logger.Warn("graceful restart: sending the tc BUM copies back into their AC", zap.Error(nerr))
	}
	if cerr := v.closeLink(d.tc, true); cerr != nil {
		v.logger.Warn("graceful restart: detaching the copy device's link taken over", zap.Error(cerr))
	}
	v.bumDev = nil
	if oerr := v.openBumCopyDevErrLocked(); oerr != nil {
		return fmt.Errorf("graceful restart: the copy device %s could not be attached again: %w", bumCopyDevName, oerr)
	}
	return nil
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
