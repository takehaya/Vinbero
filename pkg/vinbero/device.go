package vinbero

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// Errors AttachDevice / DetachDevice return; the RPC layer maps them to
// status codes.
var (
	// ErrNoInterface: no network interface has the requested name.
	ErrNoInterface = errors.New("no such interface")
	// ErrNotAttached: the device is not on the data plane.
	ErrNotAttached = errors.New("device is not attached")
	// ErrModeConflict: the device is attached in a different XDP mode.
	ErrModeConflict = errors.New("device is attached in another mode")
	// ErrConfigDevice: the device comes from internal.devices, which owns it.
	ErrConfigDevice = errors.New("device is declared in internal.devices")
	// ErrInvalidMode: the XDP mode is not one config.ConvToStrXDPAttachMode knows.
	ErrInvalidMode = errors.New("invalid XDP mode")
	// ErrReservedDevice: the device is vinberod's own (the tc BUM copy
	// device, bum_copy_dev.go).
	ErrReservedDevice = errors.New("device is reserved by vinberod")
)

// Device describes one interface the data plane is attached to.
type Device struct {
	Name    string
	Ifindex int
	// Mode is the XDP attach mode in config spelling ("driver", "generic", ...).
	Mode string
	// Config is true for an internal.devices entry. Those are attached at
	// boot from the config file and are not persisted in the state file.
	Config bool
	// RxVlan is what the device's RX VLAN offload is since the attach or
	// the device watch's last look (rx_vlan.go).
	RxVlan RxVlanOffload
}

// deviceAttachment is an attached device and the two links that put it on
// the data plane: the XDP entry program and the TCX ingress program (BUM).
// xdpTaken / tcTaken mark a link an earlier process pinned and this one took
// over (graceful restart): it still runs the earlier process's program until
// TakeOverPrograms replaces it.
type deviceAttachment struct {
	Device
	xdp      link.Link
	tc       link.Link
	xdpTaken bool
	tcTaken  bool
	// kept: both links are pinned (graceful restart), so the device stays
	// on the data plane when the daemon stops.
	kept bool
	// formerNames are the names the device had before renames vinberod
	// followed (Vinbero.formerNames).
	formerNames     []string
	ingressRevision uint64
}

// deviceLinkOps is the kernel surface of a device attach. Tests replace it.
type deviceLinkOps interface {
	ifindex(name string) (int, error)
	// name returns the name interface ifindex has now; ErrNoInterface
	// when there is none.
	name(ifindex int) (string, error)
	// links returns every interface, name to ifindex, in one dump.
	links() (map[string]int, error)
	attachXDP(ifindex int, flags link.XDPAttachFlags) (link.Link, error)
	attachTC(ifindex int) (link.Link, error)
	// replace puts this process's program of kind (pinXDP, pinTCX) on l, a
	// link an earlier process attached.
	replace(l link.Link, kind string) error
	// bumCopyDev returns the ifindex of the device the tc BUM copies are
	// cloned into (bum_copy_dev.go), making it when there is none; created
	// reports that it did.
	bumCopyDev() (ifindex int, created bool, err error)
	// bumCopyDevPrograms counts the TCX programs on the copy device's
	// ingress.
	bumCopyDevPrograms(ifindex int) (int, error)
	// bumCopyDevMarked reports whether ifindex is a copy device vinberod
	// marked, this process's or another's.
	bumCopyDevMarked(ifindex int) bool
	// bumCopyLinkAttached reports whether the TCX link l is still attached
	// to ifindex.
	bumCopyLinkAttached(l link.Link, ifindex int) (bool, error)
	// removeBumCopyDev deletes the copy device at ifindex.
	removeBumCopyDev(ifindex int) error
	// xdpLinkOn reports whether the XDP link l is still on ifindex.
	xdpLinkOn(l link.Link, ifindex int) (bool, error)
}

type kernelLinkOps struct{ v *Vinbero }

// ifindex resolves primary names without rtnl_lock via sysfs + SIOCGIFNAME and
// falls back to one RTM_GETLINK request for altnames or unmounted sysfs.
func (k kernelLinkOps) ifindex(name string) (int, error) {
	if idx, ok := vrf.ResolveIfindexByName(name); ok {
		return int(idx), nil
	}
	l, err := netlink.LinkByName(name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return 0, fmt.Errorf("%w: %s", ErrNoInterface, name)
	}
	if err != nil {
		return 0, fmt.Errorf("look up interface %s: %w", name, err)
	}
	return l.Attrs().Index, nil
}

// name asks with SIOCGIFNAME, which takes no rtnl_lock.
func (k kernelLinkOps) name(ifindex int) (string, error) {
	n, err := vrf.IfindexName(uint32(ifindex))
	if errors.Is(err, unix.ENODEV) {
		return "", fmt.Errorf("%w: ifindex %d", ErrNoInterface, ifindex)
	}
	if err != nil {
		return "", fmt.Errorf("look up interface %d: %w", ifindex, err)
	}
	return n, nil
}

// xdpLinkOn reads the link: the kernel reports ifindex 0 for an XDP link
// whose interface was deleted.
func (k kernelLinkOps) xdpLinkOn(l link.Link, ifindex int) (bool, error) {
	info, err := l.Info()
	if err != nil {
		return false, fmt.Errorf("read the XDP link of ifindex %d: %w", ifindex, err)
	}
	xdp := info.XDP()
	return xdp != nil && int(xdp.Ifindex) == ifindex, nil
}

func (k kernelLinkOps) links() (map[string]int, error) {
	return linkIndexes(netlink.LinkList())
}

func linkIndexes(links []netlink.Link, err error) (map[string]int, error) {
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	out := make(map[string]int, len(links))
	for _, l := range links {
		out[l.Attrs().Name] = l.Attrs().Index
	}
	return out, nil
}

func (k kernelLinkOps) attachXDP(ifindex int, flags link.XDPAttachFlags) (link.Link, error) {
	return link.AttachXDP(link.XDPOptions{
		Program:   k.v.obj.VinberoMain,
		Interface: ifindex,
		Flags:     flags,
	})
}

func (k kernelLinkOps) attachTC(ifindex int) (link.Link, error) {
	return link.AttachTCX(link.TCXOptions{
		Program:   k.v.obj.VinberoTcIngress,
		Attach:    ebpf.AttachTCXIngress,
		Interface: ifindex,
	})
}

func (k kernelLinkOps) replace(l link.Link, kind string) error {
	if kind == pinXDP {
		return l.Update(k.v.obj.VinberoMain)
	}
	return l.Update(k.v.obj.VinberoTcIngress)
}

func (v *Vinbero) linkOps() deviceLinkOps {
	if v.devOps != nil {
		return v.devOps
	}
	return kernelLinkOps{v}
}

// resolveMode returns the config spelling and the attach flags of an XDP
// mode; "" selects internal.bpf.device_mode.
func (v *Vinbero) resolveMode(mode string) (string, link.XDPAttachFlags, error) {
	if mode == "" {
		mode = v.cfg.InternalConfig.BpfOptions.DeviceMode
	}
	flags, err := config.ConvToStrXDPAttachMode(mode)
	if err != nil {
		return "", 0, fmt.Errorf("%w %q (want generic, driver or offload)", ErrInvalidMode, mode)
	}
	return mode, flags, nil
}

// AttachConfigDevices attaches every internal.devices entry, in the mode
// internal.bpf.device_mode names. A failure is fatal for the boot, as it
// was before devices could be attached at runtime. An invalid
// internal.bpf.device_mode fails the boot even with no internal.devices:
// it is the default of every runtime attach.
func (v *Vinbero) AttachConfigDevices() error {
	if _, _, err := v.resolveMode(""); err != nil {
		return fmt.Errorf("internal.bpf.device_mode: %w", err)
	}
	if v.bumSync != nil {
		// From here on a device joining bum_tx_map waits for the NAPI
		// polls in flight (native XDP).
		v.bumSync.SetLive()
	}
	v.devMu.Lock()
	defer v.devMu.Unlock()
	v.detachLeftoverLinksLocked()
	// Before the devices: their TC programs clone the BUM copies into it.
	v.openBumCopyDevLocked()
	for _, dev := range v.devices {
		if _, err := v.attachLocked(dev.Name, ""); err != nil {
			return err
		}
	}
	return nil
}

// AttachDevice puts an interface on the data plane at runtime and records
// it in the state file, so a daemon restart attaches it again. mode ""
// selects internal.bpf.device_mode. Attaching a device that is already
// attached in the same mode succeeds, also under another name of its
// interface (an altname, or the name it was renamed to): it returns the
// attachment there is, under its name. The XDP link is read to confirm it is
// still on the interface; when the interface was deleted and another took its
// name and ifindex, the new one is attached instead.
//
// A failure to write the state file is returned, but the attach is kept:
// a retry is idempotent and writes the state again.
//
// The state file is waited for after devMu is let go, so the attaches and
// detaches made meanwhile share its next write (netresource's group commit);
// the call still returns once the record is on disk.
func (v *Vinbero) AttachDevice(name, mode string) (Device, error) {
	v.devMu.Lock()
	a, err := v.attachLocked(name, mode)
	if err != nil || a.Config || v.resMgr == nil {
		// No record of its own, but the attach may have followed a rename.
		// The device watch renames a under devMu: copy it before letting go.
		var d Device
		if err == nil {
			d = a.Device
		}
		synced := v.stateSynced()
		v.devMu.Unlock()
		if serr := synced(); serr != nil {
			v.logger.Warn("persist state after following a renamed device", zap.Error(serr))
		}
		return d, err
	}
	d := a.Device
	saved := v.resMgr.AddDeviceLater(a.Name, a.Mode)
	v.devMu.Unlock()
	return d, saved()
}

// attachOnceLocked attaches TCX and XDP to name as a pair (see openLinks): if
// the XDP attach fails, the TCX link is closed again so no half-attached
// device is left.
// An internal.devices entry always uses internal.bpf.device_mode, the mode
// the next start attaches it in. Caller holds v.devMu.
func (v *Vinbero) attachOnceLocked(name, mode string, restoreMember bool) (*deviceAttachment, error) {
	mode, flags, err := v.resolveMode(mode)
	if err != nil {
		return nil, err
	}
	deviceMode := v.cfg.InternalConfig.BpfOptions.DeviceMode
	fromConfig := v.isConfigDevice(name)
	if fromConfig && mode != deviceMode {
		return nil, fmt.Errorf("%w: %s is declared in internal.devices, which attaches it in %s mode",
			ErrModeConflict, name, deviceMode)
	}
	// xdp BUM is built for one XDP mode: native XDP carries the replication
	// plan in frame metadata, which generic XDP drops on redirect, and
	// generic XDP finds it per CPU, which native XDP's bulk queues break.
	if mode != deviceMode && v.cfg.Setting.L2.AnyXDP() {
		return nil, fmt.Errorf("%w: %s requested in %s mode, but settings.l2.bum_mode xdp needs every device in internal.bpf.device_mode (%s)",
			ErrModeConflict, name, mode, deviceMode)
	}
	ops := v.linkOps()
	ifindex, err := ops.ifindex(name)
	if err != nil {
		return nil, err
	}
	if v.isBumCopyDevLocked(ifindex) {
		return nil, fmt.Errorf("%w: %s is the device vinberod sends the tc BUM copies through, which must not carry XDP",
			ErrReservedDevice, name)
	}
	if a, ok := v.attached[name]; ok {
		switch {
		case a.Ifindex != ifindex:
			// Another interface has the name now: a's was renamed, or deleted
			// and a new one took its name.
			if err := v.vacateNameLocked(a); err != nil {
				return nil, err
			}
		default:
			on, err := v.linkOnLocked(a)
			if err != nil || on {
				// A failed read keeps the attachment: a lookup that says
				// nothing about the link must not take a working device off
				// the data plane.
				if a.Mode != mode {
					return nil, fmt.Errorf("%w: %s is attached in %s mode, requested %s (detach it first)", ErrModeConflict, name, a.Mode, mode)
				}
				return a, nil
			}
			// The name and ifindex are the same, but a's XDP link is off
			// them: the interface was deleted and another took its name and
			// ifindex. Attach the new one.
			v.dropLocked(a, "interface is gone; another interface has its name and ifindex")
		}
	}
	if a, ok := v.byIfindex[ifindex]; ok {
		if same, err := v.sameInterfaceLocked(a, name, mode); same != nil || err != nil {
			return same, err
		}
	}

	a := &deviceAttachment{Device: Device{Name: name, Ifindex: ifindex, Mode: mode, Config: fromConfig}}
	if err := v.checkIngressLocked(a, restoreMember); err != nil {
		return nil, err
	}
	// Before XDP sees the first frame. A driver may rebuild its rings for
	// the change. A failed attach turns back on what this one turned off.
	var turned []string
	a.RxVlan, turned = v.applyRxVlanLocked(name, ifindex, rxVlanNew)
	if err := v.openLinks(a, flags); err != nil {
		if len(turned) > 0 {
			v.undoRxVlanLocked(name, ifindex, turned)
		}
		return nil, err
	}
	v.putAttachedLocked(a)
	v.markNativeIngressLocked(a, true)
	delete(v.uncertainAttach, name)
	v.logger.Info("Attached device", zap.String("device", name), zap.Int("ifindex", ifindex),
		zap.String("mode", mode), zap.Bool("config", fromConfig), zap.Bool("taken_over", a.xdpTaken || a.tcTaken),
		zap.Stringer("rx_vlan_offload", a.RxVlan))
	return a, nil
}

// sameInterfaceLocked answers an attach under name of a's interface, which
// a has under another name: name is an altname of it, or the name it was
// renamed to, which a then follows. A second attachment would take over the
// links a pinned (graceful restart), and a detach of either would leave the
// other's. When a's interface is gone and another took its ifindex, a is
// dropped and nil returned, for an attach anew. Caller holds v.devMu.
func (v *Vinbero) sameInterfaceLocked(a *deviceAttachment, name, mode string) (*deviceAttachment, error) {
	f := newDeviceFollow(v.linkOps())
	alive, err := v.followLocked(a, f)
	if err != nil {
		v.logger.Debug("look up an attached interface", zap.String("device", a.Name), zap.Error(err))
	} else if !alive {
		v.dropLocked(a, "interface is gone; another interface has its ifindex")
		f.forget(a)
	}
	_ = v.saveFollowLocked(f) // the caller waits for the state file
	if !alive && err == nil {
		return nil, nil
	}
	if a.Mode != mode {
		return nil, fmt.Errorf("%w: %s is attached as %s in %s mode, requested %s (detach it first)",
			ErrModeConflict, name, a.Name, a.Mode, mode)
	}
	if a.Name != name {
		v.logger.Info("Device is already attached under another name of its interface",
			zap.String("requested", name), zap.String("device", a.Name), zap.Int("ifindex", a.Ifindex))
	}
	return a, nil
}

// attachedAsLocked returns the attachment of the interface name names: the
// one under name, unless another interface has the name now (the one
// attached was renamed, which it then follows, or deleted), or the one
// whose interface name is another name of. With no interface of the name,
// it is the one under name, as before a rename could be followed, or the
// one whose interface had the name before a rename vinberod followed: a
// detach under the old name takes the port off the data plane. Caller
// holds v.devMu and waits for the state file (stateSynced).
func (v *Vinbero) attachedAsLocked(name string) (*deviceAttachment, bool, error) {
	ifindex, err := v.linkOps().ifindex(name)
	a, ok := v.attached[name]
	if ok && (err != nil || a.Ifindex == ifindex) {
		return a, true, nil
	}
	if err != nil {
		a, ok = v.formerNames[name]
		return a, ok && errors.Is(err, ErrNoInterface), nil
	}
	if ok {
		if err := v.vacateNameLocked(a); err != nil {
			return nil, false, err
		}
	}
	a, ok = v.byIfindex[ifindex]
	if ok {
		// Under the name the interface has now, which a retry names.
		f := newDeviceFollow(v.linkOps())
		if _, err := v.followLocked(a, f); err != nil {
			v.logger.Debug("look up an attached interface", zap.String("device", a.Name), zap.Error(err))
		}
		_ = v.saveFollowLocked(f)
	}
	return a, ok, nil
}

// openLinks puts the XDP and TCX programs on a's interface as a pair, TCX
// first: vinbero_main hands some packets to vinbero_tc_ingress through
// metadata and XDP_PASS (core/decap_meta.h), and a handed-over packet that
// finds no TC program is routed by the kernel instead (a decapsulated VRF
// packet in the ingress port's main table). TCX without XDP is the lesser
// state, the one a detach passes through: nothing on the port writes
// metadata, and only a frame another XDP program redirected in with its own
// metadata, which vinbero_main would have cleared, reaches the TC program
// with any. If the XDP link fails, the TCX link is detached again so no
// half-attached device is left.
//
// Under graceful restart (v.pins) a link an earlier process pinned for the
// interface is taken over, and a new one is pinned; a new XDP link only once
// the TCX link is pinned. Both links stay attached across a stop, or neither
// does: when one could not be pinned, the other is unpinned too, and the
// device detaches when the daemon stops. A daemon that dies between the two
// pins leaves the TCX link pinned alone; the next start takes it over and
// attaches the XDP link. A new XDP link next to a taken-over TCX link (that
// case, or an XDP mode change) gets this process's TC program first, so the
// two always come from the same process; when that replacement fails, the
// TCX link is detached and attached anew, as a failed takeover does.
func (v *Vinbero) openLinks(a *deviceAttachment, flags link.XDPAttachFlags) error {
	ops := v.linkOps()
	var err error
	var xdpPinned, tcPinned bool
	a.tc, a.tcTaken, tcPinned, err = v.openTC(a)
	if err != nil {
		if v.pins != nil {
			v.markUncertainAttachLocked(a.Name, uint32(a.Ifindex))
		}
		return fmt.Errorf("attach TC program to device %s: %w", a.Name, err)
	}
	a.xdp, a.xdpTaken, xdpPinned, err = v.openLink(pinXDP, a.Ifindex, a.Mode, func() bool { return tcPinned }, func() (link.Link, error) {
		if err := v.ownTakenTC(a, &tcPinned); err != nil {
			return nil, err
		}
		// RX VLAN and TC setup may have taken time. Check the port again.
		if err := v.checkIngressLocked(a, false); err != nil {
			return nil, err
		}
		return ops.attachXDP(a.Ifindex, flags)
	})
	if err != nil {
		if v.pins != nil {
			v.markUncertainAttachLocked(a.Name, uint32(a.Ifindex))
		}
		// A taken-over TCX link stays as the earlier run left it, pinned
		// and running; a new one is detached.
		if a.tc == nil {
			return fmt.Errorf("attach XDP program to device %s: %w", a.Name, err)
		}
		if cerr := v.closeLink(a.tc, v.pins != nil && !a.tcTaken); cerr != nil {
			v.logger.Warn("rollback: close TC link", zap.String("device", a.Name), zap.Error(cerr))
		}
		return fmt.Errorf("attach XDP program to device %s: %w", a.Name, err)
	}
	v.unpinHalf(a, xdpPinned, tcPinned)
	a.kept = xdpPinned && tcPinned
	return nil
}

// openTC takes over or attaches a's TCX link (see openLink).
func (v *Vinbero) openTC(a *deviceAttachment) (link.Link, bool, bool, error) {
	ops := v.linkOps()
	return v.openLink(pinTCX, a.Ifindex, "", func() bool { return true }, func() (link.Link, error) {
		v.takeOverBumCopyDevFirstLocked()
		return ops.attachTC(a.Ifindex)
	})
}

// ownTakenTC puts this process's program on a's TCX link when it was taken
// over from an earlier process, before a new XDP link joins it. It reads
// the maps this process has not written yet, as the new XDP program does.
// When the program cannot be replaced, the link is detached and a new one
// attached (and pinned, which *tcPinned reports), as reattachLocked does
// for a failed takeover.
func (v *Vinbero) ownTakenTC(a *deviceAttachment, tcPinned *bool) error {
	if !a.tcTaken {
		return nil
	}
	v.takeOverBumCopyDevFirstLocked()
	err := v.linkOps().replace(a.tc, pinTCX)
	if err == nil {
		a.tcTaken = false
		return nil
	}
	v.logger.Warn("graceful restart: replacing the TC program before attaching XDP failed; attaching it again",
		zap.String("device", a.Name), zap.Error(err))
	if err := v.closeLink(a.tc, true); err != nil {
		return fmt.Errorf("graceful restart: detach the TCX link taken over: %w", err)
	}
	a.tc, a.tcTaken = nil, false
	l, taken, pinned, err := v.openTC(a)
	if err != nil {
		return err
	}
	if taken {
		_ = l.Close()
		return errors.New("graceful restart: the TCX link taken over is still pinned after its detach")
	}
	a.tc, *tcPinned = l, pinned
	return nil
}

// unpinHalf unpins the one link of a that is pinned when the other is not,
// so the pair detaches together when the daemon stops.
func (v *Vinbero) unpinHalf(a *deviceAttachment, xdpPinned, tcPinned bool) {
	if xdpPinned == tcPinned {
		return
	}
	l := a.tc
	if xdpPinned {
		l = a.xdp
	}
	if err := l.Unpin(); err != nil {
		v.logger.Warn("graceful restart: unpinning the other link of a device not fully pinned",
			zap.String("device", a.Name), zap.Error(err))
		return
	}
	v.logger.Warn("graceful restart: the device detaches when the daemon stops", zap.String("device", a.Name))
}

// openLink takes over the pinned link of kind for ifindex, or attaches one
// and, if pinNew says so once it is attached, pins it, and reports whether it is taken over and
// whether it is pinned. Without v.pins it only attaches. A pinned link that cannot be read
// fails the attach: a new TCX link would run next to it, and a new XDP link
// cannot be attached under it. A link that cannot be pinned stays attached
// unpinned, with a warning.
func (v *Vinbero) openLink(kind string, ifindex int, mode string, pinNew func() bool, attach func() (link.Link, error)) (link.Link, bool, bool, error) {
	if v.pins == nil {
		l, err := attach()
		return l, false, false, err
	}
	l, ok, err := v.pins.take(kind, ifindex, mode)
	if err != nil {
		if ok {
			_ = l.Close()
		}
		return nil, false, false, fmt.Errorf("graceful restart: a %s link pinned for ifindex %d cannot be taken over "+
			"(remove its pin under %s to attach anew): %w", kind, ifindex, v.linkPinDir, err)
	}
	if ok {
		return l, true, true, nil
	}
	if l, err = attach(); err != nil {
		return nil, false, false, err
	}
	if !pinNew() {
		v.logger.Warn("graceful restart: link not pinned, as the other link of the device is not",
			zap.String("link", kind), zap.Int("ifindex", ifindex))
		return l, false, false, nil
	}
	if err := v.pins.pin(l, kind, ifindex, mode); err != nil {
		v.logger.Warn("graceful restart: link not pinned", zap.String("link", kind), zap.Int("ifindex", ifindex), zap.Error(err))
		return l, false, false, nil
	}
	return l, false, true, nil
}

// closeLink closes l. With unpin its pin goes first, so the link detaches;
// without, a pinned link stays attached after the close.
func (v *Vinbero) closeLink(l link.Link, unpin bool) error {
	if unpin {
		return release(l)
	}
	return l.Close()
}

// DetachDevice takes a runtime-attached device off the data plane and out
// of the state file. A device whose interface is already gone detaches
// successfully. internal.devices entries are refused: the config file owns
// them and would attach them again on the next start.
//
// A device that is not attached but still recorded in the state file (an
// earlier detach whose state write failed, or an entry the restart could
// not attach) loses its record, so a retried detach converges.
//
// A name that is another name of an attached interface (an altname, or the
// name it was renamed to) detaches that device, as the attach under it
// returned it.
//
// Like AttachDevice, it waits for the state file after letting go of devMu.
func (v *Vinbero) DetachDevice(name string) error {
	v.devMu.Lock()
	detached, closeErr, saved, err := v.detachLocked(name)
	v.devMu.Unlock()
	if err != nil {
		if serr := saved(); serr != nil {
			v.logger.Warn("persist state after following a renamed device", zap.Error(serr))
		}
		return err
	}
	persistErr := saved()
	if persistErr != nil {
		v.devMu.Lock()
		// An attach of the name since has a record of its own: only a
		// name still detached has a detach to save again.
		if _, again := v.attached[detached]; !again {
			v.markUnsaved(detached)
		}
		v.devMu.Unlock()
	}
	return errors.Join(closeErr, persistErr)
}

// detachLocked takes the device off the data plane and drops its record in
// memory. It returns the error of closing its links and the wait for the
// state file; err ends the detach at once. A device that is not attached is
// handled by detachRecordLocked, which writes under devMu (a rare retry);
// its wait is for the changes made so far, since the attachment may have
// gone with a detach or the link watcher whose write is still on its way.
// detached is the name of the device detached (attachedAsLocked), name
// when none was attached. The caller holds devMu.
func (v *Vinbero) detachLocked(name string) (detached string, closeErr error, saved func() error, err error) {
	done := func() error { return nil }
	a, ok, err := v.attachedAsLocked(name)
	if err != nil {
		return name, nil, done, err
	}
	if !ok {
		if err := v.detachRecordLocked(name); err != nil {
			return name, nil, done, err
		}
		return name, nil, v.stateSynced(), nil
	}
	if a.Config {
		return a.Name, nil, v.stateSynced(), fmt.Errorf("%w: %s (remove it from the config file and restart)", ErrConfigDevice, name)
	}
	name = a.Name
	// The links are closed even when Close reports an error, so the record
	// goes either way: keeping it would only make the next detach fail.
	// On any close/unpin error — even if the old name is gone (e.g. the
	// interface was renamed before detach) — remember the ifindex as
	// uncertain so callers do not assume the kernel XDP link is detached.
	var rawErr error
	closeErr, rawErr = v.closeLinks(a)
	v.markNativeIngressLocked(a, false)
	v.restoreRxVlanLocked(name, a.Ifindex)
	v.removeAttachedLocked(a)
	if rawErr != nil {
		v.markUncertainAttachLocked(name, uint32(a.Ifindex))
	} else {
		delete(v.uncertainAttach, name)
		if v.ingress != nil {
			v.ingress.mgr.DeviceDetached(uint32(a.Ifindex))
		}
	}
	v.logger.Info("Detached device", zap.String("device", name))
	saved = done
	if v.resMgr != nil {
		saved = v.resMgr.RemoveDevicesLater(name)
	}
	return name, closeErr, saved, nil
}

func (v *Vinbero) markUnsaved(name string) {
	if v.unsaved == nil {
		v.unsaved = make(map[string]bool)
	}
	v.unsaved[name] = true
}

// detachRecordLocked handles a detach of a device that is not attached. A
// record the state still holds (an entry the restart could not attach) is
// removed; a detach whose state write failed writes the state again. A name
// with no interface succeeds: the link watcher may already have forgotten
// the attachment of a deleted interface. Otherwise the device is not
// attached. Caller holds v.devMu.
func (v *Vinbero) detachRecordLocked(name string) error {
	if v.resMgr == nil {
		return v.notAttached(name)
	}
	if slices.ContainsFunc(v.resMgr.ListDevices(), func(d netresource.ManagedDevice) bool { return d.Name == name }) {
		if err := v.resMgr.RemoveDevices(name); err != nil {
			v.markUnsaved(name)
			return err
		}
		delete(v.unsaved, name)
		return nil
	}
	if v.unsaved[name] {
		if err := v.resMgr.Save(); err != nil {
			return err
		}
		delete(v.unsaved, name)
		return nil
	}
	return v.notAttached(name)
}

func (v *Vinbero) notAttached(name string) error {
	if _, err := v.linkOps().ifindex(name); errors.Is(err, ErrNoInterface) {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrNotAttached, name)
}

// closeLinks closes XDP before TC, the same order as Close: XDP is the
// ingress, and an XDP_PASS carrying BUM metadata must not reach a detached
// TC program. The returned error is ignored when the interface is gone by
// name (the kernel already released the attachment); rawErr always reports
// the underlying close/unpin error so callers can track uncertain detach on
// renamed interfaces.
func (v *Vinbero) closeLinks(a *deviceAttachment) (err error, rawErr error) {
	rawErr = v.closeAttachments(true, a)
	if rawErr == nil || !v.alive(a) {
		return nil, rawErr
	}
	return fmt.Errorf("detach device %s: %w", a.Name, rawErr), rawErr
}

// closeAttachments closes the XDP links of every attachment, then their TC
// links (see closeLinks for the order), and returns every close error.
// detach takes the devices off the data plane: under graceful restart their
// link pins go too. Without detach the pins stay, and the programs keep
// forwarding after the daemon is gone (Close).
func (v *Vinbero) closeAttachments(detach bool, as ...*deviceAttachment) error {
	unpin := detach && v.pins != nil
	var errs []error
	for _, a := range as {
		if err := v.closeLink(a.xdp, unpin); err != nil {
			errs = append(errs, fmt.Errorf("close XDP link of %s: %w", a.Name, err))
		}
	}
	for _, a := range as {
		if err := v.closeLink(a.tc, unpin); err != nil {
			errs = append(errs, fmt.Errorf("close TC link of %s: %w", a.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (v *Vinbero) markUncertainAttachLocked(name string, ifindex uint32) {
	if v.uncertainAttach == nil {
		v.uncertainAttach = make(map[string]uint32)
	}
	v.uncertainAttach[name] = ifindex
}

// AttachedIfindex reports whether name may currently have Vinbero's XDP data
// plane attached, along with its tracked ifindex (0 if unknown). It returns
// (0, false) only when Vinbero has neither an active attachment nor an
// unconfirmed detach, rollback, or reconcile failure for name, nor an
// attachment whose interface had the name before a rename it followed.
func (v *Vinbero) AttachedIfindex(name string) (uint32, bool) {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	if a, ok := v.attached[name]; ok {
		return uint32(a.Ifindex), true
	}
	if idx, ok := v.uncertainAttach[name]; ok {
		return idx, true
	}
	// A name the device had before a rename vinberod followed.
	if a, ok := v.formerNames[name]; ok {
		return uint32(a.Ifindex), true
	}
	return 0, false
}

// isConfigDevice reports whether name is listed in internal.devices.
func (v *Vinbero) isConfigDevice(name string) bool {
	return slices.ContainsFunc(v.devices, func(d net.Interface) bool { return d.Name == name })
}

// alive reports whether the interface the attachment was made on still
// exists, under whatever name: a rename keeps the ifindex and the links on
// it. Only a definite answer counts as gone (no interface has the ifindex):
// a failed lookup must not take a working device off the data plane.
func (v *Vinbero) alive(a *deviceAttachment) bool {
	_, err := v.linkOps().name(a.Ifindex)
	return !errors.Is(err, ErrNoInterface)
}

// putAttachedLocked records a under its name and its ifindex. Caller holds
// v.devMu.
func (v *Vinbero) putAttachedLocked(a *deviceAttachment) {
	if v.attached == nil {
		v.attached = make(map[string]*deviceAttachment)
	}
	if v.byIfindex == nil {
		v.byIfindex = make(map[int]*deviceAttachment)
	}
	v.attached[a.Name] = a
	v.byIfindex[a.Ifindex] = a
	delete(v.formerNames, a.Name)
}

// removeAttachedLocked forgets a under its name and its ifindex. Caller
// holds v.devMu.
func (v *Vinbero) removeAttachedLocked(a *deviceAttachment) {
	if v.attached[a.Name] == a {
		delete(v.attached, a.Name)
	}
	if v.byIfindex[a.Ifindex] == a {
		delete(v.byIfindex, a.Ifindex)
	}
	for _, n := range a.formerNames {
		if v.formerNames[n] == a {
			delete(v.formerNames, n)
		}
	}
}

// markNativeIngressLocked keeps a's port in the data plane's set of ports
// in native XDP (src/core/xdp_redirect.h, redirect_native_in_map): only a
// redirect from one of them to a device that takes no XDP redirect is
// handed to tc. A port in generic XDP sends those itself. attached is false
// when a leaves the data plane. A failed write, or an ifindex beyond the
// set, is logged: the port's redirects then go through XDP as without the
// set. Caller holds v.devMu.
func (v *Vinbero) markNativeIngressLocked(a *deviceAttachment, attached bool) {
	if v.mapOps == nil || (attached && a.Mode != "driver") {
		return
	}
	if err := v.mapOps.SetRedirectNativeIngress(a.Ifindex, attached); err != nil {
		v.logger.Warn("keep the ports in native XDP for the redirects handed to tc",
			zap.String("device", a.Name), zap.Bool("native", attached), zap.Error(err))
	}
}

// dropLocked forgets a stale attachment (its interface is gone or was
// recreated). Caller holds v.devMu.
func (v *Vinbero) dropLocked(a *deviceAttachment, why string) {
	if v.ingress != nil {
		// If the index is vacant now, even entries written after the
		// last successful XDP link check belong to a deleted port.
		if rev := v.ingress.mgr.IngressRevision(); rev != a.ingressRevision {
			if _, err := v.linkOps().name(a.Ifindex); errors.Is(err, ErrNoInterface) {
				a.ingressRevision = rev
			}
		}
		v.ingress.mgr.DeviceDeleted(uint32(a.Ifindex), a.ingressRevision)
	}
	if err := v.closeAttachments(true, a); err != nil {
		v.logger.Debug("close stale device links", zap.String("device", a.Name), zap.Error(err))
		v.markUncertainAttachLocked(a.Name, uint32(a.Ifindex))
	}
	v.markNativeIngressLocked(a, false)
	v.restoreRxVlanLocked(a.Name, a.Ifindex)
	v.removeAttachedLocked(a)
	v.logger.Info("Dropped stale device", zap.String("device", a.Name), zap.String("reason", why))
}

// ListDevices returns the attached devices sorted by name. It changes
// nothing: an attachment whose interface is gone is left out of the answer,
// and the link watcher (WatchDevices) forgets it. An attachment is listed
// under its name, which the link watcher moves to the new name of a renamed
// interface, as it does the state record. A failed interface dump lists
// every attachment.
func (v *Vinbero) ListDevices() []Device {
	present, err := v.linkOps().links()
	if err != nil {
		v.logger.Warn("list devices: interface dump failed; listing every attachment", zap.Error(err))
	}
	live := make(map[int]bool, len(present))
	for _, idx := range present {
		live[idx] = true
	}
	v.devMu.Lock()
	defer v.devMu.Unlock()
	out := make([]Device, 0, len(v.attached))
	for _, a := range v.attached {
		if present != nil && !live[a.Ifindex] {
			continue
		}
		out = append(out, a.Device)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ReconcileDevices attaches the devices the state file records, after a
// restart. An entry whose interface is gone (a pod deleted while the daemon
// was down) or whose mode is invalid is dropped from the state with a
// warning. An entry that fails to attach for another reason is kept with a
// warning, so a transient failure does not forget the device; the next start
// tries again, and DetachDevice removes it. Either way one device must not
// keep the daemon from starting. An entry that internal.devices now
// declares is dropped too: the config owns it.
// Call after AttachConfigDevices and InitResourceManager.
func (v *Vinbero) ReconcileDevices() error {
	if v.resMgr == nil {
		return errors.New("reconcile devices: resource manager is not initialized")
	}
	v.devMu.Lock()
	defer v.devMu.Unlock()
	var drop []string
	for _, d := range v.resMgr.ListDevices() {
		if v.isConfigDevice(d.Name) {
			v.logger.Info("Reconcile: device is declared in internal.devices; dropping its state entry",
				zap.String("device", d.Name))
			drop = append(drop, d.Name)
			continue
		}
		a, err := v.attachLocked(d.Name, d.Mode)
		switch {
		case err == nil && a.Name != d.Name:
			// An earlier build attached the interface a second time under
			// another of its names.
			v.logger.Info("Reconcile: device is attached under another name of its interface; dropping its state entry",
				zap.String("device", d.Name), zap.String("attached_as", a.Name))
			drop = append(drop, d.Name)
		case err == nil:
		case errors.Is(err, ErrNoInterface), errors.Is(err, ErrInvalidMode):
			v.logger.Warn("Reconcile: dropping device",
				zap.String("device", d.Name), zap.String("mode", d.Mode), zap.Error(err))
			drop = append(drop, d.Name)
		default:
			var idx uint32
			if i, ierr := v.linkOps().ifindex(d.Name); ierr == nil && i > 0 {
				idx = uint32(i)
			}
			v.markUncertainAttachLocked(d.Name, idx)
			v.logger.Warn("Reconcile: device not attached; keeping its state entry for the next start",
				zap.String("device", d.Name), zap.String("mode", d.Mode), zap.Error(err))
		}
	}
	// The dropped entries are gone from memory either way; a state file that
	// cannot be written must not keep the daemon from starting either.
	if err := v.resMgr.RemoveDevices(drop...); err != nil {
		v.logger.Warn("Reconcile: persist state after dropping devices", zap.Error(err))
	}
	// An attach may have followed a renamed device with nothing dropped.
	if err := v.resMgr.Synced()(); err != nil {
		v.logger.Warn("Reconcile: persist state after following renamed devices", zap.Error(err))
	}
	// Every device of this start is attached now, the config's included.
	v.sweepUnattachedPinsLocked(true)
	v.restoreUnattachedRxVlanLocked()
	return nil
}

// detachLeftoverLinksLocked detaches, when graceful restart is off, the
// links an earlier run with graceful restart left pinned: the devices are
// attached anew below, and an XDP link still in place would refuse that.
// Caller holds v.devMu.
func (v *Vinbero) detachLeftoverLinksLocked() {
	if v.pins != nil || v.linkPinDir == "" {
		return
	}
	n, err := sweepLinkPins(v.linkPinDir, nil, v.logger)
	if err != nil {
		v.logger.Warn("detaching the links an earlier run left pinned", zap.Error(err))
	}
	if err := dropEarlierGenerations(v.linkPinDir, v.keepGenerations(), v.logger); err != nil {
		v.logger.Warn("releasing what an earlier run left pinned", zap.Error(err))
	}
	if n > 0 {
		v.logger.Info("Detached the links an earlier run left pinned; settings.graceful_restart is off", zap.Int("links", n))
	}
}

// sweepUnattachedPinsLocked detaches the links an earlier run pinned for an
// interface that is not attached now: removed from internal.devices, or a
// runtime device the state no longer holds. With earlierCopyDev the link on
// a copy device this process does not use stays: the earlier programs taken
// over on the devices clone into it until TakeOverPrograms replaces them,
// which then sweeps without it. Caller holds v.devMu.
func (v *Vinbero) sweepUnattachedPinsLocked(earlierCopyDev bool) {
	if v.pins == nil {
		return
	}
	keep := make(map[int]bool, len(v.attached)+2)
	for _, a := range v.attached {
		keep[a.Ifindex] = true
	}
	if v.bumDev != nil {
		keep[v.bumDev.ifindex] = true
	}
	if earlierCopyDev {
		ops := v.linkOps()
		if i, err := ops.ifindex(bumCopyDevName); err == nil && ops.bumCopyDevMarked(i) {
			keep[i] = true
		}
	}
	n, err := v.pins.sweep(keep)
	if err != nil {
		v.logger.Warn("graceful restart: detaching the pinned links of devices no longer attached", zap.Error(err))
	}
	if n > 0 {
		v.logger.Info("graceful restart: detached the pinned links of devices no longer attached", zap.Int("links", n))
	}
}

// TakeOverPrograms puts this process's programs on the links it took over
// from an earlier process (graceful restart). Until then those links run the
// earlier programs, with the maps the earlier process loaded: the pinned
// control maps, which this process shares, and the others as the earlier
// process left them. When an earlier build made the pinned maps without
// BPF_F_RDONLY_PROG, none is shared: bpf.MigrateReadOnlyPins gave this
// process copies of them all, and the earlier programs keep reading the
// originals, which only their own FDB learning still writes, until they are
// replaced here. The replacement is atomic (bpf_link_update), so the
// device is never without a program. Call it once everything the programs
// read from the maps this process created is written: the start is complete.
// A link whose program cannot be replaced is detached and attached anew (the
// device stops forwarding for that moment); a device where that fails too is
// left off the data plane, and the error says which.
func (v *Vinbero) TakeOverPrograms() error {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	var errs []error
	taken := 0
	// The copy device first: the devices' new TC programs clone into it.
	// It is not one of the devices the log counts.
	copyTaken := v.bumDev != nil && v.bumDev.taken
	if copyTaken {
		if err := v.takeOverBumCopyDevLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, a := range v.attached {
		if !a.xdpTaken && !a.tcTaken {
			continue
		}
		taken++
		if err := v.takeOverLocked(a); err != nil {
			errs = append(errs, err)
		}
	}
	if taken > 0 || copyTaken {
		v.logger.Info("graceful restart: this process's programs now run on the devices taken over",
			zap.Int("devices", taken), zap.Bool("copy_device", copyTaken), zap.Int("failed", len(errs)))
	}
	// No earlier program clones into a copy device this process does not
	// use any more.
	v.sweepUnattachedPinsLocked(false)
	// No earlier program is attached now: those taken over run this
	// process's, the others were detached. What their loads pinned can go.
	if v.pins != nil {
		if err := dropEarlierGenerations(v.linkPinDir, v.keepGenerations(), v.logger); err != nil {
			v.logger.Warn("graceful restart: releasing what the earlier runs left pinned", zap.Error(err))
		}
	}
	return errors.Join(errs...)
}

// takeOverLocked replaces the earlier programs on a's links, TC first: this
// process's XDP program may hand packets over to a TC program through
// metadata that an earlier TC program does not read (see openLinks), while
// this process's TC program reads what an earlier XDP program writes.
// Caller holds v.devMu.
func (v *Vinbero) takeOverLocked(a *deviceAttachment) error {
	ops := v.linkOps()
	if a.tcTaken {
		if err := ops.replace(a.tc, pinTCX); err != nil {
			v.logger.Warn("graceful restart: replacing the TC program failed; attaching it again",
				zap.String("device", a.Name), zap.Error(err))
			return v.reattachLocked(a)
		}
		a.tcTaken = false
	}
	if a.xdpTaken {
		if err := ops.replace(a.xdp, pinXDP); err != nil {
			v.logger.Warn("graceful restart: replacing the XDP program failed; attaching it again",
				zap.String("device", a.Name), zap.Error(err))
			return v.reattachLocked(a)
		}
		a.xdpTaken = false
	}
	return nil
}

// reattachLocked detaches a's links and attaches the device anew. A device
// that cannot be attached again is forgotten. Caller holds v.devMu.
func (v *Vinbero) reattachLocked(a *deviceAttachment) error {
	closeErr := v.closeAttachments(true, a)
	if closeErr != nil {
		v.logger.Warn("graceful restart: detaching a device taken over", zap.String("device", a.Name), zap.Error(closeErr))
	}
	_, flags, err := v.resolveMode(a.Mode)
	if err == nil {
		a.xdpTaken, a.tcTaken = false, false
		// As at attach, the offload goes off before the new XDP link.
		v.recheckRxVlanLocked(a)
		err = v.openLinks(a, flags)
	}
	if err != nil {
		v.markNativeIngressLocked(a, false)
		v.restoreRxVlanLocked(a.Name, a.Ifindex)
		v.removeAttachedLocked(a)
		if closeErr != nil {
			v.markUncertainAttachLocked(a.Name, uint32(a.Ifindex))
		}
		return fmt.Errorf("graceful restart: device %s could not be attached again: %w", a.Name, err)
	}
	delete(v.uncertainAttach, a.Name)
	return nil
}

// closeAllDevices detaches every device: all XDP links first, then all TC
// links (see closeLinks for the order), then the copy device's, into which
// the TC programs clone. Under graceful restart the links stay pinned, so
// the devices stay attached for the next process, and so does what
// vinberod turned off on them: the next process finds it in the record.
// Every other record is restored, also those of an earlier process whose
// devices this one did not get to attach again (a start that failed).
func (v *Vinbero) closeAllDevices() error {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	err := v.closeAttachments(false, slices.Collect(maps.Values(v.attached))...)
	maps.DeleteFunc(v.attached, func(_ string, a *deviceAttachment) bool { return !a.kept })
	v.restoreUnattachedRxVlanLocked()
	clear(v.attached)
	clear(v.byIfindex)
	clear(v.formerNames)
	return errors.Join(err, v.closeBumCopyDevLocked())
}
