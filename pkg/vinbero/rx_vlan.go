package vinbero

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"

	"go.uber.org/zap"
)

// RxVlanOffload is what the RX VLAN offload of an attached device means for
// the data plane. A NIC with the offload on takes the VLAN tag out of each
// frame it receives and hands it to the driver beside the frame; XDP, native
// or generic, sees the frame without its tag, and the data plane classifies
// it as an untagged frame of the port ({port, vlan 0}) instead of by its
// tag. So vinberod turns the offload off when it attaches a device.
type RxVlanOffload int

const (
	// RxVlanUnknown: the features of the device could not be read.
	RxVlanUnknown RxVlanOffload = iota
	// RxVlanOff: the device leaves the tag in the frame.
	RxVlanOff
	// RxVlanTurnedOff: vinberod turned the offload off and turns it back on
	// when the device leaves the data plane.
	RxVlanTurnedOff
	// RxVlanOn: the offload is on and vinberod could not turn it off (the
	// device does not let it change, or the change failed). Tagged frames
	// reach the data plane without their tag.
	RxVlanOn
	// RxVlanSoftware: a software device (veth, bond, ...). Its own feature
	// does not take the tag out; whether the frames reach XDP with their tag
	// depends on the device that hands them over (a veth's peer, with
	// tx-vlan-hw-insert, or a bond's ports), which vinberod does not change.
	RxVlanSoftware
)

func (s RxVlanOffload) String() string {
	switch s {
	case RxVlanOff:
		return "off"
	case RxVlanTurnedOff:
		return "turned-off"
	case RxVlanOn:
		return "on"
	case RxVlanSoftware:
		return "software"
	}
	return "unknown"
}

// rxVlanRecord names the features vinberod turned off on one device. The
// ifindex names the device: within one boot and network namespace the
// kernel does not give it to another interface unless asked to, and a
// rename keeps it. The name is for the logs.
type rxVlanRecord struct {
	Ifindex  int      `json:"ifindex"`
	Name     string   `json:"name"`
	Features []string `json:"features"`
}

// rxVlanBook is what vinberod turned off, kept in a file beside the state
// file so that a later process turns it back on: one that takes the devices
// over under graceful restart, and one that starts after a crash. A record
// is written before the change it names and removed only once the feature
// is back on or its device is gone, so neither a crash nor a failed request
// loses it. The records are of one boot of the kernel: after a reboot the
// drivers start with their own defaults, and a record left from before
// names nothing vinberod changed.
type rxVlanBook struct {
	BootID  string         `json:"boot_id"`
	Devices []rxVlanRecord `json:"devices"`
	path    string         // "" keeps the records in memory
}

// rxVlanSuffix makes the book's file name from the state file's: one per
// state file, as the lock file is, so daemons that share a directory keep
// their own.
const rxVlanSuffix = ".rx-vlan-offload"

// bootID names this boot of the kernel; tests replace it.
var bootID = func() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// rxVlanBookLocked returns the book. Its file is read once the state path
// is known (InitResourceManager), which the daemon sets up before it
// attaches anything; records made before that are kept and written with
// the file's. A file of another boot, or one that cannot be read, adds
// nothing. Caller holds v.devMu.
func (v *Vinbero) rxVlanBookLocked() *rxVlanBook {
	if v.rxBook == nil {
		v.rxBook = &rxVlanBook{BootID: bootID()}
	}
	b := v.rxBook
	if b.path != "" || v.resMgr == nil {
		return b
	}
	b.path = v.resMgr.StatePath() + rxVlanSuffix
	if len(b.Devices) > 0 {
		defer v.saveRxVlanLocked()
	}
	data, err := os.ReadFile(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return b
	}
	var saved rxVlanBook
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	switch {
	case err != nil:
		v.logger.Warn("reading the RX VLAN offload vinberod turned off; it is not turned back on",
			zap.String("file", b.path), zap.Error(err))
	case saved.BootID == b.BootID && b.BootID != "":
		for _, r := range saved.Devices {
			b.add(r.Ifindex, r.Name, r.Features)
		}
	default:
		v.logger.Info("the RX VLAN offload records are of an earlier boot; dropping them", zap.String("file", b.path))
	}
	return b
}

func (b *rxVlanBook) find(ifindex int) int {
	return slices.IndexFunc(b.Devices, func(r rxVlanRecord) bool { return r.Ifindex == ifindex })
}

// features returns what vinberod turned off on the device.
func (b *rxVlanBook) features(ifindex int) []string {
	if i := b.find(ifindex); i >= 0 {
		return b.Devices[i].Features
	}
	return nil
}

// add records names as turned off on the device.
func (b *rxVlanBook) add(ifindex int, name string, names []string) {
	i := b.find(ifindex)
	if i < 0 {
		b.Devices = append(b.Devices, rxVlanRecord{Ifindex: ifindex})
		i = len(b.Devices) - 1
	}
	b.Devices[i].Name = name
	for _, n := range names {
		if !slices.Contains(b.Devices[i].Features, n) {
			b.Devices[i].Features = append(b.Devices[i].Features, n)
		}
	}
}

// drop forgets names on the device, and the device once none is left.
func (b *rxVlanBook) drop(ifindex int, names []string) {
	i := b.find(ifindex)
	if i < 0 {
		return
	}
	b.Devices[i].Features = slices.DeleteFunc(b.Devices[i].Features, func(n string) bool { return slices.Contains(names, n) })
	if len(b.Devices[i].Features) == 0 {
		b.Devices = slices.Delete(b.Devices, i, i+1)
	}
}

// save writes the book; an empty one removes the file.
func (b *rxVlanBook) save() error {
	if b.path == "" {
		return nil
	}
	if len(b.Devices) == 0 {
		if err := os.Remove(b.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := b.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.path)
}

// saveRxVlanLocked writes the book. A write that fails is logged and the
// change goes on: this process still turns the offload back on, only a
// later one may not. Caller holds v.devMu.
func (v *Vinbero) saveRxVlanLocked() {
	if err := v.rxVlanBookLocked().save(); err != nil {
		v.logger.Warn("recording the RX VLAN offload vinberod turned off; a later process may not turn it back on",
			zap.Error(err))
	}
}

// rxVlanNew is the prev of applyRxVlanLocked for a device going onto the
// data plane.
const rxVlanNew RxVlanOffload = -1

// applyRxVlanLocked turns off the RX VLAN offload of a device going onto the
// data plane (prev rxVlanNew), or found on again while it is there (prev is
// what it was), and returns what the offload now is with the features this
// call turned off. A device that does not let the offload change attaches
// all the same, with a warning: a port that forwards today keeps
// forwarding. The warnings come when the answer changes, not on every
// recheck. Caller holds v.devMu.
func (v *Vinbero) applyRxVlanLocked(name string, ifindex int, prev RxVlanOffload) (RxVlanOffload, []string) {
	r, err := v.rxVlanOps().read(ifindex)
	if err != nil {
		if prev != RxVlanUnknown {
			v.logger.Warn("reading the RX VLAN offload of a device; if it takes the VLAN tag out, tagged frames reach the data plane as untagged ones",
				zap.String("device", name), zap.Error(err))
		}
		return RxVlanUnknown, nil
	}
	if r.software {
		return RxVlanSoftware, nil
	}
	turn := slices.DeleteFunc(slices.Clone(r.on), func(n string) bool { return slices.Contains(r.fixed, n) })
	var turned []string
	if len(turn) > 0 {
		r, turned = v.turnOffRxVlanLocked(name, ifindex, r, turn, prev)
	}
	if len(r.on) > 0 {
		if prev == RxVlanOn && len(turned) == 0 {
			return RxVlanOn, nil
		}
		v.logger.Warn("the device takes the VLAN tag out of the frames it receives and vinberod cannot turn that off: "+
			"its tagged frames reach the data plane without their tag, classified by the untagged AC of the port "+
			"({port, vlan 0}: its VRF, or vrf 0 without one and with default_deny off) or a QinQ frame by its inner tag, "+
			"and no L2 headend circuit or AC with their VLAN on the port matches them",
			zap.String("device", name), zap.Strings("features_on", r.on), zap.Strings("fixed", r.fixed))
		return RxVlanOn, turned
	}
	if len(v.rxVlanBookLocked().features(ifindex)) > 0 {
		return RxVlanTurnedOff, turned
	}
	return RxVlanOff, turned
}

// turnOffRxVlanLocked turns off the features turn of the device read as r
// and returns the device's offload as it reads afterwards, with the
// features that went off. The record comes first, so a crash right after
// the change still leaves it. A failed change counts every feature that
// was on as fixed; a read that fails after the change counts the requested
// ones as off and keeps them recorded. prev is as for applyRxVlanLocked: a
// device already known to keep the offload on is tried again without a new
// warning. Caller holds v.devMu.
func (v *Vinbero) turnOffRxVlanLocked(name string, ifindex int, r rxVlanReading, turn []string, prev RxVlanOffload) (rxVlanReading, []string) {
	ops := v.rxVlanOps()
	book := v.rxVlanBookLocked()
	had := slices.Clone(book.features(ifindex))
	book.add(ifindex, name, turn)
	v.saveRxVlanLocked()
	notHad := func(names []string) []string {
		return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(had, n) })
	}
	if err := ops.set(ifindex, turn, false); err != nil {
		book.drop(ifindex, notHad(turn))
		v.saveRxVlanLocked()
		if prev != RxVlanOn {
			v.logger.Warn("turning off the RX VLAN offload of a device", zap.String("device", name), zap.Error(err))
		}
		return rxVlanReading{on: r.on, fixed: r.on}, nil
	}
	after, err := ops.read(ifindex)
	if err != nil {
		v.logger.Warn("reading the RX VLAN offload of a device after turning it off", zap.String("device", name), zap.Error(err))
		after = rxVlanReading{on: r.fixed, fixed: r.fixed}
	}
	var turned, kept []string
	for _, n := range turn {
		if slices.Contains(after.on, n) {
			kept = append(kept, n)
		} else {
			turned = append(turned, n)
		}
	}
	// A feature the device did not let go stays on: it counts as fixed,
	// and its record goes.
	if len(kept) > 0 {
		book.drop(ifindex, notHad(kept))
		v.saveRxVlanLocked()
		for _, n := range kept {
			if !slices.Contains(after.fixed, n) {
				after.fixed = append(after.fixed, n)
			}
		}
	}
	if len(turned) == 0 {
		return after, nil
	}
	if prev != rxVlanNew {
		v.logger.Warn("The RX VLAN offload of an attached device was turned on; turned it off again so XDP sees the VLAN tag",
			zap.String("device", name), zap.Strings("features", turned))
	} else {
		v.logger.Info("Turned off the RX VLAN offload of the device so XDP sees the VLAN tag; it is turned back on when the device leaves the data plane",
			zap.String("device", name), zap.Strings("features", turned))
	}
	return after, turned
}

// restoreRxVlanLocked turns back on what vinberod turned off on a device
// that left the data plane (only, or every recorded feature when only is
// nil), and then forgets it. The record goes without a change when the
// ifindex no longer holds a driver's device: the interface is gone, or
// another one took the ifindex. It stays while an XDP program is still on
// the device (a link whose detach failed, or one a graceful restart left),
// and when the lookup or the change fails: a later sweep, detach or start
// tries again. Caller holds v.devMu.
func (v *Vinbero) restoreRxVlanLocked(name string, ifindex int, only []string) {
	book := v.rxVlanBookLocked()
	names := book.features(ifindex)
	if only != nil {
		names = slices.DeleteFunc(slices.Clone(only), func(n string) bool { return !slices.Contains(names, n) })
	}
	if len(names) == 0 {
		return
	}
	ops := v.rxVlanOps()
	l, err := ops.link(ifindex)
	switch {
	case err != nil:
		v.logger.Warn("looking up a device to turn its RX VLAN offload back on; trying again later",
			zap.String("device", name), zap.Error(err))
		return
	case l.gone || !l.driver:
		book.drop(ifindex, names)
		v.saveRxVlanLocked()
		return
	case l.xdp:
		v.logger.Info("an XDP program is still on the device; its RX VLAN offload stays off until it is detached",
			zap.String("device", name), zap.Strings("features", names))
		return
	}
	if err := ops.set(ifindex, names, true); err != nil {
		v.logger.Warn("turning the RX VLAN offload of a detached device back on; trying again later", zap.String("device", name),
			zap.Strings("features", names), zap.Error(err))
		return
	}
	book.drop(ifindex, names)
	v.saveRxVlanLocked()
	v.logger.Info("Turned the RX VLAN offload of a detached device back on", zap.String("device", name),
		zap.Strings("features", names))
}

// restoreUnattachedRxVlanLocked turns back on what vinberod turned off on
// the devices that are not attached: those an earlier process attached and
// this one did not attach again (removed from the config or from the
// state), and those whose restore failed before. The records are few: one
// per NIC vinberod changed. Caller holds v.devMu.
func (v *Vinbero) restoreUnattachedRxVlanLocked() {
	records := slices.Clone(v.rxVlanBookLocked().Devices)
	if len(records) == 0 {
		return
	}
	attached := make(map[int]bool, len(v.attached))
	for _, a := range v.attached {
		attached[a.Ifindex] = true
	}
	for _, r := range records {
		if !attached[r.Ifindex] {
			v.restoreRxVlanLocked(r.Name, r.Ifindex, nil)
		}
	}
}

// recheckRxVlanLocked reads the offload of an attached device again and
// turns it off if it was turned on while the device is attached (an ethtool
// -K, a driver that restores its defaults). A software device is skipped.
// Caller holds v.devMu.
func (v *Vinbero) recheckRxVlanLocked(a *deviceAttachment) {
	if a.RxVlan == RxVlanSoftware {
		return
	}
	a.RxVlan, _ = v.applyRxVlanLocked(a.Name, a.Ifindex, a.RxVlan)
}

// recheckRxVlan is recheckRxVlanLocked for the device watch: name must
// still be attached on ifindex.
func (v *Vinbero) recheckRxVlan(name string, ifindex int) {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	if a, ok := v.attached[name]; ok && a.Ifindex == ifindex {
		v.recheckRxVlanLocked(a)
	}
}

// recheckAllRxVlan rechecks every attached device but the software ones,
// and retries the restores that failed, for the device watch's periodic
// sweep. It reads the kernel only for the NICs and the records, few on any
// node; the veths of pods are skipped.
func (v *Vinbero) recheckAllRxVlan() {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	for _, a := range v.attached {
		v.recheckRxVlanLocked(a)
	}
	v.restoreUnattachedRxVlanLocked()
}
