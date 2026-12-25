package vinbero

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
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

// rxVlanReading is the RX VLAN offload of a device.
type rxVlanReading struct {
	// software: the device has a link kind (veth, bond, vlan, ...); no NIC
	// takes the tag out on it, and on and fixed are not read.
	software bool
	// on are the rxVlanFeatures in effect; fixed are those of them the
	// device does not let change.
	on, fixed []string
}

// rxVlanOps is the kernel surface of the RX VLAN offload handling. Tests
// replace it.
type rxVlanOps interface {
	read(ifindex int) (rxVlanReading, error)
	set(ifindex int, names []string, on bool) error
}

// kernelRxVlanOps reads and changes the features in the network namespace
// the daemon was made in (NewVinbero), also from the device watch's
// goroutine, whose thread may be in another one. Its sockets open on first
// use: the route one to tell a NIC from a software device, the generic one
// only for a NIC.
type kernelRxVlanOps struct {
	ns netns.NsHandle
	mu sync.Mutex
	h  *netlink.Handle // NETLINK_ROUTE
	c  *ethtoolConn
}

// driverDevice reports whether the kernel's offload applies to the link: a
// device a driver registered without a link kind (a NIC, or a virtual NIC
// such as virtio_net). Tests widen it to a veth.
var driverDevice = func(l netlink.Link) bool { return l.Type() == "device" }

func (k *kernelRxVlanOps) handle() (*netlink.Handle, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.h == nil {
		h, err := netlink.NewHandleAt(k.ns, unix.NETLINK_ROUTE)
		if err != nil {
			return nil, fmt.Errorf("open netlink in the daemon's network namespace: %w", err)
		}
		k.h = h
	}
	return k.h, nil
}

func (k *kernelRxVlanOps) conn() (*ethtoolConn, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil {
		c, err := openEthtoolConn(k.ns)
		if err != nil {
			return nil, err
		}
		k.c = c
	}
	return k.c, nil
}

func (k *kernelRxVlanOps) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.h != nil {
		k.h.Close()
		k.h = nil
	}
	if k.c != nil {
		k.c.close()
		k.c = nil
	}
	_ = k.ns.Close()
}

func (k *kernelRxVlanOps) read(ifindex int) (rxVlanReading, error) {
	h, err := k.handle()
	if err != nil {
		return rxVlanReading{}, err
	}
	l, err := h.LinkByIndex(ifindex)
	if err != nil {
		return rxVlanReading{}, fmt.Errorf("look up ifindex %d: %w", ifindex, err)
	}
	if !driverDevice(l) {
		return rxVlanReading{software: true}, nil
	}
	c, err := k.conn()
	if err != nil {
		return rxVlanReading{}, err
	}
	f, err := c.readFeatures(ifindex)
	if err != nil {
		return rxVlanReading{}, err
	}
	var r rxVlanReading
	for _, name := range rxVlanFeatures {
		if !f.active[name] {
			continue
		}
		r.on = append(r.on, name)
		if !f.changeable(name) {
			r.fixed = append(r.fixed, name)
		}
	}
	return r, nil
}

func (k *kernelRxVlanOps) set(ifindex int, names []string, on bool) error {
	c, err := k.conn()
	if err != nil {
		return err
	}
	return c.setFeatures(ifindex, names, on)
}

// rxVlanOps returns the kernel surface NewVinbero set, or the tests'
// replacement. A Vinbero made without either (a test that replaces only the
// link layer, whose ifindexes are made up and may name a real NIC of the
// host) gets none.
func (v *Vinbero) rxVlanOps() rxVlanOps {
	if v.rxOps != nil {
		return v.rxOps
	}
	return noRxVlanOps{}
}

// openRxVlanOps binds the kernel surface to the network namespace of the
// calling thread: NewVinbero's, the daemon's. When that cannot be read,
// every read fails, and each attach warns that the offload is unknown.
func openRxVlanOps() rxVlanOps {
	ns, err := netns.Get()
	if err != nil {
		return failedRxVlanOps{fmt.Errorf("read the daemon's network namespace: %w", err)}
	}
	return &kernelRxVlanOps{ns: ns}
}

// failedRxVlanOps fails every read and change with err.
type failedRxVlanOps struct{ err error }

func (f failedRxVlanOps) read(int) (rxVlanReading, error) { return rxVlanReading{}, f.err }
func (f failedRxVlanOps) set(int, []string, bool) error   { return f.err }

// closeRxVlanOps releases the kernel surface, if NewVinbero opened one.
func (v *Vinbero) closeRxVlanOps() {
	if k, ok := v.rxOps.(*kernelRxVlanOps); ok {
		k.close()
	}
}

// noRxVlanOps reads every device as a software one and changes nothing.
type noRxVlanOps struct{}

func (noRxVlanOps) read(int) (rxVlanReading, error) { return rxVlanReading{software: true}, nil }
func (noRxVlanOps) set(int, []string, bool) error   { return errors.New("no RX VLAN offload surface") }

// rxVlanRecord names the features vinberod turned off on one device.
type rxVlanRecord struct {
	Name     string   `json:"name"`
	Ifindex  int      `json:"ifindex"`
	Features []string `json:"features"`
}

// rxVlanBook is what vinberod turned off, kept in a file next to the state
// file so that a later process turns it back on: one that takes the devices
// over under graceful restart, and one that starts after a crash. The
// records are of one boot of the kernel: after a reboot the drivers start
// with their own defaults, and a record left from before names nothing
// vinberod changed.
type rxVlanBook struct {
	BootID  string         `json:"boot_id"`
	Devices []rxVlanRecord `json:"devices"`
	path    string         // "" keeps the records in memory
}

// rxVlanFile is the name of the book's file, next to the state file.
const rxVlanFile = "rx-vlan-offload.json"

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
	b.path = filepath.Join(filepath.Dir(v.resMgr.StatePath()), rxVlanFile)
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
			b.add(r.Name, r.Ifindex, r.Features)
		}
	default:
		v.logger.Info("the RX VLAN offload records are of an earlier boot; dropping them", zap.String("file", b.path))
	}
	return b
}

func (b *rxVlanBook) find(name string, ifindex int) int {
	return slices.IndexFunc(b.Devices, func(r rxVlanRecord) bool { return r.Name == name && r.Ifindex == ifindex })
}

// features returns what vinberod turned off on the device.
func (b *rxVlanBook) features(name string, ifindex int) []string {
	if i := b.find(name, ifindex); i >= 0 {
		return b.Devices[i].Features
	}
	return nil
}

// add records names as turned off on the device.
func (b *rxVlanBook) add(name string, ifindex int, names []string) {
	i := b.find(name, ifindex)
	if i < 0 {
		b.Devices = append(b.Devices, rxVlanRecord{Name: name, Ifindex: ifindex})
		i = len(b.Devices) - 1
	}
	for _, n := range names {
		if !slices.Contains(b.Devices[i].Features, n) {
			b.Devices[i].Features = append(b.Devices[i].Features, n)
		}
	}
}

// remove drops the record of the device and reports whether there was one.
func (b *rxVlanBook) remove(name string, ifindex int) bool {
	i := b.find(name, ifindex)
	if i < 0 {
		return false
	}
	b.Devices = slices.Delete(b.Devices, i, i+1)
	return true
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
	ops := v.rxVlanOps()
	r, err := ops.read(ifindex)
	if err != nil {
		if prev == RxVlanUnknown {
			return RxVlanUnknown, nil
		}
		v.logger.Warn("reading the RX VLAN offload of a device; if it takes the VLAN tag out, tagged frames reach the data plane as untagged ones",
			zap.String("device", name), zap.Error(err))
		return RxVlanUnknown, nil
	}
	book := v.rxVlanBookLocked()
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
			"its tagged frames reach the data plane as untagged ones, classified by the untagged AC of the port "+
			"({port, vlan 0}: its VRF, or vrf 0 without one and with default_deny off) instead of by their VLAN, "+
			"and no L2 headend circuit or AC with a VLAN on the port matches them",
			zap.String("device", name), zap.Strings("features_on", r.on), zap.Strings("fixed", r.fixed))
		return RxVlanOn, turned
	}
	if len(book.features(name, ifindex)) > 0 {
		return RxVlanTurnedOff, turned
	}
	return RxVlanOff, turned
}

// turnOffRxVlanLocked turns off the features turn of the device read as r,
// records the ones that went off, and returns the device's offload as it
// reads afterwards with those features. When the change or the read after
// it fails, every feature that was on counts as fixed. prev is as for
// applyRxVlanLocked: a device already known to keep the offload on is tried
// again without a new warning. Caller holds v.devMu.
func (v *Vinbero) turnOffRxVlanLocked(name string, ifindex int, r rxVlanReading, turn []string, prev RxVlanOffload) (rxVlanReading, []string) {
	ops := v.rxVlanOps()
	before := rxVlanReading{on: r.on, fixed: r.on}
	if err := ops.set(ifindex, turn, false); err != nil {
		if prev != RxVlanOn {
			v.logger.Warn("turning off the RX VLAN offload of a device", zap.String("device", name), zap.Error(err))
		}
		return before, nil
	}
	after, err := ops.read(ifindex)
	if err != nil {
		v.logger.Warn("reading the RX VLAN offload of a device after turning it off", zap.String("device", name), zap.Error(err))
		after = before
	}
	var turned []string
	for _, n := range turn {
		if !slices.Contains(after.on, n) {
			turned = append(turned, n)
		}
	}
	// A feature the device did not let go stays on: it counts as fixed.
	for _, n := range after.on {
		if !slices.Contains(after.fixed, n) {
			after.fixed = append(after.fixed, n)
		}
	}
	if len(turned) == 0 {
		return after, nil
	}
	v.rxVlanBookLocked().add(name, ifindex, turned)
	v.saveRxVlanLocked()
	msg := "Turned off the RX VLAN offload of the device so XDP sees the VLAN tag; it is turned back on when the device leaves the data plane"
	if prev != rxVlanNew {
		msg = "The RX VLAN offload of an attached device was turned on; turned it off again so XDP sees the VLAN tag"
		v.logger.Warn(msg, zap.String("device", name), zap.Strings("features", turned))
	} else {
		v.logger.Info(msg, zap.String("device", name), zap.Strings("features", turned))
	}
	return after, turned
}

// restoreRxVlanLocked turns back on what vinberod turned off on a device
// leaving the data plane, and forgets it. Only a device that still has its
// name and ifindex gets it back: an interface that is gone, or was made
// again, starts with its driver's defaults. Caller holds v.devMu.
func (v *Vinbero) restoreRxVlanLocked(name string, ifindex int) {
	book := v.rxVlanBookLocked()
	names := book.features(name, ifindex)
	if names == nil {
		return
	}
	book.remove(name, ifindex)
	v.saveRxVlanLocked()
	if now, err := v.linkOps().ifindex(name); err != nil || now != ifindex {
		return
	}
	if err := v.rxVlanOps().set(ifindex, names, true); err != nil {
		v.logger.Warn("turning the RX VLAN offload of a detached device back on", zap.String("device", name),
			zap.Strings("features", names), zap.Error(err))
		return
	}
	v.logger.Info("Turned the RX VLAN offload of a detached device back on", zap.String("device", name),
		zap.Strings("features", names))
}

// restoreUnattachedRxVlanLocked turns back on what an earlier process
// turned off on the devices this start did not attach: removed from the
// config or from the state, or not attached again. Caller holds v.devMu.
func (v *Vinbero) restoreUnattachedRxVlanLocked() {
	for _, r := range slices.Clone(v.rxVlanBookLocked().Devices) {
		if a, ok := v.attached[r.Name]; ok && a.Ifindex == r.Ifindex {
			continue
		}
		v.restoreRxVlanLocked(r.Name, r.Ifindex)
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
// for the device watch's periodic sweep. The walk reads the kernel only for
// the NICs, few on any node; the veths of pods are skipped.
func (v *Vinbero) recheckAllRxVlan() {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	for _, a := range v.attached {
		v.recheckRxVlanLocked(a)
	}
}
