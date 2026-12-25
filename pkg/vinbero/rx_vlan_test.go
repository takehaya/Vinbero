package vinbero

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// fakeNIC is the RX VLAN offload of one fake device.
type fakeNIC struct {
	software bool
	on       map[string]bool
	fixed    map[string]bool
	setErr   error
	xdp      bool // an XDP program is on it
	// readErr fails the reads; readErrAfterSet the reads after a change.
	readErr, readErrAfterSet error
	changed                  bool
	// onSet runs before each change, afterSet after it.
	onSet, afterSet func()
	// setErrAfter fails a change the device made.
	setErrAfter error
	id          string
	// sticky features stay on when a change turns them off without an
	// error (the driver's set_features failed); wantOff are those whose
	// wanted bit the change cleared all the same.
	sticky, wantOff map[string]bool
}

// fakeRxVlanOps keeps the offload of the fake devices by ifindex; a device
// it does not know offers no RX VLAN feature, and reads as gone.
type fakeRxVlanOps struct {
	nics    map[int]*fakeNIC
	sets    []string // "<ifindex> <features> on|off", in order
	linkErr error
}

func (f *fakeRxVlanOps) link(ifindex int) (rxVlanLink, error) {
	if f.linkErr != nil {
		return rxVlanLink{}, f.linkErr
	}
	n, ok := f.nics[ifindex]
	if !ok {
		return rxVlanLink{gone: true}, nil
	}
	return rxVlanLink{driver: !n.software, xdp: n.xdp, id: n.id}, nil
}

func (f *fakeRxVlanOps) read(ifindex int) (rxVlanReading, error) {
	n, ok := f.nics[ifindex]
	if !ok {
		return rxVlanReading{}, nil
	}
	if n.readErr != nil {
		return rxVlanReading{}, n.readErr
	}
	if n.changed && n.readErrAfterSet != nil {
		return rxVlanReading{}, n.readErrAfterSet
	}
	if n.software {
		return rxVlanReading{software: true}, nil
	}
	r := rxVlanReading{id: n.id}
	for _, name := range rxVlanFeatures {
		if n.on[name] {
			r.on = append(r.on, name)
			if n.fixed[name] {
				r.fixed = append(r.fixed, name)
			}
		}
	}
	return r, nil
}

func (f *fakeRxVlanOps) set(ifindex int, names []string, on bool) error {
	n := f.nics[ifindex]
	f.sets = append(f.sets, strings.Join([]string{strconv.Itoa(ifindex), strings.Join(names, ","), onOff(on)}, " "))
	if n.onSet != nil {
		n.onSet()
	}
	if n.setErr != nil {
		return n.setErr
	}
	n.changed = true
	for _, name := range names {
		switch {
		case n.fixed[name]:
		case n.sticky[name] && !on:
			if n.wantOff == nil {
				n.wantOff = map[string]bool{}
			}
			n.wantOff[name] = true
		default:
			n.on[name] = on
			delete(n.wantOff, name)
		}
	}
	if n.afterSet != nil {
		n.afterSet()
	}
	return n.setErrAfter
}

// nicOn is a NIC with both RX VLAN features on and changeable.
func nicOn() *fakeNIC {
	return &fakeNIC{on: map[string]bool{featRxVlanCtag: true, featRxVlanStag: true}, fixed: map[string]bool{}}
}

func (n *fakeNIC) anyOn() bool { return n.on[featRxVlanCtag] || n.on[featRxVlanStag] }

func withRxVlan(v *Vinbero, rx *fakeRxVlanOps, logs zapcore.Core) {
	v.rxOps = rx
	if logs != nil {
		v.logger = zap.New(logs)
	}
}

func device(t *testing.T, v *Vinbero, name string) Device {
	t.Helper()
	for _, d := range v.ListDevices() {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("%s is not listed", name)
	return Device{}
}

// A NIC whose RX VLAN offload is on and can change has it turned off at
// attach, so XDP sees the tag, and back on at detach; vinberod records what
// it turned off next to the state file while the device is attached.
func TestRxVlan_TurnedOffAtAttachAndBackOnAtDetach(t *testing.T) {
	dir := t.TempDir()
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, filepath.Join(dir, "state.json"))
	nic := nicOn()
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	withRxVlan(v, rx, nil)

	d, err := v.AttachDevice("eth1", "")
	if err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	if nic.anyOn() || d.RxVlan != RxVlanTurnedOff {
		t.Fatalf("after attach: on %v, state %v; want both off, turned-off", nic.on, d.RxVlan)
	}
	if got := device(t, v, "eth1").RxVlan; got != RxVlanTurnedOff {
		t.Errorf("listed state = %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json"+rxVlanSuffix)); err != nil {
		t.Errorf("no record of what vinberod turned off: %v", err)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatalf("DetachDevice: %v", err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after detach: %v, want both back on", nic.on)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json"+rxVlanSuffix)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("record left after detach: %v", err)
	}
}

// Only what vinberod turned off goes back on: a feature the operator had
// off stays off after the detach.
func TestRxVlan_RestoresOnlyWhatItTurnedOff(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := &fakeNIC{on: map[string]bool{featRxVlanCtag: true}, fixed: map[string]bool{}}
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	withRxVlan(v, rx, nil)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"10 rx-vlan-hw-parse off", "10 rx-vlan-hw-parse on"}
	if !slices.Equal(rx.sets, want) {
		t.Errorf("sets = %v, want %v", rx.sets, want)
	}
}

// A device that does not let the offload change attaches as before, with a
// warning that names the consequence, and is listed as on. A virtual NIC
// without the feature, and a software device, attach without a warning.
func TestRxVlan_FixedWarnsSoftwareAndAbsentDoNot(t *testing.T) {
	cases := []struct {
		name     string
		nic      *fakeNIC
		want     RxVlanOffload
		warnings int
	}{
		{"fixed", &fakeNIC{on: map[string]bool{featRxVlanCtag: true}, fixed: map[string]bool{featRxVlanCtag: true}}, RxVlanOn, 1},
		{"set fails", &fakeNIC{on: map[string]bool{featRxVlanCtag: true}, fixed: map[string]bool{}, setErr: unix.EPERM}, RxVlanOn, 2},
		{"one fixed", &fakeNIC{on: map[string]bool{featRxVlanCtag: true, featRxVlanStag: true}, fixed: map[string]bool{featRxVlanStag: true}}, RxVlanOn, 1},
		{"absent", nil, RxVlanOff, 0},
		{"software", &fakeNIC{software: true}, RxVlanSoftware, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops := newFakeLinkOps("eth1")
			v := newTestVinbero(t, ops, "")
			rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{}}
			if tc.nic != nil {
				rx.nics[10] = tc.nic
			}
			core, logs := observer.New(zap.WarnLevel)
			withRxVlan(v, rx, core)
			d, err := v.AttachDevice("eth1", "")
			if err != nil {
				t.Fatalf("AttachDevice: %v", err)
			}
			if d.RxVlan != tc.want {
				t.Errorf("state = %v, want %v", d.RxVlan, tc.want)
			}
			if logs.Len() != tc.warnings {
				t.Fatalf("warnings = %v, want %d", logs.All(), tc.warnings)
			}
			if tc.want == RxVlanOn {
				last := logs.All()[logs.Len()-1].Message
				if !strings.Contains(last, "untagged") {
					t.Errorf("warning %q does not name the consequence", last)
				}
			}
			if tc.name == "one fixed" && (tc.nic.on[featRxVlanCtag] || !slices.Equal(rx.sets, []string{"10 rx-vlan-hw-parse off"})) {
				t.Errorf("the changeable feature was not turned off alone: on %v, sets %v", tc.nic.on, rx.sets)
			}
			if tc.nic != nil && tc.nic.software && len(rx.sets) != 0 {
				t.Errorf("a software device was changed: %v", rx.sets)
			}
			// The periodic recheck does not repeat a warning.
			v.recheckAllRxVlan()
			if logs.Len() != tc.warnings {
				t.Errorf("the recheck warned again: %v", logs.All())
			}
		})
	}
}

// Under graceful restart the device stays attached when the daemon stops,
// and so does its offload; the next process finds in the record that
// vinberod turned it off, and turns it back on at the detach.
func TestRxVlan_GracefulRestartHandsTheRecordOver(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1")
	pins := newFakePins(ops)
	nic := nicOn()
	v1 := newPinnedVinbero(t, ops, pins, statePath)
	withRxVlan(v1, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v1.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	if nic.anyOn() {
		t.Fatalf("the stop turned the offload of a device that stays attached back on: %v", nic.on)
	}

	v2 := newPinnedVinbero(t, ops, pins, statePath)
	rx2 := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	withRxVlan(v2, rx2, nil)
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if got := device(t, v2, "eth1").RxVlan; got != RxVlanTurnedOff {
		t.Fatalf("state after the restart = %v, want turned-off", got)
	}
	if err := v2.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after the detach in the next process: %v, want both back on", nic.on)
	}
}

// Without graceful restart the stop detaches every device and turns its
// offload back on.
func TestRxVlan_StopRestores(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"), "eth0")
	nic := nicOn()
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if nic.anyOn() {
		t.Fatalf("after attach: %v", nic.on)
	}
	if err := v.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after the stop: %v, want both back on", nic.on)
	}
}

// After a crash the next start turns back on what the crashed process
// turned off on a device it does not attach again; a device whose interface
// was made again (another ifindex) is only forgotten.
func TestRxVlan_StartRestoresDevicesNotAttachedAgain(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1", "eth2")
	nic1, nic2 := nicOn(), nicOn()
	v1 := newTestVinbero(t, ops, statePath)
	withRxVlan(v1, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic1, 11: nic2}}, nil)
	for _, n := range []string{"eth1", "eth2"} {
		if _, err := v1.AttachDevice(n, ""); err != nil {
			t.Fatal(err)
		}
	}
	// The process dies; eth1 leaves the state, eth2 is made again.
	if err := v1.resMgr.RemoveDevices("eth1", "eth2"); err != nil {
		t.Fatal(err)
	}
	ops.ifindexes["eth2"] = 20
	nic20 := &fakeNIC{on: map[string]bool{}, fixed: map[string]bool{}}

	v2 := newTestVinbero(t, ops, statePath)
	rx2 := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic1, 20: nic20}}
	withRxVlan(v2, rx2, nil)
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rx2.sets, []string{"10 rx-vlan-hw-parse,rx-vlan-stag-hw-parse on"}) {
		t.Errorf("sets = %v, want eth1's features back on and nothing on the gone eth2", rx2.sets)
	}
	if _, err := os.Stat(statePath + rxVlanSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("records left: %v", err)
	}
}

// A record of another boot names nothing vinberod changed: the drivers
// start with their own defaults after a reboot.
func TestRxVlan_RecordOfAnotherBootIsDropped(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1")
	nic := nicOn()
	v1 := newTestVinbero(t, ops, statePath)
	withRxVlan(v1, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v1.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if err := v1.resMgr.RemoveDevices("eth1"); err != nil {
		t.Fatal(err)
	}
	orig := bootID
	bootID = func() string { return "another-boot" }
	t.Cleanup(func() { bootID = orig })
	v2 := newTestVinbero(t, ops, statePath)
	rx2 := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	withRxVlan(v2, rx2, nil)
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if len(rx2.sets) != 0 {
		t.Errorf("a record of another boot changed the device: %v", rx2.sets)
	}
}

// The device watch turns the offload off again when it is turned on while
// the device is attached: on the link update a feature change sends, and on
// the periodic sweep.
func TestRxVlan_WatchTurnsItOffAgain(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	core, logs := observer.New(zap.WarnLevel)
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, core)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	nic.on[featRxVlanCtag] = true // ethtool -K eth1 rxvlan on
	u := netlink.LinkUpdate{Link: &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth1", Index: 10}}}
	u.Header.Type = unix.RTM_NEWLINK
	v.handleLinkUpdate(nil, u)
	if nic.anyOn() || logs.FilterMessageSnippet("was turned on").Len() != 1 {
		t.Fatalf("after the link update: on %v, warnings %v", nic.on, logs.All())
	}
	nic.on[featRxVlanStag] = true
	v.recheckAllRxVlan()
	if nic.anyOn() {
		t.Fatalf("after the sweep: %v", nic.on)
	}
	if got := device(t, v, "eth1").RxVlan; got != RxVlanTurnedOff {
		t.Errorf("state = %v", got)
	}
	// A device that is not attached is left alone.
	other := &fakeNIC{on: map[string]bool{featRxVlanCtag: true}, fixed: map[string]bool{}}
	v.rxOps.(*fakeRxVlanOps).nics[30] = other
	u.Link = &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth9", Index: 30}}
	v.handleLinkUpdate(nil, u)
	if !other.on[featRxVlanCtag] {
		t.Error("the watch changed a device that is not attached")
	}
}

// A device whose interface is gone is forgotten without a change: the
// interface that may come back starts with its driver's defaults.
func TestRxVlan_GoneInterfaceIsOnlyForgotten(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	withRxVlan(v, rx, nil)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	delete(ops.ifindexes, "eth1")
	delete(rx.nics, 10)
	v.pruneDevices(map[string]int{}, ops)
	if len(rx.sets) != 1 {
		t.Errorf("sets = %v, want only the turn-off at attach", rx.sets)
	}
	if len(v.rxBook.Devices) != 0 {
		t.Errorf("records left: %v", v.rxBook.Devices)
	}
}

// The record is on disk before the change it names: a crash right after the
// change still leaves it for the next start.
func TestRxVlan_RecordBeforeTheChange(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, statePath)
	nic := nicOn()
	recorded := false
	nic.onSet = func() {
		if !recorded {
			_, err := os.Stat(statePath + rxVlanSuffix)
			recorded = err == nil
		}
	}
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if !recorded {
		t.Fatal("the offload was changed before its record was written")
	}
}

// A read that fails after a successful change keeps the record: the
// detach still turns the offload back on.
func TestRxVlan_ReadFailingAfterTheChangeKeepsTheRecord(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	nic.readErrAfterSet = errors.New("transient")
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	nic.readErrAfterSet = nil
	v.recheckAllRxVlan()
	if got := device(t, v, "eth1").RxVlan; got != RxVlanTurnedOff {
		t.Errorf("state after the recheck = %v, want turned-off", got)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after detach: %v, want both back on", nic.on)
	}
}

// A restore that cannot be made now -- the lookup or the change fails, or
// an XDP program is still on the device -- keeps the record, and the
// periodic sweep makes it later.
func TestRxVlan_RestoreRetriedBySweep(t *testing.T) {
	for _, tc := range []string{"lookup fails", "change fails", "xdp still on"} {
		t.Run(tc, func(t *testing.T) {
			ops := newFakeLinkOps("eth1")
			v := newTestVinbero(t, ops, "")
			nic := nicOn()
			rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
			withRxVlan(v, rx, nil)
			if _, err := v.AttachDevice("eth1", ""); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "lookup fails":
				rx.linkErr = errors.New("transient")
			case "change fails":
				nic.setErr = errors.New("transient")
			case "xdp still on":
				nic.xdp = true
			}
			if err := v.DetachDevice("eth1"); err != nil {
				t.Fatal(err)
			}
			if nic.anyOn() || len(v.rxBook.Devices) != 1 {
				t.Fatalf("after the detach: on %v, records %v; want off and kept", nic.on, v.rxBook.Devices)
			}
			rx.linkErr, nic.setErr, nic.xdp = nil, nil, false
			v.recheckAllRxVlan()
			if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] || len(v.rxBook.Devices) != 0 {
				t.Errorf("after the sweep: on %v, records %v; want both on and none", nic.on, v.rxBook.Devices)
			}
		})
	}
}

// An attached NIC that is renamed stays on the data plane under its new
// name, with its offload off and its record kept. A software device that
// took the ifindex of a gone NIC is not changed: the record names the
// device by ifindex, and goes.
func TestRxVlan_RestoreByIfindex(t *testing.T) {
	ops := newFakeLinkOps("eth1", "eth2")
	v := newTestVinbero(t, ops, "")
	nic1, nic2 := nicOn(), nicOn()
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic1, 11: nic2}}
	withRxVlan(v, rx, nil)
	for _, n := range []string{"eth1", "eth2"} {
		if _, err := v.AttachDevice(n, ""); err != nil {
			t.Fatal(err)
		}
	}
	delete(ops.ifindexes, "eth1")
	ops.ifindexes["uplink0"] = 10
	delete(ops.ifindexes, "eth2")
	veth := &fakeNIC{software: true, on: map[string]bool{}, fixed: map[string]bool{}}
	rx.nics[11] = veth
	v.pruneDevices(maps.Clone(ops.ifindexes), ops)
	if _, ok := v.attached["uplink0"]; !ok || nic1.anyOn() {
		t.Errorf("the renamed NIC: attached %v, offload %v; want attached as uplink0 with both off", v.attached, nic1.on)
	}
	if len(veth.on) != 0 || len(v.rxBook.Devices) != 1 || v.rxBook.Devices[0].Ifindex != 10 {
		t.Errorf("the software device on the gone NIC's ifindex: %v, records %v; want unchanged, and only the renamed NIC's record",
			veth.on, v.rxBook.Devices)
	}
}

// A failed attach turns back on what it turned off.
func TestRxVlan_FailedAttachRestores(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	ops.xdpErr = errors.New("no XDP")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v.AttachDevice("eth1", ""); err == nil {
		t.Fatal("AttachDevice with a failing XDP attach: want an error")
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] || len(v.rxBook.Devices) != 0 {
		t.Errorf("after the failed attach: on %v, records %v", nic.on, v.rxBook.Devices)
	}
}

// Daemons whose state files share a directory keep separate records.
func TestRxVlan_RecordPerStateFile(t *testing.T) {
	dir := t.TempDir()
	ops := newFakeLinkOps("eth1")
	nic := nicOn()
	a := newTestVinbero(t, ops, filepath.Join(dir, "a.json"))
	withRxVlan(a, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := a.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	b := newTestVinbero(t, ops, filepath.Join(dir, "b.json"))
	rxB := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	withRxVlan(b, rxB, nil)
	if err := b.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if len(rxB.sets) != 0 || nic.anyOn() {
		t.Errorf("the other daemon changed the device: sets %v, on %v", rxB.sets, nic.on)
	}
}

// A record that cannot be written leaves the device as it is: a change no
// later process could undo is not made. The device is listed as on, with
// the warning that names the consequence.
func TestRxVlan_UnwritableRecordLeavesTheDeviceAlone(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := os.Mkdir(statePath+rxVlanSuffix+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, statePath)
	nic := nicOn()
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	core, logs := observer.New(zap.WarnLevel)
	withRxVlan(v, rx, core)
	d, err := v.AttachDevice("eth1", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rx.sets) != 0 || d.RxVlan != RxVlanOn || len(v.rxBook.Devices) != 0 {
		t.Fatalf("sets %v, state %v, records %v; want no change, on, none", rx.sets, d.RxVlan, v.rxBook.Devices)
	}
	if logs.FilterMessageSnippet("untagged").Len() != 1 {
		t.Errorf("warnings = %v", logs.All())
	}
}

// A change the kernel made though the request failed (its answer lost) is
// found by the read after it: the record stays and the detach turns the
// offload back on.
func TestRxVlan_FailedRequestThatChangedTheDevice(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	nic := nicOn()
	nic.setErrAfter = unix.ENOBUFS
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	d, err := v.AttachDevice("eth1", "")
	if err != nil {
		t.Fatal(err)
	}
	if nic.anyOn() || d.RxVlan != RxVlanTurnedOff {
		t.Fatalf("after attach: on %v, state %v; want off, turned-off", nic.on, d.RxVlan)
	}
	nic.setErrAfter = nil
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after detach: %v, want both back on", nic.on)
	}
}

// A read that fails after the change lists the offload as unknown, not as
// turned off.
func TestRxVlan_ReadFailingAfterTheChangeIsUnknown(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	nic.readErrAfterSet = errors.New("transient")
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	d, err := v.AttachDevice("eth1", "")
	if err != nil {
		t.Fatal(err)
	}
	if d.RxVlan != RxVlanUnknown {
		t.Errorf("state = %v, want unknown", d.RxVlan)
	}
}

// A record file that cannot be read now is not written over: the device of
// this start is left as it is, and once the file can be read the sweep
// turns back on what the earlier process turned off.
func TestRxVlan_UnreadableRecordIsReadLater(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1", "eth2")
	nic1, nic2 := nicOn(), nicOn()
	v1 := newTestVinbero(t, ops, statePath)
	withRxVlan(v1, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic1}}, nil)
	if _, err := v1.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if err := v1.resMgr.RemoveDevices("eth1"); err != nil {
		t.Fatal(err)
	}
	// The process dies; its record cannot be read for now.
	recPath := statePath + rxVlanSuffix
	if err := os.Rename(recPath, recPath+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(recPath, 0o700); err != nil {
		t.Fatal(err)
	}

	v2 := newTestVinbero(t, ops, statePath)
	rx2 := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic1, 11: nic2}}
	withRxVlan(v2, rx2, nil)
	if _, err := v2.AttachDevice("eth2", ""); err != nil {
		t.Fatal(err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if len(rx2.sets) != 0 {
		t.Fatalf("sets = %v with the record unread, want none", rx2.sets)
	}
	if err := os.Remove(recPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(recPath+".aside", recPath); err != nil {
		t.Fatal(err)
	}
	v2.recheckAllRxVlan()
	if !nic1.on[featRxVlanCtag] || !nic1.on[featRxVlanStag] {
		t.Errorf("eth1 after the record was read: %v, want both back on", nic1.on)
	}
	if nic2.anyOn() {
		t.Errorf("eth2 after the record was read: %v, want off", nic2.on)
	}
	if err := v2.DetachDevice("eth2"); err != nil {
		t.Fatal(err)
	}
	if !nic2.on[featRxVlanCtag] || !nic2.on[featRxVlanStag] {
		t.Errorf("eth2 after detach: %v, want both back on", nic2.on)
	}
}

// Without the kernel's boot ID a record cannot be told from one of an
// earlier boot: nothing is changed.
func TestRxVlan_NoBootIDNoChange(t *testing.T) {
	orig := bootID
	bootID = func() string { return "" }
	t.Cleanup(func() { bootID = orig })
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nicOn()}}
	withRxVlan(v, rx, nil)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if len(rx.sets) != 0 {
		t.Errorf("sets = %v, want none", rx.sets)
	}
}

// A record file that is not a book is dropped with a warning and written
// over.
func TestRxVlan_MalformedRecordIsDropped(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(statePath+rxVlanSuffix, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, statePath)
	nic := nicOn()
	core, logs := observer.New(zap.WarnLevel)
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, core)
	d, err := v.AttachDevice("eth1", "")
	if err != nil {
		t.Fatal(err)
	}
	if nic.anyOn() || d.RxVlan != RxVlanTurnedOff || logs.FilterMessageSnippet("cannot be parsed").Len() != 1 {
		t.Errorf("on %v, state %v, warnings %v", nic.on, d.RxVlan, logs.All())
	}
}

// A record names its device, not only its ifindex: another NIC on the
// ifindex, or the same ifindex in another network namespace, is left alone.
func TestRxVlan_RecordOfAnotherDeviceIsDropped(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1")
	nic := nicOn()
	nic.id = "netns 1:1 aa:bb:cc:00:00:01"
	v1 := newTestVinbero(t, ops, statePath)
	withRxVlan(v1, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v1.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if err := v1.resMgr.RemoveDevices("eth1"); err != nil {
		t.Fatal(err)
	}
	other := &fakeNIC{on: map[string]bool{}, fixed: map[string]bool{}, id: "netns 1:2 aa:bb:cc:00:00:01"}
	v2 := newTestVinbero(t, ops, statePath)
	rx2 := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: other}}
	withRxVlan(v2, rx2, nil)
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatal(err)
	}
	if len(rx2.sets) != 0 || len(v2.rxBook.Devices) != 0 {
		t.Errorf("sets %v, records %v; want none", rx2.sets, v2.rxBook.Devices)
	}
}

// A driver that clears one wanted feature while the other is on (ice)
// brings it on when the other goes off; the attach turns that one off too,
// and the detach puts both back as wanted.
func TestRxVlan_FeatureThatComesOnWithTheOtherOff(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := &fakeNIC{on: map[string]bool{featRxVlanCtag: true}, fixed: map[string]bool{}}
	wantStag := true
	nic.afterSet = func() {
		if !nic.on[featRxVlanCtag] && wantStag {
			nic.on[featRxVlanStag] = true
			wantStag = false
		}
	}
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}
	withRxVlan(v, rx, nil)
	d, err := v.AttachDevice("eth1", "")
	if err != nil {
		t.Fatal(err)
	}
	if nic.anyOn() || d.RxVlan != RxVlanTurnedOff {
		t.Fatalf("after attach: on %v, state %v, sets %v", nic.on, d.RxVlan, rx.sets)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	if want := "10 rx-vlan-hw-parse,rx-vlan-stag-hw-parse on"; rx.sets[len(rx.sets)-1] != want {
		t.Errorf("sets = %v, want the last %q", rx.sets, want)
	}
}

// A start that fails before it attaches the devices of the earlier process
// again still turns back on what that process turned off, at its stop.
func TestRxVlan_FailedStartRestoresEarlierRecords(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1")
	nic := nicOn()
	v1 := newTestVinbero(t, ops, statePath)
	withRxVlan(v1, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v1.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	v2 := newTestVinbero(t, ops, statePath)
	withRxVlan(v2, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if err := v2.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after the stop of a failed start: %v, want both back on", nic.on)
	}
}

// A graceful restart that attaches a device again (the replace failed)
// turns the offload off before the new XDP link, as an attach does.
func TestRxVlan_ReattachTurnsItOffFirst(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth1")
	pins := newFakePins(ops)
	nic := nicOn()
	v1 := newPinnedVinbero(t, ops, pins, statePath, "eth1")
	withRxVlan(v1, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	v2 := newPinnedVinbero(t, ops, pins, statePath, "eth1")
	withRxVlan(v2, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	nic.on[featRxVlanCtag] = true
	attaches, atSet := ops.attaches, -1
	nic.onSet = func() { atSet = ops.attaches }
	ops.replaceErr = errors.New("replace unsupported")
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatal(err)
	}
	if ops.attaches != attaches+1 || nic.anyOn() || atSet != attaches {
		t.Errorf("XDP attaches %d, on %v, offload changed after %d attaches; want one attach, off, changed before it",
			ops.attaches-attaches, nic.on, atSet-attaches)
	}
}

// The log of a restore names the features turned back on.
func TestRxVlan_RestoreLogNamesTheFeatures(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	core, logs := observer.New(zap.InfoLevel)
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nicOn()}}, core)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	e := logs.FilterMessageSnippet("detached device back on").All()
	if len(e) != 1 {
		t.Fatalf("logs = %v", logs.All())
	}
	if got := e[0].ContextMap()["features"]; !slices.Equal(got.([]any), []any{featRxVlanCtag, featRxVlanStag}) {
		t.Errorf("features = %v", got)
	}
}

// An attach that fails on a device with another tool's XDP program turns
// back on what it turned off: no XDP link of vinberod's is left there.
func TestRxVlan_FailedAttachBesideAnotherXDPProgramRestores(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	ops.xdpErr = unix.EBUSY
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	nic.xdp = true
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	if _, err := v.AttachDevice("eth1", ""); err == nil {
		t.Fatal("AttachDevice with a failing XDP attach: want an error")
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] || len(v.rxBook.Devices) != 0 {
		t.Errorf("after the failed attach: on %v, records %v", nic.on, v.rxBook.Devices)
	}
}

// A record a crash left for another device on the ifindex is not taken
// over by the device attached there now: its detach turns back on only
// what was turned off on it.
func TestRxVlan_AttachDoesNotAdoptAnotherDevicesRecord(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	stale := `{"boot_id":"` + bootID() + `","devices":[{"ifindex":10,"id":"nic-a","name":"eth1","features":["rx-vlan-hw-parse"]}]}`
	if err := os.WriteFile(statePath+rxVlanSuffix, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, statePath)
	nicB := &fakeNIC{on: map[string]bool{featRxVlanStag: true}, fixed: map[string]bool{}, id: "nic-b"}
	rx := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nicB}}
	withRxVlan(v, rx, nil)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"10 rx-vlan-stag-hw-parse off", "10 rx-vlan-stag-hw-parse on"}
	if !slices.Equal(rx.sets, want) || nicB.on[featRxVlanCtag] {
		t.Errorf("sets = %v, on %v; want %v", rx.sets, nicB.on, want)
	}
}

// A restore that keeps waiting logs its reason once, not on every sweep.
func TestRxVlan_WaitingRestoreLogsOnce(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	core, logs := observer.New(zap.InfoLevel)
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, core)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	nic.xdp = true
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	v.recheckAllRxVlan()
	v.recheckAllRxVlan()
	if n := logs.FilterMessageSnippet("still on the device").Len(); n != 1 {
		t.Errorf("logged %d times, want once", n)
	}
}

// A device that could not be turned off at attach and is later turned off
// by a recheck is not reported as turned on by someone.
func TestRxVlan_LaterTurnOffIsNotReportedAsTurnedOn(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	nic.setErr = unix.EPERM
	core, logs := observer.New(zap.WarnLevel)
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, core)
	if _, err := v.AttachDevice("eth1", ""); err != nil {
		t.Fatal(err)
	}
	nic.setErr = nil
	v.recheckAllRxVlan()
	if nic.anyOn() || device(t, v, "eth1").RxVlan != RxVlanTurnedOff {
		t.Fatalf("after the recheck: on %v, state %v", nic.on, device(t, v, "eth1").RxVlan)
	}
	if n := logs.FilterMessageSnippet("was turned on").Len(); n != 0 {
		t.Errorf("warnings = %v", logs.All())
	}
}

// A feature the driver keeps on though the request was accepted (its
// set_features failed) has its wanted bit put back, so no later feature
// update turns it off unrecorded; once the driver lets it go, the next look
// turns it off and records it.
func TestRxVlan_FeatureTheDriverKeptOnIsWantedAgain(t *testing.T) {
	ops := newFakeLinkOps("eth1")
	v := newTestVinbero(t, ops, "")
	nic := nicOn()
	nic.sticky = map[string]bool{featRxVlanCtag: true}
	withRxVlan(v, &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic}}, nil)
	d, err := v.AttachDevice("eth1", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(nic.wantOff) != 0 || d.RxVlan != RxVlanOn || slices.Contains(v.rxBook.features(10), featRxVlanCtag) {
		t.Fatalf("after attach: wanted off %v, state %v, records %v", nic.wantOff, d.RxVlan, v.rxBook.Devices)
	}
	nic.sticky = nil
	v.recheckAllRxVlan()
	if nic.anyOn() || device(t, v, "eth1").RxVlan != RxVlanTurnedOff {
		t.Fatalf("after the recheck: on %v, state %v", nic.on, device(t, v, "eth1").RxVlan)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatal(err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after detach: %v, want both back on", nic.on)
	}
}
