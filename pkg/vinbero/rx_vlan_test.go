package vinbero

import (
	"errors"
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
}

// fakeRxVlanOps keeps the offload of the fake devices by ifindex; a device
// it does not know offers no RX VLAN feature.
type fakeRxVlanOps struct {
	nics map[int]*fakeNIC
	sets []string // "<ifindex> <features> on|off", in order
}

func (f *fakeRxVlanOps) read(ifindex int) (rxVlanReading, error) {
	n, ok := f.nics[ifindex]
	if !ok {
		return rxVlanReading{}, nil
	}
	if n.software {
		return rxVlanReading{software: true}, nil
	}
	var r rxVlanReading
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
	if n.setErr != nil {
		return n.setErr
	}
	for _, name := range names {
		if !n.fixed[name] {
			n.on[name] = on
		}
	}
	return nil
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
	if _, err := os.Stat(filepath.Join(dir, rxVlanFile)); err != nil {
		t.Errorf("no record of what vinberod turned off: %v", err)
	}
	if err := v.DetachDevice("eth1"); err != nil {
		t.Fatalf("DetachDevice: %v", err)
	}
	if !nic.on[featRxVlanCtag] || !nic.on[featRxVlanStag] {
		t.Errorf("after detach: %v, want both back on", nic.on)
	}
	if _, err := os.Stat(filepath.Join(dir, rxVlanFile)); !errors.Is(err, os.ErrNotExist) {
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
	rx2 := &fakeRxVlanOps{nics: map[int]*fakeNIC{10: nic1, 11: nic2, 20: nic20}}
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
	if _, err := os.Stat(filepath.Join(filepath.Dir(statePath), rxVlanFile)); !errors.Is(err, os.ErrNotExist) {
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
	v.pruneDevices(map[string]int{})
	if len(rx.sets) != 1 {
		t.Errorf("sets = %v, want only the turn-off at attach", rx.sets)
	}
	if len(v.rxBook.Devices) != 0 {
		t.Errorf("records left: %v", v.rxBook.Devices)
	}
}
