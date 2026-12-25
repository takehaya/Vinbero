package vinbero

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// rxVlanOn reads which RX VLAN features of name are on, in the calling
// thread's network namespace.
func rxVlanOn(t *testing.T, name string) []string {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", name, err)
	}
	ns, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	c, err := openEthtoolConn(ns)
	_ = ns.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	f, err := c.readFeatures(l.Attrs().Index)
	if err != nil {
		t.Fatalf("read the features of %s: %v", name, err)
	}
	var on []string
	for _, n := range rxVlanFeatures {
		if f.active[n] {
			on = append(on, n)
		}
	}
	return on
}

// A device a driver registered has its RX VLAN offload turned off at
// attach and back on at detach and at the stop, and turned off again by the
// device watch when it is turned on while attached. A veth stands in for
// the NIC (driverDevice widened); the plain veth beside it is a software
// device and is left as it is.
func TestRxVlan_Kernel(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "rxa0", "rxa0p")
	addVeth(t, "rxb0", "rxb0p")
	orig := driverDevice
	driverDevice = func(l netlink.Link) bool { return l.Attrs().Name == "rxa0" || orig(l) }
	t.Cleanup(func() { driverDevice = orig })
	statePath := filepath.Join(t.TempDir(), "state.json")
	all := rxVlanFeatures
	// Restored after the Close below (cleanups run last first), which stops
	// the watch that reads it.
	origSweep := linkSweepInterval
	t.Cleanup(func() { linkSweepInterval = origSweep })
	linkSweepInterval = time.Hour

	v := newKernelVinbero(t, statePath)
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = v.Close()
		}
	})
	d, err := v.AttachDevice("rxa0", "")
	if err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	if on := rxVlanOn(t, "rxa0"); len(on) != 0 || d.RxVlan != RxVlanTurnedOff {
		t.Fatalf("after attach: on %v, state %v", on, d.RxVlan)
	}
	s, err := v.AttachDevice("rxb0", "")
	if err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	if on := rxVlanOn(t, "rxb0"); !slices.Equal(on, all) || s.RxVlan != RxVlanSoftware {
		t.Fatalf("software device: on %v, state %v", on, s.RxVlan)
	}

	// Turned on again while attached: the watch turns it off.
	if err := v.WatchDevices(); err != nil {
		t.Fatalf("WatchDevices: %v", err)
	}
	ns, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	c, err := openEthtoolConn(ns)
	_ = ns.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	// Twice: the first may meet the sweep the watch starts with; the
	// second, with the periodic sweep an hour away, only the link update.
	for _, feat := range []string{featRxVlanCtag, featRxVlanStag} {
		if err := c.setFeatures(d.Ifindex, []string{feat}, true); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for len(rxVlanOn(t, "rxa0")) != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("the watch did not turn %s off again", feat)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	if err := v.DetachDevice("rxa0"); err != nil {
		t.Fatalf("DetachDevice: %v", err)
	}
	if on := rxVlanOn(t, "rxa0"); !slices.Equal(on, all) {
		t.Fatalf("after detach: on %v, want %v", on, all)
	}

	// The stop (no graceful restart) detaches it and turns it back on.
	if _, err := v.AttachDevice("rxa0", ""); err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	if on := rxVlanOn(t, "rxa0"); len(on) != 0 {
		t.Fatalf("after the second attach: on %v", on)
	}
	closed = true
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if on := rxVlanOn(t, "rxa0"); !slices.Equal(on, all) {
		t.Fatalf("after the stop: on %v, want %v", on, all)
	}
}
