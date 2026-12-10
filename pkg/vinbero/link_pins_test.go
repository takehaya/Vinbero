package vinbero

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf/link"
	"go.uber.org/zap"
)

// fakePins is a linkPins over fakeLinkOps: a pinned link stays attached
// after its fd is closed, as a bpffs pin keeps it.
type fakePins struct {
	ops    *fakeLinkOps
	pinned map[string]*fakeLink // pin name -> link
	// takeErr, pinErr, and unpinErr fail take, pin, and Unpin.
	takeErr  map[string]error
	pinErr   map[string]error
	unpinErr error
	// history lists every pin made, in order, including those unpinned since.
	history []string
}

func newFakePins(ops *fakeLinkOps) *fakePins {
	return &fakePins{ops: ops, pinned: map[string]*fakeLink{}}
}

func (p *fakePins) take(kind string, ifindex int, mode string) (link.Link, bool, error) {
	if err := p.takeErr[kind]; err != nil {
		return nil, false, err
	}
	for name, l := range p.pinned {
		k, i, m, _ := parsePinName(name)
		if k != kind || i != ifindex {
			continue
		}
		if m != mode {
			delete(p.pinned, name)
			continue
		}
		p.ops.open[l.name]++ // the take opens a new fd
		return l, true, nil
	}
	return nil, false, nil
}

func (p *fakePins) pin(l link.Link, kind string, ifindex int, mode string) error {
	if err := p.pinErr[kind]; err != nil {
		return err
	}
	fl := l.(*fakeLink)
	fl.pins = p
	fl.pinName = pinName(kind, ifindex, mode)
	p.pinned[fl.pinName] = fl
	p.history = append(p.history, fl.pinName)
	return nil
}

func (p *fakePins) sweep(keep map[int]bool) (int, error) {
	n := 0
	for name := range p.pinned {
		if _, i, _, _ := parsePinName(name); !keep[i] {
			delete(p.pinned, name)
			n++
		}
	}
	return n, nil
}

func (l *fakeLink) Unpin() error {
	if l.pins != nil {
		if l.pins.unpinErr != nil {
			return l.pins.unpinErr
		}
		delete(l.pins.pinned, l.pinName)
	}
	return nil
}

// attached is the kinds and ifindexes still attached: an open fd or a pin.
func (p *fakePins) attached() []string {
	set := map[string]bool{}
	for k, n := range p.ops.open {
		if n > 0 {
			set[k] = true
		}
	}
	for _, l := range p.pinned {
		set[l.name] = true
	}
	return slices.Sorted(func(yield func(string) bool) {
		for k := range set {
			if !yield(k) {
				return
			}
		}
	})
}

func newPinnedVinbero(t *testing.T, ops *fakeLinkOps, pins *fakePins, statePath string, configDevices ...string) *Vinbero {
	t.Helper()
	v := newTestVinbero(t, ops, statePath, configDevices...)
	v.pins = pins
	return v
}

// Under graceful restart the links stay attached when the daemon stops; the
// next process takes them over, attaches nothing new, and puts its own
// programs on them only when told to.
func TestGracefulRestart_DevicesStayAttachedAndAreTakenOver(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth0", "veth1")
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if _, err := v1.AttachDevice("veth1", ""); err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}
	want := []string{"tc:10", "tc:11", "xdp:10", "xdp:11"}
	if got := pins.attached(); !slices.Equal(got, want) {
		t.Fatalf("attached after the daemon stopped = %v, want %v", got, want)
	}

	attaches := ops.attaches
	v2 := newPinnedVinbero(t, ops, pins, statePath, "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices: %v", err)
	}
	if ops.attaches != attaches {
		t.Errorf("the restart attached %d new XDP links, want the pinned ones taken over", ops.attaches-attaches)
	}
	if len(ops.replaced) != 0 {
		t.Fatalf("programs replaced before TakeOverPrograms: %v", ops.replaced)
	}
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	if got := slices.Sorted(slices.Values(ops.replaced)); !slices.Equal(got, want) {
		t.Errorf("replaced %v, want %v", got, want)
	}
	ops.replaced = nil
	if err := v2.TakeOverPrograms(); err != nil || len(ops.replaced) != 0 {
		t.Errorf("a second TakeOverPrograms replaced %v (%v)", ops.replaced, err)
	}

	// An operator's detach takes the device off for good: its pins go.
	if err := v2.DetachDevice("veth1"); err != nil {
		t.Fatalf("DetachDevice: %v", err)
	}
	if err := v2.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}
	if got := pins.attached(); !slices.Equal(got, []string{"tc:10", "xdp:10"}) {
		t.Errorf("attached after detach and stop = %v, want eth0 only", got)
	}
}

// A device the restarted daemon does not attach any more (dropped from
// internal.devices) loses its pinned links.
func TestGracefulRestart_SweepsPinsOfDevicesNotAttached(t *testing.T) {
	ops := newFakeLinkOps("eth0", "eth1")
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, filepath.Join(t.TempDir(), "state.json"), "eth0", "eth1")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	v2 := newPinnedVinbero(t, ops, pins, filepath.Join(t.TempDir(), "state.json"), "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices: %v", err)
	}
	if err := v2.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	if got := pins.attached(); !slices.Equal(got, []string{"tc:10", "xdp:10"}) {
		t.Errorf("attached = %v, want eth0 only", got)
	}
}

// A program that cannot be replaced is detached and attached anew rather
// than left running the earlier process's program.
func TestGracefulRestart_ReplaceFailureReattaches(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	v2 := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	attaches := ops.attaches
	ops.replaceErr = errors.New("link update not supported")
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	if ops.attaches != attaches+1 {
		t.Errorf("XDP attaches = %d, want one new attach after the failed replace", ops.attaches-attaches)
	}
	a := v2.attached["eth0"]
	if a == nil || a.xdpTaken || a.tcTaken {
		t.Fatalf("eth0 after the reattach = %+v", a)
	}
}

// The takeover puts this process's TC program on before its XDP program: a
// newer XDP program may hand packets to TC through metadata an earlier TC
// program does not read.
func TestGracefulRestart_TakeOverReplacesTCFirst(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	v2 := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	ops.calls = nil
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	if want := []string{"replace tc:10", "replace xdp:10"}; !slices.Equal(ops.calls, want) {
		t.Errorf("calls = %v, want %v", ops.calls, want)
	}
}

// A daemon that died between the two pins left one link pinned alone. The
// next start takes it over and attaches the missing link at once, so the
// port is not left running XDP without TC; the takeover then replaces the
// program of the link taken over.
func TestGracefulRestart_LonePinTakenOverWithItsPartner(t *testing.T) {
	for _, c := range []struct {
		name, lone        string
		wantStart         []string
		wantTakeOver      []string
		xdpTaken, tcTaken bool
	}{
		// What this build leaves: TCX is pinned first. Its program is
		// replaced before the new XDP link is attached.
		{"TCX pinned alone", pinTCX, []string{"replace tc:10", "attach xdp:10"}, nil, false, false},
		// What an earlier build, pinning XDP first, could leave.
		{"XDP pinned alone", pinXDP, []string{"attach tc:10"}, []string{"replace xdp:10"}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := newFakeLinkOps("eth0")
			pins := newFakePins(ops)
			var l link.Link
			var err error
			if c.lone == pinTCX {
				l, err = ops.attachTC(10)
			} else {
				l, err = ops.attachXDP(10, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := pins.pin(l, c.lone, 10, map[string]string{pinTCX: "", pinXDP: "driver"}[c.lone]); err != nil {
				t.Fatal(err)
			}
			_ = l.Close() // the process died: only the pin holds it
			ops.calls = nil

			v := newPinnedVinbero(t, ops, pins, "", "eth0")
			if err := v.AttachConfigDevices(); err != nil {
				t.Fatalf("AttachConfigDevices: %v", err)
			}
			if !slices.Equal(ops.calls, c.wantStart) {
				t.Errorf("start: calls = %v, want %v", ops.calls, c.wantStart)
			}
			a := v.attached["eth0"]
			if a == nil || a.xdpTaken != c.xdpTaken || a.tcTaken != c.tcTaken {
				t.Fatalf("eth0 = %+v, want xdpTaken=%t tcTaken=%t", a, c.xdpTaken, c.tcTaken)
			}
			if got := pins.attached(); !slices.Equal(got, []string{"tc:10", "xdp:10"}) {
				t.Errorf("attached = %v, want both links", got)
			}
			ops.calls = nil
			if err := v.TakeOverPrograms(); err != nil {
				t.Fatalf("TakeOverPrograms: %v", err)
			}
			if !slices.Equal(ops.calls, c.wantTakeOver) {
				t.Errorf("takeover: calls = %v, want %v", ops.calls, c.wantTakeOver)
			}
		})
	}
}

// When the TC program taken over cannot be replaced before a new XDP link
// joins it, the TCX link is detached and attached anew: no XDP link runs
// next to the earlier TC program, and the start does not fail.
func TestGracefulRestart_LoneTCXNotReplacedAttachesAnew(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	pins := newFakePins(ops)
	old, err := ops.attachTC(10)
	if err != nil {
		t.Fatal(err)
	}
	if err := pins.pin(old, pinTCX, 10, ""); err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	ops.replaceErr = errors.New("link update not supported")
	ops.calls = nil
	v := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if want := []string{"attach tc:10", "attach xdp:10"}; !slices.Equal(ops.calls, want) {
		t.Errorf("calls = %v, want %v", ops.calls, want)
	}
	a := v.attached["eth0"]
	if a == nil || a.xdpTaken || a.tcTaken || a.tc == old {
		t.Fatalf("eth0 = %+v, want new XDP and TCX links", a)
	}
	if l := pins.pinned[pinName(pinTCX, 10, "")]; l == nil || l == old {
		t.Errorf("TCX pin = %v, want the new link pinned in place of the earlier one", l)
	}
	if ops.open["tc:10"] != 1 {
		t.Errorf("open TCX links = %d, want only the new one", ops.open["tc:10"])
	}
}

// A device attached in another XDP mode than its pinned link is attached
// anew in the mode asked for.
func TestGracefulRestart_ModeChangeAttachesAnew(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	v2 := newPinnedVinbero(t, ops, pins, "", "eth0")
	v2.cfg.InternalConfig.BpfOptions.DeviceMode = "generic"
	attaches := ops.attaches
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if ops.attaches != attaches+1 {
		t.Errorf("XDP attaches = %d, want a new one in generic mode", ops.attaches-attaches)
	}
	// The TCX link is kept, with this process's program put on it before
	// the new XDP link: a new XDP program never runs next to an earlier TC
	// program.
	if a := v2.attached["eth0"]; a == nil || a.xdpTaken || a.tcTaken {
		t.Errorf("eth0 = %+v, want a new XDP link and the TCX link owned", a)
	}
	if !slices.Equal(ops.replaced, []string{"tc:10"}) {
		t.Errorf("replaced %v, want the TCX link's program before the XDP attach", ops.replaced)
	}
}

func TestParsePinName(t *testing.T) {
	for _, tc := range []struct {
		name, kind, mode string
		ifindex          int
		ok               bool
	}{
		{pinName(pinXDP, 7, "generic"), pinXDP, "generic", 7, true},
		{pinName(pinTCX, 9, ""), pinTCX, "", 9, true},
		{"xdp_7", "", "", 0, false},
		{"tcx_9_x", "", "", 0, false},
		{"sid_function_map", "", "", 0, false},
		{"xdp_a_generic", "", "", 0, false},
	} {
		k, i, m, ok := parsePinName(tc.name)
		if ok != tc.ok || k != tc.kind || i != tc.ifindex || m != tc.mode {
			t.Errorf("parsePinName(%q) = %q %d %q %v", tc.name, k, i, m, ok)
		}
	}
}

// A pinned link that cannot be read fails the attach rather than attaching
// a second TCX program next to it, and leaves the device as the earlier run
// left it: both of its links pinned and attached.
func TestGracefulRestart_UnreadablePinFailsTheAttach(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	pins := newFakePins(ops)
	v1 := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v1.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	pins.takeErr = map[string]error{pinTCX: errors.New("pin cannot be loaded")}
	v2 := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v2.AttachConfigDevices(); err == nil {
		t.Fatal("AttachConfigDevices succeeded with a TCX pin that cannot be read")
	}
	if ops.open["tc:10"] != 0 {
		t.Errorf("a new TCX link was attached next to the pinned one (%d open)", ops.open["tc:10"])
	}
	if got := pins.attached(); !slices.Equal(got, []string{"tc:10", "xdp:10"}) {
		t.Errorf("attached = %v, want the earlier run's two links, still pinned", got)
	}
}

// A device whose TCX link cannot be pinned does not have its XDP link
// pinned either, so a daemon that dies at any point never leaves XDP pinned
// without TC: the pair detaches together when the daemon stops.
func TestGracefulRestart_HalfPinnedDeviceDetachesWhole(t *testing.T) {
	ops := newFakeLinkOps("eth0")
	pins := newFakePins(ops)
	pins.pinErr = map[string]error{pinTCX: errors.New("bpffs full")}
	v := newPinnedVinbero(t, ops, pins, "", "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatal(err)
	}
	if len(pins.history) != 0 {
		t.Errorf("pins made = %v, want none", pins.history)
	}
	if err := v.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	if got := pins.attached(); len(got) != 0 {
		t.Errorf("attached after the stop = %v, want nothing", got)
	}
}

// A generation whose bum_flood_map cannot be opened (here a plain file, not a
// pinned map) keeps its pins, and so does the progs directory holding it:
// removed, its flood devmaps would stay in the kernel until reboot. The
// others are removed. This needs no root: nothing is loaded.
func TestDropEarlierGenerationsKeepsWhatCannotBeReleased(t *testing.T) {
	linkPinDir := t.TempDir()
	progs := filepath.Join(linkPinDir, progArrayDir)
	for _, gen := range []string{"11", "12", "13"} {
		if err := os.MkdirAll(filepath.Join(progs, gen), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(progs, "12", bumFloodPin), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dropEarlierGenerations(linkPinDir, map[string]bool{"13": true}, zap.NewNop()); err == nil {
		t.Error("no error for the generation that could not be released")
	}
	if got := gens(t, progs); !slices.Equal(got, []string{"12", "13"}) {
		t.Errorf("generations left = %v, want 12 (not released) and 13 (kept)", got)
	}
	if err := dropEarlierGenerations(linkPinDir, nil, zap.NewNop()); err == nil {
		t.Error("no error for the generation that could not be released")
	}
	if got := gens(t, progs); !slices.Equal(got, []string{"12"}) {
		t.Errorf("generations left after a drop of all = %v, want 12 only", got)
	}
	if err := os.Remove(filepath.Join(progs, "12", bumFloodPin)); err != nil {
		t.Fatal(err)
	}
	if err := dropEarlierGenerations(linkPinDir, nil, zap.NewNop()); err != nil {
		t.Fatalf("drop of all: %v", err)
	}
	if _, err := os.Stat(progs); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("progs directory left after everything was released: %v", err)
	}
	// keepAll keeps everything, a missing directory is no error.
	if err := dropEarlierGenerations(linkPinDir, map[string]bool{keepAll: true}, zap.NewNop()); err != nil {
		t.Errorf("keepAll: %v", err)
	}
}

func gens(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
