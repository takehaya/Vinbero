package vinbero

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/cilium/ebpf/link"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
)

// linkDeleted delivers a confirmed deletion without a netlink watcher.
func (v *Vinbero) linkDeleted(ifindex int) {
	v.devMu.Lock()
	a := v.byIfindex[ifindex]
	v.devMu.Unlock()
	if a != nil {
		v.forgetDeleted(a)
	}
}

// fakeLink stands in for a bpf_link; the embedded nil interface supplies the
// unexported marker method, and only Close (and, when pinned, Unpin) is ever
// called.
type fakeLink struct {
	link.Link
	ops  *fakeLinkOps
	name string
	// pins and pinName are set once the link is pinned (fakePins).
	pins    *fakePins
	pinName string
}

func (l *fakeLink) Close() error {
	l.ops.open[l.name]--
	return nil
}

type fakeLinkOps struct {
	ifindexes map[string]int // the interfaces that exist
	// reused marks the ifindexes another interface took after the one
	// attached there was deleted: the XDP link is off them.
	reused map[int]bool
	// altnames marks the names in ifindexes that are another name of an
	// interface, not its name (ip link property add altname).
	altnames  map[string]bool
	lookupErr error // a lookup failure that says nothing about existence
	xdpErr    error
	tcErr     error
	open      map[string]int // live links per "xdp:<ifindex>" / "tc:<ifindex>"
	attaches  int
	// replaced lists the links whose program replace put this process's
	// program on; replaceErr fails it.
	replaced   []string
	replaceErr error
	// onReplace, when set, runs at every replace, failed ones included.
	onReplace func(name string)
	// calls lists every attach ("attach xdp:<ifindex>") and replace
	// ("replace tc:<ifindex>") in order.
	calls []string
	// copyDev is the ifindex of the copy device; 0 has none, and making
	// one fails. copyCreated reports it made by bumCopyDev; removed counts
	// its removals.
	copyDev     int
	copyCreated bool
	removed     int
	// copyOthers counts other programs on the copy device's tc ingress;
	// copyMarked marks the interface named vinbero-bum as a copy device;
	// copyDetached detaches its TCX link behind vinberod's back.
	copyOthers   int
	copyMarked   bool
	copyDetached bool
	// linkLocked, when set, reports whether the caller holds v.devMu
	// while it reads the copy device's TCX link; unlockedReads counts
	// the reads without it.
	linkLocked    func() bool
	unlockedReads int
}

func newFakeLinkOps(names ...string) *fakeLinkOps {
	f := &fakeLinkOps{ifindexes: map[string]int{}, open: map[string]int{}}
	for i, n := range names {
		f.ifindexes[n] = 10 + i
	}
	return f
}

func (f *fakeLinkOps) ifindex(name string) (int, error) {
	if f.lookupErr != nil {
		return 0, f.lookupErr
	}
	if i, ok := f.ifindexes[name]; ok {
		return i, nil
	}
	return 0, fmt.Errorf("%w: %s", ErrNoInterface, name)
}

func (f *fakeLinkOps) name(ifindex int) (string, error) {
	if f.lookupErr != nil {
		return "", f.lookupErr
	}
	for n, i := range f.ifindexes {
		if i == ifindex && !f.altnames[n] {
			return n, nil
		}
	}
	return "", fmt.Errorf("%w: ifindex %d", ErrNoInterface, ifindex)
}

func (f *fakeLinkOps) links() (map[string]int, error) {
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	out := maps.Clone(f.ifindexes)
	maps.DeleteFunc(out, func(n string, _ int) bool { return f.altnames[n] })
	return out, nil
}

func (f *fakeLinkOps) attachXDP(ifindex int, _ link.XDPAttachFlags) (link.Link, error) {
	if f.xdpErr != nil {
		return nil, f.xdpErr
	}
	f.attaches++
	key := fmt.Sprintf("xdp:%d", ifindex)
	f.calls = append(f.calls, "attach "+key)
	f.open[key]++
	return &fakeLink{ops: f, name: key}, nil
}

func (f *fakeLinkOps) attachTC(ifindex int) (link.Link, error) {
	if f.tcErr != nil {
		return nil, f.tcErr
	}
	key := fmt.Sprintf("tc:%d", ifindex)
	f.calls = append(f.calls, "attach "+key)
	f.open[key]++
	return &fakeLink{ops: f, name: key}, nil
}

func (f *fakeLinkOps) replace(l link.Link, kind string) error {
	if f.onReplace != nil {
		f.onReplace(l.(*fakeLink).name)
	}
	if f.replaceErr != nil {
		return f.replaceErr
	}
	f.replaced = append(f.replaced, l.(*fakeLink).name)
	f.calls = append(f.calls, "replace "+l.(*fakeLink).name)
	return nil
}

func (f *fakeLinkOps) bumCopyDev() (int, bool, error) {
	if f.copyDev == 0 {
		return 0, false, errors.New("no copy device in this test")
	}
	return f.copyDev, f.copyCreated, nil
}

func (f *fakeLinkOps) bumCopyDevPrograms(ifindex int) (int, error) {
	return f.open[fmt.Sprintf("tc:%d", ifindex)] + f.copyOthers, nil
}

func (f *fakeLinkOps) bumCopyLinkAttached(_ link.Link, ifindex int) (bool, error) {
	if f.linkLocked != nil && !f.linkLocked() {
		f.unlockedReads++
	}
	return !f.copyDetached && f.open[fmt.Sprintf("tc:%d", ifindex)] > 0, nil
}

func (f *fakeLinkOps) bumCopyDevMarked(ifindex int) bool {
	if i, ok := f.ifindexes[bumCopyDevName]; ok && f.copyMarked && i == ifindex {
		return true
	}
	return f.copyDev != 0 && ifindex == f.copyDev
}

func (f *fakeLinkOps) removeBumCopyDev(ifindex int) error {
	if ifindex == f.copyDev {
		f.removed++
	}
	return nil
}

func (f *fakeLinkOps) xdpLinkOn(l link.Link, ifindex int) (bool, error) {
	return !f.reused[ifindex] && f.open[l.(*fakeLink).name] > 0, nil
}

// live is the number of links not closed yet.
func (f *fakeLinkOps) live() int {
	n := 0
	for _, c := range f.open {
		n += c
	}
	return n
}

func newTestVinbero(t *testing.T, ops *fakeLinkOps, statePath string, configDevices ...string) *Vinbero {
	t.Helper()
	cfg := &config.Config{}
	cfg.InternalConfig.BpfOptions.DeviceMode = "driver"
	v := &Vinbero{cfg: cfg, devOps: ops, logger: zap.NewNop()}
	for _, n := range configDevices {
		v.devices = append(v.devices, net.Interface{Name: n})
	}
	if statePath != "" {
		rm, err := netresource.NewResourceManager(statePath, zap.NewNop())
		if err != nil {
			t.Fatalf("NewResourceManager: %v", err)
		}
		v.resMgr = rm
	}
	return v
}

func TestAttachDevice(t *testing.T) {
	ops := newFakeLinkOps("eth0", "veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"), "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}

	d, err := v.AttachDevice("veth1", "")
	if err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	if d.Mode != "driver" || d.Ifindex != 11 || d.Config {
		t.Errorf("device = %+v, want the default mode on ifindex 11", d)
	}
	// Same mode (spelled out or defaulted): no second attach.
	if _, err := v.AttachDevice("veth1", "driver"); err != nil {
		t.Errorf("idempotent attach: %v", err)
	}
	if ops.attaches != 2 {
		t.Errorf("attaches = %d, want 2 (eth0 and veth1 once each)", ops.attaches)
	}
	if _, err := v.AttachDevice("veth1", "generic"); !errors.Is(err, ErrModeConflict) {
		t.Errorf("mode change = %v, want ErrModeConflict", err)
	}
	if _, err := v.AttachDevice("veth1", "bogus"); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("bad mode = %v, want ErrInvalidMode", err)
	}
	if _, err := v.AttachDevice("missing0", ""); !errors.Is(err, ErrNoInterface) {
		t.Errorf("missing interface = %v, want ErrNoInterface", err)
	}
	// A config device attaches idempotently but is never persisted.
	if d, err := v.AttachDevice("eth0", ""); err != nil || !d.Config {
		t.Errorf("attach of a config device = %+v, %v", d, err)
	}
	if _, err := v.AttachDevice("eth0", "generic"); !errors.Is(err, ErrModeConflict) {
		t.Errorf("config device in another mode = %v, want ErrModeConflict", err)
	}
	if got := v.resMgr.ListDevices(); !slices.Equal(got, []netresource.ManagedDevice{{Name: "veth1", Mode: "driver"}}) {
		t.Errorf("state devices = %v", got)
	}
	if got := v.ListDevices(); len(got) != 2 || got[0].Name != "eth0" || got[1].Name != "veth1" {
		t.Errorf("ListDevices = %+v", got)
	}
}

// A failing TC attach leaves nothing attached (XDP is not tried) and
// nothing recorded.
func TestAttachDevice_RollbackOnTCFailure(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	ops.tcErr = errors.New("tcx unsupported")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err == nil {
		t.Fatal("AttachDevice with a failing TC attach: want error")
	}
	if ops.live() != 0 {
		t.Errorf("live links after rollback = %v", ops.open)
	}
	if len(v.ListDevices()) != 0 || len(v.resMgr.ListDevices()) != 0 {
		t.Error("a failed attach left a record")
	}
	ops.tcErr = nil
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Errorf("retry after the failure: %v", err)
	}
}

// TC goes on before XDP: vinbero_main hands packets over to
// vinbero_tc_ingress, and a port must never run XDP without it.
func TestAttachDevice_TCBeforeXDP(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	if want := []string{"attach tc:10", "attach xdp:10"}; !slices.Equal(ops.calls, want) {
		t.Errorf("calls = %v, want %v", ops.calls, want)
	}
}

// A failing XDP attach closes the TCX link again: no half-attached device,
// nothing recorded.
func TestAttachDevice_RollbackOnXDPFailure(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	ops.xdpErr = errors.New("xdp unsupported")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	if _, err := v.AttachDevice("veth1", ""); err == nil {
		t.Fatal("AttachDevice with a failing XDP attach: want error")
	}
	if want := []string{"attach tc:10"}; !slices.Equal(ops.calls, want) {
		t.Errorf("calls = %v, want %v (the TCX link the rollback closes)", ops.calls, want)
	}
	if ops.live() != 0 {
		t.Errorf("live links after rollback = %v", ops.open)
	}
	if len(v.ListDevices()) != 0 || len(v.resMgr.ListDevices()) != 0 {
		t.Error("a failed attach left a record")
	}
	ops.xdpErr = nil
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Errorf("retry after the failure: %v", err)
	}
}

func TestDetachDevice(t *testing.T) {
	ops := newFakeLinkOps("eth0", "veth1", "veth2")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"), "eth0")
	if err := v.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	for _, n := range []string{"veth1", "veth2"} {
		if _, err := v.AttachDevice(n, ""); err != nil {
			t.Fatalf("AttachDevice(%s): %v", n, err)
		}
	}

	if err := v.DetachDevice("veth1"); err != nil {
		t.Fatalf("DetachDevice: %v", err)
	}
	if ops.open["xdp:11"] != 0 || ops.open["tc:11"] != 0 {
		t.Errorf("veth1 links still open: %v", ops.open)
	}
	if err := v.DetachDevice("veth1"); !errors.Is(err, ErrNotAttached) {
		t.Errorf("second detach = %v, want ErrNotAttached", err)
	}
	if err := v.DetachDevice("eth0"); !errors.Is(err, ErrConfigDevice) {
		t.Errorf("detach of a config device = %v, want ErrConfigDevice", err)
	}

	// The interface vanished (pod deleted): the detach still succeeds.
	delete(ops.ifindexes, "veth2")
	if err := v.DetachDevice("veth2"); err != nil {
		t.Errorf("detach of a vanished interface: %v", err)
	}
	// Also when the link watcher already forgot it.
	if err := v.DetachDevice("veth2"); err != nil {
		t.Errorf("second detach of a vanished interface: %v", err)
	}
	if got := v.resMgr.ListDevices(); len(got) != 0 {
		t.Errorf("state devices after detach = %v", got)
	}
	if got := v.ListDevices(); len(got) != 1 || got[0].Name != "eth0" {
		t.Errorf("ListDevices = %+v", got)
	}
}

// ListDevices leaves out an attachment whose interface is gone without
// forgetting it; the link watcher's deletion and sweep forget it. An attach
// on a recreated interface (same name, new ifindex) replaces the stale
// links.
func TestDevices_StaleAttachments(t *testing.T) {
	ops := newFakeLinkOps("veth1", "veth2", "veth3")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	for _, n := range []string{"veth1", "veth2", "veth3"} {
		if _, err := v.AttachDevice(n, ""); err != nil {
			t.Fatalf("AttachDevice(%s): %v", n, err)
		}
	}
	// A failed dump lists everything.
	ops.lookupErr = errors.New("ENOBUFS")
	if got := v.ListDevices(); len(got) != 3 {
		t.Errorf("a failed dump hid devices: %+v", got)
	}
	ops.lookupErr = nil

	delete(ops.ifindexes, "veth1")
	if got := v.ListDevices(); len(got) != 2 || got[0].Name != "veth2" {
		t.Errorf("ListDevices = %+v, want veth2 and veth3", got)
	}
	if len(v.resMgr.ListDevices()) != 3 || ops.live() != 6 {
		t.Error("ListDevices changed the attachments or the state")
	}

	// A deletion event for another ifindex (the name was reused) is ignored.
	idx1 := v.attached["veth1"].Ifindex
	v.linkDeleted(idx1 + 100)
	if len(v.attached) != 3 {
		t.Error("deletion of another ifindex dropped veth1")
	}
	v.linkDeleted(idx1)
	if _, ok := v.attached["veth1"]; ok || ops.live() != 4 {
		t.Errorf("veth1 still attached after its deletion (links %v)", ops.open)
	}
	if got := v.resMgr.ListDevices(); len(got) != 2 {
		t.Errorf("state devices = %v, want veth2 and veth3", got)
	}

	// The sweep forgets whatever is not present any more.
	delete(ops.ifindexes, "veth3")
	present, _ := ops.links()
	v.pruneDevices(present, ops)
	if got := v.resMgr.ListDevices(); len(got) != 1 || got[0].Name != "veth2" {
		t.Errorf("state devices after the sweep = %v, want only veth2", got)
	}

	ops.ifindexes["veth2"] = 99 // deleted and recreated under the same name
	d, err := v.AttachDevice("veth2", "")
	if err != nil {
		t.Fatalf("attach on the recreated interface: %v", err)
	}
	if d.Ifindex != 99 {
		t.Errorf("ifindex = %d, want 99", d.Ifindex)
	}
	if ops.live() != 2 || ops.open["xdp:99"] != 1 || ops.open["tc:99"] != 1 {
		t.Errorf("links = %v, want only the pair on ifindex 99", ops.open)
	}
}

// A detach whose state write failed is retried: the device is no longer
// attached, but the retry removes the record instead of NOT_FOUND, so the
// next start does not attach it again.
func TestDetachDevice_RetryAfterPersistFailure(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, statePath)
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	// Renaming the new state onto a directory fails, also for root.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := v.DetachDevice("veth1"); err == nil {
		t.Fatal("detach with an unwritable state file succeeded")
	}
	if ops.live() != 0 {
		t.Errorf("links still open: %v", ops.open)
	}
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := v.DetachDevice("veth1"); err != nil {
		t.Fatalf("retried detach: %v", err)
	}
	reloaded, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.ListDevices(); len(got) != 0 {
		t.Errorf("state on disk = %v, want none", got)
	}
	if err := v.DetachDevice("veth1"); !errors.Is(err, ErrNotAttached) {
		t.Errorf("third detach = %v, want ErrNotAttached", err)
	}
}

// With xdp BUM replication every device must use internal.bpf.device_mode:
// the BPF program is built for that one mode.
func TestAttachDevice_XDPBumFixesMode(t *testing.T) {
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	v.cfg.Setting.L2.BumMode = config.BumModeXDP
	if !v.cfg.Setting.L2.AnyXDP() {
		t.Fatal("test config does not enable xdp BUM")
	}
	if _, err := v.AttachDevice("veth1", "generic"); !errors.Is(err, ErrModeConflict) {
		t.Errorf("attach in another mode = %v, want ErrModeConflict", err)
	}
	if ops.live() != 0 {
		t.Errorf("refused attach left links: %v", ops.open)
	}
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Errorf("attach in device_mode: %v", err)
	}

	// Without xdp BUM a per-device mode stays allowed.
	v2 := newTestVinbero(t, newFakeLinkOps("veth1"), "")
	if _, err := v2.AttachDevice("veth1", "generic"); err != nil {
		t.Errorf("attach in another mode without xdp BUM: %v", err)
	}
}

// An invalid internal.bpf.device_mode fails the boot even without
// internal.devices: every runtime attach without a mode would fail.
func TestAttachConfigDevices_InvalidMode(t *testing.T) {
	v := newTestVinbero(t, newFakeLinkOps(), "")
	v.cfg.InternalConfig.BpfOptions.DeviceMode = "native"
	if err := v.AttachConfigDevices(); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("AttachConfigDevices = %v, want ErrInvalidMode", err)
	}
}

// After a restart the state devices are attached again. An entry whose
// interface is gone or that internal.devices now declares is dropped; one
// that fails to attach for another reason stays for the next start. None of
// them fails the boot.
func TestReconcileDevices(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("eth0", "veth1", "veth2", "veth3")
	v := newTestVinbero(t, ops, statePath)
	for _, n := range []string{"eth0", "veth1", "veth2", "veth3"} {
		if _, err := v.AttachDevice(n, "generic"); err != nil {
			t.Fatalf("AttachDevice(%s): %v", n, err)
		}
	}
	if err := v.closeAllDevices(); err != nil {
		t.Fatalf("closeAllDevices: %v", err)
	}
	if ops.live() != 0 {
		t.Fatalf("links after Close = %v", ops.open)
	}

	// Restart: eth0 moved into internal.devices, veth2 is gone, veth3 now
	// refuses XDP (the fake fails every later XDP attach after eth0's).
	delete(ops.ifindexes, "veth2")
	v2 := newTestVinbero(t, ops, statePath, "eth0")
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	failVeth3 := &failingOps{fakeLinkOps: ops, fail: 13}
	v2.devOps = failVeth3
	if err := v2.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices: %v", err)
	}
	got := v2.ListDevices()
	if len(got) != 2 || got[0].Name != "eth0" || !got[0].Config || got[1].Name != "veth1" || got[1].Mode != "generic" {
		t.Errorf("devices after reconcile = %+v, want config eth0 and generic veth1", got)
	}
	reloaded, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload state: %v", err)
	}
	want := []netresource.ManagedDevice{{Name: "veth1", Mode: "generic"}, {Name: "veth3", Mode: "generic"}}
	if got := reloaded.ListDevices(); !slices.Equal(got, want) {
		t.Errorf("state on disk = %v, want %v", got, want)
	}
}

// failingOps fails the XDP attach on one ifindex.
type failingOps struct {
	*fakeLinkOps
	fail int
}

func (f *failingOps) attachXDP(ifindex int, flags link.XDPAttachFlags) (link.Link, error) {
	if ifindex == f.fail {
		return nil, errors.New("EOPNOTSUPP")
	}
	return f.fakeLinkOps.attachXDP(ifindex, flags)
}

// Attaches and detaches made at once all reach the state file: each call
// returns once its record is written, though they wait for the write after
// letting go of devMu.
func TestAttachDetachDevice_Concurrent(t *testing.T) {
	const n = 16
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("veth%d", i)
	}
	statePath := filepath.Join(t.TempDir(), "state.json")
	v := newTestVinbero(t, newFakeLinkOps(names...), statePath)
	saved := func() []string {
		m, err := netresource.NewResourceManager(statePath, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, d := range m.ListDevices() {
			got = append(got, d.Name)
		}
		slices.Sort(got)
		return got
	}
	each := func(fn func(name string)) {
		var wg sync.WaitGroup
		for _, name := range names {
			wg.Go(func() { fn(name) })
		}
		wg.Wait()
	}
	each(func(name string) {
		if _, err := v.AttachDevice(name, ""); err != nil {
			t.Error(err)
			return
		}
		if !slices.Contains(saved(), name) {
			t.Errorf("AttachDevice %s returned before the state file held it", name)
		}
	})
	if got := saved(); len(got) != n {
		t.Fatalf("state file holds %v, want all %d devices", got, n)
	}
	each(func(name string) {
		if err := v.DetachDevice(name); err != nil {
			t.Error(err)
			return
		}
		if slices.Contains(saved(), name) {
			t.Errorf("DetachDevice %s returned before the state file dropped it", name)
		}
	})
	if got := saved(); len(got) != 0 {
		t.Errorf("state file holds %v after every detach", got)
	}
}

// A detach of a device another detach took off answers once that detach's
// write is on disk: the two may come at once (a retried CNI DEL), and the
// second must not report the device gone while the file still has it.
func TestDetachDevice_RepeatWaitsForTheFirstWrite(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	ops := newFakeLinkOps("veth1")
	v := newTestVinbero(t, ops, statePath)
	if _, err := v.AttachDevice("veth1", ""); err != nil {
		t.Fatal(err)
	}
	v.devMu.Lock()
	_, _, firstSaved, err := v.detachLocked("veth1") // the first detach, not yet waiting
	v.devMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	delete(ops.ifindexes, "veth1") // the pod's veth is gone too
	if err := v.DetachDevice("veth1"); err != nil {
		t.Fatalf("repeated detach: %v", err)
	}
	reloaded, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.ListDevices(); len(got) != 0 {
		t.Errorf("the repeated detach answered with %v still on disk", got)
	}
	if err := firstSaved(); err != nil {
		t.Fatal(err)
	}
}

// AttachedIfindex returns (0, false) only when detachment is confirmed: a
// failed Unpin on detach or a failed TC attach leaving a taken-over XDP link
// pinned keeps reporting (ifindex, true) until a clean re-attach and detach.
func TestAttachedIfindex_PreservesUncertainDetachAndRollback(t *testing.T) {
	ops := newFakeLinkOps("vb0", "vb1")
	pins := newFakePins(ops)
	v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
	v.pins = pins

	if idx, ok := v.AttachedIfindex("vb0"); ok || idx != 0 {
		t.Fatalf("before attach: AttachedIfindex = (%d, %v), want (0, false)", idx, ok)
	}
	if _, err := v.AttachDevice("vb0", ""); err != nil {
		t.Fatalf("AttachDevice vb0: %v", err)
	}
	wantIdx := uint32(ops.ifindexes["vb0"])
	if idx, ok := v.AttachedIfindex("vb0"); !ok || idx != wantIdx {
		t.Fatalf("while attached: AttachedIfindex = (%d, %v), want (%d, true)", idx, ok, wantIdx)
	}

	// Simulate graceful-restart Unpin failure on detach: the pinned XDP link
	// stays attached in the kernel even though v.attached drops the record.
	pins.unpinErr = errors.New("bpffs read-only")
	if err := v.DetachDevice("vb0"); err == nil {
		t.Fatal("DetachDevice with failing Unpin succeeded, want error")
	}
	if idx, ok := v.AttachedIfindex("vb0"); !ok || idx != wantIdx {
		t.Fatalf("after failed detach: AttachedIfindex = (%d, %v), want (%d, true)", idx, ok, wantIdx)
	}
	// A retried DetachDevice hits detachRecordLocked (no kernel link close)
	// and must not falsely clear uncertainAttach.
	_ = v.DetachDevice("vb0")
	if idx, ok := v.AttachedIfindex("vb0"); !ok || idx != wantIdx {
		t.Fatalf("after retried detach: AttachedIfindex = (%d, %v), want (%d, true)", idx, ok, wantIdx)
	}

	// Once Unpin recovers, a clean re-attach and detach clears the uncertain mark.
	pins.unpinErr = nil
	if _, err := v.AttachDevice("vb0", ""); err != nil {
		t.Fatalf("re-attach vb0: %v", err)
	}
	if err := v.DetachDevice("vb0"); err != nil {
		t.Fatalf("clean detach vb0: %v", err)
	}
	if idx, ok := v.AttachedIfindex("vb0"); ok || idx != 0 {
		t.Fatalf("after clean detach: AttachedIfindex = (%d, %v), want (0, false)", idx, ok)
	}

	// Simulate TC attach failure while a taken-over XDP pin remains attached.
	if _, err := v.AttachDevice("vb1", ""); err != nil {
		t.Fatalf("AttachDevice vb1: %v", err)
	}
	v2 := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state2.json"))
	v2.pins = pins
	ops.tcErr = errors.New("tc attach failed")
	delete(pins.pinned, pinName(pinTCX, ops.ifindexes["vb1"], ""))
	if _, err := v2.AttachDevice("vb1", ""); err == nil {
		t.Fatal("AttachDevice vb1 with failing TC succeeded, want error")
	}
	wantIdx1 := uint32(ops.ifindexes["vb1"])
	if idx, ok := v2.AttachedIfindex("vb1"); !ok || idx != wantIdx1 {
		t.Fatalf("after taken-over XDP rollback: AttachedIfindex = (%d, %v), want (%d, true)", idx, ok, wantIdx1)
	}

	// Rename + failed Unpin on detach, before the device watch followed the
	// rename: the interface is still there under its new name, so the
	// detach reports the error, and the raw unpin error keeps the original
	// ifindex marked uncertain.
	ops.tcErr = nil
	ops.ifindexes["vb2"] = 30
	if _, err := v.AttachDevice("vb2", ""); err != nil {
		t.Fatalf("AttachDevice vb2: %v", err)
	}
	delete(ops.ifindexes, "vb2")
	ops.ifindexes["vb2-renamed"] = 30
	pins.unpinErr = errors.New("bpffs read-only")
	if err := v.DetachDevice("vb2"); err == nil {
		t.Fatal("DetachDevice renamed vb2 with failing Unpin succeeded, want error")
	}
	if idx, ok := v.AttachedIfindex("vb2"); !ok || idx != 30 {
		t.Fatalf("after renamed failed-Unpin detach: AttachedIfindex = (%d, %v), want (30, true)", idx, ok)
	}
	pins.unpinErr = nil

	// XDP-stage graceful-restart take failure: an unreadable pinned XDP link
	// may still be attached in the kernel, so AttachedIfindex must stay true.
	ops.ifindexes["vb3"] = 31
	pins.takeErr = map[string]error{pinXDP: errors.New("corrupt xdp pin")}
	if _, err := v.AttachDevice("vb3", ""); err == nil {
		t.Fatal("AttachDevice vb3 with takeErr succeeded, want error")
	}
	if idx, ok := v.AttachedIfindex("vb3"); !ok || idx != 31 {
		t.Fatalf("after XDP pin take failure: AttachedIfindex = (%d, %v), want (31, true)", idx, ok)
	}
	pins.takeErr = nil

	// reattachLocked failure after failed detach cleanup: TakeOverPrograms
	// drops v.attached[name] but must preserve uncertainAttach with its ifindex.
	ops.ifindexes["vb4"] = 32
	if _, err := v.AttachDevice("vb4", ""); err != nil {
		t.Fatalf("AttachDevice vb4: %v", err)
	}
	v3 := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state3.json"))
	v3.pins = pins
	if _, err := v3.AttachDevice("vb4", ""); err != nil {
		t.Fatalf("v3 take-over AttachDevice vb4: %v", err)
	}
	ops.replaceErr = errors.New("replace unsupported")
	pins.unpinErr = errors.New("bpffs read-only")
	// Force reattachLocked to fail before openLinks (invalid mode), verifying
	// that reattachLocked itself preserves uncertainAttach after closeErr != nil.
	v3.devMu.Lock()
	v3.attached["vb4"].Mode = "invalid"
	v3.devMu.Unlock()
	if err := v3.TakeOverPrograms(); err == nil {
		t.Fatal("TakeOverPrograms succeeded, want error")
	}
	if idx, ok := v3.AttachedIfindex("vb4"); !ok || idx != 32 {
		t.Fatalf("after failed reattachLocked: AttachedIfindex = (%d, %v), want (32, true)", idx, ok)
	}

	// XDP attach failure under graceful restart (after TCX succeeds and rolls
	// back): openLinks must keep the ifindex marked uncertain while v.pins != nil.
	ops.replaceErr = nil
	ops.xdpErr = errors.New("xdp attach failed")
	pins.unpinErr = nil
	ops.ifindexes["vb5"] = 33
	if _, err := v.AttachDevice("vb5", ""); err == nil {
		t.Fatal("AttachDevice vb5 with failing XDP succeeded, want error")
	}
	if idx, ok := v.AttachedIfindex("vb5"); !ok || idx != 33 {
		t.Fatalf("after graceful-restart XDP attach failure: AttachedIfindex = (%d, %v), want (33, true)", idx, ok)
	}
	ops.xdpErr = nil

	// dropLocked cleanup failure: closeAttachments error while dropping a stale
	// attachment must keep the ifindex marked uncertain.
	ops.ifindexes["vb6"] = 34
	if _, err := v.AttachDevice("vb6", ""); err != nil {
		t.Fatalf("AttachDevice vb6: %v", err)
	}
	pins.unpinErr = errors.New("bpffs read-only")
	v.devMu.Lock()
	v.dropLocked(v.attached["vb6"], "stale")
	v.devMu.Unlock()
	if idx, ok := v.AttachedIfindex("vb6"); !ok || idx != 34 {
		t.Fatalf("after dropLocked close error: AttachedIfindex = (%d, %v), want (34, true)", idx, ok)
	}
	pins.unpinErr = nil

	// Startup ReconcileDevices failure: non-ErrNoInterface attach failure marks
	// uncertainAttach with the resolved ifindex (or 0 when lookup itself fails).
	reconcileState := filepath.Join(t.TempDir(), "reconcile.json")
	rm, err := netresource.NewResourceManager(reconcileState, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.AddDevice("vb7", "generic"); err != nil {
		t.Fatal(err)
	}
	rOps := newFakeLinkOps("vb7")
	rOps.ifindexes["vb7"] = 35
	rOps.xdpErr = errors.New("xdp attach failed")
	vr := newTestVinbero(t, rOps, reconcileState)
	if err := vr.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices (known ifindex): %v", err)
	}
	if idx, ok := vr.AttachedIfindex("vb7"); !ok || idx != 35 {
		t.Fatalf("after ReconcileDevices failure (known ifindex): AttachedIfindex = (%d, %v), want (35, true)", idx, ok)
	}

	reconcileUnknownState := filepath.Join(t.TempDir(), "reconcile-unknown.json")
	rmUnknown, err := netresource.NewResourceManager(reconcileUnknownState, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := rmUnknown.AddDevice("vb8", "generic"); err != nil {
		t.Fatal(err)
	}
	rOpsUnknown := newFakeLinkOps()
	rOpsUnknown.lookupErr = errors.New("netlink busy")
	vrUnknown := newTestVinbero(t, rOpsUnknown, reconcileUnknownState)
	if err := vrUnknown.ReconcileDevices(); err != nil {
		t.Fatalf("ReconcileDevices (unknown ifindex): %v", err)
	}
	if idx, ok := vrUnknown.AttachedIfindex("vb8"); !ok || idx != 0 {
		t.Fatalf("after ReconcileDevices failure (unknown ifindex): AttachedIfindex = (%d, %v), want (0, true)", idx, ok)
	}
}
