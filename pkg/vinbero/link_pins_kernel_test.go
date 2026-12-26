package vinbero

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/config"
)

// programIDs are the XDP program id and the TCX ingress program ids on name.
func programIDs(t *testing.T, name string) (uint32, []ebpf.ProgramID) {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName %s: %v", name, err)
	}
	var xdp uint32
	if x := l.Attrs().Xdp; x != nil && x.Attached {
		xdp = x.ProgId
	}
	res, err := link.QueryPrograms(link.QueryOptions{Target: l.Attrs().Index, Attach: ebpf.AttachTCXIngress})
	if err != nil {
		t.Fatalf("query TCX on %s: %v", name, err)
	}
	ids := make([]ebpf.ProgramID, 0, len(res.Programs))
	for _, p := range res.Programs {
		ids = append(ids, p.ID)
	}
	return xdp, ids
}

// tailCallsIntact reports whether the pinned tail-call table at path still
// holds the End program (index 1).
func tailCallsIntact(t *testing.T, path string) bool {
	t.Helper()
	m, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		t.Fatalf("load pinned tail-call table: %v", err)
	}
	defer m.Close()
	var id uint32
	return m.Lookup(uint32(1), &id) == nil && id != 0
}

func newRestartVinbero(t *testing.T, pinDir string, gr bool, devices ...string) *Vinbero {
	t.Helper()
	yaml := "internal:\n  bpf:\n    device_mode: generic\n  devices:\n"
	for _, d := range devices {
		yaml += fmt.Sprintf("    - %s\n", d)
	}
	yaml += fmt.Sprintf("settings:\n  state_path: %s\n  pin_maps:\n    enabled: true\n    path: %s\n  graceful_restart:\n    enabled: %v\n",
		filepath.Join(t.TempDir(), "state.json"), pinDir, gr)
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	v, err := NewVinbero(cfg, zap.NewNop())
	if err != nil {
		t.Fatalf("NewVinbero: %v", err)
	}
	if err := v.AttachConfigDevices(); err != nil {
		_ = v.Close()
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	if err := v.InitResourceManager(); err != nil {
		_ = v.Close()
		t.Fatalf("InitResourceManager: %v", err)
	}
	return v
}

// Under graceful restart the device keeps its programs while no daemon runs;
// the next daemon takes the links over (one TCX program, not two) and puts
// its own programs on them in place. A start without graceful restart
// detaches what was left, and its stop detaches as before. Needs root.
func TestGracefulRestart_KernelLinksSurviveTheProcess(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kgr0", "kgr0p")
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-gr-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	v1 := newRestartVinbero(t, pinDir, true, "kgr0")
	xdp1, tc1 := programIDs(t, "kgr0")
	if xdp1 == 0 || len(tc1) != 1 {
		t.Fatalf("first start: xdp=%d tcx=%v", xdp1, tc1)
	}
	gen1, err := v1.generation()
	if err != nil {
		t.Fatal(err)
	}
	if err := v1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if xdp, tc := programIDs(t, "kgr0"); xdp != xdp1 || len(tc) != 1 || tc[0] != tc1[0] {
		t.Fatalf("after the daemon stopped: xdp=%d tcx=%v, want the first programs still attached", xdp, tc)
	}
	// The kernel empties a tail-call table when its last user reference
	// closes; the pin keeps the attached program's tail calls in place.
	if !tailCallsIntact(t, filepath.Join(pinDir, "links", progArrayDir, gen1, "sid_endpoint_progs")) {
		t.Fatal("the stopped daemon's tail-call table is empty")
	}

	v2 := newRestartVinbero(t, pinDir, true, "kgr0")
	if xdp, tc := programIDs(t, "kgr0"); xdp != xdp1 || len(tc) != 1 || tc[0] != tc1[0] {
		t.Fatalf("taken over, before the replace: xdp=%d tcx=%v, want the first programs", xdp, tc)
	}
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	xdp2, tc2 := programIDs(t, "kgr0")
	if xdp2 == 0 || xdp2 == xdp1 || len(tc2) != 1 || tc2[0] == tc1[0] {
		t.Fatalf("after the replace: xdp=%d tcx=%v, want new programs in place of %d %v", xdp2, tc2, xdp1, tc1)
	}
	gen2, err := v2.generation()
	if err != nil {
		t.Fatal(err)
	}
	if gens, _ := os.ReadDir(filepath.Join(pinDir, "links", progArrayDir)); len(gens) != 1 || gens[0].Name() != gen2 {
		t.Errorf("tail-call generations pinned after the takeover = %v, want only %s", gens, gen2)
	}
	if err := v2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	v3 := newRestartVinbero(t, pinDir, false, "kgr0")
	xdp3, tc3 := programIDs(t, "kgr0")
	if xdp3 == 0 || xdp3 == xdp2 || len(tc3) != 1 {
		t.Fatalf("start without graceful restart: xdp=%d tcx=%v, want one fresh pair", xdp3, tc3)
	}
	if entries, _ := os.ReadDir(filepath.Join(pinDir, "links")); len(entries) != 0 {
		t.Errorf("link and tail-call pins left: %v", entries)
	}
	if err := v3.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if xdp, tc := programIDs(t, "kgr0"); xdp != 0 || len(tc) != 0 {
		t.Errorf("after a stop without graceful restart: xdp=%d tcx=%v, want nothing", xdp, tc)
	}
}

// A file in the pin directory whose name only looks like a pin of the device
// does not fail the takeover: take looks the device's pin up by name, not by
// listing every device's pin. Needs root.
func TestGracefulRestart_KernelTakePinByName(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kgr4", "kgr4p")
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-gr-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	v1 := newRestartVinbero(t, pinDir, true, "kgr4")
	if err := v1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	l, err := netlink.LinkByName("kgr4")
	if err != nil {
		t.Fatal(err)
	}
	// A leftover object for the same ifindex in another mode. Listing the
	// directory would try to load it as a link, fail, and refuse the takeover.
	junk := filepath.Join(pinDir, "links", fmt.Sprintf("xdp_%d_driver", l.Attrs().Index))
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatalf("new map: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.Pin(junk); err != nil {
		t.Fatalf("pin a map under a link's name: %v", err)
	}
	v2 := newRestartVinbero(t, pinDir, true, "kgr4")
	if err := v2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// A pin of another XDP mode left for the same interface (a device that
// changed mode, or a detach whose unpin failed) is detached and removed even
// when the pin of the current mode is taken over. Needs root.
func TestGracefulRestart_KernelTakeDropsAStaleOtherModePin(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kgr5", "kgr5p")
	addVeth(t, "kgr6", "kgr6p")
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-gr-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	v1 := newRestartVinbero(t, pinDir, true, "kgr5")
	if err := v1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	dev, err := netlink.LinkByName("kgr5")
	if err != nil {
		t.Fatal(err)
	}
	other, err := netlink.LinkByName("kgr6")
	if err != nil {
		t.Fatal(err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.XDP, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2 /* XDP_PASS */), asm.Return()},
	})
	if err != nil {
		t.Fatalf("new XDP program: %v", err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	lnk, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: other.Attrs().Index, Flags: link.XDPGenericMode})
	if err != nil {
		t.Fatalf("attach XDP on kgr6: %v", err)
	}
	t.Cleanup(func() { _ = lnk.Close() })
	stale := filepath.Join(pinDir, "links", fmt.Sprintf("xdp_%d_driver", dev.Attrs().Index))
	if err := lnk.Pin(stale); err != nil {
		t.Fatalf("pin the link under another mode's name: %v", err)
	}
	v2 := newRestartVinbero(t, pinDir, true, "kgr5")
	if err := v2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stale pin of another mode was left: %v", err)
	}
}

// A device deleted while it was taken over loses its pins with it: the
// link watcher forgets the attachment, and the next start finds nothing to
// take over. Needs root.
func TestGracefulRestart_KernelDeletedDeviceUnpins(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kgr1", "kgr1p")
	addVeth(t, "kgr2", "kgr2p")
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-gr-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	v := newRestartVinbero(t, pinDir, true, "kgr1")
	defer func() { _ = v.Close() }()
	if _, err := v.AttachDevice("kgr2", ""); err != nil {
		t.Fatalf("AttachDevice: %v", err)
	}
	l, err := netlink.LinkByName("kgr2")
	if err != nil {
		t.Fatal(err)
	}
	ifindex := l.Attrs().Index
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	v.linkDeleted(ifindex)
	entries, err := os.ReadDir(filepath.Join(pinDir, "links"))
	if err != nil {
		t.Fatal(err)
	}
	links, copyDev := 0, 0
	for _, e := range entries {
		_, i, _, ok := parsePinName(e.Name())
		if !ok {
			continue
		}
		if v.bumDev != nil && i == v.bumDev.ifindex {
			copyDev++
			continue
		}
		links++
		if i == ifindex {
			t.Errorf("pin of the deleted device left: %s", e.Name())
		}
	}
	if links != 2 || copyDev != 1 {
		t.Errorf("link pins = %v, want kgr1's XDP and TCX, and the copy device's TCX", entries)
	}
}

func pinnedGenerations(t *testing.T, pinDir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Join(pinDir, "links", progArrayDir))
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// A start that pinned its tail-call tables and failed before it took the
// links over leaves a set no program uses; the next start removes it and
// keeps the set the attached programs run with. Needs root.
func TestGracefulRestart_KernelFailedStartLeavesNoTailCalls(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kgr3", "kgr3p")
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-gr-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	v1 := newRestartVinbero(t, pinDir, true, "kgr3")
	gen1, _ := v1.generation()
	if err := v1.Close(); err != nil {
		t.Fatal(err)
	}
	// The second start stops before TakeOverPrograms.
	v2 := newRestartVinbero(t, pinDir, true, "kgr3")
	gen2, _ := v2.generation()
	if err := v2.Close(); err != nil {
		t.Fatal(err)
	}
	v3 := newRestartVinbero(t, pinDir, true, "kgr3")
	defer func() { _ = v3.Close() }()
	gen3, _ := v3.generation()
	got := pinnedGenerations(t, pinDir)
	if !slices.Contains(got, gen1) || slices.Contains(got, gen2) || !slices.Contains(got, gen3) {
		t.Fatalf("generations after a failed start = %v, want %s (running) and %s (this one), not %s", got, gen1, gen3, gen2)
	}
	if !tailCallsIntact(t, filepath.Join(pinDir, "links", progArrayDir, gen1, "sid_endpoint_progs")) {
		t.Fatal("the running program's tail-call table was emptied")
	}
}

// A start with both graceful restart and pin_maps off still detaches the
// links a graceful restart run left under the pin path: its own attach
// would otherwise fail. Needs root.
func TestGracefulRestart_KernelLeftoversDetachedWithoutPinMaps(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kgr4", "kgr4p")
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-gr-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	v1 := newRestartVinbero(t, pinDir, true, "kgr4")
	xdp1, _ := programIDs(t, "kgr4")
	if err := v1.Close(); err != nil {
		t.Fatal(err)
	}
	yaml := fmt.Sprintf("internal:\n  bpf:\n    device_mode: generic\n  devices:\n    - kgr4\nsettings:\n  state_path: %s\n  pin_maps:\n    enabled: false\n    path: %s\n",
		filepath.Join(t.TempDir(), "state.json"), pinDir)
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := NewVinbero(cfg, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v2.Close() }()
	// Already gone before anything else of the start can fail.
	if xdp, tc := programIDs(t, "kgr4"); xdp != 0 || len(tc) != 0 {
		t.Fatalf("after NewVinbero: xdp=%d tcx=%v, want the earlier links detached", xdp, tc)
	}
	if err := v2.AttachConfigDevices(); err != nil {
		t.Fatalf("AttachConfigDevices with a link left pinned: %v", err)
	}
	if xdp, tc := programIDs(t, "kgr4"); xdp == 0 || xdp == xdp1 || len(tc) != 1 {
		t.Fatalf("after the start: xdp=%d tcx=%v, want one fresh pair", xdp, tc)
	}
	if entries, _ := os.ReadDir(filepath.Join(pinDir, "links")); len(entries) != 0 {
		t.Errorf("pins left: %v", entries)
	}
}
