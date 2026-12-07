package vinbero

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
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
	v.linkDeleted("kgr2", ifindex)
	entries, err := os.ReadDir(filepath.Join(pinDir, "links"))
	if err != nil {
		t.Fatal(err)
	}
	links := 0
	for _, e := range entries {
		_, i, _, ok := parsePinName(e.Name())
		if !ok {
			continue
		}
		links++
		if i == ifindex {
			t.Errorf("pin of the deleted device left: %s", e.Name())
		}
	}
	if links != 2 {
		t.Errorf("link pins = %v, want kgr1's XDP and TCX", entries)
	}
}
