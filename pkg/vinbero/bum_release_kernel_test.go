package vinbero

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
)

// newBumVinbero starts a daemon data plane in xdp BUM mode (native, so no
// generic-XDP probe) on devices. pinDir "" leaves pin_maps off (with a pin
// path of the test's own, not the default one another daemon may use).
func newBumVinbero(t *testing.T, pinDir string, gr bool, devices ...string) *Vinbero {
	t.Helper()
	yaml := "internal:\n  bpf:\n    device_mode: driver\n  devices:\n"
	for _, d := range devices {
		yaml += fmt.Sprintf("    - %s\n", d)
	}
	yaml += "settings:\n  l2:\n    bum_mode: xdp\n"
	yaml += fmt.Sprintf("  state_path: %s\n", filepath.Join(t.TempDir(), "state.json"))
	if pinDir != "" {
		yaml += fmt.Sprintf("  pin_maps:\n    enabled: true\n    path: %s\n  graceful_restart:\n    enabled: %v\n", pinDir, gr)
	} else {
		yaml += fmt.Sprintf("  pin_maps:\n    path: %s\n", filepath.Join(t.TempDir(), "pins"))
	}
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	v, err := NewVinbero(cfg, zap.NewNop())
	if err != nil {
		t.Fatalf("NewVinbero: %v", err)
	}
	if v.bumSync == nil {
		_ = v.Close()
		t.Skip("xdp BUM mode is not available here")
	}
	if err := v.AttachConfigDevices(); err != nil {
		_ = v.Close()
		t.Fatalf("AttachConfigDevices: %v", err)
	}
	return v
}

// floodCycle installs a flood devmap whose remote slot carries the egress
// program, the shape a BD with a remote peer gets, and returns the ids the
// resulting reference cycle keeps alive.
func floodCycle(t *testing.T, v *Vinbero) (ebpf.ProgramID, ebpf.MapID) {
	t.Helper()
	inner, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.DevMapHash, KeySize: 4, ValueSize: 8, MaxEntries: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inner.Close() }()
	val := struct{ Ifindex, ProgFD uint32 }{1, uint32(v.obj.BumRemoteEgress.FD())}
	if err := inner.Put(bpf.BumSlotKeyBase, val); err != nil {
		t.Fatalf("add a remote slot: %v", err)
	}
	if err := v.obj.BumFloodMap.Put(uint32(100), inner); err != nil {
		t.Fatal(err)
	}
	pi, err := v.obj.BumRemoteEgress.Info()
	if err != nil {
		t.Fatal(err)
	}
	mi, err := v.obj.BumFloodMap.Info()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pi.ID()
	m, _ := mi.ID()
	return p, m
}

// cycleAlive reports whether the program or the map still exists, after the
// kernel's deferred frees had up to wait to run.
// floodKept reports whether the generation gen pinned under pinDir still
// floods: its bum_flood_map holds the BD's devmap and the egress program in
// it is alive, after wait (the kernel frees a released set asynchronously).
// Unlike cycleAlive it fails when the map was emptied but is still pinned.
func floodKept(t *testing.T, pinDir, gen string, prog ebpf.ProgramID, wait time.Duration) bool {
	t.Helper()
	time.Sleep(wait)
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, "links", progArrayDir, gen, bumFloodPin), nil)
	if err != nil {
		t.Logf("load the pinned bum_flood_map of generation %s: %v", gen, err)
		return false
	}
	defer func() { _ = m.Close() }()
	var inner uint32
	if err := m.Lookup(uint32(100), &inner); err != nil {
		t.Logf("bum_flood_map of generation %s: no devmap for bd 100: %v", gen, err)
		return false
	}
	p, err := ebpf.NewProgramFromID(prog)
	if err != nil {
		t.Logf("bum_remote_egress %d: %v", prog, err)
		return false
	}
	_ = p.Close()
	return true
}

func cycleAlive(t *testing.T, prog ebpf.ProgramID, m ebpf.MapID, wait time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		p, perr := ebpf.NewProgramFromID(prog)
		if perr == nil {
			_ = p.Close()
		}
		mm, merr := ebpf.NewMapFromID(m)
		if merr == nil {
			_ = mm.Close()
		}
		gone := errors.Is(perr, os.ErrNotExist) && errors.Is(merr, os.ErrNotExist)
		if gone || time.Now().After(deadline) {
			return !gone
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func bpffsDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-bum-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// A stop breaks the flood devmaps' reference cycle, with or without pinned
// maps: the egress program and bum_flood_map are freed with the daemon.
// Needs root.
func TestBumFloodReleasedOnClose_Kernel(t *testing.T) {
	for _, pin := range []bool{false, true} {
		t.Run(fmt.Sprintf("pin_maps=%v", pin), func(t *testing.T) {
			// In the subtest: it runs on a goroutine of its own, and the
			// daemon makes its copy device in the namespace it runs in.
			withKernelNetns(t)
			dir := ""
			if pin {
				dir = bpffsDir(t)
			}
			v := newBumVinbero(t, dir, false)
			prog, m := floodCycle(t, v)
			if err := v.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if cycleAlive(t, prog, m, 10*time.Second) {
				t.Fatalf("bum_remote_egress %d or bum_flood_map %d outlived the daemon", prog, m)
			}
			if pin {
				if entries, _ := os.ReadDir(filepath.Join(dir, "links", progArrayDir)); len(entries) != 0 {
					t.Errorf("generation pins left after a stop: %v", entries)
				}
			}
		})
	}
}

// Under graceful restart the set stays with the stopped daemon: its program
// stays attached and would still flood through it. The next daemon keeps it
// while it takes the device over, and frees it once its own programs run.
// Needs root.
func TestBumFloodReleasedAfterTakeOver_Kernel(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kbum0", "kbum0p")
	dir := bpffsDir(t)
	v1 := newBumVinbero(t, dir, true, "kbum0")
	gen1 := v1.gen
	prog1, m1 := floodCycle(t, v1)
	if err := v1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !floodKept(t, dir, gen1, prog1, time.Second) {
		t.Fatal("graceful restart: the stopped daemon's flood devmaps were released")
	}
	v2 := newBumVinbero(t, dir, true, "kbum0")
	if !floodKept(t, dir, gen1, prog1, time.Second) {
		t.Fatal("the next daemon released the flood devmaps of the program still attached")
	}
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	if cycleAlive(t, prog1, m1, 10*time.Second) {
		t.Fatalf("the earlier daemon's bum_remote_egress %d or bum_flood_map %d outlived the take-over", prog1, m1)
	}
	prog2, m2 := floodCycle(t, v2)
	if err := v2.Close(); err != nil {
		t.Fatal(err)
	}
	// A start without graceful restart releases what is left.
	v3 := newBumVinbero(t, dir, false, "kbum0")
	if cycleAlive(t, prog2, m2, 10*time.Second) {
		t.Fatalf("a start without graceful restart left bum_remote_egress %d or bum_flood_map %d", prog2, m2)
	}
	if err := v3.Close(); err != nil {
		t.Fatal(err)
	}
}

// A daemon that crashed (its stop never ran) leaves the cycle; with pinned
// maps the next start finds it pinned and frees it. Needs root.
func TestBumFloodOfACrashReleasedAtStart_Kernel(t *testing.T) {
	withKernelNetns(t)
	dir := bpffsDir(t)
	v1 := newBumVinbero(t, dir, false)
	prog, m := floodCycle(t, v1)
	// What a crash leaves: the fds close, nothing else runs.
	if err := v1.closeAllDevices(); err != nil {
		t.Fatal(err)
	}
	if err := v1.obj.Close(); err != nil {
		t.Fatal(err)
	}
	if !cycleAlive(t, prog, m, time.Second) {
		t.Fatal("the crash left no cycle to release; the test no longer covers it")
	}
	v2 := newBumVinbero(t, dir, false)
	if cycleAlive(t, prog, m, 10*time.Second) {
		t.Fatalf("the next start left the crashed daemon's bum_remote_egress %d or bum_flood_map %d", prog, m)
	}
	if err := v2.Close(); err != nil {
		t.Fatal(err)
	}
}

// A load whose bum_flood_map cannot be pinned builds no flood devmap at all:
// a crash would leave the set where no later start finds it. The bridge
// domains keep the tc path. Needs root.
func TestBumFloodNotBuiltWithoutItsPin_Kernel(t *testing.T) {
	withKernelNetns(t)
	dir := bpffsDir(t)
	// A pinned map where the link pins and generations go: pinning fails.
	block, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Close() }()
	if err := block.Pin(filepath.Join(dir, "links")); err != nil {
		t.Fatal(err)
	}
	v := newBumVinbero(t, dir, false)
	defer func() { _ = v.Close() }()
	if v.gen != "" {
		t.Fatalf("generation %s pinned under a file", v.gen)
	}
	if !v.bumSync.Released() {
		t.Error("the flood devmaps are still built although bum_flood_map is not pinned")
	}
}
