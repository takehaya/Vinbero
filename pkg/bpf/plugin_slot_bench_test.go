package bpf

// What it costs to run a behavior from a plugin slot instead of from the
// built-in program: SRv6 End in endpoint slot 32 and H.Encaps of an IPv4
// packet in headend_v4 slot 16, each compared with the built-in program in
// its own slot and with the built-in program loaded into the plugin slot.
//
// The plugins are the SDK examples plugin-end and plugin-h-encaps. They take
// the built-ins' per-packet steps, except that a plugin cannot redirect: when
// the FIB resolves, a plugin hands the packet to the kernel. In
// BPF_PROG_TEST_RUN the FIB never resolves (TestMain runs the package in an
// empty network namespace), so built-in and plugin take the same path and
// return XDP_PASS. plugin_slot_forward_test.go checks what a plugin hands
// the kernel when the FIB resolves. plugin-end also rewrites the packet in a subprogram, as
// the plugin validator requires, which costs it one BPF-to-BPF call the
// built-in End does not make.
//
// TestPluginSlotEquivalence runs with the package's privileged tests. It
// checks that a plugin changes the packet exactly as the built-in does, and
// that the rewind program the benchmark times through runs the arm's program
// once per repetition. TestPluginSlotBench is the measurement; it runs only
// when VINBERO_SLOT_BENCH_OUT names a file to write the results to.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"golang.org/x/sys/unix"
)

const (
	slotPluginEndObject     = "../../sdk/examples/plugin-end/plugin.o"
	slotPluginEndProgram    = "plugin_end"
	slotPluginEncapsObject  = "../../sdk/examples/plugin-h-encaps/plugin.o"
	slotPluginEncapsProgram = "plugin_h_encaps"

	slotEndpointPlugin = uint32(32)
	slotHeadendPlugin  = uint32(16)

	slotBenchSID     = "fd00:1:100::2"
	slotBenchTrigger = "192.0.2.0/24"
)

var slotHEncaps = uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)

// requireBPF skips a test that needs to load and run BPF programs when the
// caller cannot.
func requireBPF(t *testing.T) {
	t.Helper()
	if !canRunBPF() {
		t.Skip("needs root, CAP_BPF or CAP_SYS_ADMIN")
	}
}

// ========== Plugins ==========

// loadSlotPlugin loads a plugin ELF the way PluginRegister does: the
// production validator, the host's BPF constants, and the host's shared
// maps in place of the plugin's declarations of them. A missing object
// skips the test, or fails it when required is set.
func loadSlotPlugin(t *testing.T, h *xdpTestHelper, object, program string, constants map[string]any, required bool) *ebpf.Program {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec(object)
	if errors.Is(err, os.ErrNotExist) && !required {
		t.Skipf("build the plugin fixture: make -C %s", strings.TrimSuffix(strings.TrimPrefix(object, "../../"), "/plugin.o"))
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidatePluginCollection(spec, program, SharedReadOnlyMapNamesSet()); err != nil {
		t.Fatalf("production plugin validation: %v", err)
	}
	for name, value := range constants {
		if v, ok := spec.Variables[name]; ok {
			if err := v.Set(value); err != nil {
				t.Fatalf("set %s: %v", name, err)
			}
		}
	}
	replacements := map[string]*ebpf.Map{}
	for _, shared := range []map[string]*ebpf.Map{h.mapOps.GetSharedReadOnlyMaps(), h.mapOps.GetSharedReadWriteMaps()} {
		for name, m := range shared {
			if _, declared := spec.Maps[name]; declared {
				replacements[name] = m
			}
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: replacements})
	if err != nil {
		t.Fatalf("load %s: %+v", program, err)
	}
	t.Cleanup(coll.Close)
	return coll.Programs[program]
}

// ========== Rewind ==========

// BPF_PROG_TEST_RUN repeats a program on one buffer: from the second
// repetition on, End would see a packet whose segment list has already
// advanced and H.Encaps one that is already encapsulated, so neither would
// take the path being measured. A rewind program puts the original frame
// back before every repetition -- the head where it was, then the bytes --
// and tail-calls the program under test. Its own cost is the same in every
// arm of a scenario; the floor arms, which tail-call a program that only
// returns XDP_PASS, measure it.
type slotRewind struct {
	prog *ebpf.Program
}

func newSlotRewind(t *testing.T, frame []byte, next *ebpf.Program) *slotRewind {
	t.Helper()
	padded := make([]byte, (len(frame)+7)&^7)
	copy(padded, frame)
	tmpl, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: uint32(len(padded)), MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tmpl.Close() })
	if err := tmpl.Put(uint32(0), padded); err != nil {
		t.Fatal(err)
	}
	progs, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = progs.Close() })
	if err := progs.Put(uint32(0), next); err != nil {
		t.Fatal(err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "slot_rewind",
		Type:         ebpf.XDP,
		License:      "GPL",
		Instructions: slotRewindInstructions(len(frame), tmpl, progs),
	})
	if err != nil {
		t.Fatalf("load the rewind program: %v", err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	return &slotRewind{prog: prog}
}

func slotRewindInstructions(n int, tmpl, progs *ebpf.Map) asm.Instructions {
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		// Move the head back by however much the last repetition moved it.
		asm.LoadMem(asm.R2, asm.R6, 0, asm.Word), // data
		asm.LoadMem(asm.R3, asm.R6, 4, asm.Word), // data_end
		asm.Sub.Reg(asm.R3, asm.R2),
		asm.Sub.Imm(asm.R3, int32(n)),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R3),
		asm.FnXdpAdjustHead.Call(),
		asm.JNE.Imm(asm.R0, 0, "abort"),
		// The original bytes.
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.LoadMapPtr(asm.R1, tmpl.FD()),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "abort"),
		asm.Mov.Reg(asm.R7, asm.R0),
		asm.LoadMem(asm.R2, asm.R6, 0, asm.Word),
		asm.LoadMem(asm.R3, asm.R6, 4, asm.Word),
		asm.Mov.Reg(asm.R4, asm.R2),
		asm.Add.Imm(asm.R4, int32(n)),
		asm.JGT.Reg(asm.R4, asm.R3, "abort"),
		asm.JLT.Reg(asm.R4, asm.R3, "abort"), // the tail moved too
	}
	off := 0
	for _, size := range []asm.Size{asm.DWord, asm.Word, asm.Half, asm.Byte} {
		for ; off+size.Sizeof() <= n; off += size.Sizeof() {
			insns = append(insns,
				asm.LoadMem(asm.R5, asm.R7, int16(off), size),
				asm.StoreMem(asm.R2, int16(off), asm.R5, size))
		}
	}
	return append(insns,
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.LoadMapPtr(asm.R2, progs.FD()),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnTailCall.Call(),
		asm.Mov.Imm(asm.R0, int32(XDP_ABORTED)).WithSymbol("abort"),
		asm.Return(),
	)
}

func newSlotFloorProgram(t *testing.T) *ebpf.Program {
	t.Helper()
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:    "slot_floor",
		Type:    ebpf.XDP,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, int32(XDP_PASS)),
			asm.Return(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	return prog
}

// run is one test run through the rewind program, with its output.
func (r *slotRewind) run(t *testing.T, frame []byte, repeat uint32) (uint32, []byte) {
	t.Helper()
	opts := ebpf.RunOptions{Data: frame, DataOut: make([]byte, 1500), Repeat: repeat}
	ret, err := r.prog.Run(&opts)
	if err != nil {
		t.Fatalf("run the rewind program: %v", err)
	}
	return ret, opts.DataOut
}

// ========== Scenarios and arms ==========

// slotScenario is one behavior: its packet, the PROG_ARRAY it dispatches
// through, its built-in and plugin slots and programs, and how to point the
// packet's SID or headend entry at a slot.
type slotScenario struct {
	name        string
	frame       []byte
	progs       *ebpf.Map
	builtinSlot uint32
	pluginSlot  uint32
	builtin     *ebpf.Program
	plugin      *ebpf.Program
	point       func(slot uint32)
	slotStats   string
}

// slotArm is one measured configuration. A nil prog leaves the slot as it
// is (the built-in slot); floor arms only rewind.
type slotArm struct {
	name     string
	scenario *slotScenario
	slot     uint32
	prog     *ebpf.Program
	floor    bool
}

func (a slotArm) apply(t *testing.T) {
	t.Helper()
	if a.floor {
		return
	}
	if a.prog != nil {
		if err := a.scenario.progs.Update(a.slot, a.prog, ebpf.UpdateAny); err != nil {
			t.Fatalf("%s: fill slot %d: %v", a.name, a.slot, err)
		}
	}
	a.scenario.point(a.slot)
}

func (s *slotScenario) arms() []slotArm {
	return []slotArm{
		{name: s.name + "/builtin", scenario: s, slot: s.builtinSlot},
		{name: fmt.Sprintf("%s/builtin@%d", s.name, s.pluginSlot), scenario: s, slot: s.pluginSlot, prog: s.builtin},
		{name: fmt.Sprintf("%s/plugin@%d", s.name, s.pluginSlot), scenario: s, slot: s.pluginSlot, prog: s.plugin},
	}
}

func (s *slotScenario) floorArm() slotArm {
	return slotArm{name: "floor/" + s.name, scenario: s, floor: true}
}

func slotEndFrame(t *testing.T, segments []string, segmentsLeft uint8) []byte {
	t.Helper()
	segs := make([]net.IP, len(segments))
	for i, s := range segments {
		segs[i] = net.ParseIP(s)
	}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), net.ParseIP(slotBenchSID), segs, segmentsLeft)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func slotEncapsFrame(t *testing.T) []byte {
	t.Helper()
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// slotTagged puts an 802.1Q tag in front of the frame's EtherType; twice
// for a QinQ frame. The L3 header moves to offset 18 or 22.
func slotTagged(frame []byte, vid uint16) []byte {
	out := append([]byte{}, frame[:12]...)
	out = append(out, 0x81, 0x00, byte(vid>>8), byte(vid))
	return append(out, frame[12:]...)
}

func newSlotEndScenario(t *testing.T, h *xdpTestHelper, plugin *ebpf.Program, frame []byte) *slotScenario {
	t.Helper()
	return &slotScenario{
		name:        "end",
		frame:       frame,
		progs:       h.objs.SidEndpointProgs,
		builtinSlot: uint32(actionEnd),
		pluginSlot:  slotEndpointPlugin,
		builtin:     h.objs.TailcallEndpointEnd,
		plugin:      plugin,
		point:       func(slot uint32) { h.createSidFunction(slotBenchSID+"/128", uint8(slot)) },
		slotStats:   MapTypeEndpoint,
	}
}

func newSlotEncapsScenario(t *testing.T, h *xdpTestHelper, plugin *ebpf.Program, frame []byte, segments []string) *slotScenario {
	t.Helper()
	src, err := ParseIPv6("fc00::1")
	if err != nil {
		t.Fatal(err)
	}
	segs, n, err := ParseSegments(segments)
	if err != nil {
		t.Fatal(err)
	}
	return &slotScenario{
		name:        "hencaps4",
		frame:       frame,
		progs:       h.objs.HeadendV4Progs,
		builtinSlot: uint32(slotHEncaps),
		pluginSlot:  slotHeadendPlugin,
		builtin:     h.objs.TailcallHeadendV4H_encaps,
		plugin:      plugin,
		point: func(slot uint32) {
			entry := &HeadendEntry{Mode: uint8(slot), NumSegments: n, SrcAddr: src, Segments: segs}
			if err := h.mapOps.CreateHeadendV4In(0, slotBenchTrigger, entry, OwnerRPC); err != nil {
				t.Fatalf("point the headend entry at slot %d: %v", slot, err)
			}
		},
		slotStats: MapTypeHeadendV4,
	}
}

// ========== Equivalence ==========

// slotRuns reads how often the slot's program ran (enable_stats=1).
func slotRuns(t *testing.T, h *xdpTestHelper, a slotArm) uint64 {
	t.Helper()
	stats, err := h.mapOps.ReadSlotStats(a.scenario.slotStats)
	if err != nil {
		t.Fatal(err)
	}
	return stats[a.slot].Packets
}

// checkSlotArms runs every arm of s once and compares it with the built-in:
// same action, same bytes. changed says the built-in must alter the frame,
// so that three arms that all left the packet alone cannot pass.
func checkSlotArms(t *testing.T, h *xdpTestHelper, s *slotScenario, changed bool) {
	t.Helper()
	arms := s.arms()
	arms[0].apply(t)
	wantRet, want := h.run(s.frame)
	if changed && bytes.Equal(want, s.frame) {
		t.Fatalf("%s: the built-in left the frame unchanged (ret %d)", arms[0].name, wantRet)
	}
	for _, a := range arms[1:] {
		a.apply(t)
		ret, got := h.run(s.frame)
		if ret != wantRet || !bytes.Equal(got, want) {
			t.Errorf("%s: action %d, %d bytes; built-in: action %d, %d bytes\n got %x\nwant %x",
				a.name, ret, len(got), wantRet, len(want), got, want)
		}
	}
}

// checkSlotRewind runs every arm of s through the rewind program, repeat
// times: the output must be the single-run output, and the slot's program
// must have run once per repetition.
func checkSlotRewind(t *testing.T, h *xdpTestHelper, s *slotScenario, main *ebpf.Program) {
	t.Helper()
	const repeat = 5
	rw := newSlotRewind(t, s.frame, main)
	for _, a := range s.arms() {
		a.apply(t)
		wantRet, want := h.run(s.frame)
		before := slotRuns(t, h, a)
		ret, got := rw.run(t, s.frame, repeat)
		if ret != wantRet || !bytes.Equal(got, want) {
			t.Errorf("%s through rewind x%d: action %d, %d bytes; one run: action %d, %d bytes",
				a.name, repeat, ret, len(got), wantRet, len(want))
		}
		if runs := slotRuns(t, h, a) - before; runs != repeat {
			t.Errorf("%s through rewind x%d: slot %d ran %d times", a.name, repeat, a.slot, runs)
		}
	}
}

func TestPluginSlotEquivalence(t *testing.T) {
	requireBPF(t)
	constants := map[string]any{"enable_stats": uint8(1)}
	h := newXDPTestHelperWithConstants(t, constants)
	endPlugin := loadSlotPlugin(t, h, slotPluginEndObject, slotPluginEndProgram, constants, false)
	encapsPlugin := loadSlotPlugin(t, h, slotPluginEncapsObject, slotPluginEncapsProgram, constants, false)

	t.Run("End", func(t *testing.T) {
		two := []string{"fd00:1:100::3", slotBenchSID}
		three := []string{"fd00:1:100::4", "fd00:1:100::3", slotBenchSID}
		hopLimit1 := slotEndFrame(t, two, 1)
		setPktHopLimit(t, hopLimit1, 1)
		// The inner 45 00 00 xx is not an SRH with Segments Left xx.
		noSRH, err := buildEncapsulatedPacketNoSRH(net.ParseIP("fd00:1:1::1"), net.ParseIP(slotBenchSID),
			net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), innerTypeIPv4)
		if err != nil {
			t.Fatal(err)
		}
		shortSRH := slotEndFrame(t, two, 1)
		shortSRH[ethHeaderLen+ipv6HeaderLen+1] = 2 // Last Entry 1 needs 4
		for _, tc := range []struct {
			name    string
			frame   []byte
			changed bool
		}{
			{"SL=1", slotEndFrame(t, two, 1), true},
			{"SL=2", slotEndFrame(t, three, 2), true},
			{"SL=1 VLAN", slotTagged(slotEndFrame(t, two, 1), 100), true},
			{"SL=1 QinQ", slotTagged(slotTagged(slotEndFrame(t, two, 1), 100), 200), true},
			{"SL=0", slotEndFrame(t, two, 0), false},
			{"hop limit 1", hopLimit1, false},
			{"no SRH, IPv4 payload", noSRH, false},
			{"segment list longer than the SRH", shortSRH, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				checkSlotArms(t, h, newSlotEndScenario(t, h, endPlugin, tc.frame), tc.changed)
			})
		}
	})
	t.Run("End with the flavor NONE", func(t *testing.T) {
		s := newSlotEndScenario(t, h, endPlugin, slotEndFrame(t, []string{"fd00:1:100::3", slotBenchSID}, 1))
		s.point = func(slot uint32) {
			h.createSidFunctionWithFlavor(slotBenchSID+"/128", uint8(slot), uint8(vinberov1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_NONE))
		}
		checkSlotArms(t, h, s, true)
	})
	t.Run("H.Encaps", func(t *testing.T) {
		one, three := []string{"fc00::200"}, []string{"fc00::200", "fc00::300", "fc00::400"}
		for _, tc := range []struct {
			name     string
			frame    []byte
			segments []string
		}{
			{"1 segment", slotEncapsFrame(t), one},
			{"3 segments", slotEncapsFrame(t), three},
			{"1 segment VLAN", slotTagged(slotEncapsFrame(t), 100), one},
			{"3 segments QinQ", slotTagged(slotTagged(slotEncapsFrame(t), 100), 200), three},
		} {
			t.Run(tc.name, func(t *testing.T) {
				checkSlotArms(t, h, newSlotEncapsScenario(t, h, encapsPlugin, tc.frame, tc.segments), true)
			})
		}
	})
	t.Run("rewind", func(t *testing.T) {
		end := newSlotEndScenario(t, h, endPlugin, slotEndFrame(t, []string{"fd00:1:100::3", slotBenchSID}, 1))
		checkSlotRewind(t, h, end, h.objs.VinberoMain)
		encaps := newSlotEncapsScenario(t, h, encapsPlugin, slotEncapsFrame(t), []string{"fc00::200"})
		checkSlotRewind(t, h, encaps, h.objs.VinberoMain)

		floor := newSlotRewind(t, end.frame, newSlotFloorProgram(t))
		if ret, got := floor.run(t, end.frame, 5); ret != XDP_PASS || !bytes.Equal(got, end.frame) {
			t.Errorf("floor: action %d, frame changed %v", ret, !bytes.Equal(got, end.frame))
		}
	})
}

// ========== Benchmark ==========

type slotBenchConfig struct {
	out    string
	runs   int
	repeat int
	cpu    int // -1: not pinned
	seed   uint64
}

func slotBenchEnvInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s=%q: %v", name, v, err)
	}
	return n
}

func slotBenchEnvSeed(t *testing.T) uint64 {
	t.Helper()
	v := os.Getenv("VINBERO_SLOT_BENCH_SEED")
	if v == "" {
		return 1
	}
	seed, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		t.Fatalf("VINBERO_SLOT_BENCH_SEED=%q: %v", v, err)
	}
	return seed
}

func slotBenchConfigFromEnv(t *testing.T, out string) slotBenchConfig {
	t.Helper()
	return slotBenchConfig{
		out:    out,
		runs:   slotBenchEnvInt(t, "VINBERO_SLOT_BENCH_RUNS", 30),
		repeat: slotBenchEnvInt(t, "VINBERO_SLOT_BENCH_REPEAT", 1_000_000),
		cpu:    slotBenchEnvInt(t, "VINBERO_SLOT_BENCH_CPU", -1),
		seed:   slotBenchEnvSeed(t),
	}
}

// settleRepeat is the length of the unrecorded run of the same arm that
// precedes each measured run.
func (c slotBenchConfig) settleRepeat() int { return max(c.repeat/10, 1) }

// pinThread locks the calling goroutine to its OS thread and that thread to
// cpu. restore gives the thread its previous affinity back and unlocks it, so
// the thread does not return to the runtime's pool pinned.
func pinThread(cpu int) (restore func() error, err error) {
	runtime.LockOSThread()
	var prev, set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &prev); err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("read the thread's CPU affinity: %w", err)
	}
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("pin to CPU %d: %w", cpu, err)
	}
	return func() error {
		if err := unix.SchedSetaffinity(0, &prev); err != nil {
			// Stay locked: the runtime ends a locked thread when its
			// goroutine exits, so the pinned thread runs nothing else.
			return fmt.Errorf("restore the thread's CPU affinity: %w", err)
		}
		runtime.UnlockOSThread()
		return nil
	}, nil
}

// pinSlotBench pins the measuring goroutine for the rest of the test (cpu <
// 0 only locks it to its thread). BPF_PROG_TEST_RUN runs the program on the
// calling thread.
func pinSlotBench(t *testing.T, cpu int) {
	t.Helper()
	if cpu < 0 {
		runtime.LockOSThread()
		t.Cleanup(runtime.UnlockOSThread)
		return
	}
	restore, err := pinThread(cpu)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restore(); err != nil {
			t.Error(err)
		}
	})
}

func TestPinThreadRestoresAffinity(t *testing.T) {
	// The outer lock keeps this goroutine on one thread across restore's
	// unlock, so the affinity read afterwards is the pinned thread's.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var before unix.CPUSet
	if err := unix.SchedGetaffinity(0, &before); errors.Is(err, unix.EINVAL) {
		t.Skip("the affinity mask does not fit unix.CPUSet (over 1024 CPUs)")
	} else if err != nil {
		t.Fatal(err)
	}
	if before.Count() < 2 {
		t.Skip("needs two usable CPUs")
	}
	cpu := 0
	for !before.IsSet(cpu) {
		cpu++
	}
	restore, err := pinThread(cpu)
	if err != nil {
		t.Fatal(err)
	}
	var pinned, after unix.CPUSet
	if err := unix.SchedGetaffinity(0, &pinned); err != nil {
		t.Fatal(err)
	}
	if pinned.Count() != 1 || !pinned.IsSet(cpu) {
		t.Errorf("pinned affinity has %d CPUs, want only %d", pinned.Count(), cpu)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if err := unix.SchedGetaffinity(0, &after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("affinity after restore has %d CPUs, want the %d it had", after.Count(), before.Count())
	}
}

// cpuSteal reads the steal ticks of one CPU from /proc/stat (0 when cpu < 0).
func cpuSteal(t *testing.T, cpu int) uint64 {
	t.Helper()
	if cpu < 0 {
		return 0
	}
	f, err := os.Open("/proc/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	prefix := fmt.Sprintf("cpu%d ", cpu)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); strings.HasPrefix(sc.Text(), prefix) && len(fields) > 8 {
			steal, err := strconv.ParseUint(fields[8], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return steal
		}
	}
	t.Fatalf("/proc/stat has no %q line", prefix)
	return 0
}

type slotBenchMeta struct {
	Type         string                   `json:"type"`
	Kernel       string                   `json:"kernel"`
	Go           string                   `json:"go"`
	CPUModel     string                   `json:"cpu_model"`
	CPU          int                      `json:"pinned_cpu"`
	Runs         int                      `json:"runs"`
	Repeat       int                      `json:"repeat"`
	SettleRepeat int                      `json:"settle_repeat"`
	Seed         uint64                   `json:"order_seed"`
	Arms         []string                 `json:"arms"`
	FrameLen     map[string]int           `json:"frame_len"`
	Objects      map[string]string        `json:"object_sha256"`
	Programs     map[string]slotProgSizes `json:"programs"`
	StartedAt    string                   `json:"started_at"`
}

// slotProgSizes is a loaded program's size as the kernel reports it,
// subprograms included. The kernel may withhold either (kptr_restrict,
// JIT off); Err says why, and a withheld size is left out.
type slotProgSizes struct {
	Insns      int    `json:"xlated_insns,omitempty"`
	JitedBytes uint32 `json:"jited_bytes,omitempty"`
	Err        string `json:"error,omitempty"`
}

type slotBenchRow struct {
	Type     string `json:"type"`
	Phase    string `json:"phase"`
	Block    int    `json:"block"`
	Position int    `json:"position"`
	Arm      string `json:"arm"`
	Ret      uint32 `json:"ret"`
	KernelNs int64  `json:"kernel_ns_per_pkt"`
	// The whole BPF_PROG_TEST_RUN call. Besides the repetitions it holds a
	// per-call cost (the kernel swaps the XDP dispatcher in and out around
	// the run) that kernel_ns_per_pkt leaves out.
	CallWallNs int64  `json:"call_wall_ns"`
	Restarts   int    `json:"restarts"`
	StealTicks uint64 `json:"steal_ticks"`
}

func (b *slotBench) meta() slotBenchMeta {
	t, cfg := b.t, b.cfg
	t.Helper()
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	meta := slotBenchMeta{
		Type: "meta", Kernel: unix.ByteSliceToString(uts.Release[:]), Go: runtime.Version(),
		CPU: cfg.cpu, Runs: cfg.runs, Repeat: cfg.repeat, SettleRepeat: cfg.settleRepeat(), Seed: cfg.seed,
		FrameLen: map[string]int{}, Objects: map[string]string{}, Programs: map[string]slotProgSizes{},
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if info, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(info), "\n") {
			if name, ok := strings.CutPrefix(line, "model name"); ok {
				meta.CPUModel = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), ":"))
				break
			}
		}
	}
	for _, a := range b.arms {
		meta.Arms = append(meta.Arms, a.name)
		meta.FrameLen[a.scenario.name] = len(a.scenario.frame)
	}
	for name, prog := range b.programs {
		meta.Programs[name] = slotProgramSizes(prog)
	}
	for _, object := range []string{slotPluginEndObject, slotPluginEncapsObject} {
		raw, err := os.ReadFile(object)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		meta.Objects[object] = hex.EncodeToString(sum[:])
	}
	return meta
}

func slotProgramSizes(prog *ebpf.Program) slotProgSizes {
	info, err := prog.Info()
	if err != nil {
		return slotProgSizes{Err: err.Error()}
	}
	var sizes slotProgSizes
	var errs []error
	if xlated, err := info.TranslatedSize(); err == nil {
		sizes.Insns = xlated / asm.InstructionSize
	} else {
		errs = append(errs, fmt.Errorf("translated size: %w", err))
	}
	if jited, err := info.JitedSize(); err == nil {
		sizes.JitedBytes = jited
	} else {
		errs = append(errs, fmt.Errorf("JIT size: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		sizes.Err = err.Error()
	}
	return sizes
}

// slotBench holds the loaded state of one measurement.
type slotBench struct {
	t        *testing.T
	cfg      slotBenchConfig
	rng      *rand.Rand
	arms     []slotArm
	rewinds  map[string]*slotRewind   // by arm name
	want     map[string][]byte        // expected output by arm name
	wantRet  map[string]uint32        // expected action by arm name
	programs map[string]*ebpf.Program // sizes go into the meta line
}

func newSlotBench(t *testing.T, cfg slotBenchConfig) *slotBench {
	t.Helper()
	h := newXDPTestHelper(t)
	end := newSlotEndScenario(t, h, loadSlotPlugin(t, h, slotPluginEndObject, slotPluginEndProgram, nil, true),
		slotEndFrame(t, []string{"fd00:1:100::3", slotBenchSID}, 1))
	encaps := newSlotEncapsScenario(t, h, loadSlotPlugin(t, h, slotPluginEncapsObject, slotPluginEncapsProgram, nil, true),
		slotEncapsFrame(t), []string{"fc00::200"})
	b := &slotBench{
		t: t, cfg: cfg, rng: rand.New(rand.NewPCG(cfg.seed, 0)),
		rewinds: map[string]*slotRewind{}, want: map[string][]byte{}, wantRet: map[string]uint32{},
		programs: map[string]*ebpf.Program{"vinbero_main": h.objs.VinberoMain},
	}
	floor := newSlotFloorProgram(t)
	for _, s := range []*slotScenario{end, encaps} {
		b.programs[s.name+"/builtin"], b.programs[s.name+"/plugin"] = s.builtin, s.plugin
		main := newSlotRewind(t, s.frame, h.objs.VinberoMain)
		b.programs["rewind/"+s.name] = main.prog
		for _, a := range s.arms() {
			b.arms = append(b.arms, a)
			b.rewinds[a.name] = main
		}
		fa := s.floorArm()
		b.arms = append(b.arms, fa)
		b.rewinds[fa.name] = newSlotRewind(t, s.frame, floor)
		b.want[fa.name], b.wantRet[fa.name] = s.frame, XDP_PASS
		checkSlotArms(t, h, s, true)
		s.arms()[0].apply(t)
		ret, out := h.run(s.frame)
		for _, a := range s.arms() {
			b.want[a.name], b.wantRet[a.name] = out, ret
		}
	}
	return b
}

// verify runs every arm through its rewind program and fails the test when
// one no longer produces the reference output.
func (b *slotBench) verify() {
	b.t.Helper()
	for _, a := range b.arms {
		a.apply(b.t)
		ret, out := b.rewinds[a.name].run(b.t, a.scenario.frame, 2)
		if ret != b.wantRet[a.name] || !bytes.Equal(out, b.want[a.name]) {
			b.t.Fatalf("%s: output no longer matches the reference (action %d)", a.name, ret)
		}
	}
}

// measure times one run of arm a. An unrecorded, shorter run of the same arm
// goes first, so that every measured run follows the same arm: what a run
// leaves behind (a short floor run, a different packet) otherwise biases
// whichever arm comes next.
func (b *slotBench) measure(a slotArm, phase string, block, pos int) slotBenchRow {
	b.t.Helper()
	a.apply(b.t)
	rw := b.rewinds[a.name]
	if ret, _, err := rw.prog.Benchmark(a.scenario.frame, b.cfg.settleRepeat(), nil); err != nil || ret != b.wantRet[a.name] {
		b.t.Fatalf("%s: settle run: action %d, %v", a.name, ret, err)
	}
	row := slotBenchRow{Type: "run", Phase: phase, Block: block, Position: pos, Arm: a.name}
	steal := cpuSteal(b.t, b.cfg.cpu)
	start := time.Now()
	ret, perPkt, err := rw.prog.Benchmark(a.scenario.frame, b.cfg.repeat, func() { row.Restarts++ })
	wall := time.Since(start)
	if err != nil {
		b.t.Fatalf("%s: %v", a.name, err)
	}
	row.StealTicks = cpuSteal(b.t, b.cfg.cpu) - steal
	row.Ret, row.KernelNs, row.CallWallNs = ret, perPkt.Nanoseconds(), wall.Nanoseconds()
	if ret != b.wantRet[a.name] {
		b.t.Fatalf("%s: action %d, want %d", a.name, ret, b.wantRet[a.name])
	}
	return row
}

// block measures every arm once, in an order drawn afresh for each block
// from the seeded generator.
func (b *slotBench) block(enc *json.Encoder, phase string, block int) {
	b.t.Helper()
	for pos, i := range b.rng.Perm(len(b.arms)) {
		if err := enc.Encode(b.measure(b.arms[i], phase, block, pos)); err != nil {
			b.t.Fatal(err)
		}
	}
}

func TestPluginSlotBench(t *testing.T) {
	out := os.Getenv("VINBERO_SLOT_BENCH_OUT")
	if out == "" {
		t.Skip("set VINBERO_SLOT_BENCH_OUT to run the plugin slot benchmark")
	}
	requireBPF(t)
	cfg := slotBenchConfigFromEnv(t, out)
	if cfg.runs < 1 || cfg.repeat < 1 {
		t.Fatalf("runs %d and repeat %d must be positive", cfg.runs, cfg.repeat)
	}
	pinSlotBench(t, cfg.cpu)
	b := newSlotBench(t, cfg)

	f, err := os.Create(cfg.out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	if err := enc.Encode(b.meta()); err != nil {
		t.Fatal(err)
	}
	// The full output check runs before the warmup and after the last block,
	// not between blocks: the run that follows it is measurably slower (by a
	// roughly constant few milliseconds per call), and every measured run
	// still checks its action.
	b.verify()
	b.block(enc, "warmup", 0)
	for block := range cfg.runs {
		b.block(enc, "measure", block)
	}
	b.verify()
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}
