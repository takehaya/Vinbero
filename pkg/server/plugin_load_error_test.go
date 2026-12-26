package server

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// A program the kernel verifier refuses is a fault in the submitted plugin,
// as with a validator refusal, so PluginRegister answers invalid_argument.
// Other load failures stay internal.
func TestPluginLoadErrorCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want connect.Code
	}{
		{"verifier refuses an access", &ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"write into map forbidden"}}, connect.CodeInvalidArgument},
		{"verifier refuses the program", &ebpf.VerifierError{Cause: unix.EINVAL, Log: []string{"invalid func unknown#999"}}, connect.CodeInvalidArgument},
		{"too many instructions", &ebpf.VerifierError{Cause: unix.E2BIG}, connect.CodeInvalidArgument},
		{"wrapped refusal", fmt.Errorf("program plugin: %w", &ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"R0 !read_ok"}}), connect.CodeInvalidArgument},
		// cilium/ebpf's own causes, which replace the errno.
		{"bad CO-RE relocation", &ebpf.VerifierError{Cause: errors.New("bad CO-RE relocation"), Log: []string{"invalid func unknown#195896080"}}, connect.CodeInvalidArgument},
		{"unknown kfunc", &ebpf.VerifierError{Cause: errors.New("unknown kfunc"), Log: []string{"invalid func unknown#2002000000"}}, connect.CodeInvalidArgument},
		{"unsupported feature", &ebpf.VerifierError{Cause: errENOTSUPP, Log: []string{"func bpf_get_func_ip#173 not supported for program type 6"}}, connect.CodeInvalidArgument},
		// A program that passes verification leaves only the stats line.
		{"security module denial before the verifier", &ebpf.VerifierError{Cause: unix.EACCES}, connect.CodeInternal},
		{"program allocation failed", &ebpf.VerifierError{Cause: unix.EINVAL}, connect.CodeInternal},
		// A program that passed, refused for a PROG_ARRAY it tail-calls through.
		// A refusal with a reason ends with the same statistics line.
		{"tail call into an incompatible array", &ebpf.VerifierError{Cause: unix.EINVAL, Log: []string{verifierStats}}, connect.CodeInvalidArgument},
		{"security module denial of the fd", &ebpf.VerifierError{Cause: unix.EACCES, Log: []string{verifierStats}}, connect.CodeInternal},
		{"JIT failure", &ebpf.VerifierError{Cause: errENOTSUPP, Log: []string{verifierStats}}, connect.CodeInternal},
		{"denial after a global function passed", &ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"Func#1 ('global_fn') is safe for any args that match its prototype", verifierStats}}, connect.CodeInternal},
		{"second arena", &ebpf.VerifierError{Cause: unix.EBUSY, Log: []string{"Only one arena per program"}}, connect.CodeInvalidArgument},
		{"feature missing on this kernel", &ebpf.VerifierError{Cause: unix.EOPNOTSUPP, Log: []string{"bpf_timer cannot be used for PREEMPT_RT."}}, connect.CodeInvalidArgument},
		// The loader's resources, signals and privileges, with a partial trace.
		{"log buffer too small", &ebpf.VerifierError{Cause: unix.ENOSPC, Log: []string{"0: (b7) r0 = 0"}}, connect.CodeInternal},
		{"out of memory", &ebpf.VerifierError{Cause: unix.ENOMEM, Log: []string{"0: (b7) r0 = 0"}}, connect.CodeInternal},
		{"out of fds after the BTF loaded", &ebpf.VerifierError{Cause: unix.EMFILE, Log: []string{"magic: 0xeb9f", "[1] INT int size=4 bits_offset=0 nr_bits=32 encoding=SIGNED"}}, connect.CodeInternal},
		{"interrupted by a signal", &ebpf.VerifierError{Cause: unix.EAGAIN, Log: []string{"0: (b7) r0 = 0"}}, connect.CodeInternal},
		{"loader lacks a capability", &ebpf.VerifierError{Cause: unix.EPERM, Log: []string{"loading/calling other bpf or kernel functions are allowed for CAP_BPF and CAP_SYS_ADMIN"}}, connect.CodeInternal},
		{"no cause", &ebpf.VerifierError{}, connect.CodeInternal},
		{"no privilege", fmt.Errorf("load program: %w (MEMLOCK may be too low)", unix.EPERM), connect.CodeInternal},
		{"EACCES outside the verifier", fmt.Errorf("map plugin_map: %w", unix.EACCES), connect.CodeInternal},
		// A shared map the ELF declares with another value size.
		{"shared map of another shape", fmt.Errorf("use replacement for map stats_map: ValueSize: 8 changed to 4: %w", ebpf.ErrMapIncompatible), connect.CodeInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := pluginLoadError(tc.err)
			if got.Code() != tc.want {
				t.Fatalf("code = %v, want %v (err: %v)", got.Code(), tc.want, tc.err)
			}
			if !errors.Is(got, tc.err) {
				t.Fatalf("the connect error does not wrap the load error: %v", got)
			}
		})
	}
}

// errENOTSUPP is the kernel's internal ENOTSUPP.
const errENOTSUPP = unix.Errno(524)

const verifierStats = "processed 10 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0"

// The refusal a plugin meets in practice: a store into a shared map the
// kernel marks BPF_F_RDONLY_PROG, which the validator lets through in warn
// mode. The same program loads against a writable map, so the code reflects
// the refusal and not a broken test program. It calls a global function, and
// its log at the level cilium/ebpf retries with holds no explanation, as
// verifierExplained assumes.
func TestPluginLoadErrorFromTheVerifier(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load BPF programs")
	}
	load := func(flags uint32) (string, error) {
		live, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: flags})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = live.Close() }()
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"shared_map": {Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: flags},
			},
			Programs: map[string]*ebpf.ProgramSpec{
				"plugin": {Type: ebpf.XDP, License: "GPL", Instructions: storeIntoMapValue("shared_map")},
			},
		}
		coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			MapReplacements: map[string]*ebpf.Map{"shared_map": live},
			Programs:        ebpf.ProgramOptions{LogLevel: ebpf.LogLevelBranch},
		})
		if err != nil {
			return "", err
		}
		defer coll.Close()
		return coll.Programs["plugin"].VerifierLog, nil
	}

	passed, err := load(0)
	if err != nil {
		t.Fatalf("the program does not load against a writable map: %v", err)
	}
	if verifierExplained(strings.Split(passed, "\n")) {
		t.Fatalf("the log of a program that passed reads as an explanation:\n%s", passed)
	}
	t.Logf("log of the passing program:\n%s", passed)
	_, err = load(unix.BPF_F_RDONLY_PROG)
	if err == nil {
		t.Fatal("the kernel loaded a store into a BPF_F_RDONLY_PROG map")
	}
	got := pluginLoadError(err)
	if got.Code() != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want invalid_argument (err: %v)", got.Code(), err)
	}
	if !strings.Contains(got.Error(), "write into map forbidden") {
		t.Fatalf("the error does not carry the verifier's reason: %v", got)
	}
}

// storeIntoMapValue calls a global function, then looks up key 0 of the
// named map and stores into the value.
func storeIntoMapValue(mapName string) asm.Instructions {
	intType := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	main := &btf.Func{Name: "plugin", Type: &btf.FuncProto{Return: intType}, Linkage: btf.GlobalFunc}
	global := &btf.Func{Name: "global_fn", Type: &btf.FuncProto{Return: intType}, Linkage: btf.GlobalFunc}
	return asm.Instructions{
		btf.WithFuncMetadata(asm.Call.Label("global_fn"), main),
		asm.Mov.Imm(asm.R0, 0),
		asm.StoreMem(asm.RFP, -4, asm.R0, asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.StoreImm(asm.R0, 0, 1, asm.Word),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("out"),
		asm.Return(),
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol("global_fn"), global),
		asm.Return(),
	}
}

// Once the request's slot is in range, a slot that cannot take the program
// because of what the program is (EINVAL) is the ELF's to fix, and a slot that
// holds nothing to remove is not found. The kernel's or the endpoint hook's
// other failures are the daemon's.
func TestPluginSlotErrorCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  connect.Code
		want connect.Code
	}{
		{"incompatible program", slotWriteCode(fmt.Errorf("update: %w", unix.EINVAL)), connect.CodeInvalidArgument},
		{"write out of memory", slotWriteCode(fmt.Errorf("update: %w", unix.ENOMEM)), connect.CodeInternal},
		{"empty slot", slotRemoveCode(fmt.Errorf("delete: %w", ebpf.ErrKeyNotExist)), connect.CodeNotFound},
		{"hook failed", slotRemoveCode(errors.New("withdrawal failed")), connect.CodeInternal},
		{"remove failed", slotRemoveCode(fmt.Errorf("delete: %w", unix.EPERM)), connect.CodeInternal},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: code = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

// The kernel's answers behind slotWriteCode and pluginLoadError: a
// PROG_ARRAY refuses a program of another type than the one it holds with
// EINVAL, and a shared map declared with another value size fails the link.
func TestPluginSlotAndLinkErrorsFromTheKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load BPF programs")
	}
	progs, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = progs.Close() }()
	load := func(typ ebpf.ProgramType) *ebpf.Program {
		p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: typ, License: "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	if err := progs.Update(uint32(0), uint32(load(ebpf.XDP).FD()), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	err = progs.Update(uint32(1), uint32(load(ebpf.SocketFilter).FD()), ebpf.UpdateAny)
	if code := slotWriteCode(err); err == nil || code != connect.CodeInvalidArgument {
		t.Fatalf("a program of another type in the slot: %v, code %v", err, code)
	}
	// The same refusal at load: an XDP frags program that tail-calls through
	// the array, which holds a program without frags.
	_, err = ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{"progs": {Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 2}},
		Programs: map[string]*ebpf.ProgramSpec{"plugin": {Type: ebpf.XDP, License: "GPL", Flags: unix.BPF_F_XDP_HAS_FRAGS,
			Instructions: asm.Instructions{
				asm.LoadMapPtr(asm.R2, 0).WithReference("progs"),
				asm.Mov.Imm(asm.R3, 0),
				asm.FnTailCall.Call(),
				asm.Mov.Imm(asm.R0, 0),
				asm.Return(),
			}}},
	}, ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{"progs": progs}})
	if code := pluginLoadError(err).Code(); err == nil || code != connect.CodeInvalidArgument {
		t.Fatalf("a tail call into an array of programs without frags: %v, code %v", err, code)
	}

	live, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = live.Close() }()
	_, err = ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{"shared_map": {Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
		Programs: map[string]*ebpf.ProgramSpec{
			"plugin": {Type: ebpf.XDP, License: "GPL", Instructions: storeIntoMapValue("shared_map")},
		},
	}, ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{"shared_map": live}})
	if code := pluginLoadError(err).Code(); err == nil || code != connect.CodeInvalidArgument {
		t.Fatalf("a shared map of another value size: %v, code %v", err, code)
	}
}
