package bpf

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// lookupInto looks mapName up and moves the value pointer into dst; a miss
// jumps to miss.
func lookupInto(dst asm.Register, mapName, miss string) asm.Instructions {
	return asm.Instructions{
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, miss),
		asm.Mov.Reg(dst, asm.R0),
	}
}

func concat(parts ...asm.Instructions) asm.Instructions {
	var out asm.Instructions
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// plugin is a program with an entry body and the functions it calls.
func plugin(entry asm.Instructions, funcs ...asm.Instructions) *ebpf.ProgramSpec {
	body := concat(entry, asm.Instructions{
		asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		callToSymbol(SymTailcallEpilogue),
		asm.Return(),
	})
	return buildSpec("flow", ebpf.XDP, concat(append([]asm.Instructions{body}, funcs...)...))
}

func wantRefused(t *testing.T, prog *ebpf.ProgramSpec, sentinel error, text string) {
	t.Helper()
	err := ValidatePluginProgram(prog, roSet())
	if err == nil {
		t.Fatal("accepted")
	}
	if sentinel != nil && !errors.Is(err, sentinel) {
		t.Errorf("want %v, got: %v", sentinel, err)
	}
	if !strings.Contains(err.Error(), text) {
		t.Errorf("error should contain %q, got: %v", text, err)
	}
}

func wantAccepted(t *testing.T, prog *ebpf.ProgramSpec) {
	t.Helper()
	if err := ValidatePluginProgram(prog, roSet()); err != nil {
		t.Fatalf("rejected: %v", err)
	}
}

// conditionalPointer is `p = cond ? taken : next; *p = 1` with the two arms
// laid out in the given order.
func conditionalPointer(next, taken string) *ebpf.ProgramSpec {
	return plugin(concat(
		lookupInto(asm.R6, next, "out"),
		lookupInto(asm.R8, taken, "out"),
		asm.Instructions{
			asm.LoadMem(asm.R7, asm.R9, 0, asm.Word),
			asm.JEq.Imm(asm.R7, 0, "other"),
			asm.Mov.Reg(asm.R3, asm.R6),
			asm.Ja.Label("store"),
			asm.Mov.Reg(asm.R3, asm.R8).WithSymbol("other"),
			asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("store"),
		},
	))
}

// A store through a pointer that one branch takes from a read-only map is a
// write to that map, in whichever order the compiler laid out the branches.
func TestPluginFlow_StoreAfterBranchJoin(t *testing.T) {
	for _, ro := range []string{"tailcall_ctx_map", "fdb_map"} {
		wantRefused(t, conditionalPointer(ro, "plugin_counter_map"), ErrPluginIntegrityMapWrite, ro)
		wantRefused(t, conditionalPointer("plugin_counter_map", ro), ErrPluginIntegrityMapWrite, ro)
	}
	wantRefused(t, conditionalPointer("plugin_counter_map", "headend_l2_map"), ErrPluginROWrite, "headend_l2_map")
	// Two maps the plugin may write stay writable.
	wantAccepted(t, conditionalPointer("plugin_counter_map", "plugin_other_map"))
	wantAccepted(t, conditionalPointer("scratch_map", "plugin_other_map"))
}

// One branch with a pointer that cannot be resolved is enough to refuse a
// store in the entry body.
func TestPluginFlow_StoreAfterJoinWithUnresolved(t *testing.T) {
	wantRefused(t, plugin(concat(
		asm.Instructions{
			kfuncCall("some_kfunc"),
			asm.Mov.Reg(asm.R3, asm.R0),
			asm.JEq.Imm(asm.R9, 0, "store"),
		},
		lookupInto(asm.R3, "plugin_counter_map", "out"),
		asm.Instructions{asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("store")},
	)), ErrPluginIntegrityMapWrite, "could not be resolved")
}

// A pointer assigned in a loop reaches the store at the top of the next round.
func TestPluginFlow_LoopCarriedPointer(t *testing.T) {
	wantRefused(t, plugin(concat(
		lookupInto(asm.R8, "tailcall_ctx_map", "out"),
		lookupInto(asm.R6, "plugin_counter_map", "out"),
		asm.Instructions{
			asm.Mov.Imm(asm.R7, 2),
			asm.StoreImm(asm.R6, 0, 1, asm.Word).WithSymbol("loop"),
			asm.Mov.Reg(asm.R6, asm.R8),
			asm.Sub.Imm(asm.R7, 1),
			asm.JNE.Imm(asm.R7, 0, "loop"),
		},
	)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

func conditionalTailCall(next, taken string) *ebpf.ProgramSpec {
	return plugin(asm.Instructions{
		asm.JEq.Imm(asm.R9, 0, "other"),
		asm.LoadMapPtr(asm.R2, 0).WithReference(next),
		asm.Ja.Label("call"),
		asm.LoadMapPtr(asm.R2, 0).WithReference(taken).WithSymbol("other"),
		asm.Mov.Imm(asm.R3, 1).WithSymbol("call"),
		asm.FnTailCall.Call(),
	})
}

func TestPluginFlow_TailCallAfterBranchJoin(t *testing.T) {
	wantRefused(t, conditionalTailCall(MapNameServiceReturnProgs, MapNameSidEndpointProgs), nil, MapNameServiceReturnProgs)
	wantRefused(t, conditionalTailCall(MapNameSidEndpointProgs, MapNameServiceReturnProgs), nil, MapNameServiceReturnProgs)
	wantAccepted(t, conditionalTailCall(MapNameHeadendV4Progs, MapNameHeadendV6Progs))
}

// tailCallFrom passes mapName in R2 to a subprogram that tail-calls into it.
func tailCallFrom(mapName string) *ebpf.ProgramSpec {
	return plugin(
		asm.Instructions{
			asm.LoadMapPtr(asm.R2, 0).WithReference(mapName),
			callToSymbol("dispatch"),
		},
		// Laid out between the caller and the callee: its R2 is not dispatch's.
		asm.Instructions{
			asm.LoadMapPtr(asm.R2, 0).WithReference(MapNameSidEndpointProgs).WithSymbol("unrelated"),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		asm.Instructions{
			asm.Mov.Imm(asm.R3, 1).WithSymbol("dispatch"),
			asm.FnTailCall.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	)
}

// The map of a tail call in a subprogram is the one its callers pass, not the
// one the function laid out before it loaded.
func TestPluginFlow_TailCallThroughSubprogramArgument(t *testing.T) {
	wantRefused(t, tailCallFrom(MapNameServiceReturnProgs), nil, MapNameServiceReturnProgs)
	wantRefused(t, tailCallFrom("my_private_progs"), nil, "my_private_progs")
	wantAccepted(t, tailCallFrom(MapNameSidEndpointProgs))
}

// After a failed lookup the register is the scalar 0 to the kernel, and
// adding a pointer to it yields that pointer.
func TestPluginFlow_RegisterArithmetic(t *testing.T) {
	addTo := func(dst, src asm.Instructions) *ebpf.ProgramSpec {
		return plugin(concat(src, dst, asm.Instructions{
			asm.Add.Reg(asm.R6, asm.R7),
			asm.StoreImm(asm.R6, 0, 1, asm.Word),
		}))
	}
	own := concat(lookupInto(asm.R6, "plugin_counter_map", "out"))
	// No miss branch: R6 is the map value or 0.
	ownOrNull := concat(own[:5], asm.Instructions{asm.Mov.Reg(asm.R6, asm.R0)})
	wantRefused(t, addTo(ownOrNull, lookupInto(asm.R7, "tailcall_ctx_map", "out")),
		ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantRefused(t, addTo(ownOrNull, asm.Instructions{kfuncCall("some_kfunc"), asm.Mov.Reg(asm.R7, asm.R0)}),
		ErrPluginIntegrityMapWrite, "could not be resolved")

	// A variable offset into the plugin's own map is a scalar, wherever the
	// plugin got it from.
	for name, offset := range map[string]asm.Instructions{
		"helper":  {asm.FnGetPrandomU32.Call(), asm.Mov.Reg(asm.R7, asm.R0)},
		"context": {asm.LoadMem(asm.R7, asm.R9, 12, asm.Word)},
		"map": concat(lookupInto(asm.R7, "sid_aux_map", "out"),
			asm.Instructions{asm.LoadMem(asm.R7, asm.R7, 0, asm.DWord)}),
		"stack": {
			asm.StoreImm(asm.RFP, -16, 8, asm.DWord),
			asm.LoadMem(asm.R7, asm.RFP, -16, asm.DWord),
		},
		"atomic": concat(lookupInto(asm.R8, "plugin_other_map", "out"), asm.Instructions{
			asm.Mov.Imm(asm.R7, 1),
			asm.FetchAdd.Mem(asm.R8, asm.R7, asm.DWord, 0),
		}),
	} {
		t.Run(name, func(t *testing.T) { wantAccepted(t, addTo(own, offset)) })
	}
}

// A pointer spilled to the stack is the same pointer when it is read back.
func TestPluginFlow_StackSpill(t *testing.T) {
	spillStore := func(mapName string) asm.Instructions {
		return concat(lookupInto(asm.R6, mapName, "out"), asm.Instructions{
			asm.StoreMem(asm.RFP, -24, asm.R6, asm.DWord),
			asm.LoadMem(asm.R3, asm.RFP, -24, asm.DWord),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
		})
	}
	wantAccepted(t, plugin(spillStore("plugin_counter_map")))
	wantRefused(t, plugin(spillStore("tailcall_ctx_map")), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")

	// A function can also leave the pointer in its caller's frame.
	wantRefused(t, plugin(
		concat(
			lookupInto(asm.R6, "plugin_counter_map", "out"),
			asm.Instructions{
				asm.StoreMem(asm.RFP, -24, asm.R6, asm.DWord),
				asm.Mov.Reg(asm.R1, asm.RFP),
				asm.Add.Imm(asm.R1, -24),
				callToSymbol("replace"),
				asm.LoadMem(asm.R3, asm.RFP, -24, asm.DWord),
				asm.StoreImm(asm.R3, 0, 1, asm.Word),
			}),
		concat(
			asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1).WithSymbol("replace")},
			lookupInto(asm.R6, "tailcall_ctx_map", "replace_out"),
			asm.Instructions{
				asm.StoreMem(asm.R9, 0, asm.R6, asm.DWord),
				asm.Mov.Imm(asm.R0, 0).WithSymbol("replace_out"),
				asm.Return(),
			}),
	), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// storeThrough is a function that loads a pointer from the struct it is given
// and stores through it.
func storeThrough(name string, off int16) asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, off, asm.DWord).WithSymbol(name),
		asm.StoreImm(asm.R2, 0, 1, asm.Byte),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
}

// stackStruct puts the tail-call context, the plugin's own map value and a
// packet pointer into a struct on the stack and passes it to a function.
func stackStruct(callee string) asm.Instructions {
	return concat(
		asm.Instructions{asm.LoadMem(asm.R9, asm.R1, 0, asm.Word)},
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		lookupInto(asm.R7, "plugin_counter_map", "out"),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -40, asm.R6, asm.DWord),
			asm.StoreMem(asm.RFP, -32, asm.R7, asm.DWord),
			asm.StoreMem(asm.RFP, -24, asm.R9, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -40),
			callToSymbol(callee),
		})
}

// Each field of a struct on the stack is followed on its own, also in a
// function the struct is passed to, so a plugin can keep the context, its own
// state and the packet in one struct.
func TestPluginFlow_StructOnStack(t *testing.T) {
	wantRefused(t, plugin(stackStruct("put"), storeThrough("put", 0)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantAccepted(t, plugin(stackStruct("put"), storeThrough("put", 8)))
	wantAccepted(t, plugin(stackStruct("put"), storeThrough("put", 16)))

	// Through a pointer that is one of two fields, it is either of them.
	either := concat(stackStruct("put"))
	either = append(either[:len(either)-1],
		asm.JEq.Imm(asm.R9, 0, "same"),
		asm.Add.Imm(asm.R1, 8),
		callToSymbol("put").WithSymbol("same"),
	)
	wantRefused(t, plugin(either, storeThrough("put", 0)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantAccepted(t, plugin(either, storeThrough("put", 8)))

	// At an offset the analysis does not know, it is any of them.
	variable := concat(stackStruct("put"))
	variable = append(variable[:len(variable)-1], asm.Add.Reg(asm.R1, asm.R9), callToSymbol("put"))
	wantRefused(t, plugin(variable, storeThrough("put", 8)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A second caller whose argument is not known must not hide what the first
// one passes.
func TestPluginFlow_UnknownCallerKeepsKnownOne(t *testing.T) {
	entry := concat(stackStruct("put"), asm.Instructions{
		asm.Mov.Imm(asm.R1, 1),
		loadFuncPtr(asm.R2, "each"),
		asm.Mov.Imm(asm.R3, 0),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnLoop.Call(),
	})
	callback := asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R2).WithSymbol("each"),
		callToSymbol("put"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
	wantRefused(t, plugin(entry, callback, storeThrough("put", 0)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A pointer that a function returns is followed into the caller and from
// there into another function.
func TestPluginFlow_ReturnedPointer(t *testing.T) {
	prog := func(mapName string) *ebpf.ProgramSpec {
		find := lookupInto(asm.R6, mapName, "find_out")
		find[0] = find[0].WithSymbol("find")
		return plugin(
			asm.Instructions{
				callToSymbol("find"),
				asm.JEq.Imm(asm.R0, 0, "out"),
				asm.Mov.Reg(asm.R1, asm.R0),
				callToSymbol("put"),
			},
			concat(find, asm.Instructions{asm.Return().WithSymbol("find_out")}),
			asm.Instructions{
				asm.StoreImm(asm.R1, 0, 1, asm.Word).WithSymbol("put"),
				asm.Mov.Imm(asm.R0, 0),
				asm.Return(),
			},
		)
	}
	wantRefused(t, prog("tailcall_ctx_map"), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantAccepted(t, prog("plugin_counter_map"))
}

// bpf_for_each_map_elem gives its callback a pointer to the value.
func TestPluginFlow_ForEachCallback(t *testing.T) {
	prog := func(mapName string) *ebpf.ProgramSpec {
		return plugin(
			asm.Instructions{
				loadFuncPtr(asm.R2, "each"),
				asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
				asm.Mov.Imm(asm.R3, 0),
				asm.Mov.Imm(asm.R4, 0),
				asm.FnForEachMapElem.Call(),
			},
			asm.Instructions{
				asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("each"),
				asm.Mov.Imm(asm.R0, 0),
				asm.Return(),
			},
		)
	}
	wantRefused(t, prog("fdb_map"), ErrPluginIntegrityMapWrite, "fdb_map")
	wantAccepted(t, prog("plugin_counter_map"))
}

// A helper's output argument in the entry body must resolve, as a store must.
func TestPluginFlow_UnresolvedHelperOutput(t *testing.T) {
	fill := func(buf asm.Instructions) *ebpf.ProgramSpec {
		return plugin(concat(buf, asm.Instructions{
			asm.Mov.Imm(asm.R2, 0),
			asm.Mov.Imm(asm.R4, 4),
			asm.FnXdpLoadBytes.Call(),
		}))
	}
	wantRefused(t, fill(asm.Instructions{kfuncCall("some_kfunc"), asm.Mov.Reg(asm.R3, asm.R0)}),
		ErrPluginIntegrityMapWrite, "argument r3")
	wantAccepted(t, fill(asm.Instructions{asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -16)}))
	// A kfunc may be given what another kfunc returned.
	wantAccepted(t, plugin(asm.Instructions{
		kfuncCall("acquire"), asm.Mov.Reg(asm.R1, asm.R0), kfuncCall("release"),
	}))
}

// The loader uses a jump's symbol only for the placeholder offset -1. Any
// other offset is what the kernel sees, so it is what must be followed.
func TestPluginFlow_JumpOffsetWinsOverSymbol(t *testing.T) {
	jump := asm.Ja.Label("out")
	jump.Offset = 0 // the next instruction, not "out"
	wantRefused(t, plugin(concat(
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		asm.Instructions{jump, asm.StoreImm(asm.R6, 0, 1, asm.Word)},
	)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// Control flow that cannot be followed is refused, never skipped.
func TestPluginFlow_UnfollowableControlFlow(t *testing.T) {
	indirect := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Ja).SetSource(asm.RegSource)}
	wantRefused(t, plugin(asm.Instructions{indirect}), nil, "indirect jump")

	outside := asm.JEq.Imm(asm.R1, 0, "")
	outside.Offset = 1000
	wantRefused(t, plugin(asm.Instructions{outside}), nil, "no instruction starts")

	into := asm.JEq.Imm(asm.R1, 0, "inner")
	wantRefused(t, plugin(
		asm.Instructions{into, callToSymbol("fn")},
		asm.Instructions{
			asm.Mov.Imm(asm.R0, 0).WithSymbol("fn"),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("inner"),
			asm.Return(),
		},
	), nil, "two functions")

	var blocks asm.Instructions
	for range maxFlowBlocks + 1 {
		blocks = append(blocks, asm.JEq.Imm(asm.R1, 1, "out"))
	}
	wantRefused(t, plugin(blocks), nil, "basic blocks")

	var maps asm.Instructions
	for i := range maxFlowMaps + 1 {
		maps = append(maps, asm.LoadMapPtr(asm.R1, 0).WithReference(fmt.Sprintf("map_%d", i)))
	}
	wantRefused(t, plugin(maps), nil, "more than 64 maps")
}

// Code no path reaches is checked as if every register were unknown.
func TestPluginFlow_UnreachedCodeIsChecked(t *testing.T) {
	wantRefused(t, plugin(asm.Instructions{
		asm.Ja.Label("out"),
		asm.StoreImm(asm.R6, 0, 1, asm.Word),
		callToSymbol(SymTailcallEpilogue),
		asm.Return(),
	}), ErrPluginIntegrityMapWrite, "could not be resolved")
}

// The built-in programs are the largest real programs at hand. The analysis
// must follow all of them, and quickly.
func TestPluginFlow_FollowsBuiltinPrograms(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for name, prog := range spec.Programs {
		flow, err := analyzePluginFlow(prog.Instructions)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if flow.steps > maxFlowSteps/10 {
			t.Errorf("%s: %d steps for %d instructions", name, flow.steps, len(prog.Instructions))
		}
	}
	t.Logf("%d programs in %v", len(spec.Programs), time.Since(start))
}

// rawMapLoad is a map load that holds a file descriptor instead of a name.
func rawMapLoad(src asm.Register, fd int64) asm.Instruction {
	in := asm.LoadImm(asm.R1, fd, asm.DWord)
	in.Src = src
	return in
}

// The kernel looks a file descriptor in the program up in the daemon's table,
// so only a map the ELF declares, by name, may be loaded.
func TestValidatePluginCollection_MapReferences(t *testing.T) {
	withFD := rawMapLoad(asm.PseudoMapFD, 57).WithReference("plugin_counter_map")
	for _, tc := range []struct {
		name string
		load asm.Instruction
		want string
	}{
		{"fd", rawMapLoad(asm.PseudoMapFD, 57), "file descriptor 57"},
		{"value_of_fd", rawMapLoad(asm.PseudoMapValue, 8<<32|57), "file descriptor 57"},
		{"fd_beside_name", withFD, "file descriptor 57"},
		{"fd_zero", rawMapLoad(asm.PseudoMapFD, 0), "without naming it"},
		{"value_of_fd_zero", rawMapLoad(asm.PseudoMapValue, 0), "without naming it"},
		{"fd_array_index", rawMapLoad(asm.R5, 1), "unknown kind"},
		{"undeclared", asm.LoadMapPtr(asm.R1, 0).WithReference("sr_policy_map"), "does not declare"},
		{"declared", asm.LoadMapPtr(asm.R1, 0).WithReference("plugin_counter_map"), ""},
		{"constant", asm.LoadImm(asm.R1, 57, asm.DWord), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// In a subprogram, where an unresolved write is let through.
			prog := plugin(asm.Instructions{callToSymbol("write")}, asm.Instructions{
				asm.Mov.Imm(asm.R0, 0).WithSymbol("write"),
				tc.load,
				asm.Mov.Reg(asm.R2, asm.RFP),
				asm.Mov.Reg(asm.R3, asm.RFP),
				asm.Mov.Imm(asm.R4, 0),
				asm.FnMapUpdateElem.Call(),
				asm.Return(),
			})
			spec := &ebpf.CollectionSpec{
				Maps:     map[string]*ebpf.MapSpec{"plugin_counter_map": {Name: "plugin_counter_map"}},
				Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
			}
			_, err := ValidatePluginCollection(spec, "flow", roSet())
			if tc.want == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error with %q, got: %v", tc.want, err)
			}
			if errors.Is(err, ErrPluginROWrite) {
				t.Errorf("ro_enforce=warn must not let it through: %v", err)
			}
		})
	}
}
