package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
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

// clearSlot is *(u64 *)(r10 + off) = 0. asm.StoreImm has no 8-byte form.
func clearSlot(off int16) asm.Instruction {
	in := asm.StoreImm(asm.RFP, off, 0, asm.Word)
	in.OpCode = in.OpCode.SetSize(asm.DWord)
	return in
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
			clearSlot(-16),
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

// A store through a pointer that is the stack on one path only leaves the old
// value of the slot in place on the other.
func TestPluginFlow_StoreThroughMaybeStackPointer(t *testing.T) {
	prog := func(other asm.Instruction) *ebpf.ProgramSpec {
		return plugin(concat(
			asm.Instructions{asm.LoadMem(asm.R9, asm.R1, 0, asm.Word)},
			lookupInto(asm.R6, "tailcall_ctx_map", "out"),
			lookupInto(asm.R7, "plugin_counter_map", "out"),
			asm.Instructions{
				asm.StoreMem(asm.RFP, -24, asm.R6, asm.DWord),
				asm.Mov.Reg(asm.R1, asm.RFP),
				asm.Add.Imm(asm.R1, -24),
				asm.JEq.Imm(asm.R9, 0, "store"),
				other,
				asm.StoreMem(asm.R1, 0, asm.R7, asm.DWord).WithSymbol("store"),
				asm.LoadMem(asm.R3, asm.RFP, -24, asm.DWord),
				asm.StoreImm(asm.R3, 0, 1, asm.Word),
			}))
	}
	for name, other := range map[string]asm.Instruction{
		"map value":  asm.Mov.Reg(asm.R1, asm.R7),
		"packet":     asm.Mov.Reg(asm.R1, asm.R9),
		"other slot": asm.Add.Imm(asm.R1, -8),
	} {
		t.Run(name, func(t *testing.T) {
			wantRefused(t, prog(other), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
		})
	}
}

// What a function reads from its caller's frame is what the frame held at the
// call, not what the caller keeps there for another function. clang gives the
// same slots to structs that do not live at the same time.
func TestPluginFlow_ReusedStackSlot(t *testing.T) {
	pass := func(value asm.Register, callee string) asm.Instructions {
		return asm.Instructions{
			asm.StoreMem(asm.RFP, -24, value, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -24),
			callToSymbol(callee),
		}
	}
	read := asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord).WithSymbol("read"),
		asm.LoadMem(asm.R0, asm.R2, 0, asm.Word),
		asm.Return(),
	}
	// The struct reaches the function that uses it through another one.
	forward := func(name, callee string) asm.Instructions {
		return asm.Instructions{callToSymbol(callee).WithSymbol(name), asm.Return()}
	}
	prog := func(reader, writer string, between ...asm.Instructions) *ebpf.ProgramSpec {
		return plugin(concat(
			lookupInto(asm.R6, "tailcall_ctx_map", "out"),
			lookupInto(asm.R7, "plugin_counter_map", "out"),
			pass(asm.R6, reader),
			pass(asm.R7, writer),
		), append(between, read, storeThrough("put", 0))...)
	}
	forwards := []asm.Instructions{forward("forward_read", "read"), forward("forward_put", "put")}
	wantAccepted(t, prog("read", "put"))
	wantAccepted(t, prog("forward_read", "forward_put", forwards...))
	wantRefused(t, prog("put", "read"), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantRefused(t, prog("forward_put", "forward_read", forwards...), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A second caller whose argument is not known must not hide what the first
// one passes.
func TestPluginFlow_UnknownCallerKeepsKnownOne(t *testing.T) {
	entry := concat(stackStruct("put"), asm.Instructions{
		kfuncCall("some_kfunc"),
		asm.Mov.Reg(asm.R1, asm.R0),
		callToSymbol("put"),
	})
	wantRefused(t, plugin(entry, storeThrough("put", 0)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// loopOver calls callback through bpf_loop with the stack slot at off as ctx.
func loopOver(callback string, off int32) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Imm(asm.R1, 1),
		loadFuncPtr(asm.R2, callback),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, off),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnLoop.Call(),
	}
}

// A callback reads and writes the struct it gets as ctx like a function the
// program calls itself.
func TestPluginFlow_CallbackContext(t *testing.T) {
	spillBoth := concat(
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		lookupInto(asm.R7, "plugin_counter_map", "out"),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -40, asm.R6, asm.DWord),
			asm.StoreMem(asm.RFP, -32, asm.R7, asm.DWord),
		})
	put := concat(asm.Instructions{asm.Mov.Reg(asm.R1, asm.R2).WithSymbol("each")}, storeThrough("", 0))
	wantRefused(t, plugin(concat(spillBoth, loopOver("each", -40)), put), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantAccepted(t, plugin(concat(spillBoth, loopOver("each", -32)), put))

	// bpf_user_ringbuf_drain passes ctx in the same place.
	drain := loopOver("each", -40)
	drain[0] = asm.LoadMapPtr(asm.R1, 0).WithReference("plugin_ringbuf")
	drain[len(drain)-1] = asm.FnUserRingbufDrain.Call()
	wantRefused(t, plugin(concat(spillBoth, drain), put), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")

	// What the callback stores there does not touch the other slots.
	sum := asm.Instructions{
		asm.LoadMem(asm.R3, asm.R2, 0, asm.DWord).WithSymbol("sum"),
		asm.Add.Reg(asm.R3, asm.R1),
		asm.StoreMem(asm.R2, 0, asm.R3, asm.DWord),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
	reload := asm.Instructions{
		asm.LoadMem(asm.R3, asm.RFP, -32, asm.DWord),
		asm.StoreImm(asm.R3, 0, 1, asm.Word),
	}
	wantAccepted(t, plugin(concat(spillBoth, loopOver("sum", -16), reload), sum))

	// A search that hands the element back through ctx.
	find := asm.Instructions{
		asm.StoreMem(asm.R4, 0, asm.R3, asm.DWord).WithSymbol("find"),
		asm.Mov.Imm(asm.R0, 1),
		asm.Return(),
	}
	search := forEach("fdb_map", "find")
	search[2] = asm.Mov.Reg(asm.R3, asm.RFP)
	search = append(search[:3:3], append(asm.Instructions{asm.Add.Imm(asm.R3, -16)}, search[3:]...)...)
	wantAccepted(t, plugin(concat(spillBoth, search, reload), find))
	found := asm.Instructions{
		asm.LoadMem(asm.R3, asm.RFP, -16, asm.DWord),
		asm.StoreImm(asm.R3, 0, 1, asm.Word),
	}
	wantRefused(t, plugin(concat(spillBoth, search, found), find), ErrPluginIntegrityMapWrite, "fdb_map")
}

// A function that is called and also given to something unknown may find other
// values in its caller's frame than at the call, whenever that is seen.
func TestPluginFlow_CalledAndDetached(t *testing.T) {
	later := asm.Instructions{}
	for i := range 12 {
		label := fmt.Sprintf("later_%d", i)
		later = append(later, asm.JEq.Imm(asm.R9, int32(i+1), label), asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(label))
	}
	entry := concat(
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		lookupInto(asm.R7, "plugin_counter_map", "out"),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -24, asm.R6, asm.DWord),
			asm.StoreMem(asm.RFP, -24, asm.R7, asm.DWord),
			kfuncCall("some_kfunc"),
			asm.Mov.Reg(asm.R1, asm.R0),
			asm.JEq.Imm(asm.R9, 0, "call"),
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -24),
			callToSymbol("put").WithSymbol("call"),
		},
		later,
		asm.Instructions{
			asm.StoreMem(asm.RFP, -24, asm.R6, asm.DWord),
			loadFuncPtr(asm.R1, "put"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			kfuncCall("some_registration"),
		})
	// The block with the load sees the same registers as before: only the
	// frame it reads from is no longer the one of the call.
	put := asm.Instructions{
		asm.Mov.Imm(asm.R0, 0).WithSymbol("put"),
		asm.Mov.Imm(asm.R2, 0),
		asm.Mov.Imm(asm.R3, 0),
		asm.Mov.Imm(asm.R4, 0),
		asm.Mov.Imm(asm.R5, 0),
		asm.JEq.Imm(asm.R0, 1, "put_out"),
		asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord),
		asm.JEq.Imm(asm.R0, 1, "put_out"),
		asm.StoreImm(asm.R2, 0, 1, asm.Word),
		asm.Return().WithSymbol("put_out"),
	}
	wantRefused(t, plugin(entry, put), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// One function can write into the frame of the program what the next one it
// is passed to reads.
func TestPluginFlow_FrameWrittenByAnotherFunction(t *testing.T) {
	entry := concat(
		lookupInto(asm.R7, "plugin_counter_map", "out"),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -24, asm.R7, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -24),
			callToSymbol("both"),
		})
	both := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("both"),
		callToSymbol("fill"),
		asm.Mov.Reg(asm.R1, asm.R6),
		callToSymbol("put"),
		asm.Return(),
	}
	fill := func(mapName string) asm.Instructions {
		return concat(
			asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1).WithSymbol("fill")},
			lookupInto(asm.R6, mapName, "fill_out"),
			asm.Instructions{
				asm.StoreMem(asm.R9, 0, asm.R6, asm.DWord),
				asm.Mov.Imm(asm.R0, 0).WithSymbol("fill_out"),
				asm.Return(),
			})
	}
	wantRefused(t, plugin(entry, both, fill("tailcall_ctx_map"), storeThrough("put", 0)),
		ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantAccepted(t, plugin(entry, both, fill("plugin_other_map"), storeThrough("put", 0)))

	// A function also reads back what it wrote there itself.
	self := concat(
		asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1).WithSymbol("both")},
		lookupInto(asm.R6, "tailcall_ctx_map", "both_out"),
		asm.Instructions{
			asm.StoreMem(asm.R9, 0, asm.R6, asm.DWord),
			asm.LoadMem(asm.R3, asm.R9, 0, asm.DWord),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("both_out"),
			asm.Return(),
		})
	wantRefused(t, plugin(entry, self), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// Two functions fill in structs that clang gave the same slot. The caller clears
// it in between, so what the first one left there is gone.
func TestPluginFlow_ReusedOutParameter(t *testing.T) {
	fill := func(name, mapName string) asm.Instructions {
		return concat(
			asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1).WithSymbol(name)},
			lookupInto(asm.R6, mapName, name+"_out"),
			asm.Instructions{
				asm.StoreMem(asm.R9, 0, asm.R6, asm.DWord),
				asm.Mov.Imm(asm.R0, 0).WithSymbol(name + "_out"),
				asm.Return(),
			})
	}
	call := func(callee string) asm.Instructions {
		return asm.Instructions{
			clearSlot(-16),
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -16),
			callToSymbol(callee),
		}
	}
	use := asm.Instructions{
		asm.LoadMem(asm.R3, asm.RFP, -16, asm.DWord),
		asm.StoreImm(asm.R3, 0, 1, asm.Word),
	}
	functions := []asm.Instructions{fill("fill_ctx", "tailcall_ctx_map"), fill("fill_own", "plugin_counter_map")}
	wantAccepted(t, plugin(concat(call("fill_ctx"), call("fill_own"), use), functions...))
	wantRefused(t, plugin(concat(call("fill_own"), call("fill_ctx"), use), functions...),
		ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A callback that is one of several and starts itself again with its own frame
// runs twice, like one that is known.
func TestPluginFlow_ReenteredUnknownCallback(t *testing.T) {
	entry := asm.Instructions{
		clearSlot(-16),
		loadFuncPtr(asm.R6, "one"),
		asm.JEq.Imm(asm.R9, 0, "chosen"),
		loadFuncPtr(asm.R6, "two"),
		asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord).WithSymbol("chosen"),
		asm.Mov.Imm(asm.R1, 1),
		asm.Mov.Reg(asm.R2, asm.R6),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, -16),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnLoop.Call(),
	}
	// one(index, ctx): write through ctx->p, then run ctx->cb with a ctx of its
	// own that holds the tail-call context.
	one := concat(
		asm.Instructions{
			asm.Mov.Reg(asm.R7, asm.R2).WithSymbol("one"),
			asm.LoadMem(asm.R3, asm.R7, 0, asm.DWord),
			asm.JEq.Imm(asm.R3, 0, "one_lookup"),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
			asm.Ja.Label("one_out"),
		},
		func() asm.Instructions {
			lookup := lookupInto(asm.R6, "tailcall_ctx_map", "one_out")
			lookup[0] = lookup[0].WithSymbol("one_lookup")
			return lookup
		}(),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -24, asm.R6, asm.DWord),
			asm.LoadMem(asm.R2, asm.R7, 8, asm.DWord),
			asm.StoreMem(asm.RFP, -16, asm.R2, asm.DWord),
			asm.Mov.Imm(asm.R1, 1),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -24),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnLoop.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("one_out"),
			asm.Return(),
		})
	two := asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol("two"), asm.Return()}
	wantRefused(t, plugin(entry, one, two), nil, "the function at instruction #14 calls itself")
}

// Functions on different branches of the call tree may share one that writes
// through its argument. That is no recursion.
func TestPluginFlow_SharedWriterIsNotRecursion(t *testing.T) {
	pass := func(name string, callees ...string) asm.Instructions {
		out := asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol(name)}
		for _, callee := range callees {
			out = append(out, asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, -8), callToSymbol(callee))
		}
		return append(out, asm.Return())
	}
	clearArg := asm.Instructions{
		asm.Mov.Imm(asm.R2, 0).WithSymbol("clear"),
		asm.StoreMem(asm.R1, 0, asm.R2, asm.DWord),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
	entry := pass("", "clear", "middle")
	wantAccepted(t, plugin(entry[1:len(entry)-1], pass("middle", "inner"), pass("inner", "clear"), clearArg))
}

// A helper call that can reach any callback costs a step for each of them.
func TestPluginFlow_CallbackWorkIsBounded(t *testing.T) {
	var entry asm.Instructions
	var callbacks []asm.Instructions
	for i := range 250 {
		name := fmt.Sprintf("callback_%d", i)
		entry = append(entry, loadFuncPtr(asm.R2, name))
		callbacks = append(callbacks, asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol(name), asm.Return()})
	}
	// Past the 63 functions that are told apart, the address of one stands for
	// any of them.
	last := fmt.Sprintf("callback_%d", 249)
	const calls = 100_000
	for range calls {
		entry = append(entry, loadFuncPtr(asm.R2, last), asm.FnLoop.Call())
	}
	start := time.Now()
	wantRefused(t, plugin(entry, callbacks...), nil, "too complex")
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Errorf("the validation took %v", elapsed)
	}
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

// forEach iterates over mapName with the function callback.
func forEach(mapName, callback string) asm.Instructions {
	return asm.Instructions{
		loadFuncPtr(asm.R2, callback),
		asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
		asm.Mov.Imm(asm.R3, 0),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnForEachMapElem.Call(),
	}
}

// bpf_for_each_map_elem gives its callback pointers to the key and the value.
func TestPluginFlow_ForEachCallback(t *testing.T) {
	ret := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	store := concat(asm.Instructions{asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("write")}, ret)
	load := concat(asm.Instructions{asm.LoadMem(asm.R0, asm.R3, 0, asm.Word).WithSymbol("read")}, ret)
	// The kernel refuses a store to a key, but not a helper it takes for a
	// reader.
	print := concat(asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R2).WithSymbol("print"),
		asm.Mov.Imm(asm.R2, 8),
		asm.FnSnprintf.Call(),
	}, ret)

	wantRefused(t, plugin(forEach("fdb_map", "write"), store), ErrPluginIntegrityMapWrite, "fdb_map")
	wantRefused(t, plugin(forEach("fdb_map", "print"), print), ErrPluginIntegrityMapWrite, "fdb_map")
	wantAccepted(t, plugin(forEach("plugin_counter_map", "write"), store))
	// Each callback has the map it is used with.
	wantAccepted(t, plugin(concat(forEach("fdb_map", "read"), forEach("plugin_counter_map", "write")), load, store))

	// When the callback is one of two, it can be either.
	either := concat(asm.Instructions{
		loadFuncPtr(asm.R2, "read"),
		asm.JEq.Imm(asm.R9, 0, "each"),
	}, forEach("fdb_map", "write"))
	either[3] = either[3].WithSymbol("each")
	wantRefused(t, plugin(either, load, store), ErrPluginIntegrityMapWrite, "fdb_map")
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

	// A function that is given its own frame runs twice.
	self := asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.RFP).WithSymbol("self"),
		asm.Add.Imm(asm.R1, -8),
		callToSymbol("self"),
		asm.Return(),
	}
	wantRefused(t, plugin(asm.Instructions{callToSymbol("self")}, self), nil, "calls itself")
	// Also when it gets there through bpf_loop.
	again := concat(loopOver("again", -8), asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()})
	again[0] = again[0].WithSymbol("again")
	wantRefused(t, plugin(loopOver("again", -8), again), nil, "calls itself")

	entry := asm.Instructions{}
	functions := []asm.Instructions{}
	for i := range maxFlowFunctions {
		name := fmt.Sprintf("fn_%d", i)
		entry = append(entry, callToSymbol(name))
		functions = append(functions, asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol(name), asm.Return()})
	}
	wantRefused(t, plugin(entry, functions...), nil, "more than 256 functions")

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

// The step limit counts what a join costs, so that a small program cannot keep
// the daemon busy. Here tens of thousands of blocks join 64 slots that each
// hold a different set of places.
func TestPluginFlow_WorkIsBounded(t *testing.T) {
	anyOf := func(dst asm.Register, places int, tag string) asm.Instructions {
		out := asm.Instructions{asm.Mov.Reg(dst, asm.RFP)}
		for i := 1; i < places; i++ {
			label := fmt.Sprintf("%s_%d", tag, i)
			out = append(out,
				asm.JEq.Imm(asm.R9, int32(i), label),
				asm.Add.Imm(dst, -8),
				asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(label))
		}
		return out
	}
	fill := func(value asm.Register) asm.Instructions {
		var out asm.Instructions
		for slot := 1; slot <= flowStackSlots; slot++ {
			out = append(out, asm.StoreMem(asm.RFP, int16(-8*slot), value, asm.DWord))
		}
		return out
	}
	const blocks = 30_000
	entry := concat(anyOf(asm.R6, 8, "few"), anyOf(asm.R7, 16, "many"),
		asm.Instructions{asm.JEq.Imm(asm.R9, 0, "many_filled")}, fill(asm.R6))
	for i := range blocks {
		jump := asm.JNE.Imm(asm.R8, 1, "")
		jump.Offset = int16(blocks - i - 1)
		entry = append(entry, jump)
	}
	entry = append(entry, asm.Ja.Label("out").WithSymbol("hub"))
	filled := fill(asm.R7)
	filled[0] = filled[0].WithSymbol("many_filled")
	entry = append(concat(entry, filled), asm.Ja.Label("hub"))

	start := time.Now()
	err := ValidatePluginProgram(plugin(entry), roSet())
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Errorf("the validation took %v (%v)", elapsed, err)
	}
	if err == nil || !strings.Contains(err.Error(), "too complex to analyse") {
		t.Errorf("want the program refused for the work it takes, got: %v", err)
	}
}

// The error lists some violations and counts them all. One that is not listed
// still makes the error fatal.
func TestPluginFlow_ViolationListIsBounded(t *testing.T) {
	lead := concat(lookupInto(asm.R6, "headend_l2_map", "out"), lookupInto(asm.R7, "tailcall_ctx_map", "out"))
	const stores = 50_000
	for range stores {
		lead = append(lead, asm.StoreImm(asm.R6, 0, 1, asm.Word))
	}
	err := ValidatePluginProgram(plugin(lead), roSet())
	if !errors.Is(err, ErrPluginROWrite) || errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Fatalf("writes to headend_l2_map only are not fatal, got: %.300v", err)
	}
	if !strings.Contains(err.Error(), "50000 disallowed") || len(err.Error()) > 8192 {
		t.Errorf("want the number of violations and a short list, got %d bytes", len(err.Error()))
	}
	err = ValidatePluginProgram(plugin(append(lead, asm.StoreImm(asm.R7, 0, 1, asm.Word))), roSet())
	if !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Errorf("the last write is to an integrity map, got: %.300v", err)
	}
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
// must follow all of them, and quickly. Its work grows with the program: about
// 40 steps an instruction for the largest one, End.DT2M with 22,000.
func TestPluginFlow_FollowsBuiltinPrograms(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for name, prog := range spec.Programs {
		flow, err := analyzePluginFlow(prog.Instructions, spec)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if work := flow.steps + flow.stacks.work; work > maxFlowSteps/8 {
			t.Errorf("%s: %d steps for %d instructions", name, work, len(prog.Instructions))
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

// attachCORERelocation assigns a real CO-RE relocation record (via .BTF and
// .BTF.ext parsed by cilium/ebpf/btf) to ins[targetIdx].
func attachCORERelocation(t *testing.T, ins asm.Instructions, targetIdx int) {
	t.Helper()
	var rawOff asm.RawInstructionOffset
	iter := ins.Iterate()
	found := false
	for iter.Next() {
		if iter.Index == targetIdx {
			rawOff = iter.Offset
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("instruction index %d out of range (%d)", targetIdx, len(ins))
	}

	u32 := &btf.Int{Name: "u32", Size: 4}
	st := &btf.Struct{Name: "xdp", Size: 4, Members: []btf.Member{{Name: "0", Type: u32}}}
	builder, err := btf.NewBuilder([]btf.Type{st})
	if err != nil {
		t.Fatalf("btf.NewBuilder: %v", err)
	}
	rawBTF, err := builder.Marshal(nil, &btf.MarshalOptions{Order: binary.LittleEndian})
	if err != nil {
		t.Fatalf("btf.Marshal: %v", err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(rawBTF))
	if err != nil {
		t.Fatalf("btf.LoadSpecFromReader: %v", err)
	}
	var stType *btf.Struct
	if err := spec.TypeByName("xdp", &stType); err != nil {
		t.Fatalf("lookup struct xdp: %v", err)
	}
	typeID, err := spec.TypeID(stType)
	if err != nil {
		t.Fatalf("TypeID: %v", err)
	}

	hdrLen := binary.LittleEndian.Uint32(rawBTF[4:8])
	strOff := binary.LittleEndian.Uint32(rawBTF[16:20])
	stringsSec := rawBTF[hdrLen+strOff:]
	findStr := func(name string) uint32 {
		needle := append([]byte{0}, append([]byte(name), 0)...)
		pos := bytes.Index(stringsSec, needle)
		if pos < 0 {
			t.Fatalf("string %q not found in BTF string table", name)
		}
		return uint32(pos + 1)
	}
	secNameOff := findStr("xdp")
	accessStrOff := findStr("0")

	// Build .BTF.ext with empty func_info/line_info and one CO-RE relo record.
	var extBuf bytes.Buffer
	writeLE := func(v any) {
		if err := binary.Write(&extBuf, binary.LittleEndian, v); err != nil {
			t.Fatalf("write .BTF.ext: %v", err)
		}
	}
	// btfExtHeader (24 bytes) + btfExtCOREHeader (8 bytes) = 32 bytes.
	writeLE(uint16(0xeb9f)) // Magic
	writeLE(uint8(1))       // Version
	writeLE(uint8(0))       // Flags
	writeLE(uint32(32))     // HdrLen
	writeLE(uint32(0))      // FuncInfoOff
	writeLE(uint32(4))      // FuncInfoLen
	writeLE(uint32(4))      // LineInfoOff
	writeLE(uint32(4))      // LineInfoLen
	writeLE(uint32(8))      // COREReloOff
	writeLE(uint32(28))     // COREReloLen (4 + 8 + 16)
	writeLE(uint32(8))      // func_info record size
	writeLE(uint32(16))     // line_info record size
	writeLE(uint32(16))     // core_relo record size
	writeLE(secNameOff)     // btf_ext_info_sec.sec_name_off
	writeLE(uint32(1))      // btf_ext_info_sec.num_info
	writeLE(uint32(rawOff * asm.InstructionSize))
	writeLE(uint32(typeID))
	writeLE(accessStrOff)
	writeLE(uint32(0)) // BPF_CORE_FIELD_BYTE_OFFSET
	rawExt := extBuf.Bytes()

	// Wrap .shstrtab, .strtab, .symtab, .BTF, .BTF.ext in a minimal 64-bit ELF.
	shstrtab := []byte("\x00.shstrtab\x00.strtab\x00.symtab\x00.BTF\x00.BTF.ext\x00")
	strtab := []byte{0}
	symtab := make([]byte, elf.Sym64Size) // single null symbol
	const (
		elfHdrSize = 64
		shEntSize  = 64
	)
	offShstr := uint64(elfHdrSize)
	offStrtab := offShstr + uint64(len(shstrtab))
	offSymtab := offStrtab + uint64(len(strtab))
	offBTF := offSymtab + uint64(len(symtab))
	offExt := offBTF + uint64(len(rawBTF))
	offSH := offExt + uint64(len(rawExt))

	var elfBuf bytes.Buffer
	writeELF := func(v any) {
		if err := binary.Write(&elfBuf, binary.LittleEndian, v); err != nil {
			t.Fatalf("write ELF: %v", err)
		}
	}
	ehdr := elf.Header64{
		Ident:     [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:      uint16(elf.ET_REL),
		Machine:   uint16(elf.EM_BPF),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     offSH,
		Ehsize:    elfHdrSize,
		Shentsize: shEntSize,
		Shnum:     6,
		Shstrndx:  1,
	}
	writeELF(ehdr)
	elfBuf.Write(shstrtab)
	elfBuf.Write(strtab)
	elfBuf.Write(symtab)
	elfBuf.Write(rawBTF)
	elfBuf.Write(rawExt)
	writeELF(elf.Section64{}) // 0: SHT_NULL
	writeELF(elf.Section64{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: offShstr, Size: uint64(len(shstrtab))})
	writeELF(elf.Section64{Name: 11, Type: uint32(elf.SHT_STRTAB), Off: offStrtab, Size: uint64(len(strtab))})
	writeELF(elf.Section64{Name: 19, Type: uint32(elf.SHT_SYMTAB), Link: 2, Off: offSymtab, Size: uint64(len(symtab)), Entsize: elf.Sym64Size})
	writeELF(elf.Section64{Name: 27, Type: uint32(elf.SHT_PROGBITS), Off: offBTF, Size: uint64(len(rawBTF))})
	writeELF(elf.Section64{Name: 32, Type: uint32(elf.SHT_PROGBITS), Off: offExt, Size: uint64(len(rawExt))})

	_, extInfos, err := btf.LoadSpecAndExtInfosFromReader(bytes.NewReader(elfBuf.Bytes()))
	if err != nil {
		t.Fatalf("btf.LoadSpecAndExtInfosFromReader: %v", err)
	}
	extInfos.Assign(ins, "xdp")
	if btf.CORERelocationMetadata(&ins[targetIdx]) == nil {
		t.Fatalf("CO-RE relocation metadata was not attached to instruction #%d", targetIdx)
	}
}

// A byte-order instruction carrying a CO-RE relocation must not be folded to a
// pre-relocation constant, or branch pruning can drop a reachable RO write.
func TestPluginFlow_RelocatedSwapIsNotFolded(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap asm.Instruction
	}{
		{"bswap32", asm.BSwap(asm.R6, asm.Word)},
		{"be32", asm.HostTo(asm.BE, asm.R6, asm.Word)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := func(withRelo bool) *ebpf.ProgramSpec {
				ins := concat(
					lookupInto(asm.R7, "tailcall_ctx_map", "out"),
					asm.Instructions{
						asm.Mov.Imm(asm.R6, 1),
						tc.swap,
						asm.JEq.Imm(asm.R6, 0x01000000, "out"),
						asm.StoreImm(asm.R7, 0, 1, asm.Word),
					},
				)
				prog := plugin(ins)
				if withRelo {
					swapIdx := -1
					for i, in := range prog.Instructions {
						if in.OpCode.ALUOp() == asm.Swap {
							swapIdx = i
							break
						}
					}
					if swapIdx < 0 {
						t.Fatal("swap instruction not found")
					}
					attachCORERelocation(t, prog.Instructions, swapIdx)
					if got := swapNumber(&prog.Instructions[swapIdx], number(1)); got != scalarValue {
						t.Fatalf("relocated swapNumber returned %+v, want scalarValue", got)
					}
				}
				return prog
			}
			// Without relocation, swap(1) folds to 0x01000000 on little-endian
			// (or to 1 for HostTo(BE) on big-endian; BSwap always reverses).
			if tc.swap.OpCode.Class() == asm.ALU64Class || hostLittleEndian {
				wantAccepted(t, build(false))
			}
			wantRefused(t, build(true), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
		})
	}
}

// Repeated 8-byte loads from a map with a large value struct cache the kptr
// walk per map and per BTF type, and count the initial walk against
// maxFlowSteps.
func TestPluginFlow_MapValueKptrWalkIsCachedAndBounded(t *testing.T) {
	u64 := &btf.Int{Name: "u64", Size: 8}
	const memberCount = 50_000
	members := make([]btf.Member, memberCount)
	for i := range members {
		members[i] = btf.Member{Name: "f", Type: u64, Offset: btf.Bits(i * 64)}
	}
	big := &btf.Struct{Name: "big_val", Size: memberCount * 8, Members: members}
	wrapA := &btf.Struct{Name: "wrap_a", Size: big.Size, Members: []btf.Member{{Name: "b", Type: big}}}
	wrapB := &btf.Struct{Name: "wrap_b", Size: big.Size, Members: []btf.Member{{Name: "b", Type: big}}}

	t.Run("cached_across_loads_and_maps", func(t *testing.T) {
		const loadsPerMap = 10_000
		entry := concat(
			lookupKeyAt(asm.R6, "big_a", "out", -8),
			lookupKeyAt(asm.R7, "big_b", "out", -8),
		)
		for range loadsPerMap {
			entry = append(entry,
				asm.LoadMem(asm.R8, asm.R6, 0, asm.DWord),
				asm.LoadMem(asm.R9, asm.R7, 0, asm.DWord),
			)
		}
		prog := plugin(entry)
		coll := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"big_a": {Name: "big_a", Type: ebpf.Array, Value: wrapA},
				"big_b": {Name: "big_b", Type: ebpf.Array, Value: wrapB},
			},
			Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
		}
		start := time.Now()
		flow, err := analyzePluginFlow(prog.Instructions, coll)
		if err != nil {
			t.Fatalf("analyzePluginFlow failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("analysis took %v; kptr walk may not be cached", elapsed)
		}
		// Initial walk of big_val counts ~50,000 steps; cached loads and the
		// second map sharing big_val must not re-walk it.
		if flow.steps < memberCount {
			t.Errorf("flow.steps = %d, want >= %d (initial BTF walk must be counted)", flow.steps, memberCount)
		}
		if flow.steps > memberCount+loadsPerMap*4 {
			t.Errorf("flow.steps = %d, want <= %d (walk must be cached across loads and shared types)",
				flow.steps, memberCount+loadsPerMap*4)
		}
	})

	t.Run("exceeding_step_budget_is_refused", func(t *testing.T) {
		prog := plugin(concat(
			lookupKeyAt(asm.R6, "big_a", "out", -8),
			asm.Instructions{asm.LoadMem(asm.R8, asm.R6, 0, asm.DWord)},
		))
		coll := &ebpf.CollectionSpec{
			Maps:     map[string]*ebpf.MapSpec{"big_a": {Name: "big_a", Type: ebpf.Array, Value: wrapA}},
			Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
		}
		f := &pluginFlow{
			ins:       prog.Instructions,
			coll:      coll,
			offsets:   make([]asm.RawInstructionOffset, len(prog.Instructions)),
			byRaw:     make(map[asm.RawInstructionOffset]int, len(prog.Instructions)),
			symbols:   make(map[string]int),
			bits:      make(map[string]int),
			leader:    make([]bool, len(prog.Instructions)),
			in:        make([]*flowState, len(prog.Instructions)),
			owner:     make([]int, len(prog.Instructions)),
			queued:    make([]bool, len(prog.Instructions)),
			funcs:     make(map[int]*flowFunc),
			dead:      make([]bool, len(prog.Instructions)),
			codeBits:  make(map[int]uint64),
			taken:     make(map[int]bool),
			stacks:    newStackSets(),
			kptrTypes: make(map[btf.Type]bool),
			steps:     maxFlowSteps - 200,
		}
		if err := f.index(); err != nil {
			t.Fatal(err)
		}
		if err := f.markLeaders(); err != nil {
			t.Fatal(err)
		}
		args := flowState{}
		args.regs[asm.R1] = otherValue
		f.enterFunction(0, args)
		err := f.settle()
		if err == nil || !strings.Contains(err.Error(), "too complex to analyse") {
			t.Fatalf("want step-budget refusal during BTF walk, got: %v", err)
		}
		if f.steps > maxFlowSteps+16 {
			t.Errorf("walk did not abort promptly at maxFlowSteps: steps=%d", f.steps)
		}
	})

	t.Run("cyclic_btf_with_kptr_is_sound", func(t *testing.T) {
		task := &btf.Struct{Name: "task_struct"}
		kptr := &btf.Pointer{Target: &btf.TypeTag{Value: "kptr", Type: task}}
		cycA := &btf.Struct{Name: "cyc_a", Size: 16}
		cycB := &btf.Struct{Name: "cyc_b", Size: 8}
		cycB.Members = []btf.Member{{Name: "a", Type: cycA}}
		// Place cycB before kptr so walking cycA visits cycB while cycA is in seen.
		cycA.Members = []btf.Member{{Name: "b", Type: cycB}, {Name: "k", Type: kptr}}

		cleanA := &btf.Struct{Name: "clean_a", Size: 8}
		cleanB := &btf.Struct{Name: "clean_b", Size: 8}
		cleanA.Members = []btf.Member{{Name: "b", Type: cleanB}}
		cleanB.Members = []btf.Member{{Name: "a", Type: cleanA}}

		// Read cyc_a first (visiting cyc_b on a cycle), then store a load from
		// cyc_b at an unknown stack place: cyc_b must NOT have been cached false.
		prog := storedAtUnknownPlace(concat(
			lookupKeyAt(asm.R8, "cyc_a", "out", -24),
			asm.Instructions{asm.LoadMem(asm.R0, asm.R8, 0, asm.DWord)},
			lookupKeyAt(asm.R9, "cyc_b", "out", -24),
			asm.Instructions{asm.LoadMem(asm.R9, asm.R9, 0, asm.DWord)},
		))
		coll := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"plugin_counter_map": {Name: "plugin_counter_map"},
				"cyc_a":              {Name: "cyc_a", Type: ebpf.Array, Value: cycA},
				"cyc_b":              {Name: "cyc_b", Type: ebpf.Array, Value: cycB},
				"clean_a":            {Name: "clean_a", Type: ebpf.Array, Value: cleanA},
			},
			Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
		}
		if _, err := ValidatePluginCollection(coll, "flow", roSet()); err == nil {
			t.Fatalf("load from cyclic type reaching kptr must not be treated as scalar")
		}

		cleanProg := storedAtUnknownPlace(concat(
			lookupKeyAt(asm.R9, "clean_a", "out", -24),
			asm.Instructions{asm.LoadMem(asm.R9, asm.R9, 0, asm.DWord)},
		))
		coll.Programs["flow"] = cleanProg
		if _, err := ValidatePluginCollection(coll, "flow", roSet()); err != nil {
			t.Fatalf("load from kptr-free cyclic type should be accepted, got: %v", err)
		}
	})
}

// Joining a non-integrity RO map (headend_l2_map) with an unresolved kfunc
// return in the entry body must still raise the fatal unresolved-address
// violation alongside the RO-map violation so ro_enforce=warn cannot load it.
func TestPluginFlow_NonIntegrityROJoinedWithUnresolvedIsFatal(t *testing.T) {
	joinPtr := func(dst asm.Register, mapName string, unresolved bool) asm.Instructions {
		branch := asm.Instructions{
			kfuncCall("some_kfunc"),
			asm.Mov.Reg(dst, asm.R0),
			asm.JEq.Imm(asm.R9, 0, "joined"),
		}
		if !unresolved {
			branch = concat(
				lookupInto(dst, "plugin_counter_map", "out"),
				asm.Instructions{asm.JEq.Imm(asm.R9, 0, "joined")},
			)
		}
		second := lookupInto(dst, mapName, "out")
		return concat(branch, second)
	}

	t.Run("entry_store", func(t *testing.T) {
		prog := plugin(concat(
			joinPtr(asm.R3, "headend_l2_map", true),
			asm.Instructions{asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("joined")},
		))
		err := ValidatePluginProgram(prog, roSet())
		if !errors.Is(err, ErrPluginROWrite) || !errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Fatalf("want fatal ErrPluginIntegrityMapWrite + ErrPluginROWrite, got: %v", err)
		}
		if !strings.Contains(err.Error(), "headend_l2_map") || !strings.Contains(err.Error(), "could not be resolved") {
			t.Errorf("want both headend_l2_map and unresolved diagnostic, got: %v", err)
		}

		// Control: join with plugin-owned map stays warn-downgradable.
		downgradable := plugin(concat(
			joinPtr(asm.R3, "headend_l2_map", false),
			asm.Instructions{asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("joined")},
		))
		err = ValidatePluginProgram(downgradable, roSet())
		if !errors.Is(err, ErrPluginROWrite) || errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Fatalf("join with plugin-owned map must remain warn-downgradable, got: %v", err)
		}
	})

	t.Run("entry_listed_helper_output", func(t *testing.T) {
		prog := plugin(concat(
			joinPtr(asm.R3, "headend_l2_map", true),
			asm.Instructions{
				asm.Mov.Imm(asm.R2, 0).WithSymbol("joined"),
				asm.Mov.Imm(asm.R4, 4),
				asm.FnXdpLoadBytes.Call(),
			},
		))
		err := ValidatePluginProgram(prog, roSet())
		if !errors.Is(err, ErrPluginROWrite) || !errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Fatalf("want fatal ErrPluginIntegrityMapWrite + ErrPluginROWrite, got: %v", err)
		}
		if !strings.Contains(err.Error(), "headend_l2_map") || !strings.Contains(err.Error(), "could not be resolved") {
			t.Errorf("want both headend_l2_map and unresolved diagnostic, got: %v", err)
		}

		// Control: join with plugin-owned map stays warn-downgradable.
		downgradable := plugin(concat(
			joinPtr(asm.R3, "headend_l2_map", false),
			asm.Instructions{
				asm.Mov.Imm(asm.R2, 0).WithSymbol("joined"),
				asm.Mov.Imm(asm.R4, 4),
				asm.FnXdpLoadBytes.Call(),
			},
		))
		err = ValidatePluginProgram(downgradable, roSet())
		if !errors.Is(err, ErrPluginROWrite) || errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Fatalf("join with plugin-owned map must remain warn-downgradable, got: %v", err)
		}
	})

	t.Run("entry_map_mutate_helper", func(t *testing.T) {
		prog := plugin(asm.Instructions{
			kfuncCall("some_kfunc"),
			asm.Mov.Reg(asm.R6, asm.R0),
			asm.JEq.Imm(asm.R9, 0, "joined"),
			asm.LoadMapPtr(asm.R6, 0).WithReference("headend_l2_map"),
			asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("joined"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -16),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnMapUpdateElem.Call(),
		})
		err := ValidatePluginProgram(prog, roSet())
		if !errors.Is(err, ErrPluginROWrite) || !errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Fatalf("want fatal ErrPluginIntegrityMapWrite + ErrPluginROWrite, got: %v", err)
		}
		if !strings.Contains(err.Error(), "headend_l2_map") || !strings.Contains(err.Error(), "could not be resolved") {
			t.Errorf("want both headend_l2_map and unresolved diagnostic, got: %v", err)
		}
	})

	t.Run("subprogram_and_unlisted_preserve_existing_rules", func(t *testing.T) {
		// Inside a subprogram, unresolved addresses remain non-fatal.
		subStore := plugin(
			asm.Instructions{callToSymbol("sub_write")},
			concat(
				asm.Instructions{
					kfuncCall("some_kfunc").WithSymbol("sub_write"),
					asm.Mov.Reg(asm.R6, asm.R0),
					asm.JEq.Imm(asm.R9, 0, "sub_joined"),
				},
				lookupInto(asm.R6, "headend_l2_map", "sub_out"),
				asm.Instructions{
					asm.StoreImm(asm.R6, 0, 1, asm.Word).WithSymbol("sub_joined"),
					asm.Mov.Imm(asm.R0, 0).WithSymbol("sub_out"),
					asm.Return(),
				},
			),
		)
		err := ValidatePluginProgram(subStore, roSet())
		if !errors.Is(err, ErrPluginROWrite) || errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Fatalf("subprogram non-integrity RO + unresolved must stay warn-downgradable, got: %v", err)
		}

		// An unlisted helper in the entry body keeps its existing !listed rule.
		unlisted := plugin(concat(
			joinPtr(asm.R2, "headend_l2_map", true),
			asm.Instructions{
				asm.Mov.Imm(asm.R3, 4).WithSymbol("joined"),
				asm.Mov.Imm(asm.R4, 0),
				asm.FnGetStack.Call(),
			},
		))
		err = ValidatePluginProgram(unlisted, roSet())
		if !errors.Is(err, ErrPluginROWrite) || errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Fatalf("unlisted helper with non-integrity RO + unresolved must stay warn-downgradable, got: %v", err)
		}
	})
}
