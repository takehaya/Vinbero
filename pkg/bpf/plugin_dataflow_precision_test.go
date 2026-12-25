package bpf

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// The tests in this file are plugins that write only memory of their own, in
// ways the analysis can tell apart from a write into a shared map. Each comes
// with its counterpart that does write the shared map.

// lookupKeyAt is lookupInto with the key in the slot at keyOff.
func lookupKeyAt(dst asm.Register, mapName, miss string, keyOff int16) asm.Instructions {
	return asm.Instructions{
		clearSlot(keyOff),
		asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, int32(keyOff)),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, miss),
		asm.Mov.Reg(dst, asm.R0),
	}
}

// inFunction makes body the function name, which the entry body calls.
func inFunction(name string, body asm.Instructions) *ebpf.ProgramSpec {
	body = concat(body, asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol(name + "_out"), asm.Return()})
	body[0] = body[0].WithSymbol(name)
	return plugin(asm.Instructions{callToSymbol(name)}, body)
}

// A store through a pointer that can only be one slot of the frame replaces
// what the slot held, as a store through R10 does.
func TestPluginFlow_StoreThroughDerivedPointerReplacesSlot(t *testing.T) {
	prog := func(first, second string) *ebpf.ProgramSpec {
		return inFunction("bump", concat(
			lookupKeyAt(asm.R6, first, "bump_out", -16),
			asm.Instructions{asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord)},
			lookupKeyAt(asm.R7, second, "bump_out", -16),
			asm.Instructions{
				asm.Mov.Reg(asm.R2, asm.RFP),
				asm.Add.Imm(asm.R2, -8),
				asm.StoreMem(asm.R2, 0, asm.R7, asm.DWord),
				asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
				asm.StoreImm(asm.R3, 0, 1, asm.Word),
			}))
	}
	wantAccepted(t, prog("tailcall_ctx_map", "plugin_counter_map"))
	wantRefused(t, prog("plugin_counter_map", "tailcall_ctx_map"), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// Any store into part of a slot that holds a pointer leaves a number there: the
// kernel scrubs the spilled pointer. So does a store into each half.
func TestPluginFlow_PartialStoreEndsSpilledPointer(t *testing.T) {
	prog := func(halves ...int16) *ebpf.ProgramSpec {
		body := concat(
			lookupKeyAt(asm.R6, "tailcall_ctx_map", "out", -16),
			asm.Instructions{asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord)})
		for _, off := range halves {
			body = append(body, asm.StoreImm(asm.RFP, off, 1, asm.Word))
		}
		return plugin(concat(body,
			lookupKeyAt(asm.R7, "plugin_counter_map", "out", -16),
			asm.Instructions{
				asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
				asm.JGE.Imm(asm.R3, 8, "out"),
				asm.Add.Reg(asm.R7, asm.R3),
				asm.StoreImm(asm.R7, 0, 1, asm.Byte),
			}))
	}
	wantAccepted(t, prog(-8, -4))
	wantAccepted(t, prog(-4))
	wantRefused(t, prog(), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A pointer minus a pointer is a number, which indexes the plugin's own value.
func TestPluginFlow_PointerDifferenceIsNumber(t *testing.T) {
	prog := func(sub asm.Instruction) *ebpf.ProgramSpec {
		return plugin(concat(
			lookupKeyAt(asm.R6, "tailcall_ctx_map", "out", -8),
			asm.Instructions{
				asm.LoadMem(asm.R1, asm.R6, 0, asm.Byte),
				asm.Mov.Reg(asm.R8, asm.R6),
				asm.Add.Imm(asm.R8, 4),
			},
			lookupKeyAt(asm.R7, "plugin_counter_map", "out", -8),
			asm.Instructions{
				sub,
				asm.JGE.Imm(asm.R8, 8, "out"),
				asm.Add.Reg(asm.R7, asm.R8),
				asm.StoreImm(asm.R7, 0, 1, asm.Byte),
			}))
	}
	wantAccepted(t, prog(asm.Sub.Reg(asm.R8, asm.R6)))
	// Minus a number, it still points into the tail-call context.
	wantRefused(t, prog(asm.Sub.Imm(asm.R8, 4)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A pointer minus a number that is not known still points into its map: only
// a pointer minus a pointer is a number, and no store goes through a number.
// The number here is read from the context, and once more cut to 0..7.
func TestPluginFlow_PointerMinusUnknownNumber(t *testing.T) {
	prog := func(mapName string, number ...asm.Instruction) *ebpf.ProgramSpec {
		return plugin(concat(
			append(asm.Instructions{asm.LoadMem(asm.R8, asm.R1, 4, asm.Word)}, number...),
			lookupKeyAt(asm.R7, mapName, "out", -8),
			asm.Instructions{
				asm.Add.Imm(asm.R7, 8),
				asm.Sub.Reg(asm.R7, asm.R8),
				asm.StoreImm(asm.R7, 0, 1, asm.Byte),
			}))
	}
	wantAccepted(t, prog("plugin_counter_map"))
	wantAccepted(t, prog("plugin_counter_map", asm.And.Imm(asm.R8, 7)))
	wantRefused(t, prog("tailcall_ctx_map", asm.And.Imm(asm.R8, 7)), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A helper that writes the stack writes as many bytes as its length argument
// says, and leaves a pointer spilled above them as it was. With a length that
// reaches the pointer, or one that is not known, the store through what is
// read back is not resolved.
func TestPluginFlow_HelperOutputEndsAtItsLength(t *testing.T) {
	prog := func(length ...asm.Instruction) *ebpf.ProgramSpec {
		return plugin(concat(
			asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1)},
			lookupKeyAt(asm.R6, "plugin_counter_map", "out", -8),
			asm.Instructions{
				asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
				asm.Mov.Reg(asm.R1, asm.R9),
				asm.Mov.Imm(asm.R2, 0),
				asm.Mov.Reg(asm.R3, asm.RFP),
				asm.Add.Imm(asm.R3, -16),
			},
			length,
			asm.Instructions{
				asm.FnXdpLoadBytes.Call(),
				asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
				asm.StoreImm(asm.R3, 0, 1, asm.Word),
			}))
	}
	wantAccepted(t, prog(asm.Mov.Imm(asm.R4, 4)))
	wantAccepted(t, prog(asm.Mov.Imm(asm.R4, 8)))
	wantRefused(t, prog(asm.Mov.Imm(asm.R4, 9)), nil, "could not be resolved")
	wantRefused(t, prog(asm.LoadMem(asm.R4, asm.R9, 4, asm.Word), asm.And.Imm(asm.R4, 7), asm.Add.Imm(asm.R4, 1)),
		nil, "could not be resolved")
}

// A number stored where the analysis does not know, such as an element of a
// local array at a variable index, adds a number to what every load of the
// stack may get, which leaves a spilled pointer resolved. A pointer stored
// there may be what any load gets.
func TestPluginFlow_NumberStoredAtUnknownPlace(t *testing.T) {
	prog := func(store asm.Instructions) *ebpf.ProgramSpec {
		return plugin(concat(
			asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1)},
			lookupKeyAt(asm.R6, "plugin_counter_map", "out", -8),
			asm.Instructions{
				asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
				asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
				asm.StoreImm(asm.R3, 0, 1, asm.Word),
				asm.LoadMem(asm.R8, asm.R9, 4, asm.Word),
				asm.And.Imm(asm.R8, 1),
				asm.LSh.Imm(asm.R8, 3),
				asm.Mov.Reg(asm.R7, asm.RFP),
				asm.Add.Imm(asm.R7, -32),
				asm.Add.Reg(asm.R7, asm.R8),
			},
			store))
	}
	wantAccepted(t, prog(asm.Instructions{asm.StoreImm(asm.R7, 0, 5, asm.Word)}))
	wantAccepted(t, prog(asm.Instructions{asm.StoreMem(asm.R7, 0, asm.R8, asm.DWord)}))
	wantRefused(t, prog(concat(
		lookupKeyAt(asm.R5, "tailcall_ctx_map", "out", -16),
		asm.Instructions{asm.StoreMem(asm.R7, 0, asm.R5, asm.DWord)})),
		ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A helper whose output is of one size, such as the u32 of bpf_check_mtu,
// writes that many bytes and leaves a pointer spilled beside them. The pointer
// is spilled last, so that only the helper can overwrite it.
func TestPluginFlow_FixedSizeHelperOutput(t *testing.T) {
	prog := func(mtuLen int16) *ebpf.ProgramSpec {
		return plugin(concat(
			asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1)},
			lookupKeyAt(asm.R6, "plugin_counter_map", "out", -16),
			asm.Instructions{
				asm.StoreImm(asm.RFP, -12, 0, asm.Word),
				asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
				asm.Mov.Reg(asm.R1, asm.R9),
				asm.Mov.Imm(asm.R2, 0),
				asm.Mov.Reg(asm.R3, asm.RFP),
				asm.Add.Imm(asm.R3, int32(mtuLen)),
				asm.Mov.Imm(asm.R4, 0),
				asm.Mov.Imm(asm.R5, 0),
				asm.FnCheckMtu.Call(),
				asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
				asm.StoreImm(asm.R3, 0, 1, asm.Word),
			}))
	}
	wantAccepted(t, prog(-12))
	wantRefused(t, prog(-8), nil, "could not be resolved")
}

// Where a lookup's result compares equal to 0, a copy of it in a slot is 0 as
// well, and adds nothing to a pointer.
func TestPluginFlow_NullCheckAppliesToSpilledCopy(t *testing.T) {
	prog := func(miss asm.JumpOp) *ebpf.ProgramSpec {
		return plugin(concat(
			asm.Instructions{
				clearSlot(-16),
				asm.LoadMapPtr(asm.R1, 0).WithReference("sid_aux_map"),
				asm.Mov.Reg(asm.R2, asm.RFP),
				asm.Add.Imm(asm.R2, -16),
				asm.FnMapLookupElem.Call(),
				asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
				miss.Imm(asm.R0, 0, "out"),
			},
			lookupKeyAt(asm.R7, "plugin_counter_map", "out", -16),
			asm.Instructions{
				asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
				asm.Add.Reg(asm.R7, asm.R3),
				asm.StoreImm(asm.R7, 0, 1, asm.Byte),
			}))
	}
	wantAccepted(t, prog(asm.JNE))
	wantRefused(t, prog(asm.JEq), ErrPluginROWrite, "sid_aux_map")
}

// The comparison with 0 tells the same with 0 in the destination register.
func TestPluginFlow_NullCheckEitherWayRound(t *testing.T) {
	prog := func(miss asm.JumpOp) *ebpf.ProgramSpec {
		return plugin(concat(
			asm.Instructions{
				clearSlot(-16),
				asm.LoadMapPtr(asm.R1, 0).WithReference("sid_aux_map"),
				asm.Mov.Reg(asm.R2, asm.RFP),
				asm.Add.Imm(asm.R2, -16),
				asm.FnMapLookupElem.Call(),
				asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
				asm.Mov.Imm(asm.R8, 0),
				miss.Reg(asm.R8, asm.R0, "out"),
			},
			lookupKeyAt(asm.R7, "plugin_counter_map", "out", -16),
			asm.Instructions{
				asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
				asm.Add.Reg(asm.R7, asm.R3),
				asm.StoreImm(asm.R7, 0, 1, asm.Byte),
			}))
	}
	wantAccepted(t, prog(asm.JNE))
	wantRefused(t, prog(asm.JEq), ErrPluginROWrite, "sid_aux_map")
}

// An integer __kconfig variable is a number, also stored where the analysis
// does not know.
func TestPluginFlow_KconfigIsNumber(t *testing.T) {
	wantAccepted(t, storedAtUnknownPlace(asm.Instructions{
		asm.LoadMapValue(asm.R9, 0, 0),
		asm.LoadMem(asm.R9, asm.R9, 0, asm.DWord),
	}))
}

// A kfunc whose prototype returns an integer returns a number. One that returns
// a pointer returns something the analysis does not know.
func TestPluginFlow_KfuncReturnType(t *testing.T) {
	u64 := &btf.Int{Name: "u64", Size: 8}
	types := buildBTFSpec(t, []btf.Type{ksyms(
		&btf.Func{Name: "count_it", Type: &btf.FuncProto{Return: u64}, Linkage: btf.ExternFunc},
		&btf.Func{Name: "find_it", Type: &btf.FuncProto{Return: &btf.Pointer{Target: u64}}, Linkage: btf.ExternFunc},
	)})
	for _, tc := range []struct {
		kfunc string
		ok    bool
	}{{"count_it", true}, {"find_it", false}} {
		prog := plugin(concat(
			asm.Instructions{kfuncCall(tc.kfunc), asm.Mov.Reg(asm.R6, asm.R0), asm.JGE.Imm(asm.R6, 8, "out")},
			lookupKeyAt(asm.R7, "plugin_counter_map", "out", -8),
			asm.Instructions{
				asm.Add.Reg(asm.R7, asm.R6),
				asm.StoreImm(asm.R7, 0, 1, asm.Byte),
			}))
		spec := &ebpf.CollectionSpec{
			Maps:     map[string]*ebpf.MapSpec{"plugin_counter_map": {Name: "plugin_counter_map"}},
			Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
			Types:    types,
		}
		if _, err := ValidatePluginCollection(spec, "flow", roSet()); (err == nil) != tc.ok {
			t.Errorf("%s: accepted = %v, want %v (%v)", tc.kfunc, err == nil, tc.ok, err)
		}
	}
}

// The memory bpf_ringbuf_reserve returns is in the ring buffer it is given.
func TestPluginFlow_RingbufReservation(t *testing.T) {
	prog := func(ring string) *ebpf.ProgramSpec {
		return plugin(asm.Instructions{
			asm.LoadMapPtr(asm.R1, 0).WithReference(ring),
			asm.Mov.Imm(asm.R2, 8),
			asm.Mov.Imm(asm.R3, 0),
			asm.FnRingbufReserve.Call(),
			asm.JEq.Imm(asm.R0, 0, "out"),
			asm.StoreImm(asm.R0, 0, 1, asm.Word),
			asm.Mov.Reg(asm.R1, asm.R0),
			asm.Mov.Imm(asm.R2, 0),
			asm.FnRingbufSubmit.Call(),
		})
	}
	wantAccepted(t, prog("plugin_ringbuf"))
	// The reservation itself is refused for the map in R1; the store must be
	// refused for the memory it returned as well.
	wantRefused(t, prog("tailcall_ctx_map"), ErrPluginIntegrityMapWrite, `store into read-only map "tailcall_ctx_map"`)
}

// readValue is a callback of bpf_for_each_map_elem that only reads the value.
func readValue(name string) asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(asm.R0, asm.R3, 0, asm.Byte).WithSymbol(name),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
}

// bumpValue is a callback of bpf_for_each_map_elem that writes the value.
var bumpValue = asm.Instructions{
	asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol("bump"),
	asm.Mov.Imm(asm.R0, 0),
	asm.Return(),
}

// Of two callbacks that one call may get, neither is another one that the
// program hands to another call.
func TestPluginFlow_CallbacksStayApart(t *testing.T) {
	choose := asm.Instructions{
		asm.LoadMem(asm.R9, asm.R1, 0, asm.Word),
		loadFuncPtr(asm.R2, "read_a"),
		asm.JEq.Imm(asm.R9, 0, "chosen"),
		loadFuncPtr(asm.R2, "read_b"),
		asm.LoadMapPtr(asm.R1, 0).WithReference("sid_aux_map").WithSymbol("chosen"),
		asm.Mov.Imm(asm.R3, 0),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnForEachMapElem.Call(),
	}
	prog := func(second string) *ebpf.ProgramSpec {
		return plugin(concat(choose, forEach(second, "bump")), readValue("read_a"), readValue("read_b"), bumpValue)
	}
	wantAccepted(t, prog("plugin_counter_map"))
	wantRefused(t, prog("sid_aux_map"), ErrPluginROWrite, "sid_aux_map")
	// Both of the two are the first call's: either writing its value is
	// refused.
	writeValue := func(name string) asm.Instructions {
		return asm.Instructions{asm.StoreImm(asm.R3, 0, 1, asm.Word).WithSymbol(name), asm.Mov.Imm(asm.R0, 0), asm.Return()}
	}
	wantRefused(t, plugin(concat(choose, forEach("plugin_counter_map", "bump")), writeValue("read_a"), readValue("read_b"), bumpValue),
		ErrPluginROWrite, "sid_aux_map")
	wantRefused(t, plugin(concat(choose, forEach("plugin_counter_map", "bump")), readValue("read_a"), writeValue("read_b"), bumpValue),
		ErrPluginROWrite, "sid_aux_map")
}

// A function that returns the address of a callback is followed to its return
// before the call is: the callback is that one, not any.
func TestPluginFlow_ReturnedCallback(t *testing.T) {
	entry := asm.Instructions{
		callToSymbol("pick"),
		asm.Mov.Reg(asm.R2, asm.R0),
		asm.LoadMapPtr(asm.R1, 0).WithReference("sid_aux_map"),
		asm.Mov.Imm(asm.R3, 0),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnForEachMapElem.Call(),
	}
	pick := func(callback string) asm.Instructions {
		return asm.Instructions{loadFuncPtr(asm.R0, callback).WithSymbol("pick"), asm.Return()}
	}
	wantAccepted(t, plugin(concat(entry, forEach("plugin_counter_map", "bump")), pick("read"), readValue("read"), bumpValue))
	wantRefused(t, plugin(concat(entry, forEach("plugin_counter_map", "bump")), pick("bump"), readValue("read"), bumpValue),
		ErrPluginROWrite, "sid_aux_map")
}

// A constant argument goes on being one through what clang does to it: here
// the zero-extension of a 32-bit int that clang 18 writes as two shifts, which
// takes 1 through 1 << 32. The function writes the read-only map only for the
// argument that it does not skip.
func TestPluginFlow_ConstantThroughShifts(t *testing.T) {
	prog := func(arg int32, skip asm.JumpOp) *ebpf.ProgramSpec {
		return plugin(asm.Instructions{asm.Mov.Imm(asm.R2, arg), callToSymbol("pick")},
			concat(
				asm.Instructions{
					asm.Mov.Reg(asm.R6, asm.R2).WithSymbol("pick"),
					asm.LSh.Imm(asm.R6, 32),
					asm.RSh.Imm(asm.R6, 32),
				},
				lookupInto(asm.R7, "tailcall_ctx_map", "pick_out"),
				asm.Instructions{
					skip.Imm(asm.R6, 0, "pick_out"),
					asm.StoreImm(asm.R7, 0, 1, asm.Word),
					asm.Mov.Imm(asm.R0, 0).WithSymbol("pick_out"),
					asm.Return(),
				}))
	}
	wantAccepted(t, prog(0, asm.JEq))
	wantAccepted(t, prog(1, asm.JNE))
	wantRefused(t, prog(1, asm.JEq), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
	wantRefused(t, prog(0, asm.JNE), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A sign-extending mov makes 0xff the 32-bit -1, so the branch below may go
// either way for all the analysis knows of such a mov: both sides are checked.
// cilium/ebpf decodes it as asm.MovSX8.
func TestPluginFlow_SignExtensionIsNoZeroExtension(t *testing.T) {
	movsx := asm.MovSX8.Reg32(asm.R6, asm.R2)
	wantRefused(t, plugin(concat(
		lookupInto(asm.R7, "tailcall_ctx_map", "out"),
		asm.Instructions{
			asm.Mov.Imm(asm.R2, 0xff),
			movsx,
			asm.JEq.Imm(asm.R6, 0xff, "out"),
			asm.StoreImm(asm.R7, 0, 1, asm.Word),
		})), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// The same program gets the same verdict every time. Here two functions are
// only known by their addresses, and one calls the other with the map it
// tail-calls into: which one the analysis enters first must not matter.
func TestPluginFlow_SameVerdictEveryTime(t *testing.T) {
	entry := asm.Instructions{
		loadFuncPtr(asm.R6, "handoff"),
		asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
		loadFuncPtr(asm.R6, "dispatch"),
		asm.StoreMem(asm.RFP, -16, asm.R6, asm.DWord),
	}
	handoff := asm.Instructions{
		asm.LoadMapPtr(asm.R2, 0).WithReference(MapNameHeadendV4Progs).WithSymbol("handoff"),
		callToSymbol("dispatch"),
		asm.Return(),
	}
	dispatch := asm.Instructions{
		asm.Mov.Imm(asm.R3, 1).WithSymbol("dispatch"),
		asm.FnTailCall.Call(),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
	prog := plugin(entry, handoff, dispatch)
	spec := &ebpf.CollectionSpec{
		Maps:     map[string]*ebpf.MapSpec{MapNameHeadendV4Progs: {Name: MapNameHeadendV4Progs}},
		Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
	}
	_, first := ValidatePluginCollection(spec, "flow", roSet())
	for range 200 {
		if _, err := ValidatePluginCollection(spec, "flow", roSet()); fmt.Sprint(err) != fmt.Sprint(first) {
			t.Fatalf("one run says %v, another %v", first, err)
		}
	}
	// What calls them is not known, so neither is the map.
	if first == nil || !strings.Contains(first.Error(), "unauthorized map(s) [(dynamic)]") {
		t.Errorf("want the tail call into an unknown map refused, got %v", first)
	}
}

// The same object parsed again gets the same verdict. detached.o is the shape
// above as clang lays it out; it skips when the fixture has not been built.
func TestPluginFlow_SameVerdictForOneELF(t *testing.T) {
	const object = "../../sdk/examples/plugin-counter-evil/detached.o"
	data, err := os.ReadFile(object)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the fixture: make -C sdk/examples/plugin-counter-evil")
	}
	if err != nil {
		t.Fatal(err)
	}
	verdict := func() string {
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		_, err = ValidatePluginCollection(spec, "detached_evil", SharedReadOnlyMapNamesSet())
		return fmt.Sprint(err)
	}
	first := verdict()
	for range 100 {
		if again := verdict(); again != first {
			t.Fatalf("one parse says %s, another %s", first, again)
		}
	}
	if !strings.Contains(first, "unauthorized map(s) [(dynamic)]") {
		t.Errorf("want the tail call into an unknown map refused, got %s", first)
	}
}

// A pointer that may be a read-only map's or the plugin's own is refused, and
// the error says why and what to write instead.
func TestPluginFlow_MixedPointerIsExplained(t *testing.T) {
	err := ValidatePluginProgram(conditionalPointer("plugin_counter_map", "tailcall_ctx_map"), roSet())
	if err == nil || !strings.Contains(err.Error(), "elsewhere on another") {
		t.Errorf("want the error to explain a pointer of two maps, got: %v", err)
	}
	err = ValidatePluginProgram(plugin(concat(lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		asm.Instructions{asm.StoreImm(asm.R6, 0, 1, asm.Word)})), roSet())
	if err == nil || strings.Contains(err.Error(), "elsewhere on another") {
		t.Errorf("want a plain error for a pointer of one map, got: %v", err)
	}
}

// A 64-bit literal is a number. One with a symbol is not: the loader puts the
// symbol's address in its place.
func TestPluginFlow_LiteralIsNumber(t *testing.T) {
	prog := func(load asm.Instruction) *ebpf.ProgramSpec {
		return plugin(concat(
			asm.Instructions{
				load,
				asm.RSh.Imm(asm.R6, 32),
				asm.JEq.Imm(asm.R6, 1, "out"),
			},
			lookupInto(asm.R7, "tailcall_ctx_map", "out"),
			asm.Instructions{asm.StoreImm(asm.R7, 0, 1, asm.Word)},
		))
	}
	wantAccepted(t, prog(asm.LoadImm(asm.R6, 1<<32, asm.DWord)))
	wantRefused(t, prog(asm.LoadImm(asm.R6, 1<<32, asm.DWord).WithReference("bpf_prog_active")),
		ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// validateWithMaps validates prog in an ELF that declares the maps of the given
// types besides the shared ones.
func validateWithMaps(prog *ebpf.ProgramSpec, kinds map[string]ebpf.MapType) error {
	spec := &ebpf.CollectionSpec{
		Maps:     map[string]*ebpf.MapSpec{"tailcall_ctx_map": {Name: "tailcall_ctx_map"}},
		Programs: map[string]*ebpf.ProgramSpec{prog.Name: prog},
	}
	for name, kind := range kinds {
		spec.Maps[name] = &ebpf.MapSpec{Name: name, Type: kind}
	}
	_, err := ValidatePluginCollection(spec, prog.Name, roSet())
	return err
}

// A peek on one of two Bloom filters, chosen by a branch or by the caller of a
// shared function, asks for a value of the tail-call context. A peek on a queue
// writes its value argument instead.
func TestPluginFlow_PeekOnEitherBloomFilter(t *testing.T) {
	branch := plugin(concat(
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		asm.Instructions{
			asm.LoadMem(asm.R3, asm.R6, 0, asm.Byte),
			asm.JEq.Imm(asm.R3, 0, "second"),
			asm.LoadMapPtr(asm.R1, 0).WithReference("seen_a"),
			asm.Ja.Label("peek"),
			asm.LoadMapPtr(asm.R1, 0).WithReference("seen_b").WithSymbol("second"),
			asm.Mov.Reg(asm.R2, asm.R6).WithSymbol("peek"),
			asm.Add.Imm(asm.R2, 4),
			asm.FnMapPeekElem.Call(),
		}))
	shared := plugin(concat(
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		asm.Instructions{
			asm.LoadMapPtr(asm.R1, 0).WithReference("seen_a"),
			asm.Mov.Reg(asm.R2, asm.R6),
			callToSymbol("has"),
			asm.LoadMapPtr(asm.R1, 0).WithReference("seen_b"),
			asm.Mov.Reg(asm.R2, asm.R6),
			callToSymbol("has"),
		}), asm.Instructions{
		asm.Add.Imm(asm.R2, 4).WithSymbol("has"),
		asm.FnMapPeekElem.Call(),
		asm.Return(),
	})
	for name, prog := range map[string]*ebpf.ProgramSpec{"branch": branch, "shared function": shared} {
		bloom := map[string]ebpf.MapType{"seen_a": ebpf.BloomFilter, "seen_b": ebpf.BloomFilter}
		if err := validateWithMaps(prog, bloom); err != nil {
			t.Errorf("%s, two Bloom filters: %v", name, err)
		}
		queue := map[string]ebpf.MapType{"seen_a": ebpf.BloomFilter, "seen_b": ebpf.Queue}
		if err := validateWithMaps(prog, queue); !errors.Is(err, ErrPluginIntegrityMapWrite) {
			t.Errorf("%s, a Bloom filter and a queue: want the peek into tailcall_ctx_map refused, got %v", name, err)
		}
	}
}

// One peek reached with a Bloom filter and a value of the tail-call context on
// one path, and with a queue and a buffer of the stack on another, is refused:
// the analysis keeps each register on its own and does not pair them. The error
// says to peek on each path. With a Bloom filter on both, the peek only asks.
func TestPluginFlow_PeekPairsAreNotTracked(t *testing.T) {
	prog := plugin(concat(
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		asm.Instructions{
			asm.LoadMem(asm.R3, asm.R6, 0, asm.Byte),
			asm.JEq.Imm(asm.R3, 0, "second"),
			asm.LoadMapPtr(asm.R1, 0).WithReference("seen"),
			asm.Mov.Reg(asm.R2, asm.R6),
			asm.Ja.Label("peek"),
			asm.LoadMapPtr(asm.R1, 0).WithReference("other").WithSymbol("second"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.FnMapPeekElem.Call().WithSymbol("peek"),
		}))
	err := validateWithMaps(prog, map[string]ebpf.MapType{"seen": ebpf.BloomFilter, "other": ebpf.Queue})
	if !errors.Is(err, ErrPluginIntegrityMapWrite) || !strings.Contains(err.Error(), "call bpf_map_peek_elem on each path") {
		t.Errorf("a Bloom filter or a queue: want the peek refused with the advice, got %v", err)
	}
	if err := validateWithMaps(prog, map[string]ebpf.MapType{"seen": ebpf.BloomFilter, "other": ebpf.BloomFilter}); err != nil {
		t.Errorf("two Bloom filters: %v", err)
	}
	err = validateWithMaps(prog, map[string]ebpf.MapType{"seen": ebpf.Queue, "other": ebpf.Queue})
	if !errors.Is(err, ErrPluginIntegrityMapWrite) || strings.Contains(err.Error(), "on each path") {
		t.Errorf("two queues: want the peek refused without the advice on Bloom filters, got %v", err)
	}
}

// A pointer that is either 0 or a lookup's result in the plugin's own map is
// that map's where it is not 0.
func TestPluginFlow_ZeroOrLookupIsLookupAfterNullCheck(t *testing.T) {
	prog := func(own string) *ebpf.ProgramSpec {
		return plugin(concat(
			lookupInto(asm.R6, "tailcall_ctx_map", "out"),
			asm.Instructions{
				asm.LoadMem(asm.R3, asm.R6, 0, asm.Byte),
				asm.Mov.Imm(asm.R7, 0),
				asm.JEq.Imm(asm.R3, 0, "join"),
				clearSlot(-16),
				asm.LoadMapPtr(asm.R1, 0).WithReference(own),
				asm.Mov.Reg(asm.R2, asm.RFP),
				asm.Add.Imm(asm.R2, -16),
				asm.FnMapLookupElem.Call(),
				asm.Mov.Reg(asm.R7, asm.R0),
				asm.JEq.Imm(asm.R7, 0, "out").WithSymbol("join"),
				asm.StoreImm(asm.R7, 0, 1, asm.Word),
			}))
	}
	wantAccepted(t, prog("plugin_counter_map"))
	wantRefused(t, prog("sid_aux_map"), ErrPluginROWrite, "sid_aux_map")
}

// A peek on a Bloom filter reads its value argument, so a number spilled next
// to that argument on the stack stays known. A peek on a queue writes it, and
// the stack above it may change.
func TestPluginFlow_BloomPeekKeepsTheStack(t *testing.T) {
	prog := plugin(concat(
		lookupInto(asm.R6, "tailcall_ctx_map", "out"),
		asm.Instructions{
			asm.Mov.Imm(asm.R3, 1),
			asm.StoreMem(asm.RFP, -8, asm.R3, asm.DWord),
			clearSlot(-16),
			asm.LoadMapPtr(asm.R1, 0).WithReference("seen"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.FnMapPeekElem.Call(),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
			asm.JEq.Imm(asm.R3, 1, "out"),
			asm.StoreImm(asm.R6, 0, 1, asm.Word),
		}))
	if err := validateWithMaps(prog, map[string]ebpf.MapType{"seen": ebpf.BloomFilter}); err != nil {
		t.Errorf("Bloom filter: %v", err)
	}
	if err := validateWithMaps(prog, map[string]ebpf.MapType{"seen": ebpf.Queue}); !errors.Is(err, ErrPluginIntegrityMapWrite) {
		t.Errorf("queue: want the store into tailcall_ctx_map refused, got %v", err)
	}
}

// A peek or pop on a queue writes as many bytes as the queue's values have,
// and leaves a pointer spilled above them; with values that reach the pointer
// the store through it is not resolved.
func TestPluginFlow_QueueOutputHasValueSize(t *testing.T) {
	prog := plugin(concat(
		lookupKeyAt(asm.R6, "plugin_counter_map", "out", -16),
		asm.Instructions{
			clearSlot(-16),
			asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
			asm.LoadMapPtr(asm.R1, 0).WithReference("jobs"),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.FnMapPopElem.Call(),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
		}))
	for _, tc := range []struct {
		size uint32
		ok   bool
	}{{4, true}, {8, true}, {12, false}, {0, false}} {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"plugin_counter_map": {Name: "plugin_counter_map"},
				"jobs":               {Name: "jobs", Type: ebpf.Queue, ValueSize: tc.size},
			},
			Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
		}
		_, err := ValidatePluginCollection(spec, "flow", roSet())
		if (err == nil) != tc.ok {
			t.Errorf("values of %d bytes: accepted = %v, want %v (%v)", tc.size, err == nil, tc.ok, err)
		}
	}
}

// A pointer that a __noinline function stores through an out-parameter into
// a slot the caller never wrote is that pointer after a NULL check: what the
// slot held before is a number to the kernel.
func TestPluginFlow_OutParameterIntoUnwrittenSlot(t *testing.T) {
	prog := func(mapName string) *ebpf.ProgramSpec {
		return plugin(asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -8),
			callToSymbol("fill"),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
			asm.JEq.Imm(asm.R3, 0, "out"),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
		}, asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("fill"),
			clearSlot(-8),
			asm.LoadMapPtr(asm.R1, 0).WithReference(mapName),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8),
			asm.FnMapLookupElem.Call(),
			asm.StoreMem(asm.R6, 0, asm.R0, asm.DWord),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		})
	}
	wantAccepted(t, prog("plugin_counter_map"))
	wantRefused(t, prog("tailcall_ctx_map"), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
}

// A kfunc whose prototype returns an integer gives a number, also one stored
// to the stack where the analysis does not know, which leaves a pointer
// spilled elsewhere resolved.
func TestPluginFlow_KfuncNumberStoredAtUnknownPlace(t *testing.T) {
	u64 := &btf.Int{Name: "u64", Size: 8}
	prog := plugin(concat(
		asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1)},
		lookupKeyAt(asm.R6, "plugin_counter_map", "out", -8),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
			kfuncCall("count_it"),
			asm.LoadMem(asm.R8, asm.R9, 4, asm.Word),
			asm.And.Imm(asm.R8, 1),
			asm.LSh.Imm(asm.R8, 3),
			asm.Mov.Reg(asm.R7, asm.RFP),
			asm.Add.Imm(asm.R7, -32),
			asm.Add.Reg(asm.R7, asm.R8),
			asm.StoreMem(asm.R7, 0, asm.R0, asm.DWord),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
		}))
	spec := &ebpf.CollectionSpec{
		Maps:     map[string]*ebpf.MapSpec{"plugin_counter_map": {Name: "plugin_counter_map"}},
		Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
		Types: buildBTFSpec(t, []btf.Type{
			ksyms(&btf.Func{Name: "count_it", Type: &btf.FuncProto{Return: u64}, Linkage: btf.ExternFunc}),
		}),
	}
	if _, err := ValidatePluginCollection(spec, "flow", roSet()); err != nil {
		t.Errorf("rejected: %v", err)
	}
}

// storedAtUnknownPlace spills a pointer into the plugin's own map, stores the
// R9 that value leaves at one of two stack places chosen by the packet, and
// writes through the pointer it reloads. The context is in R6 and the pointer
// in R7 while value runs.
func storedAtUnknownPlace(value asm.Instructions) *ebpf.ProgramSpec {
	return plugin(concat(
		asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1)},
		lookupKeyAt(asm.R7, "plugin_counter_map", "out", -16),
		asm.Instructions{asm.StoreMem(asm.RFP, -8, asm.R7, asm.DWord)},
		value,
		asm.Instructions{
			asm.LoadMem(asm.R8, asm.R6, 4, asm.Word),
			asm.And.Imm(asm.R8, 8),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Reg(asm.R2, asm.R8),
			asm.StoreMem(asm.R2, -40, asm.R9, asm.DWord),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
		}))
}

// A 64-bit number stored at a stack place the analysis does not know leaves a
// pointer spilled elsewhere resolved: an integer __kconfig variable, what a
// helper returns that returns an integer, and 8 bytes of a map value without a
// kptr. 8 bytes of the context, or of a value with a kptr, may be a pointer.
func TestPluginFlow_NumberSourcesAtUnknownPlace(t *testing.T) {
	i64 := &btf.Int{Name: "long", Size: 8, Encoding: btf.Signed}
	v := &btf.Var{Name: "CONFIG_X86_L1_CACHE_SHIFT", Type: i64, Linkage: btf.GlobalVar}
	ds := &btf.Datasec{Name: ".kconfig", Size: 8, Vars: []btf.VarSecinfo{{Type: v, Offset: 0, Size: 8}}}
	task := &btf.Struct{Name: "task_struct"}
	withKptr := &btf.Struct{Name: "obj", Size: 8, Members: []btf.Member{
		{Name: "task", Type: &btf.Pointer{Target: &btf.TypeTag{Value: "kptr", Type: task}}},
	}}
	for _, tc := range []struct {
		name  string
		value asm.Instructions // puts the value in R9
		ok    bool
	}{
		{"kconfig", asm.Instructions{asm.LoadMapValue(asm.R9, 0, 0), asm.LoadMem(asm.R9, asm.R9, 0, asm.DWord)}, true},
		{"ktime", asm.Instructions{asm.FnKtimeGetNs.Call(), asm.Mov.Reg(asm.R9, asm.R0)}, true},
		{"counter", asm.Instructions{asm.LoadMem(asm.R9, asm.R7, 0, asm.DWord)}, true},
		{"atomic", asm.Instructions{
			asm.Mov.Imm(asm.R9, 0),
			asm.StoreMem(asm.RFP, -24, asm.R9, asm.DWord),
			asm.Mov.Imm(asm.R9, 1),
			asm.AddAtomic.Mem(asm.RFP, asm.R9, asm.DWord, -24),
			asm.LoadMem(asm.R9, asm.RFP, -24, asm.DWord),
		}, true},
		{"context", asm.Instructions{asm.LoadMem(asm.R9, asm.R6, 0, asm.DWord)}, false},
		{"kptr", concat(lookupKeyAt(asm.R9, "objs", "out", -24), asm.Instructions{asm.LoadMem(asm.R9, asm.R9, 0, asm.DWord)}), false},
		{"task", asm.Instructions{asm.FnGetCurrentTaskBtf.Call(), asm.Mov.Reg(asm.R9, asm.R0)}, false},
	} {
		prog := storedAtUnknownPlace(tc.value)
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"plugin_counter_map": {Name: "plugin_counter_map"},
				"objs":               {Name: "objs", Type: ebpf.Array, Value: withKptr},
			},
			Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
			Types:    buildBTFSpec(t, []btf.Type{i64, v, ds}),
		}
		_, err := ValidatePluginCollection(spec, "flow", roSet())
		if (err == nil) != tc.ok {
			t.Errorf("%s: accepted = %v, want %v (%v)", tc.name, err == nil, tc.ok, err)
		}
	}
}

// A helper that takes no function does not run one that an argument register
// happens to hold, so the callback that bpf_loop runs later sees the slot of
// its caller as it is at that call.
func TestPluginFlow_FunctionInUnusedArgument(t *testing.T) {
	prog := func(spare asm.Register, call asm.Instruction) *ebpf.ProgramSpec {
		return plugin(concat(
			lookupKeyAt(asm.R6, "tailcall_ctx_map", "out", -16),
			asm.Instructions{asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord)},
			lookupKeyAt(asm.R6, "plugin_counter_map", "out", -16),
			asm.Instructions{
				asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
				loadFuncPtr(spare, "cb"),
				asm.Mov.Reg(asm.R8, spare),
				call,
				asm.Mov.Imm(asm.R1, 1),
				asm.Mov.Reg(asm.R2, asm.R8),
				asm.Mov.Reg(asm.R3, asm.RFP),
				asm.Add.Imm(asm.R3, -8),
				asm.Mov.Imm(asm.R4, 0),
				asm.FnLoop.Call(),
			}), asm.Instructions{
			asm.LoadMem(asm.R3, asm.R2, 0, asm.DWord).WithSymbol("cb"),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		})
	}
	// count_it is a kfunc that takes no argument.
	for _, call := range []asm.Instruction{asm.FnKtimeGetNs.Call(), kfuncCall("count_it")} {
		for _, spare := range []asm.Register{asm.R8, asm.R5} {
			spec := flowKfuncs(t)
			spec.Maps = map[string]*ebpf.MapSpec{
				"plugin_counter_map": {Name: "plugin_counter_map"},
				"tailcall_ctx_map":   {Name: "tailcall_ctx_map"},
			}
			spec.Programs = map[string]*ebpf.ProgramSpec{"flow": prog(spare, call)}
			if _, err := ValidatePluginCollection(spec, "flow", roSet()); err != nil {
				t.Errorf("%v with the function in %v: %v", call, spare, err)
			}
		}
	}
}

// The index a bpf_loop callback gets is a number, also stored at a stack place
// the analysis does not know.
func TestPluginFlow_LoopIndexAtUnknownPlace(t *testing.T) {
	wantAccepted(t, plugin(concat(
		lookupKeyAt(asm.R7, "plugin_counter_map", "out", -16),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -8, asm.R7, asm.DWord),
			asm.Mov.Imm(asm.R1, 2),
			loadFuncPtr(asm.R2, "cb"),
			asm.Mov.Imm(asm.R3, 0),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnLoop.Call(),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
		}), asm.Instructions{
		asm.Mov.Reg(asm.R8, asm.R1).WithSymbol("cb"),
		asm.And.Imm(asm.R8, 8),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Reg(asm.R2, asm.R8),
		asm.StoreMem(asm.R2, -24, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}))
}

// A pointer that was compared with 0 already is not 0 in the function it is
// passed to, so the function's own comparison goes one way.
func TestPluginFlow_NonNullPointerInCallee(t *testing.T) {
	prog := plugin(concat(
		asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1)},
		lookupKeyAt(asm.R6, "plugin_counter_map", "out", -24),
		asm.Instructions{
			asm.StoreMem(asm.RFP, -8, asm.R6, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.R6),
			callToSymbol("size"),
			asm.Mov.Reg(asm.R4, asm.R0),
			asm.Mov.Reg(asm.R1, asm.R9),
			asm.Mov.Imm(asm.R2, 0),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -16),
			asm.FnXdpLoadBytes.Call(),
			asm.LoadMem(asm.R3, asm.RFP, -8, asm.DWord),
			asm.StoreImm(asm.R3, 0, 1, asm.Word),
		}), asm.Instructions{
		asm.Mov.Imm(asm.R0, 8).WithSymbol("size"),
		asm.JNE.Imm(asm.R1, 0, "size_out"),
		asm.Mov.Imm(asm.R0, 16),
		asm.Return().WithSymbol("size_out"),
	})
	wantAccepted(t, prog)
}

// An integer __kconfig variable is a number in an ELF that declares the
// variables, and a load of a map without a name is refused in one that does
// not.
func TestValidatePluginCollection_KconfigIsNumber(t *testing.T) {
	i64 := &btf.Int{Name: "long", Size: 8, Encoding: btf.Signed}
	v := &btf.Var{Name: "CONFIG_X86_L1_CACHE_SHIFT", Type: i64, Linkage: btf.GlobalVar}
	ds := &btf.Datasec{Name: ".kconfig", Size: 8, Vars: []btf.VarSecinfo{{Type: v, Offset: 0, Size: 8}}}
	prog := storedAtUnknownPlace(asm.Instructions{
		asm.LoadMapValue(asm.R9, 0, 0),
		asm.LoadMem(asm.R9, asm.R9, 0, asm.DWord),
	})
	for _, declared := range []bool{true, false} {
		spec := &ebpf.CollectionSpec{
			Maps:     map[string]*ebpf.MapSpec{"plugin_counter_map": {Name: "plugin_counter_map"}},
			Programs: map[string]*ebpf.ProgramSpec{"flow": prog},
		}
		if declared {
			spec.Types = buildBTFSpec(t, []btf.Type{i64, v, ds})
		}
		_, err := ValidatePluginCollection(spec, "flow", roSet())
		if declared && err != nil {
			t.Errorf("with .kconfig declared: %v", err)
		}
		if !declared && (err == nil || !strings.Contains(err.Error(), "without naming it")) {
			t.Errorf("without .kconfig: want the nameless load refused, got %v", err)
		}
	}
}
