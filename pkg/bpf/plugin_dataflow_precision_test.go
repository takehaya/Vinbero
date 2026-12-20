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

// An integer __kconfig variable is a number.
func TestPluginFlow_KconfigIsNumber(t *testing.T) {
	wantAccepted(t, plugin(concat(
		asm.Instructions{
			asm.LoadMapValue(asm.R6, 0, 0),
			asm.LoadMem(asm.R6, asm.R6, 0, asm.DWord),
			asm.JGE.Imm(asm.R6, 8, "out"),
		},
		lookupKeyAt(asm.R7, "plugin_counter_map", "out", -8),
		asm.Instructions{
			asm.Add.Reg(asm.R7, asm.R6),
			asm.StoreImm(asm.R7, 0, 1, asm.Byte),
		})))
}

// A kfunc whose prototype returns an integer returns a number. One that returns
// a pointer returns something the analysis does not know.
func TestPluginFlow_KfuncReturnType(t *testing.T) {
	u64 := &btf.Int{Name: "u64", Size: 8}
	types := buildBTFSpec(t, []btf.Type{
		&btf.Func{Name: "count_it", Type: &btf.FuncProto{Return: u64}, Linkage: btf.ExternFunc},
		&btf.Func{Name: "find_it", Type: &btf.FuncProto{Return: &btf.Pointer{Target: u64}}, Linkage: btf.ExternFunc},
	})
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
	wantRefused(t, prog("tailcall_ctx_map"), ErrPluginIntegrityMapWrite, "tailcall_ctx_map")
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
	if first == nil || !strings.Contains(first.Error(), "(dynamic)") {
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
	if !strings.Contains(first, "(dynamic)") {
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
