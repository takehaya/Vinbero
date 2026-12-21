package bpf

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// A plugin may only hand the packet to programs that read the tail-call
// context as the variant its own slot was dispatched with.
func TestValidatePluginForSlot_TailCallKind(t *testing.T) {
	headend := []string{MapTypeHeadendV4, MapTypeHeadendV6, MapTypeHeadendL2}
	accepts := map[string][]string{
		MapNameSidEndpointProgs:   {MapTypeEndpoint},
		MapNameHeadendV4Progs:     headend,
		MapNameHeadendV6Progs:     headend,
		MapNameHeadendL2Progs:     headend,
		MapNameServiceReturnProgs: nil,
	}
	for target, slots := range accepts {
		for _, slot := range PluginRegistrableMapTypes {
			_, err := ValidatePluginForSlot(dispatchTo(target), "flow", slot, roSet())
			if want := slices.Contains(slots, slot); (err == nil) != want {
				t.Errorf("%s from a slot of type %s: accepted = %v, want %v (%v)", target, slot, err == nil, want, err)
			}
			if err != nil && (!strings.Contains(err.Error(), "["+target+"]") ||
				!strings.Contains(err.Error(), "a plugin in a slot of type "+slot+" may only")) {
				t.Errorf("error should name %s and the slot type %s, got: %v", target, slot, err)
			}
		}
	}
}

// A slot type that does not exist is the error, before anything else about the
// program: here the program is missing too.
func TestValidatePluginForSlot_UnknownSlotType(t *testing.T) {
	_, err := ValidatePluginForSlot(dispatchTo(MapNameSidEndpointProgs), "flow", "service_return", roSet())
	if err == nil || !strings.Contains(err.Error(), "service_return") {
		t.Fatalf("got: %v", err)
	}
	_, err = ValidatePluginForSlot(dispatchTo(MapNameSidEndpointProgs), "missing", "headend", roSet())
	if err == nil || !strings.Contains(err.Error(), `map_type "headend"`) {
		t.Fatalf("want the slot type refused first, got: %v", err)
	}
}

// The error for a refused tail call suggests the slot's own array.
func TestValidatePluginForSlot_SuggestsOwnArray(t *testing.T) {
	for slot, own := range map[string]string{
		MapTypeEndpoint:  MapNameSidEndpointProgs,
		MapTypeHeadendV4: MapNameHeadendV4Progs,
		MapTypeHeadendV6: MapNameHeadendV6Progs,
		MapTypeHeadendL2: MapNameHeadendL2Progs,
	} {
		_, err := ValidatePluginForSlot(dispatchTo(MapNameServiceReturnProgs), "flow", slot, roSet())
		if err == nil || !strings.Contains(err.Error(), "such as `&"+own+"`") {
			t.Errorf("%s: want &%s suggested, got: %v", slot, own, err)
		}
	}
}

// Without a slot type every array is possible, but not both kinds at once.
func TestValidatePluginCollection_TailCallKindWithoutSlot(t *testing.T) {
	for _, target := range ValidTailCallMaps {
		if _, err := ValidatePluginCollection(dispatchTo(target), "flow", roSet()); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	if _, err := ValidatePluginCollection(dispatchTo(MapNameHeadendV4Progs, MapNameHeadendV6Progs), "flow", roSet()); err != nil {
		t.Errorf("two headend arrays: %v", err)
	}
	_, err := ValidatePluginCollection(dispatchTo(MapNameSidEndpointProgs, MapNameHeadendV6Progs), "flow", roSet())
	if err == nil || !strings.Contains(err.Error(), "both") && !strings.Contains(err.Error(), "endpoint and headend") {
		t.Errorf("no slot accepts both kinds, got: %v", err)
	}
}

// The advice for a refused write must not be to overwrite the daemon's
// counters.
func TestValidatePluginROWrites_AdviceIsNotStatsMap(t *testing.T) {
	err := ValidatePluginProgram(roSpec("advice", asm.Instructions{
		asm.LoadMapPtr(asm.R1, 0).WithReference("headend_l2_map"),
		asm.StoreImm(asm.R1, 0, 1, asm.Word),
	}), roSet())
	if err == nil || strings.Contains(err.Error(), "stats_map") || !strings.Contains(err.Error(), "declares itself") {
		t.Fatalf("got: %v", err)
	}
}

// Two programs of one ELF share a function that picks the array by its
// argument, each with a constant, which clang 18 zero-extends with two shifts.
// Each program reaches only the array of its own slot, also where the constant
// is a 64-bit literal.
func TestValidatePluginForSlot_SharedFunctionPicksByConstant(t *testing.T) {
	entry := func(headend int64) asm.Instructions {
		if headend != int64(int32(headend)) {
			return asm.Instructions{asm.LoadImm(asm.R2, headend, asm.DWord), callToSymbol("handoff")}
		}
		return asm.Instructions{asm.Mov.Imm(asm.R2, int32(headend)), callToSymbol("handoff")}
	}
	handoff := concat(
		asm.Instructions{
			asm.LSh.Imm(asm.R2, 32).WithSymbol("handoff"),
			asm.RSh.Imm(asm.R2, 32),
			asm.JEq.Imm(asm.R2, 0, "handoff_endpoint"),
		},
		tailCallTo(MapNameHeadendV4Progs, 2),
		asm.Instructions{asm.Ja.Label("handoff_out")},
		tailCallTo(MapNameSidEndpointProgs, 1),
		asm.Instructions{asm.Mov.Imm(asm.R0, 1).WithSymbol("handoff_out"), asm.Return()},
	)
	handoff[len(handoff)-6] = handoff[len(handoff)-6].WithSymbol("handoff_endpoint")
	spec := dispatchTo(MapNameSidEndpointProgs, MapNameHeadendV4Progs)
	spec.Programs = map[string]*ebpf.ProgramSpec{
		"to_endpoint":      plugin(entry(0), handoff),
		"to_headend":       plugin(entry(1), handoff),
		"to_endpoint_wide": plugin(entry(1<<32), handoff),
		"to_headend_wide":  plugin(entry(1<<32|1), handoff),
		// One program that gives the function 0 on one path and 1 on the other.
		"to_either": plugin(asm.Instructions{
			asm.LoadMem(asm.R3, asm.R1, 0, asm.Word),
			asm.Mov.Imm(asm.R2, 0),
			asm.JEq.Imm(asm.R3, 0, "either_call"),
			asm.Mov.Imm(asm.R2, 1),
			callToSymbol("handoff").WithSymbol("either_call"),
		}, handoff),
	}
	for _, tc := range []struct{ program, slot, foreign string }{
		{"to_endpoint", MapTypeEndpoint, ""},
		{"to_headend", MapTypeHeadendV4, ""},
		{"to_endpoint_wide", MapTypeEndpoint, ""},
		{"to_headend_wide", MapTypeHeadendV4, ""},
		{"to_headend_wide", MapTypeEndpoint, MapNameHeadendV4Progs},
		{"to_endpoint", MapTypeHeadendV4, MapNameSidEndpointProgs},
		{"to_headend", MapTypeEndpoint, MapNameHeadendV4Progs},
		{"to_either", MapTypeEndpoint, MapNameHeadendV4Progs},
		{"to_either", MapTypeHeadendV4, MapNameSidEndpointProgs},
	} {
		_, err := ValidatePluginForSlot(spec, tc.program, tc.slot, roSet())
		if tc.foreign == "" && err != nil {
			t.Errorf("%s in a slot of type %s: %v", tc.program, tc.slot, err)
		}
		if tc.foreign != "" && (err == nil || !strings.Contains(err.Error(), "unauthorized map(s) ["+tc.foreign+"]") ||
			!strings.Contains(err.Error(), "same constant on every path")) {
			t.Errorf("%s in a slot of type %s: want %s refused with the hint on shared functions, got %v",
				tc.program, tc.slot, tc.foreign, err)
		}
	}
}

// A function that picks the array by the high half of its argument: a 64-bit
// literal reaches it whole, so 1<<32 takes the headend side and 0xffffffff
// the endpoint one.
func TestValidatePluginForSlot_SharedFunctionPicksByHighHalf(t *testing.T) {
	handoff := concat(
		asm.Instructions{
			asm.RSh.Imm(asm.R2, 32).WithSymbol("high"),
			asm.JEq.Imm(asm.R2, 0, "high_endpoint"),
		},
		tailCallTo(MapNameHeadendV4Progs, 2),
		asm.Instructions{asm.Ja.Label("high_out")},
		tailCallTo(MapNameSidEndpointProgs, 1),
		asm.Instructions{asm.Mov.Imm(asm.R0, 1).WithSymbol("high_out"), asm.Return()},
	)
	handoff[len(handoff)-6] = handoff[len(handoff)-6].WithSymbol("high_endpoint")
	spec := dispatchTo(MapNameSidEndpointProgs, MapNameHeadendV4Progs)
	spec.Programs = map[string]*ebpf.ProgramSpec{
		"low":  plugin(asm.Instructions{asm.LoadImm(asm.R2, 0xffffffff, asm.DWord), callToSymbol("high")}, handoff),
		"high": plugin(asm.Instructions{asm.LoadImm(asm.R2, 1<<32, asm.DWord), callToSymbol("high")}, handoff),
	}
	for _, tc := range []struct {
		program, slot string
		ok            bool
	}{
		{"low", MapTypeEndpoint, true}, {"low", MapTypeHeadendV4, false},
		{"high", MapTypeHeadendV4, true}, {"high", MapTypeEndpoint, false},
	} {
		_, err := ValidatePluginForSlot(spec, tc.program, tc.slot, roSet())
		if (err == nil) != tc.ok {
			t.Errorf("%s in a slot of type %s: accepted = %v, want %v (%v)", tc.program, tc.slot, err == nil, tc.ok, err)
		}
	}
}

// The constant that picks the array stays one through a byte-order conversion,
// and past a helper that writes the stack below the slot it is spilled to.
func TestValidatePluginForSlot_ConstantThroughSwapAndHelper(t *testing.T) {
	handoff := func(name string, endpoint int32, before asm.Instructions) asm.Instructions {
		out := concat(before,
			asm.Instructions{asm.JEq.Imm(asm.R2, endpoint, name+"_endpoint")},
			tailCallTo(MapNameHeadendV4Progs, 2),
			asm.Instructions{asm.Ja.Label(name + "_out")},
			tailCallTo(MapNameSidEndpointProgs, 1),
			asm.Instructions{asm.Mov.Imm(asm.R0, 1).WithSymbol(name + "_out"), asm.Return()},
		)
		out[0] = out[0].WithSymbol(name)
		out[len(out)-6] = out[len(out)-6].WithSymbol(name + "_endpoint")
		return out
	}
	// The swap takes 1 to 0x01000000 and back, so only the converted value
	// picks the side: the endpoint program gives 0x01000000.
	swap := asm.Instructions{asm.BSwap(asm.R2, asm.Word)}
	helper := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.StoreMem(asm.RFP, -8, asm.R2, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, 0),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, -16),
		asm.Mov.Imm(asm.R4, 4),
		asm.FnXdpLoadBytes.Call(),
		asm.LoadMem(asm.R2, asm.RFP, -8, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R6),
	}
	// A number stored at a stack place computed at run time may be what any
	// later load from the stack reads, so the spilled constant is no longer
	// one, and the error says so.
	stray := concat(asm.Instructions{
		asm.LoadMem(asm.R7, asm.R1, 0, asm.Word),
		asm.And.Imm(asm.R7, 8),
		asm.Mov.Reg(asm.R8, asm.RFP),
		asm.Add.Reg(asm.R8, asm.R7),
		asm.Mov.Imm(asm.R9, 5),
		asm.StoreMem(asm.R8, -32, asm.R9, asm.DWord),
	}, helper)
	spec := dispatchTo(MapNameSidEndpointProgs, MapNameHeadendV4Progs)
	spec.Programs = map[string]*ebpf.ProgramSpec{}
	for _, tc := range []struct {
		name      string
		before    asm.Instructions
		endpoint  int32    // what the function compares the converted argument with
		arguments [2]int32 // what the endpoint and the headend program give it
		refused   bool     // also from the slot of its own type
	}{
		{"swap", swap, 1, [2]int32{0x01000000, 1}, false},
		{"helper", helper, 0, [2]int32{0, 1}, false},
		{"stray", stray, 0, [2]int32{0, 1}, true},
	} {
		name, before := tc.name, tc.before
		for headend, slot := range []string{MapTypeEndpoint, MapTypeHeadendV4} {
			program := fmt.Sprintf("%s_%s", name, slot)
			spec.Programs[program] = plugin(asm.Instructions{asm.Mov.Imm(asm.R2, tc.arguments[headend]), callToSymbol(name)},
				handoff(name, tc.endpoint, before))
			_, err := ValidatePluginForSlot(spec, program, slot, roSet())
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "a stack place computed at run time") {
					t.Errorf("%s in a slot of type %s: want refused with the hint on stray stores, got %v", program, slot, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s in a slot of type %s: %v", program, slot, err)
			}
			other := []string{MapTypeHeadendV4, MapTypeEndpoint}[headend]
			if _, err := ValidatePluginForSlot(spec, program, other, roSet()); err == nil {
				t.Errorf("%s in a slot of type %s: accepted", program, other)
			}
		}
	}
}

// A program that only hands the packet on, and returns without the epilogue
// where the tail call fails, is accepted in each slot type for its own array.
func TestValidatePluginForSlot_HandoffOnly(t *testing.T) {
	for _, tc := range []struct{ array, slot string }{
		{MapNameSidEndpointProgs, MapTypeEndpoint},
		{MapNameHeadendV4Progs, MapTypeHeadendV4},
		{MapNameHeadendV6Progs, MapTypeHeadendV6},
		{MapNameHeadendL2Progs, MapTypeHeadendL2},
	} {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{tc.array: {Name: tc.array, Type: ebpf.ProgramArray}},
			Programs: map[string]*ebpf.ProgramSpec{"handoff": buildSpec("handoff", ebpf.XDP,
				concat(tailCallTo(tc.array, 1), asm.Instructions{asm.Mov.Imm(asm.R0, 1), asm.Return()}))},
		}
		if _, err := ValidatePluginForSlot(spec, "handoff", tc.slot, roSet()); err != nil {
			t.Errorf("%s from a slot of type %s: %v", tc.array, tc.slot, err)
		}
	}
}
