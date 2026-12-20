package bpf

import (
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
