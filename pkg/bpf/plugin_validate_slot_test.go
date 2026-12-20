package bpf

import (
	"slices"
	"strings"
	"testing"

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
			if err != nil && (!strings.Contains(err.Error(), target) || !strings.Contains(err.Error(), slot)) {
				t.Errorf("error should name %s and %s, got: %v", target, slot, err)
			}
		}
	}
}

func TestValidatePluginForSlot_UnknownSlotType(t *testing.T) {
	_, err := ValidatePluginForSlot(dispatchTo(MapNameSidEndpointProgs), "flow", "service_return", roSet())
	if err == nil || !strings.Contains(err.Error(), "service_return") {
		t.Fatalf("got: %v", err)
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
