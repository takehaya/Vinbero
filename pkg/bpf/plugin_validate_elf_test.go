package bpf

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// dispatchTo is a collection whose program "flow" tail-calls into mapNames.
func dispatchTo(mapNames ...string) *ebpf.CollectionSpec {
	var entry asm.Instructions
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}
	for _, name := range mapNames {
		entry = append(entry, tailCallTo(name, 1)...)
		spec.Maps[name] = &ebpf.MapSpec{Name: name, Type: ebpf.ProgramArray}
	}
	spec.Programs = map[string]*ebpf.ProgramSpec{"flow": plugin(entry)}
	return spec
}

func TestValidatePluginCollection_ProgramType(t *testing.T) {
	for _, tc := range []struct {
		name    string
		section string
		typ     ebpf.ProgramType
		attach  ebpf.AttachType
		want    string
	}{
		{"xdp", "xdp", ebpf.XDP, ebpf.AttachNone, ""},
		{"xdp attach type", "xdp", ebpf.XDP, ebpf.AttachXDP, ""},
		{"unspecified", "plugin", ebpf.UnspecifiedProgram, ebpf.AttachNone, ""},
		{"tc", "tc", ebpf.SchedCLS, ebpf.AttachNone, "SchedCLS"},
		{"devmap", "xdp/devmap", ebpf.XDP, ebpf.AttachXDPDevMap, "xdp/devmap"},
		{"cpumap", "xdp/cpumap", ebpf.XDP, ebpf.AttachXDPCPUMap, "xdp/cpumap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := dispatchTo(MapNameSidEndpointProgs)
			prog := spec.Programs["flow"]
			prog.Type, prog.AttachType, prog.SectionName = tc.typ, tc.attach, tc.section
			target, err := ValidatePluginCollection(spec, "flow", roSet())
			if tc.want == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				if target.Type != ebpf.XDP {
					t.Errorf("the program would load as %s", target.Type)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), `SEC("xdp")`) {
				t.Fatalf("want an error with %q, got: %v", tc.want, err)
			}
		})
	}
}
