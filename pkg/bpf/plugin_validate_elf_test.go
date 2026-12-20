package bpf

import (
	"slices"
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

// The loader creates every map of the ELF, also one the program never uses.
func TestValidatePluginCollection_MapKinds(t *testing.T) {
	for typ, ok := range map[ebpf.MapType]bool{
		ebpf.Hash: true, ebpf.PerCPUArray: true, ebpf.LPMTrie: true, ebpf.RingBuf: true, ebpf.ArrayOfMaps: true,
		ebpf.DevMapHash:   true,
		ebpf.StructOpsMap: false, ebpf.SockMap: false, ebpf.SkStorage: false, ebpf.CGroupStorage: false,
	} {
		spec := dispatchTo(MapNameSidEndpointProgs)
		spec.Maps["extra"] = &ebpf.MapSpec{Name: "extra", Type: typ}
		_, err := ValidatePluginCollection(spec, "flow", roSet())
		if (err == nil) != ok {
			t.Errorf("%s: accepted = %v, want %v (%v)", typ, err == nil, ok, err)
		}
		if err != nil && (!strings.Contains(err.Error(), `"extra"`) || !strings.Contains(err.Error(), typ.String())) {
			t.Errorf("error should name the map and its type, got: %v", err)
		}
	}
}

// Every map a header declares ends up in the ELF that includes it, and plugins
// include the headers vinbero's own programs are built from.
func TestPluginMapKinds_CoverBuiltinMaps(t *testing.T) {
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for name, ms := range spec.Maps {
		if !slices.Contains(pluginMapKinds, ms.Type) {
			t.Errorf("%s has type %s, which the validator refuses", name, ms.Type)
		}
	}
}
