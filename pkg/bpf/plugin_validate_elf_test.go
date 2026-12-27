package bpf

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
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

// The type comes from the section of a compiled object as cilium/ebpf reads
// it: SEC("xdp") is accepted as XDP, SEC("tc") is refused.
func TestValidatePluginCollection_ProgramTypeFromELF(t *testing.T) {
	for _, tc := range []struct {
		object, program string
		parsed          ebpf.ProgramType // what cilium/ebpf takes the section for
		want            string
	}{
		{"plugin-counter/plugin.o", "plugin_counter", ebpf.XDP, ""},
		{"plugin-counter-evil/tc_section.o", "tc_section_evil", ebpf.SchedCLS, `got type SchedCLS from section "tc"`},
	} {
		spec, err := ebpf.LoadCollectionSpec("../../sdk/examples/" + tc.object)
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("build the examples: make -C sdk/examples/%s", strings.Split(tc.object, "/")[0])
		}
		if err != nil {
			t.Fatal(err)
		}
		if prog := spec.Programs[tc.program]; prog == nil || prog.Type != tc.parsed {
			t.Fatalf("%s: want %s parsed as %s, got %+v", tc.object, tc.program, tc.parsed, prog)
		}
		target, err := ValidatePluginCollection(spec, tc.program, SharedReadOnlyMapNamesSet())
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.object, err)
		case tc.want == "" && target.Type != ebpf.XDP:
			t.Errorf("%s would load as %s", tc.object, target.Type)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: want an error with %q, got %v", tc.object, tc.want, err)
		}
	}
}

func TestValidatePluginCollection_ProgramType(t *testing.T) {
	for _, tc := range []struct {
		name    string
		section string
		typ     ebpf.ProgramType
		attach  ebpf.AttachType
		flags   uint32
		want    string
	}{
		{"xdp", "xdp", ebpf.XDP, ebpf.AttachNone, 0, ""},
		{"xdp attach type", "xdp", ebpf.XDP, ebpf.AttachXDP, 0, ""},
		{"unspecified", "plugin", ebpf.UnspecifiedProgram, ebpf.AttachNone, 0, ""},
		{"tc", "tc", ebpf.SchedCLS, ebpf.AttachNone, 0, "SchedCLS"},
		{"devmap", "xdp/devmap", ebpf.XDP, ebpf.AttachXDPDevMap, 0, "xdp/devmap"},
		{"cpumap", "xdp/cpumap", ebpf.XDP, ebpf.AttachXDPCPUMap, 0, "xdp/cpumap"},
		{"frags", "xdp.frags", ebpf.XDP, ebpf.AttachXDP, 1 << 5, "multi-buffer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := dispatchTo(MapNameSidEndpointProgs)
			prog := spec.Programs["flow"]
			prog.Type, prog.AttachType, prog.Flags, prog.SectionName = tc.typ, tc.attach, tc.flags, tc.section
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
		ebpf.DevMapHash: true, ebpf.SockHash: true,
		ebpf.StructOpsMap: false, ebpf.SkStorage: false, ebpf.CGroupStorage: false,
	} {
		for where, extra := range map[string]*ebpf.MapSpec{
			"declared": {Name: "extra", Type: typ},
			"inner":    {Name: "extra", Type: ebpf.HashOfMaps, InnerMap: &ebpf.MapSpec{Type: typ}},
		} {
			spec := dispatchTo(MapNameSidEndpointProgs)
			spec.Maps["extra"] = extra
			_, err := ValidatePluginCollection(spec, "flow", roSet())
			if (err == nil) != ok {
				t.Errorf("%s %s: accepted = %v, want %v (%v)", where, typ, err == nil, ok, err)
			}
			if err != nil && (!strings.Contains(err.Error(), `"extra"`) || !strings.Contains(err.Error(), typ.String())) {
				t.Errorf("error should name the map and its type, got: %v", err)
			}
			if inner := strings.Contains(fmt.Sprint(err), "the inner map of"); err != nil && inner != (where == "inner") {
				t.Errorf("%s: error should say whether the inner map is refused, got: %v", where, err)
			}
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

// An error names the same program or map every time: the names come from Go
// maps, whose order changes from one range to the next.
func TestValidatePluginCollection_DiagnosticsInNameOrder(t *testing.T) {
	spec := dispatchTo(MapNameSidEndpointProgs)
	for _, name := range []string{"zeta", "alpha", "mid"} {
		spec.Programs[name] = spec.Programs["flow"]
	}
	for range 20 {
		_, err := ValidatePluginCollection(spec, "missing", roSet())
		if err == nil || !strings.Contains(err.Error(), "available: [alpha flow mid zeta]") {
			t.Fatalf("want the programs in name order, got: %v", err)
		}
	}

	stale := dispatchTo(MapNameSidEndpointProgs, "headend_v4_map", "headend_v6_map")
	for name, key := range map[string]string{"headend_v4_map": "lpm_key_v4", "headend_v6_map": "lpm_key_v6"} {
		stale.Maps[name] = &ebpf.MapSpec{Name: name, Type: ebpf.LPMTrie, Key: &btf.Struct{Name: key}}
	}
	for range 20 {
		_, err := ValidatePluginCollection(stale, "flow", roSet())
		if err == nil || !strings.Contains(err.Error(), "headend_v4_map") {
			t.Fatalf("want the first stale map by name, headend_v4_map, got: %v", err)
		}
	}
}
