package bpf

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// collectionWithMaps is a collection whose program "xdp_entry" passes the
// plugin contract, beside a second program "other" that does not.
func collectionWithMaps(maps map[string]*ebpf.MapSpec) *ebpf.CollectionSpec {
	return &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"xdp_entry": buildSpec("xdp_entry", ebpf.XDP, asm.Instructions{
				asm.Mov.Imm(asm.R0, 2),
				callToSymbol(SymTailcallEpilogue),
				asm.Return(),
			}),
			"other": buildSpec("other", ebpf.XDP, asm.Instructions{
				asm.FnRedirect.Call(),
				asm.Return(),
			}),
		},
		Maps: maps,
	}
}

// What a shared map holds is the daemon's, so an ELF that declares contents
// for one is refused, whichever shared map it is, and not with the error warn
// mode lets through.
func TestValidatePluginCollection_RefusesSharedMapContents(t *testing.T) {
	for _, name := range append(SharedReadOnlyMapNames(), SharedReadWriteMapNames()...) {
		t.Run(name, func(t *testing.T) {
			ms := &ebpf.MapSpec{Name: name, Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 64}
			spec := collectionWithMaps(map[string]*ebpf.MapSpec{name: ms})
			if _, err := ValidatePluginCollection(spec, "xdp_entry", roSet()); err != nil {
				t.Fatalf("a declaration without contents is refused: %v", err)
			}
			if _, kept := spec.Maps[name]; kept {
				t.Fatalf("unused shared map %s kept for replacement", name)
			}
			spec.Maps[name] = ms
			ms.Contents = []ebpf.MapKV{{Key: uint32(1), Value: "other"}}
			for _, ro := range []map[string]struct{}{roSet(), nil} {
				_, err := ValidatePluginCollection(spec, "xdp_entry", ro)
				if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "contents") {
					t.Fatalf("err = %v, want a refusal of the contents of %s", err, name)
				}
				if errors.Is(err, ErrPluginROWrite) {
					t.Fatalf("warn mode would let the refusal through: %v", err)
				}
			}
		})
	}
}

// A plugin's own maps may hold contents: .rodata and .data always do.
func TestValidatePluginCollection_AcceptsOwnedMapContents(t *testing.T) {
	spec := collectionWithMaps(map[string]*ebpf.MapSpec{
		".rodata": {Name: ".rodata", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1,
			Contents: []ebpf.MapKV{{Key: uint32(0), Value: []byte{1, 0, 0, 0}}}},
	})
	if _, err := ValidatePluginCollection(spec, "xdp_entry", roSet()); err != nil {
		t.Fatal(err)
	}
}

// Only the registered program is checked and loaded, so a PROG_ARRAY of the
// plugin's own that holds another one is refused before the load fails on it.
func TestValidatePluginCollection_RefusesOwnedProgArrayContents(t *testing.T) {
	ms := &ebpf.MapSpec{Name: "my_progs", Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	spec := collectionWithMaps(map[string]*ebpf.MapSpec{"my_progs": ms})
	if _, err := ValidatePluginCollection(spec, "xdp_entry", roSet()); err != nil {
		t.Fatalf("an empty PROG_ARRAY is refused: %v", err)
	}
	ms.Contents = []ebpf.MapKV{{Key: uint32(0), Value: "xdp_entry"}}
	if _, err := ValidatePluginCollection(spec, "xdp_entry", roSet()); err != nil {
		t.Fatalf("a PROG_ARRAY with the registered program is refused: %v", err)
	}
	ms.Contents = []ebpf.MapKV{{Key: uint32(0), Value: "other"}}
	if _, err := ValidatePluginCollection(spec, "xdp_entry", roSet()); err == nil || !strings.Contains(err.Error(), "my_progs") {
		t.Fatalf("err = %v, want a refusal naming my_progs", err)
	}
}

// A shared map reached through a map-in-map of the plugin's own would have
// its writes attributed to the outer map, so it may not be put in one. Maps
// of the plugin's own may.
func TestValidatePluginCollection_RefusesSharedMapInsideOwnedMap(t *testing.T) {
	for _, outer := range []ebpf.MapType{ebpf.ArrayOfMaps, ebpf.HashOfMaps} {
		for _, name := range append(SharedReadOnlyMapNames(), SharedReadWriteMapNames()...) {
			t.Run(outer.String()+"/"+name, func(t *testing.T) {
				inner := &ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
				ms := &ebpf.MapSpec{Name: "outer", Type: outer, KeySize: 4, ValueSize: 4, MaxEntries: 2, InnerMap: inner,
					Contents: []ebpf.MapKV{{Key: uint32(0), Value: "mine"}}}
				spec := collectionWithMaps(map[string]*ebpf.MapSpec{"outer": ms, "mine": inner, name: inner})
				if _, err := ValidatePluginCollection(spec, "xdp_entry", roSet()); err != nil {
					t.Fatalf("a map-in-map of the plugin's own maps is refused: %v", err)
				}
				ms.Contents = append(ms.Contents, ebpf.MapKV{Key: uint32(1), Value: name})
				_, err := ValidatePluginCollection(spec, "xdp_entry", roSet())
				if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "outer") {
					t.Fatalf("err = %v, want a refusal naming %s and outer", err, name)
				}
				if errors.Is(err, ErrPluginROWrite) {
					t.Fatalf("warn mode would let the refusal through: %v", err)
				}
			})
		}
	}
}
