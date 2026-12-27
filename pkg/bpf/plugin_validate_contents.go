package bpf

import (
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"
)

// validatePluginMapContents refuses the map contents (`.values`) a plugin ELF
// may not declare for the program it registers. The loader, not the program,
// acts on them, so no check of the program's instructions sees what they do.
// The refusal is fatal under every ro_enforce setting. Refused are:
//
//   - contents for a shared map: what it holds is the daemon's. For a
//     PROG_ARRAY the loader would write them into the live map, over the
//     built-in program in a slot
//   - a program other than the registered one in a PROG_ARRAY of the plugin's
//     own: only the registered program is checked and loaded
//   - a shared map inside a map of the plugin's own (map-in-map). checkROWrites
//     attributes a store through the inner map to the outer one, which is right
//     only while every inner map is the plugin's own. A program cannot put a
//     map into a map-in-map, so the contents are the only way in
func validatePluginMapContents(spec *ebpf.CollectionSpec, program string) error {
	shared := sharedMapNamesSet()
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		ms := spec.Maps[name]
		if ms == nil || len(ms.Contents) == 0 {
			continue
		}
		if _, ok := shared[name]; ok {
			return fmt.Errorf(
				"plugin ELF declares contents for the shared map %q; vinbero owns what "+
					"its shared maps hold, so remove the `.values` initializer",
				name,
			)
		}
		if err := validateOwnedMapContents(name, ms, program, shared); err != nil {
			return err
		}
	}
	return nil
}

// validateOwnedMapContents checks the programs and maps that the contents of
// a plugin's own map refer to. The ELF reader gives those as names.
func validateOwnedMapContents(name string, ms *ebpf.MapSpec, program string, shared map[string]struct{}) error {
	for _, kv := range ms.Contents {
		ref, ok := kv.Value.(string)
		if !ok {
			continue
		}
		if ms.Type == ebpf.ProgramArray {
			if ref != program {
				return fmt.Errorf(
					"plugin ELF puts program %q into its own PROG_ARRAY %q, but only the "+
						"registered program %q is loaded; remove it from the `.values` initializer",
					ref, name, program,
				)
			}
			continue
		}
		if _, ok := shared[ref]; ok {
			return fmt.Errorf(
				"plugin ELF puts the shared map %q into its own map %q; refer to "+
					"the shared map directly, so that writes to it can be checked",
				ref, name,
			)
		}
	}
	return nil
}

// SDK headers declare all shared maps. Keep the ones referenced by any
// program in this object, including its linked subprograms. Check .values
// before pruning so initializers cannot disappear with their declarations.
func dropUnusedSharedMaps(spec *ebpf.CollectionSpec) {
	unused := sharedMapNamesSet()
	for _, prog := range spec.Programs {
		for i := range prog.Instructions {
			ins := &prog.Instructions[i]
			if ins.IsLoadFromMap() {
				delete(unused, ins.Reference())
			}
		}
	}
	for name := range unused {
		delete(spec.Maps, name)
	}
}

// sharedMapNamesSet returns the name of every map a plugin's declaration is
// replaced with the live one for, read-only and read-write.
func sharedMapNamesSet() map[string]struct{} {
	out := SharedReadOnlyMapNamesSet()
	for _, n := range SharedReadWriteMapNames() {
		out[n] = struct{}{}
	}
	return out
}
