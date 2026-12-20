package bpf

import (
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"
)

// validatePluginMapContents refuses the map contents (`.values`) a plugin ELF
// may not declare. The loader, not the program, writes them, into the live map
// when the name is a shared one, so no check of the program's instructions
// sees the write and BPF_F_RDONLY_PROG does not stop it. The refusal is fatal
// under every ro_enforce setting. Refused are:
//
//   - contents for a shared map, which would replace what the daemon keeps
//     there, such as the built-in program in a PROG_ARRAY slot
//   - programs in a PROG_ARRAY of the plugin's own: only the registered
//     program is checked and loaded, and it may not tail-call into that map
//   - a shared map inside a map of the plugin's own (map-in-map). checkROWrites
//     attributes a store through the inner map to the outer one, which is right
//     only while every inner map is the plugin's own. A program cannot put a
//     map into a map-in-map, so the contents are the only way in
func validatePluginMapContents(spec *ebpf.CollectionSpec) error {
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
		if ms.Type == ebpf.ProgramArray {
			return fmt.Errorf(
				"plugin ELF puts programs into its own PROG_ARRAY %q; only the registered "+
					"program is loaded and it may only tail-call into vinbero PROG_ARRAYs, "+
					"so remove the `.values` initializer",
				name,
			)
		}
		for _, kv := range ms.Contents {
			inner, ok := kv.Value.(string)
			if !ok {
				continue
			}
			if _, ok := shared[inner]; ok {
				return fmt.Errorf(
					"plugin ELF puts the shared map %q into its own map %q; refer to "+
						"the shared map directly, so that writes to it can be checked",
					inner, name,
				)
			}
		}
	}
	return nil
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
