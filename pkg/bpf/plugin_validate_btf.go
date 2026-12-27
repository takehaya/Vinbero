package bpf

import (
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// expectedMapValueTypes pins BTF value-type names for shared maps a plugin
// may declare. If the plugin's declaration uses a different struct type name
// (e.g. an outdated SDK copy), the replacement at load time would silently
// reinterpret memory. Catch that at validation time instead.
//
// Only maps exposed via GetSharedReadOnlyMaps / GetSharedReadWriteMaps are
// listed. Maps absent from the plugin ELF are fine; plugins only replace what
// they declare.
var expectedMapValueTypes = map[string]string{
	"sid_function_map":    "sid_function_entry",
	"sid_aux_map":         "sid_aux_entry",
	"headend_v4_map":      "headend_entry",
	"headend_v6_map":      "headend_entry",
	"headend_l2_map":      "headend_entry",
	"fdb_map":             "fdb_entry",
	"bd_peer_map":         "headend_entry",
	"bd_peer_reverse_map": "bd_peer_reverse_val",
	"dx2v_map":            "dx2v_entry",
	"scratch_map":         "scratch_buf",
	"tailcall_ctx_map":    "tailcall_ctx",
	"ecmp_group_map":      "ecmp_group_info",
	"ecmp_path_map":       "headend_entry",
	"irb_policy_map":      "irb_policy",
	"bd_irb_gw_map":       "bd_irb_gw_val",
	"svi_to_bd_map":       "svi_to_bd_val",
	"sr_policy_map":       "sr_policy_value",
}

// expectedMapKeyTypes pins BTF key-type names the same way, for the shared
// maps whose key is a vinbero struct a plugin builds itself to look up.
// The headend maps are keyed by {vrf_id, prefix}: a plugin built with a
// prefix-only key would make every lookup miss or match the wrong bytes.
var expectedMapKeyTypes = map[string]string{
	"headend_v4_map": "headend_v4_key",
	"headend_v6_map": "headend_v6_key",
	"bd_irb_gw_map":  "bd_irb_gw_key",
	"sr_policy_map":  "sr_policy_key",
}

// validatePluginMapTypes checks that every shared map referenced by the plugin
// ELF carries BTF key and value types whose names match the vinbero-side
// structs. Stripped ELFs (no BTF) are allowed through — validation falls
// back to the asm-level checks in ValidatePluginProgram, and the
// MapReplacements size check at load still refuses a key or value of the
// wrong size.
func validatePluginMapTypes(spec *ebpf.CollectionSpec) error {
	// In name order, so that an ELF with several stale declarations gets the
	// same error every time.
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		ms := spec.Maps[name]
		if expected, ok := expectedMapKeyTypes[name]; ok {
			if err := checkMapTypeName(name, "key", ms.Key, expected); err != nil {
				return err
			}
		}
		if expected, ok := expectedMapValueTypes[name]; ok {
			if err := checkMapTypeName(name, "value", ms.Value, expected); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkMapTypeName compares one BTF type of a plugin map declaration with
// the struct name vinbero expects. A missing or anonymous type passes.
func checkMapTypeName(mapName, what string, t btf.Type, expected string) error {
	if t == nil {
		return nil
	}
	got := mapValueTypeName(t)
	// The previous policy key was a typedef of an integer. It has no
	// struct name, so the usual anonymous-type fallback would miss it.
	if expected == "sr_policy_key" {
		if _, ok := btf.UnderlyingType(t).(*btf.Int); ok {
			got = "integer"
		}
	}
	if got == "" || got == expected {
		return nil
	}
	return fmt.Errorf(
		"plugin map %q declares %s type %q but vinbero expects %q; "+
			"rebuild with the current SDK headers (sdk/c/include/vinbero/)",
		mapName, what, got, expected,
	)
}

// mapValueTypeName returns the struct/union name of a BTF type, unwrapping
// typedefs. Returns "" for anonymous or non-composite types (which we
// cannot meaningfully compare against a name-based expectation).
//
// The depth bound guards against malformed BTF with a cyclic typedef chain;
// real type chains are a handful of layers deep at most.
func mapValueTypeName(t btf.Type) string {
	for range 32 {
		switch v := t.(type) {
		case *btf.Typedef:
			t = v.Type
		case *btf.Const:
			t = v.Type
		case *btf.Volatile:
			t = v.Type
		case *btf.Struct:
			return v.Name
		case *btf.Union:
			return v.Name
		default:
			return ""
		}
	}
	return ""
}
