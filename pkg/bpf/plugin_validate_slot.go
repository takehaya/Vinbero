package bpf

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
)

// headendTailCallMaps are the PROG_ARRAYs whose programs read the headend
// variant of struct tailcall_ctx.
var headendTailCallMaps = []string{
	MapNameHeadendV4Progs,
	MapNameHeadendV6Progs,
	MapNameHeadendL2Progs,
}

// endpointTailCallMaps are the PROG_ARRAYs whose programs read the sid_entry
// variant.
var endpointTailCallMaps = []string{MapNameSidEndpointProgs}

// tailCallMapsFor lists the PROG_ARRAYs a plugin in a slot of mapType may
// bpf_tail_call into. The dispatcher filled the tail-call context for the slot
// the plugin runs in, and an endpoint and a headend program read it as
// different variants of one union: across the two, a SID's flavor would be a
// segment count and a headend mode a SID action. An empty mapType stands for a
// slot that is not known yet and lists all of ValidTailCallMaps.
func tailCallMapsFor(mapType string) ([]string, error) {
	switch mapType {
	case "":
		return ValidTailCallMaps, nil
	case MapTypeEndpoint:
		return endpointTailCallMaps, nil
	case MapTypeHeadendV4, MapTypeHeadendV6, MapTypeHeadendL2:
		return headendTailCallMaps, nil
	}
	return nil, fmt.Errorf("plugins cannot be registered into map_type %q (expected one of %s)",
		mapType, strings.Join(PluginRegistrableMapTypes, ", "))
}

// sharedPickHint is what an error about a tail call into a vinbero PROG_ARRAY
// of the other kind adds. The check follows a constant that a function shared
// by programs picks the array by, but not one stored in a stack variable of
// fewer than 8 bytes or by another function into its caller's stack, one
// combined with a number not known, nor two constants that meet where paths
// join.
func sharedPickHint(foreign []string) string {
	if !slices.ContainsFunc(foreign, func(name string) bool { return slices.Contains(ValidTailCallMaps, name) }) {
		return ""
	}
	return "; if a function that programs share picks the array by an argument, give it the same " +
		"constant on every path of one program as the argument itself, not kept in a variable of fewer than 8 bytes, " +
		"set through a pointer by another function, combined with another value or spilled to the stack in a program " +
		"that stores to a stack place computed at run time (plugin-sdk.md)"
}

// checkOneTailCallKind refuses a program that no slot accepts, because it
// tail-calls into endpoint and headend PROG_ARRAYs both. It matters when the
// slot is not known.
func checkOneTailCallKind(spec *ebpf.ProgramSpec, targets []string) error {
	isEndpoint := func(name string) bool { return slices.Contains(endpointTailCallMaps, name) }
	isHeadend := func(name string) bool { return slices.Contains(headendTailCallMaps, name) }
	if slices.ContainsFunc(targets, isEndpoint) && slices.ContainsFunc(targets, isHeadend) {
		return fmt.Errorf(
			"plugin program %q tail-calls into endpoint and headend PROG_ARRAYs %v; a plugin "+
				"may only tail-call into the kind of array it is registered in, because the "+
				"two read the tail-call context differently%s",
			spec.Name, targets, sharedPickHint(targets))
	}
	return nil
}
