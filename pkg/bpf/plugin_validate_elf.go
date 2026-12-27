package bpf

import (
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"
)

// resolveProgramType checks that the ELF declares the program as a plain XDP
// program, and fills the type in when the section name says nothing about it.
// A tc program loaded as XDP would run, with its return codes taken for other
// actions: TC_ACT_SHOT and XDP_PASS are both 2.
func resolveProgramType(spec *ebpf.ProgramSpec) error {
	if spec.Type == ebpf.UnspecifiedProgram {
		spec.Type = ebpf.XDP
	}
	if spec.Type != ebpf.XDP {
		return fmt.Errorf("plugin program %q must be SEC(\"xdp\") (got type %s from section %q)",
			spec.Name, spec.Type, spec.SectionName)
	}
	if spec.AttachType != ebpf.AttachNone && spec.AttachType != ebpf.AttachXDP {
		return fmt.Errorf("plugin program %q must be SEC(\"xdp\") (section %q attaches it as %s)",
			spec.Name, spec.SectionName, spec.AttachType)
	}
	if spec.Flags&xdpHasFrags != 0 {
		return fmt.Errorf("plugin program %q must be SEC(\"xdp\") (section %q makes it a program for "+
			"multi-buffer packets, which the kernel does not put into a PROG_ARRAY beside vinbero's)",
			spec.Name, spec.SectionName)
	}
	return nil
}

// xdpHasFrags is BPF_F_XDP_HAS_FRAGS.
const xdpHasFrags = 1 << 5

// pluginMapKinds are the map types a plugin ELF may declare: those an XDP
// program can use, and StackTrace, which only bpf_get_stackid of the tracing
// programs uses: the loader only creates it. The loader does more than create
// a map for some other types.
// It reads the contents of a struct_ops map without checking that there are
// any, and panics.
//
// The redirect maps are of no use to a plugin, whose program may not call
// bpf_redirect_map, but an ELF built with src/core/xdp_redirect.h has one.
// UnspecifiedMap is left to the loader, which refuses it.
var pluginMapKinds = []ebpf.MapType{
	ebpf.UnspecifiedMap,
	ebpf.Hash, ebpf.PerCPUHash, ebpf.LRUHash, ebpf.LRUCPUHash,
	ebpf.Array, ebpf.PerCPUArray, ebpf.LPMTrie, ebpf.BloomFilter,
	ebpf.Queue, ebpf.Stack, ebpf.RingBuf, ebpf.UserRingbuf,
	ebpf.PerfEventArray, ebpf.StackTrace,
	ebpf.ProgramArray, ebpf.ArrayOfMaps, ebpf.HashOfMaps,
	ebpf.DevMap, ebpf.DevMapHash, ebpf.CPUMap, ebpf.XSKMap,
	ebpf.SockMap, ebpf.SockHash,
	ebpf.TaskStorage, ebpf.CgroupStorage, ebpf.Arena,
}

// validatePluginMapKinds refuses an ELF that declares a map of another type,
// whether the program uses it or not: the loader creates them all.
func validatePluginMapKinds(spec *ebpf.CollectionSpec) error {
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		// The loader also creates the template of a map-in-map's inner maps.
		what := fmt.Sprintf("plugin map %q", name)
		for ms := spec.Maps[name]; ms != nil; ms = ms.InnerMap {
			if !slices.Contains(pluginMapKinds, ms.Type) {
				return fmt.Errorf("%s has type %s, which a plugin may not declare", what, ms.Type)
			}
			what = "the inner map of " + what
		}
	}
	return nil
}
