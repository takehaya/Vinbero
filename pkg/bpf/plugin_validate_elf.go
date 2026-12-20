package bpf

import (
	"fmt"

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
	return nil
}
