package bpf

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// pseudoBTFID is BPF_PSEUDO_BTF_ID: the address of a kernel variable.
const pseudoBTFID = asm.R3

// checkMapReferences refuses a program that loads a map by anything else than
// the name of a map its ELF declares. The instruction can also hold a file
// descriptor number, which the kernel looks up in the table of the process
// that loads the program: in the daemon, a number in a crafted ELF can be any
// map vinberod has open, whether or not plugins may see it. The checks on
// what a program writes go by the map's name and would not notice.
// Whether the ELF has extern __kconfig variables is looked up once: a lookup
// by name goes over every type of that name.
func checkMapReferences(spec *ebpf.CollectionSpec, prog *ebpf.ProgramSpec) error {
	kconfig := declaresKconfig(spec)
	for i := range prog.Instructions {
		in := &prog.Instructions[i]
		if !in.OpCode.IsDWordLoad() {
			continue
		}
		if err := checkMapReference(spec, in, kconfig); err != nil {
			return fmt.Errorf("plugin program %q, instruction #%d: %w", prog.Name, i, err)
		}
	}
	return nil
}

func checkMapReference(spec *ebpf.CollectionSpec, in *asm.Instruction, kconfig bool) error {
	switch in.Src {
	case asm.R0, pseudoBTFID, asm.PseudoFunc:
		return nil
	case asm.PseudoMapFD, asm.PseudoMapValue:
	default:
		return fmt.Errorf("loads an address of unknown kind %d; refer to a map by its name", in.Src)
	}
	name := in.Reference()
	// The low half is the file descriptor. The loader keeps one that is
	// already there, even when the instruction also names a map.
	fd := int32(in.Constant)
	switch {
	case fd != 0:
		return fmt.Errorf("loads a map by file descriptor %d; refer to a map declared in the ELF by its name", fd)
	case name == "" && in.Src == asm.PseudoMapValue && kconfig:
		// An extern __kconfig variable has no name here: the loader marks
		// it in metadata it does not export, and puts in the map it makes.
		return nil
	case name == "":
		return fmt.Errorf("loads a map without naming it; refer to a map declared in the ELF by its name")
	}
	if _, ok := spec.Maps[name]; !ok {
		return fmt.Errorf("loads map %q, which the ELF does not declare", name)
	}
	return nil
}

// declaresKconfig reports whether the ELF has extern __kconfig variables.
func declaresKconfig(spec *ebpf.CollectionSpec) bool {
	if spec.Types == nil {
		return false
	}
	var ds *btf.Datasec
	return spec.Types.TypeByName(".kconfig", &ds) == nil
}
