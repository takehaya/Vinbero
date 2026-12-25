package bpf

import (
	"fmt"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// sharedNameSpec is BTF with a .kconfig Datasec and a kfunc k, each with as
// many flavours as a plugin ELF may have. Each lookup of either name goes
// over all of them.
func sharedNameSpec(t *testing.T) *btf.Spec {
	t.Helper()
	u32 := &btf.Int{Name: "u32", Size: 4}
	types := []btf.Type{
		&btf.Datasec{Name: ".kconfig", Size: 8},
		ksyms(&btf.Func{Name: "k", Type: &btf.FuncProto{Return: u32}, Linkage: btf.ExternFunc}),
	}
	types = append(types, sharedNameTypes(".kconfig", maxPluginSharedTypeName-1)...)
	types = append(types, sharedNameTypes("k", maxPluginSharedTypeName-1)...)
	return buildBTFSpec(t, types)
}

// The validator looks up a name of the plugin's BTF once, however many
// instructions refer to it: once per instruction, an ELF with as many
// flavours of the name as it may have held the validation for minutes.
func TestValidatePlugin_LooksUpEachBTFNameOnce(t *testing.T) {
	const n = 40000
	types := sharedNameSpec(t)
	spec := &ebpf.CollectionSpec{Types: types, Maps: map[string]*ebpf.MapSpec{}}

	kconfig := make(asm.Instructions, 0, n+1)
	for range n {
		kconfig = append(kconfig, asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R1, Src: asm.PseudoMapValue})
	}
	kconfig = append(kconfig, asm.Return())
	start := time.Now()
	if err := checkMapReferences(spec, &ebpf.ProgramSpec{Name: "p", Instructions: kconfig}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("%d loads of a .kconfig variable took %v", n, took)
	}

	kfuncs := make(asm.Instructions, 0, n/4+2)
	for range n / 4 {
		kfuncs = append(kfuncs, kfuncCall("k"))
	}
	kfuncs = append(kfuncs, asm.Mov.Imm(asm.R0, 0), asm.Return())
	start = time.Now()
	if err := checkROWrites(&ebpf.ProgramSpec{Name: "p", Instructions: kfuncs}, spec, roSet()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("%d calls of a kfunc took %v", n/4, took)
	}

	// Each call to its own flavour of k: every name is new, and each lookup
	// by name would still go over all the flavours of k. The analysis of so
	// many calls takes a while of its own with the race detector and atomic
	// coverage, so it is compared with the same calls on BTF that has k once.
	flavours := make(asm.Instructions, 0, n/4+2)
	for i := range n / 4 {
		flavours = append(flavours, kfuncCall(fmt.Sprintf("k___%d", i)))
	}
	flavours = append(flavours, asm.Mov.Imm(asm.R0, 0), asm.Return())
	analyze := func(types *btf.Spec) time.Duration {
		start := time.Now()
		coll := &ebpf.CollectionSpec{Types: types, Maps: map[string]*ebpf.MapSpec{}}
		if err := checkROWrites(&ebpf.ProgramSpec{Name: "p", Instructions: flavours}, coll, roSet()); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	single := buildBTFSpec(t, []btf.Type{
		ksyms(&btf.Func{Name: "k", Type: &btf.FuncProto{Return: &btf.Int{Name: "u32", Size: 4}}, Linkage: btf.ExternFunc}),
	})
	alone := analyze(single)
	if took := analyze(types); took > 3*alone+200*time.Millisecond {
		t.Errorf("%d calls of kfuncs of different names took %v, and %v on BTF without shared names", n/4, took, alone)
	}
}

// ksyms is the .ksyms Datasec of an ELF that calls the kfuncs fns.
func ksyms(fns ...*btf.Func) *btf.Datasec {
	ds := &btf.Datasec{Name: ".ksyms"}
	for _, fn := range fns {
		ds.Vars = append(ds.Vars, btf.VarSecinfo{Type: fn})
	}
	return ds
}

// A kfunc's prototype is that of the function of its full name, flavour
// included, in .ksyms, which the loader checks against the kernel's. A
// function of that name elsewhere in the BTF is not it, and a name declared
// twice has none.
func TestKfuncPrototypes(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	fn := func(name string, params int) *btf.Func {
		p := &btf.FuncProto{Return: u32}
		for range params {
			p.Params = append(p.Params, btf.FuncParam{Name: "arg", Type: u32})
		}
		return &btf.Func{Name: name, Type: p, Linkage: btf.ExternFunc}
	}
	types := buildBTFSpec(t, []btf.Type{
		fn("decoy", 0),
		fn("elsewhere", 1),
		ksyms(fn("k___old", 1), fn("k___new", 2), fn("k", 3), fn("twice", 1), fn("twice", 2), fn("decoy", 2)),
		fn("decoy", 0),
	})
	f := &pluginFlow{coll: &ebpf.CollectionSpec{Types: types}}
	for name, params := range map[string]int{"k": 3, "k___old": 1, "k___new": 2, "decoy": 2, "twice": -1, "elsewhere": -1, "absent": -1} {
		got := f.kfuncPrototype(name)
		switch {
		case params < 0 && got != nil:
			t.Errorf("%s: prototype %v, want none", name, got)
		case params >= 0 && (got == nil || len(got.Params) != params):
			t.Errorf("%s: prototype %v, want one of %d parameters", name, got, params)
		}
	}
}
