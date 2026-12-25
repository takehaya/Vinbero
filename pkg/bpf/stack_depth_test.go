package bpf

import (
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// stackChainLimit keeps every program's deepest bpf-to-bpf call chain at
// least one 32-byte step under the verifier's 512 (MAX_BPF_STACK); 448 would
// leave 64, but vinbero_main's L2 BUM chain takes 480. The room is for
// kernels before 6.1.191 and 6.6.14, which set a frame's depth from the
// fixed part of a variable-offset stack pointer alone (until the stable
// backports of "bpf: Fix accesses to uninit stack slots", bf32eaf5093d in
// 6.1.y and 0954982db828 in 6.6.y) and so can count a frame deeper than the
// object uses: the H.Encaps programs, a 480-byte chain here, were counted 544.
const stackChainLimit = 480

// TestBpfStackChainWithinLimit reads each program's frames from both committed
// objects and sums them along every call chain as check_max_stack_depth does:
// each frame rounded up to 32 bytes, and a subprogram with a tail call only
// below 256 bytes of caller frames. A frame is the deepest offset from r10
// its own instructions access or derive a pointer to (a pointer handed to a
// helper counts where it points). The test does not model the older kernels'
// count, which can exceed that by more than the margin: their result for
// the H.Encaps programs came from a callee's variable-offset read through a
// pointer into its caller's frame. Loading the objects on such a kernel is
// the only full check.
func TestBpfStackChainWithinLimit(t *testing.T) {
	for _, obj := range []string{"bpf_bpfel.o", "bpf_bpfeb.o"} {
		spec, err := ebpf.LoadCollectionSpec(obj)
		if err != nil {
			t.Fatal(err)
		}
		for name, prog := range spec.Programs {
			checkStackChain(t, obj+": "+name, prog.Instructions)
		}
	}
}

func checkStackChain(t *testing.T, name string, insns asm.Instructions) {
	depth, calls, tail := map[string]int{}, map[string][]string{}, map[string]bool{}
	fn, fp := "", map[asm.Register]int{}
	for _, ins := range insns {
		if s := ins.Symbol(); s != "" {
			fn, fp = s, map[asm.Register]int{}
		}
		op := ins.OpCode
		grow := func(off int) { depth[fn] = max(depth[fn], -off) }
		switch {
		case ins.IsFunctionCall():
			if !slices.Contains(calls[fn], ins.Reference()) {
				calls[fn] = append(calls[fn], ins.Reference())
			}
		case ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnTailCall:
			tail[fn] = true
		case op.Class().IsLoad() && op.Mode() == asm.MemMode:
			if base, ok := fp[ins.Src]; ok || ins.Src == asm.RFP {
				grow(base + int(ins.Offset))
			}
			delete(fp, ins.Dst)
		case op.Class().IsStore() && op.Mode() == asm.MemMode:
			if base, ok := fp[ins.Dst]; ok || ins.Dst == asm.RFP {
				grow(base + int(ins.Offset))
			}
		case op.Class().IsALU() && op.ALUOp() == asm.Mov && op.Source() == asm.RegSource && ins.Src == asm.RFP:
			fp[ins.Dst] = 0
		case op.Class().IsALU() && op.ALUOp() == asm.Mov && op.Source() == asm.RegSource && hasKey(fp, ins.Src):
			fp[ins.Dst] = fp[ins.Src]
		case op.Class().IsALU() && op.ALUOp() == asm.Add && op.Source() == asm.ImmSource && hasKey(fp, ins.Dst):
			fp[ins.Dst] += int(ins.Constant)
			grow(fp[ins.Dst])
		case op.Class().IsALU() || op.Class().IsLoad():
			delete(fp, ins.Dst)
		}
	}
	var walk func(fn string, above int, path []string)
	walk = func(fn string, above int, path []string) {
		if len(path) > 0 && tail[fn] && above >= 256 {
			t.Errorf("%s: tail call in %s below %d bytes of frames %v", name, fn, above, path)
		}
		total := above + (max(depth[fn], 1)+31)/32*32
		path = append(path, fn)
		if total > stackChainLimit {
			t.Errorf("%s: call chain %v needs %d stack bytes, over %d (verifier limit 512)", name, path, total, stackChainLimit)
		}
		for _, c := range calls[fn] {
			walk(c, total, path)
		}
	}
	walk(insns[0].Symbol(), 0, nil)
}

func hasKey(m map[asm.Register]int, k asm.Register) bool { _, ok := m[k]; return ok }
