package bpf

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
)

// This file checks the plugin dataflow analysis against an interpreter: what a
// register holds when a random program runs must be in the set the analysis
// computed for it at that instruction.

type flowValueKind int

const (
	flowScalar flowValueKind = iota
	flowMap
	flowStack
	flowCode
)

// flowValue is a register or stack slot at run time.
type flowValue struct {
	kind flowValueKind
	n    int // the map's bit, the depth of the frame, or the function
	off  int // offset into the frame
}

type flowFrame struct {
	fn    int
	slots [flowStackSlots]flowValue
}

// flowStop ends a run that does what the kernel would refuse, or takes long.
type flowStop struct{}

type flowMachine struct {
	flow   *pluginFlow
	states []flowState
	r      *rand.Rand
	frames []*flowFrame
	steps  int
	wrong  string
}

// covers reports whether the analysis allows for v where it computed o.
func (m *flowMachine) covers(o origin, v flowValue) bool {
	if v.kind == flowScalar || o.unknown() {
		return true
	}
	switch v.kind {
	case flowMap:
		return o.maps&(1<<v.n) != 0
	case flowStack:
		places, known := m.flow.stacks.places(o.stack)
		if !known {
			return true
		}
		for _, p := range places {
			if p.frame == m.frames[v.n].fn && p.off == v.off {
				return true
			}
		}
		return false
	}
	return o.code == anyCode || int(o.code) == v.n+1
}

func (m *flowMachine) slot(v flowValue, off int16) *flowValue {
	if v.kind != flowStack || v.n >= len(m.frames) {
		panic(flowStop{})
	}
	slot, ok := stackPlace{off: v.off}.slot(off)
	if !ok {
		panic(flowStop{})
	}
	return &m.frames[v.n].slots[slot]
}

func (m *flowMachine) check(pc int, regs *[flowRegisters]flowValue) {
	for i, v := range regs {
		if !m.covers(m.states[pc].regs[i], v) {
			m.wrong = fmt.Sprintf("instruction #%d: r%d holds %+v, the analysis has %+v", pc, i, v, m.states[pc].regs[i])
			panic(flowStop{})
		}
	}
}

// run executes the function at fn and returns its R0.
func (m *flowMachine) run(fn int, args ...flowValue) flowValue {
	if len(m.frames) == 8 {
		panic(flowStop{})
	}
	depth := len(m.frames)
	m.frames = append(m.frames, &flowFrame{fn: fn})
	defer func() { m.frames = m.frames[:depth] }()
	var regs [flowRegisters]flowValue
	copy(regs[asm.R1:asm.R6], args)
	regs[asm.R10] = flowValue{kind: flowStack, n: depth}

	for pc := fn; ; pc++ {
		if m.steps++; m.steps > 400 {
			panic(flowStop{})
		}
		m.check(pc, &regs)
		in := &m.flow.ins[pc]
		switch {
		case in.OpCode.JumpOp() == asm.Exit:
			if regs[asm.R0].kind == flowStack {
				panic(flowStop{})
			}
			return regs[asm.R0]
		case in.OpCode.JumpOp() == asm.Call:
			ret := m.call(pc, &regs)
			regs[asm.R0] = ret
			clear(regs[asm.R1:asm.R6])
		case in.OpCode.Class().IsJump():
			if m.taken(in, &regs) {
				target, _ := m.flow.jumpTarget(pc)
				pc = target - 1
			}
		default:
			m.step(pc, &regs)
		}
	}
}

func (m *flowMachine) taken(in *asm.Instruction, regs *[flowRegisters]flowValue) bool {
	if in.Constant != 0 {
		return m.r.Intn(2) == 0
	}
	zero := regs[in.Dst].kind == flowScalar && m.r.Intn(2) == 0
	return zero == (in.OpCode.JumpOp() == asm.JEq)
}

func (m *flowMachine) call(pc int, regs *[flowRegisters]flowValue) flowValue {
	in := &m.flow.ins[pc]
	if in.IsFunctionCall() {
		target, _, _ := m.flow.functionTarget(pc)
		return m.run(target, regs[asm.R1:asm.R6]...)
	}
	mapArg, callback, ctx := regs[asm.R1], regs[asm.R2], regs[asm.R3]
	switch asm.BuiltinFunc(in.Constant) {
	case asm.FnMapLookupElem:
		if mapArg.kind != flowMap {
			panic(flowStop{})
		}
		if m.r.Intn(4) > 0 {
			return mapArg
		}
	case asm.FnLoop:
		if callback.kind != flowCode {
			panic(flowStop{})
		}
		for range 2 {
			m.run(callback.n, flowValue{}, ctx)
		}
	case asm.FnForEachMapElem:
		if callback.kind != flowCode || mapArg.kind != flowMap {
			panic(flowStop{})
		}
		for range 2 {
			m.run(callback.n, mapArg, mapArg, mapArg, ctx)
		}
	}
	return flowValue{}
}

func (m *flowMachine) step(pc int, regs *[flowRegisters]flowValue) {
	in := &m.flow.ins[pc]
	switch in.OpCode.Class() {
	case asm.LdClass:
		regs[in.Dst] = flowValue{}
		if in.IsLoadFromMap() {
			regs[in.Dst] = flowValue{kind: flowMap, n: m.flow.bits[in.Reference()]}
		} else if in.IsLoadOfFunctionPointer() {
			target, _, _ := m.flow.functionTarget(pc)
			regs[in.Dst] = flowValue{kind: flowCode, n: target}
		}
	case asm.LdXClass:
		if regs[in.Src].kind == flowMap {
			regs[in.Dst] = flowValue{}
		} else {
			regs[in.Dst] = *m.slot(regs[in.Src], in.Offset)
		}
	case asm.StClass, asm.StXClass:
		m.store(in, regs)
	default:
		m.arithmetic(in, regs)
	}
}

func (m *flowMachine) store(in *asm.Instruction, regs *[flowRegisters]flowValue) {
	if regs[in.Dst].kind == flowMap {
		return
	}
	value := flowValue{}
	if in.OpCode.Class() == asm.StXClass {
		value = regs[in.Src]
	}
	// The kernel does not let a stack pointer into another frame.
	if value.kind == flowStack && regs[in.Dst].n != len(m.frames)-1 {
		panic(flowStop{})
	}
	*m.slot(regs[in.Dst], in.Offset) = value
}

func (m *flowMachine) arithmetic(in *asm.Instruction, regs *[flowRegisters]flowValue) {
	fromReg := in.OpCode.Source() == asm.RegSource
	dst, src := regs[in.Dst], regs[in.Src]
	switch {
	case in.OpCode.ALUOp() == asm.Mov && fromReg:
		dst = src
	case in.OpCode.ALUOp() == asm.Mov:
		dst = flowValue{}
	case fromReg: // an addition
		if dst.kind != flowScalar && src.kind != flowScalar {
			panic(flowStop{})
		}
		if dst.kind == flowScalar {
			dst = src
		}
		if dst.kind == flowStack {
			dst.off -= 8 * m.r.Intn(3)
		}
	case dst.kind == flowStack:
		dst.off += int(in.Constant)
	}
	regs[in.Dst] = dst
}

// randomFlowStep returns the instructions of one random step of function fn.
func randomFlowStep(r *rand.Rand, fn, funcs int, label func(int) string, steps int) asm.Instructions {
	reg := func() asm.Register { return asm.Register(r.Intn(10)) }
	off := func() int16 { return int16(-8 * (1 + r.Intn(3))) }
	mapName := func() string { return fmt.Sprintf("m%d", r.Intn(4)) }
	// callbackArg is a function's address, or one of two.
	callbackArg := func() asm.Instructions {
		first, second := fmt.Sprintf("f%d_0", fn+1+r.Intn(funcs-fn-1)), fmt.Sprintf("f%d_0", fn+1+r.Intn(funcs-fn-1))
		if r.Intn(3) > 0 {
			return asm.Instructions{loadFuncPtr(asm.R2, first)}
		}
		skip := asm.JNE.Imm(reg(), 1, "")
		skip.Offset = 2 // over the second load
		return asm.Instructions{loadFuncPtr(asm.R2, first), skip, loadFuncPtr(asm.R2, second)}
	}
	stackArg := func(dst asm.Register) asm.Instructions {
		return asm.Instructions{asm.Mov.Reg(dst, asm.RFP), asm.Add.Imm(dst, int32(off()))}
	}
	kind := r.Intn(24)
	if kind >= 18 && kind < 22 && fn+1 < funcs {
		callee := fmt.Sprintf("f%d_0", fn+1+r.Intn(funcs-fn-1))
		switch kind {
		case 20:
			return append(concat(stackArg(asm.R3), callbackArg()), asm.FnLoop.Call())
		case 21:
			return append(concat(stackArg(asm.R3), callbackArg()),
				asm.LoadMapPtr(asm.R1, 0).WithReference(mapName()), asm.FnForEachMapElem.Call())
		}
		return append(stackArg(asm.R1+asm.Register(r.Intn(3))), callToSymbol(callee))
	}
	switch {
	case kind < 3:
		return asm.Instructions{asm.StoreMem(asm.RFP, off(), reg(), asm.DWord)}
	case kind < 6:
		return asm.Instructions{asm.LoadMem(reg(), asm.RFP, off(), asm.DWord)}
	case kind < 8:
		return asm.Instructions{asm.LoadMem(reg(), reg(), off()+8, asm.DWord)}
	case kind < 10:
		return asm.Instructions{asm.StoreMem(reg(), off()+8, reg(), asm.DWord)}
	case kind < 12:
		return asm.Instructions{asm.Mov.Reg(reg(), reg())}
	case kind == 12:
		return asm.Instructions{asm.LoadMapPtr(reg(), 0).WithReference(mapName())}
	case kind == 13:
		return stackArg(reg())
	case kind == 14:
		return asm.Instructions{asm.Add.Reg(reg(), reg())}
	case kind == 15:
		return asm.Instructions{asm.LoadMapPtr(asm.R1, 0).WithReference(mapName()), asm.FnMapLookupElem.Call()}
	case kind == 16:
		return asm.Instructions{asm.JEq.Imm(reg(), 0, label(r.Intn(steps)))}
	case kind == 17:
		return asm.Instructions{asm.JNE.Imm(reg(), int32(r.Intn(2)), label(r.Intn(steps)))}
	}
	return asm.Instructions{clearSlot(off())}
}

func randomFlowProgram(r *rand.Rand) asm.Instructions {
	funcs := 2 + r.Intn(4)
	var out asm.Instructions
	for fn := range funcs {
		label := func(i int) string { return fmt.Sprintf("f%d_%d", fn, i) }
		steps := 10 + r.Intn(25)
		for i := range steps {
			step := randomFlowStep(r, fn, funcs, label, steps)
			step[0] = step[0].WithSymbol(label(i))
			out = append(out, step...)
		}
		out = append(out, asm.Return())
	}
	return out
}

func flowStates(f *pluginFlow) []flowState {
	states := make([]flowState, len(f.ins))
	f.visit(func(i int, _ asm.Instruction, st *flowState, _ bool) { states[i] = *st })
	return states
}

// runRandomly executes the program once and returns what the analysis missed.
func runRandomly(f *pluginFlow, states []flowState, r *rand.Rand) string {
	m := &flowMachine{flow: f, states: states, r: r}
	func() {
		defer func() {
			if e := recover(); e != nil {
				if _, stopped := e.(flowStop); !stopped {
					panic(e)
				}
			}
		}()
		m.run(0)
	}()
	return m.wrong
}

func TestPluginFlow_CoversEveryExecution(t *testing.T) {
	const programs = 2000
	refused := 0
	for seed := range int64(programs) {
		r := rand.New(rand.NewSource(seed))
		f, err := analyzePluginFlow(randomFlowProgram(r))
		if err != nil {
			// A callback that may be any function may be the running one.
			if !strings.Contains(err.Error(), "calls itself") {
				t.Fatalf("seed %d: %v", seed, err)
			}
			refused++
			continue
		}
		states := flowStates(f)
		for range 30 {
			if wrong := runRandomly(f, states, r); wrong != "" {
				t.Fatalf("seed %d: %s", seed, wrong)
			}
		}
		// Going over every block again must not change anything.
		f.enqueueAll()
		if err := f.run(); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		for i, st := range flowStates(f) {
			if st.regs != states[i].regs {
				t.Fatalf("seed %d: no fixed point at instruction #%d: %+v, then %+v", seed, i, states[i].regs, st.regs)
			}
		}
	}
	if refused > programs/2 {
		t.Errorf("%d of %d programs were refused, which leaves too few to check", refused, programs)
	}
	t.Logf("%d of %d programs refused", refused, programs)
}
