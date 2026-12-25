package bpf

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// This file checks the plugin dataflow analysis against an interpreter: what a
// register holds when a random program runs must be in the set the analysis
// computed for it at that instruction. The interpreter keeps every number it
// computes and follows branches by them, as the kernel does, so a branch that
// the analysis takes for one that is never taken shows. It resolves jumps and
// calls on its own, so that a mistake in the analysis there shows too.

type flowValueKind int

const (
	flowUninit flowValueKind = iota // not initialised: no program may read it
	flowScalar                      // the number num
	flowCtx                         // the context, a pointer the analysis does not follow
	flowMap                         // a pointer into the map with bit n
	flowStack                       // the frame at depth n, at off
	flowCode                        // the function at instruction n
)

// flowValue is a register or stack slot at run time.
type flowValue struct {
	kind flowValueKind
	n    int
	off  int
	num  int64
}

func scalar(n int64) flowValue { return flowValue{kind: flowScalar, num: n} }

func (v flowValue) pointer() bool { return v.kind > flowScalar }

type flowFrame struct {
	fn    int
	slots [flowStackSlots]flowValue
}

// flowStop ends a run that does what the kernel would refuse, or takes long.
type flowStop struct{}

func stop() { panic(flowStop{}) }

// flowLayout finds the instructions that jumps and calls go to, apart from
// pluginFlow.
type flowLayout struct {
	ins     asm.Instructions
	raw     []int
	byRaw   map[int]int
	symbols map[string]int
}

func newFlowLayout(ins asm.Instructions) *flowLayout {
	l := &flowLayout{ins: ins, raw: make([]int, len(ins)), byRaw: make(map[int]int), symbols: make(map[string]int)}
	at := 0
	for i := range ins {
		l.raw[i], l.byRaw[at] = at, i
		if sym := ins[i].Symbol(); sym != "" {
			if _, dup := l.symbols[sym]; !dup {
				l.symbols[sym] = i
			}
		}
		at += int(ins[i].Size() / asm.InstructionSize)
	}
	return l
}

// target returns the instruction that the jump, call or function address at i
// refers to: by its symbol while the offset is the -1 placeholder, else by
// the offset from the instruction after i.
func (l *flowLayout) target(i int) int {
	in := &l.ins[i]
	delta := int64(in.Offset)
	switch {
	case in.IsFunctionReference():
		delta = in.Constant
	case in.OpCode.JumpOp() == asm.Ja && in.OpCode.Class() == asm.Jump32Class:
		delta = in.Constant
	}
	if in.Reference() != "" && delta == -1 {
		target, ok := l.symbols[in.Reference()]
		if !ok {
			stop()
		}
		return target
	}
	target, ok := l.byRaw[l.raw[i]+1+int(delta)]
	if !ok {
		stop()
	}
	return target
}

type flowMachine struct {
	flow   *pluginFlow
	layout *flowLayout
	states []flowState
	r      *rand.Rand
	frames []*flowFrame
	steps  int
	// body marks the instructions of the random steps, after the ones that
	// give the registers their first values; bodySteps counts their runs.
	body      []bool
	bodySteps int
	wrong     string
	// trace, when set, records every instruction the outermost function runs.
	trace *[]flowRecord
}

// flowRecord is one instruction that a run executed: the registers before it,
// whether it jumped, and what a call returned.
type flowRecord struct {
	pc    int
	regs  [flowRegisters]flowValue
	taken bool
	ret   flowValue
}

// anyNumber is a number that the program got from somewhere the analysis does
// not follow.
func (m *flowMachine) anyNumber() flowValue {
	return scalar([]int64{0, 1, 2, -1, 8, -8, -16, 1 << 32}[m.r.Intn(8)])
}

// covers reports whether the analysis allows for v where it computed o.
func (m *flowMachine) covers(o origin, v flowValue) bool {
	if v.kind == flowUninit || o.unknown() {
		return true
	}
	switch v.kind {
	case flowScalar:
		return o.flags&(originOther|originScalar) != 0 || o.flags&originNumber != 0 && int64(o.num) == v.num
	case flowCtx:
		return o.flags&originOther != 0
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
	return o.code&anyCode != 0 || o.code&m.flow.codeBits[v.n] != 0
}

// slot returns the stack slot that the byte at v plus off is in.
func (m *flowMachine) slot(v flowValue, off int16, size asm.Size) *flowValue {
	if v.kind != flowStack || v.n >= len(m.frames) {
		stop()
	}
	at := v.off + int(off) + 8*flowStackSlots
	if at < 0 || at+size.Sizeof() > 8*flowStackSlots || at/8 != (at+size.Sizeof()-1)/8 {
		stop()
	}
	return &m.frames[v.n].slots[at/8]
}

func (m *flowMachine) check(pc int, regs *[flowRegisters]flowValue) {
	for i, v := range regs {
		if !m.covers(m.states[pc].regs[i], v) {
			m.wrong = fmt.Sprintf("instruction #%d: r%d holds %+v, the analysis has %+v", pc, i, v, m.states[pc].regs[i])
			stop()
		}
	}
}

func (m *flowMachine) read(v flowValue) flowValue {
	if v.kind == flowUninit {
		stop()
	}
	return v
}

// run executes the function at fn and returns its R0.
func (m *flowMachine) run(fn int, args ...flowValue) flowValue {
	if len(m.frames) == 8 {
		stop()
	}
	depth := len(m.frames)
	frame := &flowFrame{fn: fn}
	for i := range frame.slots {
		frame.slots[i] = m.anyNumber()
	}
	m.frames = append(m.frames, frame)
	defer func() { m.frames = m.frames[:depth] }()
	var regs [flowRegisters]flowValue
	copy(regs[asm.R1:asm.R6], args)
	regs[asm.R10] = flowValue{kind: flowStack, n: depth}

	for pc := fn; ; pc++ {
		if m.steps++; m.steps > 400 || pc >= len(m.flow.ins) {
			stop()
		}
		if m.body != nil && m.body[pc] {
			m.bodySteps++
		}
		m.check(pc, &regs)
		var rec *flowRecord
		if m.trace != nil && depth == 0 {
			*m.trace = append(*m.trace, flowRecord{pc: pc, regs: regs})
			rec = &(*m.trace)[len(*m.trace)-1]
		}
		in := &m.flow.ins[pc]
		switch {
		case in.OpCode.JumpOp() == asm.Exit:
			if ret := m.read(regs[asm.R0]); ret.kind != flowStack {
				return ret
			}
			stop()
		case in.OpCode.JumpOp() == asm.Call:
			ret := m.call(pc, &regs)
			clear(regs[asm.R1:asm.R6])
			regs[asm.R0] = ret
			if rec != nil {
				rec.ret = ret
			}
		case in.OpCode.Class().IsJump():
			if m.taken(in, &regs) {
				pc = m.layout.target(pc) - 1
				if rec != nil {
					rec.taken = true
				}
			}
		default:
			m.step(pc, &regs)
		}
	}
}

// taken decides a jump by the values it compares.
func (m *flowMachine) taken(in *asm.Instruction, regs *[flowRegisters]flowValue) bool {
	op := in.OpCode.JumpOp()
	if op == asm.Ja {
		return true
	}
	a, b := m.read(regs[in.Dst]), scalar(int64(int32(in.Constant)))
	if in.OpCode.Source() == asm.RegSource {
		b = m.read(regs[in.Src])
	}
	if a.kind == flowScalar && b.kind == flowScalar {
		return compareValues(op, in.OpCode.Class() == asm.Jump32Class, a.num, b.num)
	}
	// A pointer is a kernel address, which none of the numbers here is.
	if (op == asm.JEq || op == asm.JNE) && a.pointer() != b.pointer() {
		return op == asm.JNE
	}
	return m.r.Intn(2) == 0
}

func compareValues(op asm.JumpOp, narrow bool, x, y int64) bool {
	if narrow {
		x, y = int64(int32(x)), int64(int32(y))
	}
	ux, uy := uint64(x), uint64(y)
	if narrow {
		ux, uy = uint64(uint32(x)), uint64(uint32(y))
	}
	return map[asm.JumpOp]bool{
		asm.JEq: ux == uy, asm.JNE: ux != uy, asm.JGT: ux > uy, asm.JGE: ux >= uy,
		asm.JLT: ux < uy, asm.JLE: ux <= uy, asm.JSet: ux&uy != 0,
		asm.JSGT: x > y, asm.JSGE: x >= y, asm.JSLT: x < y, asm.JSLE: x <= y,
	}[op]
}

func (m *flowMachine) call(pc int, regs *[flowRegisters]flowValue) flowValue {
	in := &m.flow.ins[pc]
	if in.IsFunctionCall() {
		return m.run(m.layout.target(pc), regs[asm.R1:asm.R6]...)
	}
	mapArg, callback, ctx := regs[asm.R1], regs[asm.R2], regs[asm.R3]
	switch asm.BuiltinFunc(in.Constant) {
	case asm.FnMapLookupElem, asm.FnRingbufReserve:
		if mapArg.kind != flowMap {
			stop()
		}
		if m.r.Intn(4) > 0 {
			return mapArg
		}
		return scalar(0)
	case asm.FnLoop:
		if callback.kind != flowCode {
			stop()
		}
		for i := range m.r.Intn(3) {
			m.callback(callback.n, scalar(int64(i)), m.read(ctx))
		}
	case asm.FnForEachMapElem:
		if callback.kind != flowCode || mapArg.kind != flowMap {
			stop()
		}
		for range m.r.Intn(3) {
			m.callback(callback.n, mapArg, mapArg, mapArg, m.read(ctx))
		}
	case asm.FnXdpLoadBytes:
		// It writes R4 bytes from R3 on, or fails without writing.
		buf, size := regs[asm.R3], regs[asm.R4]
		if buf.kind != flowStack || size.kind != flowScalar || size.num <= 0 {
			stop()
		}
		if m.r.Intn(4) > 0 {
			for b := range size.num {
				*m.slot(buf, int16(b), asm.Byte) = m.anyNumber()
			}
		}
	}
	return m.anyNumber()
}

// callback runs a function that a helper calls. The kernel wants a number back.
func (m *flowMachine) callback(fn int, args ...flowValue) {
	if ret := m.run(fn, args...); ret.kind != flowScalar {
		stop()
	}
}

func (m *flowMachine) step(pc int, regs *[flowRegisters]flowValue) {
	in := &m.flow.ins[pc]
	switch in.OpCode.Class() {
	case asm.LdClass:
		regs[in.Dst] = scalar(in.Constant)
		if in.IsLoadFromMap() {
			regs[in.Dst] = flowValue{kind: flowMap, n: m.flow.bits[loadedMap(in)]}
		} else if in.IsLoadOfFunctionPointer() {
			regs[in.Dst] = flowValue{kind: flowCode, n: m.layout.target(pc)}
		}
	case asm.LdXClass:
		regs[in.Dst] = m.load(in, m.read(regs[in.Src]))
	case asm.StClass, asm.StXClass:
		m.store(in, regs)
	default:
		m.arithmetic(in, regs)
	}
}

// load reads memory. What a map or the context holds is a number to the kernel,
// and so is a slot read other than as the 8 bytes stored to it.
func (m *flowMachine) load(in *asm.Instruction, from flowValue) flowValue {
	switch from.kind {
	case flowMap, flowCtx:
		return m.anyNumber()
	case flowStack:
		held := *m.slot(from, in.Offset, in.OpCode.Size())
		if in.OpCode.Size() != asm.DWord || (from.off+int(in.Offset))%8 != 0 {
			return m.anyNumber()
		}
		return held
	}
	stop()
	return flowValue{}
}

func (m *flowMachine) store(in *asm.Instruction, regs *[flowRegisters]flowValue) {
	to := m.read(regs[in.Dst])
	value := scalar(int64(int32(in.Constant)))
	if in.OpCode.Class() == asm.StXClass {
		value = m.read(regs[in.Src])
	}
	switch to.kind {
	case flowMap, flowCtx:
		return
	case flowStack:
	default:
		stop()
	}
	// The kernel does not let a stack pointer into another frame.
	if value.kind == flowStack && to.n != len(m.frames)-1 {
		stop()
	}
	slot := m.slot(to, in.Offset, in.OpCode.Size())
	if in.OpCode.Size() != asm.DWord || (to.off+int(in.Offset))%8 != 0 {
		// Part of a slot: what it held is a number from now on.
		value = m.anyNumber()
	}
	*slot = value
}

func (m *flowMachine) arithmetic(in *asm.Instruction, regs *[flowRegisters]flowValue) {
	if in.OpCode.ALUOp() == asm.Swap {
		regs[in.Dst] = m.swap(in, m.read(regs[in.Dst]))
		return
	}
	src := scalar(int64(int32(in.Constant)))
	if in.OpCode.Source() == asm.RegSource {
		src = m.read(regs[in.Src])
	}
	op := in.OpCode.ALUOp()
	if op != asm.Mov {
		regs[in.Dst] = m.read(regs[in.Dst])
	}
	dst := regs[in.Dst]
	switch {
	case op != asm.Mov && dst.kind == flowScalar && src.kind == flowScalar:
		dst = m.compute(in, dst.num, src.num)
	case in.OpCode.Class() == asm.ALUClass:
		dst = m.anyNumber()
		if op == asm.Mov && src.kind == flowScalar {
			dst = scalar(int64(uint32(src.num)))
		}
	case op == asm.Mov:
		dst = src
	case op == asm.Add:
		dst = m.add(dst, src, 1)
	case op == asm.Sub:
		dst = m.sub(dst, src)
	case dst.pointer():
		stop()
	default:
		dst = m.anyNumber()
	}
	regs[in.Dst] = dst
}

// compute returns what the ALU instruction in makes of the numbers dst and src.
// A 32-bit instruction works on 32-bit numbers and zero-extends the result.
func (m *flowMachine) compute(in *asm.Instruction, dst, src int64) flowValue {
	if in.OpCode.Class() == asm.ALUClass {
		a, b := uint32(dst), uint32(src)
		var r uint32
		switch in.OpCode.ALUOp() {
		case asm.Add:
			r = a + b
		case asm.Sub:
			r = a - b
		case asm.Mul:
			r = a * b
		case asm.Or:
			r = a | b
		case asm.And:
			r = a & b
		case asm.Xor:
			r = a ^ b
		case asm.Neg:
			r = -a
		case asm.LSh, asm.RSh, asm.ArSh:
			if b > 31 {
				return m.anyNumber()
			}
			r = [...]uint32{a << b, a >> b, uint32(int32(a) >> b)}[shiftKind(in.OpCode.ALUOp())]
		case asm.Div:
			if b != 0 {
				r = a / b
			}
		case asm.Mod:
			r = a
			if b != 0 {
				r = a % b
			}
		default:
			return m.anyNumber()
		}
		return scalar(int64(r))
	}
	a, b := uint64(dst), uint64(src)
	var r uint64
	switch in.OpCode.ALUOp() {
	case asm.Add:
		r = a + b
	case asm.Sub:
		r = a - b
	case asm.Mul:
		r = a * b
	case asm.Or:
		r = a | b
	case asm.And:
		r = a & b
	case asm.Xor:
		r = a ^ b
	case asm.Neg:
		r = -a
	case asm.LSh, asm.RSh, asm.ArSh:
		if b > 63 {
			return m.anyNumber()
		}
		r = [...]uint64{a << b, a >> b, uint64(int64(a) >> b)}[shiftKind(in.OpCode.ALUOp())]
	case asm.Div:
		if b != 0 {
			r = a / b
		}
	case asm.Mod:
		r = a
		if b != 0 {
			r = a % b
		}
	default:
		return m.anyNumber()
	}
	return scalar(int64(r))
}

// swap returns what the byte-order instruction in makes of v: the number whose
// bytes in the host's order are those of v in the order in names (the
// other order for the swap of an ALU64 instruction), as many as its width.
// The kernel makes a number of a pointer too.
func (m *flowMachine) swap(in *asm.Instruction, v flowValue) flowValue {
	if v.kind != flowScalar {
		return m.anyNumber()
	}
	// BPF_TO_BE is bit 0x08 of the opcode, read here from the raw byte and
	// not through cilium/ebpf's accessors that the analysis uses.
	var order binary.ByteOrder = binary.LittleEndian
	if uint8(in.OpCode)&0x08 != 0 {
		order = binary.BigEndian
	}
	if in.OpCode.Class() == asm.ALU64Class {
		order = binary.BigEndian
		if binary.NativeEndian.Uint16([]byte{0, 1}) == 1 {
			order = binary.LittleEndian
		}
	}
	b := make([]byte, 8)
	switch in.Constant {
	case 16:
		order.PutUint16(b, uint16(v.num))
		return scalar(int64(binary.NativeEndian.Uint16(b)))
	case 32:
		order.PutUint32(b, uint32(v.num))
		return scalar(int64(binary.NativeEndian.Uint32(b)))
	case 64:
		order.PutUint64(b, uint64(v.num))
		return scalar(int64(binary.NativeEndian.Uint64(b)))
	}
	stop()
	return flowValue{}
}

// randomSwap is a byte-order instruction of a random kind and width.
func randomSwap(r *rand.Rand, dst asm.Register) asm.Instruction {
	size := []asm.Size{asm.Half, asm.Word, asm.DWord}[r.Intn(3)]
	if r.Intn(3) == 0 {
		return asm.BSwap(dst, size)
	}
	return asm.HostTo([]asm.Endianness{asm.LE, asm.BE}[r.Intn(2)], dst, size)
}

// shiftKind is 0 for a left shift, 1 for a logical right shift and 2 for an
// arithmetic one.
func shiftKind(op asm.ALUOp) int {
	return map[asm.ALUOp]int{asm.LSh: 0, asm.RSh: 1, asm.ArSh: 2}[op]
}

// add returns a + sign*b. The kernel does not add two pointers, nor to the
// address of a function.
func (m *flowMachine) add(a, b flowValue, sign int64) flowValue {
	if b.pointer() {
		a, b = b, a
	}
	switch {
	case b.pointer() || a.kind == flowCode:
		stop()
	case a.kind == flowScalar:
		return scalar(a.num + sign*b.num)
	case a.kind == flowStack:
		a.off += int(sign * b.num)
	}
	return a
}

// sub returns a - b. A pointer minus another is a number.
func (m *flowMachine) sub(a, b flowValue) flowValue {
	switch {
	case !b.pointer():
		return m.add(a, b, -1)
	case !a.pointer():
		stop()
	case a.kind == flowStack && b.kind == flowStack && a.n == b.n:
		return scalar(int64(a.off - b.off))
	}
	return m.anyNumber()
}

// randomFlowStep returns the instructions of one random step of function fn.
func randomFlowStep(r *rand.Rand, fn, funcs int, label func(int) string, steps int) asm.Instructions {
	reg := func() asm.Register { return asm.Register(r.Intn(10)) }
	off := func() int16 { return int16(-8 * (1 + r.Intn(3))) }
	mapName := func() string { return fmt.Sprintf("m%d", r.Intn(4)) }
	later := func() string { return fmt.Sprintf("f%d_start", fn+1+r.Intn(funcs-fn-1)) }
	// callbackArg is a function's address, or one of two, or whatever a
	// register holds.
	callbackArg := func() asm.Instructions {
		switch r.Intn(4) {
		case 0:
			skip := asm.JNE.Imm(reg(), 1, "")
			skip.Offset = 2 // over the second load
			return asm.Instructions{loadFuncPtr(asm.R2, later()), skip, loadFuncPtr(asm.R2, later())}
		case 1:
			return asm.Instructions{asm.Mov.Reg(asm.R2, reg())}
		}
		return asm.Instructions{loadFuncPtr(asm.R2, later())}
	}
	stackArg := func(dst asm.Register) asm.Instructions {
		return asm.Instructions{asm.Mov.Reg(dst, asm.RFP), asm.Add.Imm(dst, int32(off()))}
	}
	jumpOps := []asm.JumpOp{asm.JEq, asm.JNE, asm.JGT, asm.JSLT, asm.JSet}
	if r.Intn(12) == 0 {
		return asm.Instructions{randomALU(r, reg())}
	}
	kind := r.Intn(36)
	if kind >= 30 && fn+1 < funcs {
		switch kind {
		case 30:
			return append(concat(stackArg(asm.R3), callbackArg()), asm.FnLoop.Call())
		case 31:
			return append(concat(stackArg(asm.R3), callbackArg()),
				asm.LoadMapPtr(asm.R1, 0).WithReference(mapName()), asm.FnForEachMapElem.Call())
		case 32:
			return asm.Instructions{loadFuncPtr(reg(), later())}
		case 33:
			return concat(passArgs(r), asm.Instructions{asm.Mov.Imm(asm.R1+asm.Register(r.Intn(3)), int32(r.Intn(2))), callToSymbol(later())})
		case 34:
			// A helper that writes the stack as far as its length says.
			return append(stackArg(asm.R3), asm.Mov.Imm(asm.R4, int32(4*(1+r.Intn(4)))), asm.FnXdpLoadBytes.Call())
		}
		return concat(passArgs(r), stackArg(asm.R1+asm.Register(r.Intn(3))), asm.Instructions{callToSymbol(later())})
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
	case kind < 20:
		return asm.Instructions{asm.Mov.Imm(reg(), int32(r.Intn(3)-1))}
	case kind == 20:
		return asm.Instructions{asm.Sub.Reg(reg(), reg())}
	case kind == 21:
		// A part of a slot, through the frame or another pointer.
		return asm.Instructions{asm.StoreImm([]asm.Register{asm.RFP, reg()}[r.Intn(2)], off()+int16(4*r.Intn(2)), 7, asm.Word)}
	case kind == 22:
		op := jumpOps[r.Intn(len(jumpOps))]
		return asm.Instructions{op.Reg(reg(), reg(), label(r.Intn(steps)))}
	case kind == 23:
		op := jumpOps[r.Intn(len(jumpOps))]
		return asm.Instructions{op.Imm32(reg(), int32(r.Intn(3)), label(r.Intn(steps)))}
	case kind == 24:
		return asm.Instructions{asm.LoadMapPtr(asm.R1, 0).WithReference(mapName()), asm.Mov.Imm(asm.R2, 8),
			asm.Mov.Imm(asm.R3, 0), asm.FnRingbufReserve.Call()}
	case kind == 25:
		// The value of the __kconfig variables, whose map has no name.
		return asm.Instructions{asm.LoadMapValue(reg(), 0, 0)}
	case kind == 26:
		return asm.Instructions{asm.Add.Imm(reg(), int32(8*(r.Intn(3)-1)))}
	case kind == 27:
		return asm.Instructions{asm.Mov.Imm32(reg(), int32(r.Intn(2)))}
	case kind == 28:
		// A return on one side of a branch: the kernel refuses code that
		// nothing reaches.
		skip := asm.JEq.Imm(reg(), 0, "")
		skip.Offset = 2
		return asm.Instructions{skip, asm.Mov.Reg(asm.R0, reg()), asm.Return()}
	case kind == 29 && r.Intn(2) == 0:
		// A kfunc whose prototype in flowKfuncs returns an integer.
		return asm.Instructions{kfuncCall("count_it")}
	case kind == 29:
		return asm.Instructions{asm.LoadImm(reg(), []int64{0, 1, 1 << 32, -1}[r.Intn(4)], asm.DWord)}
	}
	return asm.Instructions{clearSlot(off())}
}

// flowKfuncs is an ELF that declares the kfunc count_it, which returns an
// integer, for the random programs to call.
func flowKfuncs(t *testing.T) *ebpf.CollectionSpec {
	u64 := &btf.Int{Name: "u64", Size: 8}
	return &ebpf.CollectionSpec{Types: buildBTFSpec(t, []btf.Type{
		ksyms(&btf.Func{Name: "count_it", Type: &btf.FuncProto{Return: u64}, Linkage: btf.ExternFunc}),
	})}
}

// randomALU is an operation on dst of 32 or 64 bits with a constant or a
// register, which may be one that only gives numbers.
func randomALU(r *rand.Rand, dst asm.Register) asm.Instruction {
	ops := []asm.ALUOp{asm.Mul, asm.Or, asm.And, asm.Xor, asm.LSh, asm.RSh, asm.ArSh, asm.Div, asm.Mod, asm.Neg, asm.Add, asm.Sub}
	if r.Intn(len(ops)+1) == 0 {
		return randomSwap(r, dst)
	}
	op := ops[r.Intn(len(ops))]
	imm := []int32{0, 1, 2, 3, 31, 32, 63, -1, 0x7fffffff}[r.Intn(9)]
	var in asm.Instruction
	switch r.Intn(4) {
	case 0:
		in = op.Imm(dst, imm)
	case 1:
		in = op.Imm32(dst, imm)
	case 2:
		in = op.Reg(dst, asm.Register(r.Intn(10)))
	default:
		in = op.Reg32(dst, asm.Register(r.Intn(10)))
	}
	return in
}

// passArgs gives the argument registers of a call values from those that a
// call keeps, which the kernel requires before a function reads them.
func passArgs(r *rand.Rand) asm.Instructions {
	var out asm.Instructions
	for arg := asm.R1; arg <= asm.R5; arg++ {
		out = append(out, asm.Mov.Reg(arg, asm.R6+asm.Register(r.Intn(4))))
	}
	return out
}

// randomStart gives the registers r values to start with: a number, a map, or
// a place in the frame.
func randomStart(r *rand.Rand, regs ...asm.Register) asm.Instructions {
	var out asm.Instructions
	for _, reg := range regs {
		switch r.Intn(3) {
		case 0:
			out = append(out, asm.Mov.Imm(reg, int32(r.Intn(3))))
		case 1:
			out = append(out, asm.LoadMapPtr(reg, 0).WithReference(fmt.Sprintf("m%d", r.Intn(4))))
		default:
			out = append(out, asm.Mov.Reg(reg, asm.RFP), asm.Add.Imm(reg, int32(-8*(1+r.Intn(3)))))
		}
	}
	return out
}

func randomFlowProgram(r *rand.Rand) asm.Instructions {
	funcs := 2 + r.Intn(4)
	var out asm.Instructions
	for fn := range funcs {
		label := func(i int) string { return fmt.Sprintf("f%d_%d", fn, i) }
		start := randomStart(r, asm.R0, asm.R6, asm.R7, asm.R8, asm.R9)
		if fn == 0 {
			start = concat(start, randomStart(r, asm.R2, asm.R3, asm.R4, asm.R5))
		}
		start[0] = start[0].WithSymbol(fmt.Sprintf("f%d_start", fn))
		out = append(out, start...)
		steps := 10 + r.Intn(25)
		for i := range steps {
			step := randomFlowStep(r, fn, funcs, label, steps)
			step[0] = step[0].WithSymbol(label(i))
			out = append(out, step...)
		}
		out = append(out, asm.Mov.Imm(asm.R0, int32(r.Intn(2))), asm.Return())
	}
	return out
}

func flowStates(f *pluginFlow) []flowState {
	states := make([]flowState, len(f.ins))
	f.visit(func(i int, _ asm.Instruction, st *flowState, _ bool) { states[i] = *st })
	return states
}

// imprecise returns where the analysis gave up on a value although the program
// has nothing it cannot follow: no value from memory it does not know, fewer
// functions whose address it takes than it tells apart, and only functions it
// sees every call of (none is detached) and sees return from the first call
// on. A call that the analysis does not see return, as when the constants it
// passes make the function loop, gets a return value that can be anything
// (returnFromAll). checked is false for a program that is not such.
func imprecise(f *pluginFlow, states []flowState) (lost string, checked bool) {
	if f.unseenReturns > 0 {
		return "", false
	}
	for _, fn := range f.funcs {
		if fn.detached {
			return "", false
		}
	}
	for i, st := range states {
		if f.owner[i] < 0 {
			continue
		}
		for r, o := range st.regs {
			if o.unknown() || o.code&anyCode != 0 {
				return fmt.Sprintf("instruction #%d: r%d is %+v, which can be anything", i, r, o), true
			}
		}
	}
	return "", true
}

// runRandomly executes the program once and returns what the analysis missed.
func runRandomly(f *pluginFlow, states []flowState, r *rand.Rand) (wrong string, ran int) {
	m := &flowMachine{flow: f, layout: newFlowLayout(f.ins), states: states, r: r, body: randomBody(f.ins)}
	func() {
		defer func() {
			if e := recover(); e != nil {
				if _, stopped := e.(flowStop); !stopped {
					panic(e)
				}
			}
		}()
		m.run(0, flowValue{kind: flowCtx})
	}()
	return m.wrong, m.bodySteps
}

// randomBody marks the instructions of a randomFlowProgram from the first
// random step of each function ("f<n>_0") to the start of the next one.
func randomBody(ins asm.Instructions) []bool {
	body := make([]bool, len(ins))
	in := false
	for i := range ins {
		switch sym := ins[i].Symbol(); {
		case strings.HasSuffix(sym, "_start"):
			in = false
		case strings.HasPrefix(sym, "f") && strings.HasSuffix(sym, "_0"):
			in = true
		}
		body[i] = in
	}
	return body
}

// sameFlowState reports whether a and b hold the same registers and stack
// slots. A state without slots has none that hold anything.
func sameFlowState(a, b flowState) bool {
	var none [flowStackSlots]origin
	as, bs := a.slots, b.slots
	if as == nil {
		as = &none
	}
	if bs == nil {
		bs = &none
	}
	return a.regs == b.regs && *as == *bs
}

// sameAcross is sameFlowState for the states a of the analysis fa and b of
// fb: their stack sets are numbered by each analysis, and compared by the
// places they hold.
func sameAcross(fa *pluginFlow, a flowState, fb *pluginFlow, b flowState) bool {
	same := func(x, y origin) bool {
		px, kx := fa.stacks.places(x.stack)
		py, ky := fb.stacks.places(y.stack)
		x.stack, y.stack = noStack, noStack
		return x == y && kx == ky && slices.Equal(px, py)
	}
	for r := range a.regs {
		if !same(a.regs[r], b.regs[r]) {
			return false
		}
	}
	for i := range flowStackSlots {
		if !same(a.slot(i), b.slot(i)) {
			return false
		}
	}
	return true
}

func TestPluginFlow_CoversEveryExecution(t *testing.T) {
	const programs = 3000
	refused, steps, precise := 0, 0, 0
	coll := flowKfuncs(t)
	for seed := range int64(programs) {
		r := rand.New(rand.NewSource(seed))
		ins := randomFlowProgram(r)
		f, err := analyzePluginFlow(ins, coll)
		if err != nil {
			// A callback that may be any function may be the running one.
			if !strings.Contains(err.Error(), "calls itself") {
				t.Fatalf("seed %d: %v", seed, err)
			}
			refused++
			continue
		}
		states := flowStates(f)
		lost, checked := imprecise(f, states)
		if lost != "" {
			t.Fatalf("seed %d: %s", seed, lost)
		}
		if checked {
			precise++
		}
		for range 30 {
			wrong, ran := runRandomly(f, states, r)
			if wrong != "" {
				t.Fatalf("seed %d: %s", seed, wrong)
			}
			steps += ran
		}
		// Going over every block again must not change anything.
		f.enqueueAll()
		if err := f.run(); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		for i, st := range flowStates(f) {
			if !sameFlowState(st, states[i]) {
				t.Fatalf("seed %d: no fixed point at instruction #%d: %+v %v, then %+v %v",
					seed, i, states[i].regs, states[i].slots, st.regs, st.slots)
			}
		}
		// Nor must a second analysis of the same program.
		again, err := analyzePluginFlow(ins, coll)
		if err != nil {
			t.Fatalf("seed %d: the second analysis failed: %v", seed, err)
		}
		for i, st := range flowStates(again) {
			if !sameAcross(again, st, f, states[i]) {
				t.Fatalf("seed %d: the second analysis differs at instruction #%d", seed, i)
			}
		}
	}
	if refused > programs/2 {
		t.Errorf("%d of %d programs were refused, which leaves too few to check", refused, programs)
	}
	// The runs must get into the random steps, or they check nothing: the
	// values the registers start with need no analysis.
	if steps < programs*30*10 {
		t.Errorf("the runs took %d random steps in all, too few to check much", steps)
	}
	if precise < programs/10 {
		t.Errorf("only %d programs were checked for values the analysis gave up on", precise)
	}
	t.Logf("%d of %d programs refused, %d random steps run, %d checked for lost values", refused, programs, steps, precise)
}

// The analysis computes an operation on two numbers as the interpreter does,
// for every operation and pairs of numbers at the edges of 32 and 64 bits.
func TestPluginFlow_FoldsNumbersAsTheKernel(t *testing.T) {
	m := &flowMachine{r: rand.New(rand.NewSource(1))}
	values := []int64{0, 1, 2, 3, 7, 31, 32, 33, 63, 64, -1, -2, -32, math.MaxInt32, math.MinInt32, 1 << 32, math.MaxInt64, math.MinInt64}
	ops := []asm.ALUOp{asm.Add, asm.Sub, asm.Mul, asm.Or, asm.And, asm.Xor, asm.Neg,
		asm.LSh, asm.RSh, asm.ArSh, asm.Div, asm.Mod}
	for _, op := range ops {
		for _, in := range []asm.Instruction{op.Reg(asm.R1, asm.R2), op.Reg32(asm.R1, asm.R2)} {
			narrow := in.OpCode.Class() == asm.ALUClass
			shift := op == asm.LSh || op == asm.RSh || op == asm.ArSh
			for _, a := range values {
				for _, b := range values {
					got := foldNumbers(&in, a, b)
					// Only a shift by the width or more has no result
					// the kernel defines.
					amount, width := uint64(b), uint64(64)
					if narrow {
						amount, width = uint64(uint32(b)), 32
					}
					defined := !shift || amount < width
					if !got.isNumber() {
						if defined {
							t.Errorf("%v with %d and %d: not folded", in, a, b)
						}
						continue
					}
					if want := m.compute(&in, a, b); want.kind != flowScalar || want.num != int64(got.num) {
						t.Errorf("%v with %d and %d: the analysis has %d, the interpreter %+v", in, a, b, got.num, want)
					}
				}
			}
		}
	}
	// Every byte-order instruction, on numbers whose bytes all differ.
	for _, in := range []asm.Instruction{
		asm.HostTo(asm.LE, asm.R1, asm.Half), asm.HostTo(asm.LE, asm.R1, asm.Word), asm.HostTo(asm.LE, asm.R1, asm.DWord),
		asm.HostTo(asm.BE, asm.R1, asm.Half), asm.HostTo(asm.BE, asm.R1, asm.Word), asm.HostTo(asm.BE, asm.R1, asm.DWord),
		asm.BSwap(asm.R1, asm.Half), asm.BSwap(asm.R1, asm.Word), asm.BSwap(asm.R1, asm.DWord),
	} {
		for _, a := range append(values, 0x0102030405060708, -0x0102030405060708) {
			st := flowState{}
			st.regs[asm.R1] = number(a)
			(&pluginFlow{}).stepALU(&in, &st)
			got, want := st.regs[asm.R1], m.swap(&in, scalar(a))
			if !got.isNumber() || got.num != want.num {
				t.Errorf("%v of %#x: the analysis has %+v, the interpreter %#x", in, a, got, want.num)
			}
		}
	}
	// A signed division, as cilium/ebpf decodes it, is not folded.
	for _, in := range []asm.Instruction{asm.SDiv.Reg(asm.R1, asm.R2), asm.SMod.Reg32(asm.R1, asm.R2)} {
		if foldNumbers(&in, -4, 2).isNumber() {
			t.Errorf("%v was folded as an unsigned operation", in)
		}
	}
	// Nor a sign-extending mov, in the decoded form or the raw one.
	raw := asm.Mov.Reg32(asm.R1, asm.R2)
	raw.Offset = 8
	for _, movsx := range []asm.Instruction{asm.MovSX8.Reg32(asm.R1, asm.R2), asm.MovSX8.Reg(asm.R1, asm.R2), raw} {
		st := flowState{}
		f := &pluginFlow{}
		st.regs[asm.R2] = number(0xff)
		f.stepALU(&movsx, &st)
		if st.regs[asm.R1].isNumber() {
			t.Errorf("%v of 0xff gives %d", movsx, st.regs[asm.R1].num)
		}
	}
}

// traceExit is the label of the block that a path program leaves by.
const traceExit = "trace_exit"

// pathProgram turns the run recorded in trace, of a program of one function,
// into a program that has that path only: every conditional jump leaves the
// program on the side the run did not take, and so does a lookup whose result
// the run did not get. That comparison of the lookup's result with 0 comes a
// few instructions after the call, so that copies of the result are made
// before it. at gives the instruction of the path program that each record was
// turned into, or -1 where the analysis cannot know yet what the run had.
func pathProgram(ins asm.Instructions, trace []flowRecord, r *rand.Rand) (out asm.Instructions, at []int) {
	at = make([]int, len(trace))
	next := ""
	emit := func(in asm.Instruction) {
		in = in.WithSymbol(next)
		next = ""
		out = append(out, in)
	}
	var guard *asm.Instruction
	delay := 0
	for k, rec := range trace {
		at[k] = -1
		in := ins[rec.pc]
		op := in.OpCode.JumpOp()
		if guard != nil && (delay == 0 || in.OpCode.Class().IsJump() || writesR0(in)) {
			emit(*guard)
			guard = nil
		}
		delay--
		switch {
		case op == asm.Ja:
			continue
		case in.OpCode.Class().IsJump() && op != asm.Call && op != asm.Exit:
			// The jump keeps its condition, which the analysis learns from.
			j := in
			j.Offset = -1
			if rec.taken {
				label := fmt.Sprintf("t%d", k)
				emit(j.WithReference(label))
				emit(asm.Ja.Label(traceExit))
				next = label
			} else {
				emit(j.WithReference(traceExit))
			}
			continue
		}
		if guard == nil {
			at[k] = len(out)
		}
		emit(in)
		switch {
		case op == asm.Exit:
			return append(out, asm.Mov.Imm(asm.R0, 0).WithSymbol(traceExit), asm.Return()), at
		case op == asm.Call && (in.Constant == int64(asm.FnMapLookupElem) || in.Constant == int64(asm.FnRingbufReserve)):
			g := asm.JEq.Imm(asm.R0, 0, traceExit)
			if rec.ret.kind == flowScalar {
				g = asm.JNE.Imm(asm.R0, 0, traceExit)
			}
			guard, delay = &g, r.Intn(4)
		}
	}
	if guard != nil {
		emit(*guard)
	}
	if next != "" {
		emit(asm.Mov.Imm(asm.R0, 0))
	}
	return append(out, asm.Mov.Imm(asm.R0, 0).WithSymbol(traceExit), asm.Return()), at
}

// writesR0 reports whether in changes R0.
func writesR0(in asm.Instruction) bool {
	switch in.OpCode.Class() {
	case asm.LdClass, asm.LdXClass, asm.ALUClass, asm.ALU64Class:
		return in.Dst == asm.R0
	}
	return false
}

// exactly reports whether the analysis f of a program with one path has the
// value v that the run had, and nothing else that matters to the check: a map
// pointer points into that map only, a stack pointer to that place only, both
// resolved (a store through them is known to go there), and a number or the
// context into no map and no place. run is the analysis of the
// program the run was of, whose map numbers v uses.
func exactly(f, run *pluginFlow, o origin, v flowValue) bool {
	if v.kind == flowUninit {
		return true
	}
	if o.unknown() || o.code != 0 {
		return false
	}
	switch v.kind {
	case flowMap:
		bit, ok := f.bits[run.names[v.n]]
		return ok && o.maps == 1<<bit && o.stack == noStack && o.resolved()
	case flowStack:
		places, known := f.stacks.places(o.stack)
		return o.maps == 0 && known && len(places) == 1 && places[0] == stackPlace{frame: 0, off: v.off} && o.resolved()
	}
	return o.maps == 0 && o.stack == noStack
}

// randomFlowFunction is a random program of one function.
func randomFlowFunction(r *rand.Rand) asm.Instructions {
	label := func(i int) string { return fmt.Sprintf("f0_%d", i) }
	out := randomStart(r, asm.R0, asm.R2, asm.R3, asm.R4, asm.R5, asm.R6, asm.R7, asm.R8, asm.R9)
	out[0] = out[0].WithSymbol("f0_start")
	steps := 10 + r.Intn(25)
	for i := range steps {
		step := randomFlowStep(r, 0, 1, label, steps)
		if r.Intn(6) == 0 {
			// A store through a pointer to one place of the frame, which
			// replaces what the place held.
			at := asm.Register(r.Intn(10))
			step = asm.Instructions{asm.Mov.Reg(at, asm.RFP), asm.Add.Imm(at, int32(-8*(1+r.Intn(3)))),
				asm.StoreMem(at, 0, asm.Register(r.Intn(10)), asm.DWord)}
		}
		step[0] = step[0].WithSymbol(label(i))
		out = append(out, step...)
	}
	return append(out, asm.Mov.Imm(asm.R0, 0), asm.Return())
}

// On a program with one path the analysis knows what every register holds as
// well as the run does, until a pointer into the stack is moved by a number it
// does not know. Where two paths meet it may only add what the other brings;
// this is what keeps it from refusing a plugin for a pointer that was
// overwritten, compared with 0, subtracted from another, or stored in part.
func TestPluginFlow_ExactOnOnePath(t *testing.T) {
	const programs = 3000
	coll := flowKfuncs(t)
	compared := 0
	for seed := range int64(programs) {
		r := rand.New(rand.NewSource(seed))
		ins := randomFlowFunction(r)
		f, err := analyzePluginFlow(ins, coll)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		var trace []flowRecord
		m := &flowMachine{flow: f, layout: newFlowLayout(ins), states: flowStates(f), r: r, trace: &trace}
		func() {
			defer func() {
				if e := recover(); e != nil {
					if _, stopped := e.(flowStop); !stopped {
						panic(e)
					}
				}
			}()
			// The analysis does not tell the context from a number, and the
			// kernel makes a pointer minus the context a number; so the run
			// gets a number for it.
			m.run(0, m.anyNumber())
		}()
		if m.wrong != "" {
			t.Fatalf("seed %d: %s", seed, m.wrong)
		}
		path, at := pathProgram(ins, trace, r)
		pf, err := analyzePluginFlow(path, coll)
		if err != nil {
			t.Fatalf("seed %d: the path program: %v", seed, err)
		}
		if pf.stray != (origin{}) {
			// A store went to a place the analysis does not know, which it
			// keeps for every load of the stack, also for those before it.
			continue
		}
		states := flowStates(pf)
		for k, rec := range trace {
			if at[k] < 0 {
				continue
			}
			st := &states[at[k]]
			if slices.ContainsFunc(st.regs[:], func(o origin) bool { return o.stack == anyStack }) {
				break
			}
			compared++
			for reg, v := range rec.regs {
				if !exactly(pf, f, st.regs[reg], v) {
					t.Fatalf("seed %d: path instruction #%d (%v): r%d holds %+v, the analysis has %+v\n%v",
						seed, at[k], path[at[k]], reg, v, st.regs[reg], path)
				}
			}
		}
	}
	if compared < programs*5 {
		t.Errorf("only %d instructions were compared", compared)
	}
	t.Logf("%d instructions compared", compared)
}

// randomConstantProgram is a program of one function that computes only with
// numbers it states: 32- and 64-bit immediates, 64-bit literals, operations on
// two numbers that the kernel defines, copies and 8-byte spills.
func randomConstantProgram(r *rand.Rand) asm.Instructions {
	reg := func() asm.Register { return asm.Register(r.Intn(10)) }
	off := func() int16 { return int16(-8 * (1 + r.Intn(3))) }
	literals := []int64{0, 1, -1, 1 << 32, 1<<32 | 1, math.MaxInt64, math.MinInt64, math.MaxInt32, math.MinInt32}
	ops := []asm.ALUOp{asm.Add, asm.Sub, asm.Mul, asm.Or, asm.And, asm.Xor, asm.Neg, asm.Div, asm.Mod}
	shifts := []asm.ALUOp{asm.LSh, asm.RSh, asm.ArSh}
	var out asm.Instructions
	for dst := asm.R0; dst <= asm.R9; dst++ {
		out = append(out, asm.Mov.Imm(dst, int32(r.Intn(5)-2)))
	}
	for slot := int16(-8); slot >= -24; slot -= 8 {
		out = append(out, asm.StoreMem(asm.RFP, slot, reg(), asm.DWord))
	}
	for range 10 + r.Intn(30) {
		var in asm.Instruction
		switch k := r.Intn(10); {
		case k == 0:
			in = asm.LoadImm(reg(), literals[r.Intn(len(literals))], asm.DWord)
		case k == 1:
			in = asm.Mov.Imm32(reg(), int32(literals[r.Intn(len(literals))]))
		case k == 2:
			in = asm.Mov.Reg(reg(), reg())
		case k == 3:
			in = asm.StoreMem(asm.RFP, off(), reg(), asm.DWord)
		case k == 4:
			in = asm.LoadMem(reg(), asm.RFP, off(), asm.DWord)
		case k == 5 && r.Intn(3) == 0:
			in = randomSwap(r, reg())
		case k == 5:
			op := shifts[r.Intn(len(shifts))]
			in = []asm.Instruction{op.Imm(reg(), int32(r.Intn(64))), op.Imm32(reg(), int32(r.Intn(32)))}[r.Intn(2)]
		default:
			op := ops[r.Intn(len(ops))]
			in = []asm.Instruction{op.Reg(reg(), reg()), op.Reg32(reg(), reg()),
				op.Imm(reg(), int32(literals[r.Intn(len(literals))])), op.Imm32(reg(), int32(r.Intn(9)-4))}[r.Intn(4)]
		}
		out = append(out, in)
	}
	return append(out, asm.Mov.Imm(asm.R0, 0), asm.Return())
}

// A program that computes only with the numbers it states has one value in
// each register, and the analysis knows it: it keeps a branch between such
// numbers to one side, which the check of the slot type of a plugin relies on.
func TestPluginFlow_KnowsEveryConstant(t *testing.T) {
	const programs = 2000
	compared := 0
	for seed := range int64(programs) {
		r := rand.New(rand.NewSource(seed))
		ins := randomConstantProgram(r)
		f, err := analyzePluginFlow(ins, nil)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		states := flowStates(f)
		var trace []flowRecord
		m := &flowMachine{flow: f, layout: newFlowLayout(ins), states: states, r: r, trace: &trace}
		func() {
			defer func() {
				if e := recover(); e != nil {
					if _, stopped := e.(flowStop); !stopped {
						panic(e)
					}
				}
			}()
			m.run(0, flowValue{kind: flowCtx})
		}()
		if m.wrong != "" {
			t.Fatalf("seed %d: %s", seed, m.wrong)
		}
		for _, rec := range trace {
			for reg, v := range rec.regs {
				if v.kind != flowScalar {
					continue
				}
				compared++
				if o := states[rec.pc].regs[reg]; !o.isNumber() || o.num != v.num {
					t.Fatalf("seed %d: instruction #%d (%v): r%d is %d, the analysis has %+v\n%v",
						seed, rec.pc, ins[rec.pc], reg, v.num, o, ins)
				}
			}
		}
	}
	if compared < programs*100 {
		t.Errorf("only %d values were compared", compared)
	}
}
