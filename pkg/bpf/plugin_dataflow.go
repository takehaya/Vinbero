package bpf

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
)

// This file computes where the pointers of a plugin program may point, which
// is what the plugin contract is checked against: the target of every store,
// the arguments a helper writes through, and the map of every bpf_tail_call.
//
// It is a forward dataflow analysis over the program's control flow graph.
// Each register and stack slot holds the set of maps it may point into. Where
// two paths meet, the sets are united, so an instruction sees every map that
// any path can bring to it, whatever order the compiler laid the paths out in.
// Calls between BPF functions carry the sets into the callee's arguments and
// back through its return value.

const (
	flowRegisters  = 11      // R0..R10
	flowStackSlots = 512 / 8 // a pointer is spilled to an aligned 8-byte slot
	// maxFlowMaps is the kernel's limit on the maps one program uses
	// (MAX_USED_MAPS): a program with more does not load.
	maxFlowMaps = 64
	// maxFlowSteps bounds the instructions the analysis visits. Plugins take
	// some ten thousand; the bound only stops a crafted ELF from occupying
	// the daemon.
	maxFlowSteps = 8_000_000
)

type originFlags uint8

const (
	// originStack: the value may point into a BPF stack frame.
	originStack originFlags = 1 << iota
	// originUnknown: the value may point anywhere, a map's value included.
	originUnknown
)

// origin is what a value may point into: the maps in the bit set (the map
// itself or one of its values), and what the flags say. The zero origin is a
// value that is known not to point into a map or a stack frame: a scalar, the
// context, a packet pointer, or a kernel object.
type origin struct {
	maps  uint64
	flags originFlags
}

func (o origin) union(p origin) origin {
	return origin{maps: o.maps | p.maps, flags: o.flags | p.flags}
}

func (o origin) is(f originFlags) bool { return o.flags&f != 0 }

// flowState is the origin of every register and stack slot before one
// instruction. slots is shared between states and copied on write; nil means
// that no slot holds a pointer of interest.
type flowState struct {
	regs  [flowRegisters]origin
	slots *[flowStackSlots]origin
}

// join adds what s may hold to what st may hold and reports whether st grew.
func (st *flowState) join(s *flowState) bool {
	grew := false
	for r := range st.regs {
		if u := st.regs[r].union(s.regs[r]); u != st.regs[r] {
			st.regs[r] = u
			grew = true
		}
	}
	if s.slots == nil || s.slots == st.slots {
		return grew
	}
	for i := range s.slots {
		if u := st.slot(i).union(s.slots[i]); u != st.slot(i) {
			st.setSlot(i, u)
			grew = true
		}
	}
	return grew
}

func (st *flowState) slot(i int) origin {
	if st.slots == nil {
		return origin{}
	}
	return st.slots[i]
}

func (st *flowState) setSlot(i int, o origin) {
	if st.slot(i) == o {
		return
	}
	next := new([flowStackSlots]origin)
	if st.slots != nil {
		*next = *st.slots
	}
	next[i] = o
	st.slots = next
}

// reg returns the origin of r; a register number the kernel does not know
// counts as unknown.
func (st *flowState) reg(r asm.Register) origin {
	if int(r) >= len(st.regs) {
		return origin{flags: originUnknown}
	}
	return st.regs[r]
}

func (st *flowState) setReg(r asm.Register, o origin) {
	if int(r) < len(st.regs) {
		st.regs[r] = o
	}
}

// flowFunc is one BPF function of the program, named by its first instruction.
type flowFunc struct {
	ret     origin           // union of R0 at every exit
	callers map[int]struct{} // blocks that call the function
	// root marks code that no analysed path reaches from the entry. The
	// kernel refuses unreachable code, so this is code it reaches in a way
	// the analysis does not know. It is checked as strictly as the entry body.
	root bool
}

// pluginFlow is the analysis of one program.
type pluginFlow struct {
	ins     asm.Instructions
	offsets []asm.RawInstructionOffset       // raw offset of each instruction
	byRaw   map[asm.RawInstructionOffset]int // and back
	symbols map[string]int                   // instruction carrying each symbol
	names   []string                         // map names by bit number
	bits    map[string]int

	leader []bool       // instruction starts a basic block
	in     []*flowState // state before a block, by its first instruction
	owner  []int        // function each visited instruction belongs to, or -1
	funcs  map[int]*flowFunc
	queue  []int
	queued []bool
	steps  int

	// spilled is everything any function ever stored as 8 bytes to a stack
	// frame, and escaped the part stored through another register than R10.
	// Such a store can hit any slot of any frame the pointer reaches.
	spilled, escaped origin
	// callbackMaps is what bpf_for_each_map_elem iterates over: its callback
	// gets the map in R1 and a pointer to a value in R3.
	callbackMaps origin
	callbacks    map[int]struct{}
}

// analyzePluginFlow runs the analysis to its fixed point. An error means that
// the control flow cannot be followed, and the program must be refused.
func analyzePluginFlow(ins asm.Instructions) (*pluginFlow, error) {
	f := &pluginFlow{
		ins:       ins,
		offsets:   make([]asm.RawInstructionOffset, len(ins)),
		byRaw:     make(map[asm.RawInstructionOffset]int, len(ins)),
		symbols:   make(map[string]int),
		bits:      make(map[string]int),
		leader:    make([]bool, len(ins)),
		in:        make([]*flowState, len(ins)),
		owner:     make([]int, len(ins)),
		queued:    make([]bool, len(ins)),
		funcs:     make(map[int]*flowFunc),
		callbacks: make(map[int]struct{}),
	}
	if len(ins) == 0 {
		return f, nil
	}
	if err := f.index(); err != nil {
		return nil, err
	}
	if err := f.markLeaders(); err != nil {
		return nil, err
	}
	// R1 is the context, whose origin is the zero one.
	f.enterFunction(0, flowState{})
	if err := f.run(); err != nil {
		return nil, err
	}
	return f, f.runUnreached()
}

// index records the offsets, symbols and map names of the program.
func (f *pluginFlow) index() error {
	iter := f.ins.Iterate()
	for iter.Next() {
		i, in := iter.Index, iter.Ins
		f.owner[i] = -1
		f.offsets[i] = iter.Offset
		f.byRaw[iter.Offset] = i
		if sym := in.Symbol(); sym != "" {
			if _, dup := f.symbols[sym]; !dup {
				f.symbols[sym] = i
			}
		}
		if !in.IsLoadFromMap() || in.Reference() == "" {
			continue
		}
		if _, ok := f.bits[in.Reference()]; ok {
			continue
		}
		if len(f.names) == maxFlowMaps {
			return fmt.Errorf("it uses more than %d maps, which the kernel does not load", maxFlowMaps)
		}
		f.bits[in.Reference()] = len(f.names)
		f.names = append(f.names, in.Reference())
	}
	return nil
}

// markLeaders finds the first instruction of every basic block.
func (f *pluginFlow) markLeaders() error {
	f.leader[0] = true
	for i := range f.ins {
		in := &f.ins[i]
		if in.IsFunctionReference() {
			target, ok, err := f.functionTarget(i)
			if err != nil {
				return err
			}
			if ok {
				f.leader[target] = true
			}
			continue
		}
		op := in.OpCode.JumpOp()
		if !in.OpCode.Class().IsJump() || op == asm.Call {
			continue
		}
		if i+1 < len(f.ins) {
			f.leader[i+1] = true
		}
		if op == asm.Exit {
			continue
		}
		target, err := f.jumpTarget(i)
		if err != nil {
			return err
		}
		f.leader[target] = true
	}
	return nil
}

// jumpTarget returns the instruction a jump goes to, resolved as the loader
// resolves it: a symbol counts only while the offset is still the -1
// placeholder, and any other offset is relative and used as it is.
func (f *pluginFlow) jumpTarget(i int) (int, error) {
	in := &f.ins[i]
	isJa := in.OpCode.JumpOp() == asm.Ja
	if isJa && in.OpCode.Source() == asm.RegSource {
		return 0, fmt.Errorf("instruction #%d is an indirect jump, whose targets the validator cannot follow", i)
	}
	delta := int64(in.Offset)
	if isJa && in.OpCode.Class() == asm.Jump32Class {
		delta = in.Constant
	}
	if in.Reference() != "" && delta == -1 {
		if target, ok := f.symbols[in.Reference()]; ok {
			return target, nil
		}
		return 0, fmt.Errorf("instruction #%d jumps to %q, which is not in the program", i, in.Reference())
	}
	return f.relative(i, delta)
}

// functionTarget returns the first instruction of the function a call or a
// function pointer load refers to. ok is false for a function the program does
// not contain, which the loader refuses.
func (f *pluginFlow) functionTarget(i int) (target int, ok bool, err error) {
	in := &f.ins[i]
	if in.Reference() != "" && in.Constant == -1 {
		target, ok = f.symbols[in.Reference()]
		return target, ok, nil
	}
	target, err = f.relative(i, in.Constant)
	return target, err == nil, err
}

// relative resolves a jump by delta raw instructions from the end of i.
func (f *pluginFlow) relative(i int, delta int64) (int, error) {
	raw := int64(f.offsets[i]) + 1 + delta
	if raw >= 0 {
		if target, ok := f.byRaw[asm.RawInstructionOffset(raw)]; ok {
			return target, nil
		}
	}
	return 0, fmt.Errorf("instruction #%d refers to raw offset %d, where no instruction starts", i, raw)
}

// function returns the function starting at target, adding it when new.
func (f *pluginFlow) function(target int) *flowFunc {
	fn := f.funcs[target]
	if fn == nil {
		fn = &flowFunc{callers: make(map[int]struct{})}
		f.funcs[target] = fn
	}
	return fn
}

// enterFunction joins the arguments in st into the state the function at
// target starts with.
func (f *pluginFlow) enterFunction(target int, st flowState) *flowFunc {
	fn := f.function(target)
	// A function starts with its arguments and a frame of its own.
	start := flowState{}
	copy(start.regs[asm.R1:asm.R6], st.regs[asm.R1:asm.R6])
	start.regs[asm.R10] = origin{flags: originStack}
	f.flowTo(target, &start)
	return fn
}

// enterCallback enters a function whose address the program takes. The helper
// that calls it passes the arguments, so they can be anything.
func (f *pluginFlow) enterCallback(target int) {
	f.callbacks[target] = struct{}{}
	st := flowState{}
	for r := asm.R1; r <= asm.R5; r++ {
		st.regs[r] = origin{flags: originUnknown}
	}
	st.regs[asm.R1] = st.regs[asm.R1].union(f.callbackMaps)
	st.regs[asm.R3] = st.regs[asm.R3].union(f.callbackMaps)
	f.enterFunction(target, st)
}

// flowTo joins st into the state before block and queues it when that grew.
func (f *pluginFlow) flowTo(block int, st *flowState) {
	if f.in[block] == nil {
		first := *st
		f.in[block] = &first
		f.enqueue(block)
		return
	}
	if f.in[block].join(st) {
		f.enqueue(block)
	}
}

func (f *pluginFlow) enqueue(block int) {
	if !f.queued[block] {
		f.queued[block] = true
		f.queue = append(f.queue, block)
	}
}

// enqueueAll revisits every block after something they all read has grown.
func (f *pluginFlow) enqueueAll() {
	for i, st := range f.in {
		if st != nil {
			f.enqueue(i)
		}
	}
}

func (f *pluginFlow) run() error {
	for len(f.queue) > 0 {
		block := f.queue[0]
		f.queue = f.queue[1:]
		f.queued[block] = false
		if err := f.runBlock(block); err != nil {
			return err
		}
	}
	return nil
}

// runUnreached analyses the instructions no path reached as functions of their
// own, knowing nothing about their registers.
func (f *pluginFlow) runUnreached() error {
	for i := range f.ins {
		if f.owner[i] >= 0 {
			continue
		}
		f.leader[i] = true
		st := flowState{}
		for r := range st.regs {
			st.regs[r] = origin{flags: originUnknown}
		}
		f.function(i).root = true
		f.flowTo(i, &st)
		if err := f.run(); err != nil {
			return err
		}
	}
	return nil
}

// runBlock applies the block's instructions to its state and passes the result
// on to the blocks that follow.
func (f *pluginFlow) runBlock(block int) error {
	fn := f.owner[block]
	if _, starts := f.funcs[block]; starts {
		fn = block
	}
	st := *f.in[block]
	for i := block; i < len(f.ins); i++ {
		if i > block && f.leader[i] {
			return f.follow(i, fn, &st)
		}
		if f.steps++; f.steps > maxFlowSteps {
			return fmt.Errorf("its control flow is too complex to analyse (more than %d steps)", maxFlowSteps)
		}
		if f.owner[i] >= 0 && f.owner[i] != fn {
			return fmt.Errorf("instruction #%d belongs to two functions, which the kernel does not load", i)
		}
		f.owner[i] = fn

		in := &f.ins[i]
		if in.OpCode.JumpOp() == asm.Exit {
			f.returnFrom(fn, st.regs[asm.R0])
			return nil
		}
		if in.OpCode.Class().IsJump() && in.OpCode.JumpOp() != asm.Call {
			return f.branch(i, fn, &st)
		}
		f.trackSpill(in, &st)
		if err := f.enterCallee(i, block, &st); err != nil {
			return err
		}
		f.step(i, &st)
	}
	return nil
}

// follow passes st to another block of the same function.
func (f *pluginFlow) follow(block, fn int, st *flowState) error {
	if f.owner[block] >= 0 && f.owner[block] != fn {
		return fmt.Errorf("instruction #%d belongs to two functions, which the kernel does not load", block)
	}
	f.owner[block] = fn
	f.flowTo(block, st)
	return nil
}

// branch passes st to the successors of the jump i.
func (f *pluginFlow) branch(i, fn int, st *flowState) error {
	target, err := f.jumpTarget(i)
	if err != nil {
		return err
	}
	in := &f.ins[i]
	op := in.OpCode.JumpOp()
	if op == asm.Ja {
		return f.follow(target, fn, st)
	}
	taken, next := *st, *st
	// A register that compares equal to 0 holds no pointer on that path.
	if in.OpCode.Class() == asm.JumpClass && in.OpCode.Source() == asm.ImmSource && in.Constant == 0 {
		switch op {
		case asm.JEq:
			taken.setReg(in.Dst, origin{})
		case asm.JNE:
			next.setReg(in.Dst, origin{})
		}
	}
	if err := f.follow(target, fn, &taken); err != nil {
		return err
	}
	if i+1 < len(f.ins) {
		return f.follow(i+1, fn, &next)
	}
	return nil
}

// returnFrom records what the function fn may return.
func (f *pluginFlow) returnFrom(fn int, ret origin) {
	callee := f.funcs[fn]
	if u := callee.ret.union(ret); u != callee.ret {
		callee.ret = u
		for block := range callee.callers {
			f.enqueue(block)
		}
	}
}

// trackSpill records a value stored to a stack frame. Only an aligned 8-byte
// store keeps a pointer usable: the kernel reads anything else back as a
// scalar.
func (f *pluginFlow) trackSpill(in *asm.Instruction, st *flowState) {
	if !isSpill(*in) || !st.reg(in.Dst).is(originStack|originUnknown) {
		return
	}
	value := st.reg(in.Src)
	spilled, escaped := f.spilled.union(value), f.escaped
	if _, direct := stackSlot(in.Dst, in.Offset); !direct {
		escaped = escaped.union(value)
	}
	if spilled != f.spilled || escaped != f.escaped {
		f.spilled, f.escaped = spilled, escaped
		f.enqueueAll()
	}
}

// enterCallee passes the arguments of a call to the BPF function it calls, and
// registers the callbacks a program hands to helpers.
func (f *pluginFlow) enterCallee(i, block int, st *flowState) error {
	in := &f.ins[i]
	if in.IsBuiltinCall() && asm.BuiltinFunc(in.Constant) == asm.FnForEachMapElem {
		if u := f.callbackMaps.union(st.regs[asm.R1]); u != f.callbackMaps {
			f.callbackMaps = u
			for target := range f.callbacks {
				f.enterCallback(target)
			}
		}
		return nil
	}
	if !in.IsFunctionReference() {
		return nil
	}
	target, ok, err := f.functionTarget(i)
	if err != nil || !ok {
		return err
	}
	if in.IsLoadOfFunctionPointer() {
		f.enterCallback(target)
		return nil
	}
	f.enterFunction(target, *st).callers[block] = struct{}{}
	return nil
}

// step applies one instruction that is not a jump to st.
func (f *pluginFlow) step(i int, st *flowState) {
	in := &f.ins[i]
	switch in.OpCode.Class() {
	case asm.LdClass:
		f.stepLoadImm(in, st)
	case asm.LdXClass:
		st.setReg(in.Dst, f.load(st, in.Src, in.Offset, in.OpCode.Size()))
	case asm.StClass, asm.StXClass:
		f.stepStore(in, st)
	case asm.ALUClass, asm.ALU64Class:
		stepALU(in, st)
	case asm.JumpClass, asm.Jump32Class:
		f.stepCall(i, st)
	}
}

func (f *pluginFlow) stepLoadImm(in *asm.Instruction, st *flowState) {
	if !in.OpCode.IsDWordLoad() {
		// The legacy packet loads return in R0 and clobber R1..R5.
		for r := asm.R0; r <= asm.R5; r++ {
			st.regs[r] = origin{}
		}
		return
	}
	o := origin{}
	if in.IsLoadFromMap() {
		o.flags = originUnknown
		if bit, ok := f.bits[in.Reference()]; ok {
			o = origin{maps: 1 << bit}
		}
	}
	st.setReg(in.Dst, o)
}

// load returns the origin of a value read from memory at base+off. Only a
// stack frame holds pointers into a map: what a map, the context, a packet or
// a kernel object holds is not one the kernel lets a program write through.
func (f *pluginFlow) load(st *flowState, base asm.Register, off int16, size asm.Size) origin {
	if size != asm.DWord {
		return origin{}
	}
	if slot, ok := stackSlot(base, off); ok {
		return st.slot(slot).union(f.escaped)
	}
	from := st.reg(base)
	switch {
	case from.is(originUnknown):
		return origin{flags: originUnknown}
	case from.is(originStack):
		return f.spilled
	}
	return origin{}
}

func (f *pluginFlow) stepStore(in *asm.Instruction, st *flowState) {
	if in.OpCode.Class() == asm.StXClass && in.OpCode.Mode() == asm.AtomicMode {
		f.stepAtomic(in, st)
		return
	}
	slot, ok := stackSlot(in.Dst, in.Offset)
	if !ok || in.OpCode.Size() != asm.DWord {
		return
	}
	if isSpill(*in) {
		st.setSlot(slot, st.reg(in.Src))
		return
	}
	st.setSlot(slot, origin{})
}

// stepAtomic handles the atomics that read memory into a register, and
// store-release, which is a store.
func (f *pluginFlow) stepAtomic(in *asm.Instruction, st *flowState) {
	op, size := in.OpCode.AtomicOp(), in.OpCode.Size()
	switch {
	case op == loadAcqAtomicOp:
		st.setReg(in.Dst, f.load(st, in.Src, in.Offset, size))
	case op == storeRelAtomicOp:
		if slot, ok := stackSlot(in.Dst, in.Offset); ok && size == asm.DWord {
			st.setSlot(slot, st.reg(in.Src))
		}
	case op == asm.CmpXchg:
		st.regs[asm.R0] = f.load(st, in.Dst, in.Offset, size)
	case op&(asm.FetchAdd&^asm.AddAtomic) != 0:
		st.setReg(in.Src, f.load(st, in.Dst, in.Offset, size))
	}
}

// stepALU follows moves and pointer arithmetic. The kernel allows a pointer
// only 64-bit moves, additions and subtractions; the result of anything else
// is a scalar.
func stepALU(in *asm.Instruction, st *flowState) {
	fromReg := in.OpCode.Source() == asm.RegSource
	op := in.OpCode.ALUOp()
	switch {
	case in.OpCode.Class() == asm.ALUClass:
		st.setReg(in.Dst, origin{})
	case op == asm.Mov && fromReg:
		st.setReg(in.Dst, st.reg(in.Src))
	case op == asm.Add && fromReg:
		// Either side can be the pointer. A failed lookup leaves a map's
		// register as the scalar 0, and 0 plus a pointer is that pointer.
		st.setReg(in.Dst, st.reg(in.Dst).union(st.reg(in.Src)))
	case op == asm.Add, op == asm.Sub:
		// A pointer minus a scalar is still that pointer, and a pointer
		// minus a pointer is a scalar.
	default:
		st.setReg(in.Dst, origin{})
	}
}

// stepCall sets R0 to what a call may return and drops the argument registers.
func (f *pluginFlow) stepCall(i int, st *flowState) {
	in := &f.ins[i]
	if in.OpCode.JumpOp() != asm.Call {
		return
	}
	ret := origin{flags: originUnknown}
	switch {
	case in.IsBuiltinCall():
		ret = helperReturn(asm.BuiltinFunc(in.Constant), st)
	case in.IsFunctionCall():
		if target, ok, err := f.functionTarget(i); err == nil && ok {
			ret = f.funcs[target].ret
		}
	}
	st.regs[asm.R0] = ret
	for r := asm.R1; r <= asm.R5; r++ {
		st.regs[r] = origin{}
	}
}

// helperReturn returns the origin of a helper's return value.
func helperReturn(fn asm.BuiltinFunc, st *flowState) origin {
	switch fn {
	case asm.FnMapLookupElem, asm.FnMapLookupPercpuElem:
		return st.regs[asm.R1]
	case asm.FnDynptrData:
		return origin{flags: originUnknown} // the memory behind the dynptr
	}
	if _, listed := helperWrittenArgs[fn]; listed {
		return origin{}
	}
	return origin{flags: originUnknown}
}

// storeRelAtomicOp is the AtomicOp of BPF_STORE_REL, as loadAcqAtomicOp.
var storeRelAtomicOp = asm.StoreRelease(asm.R0, asm.R0, asm.DWord, 0).OpCode.AtomicOp()

// isSpill reports whether in stores a whole register, so that it can be read
// back as the pointer it was.
func isSpill(in asm.Instruction) bool {
	if in.OpCode.Class() != asm.StXClass || in.OpCode.Size() != asm.DWord {
		return false
	}
	return in.OpCode.Mode() != asm.AtomicMode || in.OpCode.AtomicOp() == storeRelAtomicOp
}

// stackSlot returns the stack slot at R10+off. ok is false for another base
// register and for an offset that is not a whole slot.
func stackSlot(base asm.Register, off int16) (slot int, ok bool) {
	if base != asm.R10 || off >= 0 || off < -8*flowStackSlots || off%8 != 0 {
		return 0, false
	}
	return flowStackSlots + int(off)/8, true
}

// visit calls fn for every instruction in program order, with the state before
// it and whether it is in the entry body rather than in a function it calls.
func (f *pluginFlow) visit(fn func(i int, in asm.Instruction, st *flowState, entryBody bool)) {
	var st flowState
	for i := range f.ins {
		if f.leader[i] {
			if f.in[i] == nil {
				continue
			}
			st = *f.in[i]
		}
		owner := f.owner[i]
		fn(i, f.ins[i], &st, owner == 0 || f.funcs[owner].root)
		f.step(i, &st)
	}
}

// mapNames lists the maps in o by name.
func (f *pluginFlow) mapNames(o origin) []string {
	var out []string
	for bit, name := range f.names {
		if o.maps&(1<<bit) != 0 {
			out = append(out, name)
		}
	}
	return out
}
