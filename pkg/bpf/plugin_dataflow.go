package bpf

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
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
	// maxFlowSteps bounds the work: one step is an instruction visited, and the
	// operations that cost more than that count as several. Plugins take some
	// ten thousand; the bound only stops a crafted ELF from occupying the
	// daemon.
	maxFlowSteps = 8_000_000
	// maxFlowInstructions is the kernel's limit on the length of a program
	// (BPF_COMPLEXITY_LIMIT_INSNS).
	maxFlowInstructions = 1_000_000
	// maxFlowFunctions is the kernel's limit on the functions of one program
	// (BPF_MAX_SUBPROGS).
	maxFlowFunctions = 256
	// maxFlowBlocks bounds the memory: every block keeps a state, with an
	// array of the stack slots (1.5 KiB) when it holds spilled pointers.
	maxFlowBlocks = 1 << 16
	// outerFrameWork is what remembering another function's frame costs, in
	// steps. It is an array of the stack slots too, so this bounds how many
	// there can be.
	outerFrameWork = 1 << 10
)

type originFlags uint8

// codeRef is the function whose address a value may be: 0 for none, n+1 for the
// one starting at instruction n, and anyCode for one of several.
type codeRef int32

const anyCode codeRef = -1

func (c codeRef) union(d codeRef) codeRef {
	switch {
	case c == d || d == 0:
		return c
	case c == 0:
		return d
	}
	return anyCode
}

// originUnknown: the value may point anywhere, a map's value included.
const originUnknown originFlags = 1

// origin is what a value may point into: the maps in the bit set (the map
// itself or one of its values), the places in stack frames, and anything at all
// when the flags say so. The zero origin is a value that is known not to point
// into a map or a stack frame: a scalar, the context, a packet pointer, or a
// kernel object.
type origin struct {
	maps  uint64
	stack stackSet
	code  codeRef
	flags originFlags
}

// resolved reports whether memory written through the value is known to be a
// map or the stack.
func (o origin) resolved() bool {
	return !o.unknown() && (o.maps != 0 || o.stack != noStack)
}

func (o origin) unknown() bool { return o.flags&originUnknown != 0 }

// flowState is the origin of every register and stack slot before one
// instruction. slots is shared between states and copied on write; nil means
// that no slot holds a pointer of interest.
type flowState struct {
	regs  [flowRegisters]origin
	slots *[flowStackSlots]origin
}

// join adds what s may hold to what st may hold and reports whether st grew.
func (f *pluginFlow) join(st, s *flowState) bool {
	grew := false
	for r := range st.regs {
		if u := f.union(st.regs[r], s.regs[r]); u != st.regs[r] {
			st.regs[r] = u
			grew = true
		}
	}
	if s.slots == nil || s.slots == st.slots {
		return grew
	}
	f.steps += flowStackSlots / 4
	for i := range s.slots {
		if u := f.union(st.slot(i), s.slots[i]); u != st.slot(i) {
			st.setSlot(i, u)
			grew = true
		}
	}
	return grew
}

func (f *pluginFlow) union(o, p origin) origin {
	return origin{
		maps:  o.maps | p.maps,
		stack: f.stacks.union(o.stack, p.stack),
		code:  o.code.union(p.code),
		flags: o.flags | p.flags,
	}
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

	// spilled is what any function ever stored to each slot of this one's
	// frame, and foreign the part that detached functions stored there.
	spilled, foreign [flowStackSlots]origin

	// outer is what the frames of the functions below this one on the call
	// stack held when they called towards it, by the function of the frame, and
	// wrote what this function and those it calls stored there since.
	outer, wrote frameTable
	// detached marks a function that may be called from a place that is not
	// known, or one called from such a function. What outer says about a frame
	// is then not complete.
	detached bool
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
	refuse error // set when the program turns out to be one to refuse

	stacks *stackSets
	// spilled is everything ever stored as 8 bytes to any stack frame, and
	// stray the part stored where the slot is not known, which can be any.
	spilled, stray origin
	// callbacks are the functions whose address the program takes. anyArgs is
	// what a helper may pass to one of them when it is not known to which;
	// anyCalled says that there is such a call.
	callbacks map[int]struct{}
	anyArgs   flowState
	anyCalled bool
}

// analyzePluginFlow runs the analysis to its fixed point. An error means that
// the control flow cannot be followed, and the program must be refused.
func analyzePluginFlow(ins asm.Instructions) (*pluginFlow, error) {
	if len(ins) > maxFlowInstructions {
		return nil, fmt.Errorf("it has more than %d instructions, which the kernel does not load", maxFlowInstructions)
	}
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
		stacks:    newStackSets(),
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
	blocks := 0
	for _, starts := range f.leader {
		if starts {
			blocks++
		}
	}
	if blocks > maxFlowBlocks {
		return fmt.Errorf("its control flow is too complex to analyse (more than %d basic blocks)", maxFlowBlocks)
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
		if len(f.funcs) == maxFlowFunctions {
			f.refuse = fmt.Errorf("it has more than %d functions, which the kernel does not load", maxFlowFunctions)
		}
		fn = &flowFunc{
			callers: make(map[int]struct{}),
			outer:   make(frameTable),
			wrote:   make(frameTable),
		}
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
	start.regs[asm.R10] = f.frame(target)
	f.flowTo(target, &start)
	return fn
}

// frame returns the origin of R10 in the function fn.
func (f *pluginFlow) frame(fn int) origin {
	return origin{stack: f.stacks.of([]stackPlace{{frame: fn}})}
}

// enterDetached enters a function that is called from a place that is not known.
func (f *pluginFlow) enterDetached(target int, args flowState) {
	if fn := f.function(target); !fn.detached {
		fn.detached = true
		f.enqueueAll()
	}
	f.enterFunction(target, args)
}

// unknownArgs are the arguments of a call about which nothing is known.
func unknownArgs() flowState {
	var st flowState
	for r := asm.R1; r <= asm.R5; r++ {
		st.regs[r] = origin{flags: originUnknown}
	}
	return st
}

// flowTo joins st into the state before block and queues it when that grew.
func (f *pluginFlow) flowTo(block int, st *flowState) {
	if f.in[block] == nil {
		first := *st
		f.in[block] = &first
		f.enqueue(block)
		return
	}
	if f.join(f.in[block], st) {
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
	f.steps += len(f.in)/8 + 1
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
	return f.refuse
}

// runUnreached analyses the instructions no path reached as functions of their
// own, knowing nothing about their registers. A function whose address is taken
// but never seen to reach a helper is one that something unknown may call.
func (f *pluginFlow) runUnreached() error {
	for target := range f.callbacks {
		if f.owner[target] >= 0 {
			continue
		}
		f.enterDetached(target, unknownArgs())
		if err := f.run(); err != nil {
			return err
		}
	}
	for i := range f.ins {
		if f.owner[i] >= 0 {
			continue
		}
		f.leader[i] = true
		st := flowState{}
		for r := range st.regs {
			st.regs[r] = origin{flags: originUnknown}
		}
		st.regs[asm.R10] = f.frame(i)
		fn := f.function(i)
		fn.root, fn.detached = true, true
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
		if f.refuse != nil {
			return f.refuse
		}
		if f.steps++; f.steps+f.stacks.work > maxFlowSteps {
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
		if err := f.enterCallee(i, block, fn, &st); err != nil {
			return err
		}
		f.step(i, fn, &st)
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
	if u := f.union(callee.ret, ret); u != callee.ret {
		callee.ret = u
		for block := range callee.callers {
			f.enqueue(block)
		}
	}
}

// storeStack records the 8-byte value that in stores through in.Dst in the
// function fn. Only an aligned 8-byte store keeps a pointer usable: the kernel
// reads anything else back as a scalar.
func (f *pluginFlow) storeStack(st *flowState, fn int, in *asm.Instruction, value origin) {
	base := f.address(st, in.Dst, in)
	if base.stack == noStack && !base.unknown() {
		return
	}
	spilled, stray, grew := f.union(f.spilled, value), f.stray, false
	places, known := f.stacks.places(base.stack)
	if !known || base.unknown() {
		stray = f.union(stray, value)
	}
	for _, p := range places {
		slot, ok := p.slot(in.Offset)
		if !ok {
			stray = f.union(stray, value)
			continue
		}
		owner := f.funcs[p.frame]
		grew = f.grow(&owner.spilled[slot], value) || grew
		switch {
		case p.frame != fn:
			wrote := f.funcs[fn].wrote
			grew = f.growFrame(wrote, p.frame, nil) || grew
			grew = f.grow(&wrote[p.frame][slot], value) || grew
			if f.funcs[fn].detached {
				grew = f.grow(&owner.foreign[slot], value) || grew
			}
		case in.Dst == asm.R10:
			st.setSlot(slot, value)
		default:
			// The pointer may be something else than this slot on another
			// path, so what the slot held stays possible.
			st.setSlot(slot, f.union(st.slot(slot), value))
		}
	}
	if grew || spilled != f.spilled || stray != f.stray {
		f.spilled, f.stray = spilled, stray
		f.enqueueAll()
	}
}

// frameTable holds the stack slots of functions' frames, by function.
type frameTable map[int]*[flowStackSlots]origin

// growFrame unites slots, which may be nil, into what table has for frame. It
// reports whether that changed the table. That the frame is there at all counts
// too: passFrames goes by it.
func (f *pluginFlow) growFrame(table frameTable, frame int, slots *[flowStackSlots]origin) bool {
	held, known := table[frame]
	if !known {
		f.steps += outerFrameWork
		held = new([flowStackSlots]origin)
		table[frame] = held
	}
	if slots == nil {
		return !known
	}
	f.steps += flowStackSlots / 4
	grew := !known
	for i := range slots {
		grew = f.grow(&held[i], slots[i]) || grew
	}
	return grew
}

// grow unites value into o and reports whether that changed it.
func (f *pluginFlow) grow(o *origin, value origin) bool {
	u := f.union(*o, value)
	changed := u != *o
	*o = u
	return changed
}

// address returns the origin of the register that in reads or writes memory
// through. The loader may change the offset of an instruction with a CO-RE
// relocation after the validation, so no place in the stack is known for it.
func (f *pluginFlow) address(st *flowState, base asm.Register, in *asm.Instruction) origin {
	o := st.reg(base)
	if relocated(in) {
		o.stack = f.stacks.blur(o.stack)
	}
	return o
}

func relocated(in *asm.Instruction) bool {
	return btf.CORERelocationMetadata(in) != nil
}

// loadStack returns what fn may read as 8 bytes at base+off from the stack.
func (f *pluginFlow) loadStack(st *flowState, fn int, base stackSet, off int16) origin {
	places, known := f.stacks.places(base)
	if !known {
		return f.spilled
	}
	out := origin{}
	for _, p := range places {
		slot, ok := p.slot(off)
		switch {
		case !ok:
			out = f.union(out, f.spilled)
		case p.frame == fn:
			out = f.union(out, f.union(st.slot(slot), f.funcs[fn].foreign[slot]))
		default:
			out = f.union(out, f.outerSlot(fn, p.frame, slot))
		}
		out = f.union(out, f.stray)
	}
	return out
}

// outerSlot returns what fn may read from a slot of the frame of another
// function.
func (f *pluginFlow) outerSlot(fn, frame, slot int) origin {
	reader, owner := f.funcs[fn], f.funcs[frame]
	if held := reader.outer[frame]; held != nil && !reader.detached {
		o := f.union(held[slot], owner.foreign[slot])
		if wrote := reader.wrote[frame]; wrote != nil {
			o = f.union(o, wrote[slot])
		}
		return o
	}
	return owner.spilled[slot]
}

// passFrames tells the function callee what the frame of its caller fn holds
// at the call, and what fn knows about the frames below. A function that gets a
// frame of its own this way is running twice, and a place in its frame no longer
// says which of the two it is in, so the program is refused. The kernel does not
// load recursive functions either, but it may miss a call through a callback.
func (f *pluginFlow) passFrames(callee, fn int, st *flowState) {
	if _, running := f.funcs[fn].outer[callee]; running || callee == fn {
		f.refuse = fmt.Errorf("the function at instruction #%d calls itself with a pointer into its own stack frame", callee)
		return
	}
	to, from := f.function(callee), f.funcs[fn]
	grew := f.growFrame(to.outer, fn, st.slots)
	for _, table := range []frameTable{from.outer, from.wrote} {
		for frame, slots := range table {
			grew = f.growFrame(to.outer, frame, slots) || grew
		}
	}
	if from.detached && !to.detached {
		to.detached = true
		grew = true
	}
	if grew {
		f.enqueueAll()
	}
}

// applyWrites brings what the function callee stored to other frames into the
// state of its caller fn after the call. callee may have other callers, whose
// frames are not on the stack here.
func (f *pluginFlow) applyWrites(callee, fn int, st *flowState) {
	f.steps++
	to, from := f.funcs[fn], f.function(callee)
	grew := false
	for frame, slots := range from.wrote {
		if frame != fn {
			if _, below := to.outer[frame]; below || to.detached {
				grew = f.growFrame(to.wrote, frame, slots) || grew
			}
			continue
		}
		f.steps += flowStackSlots / 4
		for i := range slots {
			st.setSlot(i, f.union(st.slot(i), slots[i]))
		}
	}
	if grew {
		f.enqueueAll()
	}
}

// passesStack reports whether an argument in st may lead to a stack frame.
func passesStack(st *flowState) bool {
	for r := asm.R1; r <= asm.R5; r++ {
		if st.regs[r].stack != noStack || st.regs[r].unknown() {
			return true
		}
	}
	return false
}

// passesPlace reports whether an argument in st is known to point into a stack
// frame.
func passesPlace(st *flowState) bool {
	for r := asm.R1; r <= asm.R5; r++ {
		if st.regs[r].stack != noStack {
			return true
		}
	}
	return false
}

// callBack enters the function whose address is callback with args, as a helper
// called by fn does while the frame of fn holds what st says.
func (f *pluginFlow) callBack(callback origin, args flowState, fn int, st *flowState) {
	if callback.code > 0 && !callback.unknown() {
		target := int(callback.code) - 1
		if passesStack(&args) {
			f.passFrames(target, fn, st)
		}
		f.enterFunction(target, args)
		return
	}
	// It can be any function the program takes the address of, also one that
	// is only seen later (takeAddress), which brings the analysis back here.
	if passesPlace(&args) {
		for target := range f.callbacks {
			f.passFrames(target, fn, st)
		}
	}
	if grew := f.join(&f.anyArgs, &args); grew || !f.anyCalled {
		f.anyCalled = true
		for target := range f.callbacks {
			f.enterDetached(target, f.anyArgs)
		}
	}
}

// takeAddress records that the program takes the address of the function at
// target.
func (f *pluginFlow) takeAddress(target int) {
	if _, known := f.callbacks[target]; known {
		return
	}
	f.callbacks[target] = struct{}{}
	if f.anyCalled {
		f.enterDetached(target, f.anyArgs)
		// The calls that can reach any callback can now reach this one too.
		f.enqueueAll()
	}
}

// enterCallbacks enters the callback that a helper or kfunc is given, with the
// arguments it will get.
func (f *pluginFlow) enterCallbacks(in *asm.Instruction, fn int, st *flowState) {
	if in.IsBuiltinCall() {
		args := flowState{}
		switch asm.BuiltinFunc(in.Constant) {
		case asm.FnLoop:
			// callback(index, ctx)
			args.regs[asm.R2] = st.regs[asm.R3]
			f.callBack(st.regs[asm.R2], args, fn, st)
			return
		case asm.FnUserRingbufDrain:
			// callback(dynptr, ctx)
			args.regs[asm.R1] = origin{flags: originUnknown}
			args.regs[asm.R2] = st.regs[asm.R3]
			f.callBack(st.regs[asm.R2], args, fn, st)
			return
		case asm.FnForEachMapElem:
			// callback(map, key, value, ctx), with pointers into the map
			for r := asm.R1; r <= asm.R3; r++ {
				args.regs[r] = st.regs[asm.R1]
			}
			args.regs[asm.R4] = st.regs[asm.R3]
			f.callBack(st.regs[asm.R2], args, fn, st)
			return
		case asm.FnTimerSetCallback:
			// callback(map, key, value) of the map that holds the timer
			for r := asm.R1; r <= asm.R3; r++ {
				args.regs[r] = st.regs[asm.R1]
			}
			f.callBack(st.regs[asm.R2], args, fn, st)
			return
		}
	}
	for r := asm.R1; r <= asm.R5; r++ {
		switch code := st.regs[r].code; {
		case code > 0:
			f.enterDetached(int(code)-1, unknownArgs())
		case code == anyCode:
			f.callBack(st.regs[r], unknownArgs(), fn, st)
		}
	}
}

// enterCallee passes the arguments of a call to the BPF function it calls or to
// the callback it hands to a helper.
func (f *pluginFlow) enterCallee(i, block, fn int, st *flowState) error {
	in := &f.ins[i]
	if !in.IsFunctionReference() {
		if in.OpCode.JumpOp() == asm.Call {
			f.enterCallbacks(in, fn, st)
		}
		return nil
	}
	target, ok, err := f.functionTarget(i)
	if err != nil || !ok {
		return err
	}
	if in.IsLoadOfFunctionPointer() {
		f.takeAddress(target)
		return nil
	}
	if passesStack(st) {
		f.passFrames(target, fn, st)
	}
	f.enterFunction(target, *st).callers[block] = struct{}{}
	return nil
}

// step applies one instruction of the function fn that is not a jump to st.
func (f *pluginFlow) step(i, fn int, st *flowState) {
	in := &f.ins[i]
	switch in.OpCode.Class() {
	case asm.LdClass:
		f.stepLoadImm(i, st)
	case asm.LdXClass:
		st.setReg(in.Dst, f.load(st, fn, in.Src, in))
	case asm.StClass, asm.StXClass:
		f.stepStore(in, fn, st)
	case asm.ALUClass, asm.ALU64Class:
		f.stepALU(in, st)
	case asm.JumpClass, asm.Jump32Class:
		f.stepCall(i, fn, st)
	}
}

func (f *pluginFlow) stepLoadImm(i int, st *flowState) {
	in := &f.ins[i]
	if !in.OpCode.IsDWordLoad() {
		// The legacy packet loads return in R0 and clobber R1..R5.
		for r := asm.R0; r <= asm.R5; r++ {
			st.regs[r] = origin{}
		}
		return
	}
	o := origin{}
	switch {
	case in.IsLoadFromMap():
		o.flags = originUnknown
		if bit, ok := f.bits[in.Reference()]; ok {
			o = origin{maps: 1 << bit}
		}
	case in.IsLoadOfFunctionPointer():
		o.code = anyCode
		if target, ok, err := f.functionTarget(i); err == nil && ok {
			o.code = codeRef(target + 1)
		}
	}
	st.setReg(in.Dst, o)
}

// load returns the origin of the value that in reads from memory at base. Only a
// stack frame holds pointers into a map: what a map, the context, a packet or
// a kernel object holds is not one the kernel lets a program write through.
func (f *pluginFlow) load(st *flowState, fn int, base asm.Register, in *asm.Instruction) origin {
	if in.OpCode.Size() != asm.DWord {
		return origin{}
	}
	from := f.address(st, base, in)
	out := f.loadStack(st, fn, from.stack, in.Offset)
	if from.unknown() {
		out.flags |= originUnknown
	}
	return out
}

func (f *pluginFlow) stepStore(in *asm.Instruction, fn int, st *flowState) {
	if in.OpCode.Class() == asm.StXClass && in.OpCode.Mode() == asm.AtomicMode {
		f.stepAtomic(in, fn, st)
		return
	}
	if in.OpCode.Size() != asm.DWord {
		return
	}
	value := origin{}
	if in.OpCode.Class() == asm.StXClass {
		value = st.reg(in.Src)
	}
	f.storeStack(st, fn, in, value)
}

// stepAtomic handles the atomics that read memory into a register, and
// store-release, which is a store.
func (f *pluginFlow) stepAtomic(in *asm.Instruction, fn int, st *flowState) {
	op := in.OpCode.AtomicOp()
	switch {
	case op == loadAcqAtomicOp:
		st.setReg(in.Dst, f.load(st, fn, in.Src, in))
	case op == storeRelAtomicOp:
		if in.OpCode.Size() == asm.DWord {
			f.storeStack(st, fn, in, st.reg(in.Src))
		}
	case op == asm.CmpXchg:
		st.regs[asm.R0] = f.load(st, fn, in.Dst, in)
	case op&(asm.FetchAdd&^asm.AddAtomic) != 0:
		st.setReg(in.Src, f.load(st, fn, in.Dst, in))
	}
}

// stepALU follows moves and pointer arithmetic. The kernel allows a pointer
// only 64-bit moves, additions and subtractions; the result of anything else
// is a scalar.
func (f *pluginFlow) stepALU(in *asm.Instruction, st *flowState) {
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
		sum := f.union(st.reg(in.Dst), st.reg(in.Src))
		sum.stack = f.stacks.blur(sum.stack)
		st.setReg(in.Dst, sum)
	case op == asm.Add, op == asm.Sub:
		// A pointer minus a scalar is still that pointer, and a pointer
		// minus a pointer is a scalar.
		moved := st.reg(in.Dst)
		switch {
		case fromReg || relocated(in):
			moved.stack = f.stacks.blur(moved.stack)
		case op == asm.Add:
			moved.stack = f.stacks.shift(moved.stack, in.Constant)
		default:
			moved.stack = f.stacks.shift(moved.stack, -in.Constant)
		}
		st.setReg(in.Dst, moved)
	default:
		st.setReg(in.Dst, origin{})
	}
}

// applyCallbackWrites is applyWrites for the callback of a helper call.
func (f *pluginFlow) applyCallbackWrites(in *asm.Instruction, fn int, st *flowState) {
	switch asm.BuiltinFunc(in.Constant) {
	case asm.FnLoop, asm.FnForEachMapElem, asm.FnUserRingbufDrain:
	default:
		return
	}
	callback := st.regs[asm.R2]
	if callback.code > 0 && !callback.unknown() {
		f.applyWrites(int(callback.code)-1, fn, st)
		return
	}
	for target := range f.callbacks {
		f.applyWrites(target, fn, st)
	}
}

// stepCall sets R0 to what a call may return, drops the argument registers, and
// applies what the functions it calls did to the stack.
func (f *pluginFlow) stepCall(i, fn int, st *flowState) {
	in := &f.ins[i]
	if in.OpCode.JumpOp() != asm.Call {
		return
	}
	ret := origin{flags: originUnknown}
	switch {
	case in.IsBuiltinCall():
		ret = helperReturn(asm.BuiltinFunc(in.Constant), st)
		f.applyCallbackWrites(in, fn, st)
	case in.IsFunctionCall():
		if target, ok, err := f.functionTarget(i); err == nil && ok {
			ret = f.funcs[target].ret
			f.applyWrites(target, fn, st)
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
		f.step(i, owner, &st)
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
