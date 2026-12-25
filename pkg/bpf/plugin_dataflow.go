package bpf

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// This file computes where the pointers of a plugin program may point, which
// is what the plugin contract is checked against: the target of every store,
// the arguments a helper writes through, and the map of every bpf_tail_call.
//
// It is a forward dataflow analysis over the program's control flow graph.
// Each register and stack slot holds the set of things its value may be
// (origin): pointers into maps, places on the stack, functions, a constant.
// Where two paths meet, the sets are united, so an instruction sees every map
// that any path can bring to it, whatever order the compiler laid the paths out
// in. Calls between BPF functions carry the sets into the callee's arguments
// and back through its return value. A branch whose condition compares two
// constants continues on one side only, as the kernel follows it, so that a
// function can be told by a constant argument what to do.
//
// The result is the least fixed point of monotone equations, and everything
// that could depend on an order (which function is entered first, which limit
// is reached) goes by instruction number. The same program therefore always
// gets the same result.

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
	// maxFlowBlocks bounds the memory: every block keeps a state of the
	// registers (440 bytes) and, once the function stored to a slot, an array
	// of the 64 stack slots (2.5 KiB), so at most about 200 MiB.
	maxFlowBlocks = 1 << 16
	// maxNamedCallbacks is how many functions that the program takes the
	// address of are told apart. anyCode stands for the others.
	maxNamedCallbacks = 63
	anyCode           = 1 << maxNamedCallbacks
	// outerFrameWork is what remembering another function's frame costs, in
	// steps. It is an array of the stack slots too, so this bounds how many
	// there can be.
	outerFrameWork = 1 << 10
)

// flowState is the origin of every register and stack slot before one
// instruction. slots is shared between states and copied on write; nil stands
// for a frame nothing was stored to. The kernel lets a program read such a slot
// and takes what it finds for a number.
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
	if s.slots == st.slots {
		return grew
	}
	return f.updateSlots(st, 0, func(i int, o origin) origin { return f.union(o, s.slot(i)) }) || grew
}

// updateSlots changes the slots of st from the one numbered first on, and
// reports whether any of them is another one now.
func (f *pluginFlow) updateSlots(st *flowState, first int, change func(i int, o origin) origin) bool {
	f.steps += flowStackSlots / 4
	var next *[flowStackSlots]origin
	for i := first; i < flowStackSlots; i++ {
		old := st.slot(i)
		o := change(i, old)
		if o == old {
			continue
		}
		if next == nil {
			next = st.copySlots()
		}
		next[i] = o
	}
	if next == nil {
		return false
	}
	st.slots = next
	return true
}

// slot returns what slot i of the frame holds. A slot that the function did
// not write to holds what an earlier call left there, which the kernel reads
// back as a number.
func (st *flowState) slot(i int) origin {
	if st.slots == nil {
		return scalarValue
	}
	return st.slots[i]
}

func (st *flowState) copySlots() *[flowStackSlots]origin {
	next := new([flowStackSlots]origin)
	for i := range next {
		next[i] = st.slot(i)
	}
	return next
}

func (st *flowState) setSlot(i int, o origin) {
	if st.slot(i) == o {
		return
	}
	next := st.copySlots()
	next[i] = o
	st.slots = next
}

// reg returns the origin of r; a register number the kernel does not know
// counts as unknown.
func (st *flowState) reg(r asm.Register) origin {
	if int(r) >= len(st.regs) {
		return unknownValue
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
	// returned is set once an exit was seen. What follows a call is not looked
	// at before that: a return value that is not known yet is not one that can
	// be anything.
	returned bool
	// root marks code that no analysed path reaches from the entry. The
	// kernel refuses unreachable code, so this is code it reaches in a way
	// the analysis does not know. It is checked as strictly as the entry body.
	root bool

	// spilled is what any function ever stored to each slot of this one's
	// frame, and foreign the part that detached functions stored there.
	// Only the pointers in spilled count, because what is read by it can always
	// be a number.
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
	coll    *ebpf.CollectionSpec             // the ELF, or nil
	offsets []asm.RawInstructionOffset       // raw offset of each instruction
	byRaw   map[asm.RawInstructionOffset]int // and back
	symbols map[string]int                   // instruction carrying each symbol
	names   []string                         // map names by bit number
	bits    map[string]int

	leader []bool       // instruction starts a basic block
	in     []*flowState // state before a block, by its first instruction
	owner  []int        // function each visited instruction belongs to, or -1
	dead   []bool       // instruction that only a constant condition leads to, the wrong way
	funcs  map[int]*flowFunc
	queue  []int
	queued []bool
	steps  int
	refuse error // set when the program turns out to be one to refuse

	stacks *stackSets
	// spilled is every pointer ever stored to any stack frame, and stray what
	// was stored where the slot is not known, which can be any.
	spilled, stray origin
	// callbacks are the functions whose address the program has an instruction
	// to take, in the order of those instructions, and codeBits the bit of
	// each in origin.code. taken says which of the instructions were reached.
	// anyArgs is what a helper may pass to one of the functions when it is not
	// known to which; anyCalled says that there is such a call.
	callbacks []int
	codeBits  map[int]uint64
	taken     map[int]bool
	anyArgs   flowState
	anyCalled bool
	// unseenReturns counts the functions that returnFromAll let return.
	unseenReturns int
	// mapChecked and mapNoKptr cache, by map bit, whether each map's values
	// are free of kptr fields (valuesHoldNumbers). kptrTypes caches walked
	// BTF types across maps so shared nested types are scanned at most once.
	mapChecked uint64
	mapNoKptr  uint64
	kptrTypes  map[btf.Type]bool
	// kfuncs holds the prototype of each kfunc of coll by name
	// (kfuncPrototype).
	kfuncs map[string]*btf.FuncProto
}

// analyzePluginFlow runs the analysis to its fixed point. An error means that
// the control flow cannot be followed, and the program must be refused. coll is
// the ELF the program is from, or nil. It has the prototypes of the kfuncs.
func analyzePluginFlow(ins asm.Instructions, coll *ebpf.CollectionSpec) (*pluginFlow, error) {
	if len(ins) > maxFlowInstructions {
		return nil, fmt.Errorf("it has more than %d instructions, which the kernel does not load", maxFlowInstructions)
	}
	f := &pluginFlow{
		ins:       ins,
		coll:      coll,
		offsets:   make([]asm.RawInstructionOffset, len(ins)),
		byRaw:     make(map[asm.RawInstructionOffset]int, len(ins)),
		symbols:   make(map[string]int),
		bits:      make(map[string]int),
		leader:    make([]bool, len(ins)),
		in:        make([]*flowState, len(ins)),
		owner:     make([]int, len(ins)),
		queued:    make([]bool, len(ins)),
		funcs:     make(map[int]*flowFunc),
		dead:      make([]bool, len(ins)),
		codeBits:  make(map[int]uint64),
		taken:     make(map[int]bool),
		stacks:    newStackSets(),
		kptrTypes: make(map[btf.Type]bool),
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
	args := flowState{}
	args.regs[asm.R1] = otherValue // the context
	f.enterFunction(0, args)
	if err := f.settle(); err != nil {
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
		name := loadedMap(in)
		if _, known := f.bits[name]; known || name == "" {
			continue
		}
		if len(f.names) == maxFlowMaps {
			return fmt.Errorf("it uses more than %d maps, which the kernel does not load", maxFlowMaps)
		}
		f.bits[name] = len(f.names)
		f.names = append(f.names, name)
	}
	return nil
}

// kconfigMap is the name of the read-only map the loader makes for the extern
// __kconfig variables of an ELF.
const kconfigMap = ".kconfig"

// loadedMap returns the name of the map whose address, or that of its value,
// the instruction loads, and "" when it loads none or does not say which. An
// __kconfig variable is the one that has no name here (checkMapReference).
func loadedMap(in *asm.Instruction) string {
	switch {
	case !in.IsLoadFromMap():
		return ""
	case in.Reference() == "" && in.Src == asm.PseudoMapValue && int32(in.Constant) == 0:
		return kconfigMap
	}
	return in.Reference()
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
				if in.IsLoadOfFunctionPointer() {
					f.addCallback(target)
				}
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

// addCallback gives the function at target, whose address the program takes, a
// bit in origin.code.
func (f *pluginFlow) addCallback(target int) {
	if _, known := f.codeBits[target]; known {
		return
	}
	f.codeBits[target] = anyCode
	if len(f.callbacks) < maxNamedCallbacks {
		f.codeBits[target] = 1 << len(f.callbacks)
	}
	f.callbacks = append(f.callbacks, target)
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
	for r := asm.R1; r <= asm.R5; r++ {
		if start.regs[r] = st.regs[r].unnamed(); start.regs[r] != (origin{}) {
			start.regs[r].id = -originID(r)
		}
	}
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
		st.regs[r] = unknownValue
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

// settle runs the analysis until nothing is left that only more than the known
// calls can lead to: the code after a call of a function that was not seen to
// return, and the functions whose address is taken but was not seen to reach a
// helper, which something unknown may call. All of one kind start together, so
// that what one of them passes to another does not depend on an order.
func (f *pluginFlow) settle() error {
	for {
		if err := f.run(); err != nil {
			return err
		}
		if !f.returnFromAll() && !f.enterTaken() {
			return nil
		}
	}
}

// returnFromAll lets the functions return that are called and were not seen to.
func (f *pluginFlow) returnFromAll() bool {
	found := false
	for _, target := range slices.Sorted(maps.Keys(f.funcs)) {
		if fn := f.funcs[target]; len(fn.callers) > 0 && !fn.returned {
			f.returnFrom(target, unknownValue)
			f.unseenReturns++
			found = true
		}
	}
	return found
}

// enterTaken enters the functions whose address is taken that were not entered.
func (f *pluginFlow) enterTaken() bool {
	found := false
	for _, target := range f.callbacks {
		if f.taken[target] && f.in[target] == nil {
			f.enterDetached(target, unknownArgs())
			found = true
		}
	}
	return found
}

// runUnreached analyses the instructions no path reached as functions of their
// own, knowing nothing about their registers. Code behind a constant condition
// is left out: nothing runs it, and the kernel does not look at it either.
func (f *pluginFlow) runUnreached() error {
	f.markDead()
	for i := range f.ins {
		if f.owner[i] >= 0 || f.dead[i] {
			continue
		}
		f.leader[i] = true
		st := flowState{}
		for r := range st.regs {
			st.regs[r] = unknownValue
		}
		st.regs[asm.R10] = f.frame(i)
		fn := f.function(i)
		fn.root, fn.detached = true, true
		f.flowTo(i, &st)
		if err := f.settle(); err != nil {
			return err
		}
		f.markDead()
	}
	return nil
}

// markDead marks the instructions that can be reached only over the side of a
// branch that its constant condition never takes.
func (f *pluginFlow) markDead() {
	f.steps += len(f.ins)/8 + 1
	var work []int
	visit := func(from int) {
		for _, next := range f.successors(from) {
			if f.owner[next] < 0 && !f.dead[next] {
				f.dead[next] = true
				work = append(work, next)
			}
		}
	}
	for i := range f.ins {
		op := f.ins[i].OpCode.JumpOp()
		if f.owner[i] >= 0 && f.ins[i].OpCode.Class().IsJump() && op != asm.Call && op != asm.Exit {
			visit(i)
		}
	}
	for len(work) > 0 {
		from := work[len(work)-1]
		work = work[:len(work)-1]
		visit(from)
	}
}

// successors lists the instructions that the kernel takes to follow i, with
// the function i refers to.
func (f *pluginFlow) successors(i int) []int {
	in := &f.ins[i]
	out := make([]int, 0, 2)
	op := in.OpCode.JumpOp()
	switch {
	case in.IsFunctionReference():
		if target, ok, err := f.functionTarget(i); err == nil && ok {
			out = append(out, target)
		}
	case op == asm.Exit:
		return nil
	case in.OpCode.Class().IsJump() && op != asm.Call:
		if target, err := f.jumpTarget(i); err == nil {
			out = append(out, target)
		}
		if op == asm.Ja {
			return out
		}
	}
	if i+1 < len(f.ins) {
		out = append(out, i+1)
	}
	return out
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
		if f.steps++; f.overStepLimit() {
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
		if returns, err := f.enterCallee(i, block, fn, &st); err != nil || !returns {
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
	taken, next := f.condition(in, st)
	if taken != nil {
		if err := f.follow(target, fn, taken); err != nil {
			return err
		}
	}
	if next != nil && i+1 < len(f.ins) {
		return f.follow(i+1, fn, next)
	}
	return nil
}

// condition returns st as it is where the conditional jump in is taken and
// where it is not, and nil for a side that is never reached.
func (f *pluginFlow) condition(in *asm.Instruction, st *flowState) (taken, next *flowState) {
	yes, no := *st, *st
	reg, dst, src := in.Dst, st.reg(in.Dst), number(int64(int32(in.Constant)))
	if in.OpCode.Source() == asm.RegSource {
		src = st.reg(in.Src)
	}
	if relocated(in) {
		return &yes, &no
	}
	if !src.isNumber() {
		if !dst.isNumber() || in.OpCode.Source() != asm.RegSource {
			return &yes, &no
		}
		// An equality holds both ways round, and only an equality is
		// learnt from below.
		reg, dst, src = in.Src, src, dst
	}
	if dst.isNumber() {
		if holds, ok := compareNumbers(in, dst.num, src.num); ok && holds {
			return &yes, nil
		} else if ok {
			return nil, &no
		}
		return &yes, &no
	}
	if in.OpCode.Class() != asm.JumpClass {
		return &yes, &no
	}
	equal, different := &yes, &no
	switch in.OpCode.JumpOp() {
	case asm.JEq:
	case asm.JNE:
		equal, different = &no, &yes
	default:
		return &yes, &no
	}
	if src.num == 0 && dst.neverZero() {
		// A pointer that is not the NULL of a failed lookup is no 0, as
		// the kernel knows it (reg_not_null).
		if equal == &yes {
			return nil, &no
		}
		return &yes, nil
	}
	f.refine(equal, reg, func(o origin) origin { return o.equalTo(src.num) })
	f.refine(different, reg, func(o origin) origin { return o.differentFrom(src.num) })
	return &yes, &no
}

// refine applies what a condition says about the value in r to it and to every
// place that holds the same value.
func (f *pluginFlow) refine(st *flowState, r asm.Register, learn func(origin) origin) {
	id := st.reg(r).id
	st.setReg(r, learn(st.reg(r)))
	if id != 0 {
		f.eachNamed(st, id, learn)
	}
}

// eachNamed changes every register and slot that holds the value named id.
func (f *pluginFlow) eachNamed(st *flowState, id originID, change func(origin) origin) {
	for r := range st.regs {
		if st.regs[r].id == id {
			st.regs[r] = change(st.regs[r])
		}
	}
	if st.slots == nil {
		return
	}
	f.updateSlots(st, 0, func(_ int, o origin) origin {
		if o.id != id {
			return o
		}
		return change(o)
	})
}

// define puts the value that the instruction i makes into R0, under the name
// of the instruction. What the instruction made when it ran before loses it.
func (f *pluginFlow) define(i int, st *flowState, value origin) {
	id := originID(i + 1)
	f.eachNamed(st, id, origin.unnamed)
	value.id = id
	st.regs[asm.R0] = value
}

// returnFrom records what the function fn may return.
func (f *pluginFlow) returnFrom(fn int, ret origin) {
	callee := f.funcs[fn]
	if ret == (origin{}) {
		ret = otherValue
	}
	if grew := f.grow(&callee.ret, ret.unnamed()); !grew && callee.returned {
		return
	}
	callee.returned = true
	for _, block := range slices.Sorted(maps.Keys(callee.callers)) {
		f.enqueue(block)
	}
}

// storeStack records what the store in of the function fn writes to the stack.
// Only an aligned 8-byte store keeps a pointer usable. The kernel reads a slot
// that anything else was stored to back as a number.
func (f *pluginFlow) storeStack(st *flowState, fn int, in *asm.Instruction, value origin) {
	base := f.address(st, in.Dst, in)
	if base.stack == noStack && !base.unknown() {
		return
	}
	switch {
	case value == (origin{}):
		value = otherValue
	case in.OpCode.Size() != asm.DWord:
		value = scalarValue
	}
	places, known := f.stacks.places(base.stack)
	grew := false
	if !known || base.unknown() {
		grew = f.grow(&f.stray, value.unnamed())
	}
	// The slot loses what it held when the store cannot go anywhere else.
	replaces := base.onlyStack() && len(places) == 1
	for _, p := range places {
		slot, aligned, ok := p.slot(in.Offset)
		switch {
		case !ok || !aligned && in.OpCode.Size() == asm.DWord:
			grew = f.grow(&f.stray, value.unnamed()) || grew
		case p.frame == fn && replaces:
			st.setSlot(slot, value)
		case p.frame == fn:
			st.setSlot(slot, f.union(st.slot(slot), value))
		default:
			grew = f.storeOuter(fn, p.frame, slot, value) || grew
		}
		if ok {
			grew = f.grow(&f.funcs[p.frame].spilled[slot], value.pointers()) || grew
		}
	}
	if f.grow(&f.spilled, value.pointers()) || grew {
		f.enqueueAll()
	}
}

// storeOuter records that fn stored value to a slot of the frame of another
// function, and reports whether that is new.
func (f *pluginFlow) storeOuter(fn, frame, slot int, value origin) bool {
	held, added := f.frameOf(f.funcs[fn].wrote, frame)
	grew := f.grow(&held[slot], value.unnamed())
	if f.funcs[fn].detached {
		grew = f.grow(&f.funcs[frame].foreign[slot], value.unnamed()) || grew
	}
	return grew || added
}

// overwrite records that a call may write to the stack from base on: size bytes,
// or as many as there are up to the top of the frame when size is negative.
// What it writes is any bytes, not only a number: up to Linux 6.18 the
// verifier takes the memory that bpf_fib_lookup and a few other helpers write
// for memory they read, and keeps a pointer spilled there.
func (f *pluginFlow) overwrite(st *flowState, fn int, base origin, size int64) {
	places, known := f.stacks.places(base.stack)
	grew := false
	if !known || base.unknown() {
		grew = f.grow(&f.stray, otherValue)
	}
	for _, p := range places {
		first, _, ok := p.slot(0)
		if !ok || size == 0 {
			continue
		}
		end := flowStackSlots
		if last, _, ok := p.slot(int16(size - 1)); ok && size > 0 && size <= 8*flowStackSlots {
			end = last + 1
		}
		if p.frame == fn {
			f.updateSlots(st, first, func(i int, o origin) origin {
				if i >= end {
					return o
				}
				return f.union(o, otherValue)
			})
			continue
		}
		f.steps += flowStackSlots / 4
		for slot := first; slot < end; slot++ {
			grew = f.storeOuter(fn, p.frame, slot, otherValue) || grew
		}
	}
	if grew {
		f.enqueueAll()
	}
}

// frameTable holds the stack slots of functions' frames, by function.
type frameTable map[int]*[flowStackSlots]origin

// frameOf returns the slots that table has for frame, and whether it adds them.
// That the frame is there at all counts too: passFrames goes by it.
func (f *pluginFlow) frameOf(table frameTable, frame int) (slots *[flowStackSlots]origin, added bool) {
	slots, known := table[frame]
	if !known {
		f.steps += outerFrameWork
		slots = new([flowStackSlots]origin)
		table[frame] = slots
	}
	return slots, !known
}

// growFrame unites the slots into what table has for frame. It reports whether
// that changed the table.
func (f *pluginFlow) growFrame(table frameTable, frame int, slot func(i int) origin) bool {
	held, grew := f.frameOf(table, frame)
	f.steps += flowStackSlots / 4
	for i := range held {
		grew = f.grow(&held[i], slot(i).unnamed()) || grew
	}
	return grew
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
		return f.union(f.spilled, otherValue)
	}
	out := f.stray
	for _, p := range places {
		slot, aligned, ok := p.slot(off)
		switch {
		case !ok || !aligned:
			out = f.union(out, f.union(f.spilled, otherValue))
		case p.frame == fn:
			out = f.union(out, f.union(st.slot(slot), f.funcs[fn].foreign[slot]))
		default:
			out = f.union(out, f.outerSlot(fn, p.frame, slot))
		}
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
	return f.union(owner.spilled[slot], otherValue)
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
	grew := f.growFrame(to.outer, fn, st.slot)
	for _, table := range []frameTable{from.outer, from.wrote} {
		for _, frame := range slices.Sorted(maps.Keys(table)) {
			slots := table[frame]
			grew = f.growFrame(to.outer, frame, func(i int) origin { return slots[i] }) || grew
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
	for _, frame := range slices.Sorted(maps.Keys(from.wrote)) {
		slots := from.wrote[frame]
		if frame != fn {
			if _, below := to.outer[frame]; below || to.detached {
				grew = f.growFrame(to.wrote, frame, func(i int) origin { return slots[i] }) || grew
			}
			continue
		}
		f.updateSlots(st, 0, func(i int, o origin) origin { return f.union(o, slots[i]) })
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

// codeTargets returns the functions whose address the value may be. known is
// false when it can be any the program takes the address of.
func (f *pluginFlow) codeTargets(o origin) (targets []int, known bool) {
	if o.unknown() || o.code&anyCode != 0 {
		return nil, false
	}
	for bit, target := range f.callbacks {
		if bit < maxNamedCallbacks && o.code&(1<<bit) != 0 {
			targets = append(targets, target)
		}
	}
	return targets, true
}

// callBack enters the function whose address is callback with args, as a helper
// called by fn does while the frame of fn holds what st says. A value that is
// no function is left to the kernel, which refuses the call.
func (f *pluginFlow) callBack(callback origin, args flowState, fn int, st *flowState) {
	if targets, known := f.codeTargets(callback); known {
		for _, target := range targets {
			if passesStack(&args) {
				f.passFrames(target, fn, st)
			}
			f.enterFunction(target, args)
		}
		return
	}
	// It can be any function the program takes the address of, also one that
	// is only seen later (takeAddress), which brings the analysis back here.
	targets := f.takenCallbacks()
	if passesPlace(&args) {
		for _, target := range targets {
			f.passFrames(target, fn, st)
		}
	}
	if grew := f.join(&f.anyArgs, &args); grew || !f.anyCalled {
		f.anyCalled = true
		for _, target := range targets {
			f.enterDetached(target, f.anyArgs)
		}
	}
}

// takenCallbacks lists the functions whose address was taken so far.
func (f *pluginFlow) takenCallbacks() []int {
	f.steps += len(f.taken)
	out := make([]int, 0, len(f.taken))
	for _, target := range f.callbacks {
		if f.taken[target] {
			out = append(out, target)
		}
	}
	return out
}

// takeAddress records that the program takes the address of the function at
// target.
func (f *pluginFlow) takeAddress(target int) {
	if f.taken[target] {
		return
	}
	f.taken[target] = true
	if f.anyCalled {
		f.enterDetached(target, f.anyArgs)
		// The calls that can reach any callback can now reach this one too.
		f.enqueueAll()
	}
}

// callbackCall returns the arguments of the callback that the helper call in
// runs, and the register with its address. ok is false for any other call.
func callbackCall(in *asm.Instruction, st *flowState) (callback asm.Register, args flowState, ok bool) {
	if !in.IsBuiltinCall() {
		return 0, args, false
	}
	switch asm.BuiltinFunc(in.Constant) {
	case asm.FnLoop:
		// callback(index, ctx)
		args.regs[asm.R1] = scalarValue
		args.regs[asm.R2] = st.regs[asm.R3]
	case asm.FnUserRingbufDrain:
		// callback(dynptr, ctx)
		args.regs[asm.R1] = unknownValue
		args.regs[asm.R2] = st.regs[asm.R3]
	case asm.FnFindVma:
		// callback(task, vma, ctx)
		args.regs[asm.R1], args.regs[asm.R2] = otherValue, otherValue
		args.regs[asm.R3] = st.regs[asm.R4]
		return asm.R3, args, true
	case asm.FnForEachMapElem:
		// callback(map, key, value, ctx), with pointers into the map
		for r := asm.R1; r <= asm.R3; r++ {
			args.regs[r] = st.regs[asm.R1]
		}
		args.regs[asm.R4] = st.regs[asm.R3]
	default:
		return 0, args, false
	}
	return asm.R2, args, true
}

// enterCallbacks enters the callback that a helper or kfunc is given, with the
// arguments it will get.
func (f *pluginFlow) enterCallbacks(in *asm.Instruction, fn int, st *flowState) {
	if callback, args, ok := callbackCall(in, st); ok {
		f.callBack(st.regs[callback], args, fn, st)
		return
	}
	if in.IsBuiltinCall() && asm.BuiltinFunc(in.Constant) == asm.FnTimerSetCallback {
		// callback(map, key, value) of the map that holds the timer. It runs
		// later, not during the call.
		args := flowState{}
		for r := asm.R1; r <= asm.R3; r++ {
			args.regs[r] = st.regs[asm.R1]
		}
		f.callBack(st.regs[asm.R2], args, fn, st)
		return
	}
	if in.IsBuiltinCall() {
		// No other helper takes a function: the kernel's helpers are
		// fixed, and those that do are above.
		return
	}
	args := argsAll
	if in.IsKfuncCall() {
		args = kfuncArgs(f.kfuncPrototype(in.Reference())) // only these reach the kfunc
	}
	for r := asm.R1; r <= asm.R5; r++ {
		if st.regs[r].code == 0 || !args.has(r) {
			continue
		}
		targets, known := f.codeTargets(st.regs[r])
		if !known {
			f.callBack(st.regs[r], unknownArgs(), fn, st)
		}
		for _, target := range targets {
			f.enterDetached(target, unknownArgs())
		}
	}
}

// enterCallee passes the arguments of a call to the BPF function it calls or to
// the callback it hands to a helper. returns is false while the function called
// was not seen to return.
func (f *pluginFlow) enterCallee(i, block, fn int, st *flowState) (returns bool, err error) {
	in := &f.ins[i]
	if !in.IsFunctionReference() {
		if in.OpCode.JumpOp() == asm.Call {
			f.enterCallbacks(in, fn, st)
		}
		return true, nil
	}
	target, ok, err := f.functionTarget(i)
	if err != nil || !ok {
		return true, err
	}
	if in.IsLoadOfFunctionPointer() {
		f.takeAddress(target)
		return true, nil
	}
	if passesStack(st) {
		f.passFrames(target, fn, st)
	}
	callee := f.enterFunction(target, *st)
	callee.callers[block] = struct{}{}
	return callee.returned, nil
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
		clear(st.regs[asm.R0:asm.R6])
		st.regs[asm.R0] = otherValue
		return
	}
	// A constant with a symbol or a CO-RE relocation is not taken for one: the
	// loader puts the address of a kernel variable, or the value of a type or
	// an enum of the running kernel, in its place. One without is a literal.
	o := otherValue
	switch {
	case in.IsConstantLoad(asm.DWord) && in.Reference() == "" && !relocated(in):
		o = number(in.Constant)
	case in.IsLoadFromMap():
		o = unknownValue
		if bit, ok := f.bits[loadedMap(in)]; ok {
			o = origin{maps: 1 << bit}
		}
	case in.IsLoadOfFunctionPointer():
		o = origin{code: anyCode}
		if target, ok, err := f.functionTarget(i); err == nil && ok {
			o.code = f.codeBits[target]
		}
	}
	st.setReg(in.Dst, o)
}

// load returns the origin of the value that in reads from memory at base. Only a
// stack frame holds pointers into a map: what a map, the context, a packet or
// a kernel object holds is not one the kernel lets a program write through.
func (f *pluginFlow) load(st *flowState, fn int, base asm.Register, in *asm.Instruction) origin {
	from := f.address(st, base, in)
	if in.OpCode.Size() != asm.DWord {
		// Fewer than 8 bytes of a map or the stack are a number. Of the
		// context, they may be a packet pointer (xdp_md.data).
		if from.resolved() {
			return scalarValue
		}
		return otherValue
	}
	out := origin{}
	if from.stack != noStack {
		out = f.loadStack(st, fn, from.stack, in.Offset)
	}
	if from.unknown() {
		return f.union(out, unknownValue)
	}
	switch {
	case from.onlyStack():
	case from.resolved() && from.code == 0 && f.valuesHoldNumbers(from):
		out = f.union(out, scalarValue)
	default:
		out = f.union(out, otherValue)
	}
	return out
}

func (f *pluginFlow) overStepLimit() bool {
	work := f.steps
	if f.stacks != nil {
		work += f.stacks.work
	}
	return work > maxFlowSteps
}

// valuesHoldNumbers reports whether 8 bytes read from a value of any map that o
// may point into are a number to the kernel: none of the values has a kptr,
// the one kind of field the kernel lets a program read a pointer from.
func (f *pluginFlow) valuesHoldNumbers(o origin) bool {
	if o.maps == 0 {
		return false
	}
	if o.maps&^f.mapChecked == 0 {
		return o.maps&^f.mapNoKptr == 0
	}
	if o.maps&f.mapChecked&^f.mapNoKptr != 0 {
		return false
	}
	for bit, name := range f.names {
		b := uint64(1) << bit
		if o.maps&b == 0 || f.mapChecked&b != 0 {
			continue
		}
		if !f.checkMapNoKptr(bit, name) {
			return false
		}
	}
	return o.maps&^f.mapNoKptr == 0
}

// checkMapNoKptr checks whether the values of the map at bit hold no kptr
// fields and caches the result in mapChecked and mapNoKptr.
func (f *pluginFlow) checkMapNoKptr(bit int, name string) bool {
	b := uint64(1) << bit
	if name == kconfigMap {
		f.mapNoKptr |= b
		f.mapChecked |= b
		return true
	}
	if f.coll == nil {
		f.mapChecked |= b
		return false
	}
	spec := f.coll.Maps[name]
	if spec != nil && (spec.Type == ebpf.ArrayOfMaps || spec.Type == ebpf.HashOfMaps) {
		spec = spec.InnerMap
	}
	if spec == nil {
		f.mapChecked |= b
		return false
	}
	noKptr := !f.typeHoldsKptr(spec.Value)
	if f.refuse != nil {
		return false
	}
	if noKptr {
		f.mapNoKptr |= b
	}
	f.mapChecked |= b
	return noKptr
}

// typeHoldsKptr reports whether a value of type t has a kptr field, caching
// walked types in kptrTypes and counting every visited type and member towards
// maxFlowSteps.
func (f *pluginFlow) typeHoldsKptr(t btf.Type) bool {
	if t == nil {
		return false
	}
	if res, ok := f.kptrTypes[t]; ok {
		return res
	}
	if f.kptrTypes == nil {
		f.kptrTypes = make(map[btf.Type]bool)
	}
	found, _, exceeded := f.walkKptr(t, map[btf.Type]bool{})
	if exceeded {
		return true
	}
	f.kptrTypes[t] = found
	return found
}

func (f *pluginFlow) walkKptr(t btf.Type, seen map[btf.Type]bool) (found, cyclic, exceeded bool) {
	if f.steps++; f.overStepLimit() {
		if f.refuse == nil {
			f.refuse = fmt.Errorf("its control flow is too complex to analyse (more than %d steps)", maxFlowSteps)
		}
		return true, false, true
	}
	if t == nil {
		return false, false, false
	}
	if res, ok := f.kptrTypes[t]; ok {
		return res, false, false
	}
	if seen[t] {
		return false, true, false
	}
	seen[t] = true
	found, cyclic, exceeded = f.walkKptrChildren(t, seen)
	if !exceeded && (found || !cyclic) {
		f.kptrTypes[t] = found
	}
	return found, cyclic, exceeded
}

func (f *pluginFlow) walkKptrChildren(t btf.Type, seen map[btf.Type]bool) (found, cyclic, exceeded bool) {
	switch v := t.(type) {
	case *btf.Pointer:
		tag, ok := v.Target.(*btf.TypeTag)
		return ok && strings.Contains(tag.Value, "kptr"), false, false
	case *btf.Struct:
		return f.walkKptrMembers(v.Members, seen)
	case *btf.Union:
		return f.walkKptrMembers(v.Members, seen)
	case *btf.Datasec:
		return f.walkKptrVars(v.Vars, seen)
	}
	if inner := kptrWrappedType(t); inner != nil {
		return f.walkKptr(inner, seen)
	}
	return false, false, false
}

func (f *pluginFlow) walkKptrMembers(members []btf.Member, seen map[btf.Type]bool) (found, cyclic, exceeded bool) {
	for _, m := range members {
		hit, c, over := f.walkKptr(m.Type, seen)
		if hit || over {
			return hit, c, over
		}
		cyclic = cyclic || c
	}
	return false, cyclic, false
}

func (f *pluginFlow) walkKptrVars(vars []btf.VarSecinfo, seen map[btf.Type]bool) (found, cyclic, exceeded bool) {
	for _, v := range vars {
		hit, c, over := f.walkKptr(v.Type, seen)
		if hit || over {
			return hit, c, over
		}
		cyclic = cyclic || c
	}
	return false, cyclic, false
}

func kptrWrappedType(t btf.Type) btf.Type {
	switch v := t.(type) {
	case *btf.Array:
		return v.Type
	case *btf.Var:
		return v.Type
	case *btf.Typedef:
		return v.Type
	case *btf.Const:
		return v.Type
	case *btf.Volatile:
		return v.Type
	case *btf.Restrict:
		return v.Type
	case *btf.TypeTag:
		return v.Type
	}
	return nil
}

func (f *pluginFlow) stepStore(in *asm.Instruction, fn int, st *flowState) {
	if in.OpCode.Class() == asm.StXClass && in.OpCode.Mode() == asm.AtomicMode {
		f.stepAtomic(in, fn, st)
		return
	}
	value := otherValue
	if in.OpCode.Class() == asm.StClass && !relocated(in) {
		value = number(int64(int32(in.Constant)))
	} else if in.OpCode.Class() == asm.StXClass {
		value = st.reg(in.Src)
	}
	f.storeStack(st, fn, in, value)
}

// stepAtomic handles the atomics: those that read memory into a register, and
// those that write it. What an atomic leaves in a stack slot is a number to the
// kernel, except for store-release, which is a store.
func (f *pluginFlow) stepAtomic(in *asm.Instruction, fn int, st *flowState) {
	op := in.OpCode.AtomicOp()
	switch op {
	case loadAcqAtomicOp:
		st.setReg(in.Dst, f.load(st, fn, in.Src, in))
		return
	case storeRelAtomicOp:
		f.storeStack(st, fn, in, st.reg(in.Src))
		return
	}
	old := f.load(st, fn, in.Dst, in)
	f.storeStack(st, fn, in, scalarValue)
	if op == asm.CmpXchg {
		st.regs[asm.R0] = old
	} else if op&(asm.FetchAdd&^asm.AddAtomic) != 0 {
		st.setReg(in.Src, old)
	}
}

// stepALU follows moves and pointer arithmetic. The kernel allows a pointer
// only 64-bit moves, additions and subtractions; the result of anything else
// is a number.
func (f *pluginFlow) stepALU(in *asm.Instruction, st *flowState) {
	if in.OpCode.ALUOp() == asm.Swap {
		st.setReg(in.Dst, swapNumber(in, st.reg(in.Dst)))
		return
	}
	src := number(int64(int32(in.Constant)))
	if in.OpCode.Source() == asm.RegSource {
		src = st.reg(in.Src)
	} else if relocated(in) {
		src = otherValue // the loader replaces the constant
	}
	op := in.OpCode.ALUOp()
	dst := st.reg(in.Dst)
	out := scalarValue
	switch {
	case op != asm.Mov && dst.isNumber() && src.isNumber():
		out = foldNumbers(in, dst.num, src.num)
	case in.OpCode.Class() == asm.ALUClass:
		// cilium/ebpf decodes a sign-extending mov as asm.MovSX8, MovSX16 or
		// MovSX32, which are no asm.Mov; the offset check covers the raw form.
		if op == asm.Mov && in.Offset == 0 && src.isNumber() {
			out = number(int64(uint32(src.num)))
		}
	case op == asm.Mov && in.Offset != 0:
		out = unknownValue // a cast between address spaces, or a sign extension
	case op == asm.Mov:
		out = src
	case op == asm.Add:
		out = f.add(dst, src)
	case op == asm.Sub:
		out = f.sub(dst, src)
	}
	st.setReg(in.Dst, out)
}

// applyCallbackWrites is applyWrites for the callback of a helper call.
func (f *pluginFlow) applyCallbackWrites(in *asm.Instruction, fn int, st *flowState) {
	callback, _, ok := callbackCall(in, st)
	if !ok {
		return
	}
	targets, known := f.codeTargets(st.regs[callback])
	if !known {
		targets = f.takenCallbacks()
	}
	for _, target := range targets {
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
	ret := unknownValue
	if in.IsFunctionCall() {
		if target, ok, err := f.functionTarget(i); err == nil && ok {
			ret = f.funcs[target].ret
			f.applyWrites(target, fn, st)
		}
	} else {
		written, _ := f.writtenArgs(*in)
		if r1 := st.regs[asm.R1]; !r1.unknown() && onlyQueries(*in, f.coll, f.mapNames(r1)) {
			written = argsNone // a Bloom filter peek reads its value
		}
		for r := asm.R1; r <= asm.R5; r++ {
			if written.has(r) && (st.regs[r].stack != noStack || st.regs[r].unknown()) {
				f.overwrite(st, fn, st.regs[r], f.outputSize(in, r, st))
			}
		}
		f.applyCallbackWrites(in, fn, st)
		ret = f.callReturn(in, st)
	}
	f.define(i, st, ret)
	clear(st.regs[asm.R1:asm.R6])
}

// callReturn returns the origin of the return value of a helper or a kfunc.
func (f *pluginFlow) callReturn(in *asm.Instruction, st *flowState) origin {
	if in.IsKfuncCall() {
		if kfuncReturnsNumber(f.kfuncPrototype(in.Reference())) {
			return scalarValue
		}
		return unknownValue
	}
	if !in.IsBuiltinCall() {
		return unknownValue
	}
	fn := asm.BuiltinFunc(in.Constant)
	switch fn {
	case asm.FnMapLookupElem, asm.FnMapLookupPercpuElem, asm.FnRingbufReserve:
		// A pointer into the map, or 0.
		from := st.regs[asm.R1]
		if from.unknown() || from.maps == 0 {
			return unknownValue
		}
		return origin{maps: from.maps, flags: originNumber}
	case asm.FnDynptrData:
		return unknownValue // the memory behind the dynptr
	}
	if fn <= asm.FnCgrpStorageDelete && !helperReturnsPointer[fn] {
		return scalarValue
	}
	return unknownValue
}

// storeRelAtomicOp is the AtomicOp of BPF_STORE_REL, as loadAcqAtomicOp.
var storeRelAtomicOp = asm.StoreRelease(asm.R0, asm.R0, asm.DWord, 0).OpCode.AtomicOp()

// visit calls fn for every instruction in program order, with the state before
// it and whether it is in the entry body rather than in a function it calls.
// Instructions behind a constant condition that never run are left out.
func (f *pluginFlow) visit(fn func(i int, in asm.Instruction, st *flowState, entryBody bool)) {
	var st flowState
	live := false
	for i := range f.ins {
		if f.leader[i] {
			if live = f.in[i] != nil; live {
				st = *f.in[i]
			}
		}
		if !live {
			continue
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
