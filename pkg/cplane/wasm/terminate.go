package wasm

import (
	"fmt"
)

// terminationCheck is an empty loop: `loop (empty) end`. It does nothing,
// but wazero, closing a module when its context is done, checks for that
// inside compiled guest code at the head of every loop and nowhere else; it
// checks again only when the host's call returns. Each such check leaves
// the guest for Go, which costs far more than the guest's own
// instructions.
//
// Compiled guest code cannot be preempted: until it reaches such a check or
// returns, the goroutine running it holds its thread, and a garbage
// collection waits for it with every other goroutine of the daemon stopped.
// Code without loops is not short for that: two calls a function makes to
// itself double the work with every level, a function that calls itself
// runs the code after the call once for every frame as they return, and a
// function body may repeat a memory.fill of the whole linear memory a
// million times.
//
// A check at the start of every function and after every call stops such
// code, but made a call of the route composition example take 30 to 40
// percent longer. The bounds pass therefore gives the module a counter, a
// mutable global the guest cannot name that starts at FuelPerCheck, and
// charges it at those places: at the start of every function that does not
// start with a loop, and after every call of the module's own functions and
// every call_indirect, the guest subtracts from it the fuel of the rest of
// the function body, which bounds the work the body may do before the next
// charge or check. A body moves only forward unless
// it branches back to a loop's head, where wazero checks, so no path does
// more. Before a memory.copy or memory.fill of a constant length the guest
// subtracts that length's fuel too. Only when the counter goes below zero
// does the guest call the refuel function the pass adds, which runs a
// check and sets the counter back to FuelPerCheck. Before memory.grow and
// every other bulk or table instruction, whose work grows with an operand,
// and before ref.func, which wazero runs in Go, the pass puts a check
// itself. So it does after every call of an imported function: a host
// function's work may grow with its arguments (random_get fills a buffer
// of any length), and wazero does not check when it returns. A module may
// not put an imported function in a table or take a reference to one, so
// call_indirect reaches only the module's own functions.
//
// Between two checks the guest then does work worth at most FuelPerCheck,
// plus the code of one function body once, done before its first charge
// (or after a check, before the next charge), and one bulk or table
// instruction and one host function call, each of which still runs to its
// end once started: random_get over all of 64 MiB took up to 200
// milliseconds. Two costs outside the guest's code are not counted either.
// wazero grows the guest's stack in Go, doubling and copying it, up to
// about 84 MB in each call with the old copy still alive while it copies:
// a deep recursion of wide frames returned up to 91 milliseconds late. And
// the first store to each page of linear memory takes a page fault of
// about 2 microseconds, once in the life of an instance: a guest storing to
// fresh pages returned up to 34 milliseconds late.
var terminationCheck = []byte{opLoop, blockTypeEmpty, opEnd}

// FuelPerCheck is the fuel the guest may spend between two checks for the
// end of its call (see terminationCheck). Fuel is bytes of code, a memory
// access weighted by fuelPerMemoryAccess, plus the length of a bulk
// instruction scaled by fuelBulkShift.
//
// On a loaded x86-64 host straight-line code took at most 22 nanoseconds
// a byte (a chain of i64.trunc_f64_u and f64.convert_i64_u, one byte each,
// 12 at best; f64.sqrt took 7 to 14, i64.div_u 4, i32.add 1), and a chain
// of loads that each miss the cache over 64 MiB 18 to 53, which the weight
// brings to 3 to 9 a unit of fuel. So the guest runs at most about 6
// milliseconds between two checks, besides the one body and one
// instruction: a call of such code stopped by its timeout returned at most
// 4.6 milliseconds late (2.6 with f64.sqrt, 1.8 with the loads). A charge
// costs a few instructions inline; a check, once for every FuelPerCheck, is
// lost in the noise: a call of the route composition example took 3 to 6
// percent longer than with neither charges nor checks, and no different
// with 2^18 or 2^20.
const FuelPerCheck = 1 << 18

// fuelPerMemoryAccess is the fuel a load or store adds to its bytes. A
// chain of loads that each miss the cache took 50 to 160 nanoseconds a
// load, and a load takes three bytes or more.
const fuelPerMemoryAccess = 16

// fuelBulkShift scales the constant length of a memory.copy or memory.fill
// to its fuel: one for every 16 bytes, and one more. Filling 6,168 bytes
// took 180 nanoseconds and copying them 85, about 0.03 and 0.015
// nanoseconds a byte, so this charges ten times what they cost, enough for
// memory touched for the first time. maxFuelBulkBytes is the longest
// constant length charged this way; a longer one, or one not constant, gets
// a check.
const (
	fuelBulkShift    = 4
	maxFuelBulkBytes = 1<<20 - 1
)

// MaxRewriteGrowth bounds how much larger the bounds pass may make a
// module: the module it returns may be at most MaxRewriteGrowth times the
// module it reads, plus rewriteSlack for the function, global and type it
// adds. A charge takes about 20 bytes and follows every call, which takes
// two, so a module of nothing but calls would grow twelvefold, and wazero
// takes memory and time to compile in proportion to the module it
// compiles. The SDK examples grow by 11 to 12 percent (Go) and 16 to 20
// (TinyGo).
const (
	MaxRewriteGrowth = 3
	rewriteSlack     = 64 << 10
)

// MaxFunctionBlocks bounds the blocks, loops and ifs of one function,
// counting the code the bounds pass inserts: an if and a call to the
// refuel function, counted as two, for each charge of the counter, and a
// loop for each check it puts before a bulk instruction.
//
// wazero's compiler takes time that grows with the square of the blocks,
// loops and ifs in one function (10,000 compile in 0.5 to 2 seconds,
// 20,000 in 2 to 10), and the pass adds a charge after every call, so
// without a limit they would make a function of many calls slow to
// compile: one of 4,999 calls, at the limit with their charges, took 0.5
// seconds. The limit bounds that cost for one function, not for a module
// of many such functions. It also bounds the calls of a function, the
// guest's and those to the refuel function, and with MaxMutableGlobals the
// memory wazero takes to reload the mutable globals after them. It does
// not bound every cost
// of wazero's compiler that grows faster than a function's size: branches
// (br_if, the labels of br_table) and the locals read after a loop that
// branches back cost far more than their bytes as well.
//
// A block whose type is a function type (a multi-value block) counts its
// type's parameters and results too: wazero's compiler keeps a value for
// each at the head of a loop, and blocks and ifs of such a type count the
// same way. A 12 KB function of 3,000 loops whose type has 1,000
// parameters took 3.6 seconds and 391 MiB to compile. No supported
// toolchain emits such block types. In the SDK examples a function holds
// at most 2,448 blocks, loops and ifs, inserted code included (Go; 1,771
// with TinyGo).
const MaxFunctionBlocks = 10000

// Opcodes and immediates the instruction decoder names.
const (
	opBlock        = 0x02
	opLoop         = 0x03
	opIf           = 0x04
	opCall         = 0x10
	opCallIndirect = 0x11
	opMemoryGrow   = 0x40
	opPrefixMisc   = 0xfc
	blockTypeEmpty = 0x40
	maxMiscOpcode  = 17
)

// Kinds of immediate that follow an opcode. The zero kind marks an opcode
// the decoder does not accept.
const (
	immInvalid = iota
	immNone
	immBlockType
	immIndex
	immTwoIndices
	immBranchTable
	immMemArg
	immReserved
	immTwoReserved
	immIndexReserved
	immS32
	immS64
	immBytes4
	immBytes8
	immBytes16
	immRefType
	immSelectTypes
	immLane
	immMemArgLane
	immPrefixMisc
	immPrefixVec
)

// opImmediates gives the immediates of every one-byte opcode of
// WebAssembly 2.0. Exception handling, tail calls, threads and typed
// references are left out.
var opImmediates = func() (t [256]uint8) {
	set := func(kind uint8, from, to int) {
		for op := from; op <= to; op++ {
			t[op] = kind
		}
	}
	set(immNone, 0x00, 0x01) // unreachable, nop
	set(immBlockType, 0x02, 0x04)
	set(immNone, 0x05, 0x05) // else
	set(immNone, 0x0b, 0x0b) // end
	set(immIndex, 0x0c, 0x0d)
	set(immBranchTable, 0x0e, 0x0e)
	set(immNone, 0x0f, 0x0f) // return
	set(immIndex, opCall, opCall)
	set(immTwoIndices, opCallIndirect, opCallIndirect)
	set(immNone, 0x1a, 0x1b) // drop, select
	set(immSelectTypes, 0x1c, 0x1c)
	set(immIndex, 0x20, 0x26) // locals, globals, table.get/set
	set(immMemArg, 0x28, 0x3e)
	set(immReserved, 0x3f, 0x40) // memory.size, memory.grow
	set(immS32, 0x41, 0x41)
	set(immS64, 0x42, 0x42)
	set(immBytes4, 0x43, 0x43)
	set(immBytes8, 0x44, 0x44)
	set(immNone, 0x45, 0xc4) // numeric and sign extension
	set(immRefType, 0xd0, 0xd0)
	set(immNone, 0xd1, 0xd1)
	set(immIndex, 0xd2, 0xd2)
	set(immPrefixMisc, opPrefixMisc, opPrefixMisc)
	set(immPrefixVec, opPrefixVec, opPrefixVec)
	return t
}()

// miscImmediates gives the immediates after 0xfc and its LEB128 sub-opcode.
var miscImmediates = [maxMiscOpcode + 1]uint8{
	0: immNone, 1: immNone, 2: immNone, 3: immNone, // saturating truncation
	4: immNone, 5: immNone, 6: immNone, 7: immNone,
	8:  immIndexReserved, // memory.init
	9:  immIndex,         // data.drop
	10: immTwoReserved,   // memory.copy
	11: immReserved,      // memory.fill
	12: immTwoIndices,    // table.init
	13: immIndex,         // elem.drop
	14: immTwoIndices,    // table.copy
	15: immIndex,         // table.grow
	16: immIndex,         // table.size
	17: immIndex,         // table.fill
}

// miscNeedsCheck marks the 0xfc instructions whose work grows with an
// operand: copying, filling and growing memory and tables.
var miscNeedsCheck = [maxMiscOpcode + 1]bool{8: true, 10: true, 11: true, 12: true, 14: true, 15: true, 17: true}

// vecImmediates gives the immediates after 0xfd. wazero reads the SIMD
// sub-opcode as one byte; an opcode of 0x80 or more, which LEB128 encodes in
// two bytes, then leaves a 0x01 that both it and this decoder read as nop.
var vecImmediates = func() (t [256]uint8) {
	for op := range t {
		t[op] = immNone
	}
	for op := 0x00; op <= 0x0b; op++ { // loads and v128.store
		t[op] = immMemArg
	}
	t[0x0c] = immBytes16               // v128.const
	t[0x0d] = immBytes16               // i8x16.shuffle
	for op := 0x15; op <= 0x22; op++ { // extract_lane, replace_lane
		t[op] = immLane
	}
	for op := 0x54; op <= 0x5b; op++ { // load_lane, store_lane
		t[op] = immMemArgLane
	}
	t[0x5c] = immMemArg // v128.load32_zero
	t[0x5d] = immMemArg // v128.load64_zero
	return t
}()

// Opcodes the charges are written with.
const (
	opGlobalSet = 0x24
	opI32Sub    = 0x6b
	opI32LtS    = 0x48
	valueI32    = 0x7f
)

// fuelSites tells where the pass charges the counter of a module.
type fuelSites struct {
	global uint32 // index of the counter
	refuel uint32 // index of the refuel function
}

// appendCharge appends code that subtracts fuel from the counter and, if
// that takes it below zero, calls the refuel function:
//
//	global.get $fuel  i32.const fuel  i32.sub  global.set $fuel
//	global.get $fuel  i32.const 0  i32.lt_s
//	if  call $refuel  end
//
// It leaves the operand stack as it found it, so it may go between any two
// instructions.
func (f fuelSites) appendCharge(out []byte, fuel uint64) []byte {
	// The counter is at most FuelPerCheck before a charge, so any charge
	// above that takes it below zero and needs not be exact.
	fuel = min(fuel, FuelPerCheck+1)
	out = appendU32(append(out, opGlobalGet), f.global)
	out = appendS32(append(out, opI32Const), int32(fuel))
	out = append(out, opI32Sub, opGlobalSet)
	out = appendU32(out, f.global)
	out = appendU32(append(out, opGlobalGet), f.global)
	out = append(out, opI32Const, 0, opI32LtS, opIf, blockTypeEmpty, opCall)
	out = appendU32(out, f.refuel)
	return append(out, opEnd)
}

// refuelBody is the body of the refuel function: a check, then the counter
// set back to FuelPerCheck.
func (f fuelSites) refuelBody() []byte {
	body := append([]byte{0}, terminationCheck...)
	body = appendS32(append(body, opI32Const), FuelPerCheck)
	body = appendU32(append(body, opGlobalSet), f.global)
	return append(body, opEnd)
}

// fuelGlobal is the global entry of the counter: a mutable i32 that starts
// at FuelPerCheck.
func fuelGlobal() []byte {
	g := appendS32([]byte{valueI32, globalMutable, opI32Const}, FuelPerCheck)
	return append(g, opEnd)
}

// appendS32 appends v as signed LEB128.
func appendS32(b []byte, v int32) []byte {
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && c&0x40 == 0) || (v == -1 && c&0x40 != 0) {
			return append(b, c)
		}
		b = append(b, c|0x80)
	}
}

// boundCode reads the code section and returns it with the charges and
// checks inserted into every function body, and the refuel function's
// body appended.
func (s *moduleScan) boundCode(payload []byte) ([]byte, error) {
	r := &wasmReader{b: payload}
	// A body is its size, its local runs and an end: three bytes.
	n, err := r.count(3)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(payload)+len(payload)/4)
	out = appendU32(out, n+1)
	// The function section declared n functions, and the pass appended
	// refuel to it.
	for i := range n {
		body, err := r.vec()
		if err != nil {
			return nil, fmt.Errorf("function body %d: %w", i, err)
		}
		bounded, err := s.boundBody(body)
		if err != nil {
			return nil, fmt.Errorf("function body %d: %w", i, err)
		}
		out = appendU32(out, uint32(len(bounded)))
		out = append(out, bounded...)
	}
	if err := r.expectEnd(); err != nil {
		return nil, err
	}
	if n == 0 {
		return payload, nil
	}
	refuel := s.fuel().refuelBody()
	out = appendU32(out, uint32(len(refuel)))
	return append(out, refuel...), nil
}

// bodyInstruction is what the pass needs to know of one instruction.
type bodyInstruction struct {
	at, end int
	// fuel is the instruction's bytes, weighted if it accesses memory.
	fuel uint64
	// bulk is the fuel of a memory.copy or memory.fill of a constant
	// length, charged before it; zero for other instructions.
	bulk uint64
	// check marks an instruction that gets a check before it, charge one
	// after which the counter is charged (a call of the module's own
	// function, or call_indirect), and checkAfter one after which a check
	// goes: a call of an imported function.
	check, charge, checkAfter bool
}

// boundBody returns a function body with the counter charged at its start,
// unless it starts with a loop, whose head wazero checks, and after every
// call, and a check before every memory.grow and every bulk or table
// instruction that is not charged by its constant length.
//
// It reads the body twice: once to add up the fuel of the whole body, and
// once to insert the charges, each the fuel of the body from that point to
// its end.
func (s *moduleScan) boundBody(body []byte) ([]byte, error) {
	r := &wasmReader{b: body}
	if err := s.checkLocals(r); err != nil {
		return nil, err
	}
	start := r.off
	if start >= len(body) {
		return nil, fmt.Errorf("body has no code: %w", errMalformed)
	}
	entry := body[start] != opLoop
	var total uint64
	blocks := 0
	if entry {
		blocks += chargeBlocks
	}
	err := s.walkBody(body, start, func(in bodyInstruction) error {
		total += in.fuel
		blocks += s.instructionBlocks(body, in)
		if blocks > MaxFunctionBlocks {
			return fmt.Errorf("holds more than %d blocks, loops and ifs, counting each charge of the counter twice, a loop before each memory.grow and bulk instruction, and the parameters and results of a block's type; the limit for a function", MaxFunctionBlocks)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	fuel := s.fuel()
	out := make([]byte, 0, len(body)+len(body)/4+32)
	out = append(out, body[:start]...)
	if entry {
		out = fuel.appendCharge(out, total)
	}
	rest, copied := total, start
	_ = s.walkBody(body, start, func(in bodyInstruction) error {
		if in.check {
			out = append(out, body[copied:in.at]...)
			out = append(out, terminationCheck...)
			copied = in.at
		}
		if in.bulk != 0 {
			out = append(out, body[copied:in.at]...)
			out = fuel.appendCharge(out, rest+in.bulk)
			copied = in.at
		}
		rest -= in.fuel
		if in.checkAfter {
			out = append(out, body[copied:in.end]...)
			out = append(out, terminationCheck...)
			copied = in.end
		}
		if in.charge {
			out = append(out, body[copied:in.end]...)
			out = fuel.appendCharge(out, rest)
			copied = in.end
		}
		return nil
	})
	return append(out, body[copied:]...), nil
}

// chargeBlocks is what one charge of the counter adds toward
// MaxFunctionBlocks: an if, and the call to the refuel function in it.
const chargeBlocks = 2

// instructionBlocks returns the blocks, loops and ifs an instruction adds
// to a function toward MaxFunctionBlocks, counting the code put before or
// after it.
func (s *moduleScan) instructionBlocks(body []byte, in bodyInstruction) int {
	n := 0
	if in.check || in.checkAfter {
		n++
	}
	if in.charge {
		n += chargeBlocks
	}
	if in.bulk != 0 {
		n += chargeBlocks
	}
	switch op := body[in.at]; op {
	case opBlock, opLoop, opIf:
		n += 1 + s.blockTypeValues(op, body[in.at+1:])
	}
	return n
}

// walkBody reads the instructions of a body from offset start, refuses
// any that names a type, function or global the module did not declare --
// the pass adds one of each, which the guest must not reach -- and calls
// visit for each.
func (s *moduleScan) walkBody(body []byte, start int, visit func(bodyInstruction) error) error {
	r := &wasmReader{b: body, off: start}
	// constLen is the value of an i32.const right before the instruction,
	// if it is small and not negative, else -1.
	constLen := -1
	for r.remaining() > 0 {
		at := r.off
		check, err := r.instruction()
		if err != nil {
			return fmt.Errorf("instruction at offset %d: %w", at, err)
		}
		ins := body[at:r.off]
		if err := s.checkInstructionIndex(ins); err != nil {
			return fmt.Errorf("instruction at offset %d: %w", at, err)
		}
		in := bodyInstruction{at: at, end: r.off, check: check, fuel: uint64(len(ins))}
		if isMemoryAccess(ins) {
			in.fuel += fuelPerMemoryAccess
		}
		if check && constLen >= 0 && isLengthBulk(ins) {
			in.check = false
			in.bulk = 1 + uint64(constLen)>>fuelBulkShift
		}
		if ins[0] == opRefFunc {
			// wazero runs ref.func in Go: 55 nanoseconds at best, and up
			// to 3 microseconds when the goroutine waits on the way.
			in.check = true
		}
		in.charge = ins[0] == opCall || ins[0] == opCallIndirect
		if ins[0] == opCall && s.callsImport(ins) {
			in.charge, in.checkAfter = false, true
		}
		constLen = smallI32Const(ins)
		if err := visit(in); err != nil {
			return err
		}
	}
	return nil
}

// checkInstructionIndex refuses an instruction that names a type, function
// or global past those the module declares.
func (s *moduleScan) checkInstructionIndex(ins []byte) error {
	var kind string
	var limit uint32
	switch ins[0] {
	case opCall:
		kind, limit = "function", s.functionSpace()
	case opRefFunc:
		idx, err := (&wasmReader{b: ins[1:]}).u32()
		if err != nil {
			return nil
		}
		return s.checkFuncRef(idx)
	case opCallIndirect:
		kind, limit = "type", uint32(len(s.typeValues))
	case opGlobalGet, opGlobalSet:
		kind, limit = "global", s.globals
	case opBlock, opLoop, opIf:
		v, err := (&wasmReader{b: ins[1:]}).s33()
		if err != nil || v < 0 || v < int64(len(s.typeValues)) {
			return nil
		}
		return fmt.Errorf("block type %d names no type of the module", v)
	default:
		return nil
	}
	idx, err := (&wasmReader{b: ins[1:]}).u32()
	if err != nil || idx < limit {
		return nil
	}
	return fmt.Errorf("names %s %d, the module declares %d", kind, idx, limit)
}

// callsImport reports whether a call instruction calls an imported
// function.
func (s *moduleScan) callsImport(ins []byte) bool {
	idx, err := (&wasmReader{b: ins[1:]}).u32()
	return err == nil && idx < s.funcImports
}

// isMemoryAccess reports whether an instruction loads from or stores to
// linear memory.
func isMemoryAccess(ins []byte) bool {
	switch op := ins[0]; {
	case op >= 0x28 && op <= 0x3e:
		return true
	case op == opPrefixVec && len(ins) > 1:
		sub := ins[1]
		return sub <= 0x0b || (sub >= 0x54 && sub <= 0x5d)
	}
	return false
}

// isLengthBulk reports whether an instruction is memory.copy or
// memory.fill, whose work is the length on top of the operand stack.
func isLengthBulk(ins []byte) bool {
	if ins[0] != opPrefixMisc {
		return false
	}
	sub, err := (&wasmReader{b: ins[1:]}).u32()
	return err == nil && (sub == miscMemoryCopy || sub == miscMemoryFill)
}

// Sub-opcodes of 0xfc the charges read.
const (
	miscMemoryCopy = 10
	miscMemoryFill = 11
)

// smallI32Const returns the value of an i32.const of at most
// maxFuelBulkBytes, encoded in at most three bytes, and -1 for any other
// instruction.
func smallI32Const(ins []byte) int {
	if ins[0] != opI32Const || len(ins) > 4 || ins[len(ins)-1]&0x40 != 0 {
		return -1
	}
	v := 0
	for i, b := range ins[1:] {
		v |= int(b&0x7f) << (7 * i)
	}
	return v
}

// blockTypeValues returns the parameters and results of the function type
// that a block, loop or if names as its block type, given the bytes after
// its opcode, which instruction has already read. A one-value block type
// adds nothing: its value costs no more than any other instruction's.
func (s *moduleScan) blockTypeValues(op byte, imm []byte) int {
	if op != opBlock && op != opLoop && op != opIf {
		return 0
	}
	v, err := (&wasmReader{b: imm}).s33()
	if err != nil || v < 0 || v >= int64(len(s.typeValues)) {
		// checkInstructionIndex refuses a type index the module does not
		// declare.
		return 0
	}
	return int(s.typeValues[v])
}

// instruction reads one instruction and reports whether a termination
// check must precede it.
func (r *wasmReader) instruction() (bool, error) {
	op, err := r.byte()
	if err != nil {
		return false, err
	}
	switch kind := opImmediates[op]; kind {
	case immInvalid:
		return false, fmt.Errorf("instruction 0x%02x is not supported", op)
	case immPrefixMisc:
		return r.miscInstruction()
	case immPrefixVec:
		return false, r.vecInstruction()
	default:
		return op == opMemoryGrow, r.immediate(kind)
	}
}

func (r *wasmReader) miscInstruction() (bool, error) {
	sub, err := r.u32()
	if err != nil {
		return false, err
	}
	if sub > maxMiscOpcode {
		return false, fmt.Errorf("instruction 0xfc %d is not supported", sub)
	}
	return miscNeedsCheck[sub], r.immediate(miscImmediates[sub])
}

func (r *wasmReader) vecInstruction() error {
	sub, err := r.byte()
	if err != nil {
		return err
	}
	return r.immediate(vecImmediates[sub])
}

// immediate reads the immediates of one kind, as wazero decodes them.
func (r *wasmReader) immediate(kind uint8) error {
	switch kind {
	case immNone:
		return nil
	case immIndex:
		_, err := r.u32()
		return err
	case immTwoIndices, immMemArg:
		return r.skipU32s(2)
	case immMemArgLane:
		if err := r.skipU32s(2); err != nil {
			return err
		}
		_, err := r.byte()
		return err
	case immIndexReserved:
		if _, err := r.u32(); err != nil {
			return err
		}
		return r.reserved(1)
	case immReserved:
		return r.reserved(1)
	case immTwoReserved:
		return r.reserved(2)
	default:
		return r.otherImmediate(kind)
	}
}

func (r *wasmReader) otherImmediate(kind uint8) error {
	var err error
	switch kind {
	case immBlockType:
		err = r.blockType()
	case immBranchTable:
		err = r.branchTable()
	case immS32:
		err = r.skipSigned(5)
	case immS64:
		err = r.skipSigned(10)
	case immBytes4:
		_, err = r.take(4)
	case immBytes8:
		_, err = r.take(8)
	case immBytes16:
		_, err = r.take(16)
	case immLane:
		_, err = r.byte()
	case immRefType:
		err = r.refType()
	case immSelectTypes:
		err = r.selectTypes()
	default:
		err = fmt.Errorf("immediate kind %d is not supported", kind)
	}
	return err
}

func (r *wasmReader) skipU32s(n int) error {
	for range n {
		if _, err := r.u32(); err != nil {
			return err
		}
	}
	return nil
}

// reserved reads n bytes that must be zero, as the memory index of a memory
// instruction is without multiple memories.
func (r *wasmReader) reserved(n int) error {
	for range n {
		b, err := r.byte()
		if err != nil {
			return err
		}
		if b != 0 {
			return fmt.Errorf("reserved byte 0x%02x is not zero", b)
		}
	}
	return nil
}

// blockTypes are the negative block types of WebAssembly 2.0: empty and the
// one-value types.
var blockTypes = map[int64]bool{
	-64: true, // empty
	-1:  true, // i32
	-2:  true, // i64
	-3:  true, // f32
	-4:  true, // f64
	-5:  true, // v128
	-16: true, // funcref
	-17: true, // externref
}

// blockType reads a block type: empty, one value type, or a type index,
// encoded together as a signed 33-bit LEB128 value.
func (r *wasmReader) blockType() error {
	at := r.off
	v, err := r.s33()
	if err != nil {
		return err
	}
	if v >= 0 || blockTypes[v] {
		return nil
	}
	return fmt.Errorf("block type %d at offset %d is not supported", v, at)
}

// s33 reads a signed 33-bit LEB128 value as wazero's DecodeInt33AsInt64
// does, so that both end it at the same byte. A fifth byte that would
// continue is refused.
func (r *wasmReader) s33() (int64, error) {
	const bits33 = 1<<33 - 1
	var v int64
	for i := range 5 {
		b, err := r.byte()
		if err != nil {
			return 0, err
		}
		v |= int64(b&0x7f) << (7 * i)
		if b&0x80 != 0 {
			continue
		}
		shift := 7 * (i + 1)
		if shift < 33 && b&0x40 != 0 {
			v |= bits33 << shift
		}
		v &= bits33
		if v&(1<<32) != 0 {
			v -= 1 << 33
		}
		if i == 4 && (v < 0) != (b&0x20 != 0) {
			return 0, fmt.Errorf("integer overflows 33 bits at offset %d: %w", r.off-1, errMalformed)
		}
		return v, nil
	}
	return 0, fmt.Errorf("integer longer than 5 bytes at offset %d: %w", r.off, errMalformed)
}

func (r *wasmReader) branchTable() error {
	n, err := r.count(1)
	if err != nil {
		return err
	}
	return r.skipU32s(int(n) + 1)
}

// selectTypes reads the type vector of a typed select, which holds one type.
func (r *wasmReader) selectTypes() error {
	n, err := r.byte()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("select with %d types is not supported", n)
	}
	return r.valueType()
}
