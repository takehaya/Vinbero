package wasm

import (
	"fmt"
)

// terminationCheck is an empty loop: `loop (empty) end`. It does nothing,
// but wazero, closing a module when its context is done, checks for that
// inside compiled guest code at the head of every loop and nowhere else; it
// checks again only when the host's call returns.
//
// Compiled guest code cannot be preempted: until it reaches such a check or
// returns, the goroutine running it holds its thread, and a garbage
// collection waits for it with every other goroutine of the daemon stopped.
// Code without loops is not short for that: two calls a function makes to
// itself double the work with every level, a function that calls itself
// runs the code after the call once for every frame as they return, and a
// function body may repeat a memory.fill of the whole linear memory a
// million times. The bounds pass therefore puts a check at the start of
// every function, after every call and before every instruction whose work
// grows with an operand. Between two checks the guest then runs at most one
// function body's code once, without a loop back, and one such instruction,
// so the work is bounded by the module's size and by the memory and table
// limits. One such instruction still runs to its end once started.
var terminationCheck = []byte{opLoop, blockTypeEmpty, opEnd}

// MaxFunctionBlocks bounds the blocks, loops and ifs of one function,
// counting the loops of the termination checks the bounds pass inserts.
//
// wazero's compiler takes time that grows with the square of the blocks,
// loops and ifs in one function (10,000 compile in 0.5 to 2 seconds,
// 20,000 in 2 to 10), and the checks add a loop after every call, so
// without a limit they would make a function of many calls slow to
// compile. The limit bounds that cost for one function, not for a module
// of many such functions. Each call adds a check, so the limit also bounds the calls of a
// function, and with MaxMutableGlobals the memory wazero takes to reload
// the mutable globals after them. It does not bound every cost of wazero's
// compiler that grows faster than a function's size: branches (br_if, the
// labels of br_table) and the locals read after a loop that branches back
// cost far more than their bytes as well.
//
// A block whose type is a function type (a multi-value block) counts its
// type's parameters and results too: wazero's compiler keeps a value for
// each at the head of a loop, and blocks and ifs of such a type count the
// same way. A 12 KB function of 3,000 loops whose type has 1,000
// parameters took 3.6 seconds and 391 MiB to compile. No supported
// toolchain emits such block types. In the SDK examples a function holds
// at most 1,749 blocks, loops and ifs, checks included (Go; 1,090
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

// boundCode reads the code section and returns it with a termination check
// at the start of every function and before every instruction that needs
// one.
func (s *moduleScan) boundCode(payload []byte) ([]byte, error) {
	r := &wasmReader{b: payload}
	// A body is its size, its local runs and an end: three bytes.
	n, err := r.count(3)
	if err != nil {
		return nil, err
	}
	out := appendU32(make([]byte, 0, len(payload)+int(n)*len(terminationCheck)), n)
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
	return out, nil
}

// boundBody returns a function body with termination checks inserted.
func (s *moduleScan) boundBody(body []byte) ([]byte, error) {
	r := &wasmReader{b: body}
	if err := s.checkLocals(r); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(body)+2*len(terminationCheck))
	out = append(out, body[:r.off]...)
	out = append(out, terminationCheck...)
	blocks := 1
	copied := r.off
	for r.remaining() > 0 {
		at := r.off
		check, err := r.instruction()
		if err != nil {
			return nil, fmt.Errorf("instruction at offset %d: %w", at, err)
		}
		if check {
			out = append(out, body[copied:at]...)
			out = append(out, terminationCheck...)
			copied = at
		}
		op := body[at]
		if op == opCall || op == opCallIndirect {
			out = append(out, body[copied:r.off]...)
			out = append(out, terminationCheck...)
			copied = r.off
		}
		blocks += blockCount(op, check) + s.blockTypeValues(op, body[at+1:])
		if blocks > MaxFunctionBlocks {
			return nil, fmt.Errorf("holds more than %d blocks, loops and ifs, counting a loop at its start, after each call and before each memory.grow and bulk instruction, and the parameters and results of a block's type; the limit for a function", MaxFunctionBlocks)
		}
	}
	return append(out, body[copied:]...), nil
}

// blockCount returns the blocks, loops and ifs an instruction adds to a
// function, counting the termination checks put before or after it.
func blockCount(op byte, check bool) int {
	n := 0
	if check {
		n++
	}
	switch op {
	case opBlock, opLoop, opIf, opCall, opCallIndirect:
		n++
	}
	return n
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
		// wazero refuses a type index the module does not declare.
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
