package wasm

import (
	"errors"
	"fmt"
)

// MaxFunctionLocals and MaxModuleLocals bound the locals one function, and
// all of a module's functions together, may declare.
//
// A function declares its locals as runs of a count and a type, so seven
// bytes can declare 2^32 - 1 locals. wazero allocates 8 bytes for each when it
// decodes the module, and its compiler keeps state for each, on the daemon's
// Go heap and outside any limit of its own. In the SDK examples, a function
// built with Go declares at most 20 locals and one built with TinyGo 671; a
// whole module declares at most about 18,400 with Go and 9,000 with TinyGo.
const (
	MaxFunctionLocals = 50000
	MaxModuleLocals   = 1 << 20
)

// MaxTypeParams and MaxTypeResults bound the parameters and the results of a
// function type.
//
// wazero's compiler takes time and memory that grow with the square of a
// function's parameters, and keeps a value for every result of every call
// it compiles, so a few bytes of code could cost far more than their size.
// In the SDK examples a function type has at most 60 parameters (TinyGo; 9
// with Go) and one result.
const (
	MaxTypeParams  = 1000
	MaxTypeResults = 16
)

// MaxMutableGlobals bounds the globals a module may define as mutable.
//
// wazero's compiler reloads every mutable global after every call, so the
// memory it takes to compile one function grows with the mutable globals
// times the calls in it, on the daemon's Go heap: a 15 KB module of 1,000
// mutable globals and one function of 2,000 calls took 420 MiB. With
// MaxFunctionBlocks bounding the calls of a function, the reloads take at
// most about 200 MiB to compile a function: 100 mutable globals, the
// counter the bounds pass adds, and 4,999 calls, each with its charge and
// its call to the refuel function, took 267 MiB, and the same calls
// without the globals 59 MiB. The SDK examples define at most 8 (Go; 1
// with TinyGo); the limit does not count the counter.
const MaxMutableGlobals = 100

// The bounds pass reads the encodings of WebAssembly 2.0 and refuses later
// ones: typed and non-nullable references, recursive type groups, table
// initializers, exnref, 64-bit or shared tables and memories. wazero v1.12
// decodes some of them under its default features, but no toolchain the SDK
// supports emits them, and to admit them the pass would have to decode them
// too.

// sectionOrder is the position each non-custom section must take. A module
// may hold each at most once, in this order, as wazero requires; the bounds
// pass checks it too so that what it reads is what wazero will decode.
var sectionOrder = map[byte]int{
	sectionType:      1,
	sectionImport:    2,
	sectionFunction:  3,
	sectionTable:     4,
	sectionMemory:    5,
	sectionGlobal:    6,
	sectionExport:    7,
	sectionStart:     8,
	sectionElement:   9,
	sectionDataCount: 10,
	sectionCode:      11,
	sectionData:      12,
}

// moduleScan is what the bounds pass carries from one section to the next.
type moduleScan struct {
	lastOrder int
	// typeValues holds the parameters and results of each function type
	// together, which a block of that type adds to MaxFunctionBlocks.
	typeValues []uint32
	locals     uint64
	// funcImports, functions and globals are the functions the module
	// imports and defines, and the globals it defines; the pass appends a
	// function and a global, and the guest must name neither.
	funcImports uint32
	functions   uint32
	globals     uint32
	// fuelGlobalAdded records that the counter has been given a global
	// section, the module's own or one the pass inserts.
	fuelGlobalAdded bool
	names           uint64
}

// functionSpace returns the functions the module imports and defines.
func (s *moduleScan) functionSpace() uint32 { return s.funcImports + s.functions }

// fuel returns where the counter and the refuel function are: after the
// module's own globals and functions.
func (s *moduleScan) fuel() fuelSites {
	return fuelSites{global: s.globals, refuel: s.functionSpace()}
}

// refuelType is the index of the type the pass appends for the refuel
// function, () -> (), after the module's own types.
func (s *moduleScan) refuelType() uint32 { return uint32(len(s.typeValues)) }

// checkFuncRef refuses a reference to a function the module does not
// declare, and one to an imported function: a call through a table is
// charged as a call of the module's own code, and a host function may do
// work that grows with its arguments, which only a check after the call,
// as a direct call to it gets, would stop. No supported toolchain puts an
// imported function in a table.
func (s *moduleScan) checkFuncRef(idx uint32) error {
	if idx < s.funcImports {
		return fmt.Errorf("refers to imported function %d, which may be called directly but not put in a table", idx)
	}
	return checkIndex("function", idx, s.functionSpace())
}

// checkIndex refuses an index past the n items of a kind the module
// declares.
func checkIndex(kind string, idx, n uint32) error {
	if idx >= n {
		return fmt.Errorf("names %s %d, the module declares %d", kind, idx, n)
	}
	return nil
}

// MaxNames bounds the entries of a module's name section: function names,
// and the functions and names of its local names. wazero keeps a structure
// for each however short its encoding. The SDK examples built with TinyGo
// name at most 1,310 functions; those built with Go have no name section.
const MaxNames = 1 << 20

// sectionChecks read a section's payload to the end, refusing any count or
// length that does not fit in the bytes that follow it. The table and code
// sections are read where they are rewritten.
var sectionChecks = map[byte]func(*wasmReader, *moduleScan) error{
	sectionCustom:    checkCustomSection,
	sectionType:      checkTypeSection,
	sectionImport:    checkImportSection,
	sectionFunction:  checkFunctionSection,
	sectionMemory:    checkMemorySection,
	sectionGlobal:    checkGlobalSection,
	sectionExport:    checkExportSection,
	sectionStart:     checkStartSection,
	sectionElement:   checkElementSection,
	sectionDataCount: checkSingleIndex,
	sectionData:      checkDataSection,
}

// checkSectionOrder refuses an unknown section and one out of order.
func (s *moduleScan) checkSectionOrder(id byte) error {
	if id == sectionCustom {
		return nil
	}
	order, ok := sectionOrder[id]
	if !ok {
		return fmt.Errorf("section id %d is not supported", id)
	}
	if order <= s.lastOrder {
		return fmt.Errorf("section id %d is out of order or repeated", id)
	}
	s.lastOrder = order
	return nil
}

// sectionItemLimits bound the items a section may hold. wazero keeps tens
// to hundreds of bytes for every item however short its encoding, and does
// more for some: it compiles an entry function for every type and declares
// every global in every function it compiles. In the SDK examples a module
// holds at most 98 types, 25 imports, 4,132 functions, one table, 8
// globals, 13 exports, one element segment and 71,643 data segments.
// Mutable globals cost more still and have a limit of their own,
// MaxMutableGlobals.
var sectionItemLimits = map[byte]itemLimit{
	sectionType:     {"types", 10000},
	sectionTable:    {"tables", 100},
	sectionImport:   {"imports", 10000},
	sectionFunction: {"functions", 100000},
	sectionGlobal:   {"globals", 1000},
	sectionExport:   {"exports", 10000},
	sectionElement:  {"element segments", 10000},
	sectionData:     {"data segments", 1 << 20},
}

// itemLimit names the items of a section and bounds their number.
type itemLimit struct {
	name  string
	limit uint32
}

// checkItemCount refuses a section holding more items than its limit, and a
// code section whose bodies do not match the functions declared.
func (s *moduleScan) checkItemCount(id byte, payload []byte) error {
	items, limited := sectionItemLimits[id]
	if !limited && id != sectionCode {
		return nil
	}
	n, err := (&wasmReader{b: payload}).u32()
	if err != nil {
		return fmt.Errorf("section %d: %w", id, err)
	}
	switch {
	case limited && n > items.limit:
		return fmt.Errorf("module declares %d %s, the limit is %d", n, items.name, items.limit)
	case id == sectionFunction:
		s.functions = n
	case id == sectionCode && n != s.functions:
		return fmt.Errorf("code section has %d function bodies, the function section declares %d: %w", n, s.functions, errMalformed)
	}
	return nil
}

// checkSection reads a section the pass does not rewrite.
func (s *moduleScan) checkSection(id byte, payload []byte) error {
	check, ok := sectionChecks[id]
	if !ok {
		return nil
	}
	r := &wasmReader{b: payload}
	if err := check(r, s); err != nil {
		return err
	}
	return r.expectEnd()
}

// checkCustomSection reads a custom section's name and, for the name
// section, the counts inside it. Other custom sections are opaque bytes.
func checkCustomSection(r *wasmReader, s *moduleScan) error {
	name, err := r.vec()
	if err != nil {
		return err
	}
	if string(name) != "name" {
		r.off = len(r.b)
		return nil
	}
	return s.checkNameSection(r)
}

// checkNameSection reads the module, function and local name subsections
// wazero decodes. Each must end exactly where its size says: wazero reads
// them from the module as a whole, not from the subsection.
func (s *moduleScan) checkNameSection(r *wasmReader) error {
	for r.remaining() > 0 {
		id, err := r.byte()
		if err != nil {
			return err
		}
		payload, err := r.vec()
		if err != nil {
			return err
		}
		sub := &wasmReader{b: payload}
		switch id {
		case 0:
			_, err = sub.vec()
		case 1:
			err = s.checkNameMap(sub)
		case 2:
			err = s.checkIndirectNameMap(sub)
		default:
			sub.off = len(sub.b)
		}
		if err != nil {
			return fmt.Errorf("name subsection %d: %w", id, err)
		}
		if err := sub.expectEnd(); err != nil {
			return fmt.Errorf("name subsection %d: %w", id, err)
		}
	}
	return nil
}

func (s *moduleScan) checkNameMap(r *wasmReader) error {
	// An entry is an index and a name: at least two bytes.
	n, err := r.count(2)
	if err != nil {
		return err
	}
	if err := s.countNames(n); err != nil {
		return err
	}
	for range n {
		if _, err := r.u32(); err != nil {
			return err
		}
		if _, err := r.vec(); err != nil {
			return err
		}
	}
	return nil
}

func (s *moduleScan) checkIndirectNameMap(r *wasmReader) error {
	n, err := r.count(2)
	if err != nil {
		return err
	}
	if err := s.countNames(n); err != nil {
		return err
	}
	for range n {
		if _, err := r.u32(); err != nil {
			return err
		}
		if err := s.checkNameMap(r); err != nil {
			return err
		}
	}
	return nil
}

// countNames adds n entries to the name section's and refuses more than
// MaxNames.
func (s *moduleScan) countNames(n uint32) error {
	if s.names += uint64(n); s.names > MaxNames {
		return fmt.Errorf("name section holds more than %d names, the limit for a module", MaxNames)
	}
	return nil
}

// checkTypeSection reads function types: the form byte and two vectors of
// value types.
func checkTypeSection(r *wasmReader, s *moduleScan) error {
	n, err := r.count(3)
	if err != nil {
		return err
	}
	s.typeValues = make([]uint32, 0, n)
	for i := range n {
		form, err := r.byte()
		if err != nil {
			return err
		}
		if form != 0x60 {
			return fmt.Errorf("type %d: form 0x%02x is not supported", i, form)
		}
		params, err := checkValueTypes(r, "parameters", MaxTypeParams)
		if err != nil {
			return fmt.Errorf("type %d: %w", i, err)
		}
		results, err := checkValueTypes(r, "results", MaxTypeResults)
		if err != nil {
			return fmt.Errorf("type %d: %w", i, err)
		}
		s.typeValues = append(s.typeValues, params+results)
	}
	return nil
}

// checkValueTypes reads a vector of value types holding at most limit and
// returns its length.
func checkValueTypes(r *wasmReader, what string, limit uint32) (uint32, error) {
	n, err := r.count(1)
	if err != nil {
		return 0, err
	}
	if n > limit {
		return 0, fmt.Errorf("%d %s, the limit is %d", n, what, limit)
	}
	for range n {
		if err := r.valueType(); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// Import kinds.
const (
	importFunc   = 0
	importTable  = 1
	importMemory = 2
	importGlobal = 3
)

// globalMutable is the mutability byte of a mutable global.
const globalMutable = 1

// checkImportSection reads imports: two names and a description.
func checkImportSection(r *wasmReader, s *moduleScan) error {
	// Two empty names, a kind and an index: four bytes.
	n, err := r.count(4)
	if err != nil {
		return err
	}
	for i := range n {
		if err := s.checkImport(r); err != nil {
			return fmt.Errorf("import %d: %w", i, err)
		}
	}
	return nil
}

func (s *moduleScan) checkImport(r *wasmReader) error {
	if _, err := r.vec(); err != nil {
		return err
	}
	if _, err := r.vec(); err != nil {
		return err
	}
	kind, err := r.byte()
	if err != nil {
		return err
	}
	switch kind {
	case importFunc:
		var idx uint32
		if idx, err = r.u32(); err == nil {
			err = checkIndex("type", idx, s.refuelType())
			s.funcImports++
		}
	case importTable:
		// An imported table would not count against MaxTableEntries, and
		// neither the host nor WASI exports one to link it to.
		err = errors.New("module imports a table; it must define its own")
	case importMemory:
		err = checkMemoryLimits(r)
	case importGlobal:
		// wazero's compiler declares every global, imported ones too, in
		// every function, outside the limit on globals; neither the host
		// nor WASI exports one to link it to.
		err = errors.New("module imports a global; it must define its own")
	default:
		err = fmt.Errorf("import kind 0x%02x is not supported", kind)
	}
	return err
}

// checkFunctionSection reads the type index of every function the module
// defines.
func checkFunctionSection(r *wasmReader, s *moduleScan) error {
	return r.indicesBelow("type", s.refuelType())
}

func checkStartSection(r *wasmReader, s *moduleScan) error {
	idx, err := r.u32()
	if err != nil {
		return err
	}
	return checkIndex("function", idx, s.functionSpace())
}

func checkSingleIndex(r *wasmReader, _ *moduleScan) error {
	_, err := r.u32()
	return err
}

func checkMemorySection(r *wasmReader, _ *moduleScan) error {
	n, err := r.count(2)
	if err != nil {
		return err
	}
	for range n {
		if err := checkMemoryLimits(r); err != nil {
			return err
		}
	}
	return nil
}

// checkMemoryLimits reads a memory's limits, refusing shared and 64-bit
// memories. wazero decides what the values may be against the memory limit.
func checkMemoryLimits(r *wasmReader) error {
	flag, err := r.byte()
	if err != nil {
		return err
	}
	if flag != limitsMinOnly && flag != limitsMinMax {
		return fmt.Errorf("memory limits flag 0x%02x is not supported", flag)
	}
	if _, err := r.u32(); err != nil {
		return err
	}
	if flag&limitsMinMax != 0 {
		_, err = r.u32()
	}
	return err
}

// checkGlobalType reads a global's type and reports whether it is mutable.
func checkGlobalType(r *wasmReader) (bool, error) {
	if err := r.valueType(); err != nil {
		return false, err
	}
	mutability, err := r.byte()
	return mutability == globalMutable, err
}

func checkGlobalSection(r *wasmReader, s *moduleScan) error {
	// A type, a mutability and an expression of at least its end: three
	// bytes.
	n, err := r.count(3)
	if err != nil {
		return err
	}
	mutable := 0
	for i := range n {
		isMutable, err := checkGlobalType(r)
		if err != nil {
			return fmt.Errorf("global %d: %w", i, err)
		}
		if isMutable {
			if mutable++; mutable > MaxMutableGlobals {
				return fmt.Errorf("defines more than %d mutable globals, the limit for a module", MaxMutableGlobals)
			}
		}
		if err := s.constExpr(r); err != nil {
			return fmt.Errorf("global %d: %w", i, err)
		}
	}
	s.globals = n
	return nil
}

func checkExportSection(r *wasmReader, s *moduleScan) error {
	// An empty name, a kind and an index: three bytes.
	n, err := r.count(3)
	if err != nil {
		return err
	}
	for i := range n {
		if err := s.checkExport(r); err != nil {
			return fmt.Errorf("export %d: %w", i, err)
		}
	}
	return nil
}

// checkExport reads one export and refuses one of a function or global
// the module does not declare.
func (s *moduleScan) checkExport(r *wasmReader) error {
	if _, err := r.vec(); err != nil {
		return err
	}
	kind, err := r.byte()
	if err != nil {
		return err
	}
	idx, err := r.u32()
	if err != nil {
		return err
	}
	switch kind {
	case importFunc:
		return checkIndex("function", idx, s.functionSpace())
	case importGlobal:
		return checkIndex("global", idx, s.globals)
	}
	return nil
}

// Parts of an element segment, by the segment's flags (0 to 7).
const (
	elemPassiveOrDeclared = 1 << 0
	elemTableIndex        = 1 << 1
	elemExpressions       = 1 << 2
)

// checkElementSection reads the element segments, which may hold at most
// MaxTableEntries entries together. wazero keeps a constant expression with
// a slice of its own for every entry, even one written in a single byte,
// for as long as the module is compiled; no table could hold more entries
// at once.
func checkElementSection(r *wasmReader, s *moduleScan) error {
	// Flags, and an expression or a kind, and an empty vector: three bytes.
	n, err := r.count(3)
	if err != nil {
		return err
	}
	var entries uint64
	for i := range n {
		e, err := s.checkElementSegment(r)
		if err != nil {
			return fmt.Errorf("element segment %d: %w", i, err)
		}
		if entries += uint64(e); entries > MaxTableEntries {
			return fmt.Errorf("element segments hold more than %d entries, the limit for a module", MaxTableEntries)
		}
	}
	return nil
}

// checkElementSegment reads one segment in any of the eight encodings. Bit 0
// marks a passive or declared segment, bit 1 an explicit table index (or,
// with bit 0, a declared one), and bit 2 initializers given as expressions
// rather than function indices. It returns how many entries the segment
// holds.
func (s *moduleScan) checkElementSegment(r *wasmReader) (uint32, error) {
	flags, err := r.u32()
	if err != nil {
		return 0, err
	}
	if flags > 7 {
		return 0, fmt.Errorf("flags %d are not supported", flags)
	}
	active := flags&elemPassiveOrDeclared == 0
	if active && flags&elemTableIndex != 0 {
		if _, err := r.u32(); err != nil {
			return 0, err
		}
	}
	if active {
		if err := s.constExpr(r); err != nil {
			return 0, err
		}
	}
	// Every form but 0 and 4 names the element kind or reference type.
	if flags&(elemPassiveOrDeclared|elemTableIndex) != 0 {
		if err := r.elementKind(flags&elemExpressions != 0); err != nil {
			return 0, err
		}
	}
	if flags&elemExpressions == 0 {
		return s.funcRefs(r)
	}
	return s.constExprs(r)
}

// elementKind reads the byte that types a segment: the element kind 0x00
// (funcref) before function indices, a one-byte reference type before
// expressions.
func (r *wasmReader) elementKind(expressions bool) error {
	b, err := r.byte()
	if err != nil {
		return err
	}
	if expressions && (b == refTypeFuncref || b == refTypeExternref) {
		return nil
	}
	if !expressions && b == 0x00 {
		return nil
	}
	return fmt.Errorf("element type 0x%02x is not supported", b)
}

// Data segment forms.
const (
	dataActive          = 0
	dataPassive         = 1
	dataActiveWithIndex = 2
)

func checkDataSection(r *wasmReader, s *moduleScan) error {
	// Flags and an empty vector: two bytes.
	n, err := r.count(2)
	if err != nil {
		return err
	}
	for i := range n {
		if err := s.checkDataSegment(r); err != nil {
			return fmt.Errorf("data segment %d: %w", i, err)
		}
	}
	return nil
}

func (s *moduleScan) checkDataSegment(r *wasmReader) error {
	flags, err := r.u32()
	if err != nil {
		return err
	}
	switch flags {
	case dataActive:
		err = s.constExpr(r)
	case dataPassive:
	case dataActiveWithIndex:
		if _, err = r.u32(); err == nil {
			err = s.constExpr(r)
		}
	default:
		err = fmt.Errorf("flags %d are not supported", flags)
	}
	if err != nil {
		return err
	}
	_, err = r.vec()
	return err
}

// checkLocals reads a function body's local declarations and adds them to
// the module's total.
func (s *moduleScan) checkLocals(r *wasmReader) error {
	// A run is a count and a type: two bytes.
	runs, err := r.count(2)
	if err != nil {
		return err
	}
	var locals uint64
	for range runs {
		n, err := r.u32()
		if err != nil {
			return err
		}
		if err := r.valueType(); err != nil {
			return err
		}
		locals += uint64(n)
		if locals > MaxFunctionLocals {
			return fmt.Errorf("declares more than %d locals, the limit for a function", MaxFunctionLocals)
		}
	}
	s.locals += locals
	if s.locals > MaxModuleLocals {
		return fmt.Errorf("functions declare more than %d locals, the limit for a module", MaxModuleLocals)
	}
	return nil
}

// Value types of WebAssembly 2.0.
var valueTypes = [256]bool{
	0x7f: true, // i32
	0x7e: true, // i64
	0x7d: true, // f32
	0x7c: true, // f64
	0x7b: true, // v128
	0x70: true, // funcref
	0x6f: true, // externref
}

// valueType reads one value type, refusing the reference forms that take
// more than one byte.
func (r *wasmReader) valueType() error {
	b, err := r.byte()
	if err != nil {
		return err
	}
	if !valueTypes[b] {
		return fmt.Errorf("value type 0x%02x is not supported", b)
	}
	return nil
}

// funcRefs reads the function indices of an element segment, refusing
// those checkFuncRef refuses, and returns their number.
func (s *moduleScan) funcRefs(r *wasmReader) (uint32, error) {
	count, err := r.count(1)
	if err != nil {
		return 0, err
	}
	for range count {
		idx, err := r.u32()
		if err != nil {
			return 0, err
		}
		if err := s.checkFuncRef(idx); err != nil {
			return 0, err
		}
	}
	return count, nil
}

// indicesBelow reads a vector of LEB128 indices, refusing one of n or more.
func (r *wasmReader) indicesBelow(kind string, n uint32) error {
	count, err := r.count(1)
	if err != nil {
		return err
	}
	for range count {
		idx, err := r.u32()
		if err != nil {
			return err
		}
		if err := checkIndex(kind, idx, n); err != nil {
			return err
		}
	}
	return nil
}

// constExprs reads a vector of constant expressions and returns its length.
func (s *moduleScan) constExprs(r *wasmReader) (uint32, error) {
	n, err := r.count(1)
	if err != nil {
		return 0, err
	}
	for range n {
		if err := s.constExpr(r); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// constExpr reads a constant expression up to its end, accepting the
// instructions WebAssembly 2.0 allows in one. A global.get in one may name
// only an imported global, and the pass refuses those, so it is refused;
// a ref.func must name a function the module declares.
func (s *moduleScan) constExpr(r *wasmReader) error {
	for {
		op, err := r.byte()
		if err != nil {
			return err
		}
		if op == opEnd {
			return nil
		}
		if op == opGlobalGet {
			return errors.New("global.get in a constant expression may name only an imported global")
		}
		if op == opRefFunc {
			idx, err := r.u32()
			if err != nil {
				return err
			}
			if err := s.checkFuncRef(idx); err != nil {
				return err
			}
			continue
		}
		if err := r.constImmediate(op); err != nil {
			return err
		}
	}
}

// Opcodes the bounds pass reads.
const (
	opEnd       = 0x0b
	opGlobalGet = 0x23
	opI32Const  = 0x41
	opI64Const  = 0x42
	opF32Const  = 0x43
	opF64Const  = 0x44
	opRefNull   = 0xd0
	opRefFunc   = 0xd2
	opPrefixVec = 0xfd
	vecV128Cons = 12
)

func (r *wasmReader) constImmediate(op byte) error {
	var err error
	switch op {
	case opI32Const:
		err = r.skipSigned(5)
	case opI64Const:
		err = r.skipSigned(10)
	case opF32Const:
		_, err = r.take(4)
	case opF64Const:
		_, err = r.take(8)
	case opRefNull:
		err = r.refType()
	case opPrefixVec:
		err = r.v128Const()
	default:
		err = fmt.Errorf("instruction 0x%02x is not allowed in a constant expression", op)
	}
	return err
}

// v128Const reads v128.const after its prefix. wazero reads the sub-opcode
// of a constant expression as one byte.
func (r *wasmReader) v128Const() error {
	sub, err := r.byte()
	if err != nil {
		return err
	}
	if sub != vecV128Cons {
		return fmt.Errorf("instruction 0xfd %d is not allowed in a constant expression", sub)
	}
	_, err = r.take(16)
	return err
}

// skipSigned skips a signed LEB128 value of at most maxBytes bytes.
func (r *wasmReader) skipSigned(maxBytes int) error {
	for range maxBytes {
		b, err := r.byte()
		if err != nil {
			return err
		}
		if b&0x80 == 0 {
			return nil
		}
	}
	return fmt.Errorf("integer longer than %d bytes at offset %d: %w", maxBytes, r.off, errMalformed)
}

// expectEnd refuses bytes left over after a section or subsection.
func (r *wasmReader) expectEnd() error {
	if r.remaining() != 0 {
		return fmt.Errorf("%d trailing bytes: %w", r.remaining(), errMalformed)
	}
	return nil
}

// refType reads a one-byte reference type. The typed references that follow
// it with a heap type are refused.
func (r *wasmReader) refType() error {
	b, err := r.byte()
	if err != nil {
		return err
	}
	if b != refTypeFuncref && b != refTypeExternref {
		return fmt.Errorf("reference type 0x%02x is not supported", b)
	}
	return nil
}
