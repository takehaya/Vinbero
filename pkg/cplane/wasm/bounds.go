package wasm

import (
	"errors"
	"fmt"
)

// MaxTableEntries bounds the entries all of a module's tables may hold
// together, counting each table at the size it may grow to.
//
// A table is not linear memory: wazero keeps it on the daemon's Go heap at
// 8 bytes an entry, outside MaxMemoryPages. A module may declare a table of
// 2^27 entries, which wazero allocates (1 GiB) when the module is
// instantiated, and a table with no maximum may be grown by table.grow to
// 2^32 entries. The limit keeps the entries of all of a plugin's tables
// within 8 MiB. Growing a table appends to a Go slice, so the heap may hold
// some spare capacity past that, and the old entries while they are copied.
//
// The minima a module declares count against the limit, and a module whose
// minima exceed it is refused. The rest of the limit is room to grow,
// handed out in table order: every table is given a maximum of its minimum
// plus the room the tables before it left, or the maximum it declared if
// that is lower.
//
// Go's wasip1 output carries one table of 4,096 entries plus one per
// function (6,400 to 8,300 for the SDK examples) and TinyGo's one of a few
// hundred, so the limit is more than a hundred times what they use.
const MaxTableEntries = 1 << 20

// Section ids of the WebAssembly binary format.
const (
	sectionCustom    = 0
	sectionType      = 1
	sectionImport    = 2
	sectionFunction  = 3
	sectionTable     = 4
	sectionMemory    = 5
	sectionGlobal    = 6
	sectionExport    = 7
	sectionStart     = 8
	sectionElement   = 9
	sectionCode      = 10
	sectionData      = 11
	sectionDataCount = 12
)

// Types and limit flags the bounds pass accepts.
const (
	refTypeFuncref   = 0x70
	refTypeExternref = 0x6f
	limitsMinOnly    = 0x00
	limitsMinMax     = 0x01
)

var wasmHeader = []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}

// errMalformed is returned for bytes the bounds pass cannot read. wazero
// would refuse them too; the pass refuses them first because it cannot tell
// what they declare.
var errMalformed = errors.New("malformed module")

// boundModule reads a module before wazero decodes it and returns the binary
// to compile in its place.
//
// wazero allocates what a module declares -- the length of a vector, the
// size of a section, the locals of a function, the size of a table -- and
// grows a table on table.grow up to its declared maximum, without limits of
// its own. The pass refuses a module whose declarations do not fit in its
// own bytes or exceed the limits in this package, and gives every table a
// maximum that keeps the tables within MaxTableEntries, so that a
// table.grow past the limit fails the way the specification says a failed
// grow does, by returning -1 to the guest.
//
// It also inserts the counter and the termination checks described at
// terminationCheck, so that the call timeout stops a guest that runs
// without loops, and refuses a module that names the global, function or
// type it adds for them.
func boundModule(bin []byte) ([]byte, error) {
	if len(bin) < len(wasmHeader) || string(bin[:len(wasmHeader)]) != string(wasmHeader) {
		return nil, fmt.Errorf("%w: not a WebAssembly 1.0 binary", ErrAdmission)
	}
	out := make([]byte, 0, len(bin)+16)
	out = append(out, wasmHeader...)
	r := &wasmReader{b: bin, off: len(wasmHeader)}
	scan := &moduleScan{}
	for r.remaining() > 0 {
		var err error
		if out, err = scan.boundSection(r, out); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAdmission, err)
		}
	}
	out = scan.addFuelGlobal(out, sectionCode)
	if limit := MaxRewriteGrowth*len(bin) + rewriteSlack; len(out) > limit {
		return nil, fmt.Errorf("%w: the termination checks would make the module %d bytes, more than %d times its %d bytes and %d more, the limit", ErrAdmission, len(out), MaxRewriteGrowth, len(bin), rewriteSlack)
	}
	return out, nil
}

// addFuelGlobal appends a global section holding only the counter before a
// section of the given id, if the module has functions, has no global
// section of its own and the section is one that comes after it.
func (s *moduleScan) addFuelGlobal(out []byte, id byte) []byte {
	if s.functions == 0 || s.fuelGlobalAdded || id == sectionCustom || sectionOrder[id] <= sectionOrder[sectionGlobal] {
		return out
	}
	s.fuelGlobalAdded = true
	payload := append([]byte{1}, fuelGlobal()...)
	out = append(out, sectionGlobal)
	out = appendU32(out, uint32(len(payload)))
	return append(out, payload...)
}

// appendItem returns a vector section's payload, which check has read,
// with one more item, b, at its end.
func appendItem(payload, b []byte) []byte {
	r := &wasmReader{b: payload}
	n, _ := r.u32()
	out := appendU32(make([]byte, 0, len(payload)+len(b)+5), n+1)
	out = append(out, payload[r.off:]...)
	return append(out, b...)
}

// boundSection reads one section and appends it, rewritten if it needs to
// be, to out.
func (s *moduleScan) boundSection(r *wasmReader, out []byte) ([]byte, error) {
	start := r.off
	id, err := r.byte()
	if err != nil {
		return nil, err
	}
	payload, err := r.vec()
	if err != nil {
		return nil, fmt.Errorf("section %d: %w", id, err)
	}
	if err := s.checkSectionOrder(id); err != nil {
		return nil, err
	}
	if err := s.checkItemCount(id, payload); err != nil {
		return nil, err
	}
	out = s.addFuelGlobal(out, id)
	var bounded []byte
	switch id {
	case sectionTable:
		bounded, err = boundTables(payload)
	case sectionCode:
		if bounded, err = s.boundCode(payload); err != nil {
			err = fmt.Errorf("code section: %w", err)
		}
	case sectionType, sectionFunction, sectionGlobal:
		bounded, err = s.addFuelItem(id, payload)
	default:
		if err := s.checkSection(id, payload); err != nil {
			return nil, fmt.Errorf("section %d: %w", id, err)
		}
		return append(out, r.b[start:r.off]...), nil
	}
	if err != nil {
		return nil, err
	}
	out = append(out, id)
	out = appendU32(out, uint32(len(bounded)))
	return append(out, bounded...), nil
}

// addFuelItem reads a type, function or global section and appends to it
// what the counter needs: the type and the function of refuel, and the
// counter itself. A module without functions gets only the type.
func (s *moduleScan) addFuelItem(id byte, payload []byte) ([]byte, error) {
	if err := s.checkSection(id, payload); err != nil {
		return nil, fmt.Errorf("section %d: %w", id, err)
	}
	switch {
	case id == sectionType:
		// The type is appended whether or not the module has functions:
		// the function section, which tells, comes after.
		return appendItem(payload, []byte{0x60, 0, 0}), nil
	case s.functions == 0:
		return payload, nil
	case id == sectionFunction:
		// refuelType is the count of the module's own types.
		return appendItem(payload, appendU32(nil, s.refuelType())), nil
	default:
		s.fuelGlobalAdded = true
		return appendItem(payload, fuelGlobal()), nil
	}
}

// tableType is one entry of the table section.
type tableType struct {
	ref    byte
	min    uint32
	max    uint32
	hasMax bool
}

// boundTables refuses a table section whose tables start out larger than
// MaxTableEntries together, and gives every table a maximum. A table may
// grow into what the others leave of the limit, taken in table order, and
// never past the maximum it declared.
func boundTables(payload []byte) ([]byte, error) {
	r := &wasmReader{b: payload}
	tables, err := readTables(r)
	if err != nil {
		return nil, fmt.Errorf("table section: %w", err)
	}
	var total uint64
	for _, t := range tables {
		total += uint64(t.min)
	}
	if total > MaxTableEntries {
		return nil, fmt.Errorf("tables declare %d entries, the limit is %d", total, MaxTableEntries)
	}
	headroom := MaxTableEntries - uint32(total)
	out := appendU32(nil, uint32(len(tables)))
	for _, t := range tables {
		limit := t.min + headroom
		if t.hasMax && t.max < limit {
			limit = t.max
		}
		headroom -= limit - t.min
		out = append(out, t.ref, limitsMinMax)
		out = appendU32(out, t.min)
		out = appendU32(out, limit)
	}
	return out, nil
}

func readTables(r *wasmReader) ([]tableType, error) {
	// A table takes at least three bytes: its type, the limits flag and
	// the minimum.
	n, err := r.count(3)
	if err != nil {
		return nil, err
	}
	tables := make([]tableType, n)
	for i := range tables {
		if tables[i], err = readTableType(r); err != nil {
			return nil, fmt.Errorf("table %d: %w", i, err)
		}
	}
	if r.remaining() != 0 {
		return nil, fmt.Errorf("%d trailing bytes: %w", r.remaining(), errMalformed)
	}
	return tables, nil
}

// readTableType reads a table type: a reference type and limits. The forms
// added after WebAssembly 2.0 -- an initializer expression, typed
// references, 64-bit or shared limits -- are refused.
func readTableType(r *wasmReader) (tableType, error) {
	var t tableType
	var err error
	if t.ref, err = r.byte(); err != nil {
		return t, err
	}
	if t.ref != refTypeFuncref && t.ref != refTypeExternref {
		return t, fmt.Errorf("table type 0x%02x is not supported", t.ref)
	}
	t.min, t.max, t.hasMax, err = readLimits(r)
	return t, err
}

// readLimits reads the limits of a table, accepting only the 32-bit
// unshared forms.
func readLimits(r *wasmReader) (minimum, maximum uint32, hasMax bool, err error) {
	flag, err := r.byte()
	if err != nil {
		return 0, 0, false, err
	}
	if flag != limitsMinOnly && flag != limitsMinMax {
		return 0, 0, false, fmt.Errorf("limits flag 0x%02x is not supported", flag)
	}
	if minimum, err = r.u32(); err != nil {
		return 0, 0, false, err
	}
	if flag == limitsMinOnly {
		return minimum, 0, false, nil
	}
	if maximum, err = r.u32(); err != nil {
		return 0, 0, false, err
	}
	if maximum < minimum {
		return 0, 0, false, fmt.Errorf("maximum %d is below the minimum %d", maximum, minimum)
	}
	return minimum, maximum, true, nil
}

// wasmReader reads the WebAssembly binary encoding from a byte slice. Every
// read is checked against what is left, so a length or count the module
// declares can never make it read, or anyone allocate, past its own bytes.
type wasmReader struct {
	b   []byte
	off int
}

func (r *wasmReader) remaining() int { return len(r.b) - r.off }

func (r *wasmReader) byte() (byte, error) {
	if r.off >= len(r.b) {
		return 0, fmt.Errorf("unexpected end at offset %d: %w", r.off, errMalformed)
	}
	b := r.b[r.off]
	r.off++
	return b, nil
}

// u32 reads an unsigned LEB128 value of at most 32 bits, encoded in at most
// five bytes, as wazero does.
func (r *wasmReader) u32() (uint32, error) {
	var v uint32
	for i := 0; i < 5; i++ {
		b, err := r.byte()
		if err != nil {
			return 0, err
		}
		if i == 4 && b&0xf0 != 0 {
			return 0, fmt.Errorf("integer overflows 32 bits at offset %d: %w", r.off-1, errMalformed)
		}
		v |= uint32(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return v, nil
		}
	}
	return 0, fmt.Errorf("integer overflows 32 bits at offset %d: %w", r.off-1, errMalformed)
}

// take returns the next n bytes.
func (r *wasmReader) take(n uint32) ([]byte, error) {
	if uint64(n) > uint64(r.remaining()) {
		return nil, fmt.Errorf("%d bytes declared at offset %d, %d left: %w", n, r.off, r.remaining(), errMalformed)
	}
	b := r.b[r.off : r.off+int(n)]
	r.off += int(n)
	return b, nil
}

// vec reads a length and the bytes it covers.
func (r *wasmReader) vec() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	return r.take(n)
}

// count reads the length of a vector whose items take at least minBytes
// each, and refuses one that could not fit in what is left. wazero allocates
// a vector by its declared length before it reads the items.
func (r *wasmReader) count(minBytes int) (uint32, error) {
	at := r.off
	n, err := r.u32()
	if err != nil {
		return 0, err
	}
	if uint64(n)*uint64(minBytes) > uint64(r.remaining()) {
		return 0, fmt.Errorf("%d items declared at offset %d, %d bytes left: %w", n, at, r.remaining(), errMalformed)
	}
	return n, nil
}

// appendU32 appends v as unsigned LEB128.
func appendU32(b []byte, v uint32) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}
