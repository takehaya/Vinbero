package wasm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

// A table is allocated on the daemon's Go heap at its declared size when
// the module is instantiated, outside the memory limit. One larger than
// MaxTableEntries is refused before anything is compiled, with an error
// that names the limit.
func TestTableLargerThanTheLimitIsRefused(t *testing.T) {
	inst, err := instantiate(t, "bigtable", Config{})
	if err == nil {
		_ = inst.Close(context.Background())
		t.Fatal("a module declaring a table over the limit was admitted")
	}
	if !errors.Is(err, ErrAdmission) {
		t.Fatalf("error = %v, want ErrAdmission", err)
	}
	if want := fmt.Sprint(MaxTableEntries); !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not name the limit %s", err, want)
	}
}

// table.grow on a table with no maximum would otherwise allocate up to 2^32
// entries on the Go heap. The host gives the table a maximum, so a grow
// past MaxTableEntries fails as the specification has a failed grow fail,
// by returning -1, and a grow within it still works.
func TestTableGrowStopsAtTheLimit(t *testing.T) {
	inst := mustInstantiate(t, "tablegrow", Config{})
	grow := inst.mod.ExportedFunction("grow")
	if grow == nil {
		t.Fatal("fixture exports no grow")
	}
	ctx := context.Background()
	// The table starts with one entry, so this asks for one past the limit.
	res, err := grow.Call(ctx, uint64(MaxTableEntries))
	if err != nil {
		t.Fatalf("grow past the limit: %v", err)
	}
	if got := int32(res[0]); got != -1 {
		t.Fatalf("grow past the limit returned %d, want -1", got)
	}
	res, err = grow.Call(ctx, uint64(MaxTableEntries-1))
	if err != nil {
		t.Fatalf("grow to the limit: %v", err)
	}
	if got := int32(res[0]); got != 1 {
		t.Fatalf("grow to the limit returned %d, want the old size 1", got)
	}
	res, err = grow.Call(ctx, 1)
	if err != nil {
		t.Fatalf("grow at the limit: %v", err)
	}
	if got := int32(res[0]); got != -1 {
		t.Fatalf("grow at the limit returned %d, want -1", got)
	}
}

// Every table gets a maximum. A table may grow into what the others leave
// of the limit, in table order, and never past the maximum it declared.
func TestBoundTablesSharesTheLimit(t *testing.T) {
	section := appendU32(nil, 4)
	section = append(section, refTypeExternref, limitsMinMax)
	section = appendU32(section, 20)
	section = appendU32(section, 30)
	section = append(section, refTypeFuncref, limitsMinOnly)
	section = appendU32(section, 10)
	section = append(section, refTypeFuncref, limitsMinMax)
	section = appendU32(section, 5)
	section = appendU32(section, MaxTableEntries)
	section = append(section, refTypeFuncref, limitsMinOnly)
	section = appendU32(section, 0)

	out, err := boundTables(section)
	if err != nil {
		t.Fatalf("boundTables: %v", err)
	}
	tables, err := readTables(&wasmReader{b: out})
	if err != nil {
		t.Fatalf("read rewritten section: %v", err)
	}
	// The minima take 35 entries. The first table keeps its own maximum,
	// the second gets the rest of the limit, and the others none.
	want := []tableType{
		{ref: refTypeExternref, min: 20, max: 30, hasMax: true},
		{ref: refTypeFuncref, min: 10, max: MaxTableEntries - 25 - 10, hasMax: true},
		{ref: refTypeFuncref, min: 5, max: 5, hasMax: true},
		{ref: refTypeFuncref, min: 0, max: 0, hasMax: true},
	}
	if len(tables) != len(want) {
		t.Fatalf("got %d tables, want %d", len(tables), len(want))
	}
	var total uint32
	for i := range want {
		if tables[i] != want[i] {
			t.Errorf("table %d = %+v, want %+v", i, tables[i], want[i])
		}
		total += tables[i].max
	}
	if total != MaxTableEntries {
		t.Errorf("the maxima add up to %d, want %d", total, MaxTableEntries)
	}
}

// A table whose maximum is below its minimum is refused before the limit is
// shared out, which would otherwise subtract past zero.
func TestTableMaximumBelowItsMinimumIsRefused(t *testing.T) {
	section := appendU32(nil, 1)
	section = append(section, refTypeFuncref, limitsMinMax)
	section = appendU32(section, 2)
	section = appendU32(section, 1)
	if _, err := boundTables(section); err == nil {
		t.Fatal("a table with its maximum below its minimum was accepted")
	}
}

// The limit counts all tables together, so several tables each under it
// are refused when their sum is over it.
func TestTablesOverTheLimitTogetherAreRefused(t *testing.T) {
	section := appendU32(nil, 2)
	for range 2 {
		section = append(section, refTypeFuncref, limitsMinOnly)
		section = appendU32(section, MaxTableEntries/2+1)
	}
	if _, err := boundTables(section); err == nil {
		t.Fatal("tables over the limit together were accepted")
	}
}

// wasmModule assembles a binary from sections.
func wasmModule(sections ...[]byte) []byte {
	out := append([]byte(nil), wasmHeader...)
	for _, s := range sections {
		out = append(out, s...)
	}
	return out
}

// wasmSection frames a payload as a section.
func wasmSection(id byte, payload ...byte) []byte {
	out := appendU32([]byte{id}, uint32(len(payload)))
	return append(out, payload...)
}

func instantiateBytes(t *testing.T, bin []byte) error {
	t.Helper()
	inst, err := Instantiate(context.Background(), Config{Name: "declared", Module: bin, Ops: &recordingOps{}})
	if err == nil {
		_ = inst.Close(context.Background())
	}
	return err
}

// wazero allocates a vector by the length a module declares before it reads
// the items, and a buffer by the size a section or name declares before it
// reads the bytes. A few bytes could have the daemon allocate gigabytes. A
// module that declares more than it holds is refused before wazero sees it,
// and refusing it allocates next to nothing.
func TestDeclaredSizesPastTheModuleAreRefused(t *testing.T) {
	const big = 1 << 26 // 64 MiB as bytes; more as wazero's structs.
	u32 := func(v uint32) []byte { return appendU32(nil, v) }
	// Each module is refused by the check of the count or size it declares:
	// "items declared" for a vector, "bytes declared" for a byte length.
	tests := []struct {
		name, want string
		bin        []byte
	}{
		{"function count", "items declared at offset", wasmModule(wasmSection(sectionFunction, u32(sectionItemLimits[sectionFunction].limit)...))},
		{"custom section size", "bytes declared at offset", append(append(wasmHeader[:8:8], sectionCustom), append(u32(big), 1, 'x')...)},
		{"import name", "bytes declared at offset", wasmModule(wasmSection(sectionImport, append(u32(1), u32(big)...)...))},
		{"element indices", "items declared at offset", wasmModule(wasmSection(sectionElement,
			append([]byte{1, 0, opI32Const, 0, opEnd}, u32(big>>5)...)...))},
		{"data bytes", "bytes declared at offset", wasmModule(wasmSection(sectionData, append([]byte{1, dataPassive}, u32(big)...)...))},
		{"function names", "items declared at offset", wasmModule(wasmSection(sectionCustom,
			append(append([]byte{4, 'n', 'a', 'm', 'e', 1}, u32(uint32(len(u32(big/24))))...), u32(big/24)...)...))},
		{"type parameters", "items declared at offset", wasmModule(wasmSection(sectionType, append([]byte{1, 0x60}, u32(big)...)...))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			err := instantiateBytes(t, tt.bin)
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrAdmission) {
				t.Fatalf("error = %v, want ErrAdmission", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q is not the bounds check's (%s)", err, tt.want)
			}
			if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
				t.Fatalf("refusing the module allocated %d bytes", grew)
			}
		})
	}
}

// codeWithLocals is a module of functions with no parameters, one for each
// count, declaring that many i32 locals.
func codeWithLocals(locals ...uint32) []byte {
	types := wasmSection(sectionType, 1, 0x60, 0, 0)
	funcs := appendU32(nil, uint32(len(locals)))
	code := appendU32(nil, uint32(len(locals)))
	for _, n := range locals {
		funcs = append(funcs, 0)
		body := appendU32([]byte{1}, n)
		body = append(body, 0x7f, opEnd)
		code = appendU32(code, uint32(len(body)))
		code = append(code, body...)
	}
	return wasmModule(types, wasmSection(sectionFunction, funcs...), wasmSection(sectionCode, code...))
}

// codeWithRuns is a module of one function with no parameters whose locals
// come in runs of the given lengths, alternately i32 and i64.
func codeWithRuns(runs ...uint32) []byte {
	types := wasmSection(sectionType, 1, 0x60, 0, 0)
	body := appendU32(nil, uint32(len(runs)))
	for i, n := range runs {
		body = appendU32(body, n)
		body = append(body, 0x7f-byte(i%2))
	}
	body = append(body, opEnd)
	code := appendU32([]byte{1}, uint32(len(body)))
	code = append(code, body...)
	return wasmModule(types, wasmSection(sectionFunction, 1, 0), wasmSection(sectionCode, code...))
}

// moduleLocals declares MaxModuleLocals+extra locals over functions of at
// most MaxFunctionLocals each.
func moduleLocals(extra int) []byte {
	var locals []uint32
	left := MaxModuleLocals + extra
	for left > 0 {
		n := min(left, MaxFunctionLocals)
		locals = append(locals, uint32(n))
		left -= n
	}
	return codeWithLocals(locals...)
}

// Seven bytes declare up to 2^32 - 1 locals, each 8 bytes of wazero's decoded
// module and state in its compiler. One function may declare at most
// MaxFunctionLocals and the module at most MaxModuleLocals.
func TestTooManyLocalsAreRefused(t *testing.T) {
	tests := []struct {
		name  string
		bin   []byte
		limit int
	}{
		{"one function", codeWithLocals(MaxFunctionLocals + 1), MaxFunctionLocals},
		{"runs in one function", codeWithRuns(MaxFunctionLocals/2, MaxFunctionLocals/2+1), MaxFunctionLocals},
		{"module", moduleLocals(1), MaxModuleLocals},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := instantiateBytes(t, tt.bin)
			if !errors.Is(err, ErrAdmission) {
				t.Fatalf("error = %v, want ErrAdmission", err)
			}
			if want := fmt.Sprintf("%d locals", tt.limit); !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name the limit (%s)", err, want)
			}
		})
	}
	for name, bin := range map[string][]byte{
		"one function":         codeWithLocals(MaxFunctionLocals),
		"runs in one function": codeWithRuns(MaxFunctionLocals/2, MaxFunctionLocals/2),
		"module":               moduleLocals(0),
	} {
		if _, err := boundModule(bin); err != nil {
			t.Errorf("%s: locals at the limit were refused: %v", name, err)
		}
	}
}

// funcType is a module with one function type of the given number of i32
// parameters and results.
func funcType(params, results uint32) []byte {
	ty := []byte{1, 0x60}
	for _, n := range []uint32{params, results} {
		ty = appendU32(ty, n)
		for range n {
			ty = append(ty, 0x7f)
		}
	}
	return wasmModule(wasmSection(sectionType, ty...))
}

// wazero's compiler costs grow with the square of a function's parameters
// and with the results of every call, so function types are limited.
func TestLargeFunctionTypesAreRefused(t *testing.T) {
	tests := map[string]struct {
		bin  []byte
		want string
	}{
		"parameters": {funcType(MaxTypeParams+1, 0), fmt.Sprintf("%d parameters, the limit is %d", MaxTypeParams+1, MaxTypeParams)},
		"results":    {funcType(0, MaxTypeResults+1), fmt.Sprintf("%d results, the limit is %d", MaxTypeResults+1, MaxTypeResults)},
	}
	for name, tt := range tests {
		if _, err := boundModule(tt.bin); !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want an admission error with %q", name, err, tt.want)
		}
	}
	if _, err := boundModule(funcType(MaxTypeParams, MaxTypeResults)); err != nil {
		t.Errorf("a type at the limits was refused: %v", err)
	}
}

// globals is a module of i32 globals, the given numbers mutable and
// immutable.
func globals(mutable, immutable int) []byte {
	payload := appendU32(nil, uint32(mutable+immutable))
	for i := range mutable + immutable {
		mutability := byte(0)
		if i < mutable {
			mutability = globalMutable
		}
		payload = append(payload, 0x7f, mutability, opI32Const, 0, opEnd)
	}
	return wasmModule(wasmSection(sectionGlobal, payload...))
}

// wazero's compiler reloads every mutable global after every call, so a
// module may define at most MaxMutableGlobals of them.
func TestTooManyMutableGlobalsAreRefused(t *testing.T) {
	want := fmt.Sprintf("more than %d mutable globals", MaxMutableGlobals)
	if _, err := boundModule(globals(MaxMutableGlobals+1, 0)); !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want an admission error with %q", err, want)
	}
	limit := sectionItemLimits[sectionGlobal].limit
	if _, err := boundModule(globals(MaxMutableGlobals, int(limit)-MaxMutableGlobals)); err != nil {
		t.Errorf("mutable globals at the limit, with immutable ones up to the limit on globals, were refused: %v", err)
	}
}

// Encodings newer than WebAssembly 2.0 are refused by the bounds pass,
// which does not decode them.
func TestNewerEncodingsAreRefused(t *testing.T) {
	tests := map[string][]byte{
		"shared memory":  wasmModule(wasmSection(sectionMemory, 1, 0x03, 1, 1)),
		"64-bit memory":  wasmModule(wasmSection(sectionMemory, 1, 0x04, 1)),
		"typed table":    wasmModule(wasmSection(sectionTable, 1, 0x63, refTypeFuncref, limitsMinOnly, 1)),
		"recursive type": wasmModule(wasmSection(sectionType, 1, 0x4e, 1, 0x60, 0, 0)),
		// ref.null of an abstract heap type outside 2.0's two reference types
		"typed null": wasmModule(wasmSection(sectionGlobal, 1, refTypeFuncref, 0, opRefNull, 0x73, opEnd)),
	}
	for name, bin := range tests {
		if _, err := boundModule(bin); !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), "not supported") {
			t.Errorf("%s: error = %v, want an admission error naming what is not supported", name, err)
		}
	}
}

// Every element segment form of WebAssembly 2.0 passes the bounds pass and
// still compiles: index vectors and expression vectors, active, passive and
// declarative, funcref and externref.
func TestElementSegmentFormsAreAccepted(t *testing.T) {
	refFunc := []byte{opRefFunc, 0, opEnd}
	nullFunc := []byte{opRefNull, refTypeFuncref, opEnd}
	nullExtern := []byte{opRefNull, refTypeExternref, opEnd}
	offset := []byte{opI32Const, 0, opEnd}
	segs := [][]byte{
		append(append([]byte{0}, offset...), 1, 0), // active, table 0, indices
		{1, 0, 1, 0}, // passive, indices
		append(append([]byte{2, 0}, offset...), 0, 1, 0), // active, explicit table, indices
		{3, 0, 1, 0}, // declarative, indices
		append(append(append(append([]byte{4}, offset...), 2), refFunc...), nullFunc...),    // active, expressions
		append([]byte{5, refTypeFuncref, 1}, refFunc...),                                    // passive, expressions
		append(append(append([]byte{6, 1}, offset...), refTypeExternref, 1), nullExtern...), // externref table 1
		append([]byte{7, refTypeFuncref, 1}, refFunc...),                                    // declarative, expressions
	}
	elems := []byte{byte(len(segs))}
	for _, seg := range segs {
		elems = append(elems, seg...)
	}
	bin := wasmModule(
		wasmSection(sectionType, 1, 0x60, 0, 0),
		wasmSection(sectionFunction, 1, 0),
		wasmSection(sectionTable, 2, refTypeFuncref, limitsMinOnly, 4, refTypeExternref, limitsMinOnly, 4),
		wasmSection(sectionElement, elems...),
		wasmSection(sectionCode, 1, 2, 0, opEnd),
	)
	bounded, err := boundModule(bin)
	if err != nil {
		t.Fatalf("boundModule: %v", err)
	}
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer func() { _ = rt.Close(ctx) }()
	if _, err := rt.CompileModule(ctx, bounded); err != nil {
		t.Fatalf("the bounded module does not compile: %v", err)
	}
}

// declaredElements is a module of declared element segments, one for each
// count, of that many one-byte function indices.
func declaredElements(counts ...uint32) []byte {
	elems := appendU32(nil, uint32(len(counts)))
	for _, n := range counts {
		elems = appendU32(append(elems, 3, 0), n)
		elems = append(elems, make([]byte, n)...)
	}
	return wasmModule(
		wasmSection(sectionType, 1, 0x60, 0, 0),
		wasmSection(sectionFunction, 1, 0),
		wasmSection(sectionElement, elems...),
		wasmSection(sectionCode, 1, 2, 0, opEnd),
	)
}

// wazero keeps a constant expression for every element entry, even one
// written in one byte, so element segments may hold MaxTableEntries entries
// together.
func TestTooManyElementsAreRefused(t *testing.T) {
	_, err := boundModule(declaredElements(MaxTableEntries/2, MaxTableEntries/2+1))
	if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), fmt.Sprintf("more than %d entries", MaxTableEntries)) {
		t.Fatalf("error = %v, want an admission error naming the limit", err)
	}
	if _, err := boundModule(declaredElements(MaxTableEntries/2, MaxTableEntries/2)); err != nil {
		t.Fatalf("elements at the limit were refused: %v", err)
	}
}

// wazero keeps a structure for every item of a section however short its
// encoding, so each section may hold a limited number of items.
func TestTooManySectionItemsAreRefused(t *testing.T) {
	for id, items := range sectionItemLimits {
		_, err := boundModule(wasmModule(wasmSection(id, appendU32(nil, items.limit+1)...)))
		want := fmt.Sprintf("declares %d %s, the limit is %d", items.limit+1, items.name, items.limit)
		if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), want) {
			t.Errorf("section %d: error = %v, want an admission error with %q", id, err, want)
		}
	}
	// 349,525 types of three bytes each fit in a megabyte.
	types := appendU32(nil, 349525)
	for range 349525 {
		types = append(types, 0x60, 0, 0)
	}
	if _, err := boundModule(wasmModule(wasmSection(sectionType, types...))); !errors.Is(err, ErrAdmission) {
		t.Errorf("a megabyte of types: error = %v, want ErrAdmission", err)
	}
	// A code section must hold a body for every function and no more.
	code := wasmModule(wasmSection(sectionCode, 1, 2, 0, opEnd))
	if _, err := boundModule(code); !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), "1 function bodies, the function section declares 0") {
		t.Errorf("bodies without functions: error = %v", err)
	}
}

// nameSection is a module whose name section holds function names in two
// subsections of the given sizes, each name empty.
func nameSection(counts ...uint32) []byte {
	payload := append([]byte{4}, "name"...)
	for _, n := range counts {
		sub := appendU32(nil, n)
		sub = append(sub, make([]byte, 2*int(n))...) // index 0, empty name
		payload = appendU32(append(payload, 1), uint32(len(sub)))
		payload = append(payload, sub...)
	}
	return wasmModule(wasmSection(sectionCustom, payload...))
}

// wazero keeps a structure for every entry of the name section, so it may
// hold MaxNames together.
func TestTooManyNamesAreRefused(t *testing.T) {
	_, err := boundModule(nameSection(MaxNames/2, MaxNames/2+1))
	if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), fmt.Sprintf("more than %d names", MaxNames)) {
		t.Fatalf("error = %v, want an admission error naming the limit", err)
	}
	if _, err := boundModule(nameSection(MaxNames/2, MaxNames/2)); err != nil {
		t.Fatalf("names at the limit were refused: %v", err)
	}
}

// An imported table would escape MaxTableEntries, and an imported global
// the limit on globals; nothing exports either to link it to, so they are
// refused as a bad module rather than failing to link.
func TestImportedTablesAndGlobalsAreRefused(t *testing.T) {
	tests := map[string][]byte{
		"a table":  {importTable, refTypeFuncref, limitsMinOnly, 1},
		"a global": {importGlobal, 0x7f, 0},
	}
	for what, desc := range tests {
		imp := []byte{1, 7}
		imp = append(imp, "vinbero"...)
		imp = append(append(imp, 1, 'x'), desc...)
		_, err := boundModule(wasmModule(wasmSection(sectionImport, imp...)))
		if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), "imports "+what) {
			t.Errorf("%s: error = %v, want an admission error about the import", what, err)
		}
	}
}

// markers reads the bytes the timeout fixtures write: 1 at address 1 when
// handle_events starts, and 1 at address 0 once its work is done. They tell
// a call stopped by the budget from one that ran to its end and was told at
// its return that the budget was over, and from one that never started.
func markers(t *testing.T, inst *Instance) (started, finished bool) {
	t.Helper()
	b, ok := inst.mod.Memory().Read(0, 2)
	if !ok {
		t.Fatal("cannot read the markers")
	}
	return b[1] == 1, b[0] == 1
}

// budgetTimeout is the call budget of the timeout tests: long enough that
// the guest starts on a loaded machine, far shorter than its work.
const budgetTimeout = 200 * time.Millisecond

// A guest that calls itself twice per level, 30 levels deep, makes about
// 2^31 calls and runs no loop. The batch is empty, so the budget is spent on
// handle_events alone and not on alloc.
// wazero checks for the end of the budget only at a loop head, so without
// the charges the host inserts at every function entry and after every call
// (either alone stops this fixture) the call would run to its end, seconds
// later, with the daemon's garbage collector waiting on it.
func TestCallBudgetStopsGuestWithoutLoops(t *testing.T) {
	inst := mustInstantiate(t, "recurse", Config{
		Limits: Limits{CallTimeout: budgetTimeout},
	})
	start := time.Now()
	_, err := inst.HandleEvents(context.Background(), nil)
	if err == nil {
		t.Fatalf("a guest making 2^31 calls returned successfully after %s", time.Since(start))
	}
	if !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("error = %v, want ErrCallTimeout", err)
	}
	started, finished := markers(t, inst)
	if !started {
		t.Fatal("handle_events never started")
	}
	if finished {
		t.Fatalf("the guest ran to its end (%s) and was stopped only at its return", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("budget took %s to fire", elapsed)
	}
}

// straightLine is a plugin whose handle_events repeats one instruction
// sequence with no loop and no call. It stores 1 at address 1 before the
// sequence and 1 at address 0 after it.
func straightLine(pages, tableEntries uint32, seq []byte, repeat int) []byte {
	var work []byte
	for range repeat {
		work = append(work, seq...)
	}
	return plugin(pages, tableEntries, work, []byte{0, opEnd})
}

// plugin is a module with the exports the host calls. handle_events stores
// 1 at address 1, runs work, stores 1 at address 0 and returns. Function 4,
// of type (i32) -> (), has the given body.
func plugin(pages, tableEntries uint32, work, helper []byte) []byte {
	types := wasmSection(sectionType,
		5,
		0x60, 1, 0x7f, 1, 0x7f, // alloc
		0x60, 2, 0x7f, 0x7f, 0, // free
		0x60, 2, 0x7f, 0x7f, 1, 0x7e, // handle_events
		0x60, 0, 1, 0x7f, // vinbero_abi_version
		0x60, 1, 0x7f, 0, // helper
	)
	funcs := wasmSection(sectionFunction, 5, 0, 1, 2, 3, 4)
	table := wasmSection(sectionTable, appendU32([]byte{1, refTypeFuncref, limitsMinOnly}, tableEntries)...)
	memory := wasmSection(sectionMemory, appendU32([]byte{1, limitsMinOnly}, pages)...)
	var exports []byte
	exports = append(exports, 5)
	exports = append(append(append(exports, 6), "memory"...), 2, 0)
	exports = append(append(append(exports, 5), "alloc"...), 0, 0)
	exports = append(append(append(exports, 4), "free"...), 0, 1)
	exports = append(append(append(exports, 13), "handle_events"...), 0, 2)
	exports = append(append(append(exports, 19), "vinbero_abi_version"...), 0, 3)

	// Mark the start: store 1 at address 1.
	handle := []byte{0, opI32Const, 1, opI32Const, 1, 0x3a, 0, 0}
	handle = append(handle, work...)
	// Mark the end of the work: store 1 at address 0.
	handle = append(handle, opI32Const, 0, opI32Const, 1, 0x3a, 0, 0)
	handle = append(handle, opI64Const, 0, opEnd)
	bodies := [][]byte{
		{0, opI32Const, 0x80, 0x08, opEnd}, // alloc: 1024
		{0, opEnd},                         // free
		handle,
		{0, opI32Const, 1, opEnd}, // ABI version 1
		helper,
	}
	code := []byte{byte(len(bodies))}
	for _, b := range bodies {
		code = append(appendU32(code, uint32(len(b))), b...)
	}
	return wasmModule(types, funcs, table, memory, wasmSection(sectionExport, exports...), wasmSection(sectionCode, code...))
}

// A function that runs straight-line code and then calls itself does that
// code in every frame on the way down, with no return in between. The
// charge at the start of every function stops it.
func TestCallBudgetStopsGuestAsCallsDescend(t *testing.T) {
	const depth, stores = 20000, 50000
	// helper(n): store a byte at address 2, stores times, then if n {
	// helper(n-1) } else { store 1 at address 3 }.
	helper := []byte{0}
	for range stores {
		helper = append(helper, opI32Const, 2, opI32Const, 0, 0x3a, 0, 0)
	}
	helper = append(helper, 0x20, 0, 0x04, blockTypeEmpty, 0x20, 0, opI32Const, 1, 0x6b, 0x10, 4)
	helper = append(helper, 0x05, opI32Const, 3, opI32Const, 1, 0x3a, 0, 0, opEnd, opEnd)
	work := appendS32([]byte{opI32Const}, depth)
	work = append(work, 0x10, 4)
	inst, err := Instantiate(context.Background(), Config{
		Name:   "descend",
		Module: plugin(1, 1, work, helper),
		Ops:    &recordingOps{},
		Limits: Limits{CallTimeout: budgetTimeout},
	})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	defer func() { _ = inst.Close(context.Background()) }()
	start := time.Now()
	_, err = inst.HandleEvents(context.Background(), nil)
	if err == nil {
		t.Fatalf("%d frames of %d stores returned successfully after %s", depth, stores, time.Since(start))
	}
	if !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("error = %v, want ErrCallTimeout", err)
	}
	started, _ := markers(t, inst)
	if !started {
		t.Fatal("handle_events never started")
	}
	deepest, ok := inst.mod.Memory().ReadByte(3)
	if !ok {
		t.Fatal("cannot read the marker of the deepest frame")
	}
	if deepest == 1 {
		t.Fatalf("every frame ran its stores (%s); the call was stopped only on the way back", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("budget took %s to fire", elapsed)
	}
}

// A function that calls itself and then runs straight-line code does that
// code in every frame as the calls return, with no function entry in
// between. A charge after every call stops it; without one, the call runs
// every frame's code and is told only at its return that the budget is over.
func TestCallBudgetStopsGuestAsCallsReturn(t *testing.T) {
	const depth, stores = 20000, 50000
	// helper(n): if n { helper(n-1) }, then store a byte at address 2,
	// stores times.
	helper := []byte{0, 0x20, 0, 0x04, blockTypeEmpty, 0x20, 0, opI32Const, 1, 0x6b, 0x10, 4, opEnd}
	for range stores {
		helper = append(helper, opI32Const, 2, opI32Const, 0, 0x3a, 0, 0)
	}
	helper = append(helper, opEnd)
	work := appendS32([]byte{opI32Const}, depth)
	work = append(work, 0x10, 4)
	inst, err := Instantiate(context.Background(), Config{
		Name:   "unwind",
		Module: plugin(1, 1, work, helper),
		Ops:    &recordingOps{},
		Limits: Limits{CallTimeout: budgetTimeout},
	})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	defer func() { _ = inst.Close(context.Background()) }()
	start := time.Now()
	_, err = inst.HandleEvents(context.Background(), nil)
	if err == nil {
		t.Fatalf("%d frames of %d stores returned successfully after %s", depth, stores, time.Since(start))
	}
	if !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("error = %v, want ErrCallTimeout", err)
	}
	started, finished := markers(t, inst)
	if !started {
		t.Fatal("handle_events never started")
	}
	if finished {
		t.Fatalf("every frame ran its stores (%s); the call was stopped only at its return", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("budget took %s to fire", elapsed)
	}
}

// A function body may repeat memory.fill over all of linear memory
// thousands of times with no loop and no call. wazero runs each fill as a
// native loop around memmove with no check in it, so without a check before
// each the call runs every fill and is told only afterwards, at its return,
// that the budget is over. Each fill here is longer than maxFuelBulkBytes,
// so it gets a check rather than a charge.
func TestCallBudgetStopsBulkInstructionsWithoutLoops(t *testing.T) {
	const pages = 1024 // 64 MiB, the default limit
	// Each fill covers all memory past the first page, which holds the
	// markers.
	fill := appendS32([]byte{opI32Const}, 1<<16)
	fill = append(fill, opI32Const, 0, opI32Const)
	fill = appendS32(fill, (pages-1)<<16)
	fill = append(fill, opPrefixMisc, 11, 0)
	inst, err := Instantiate(context.Background(), Config{
		Name:   "bulk",
		Module: straightLine(pages, 1, fill, 1000),
		Ops:    &recordingOps{},
		Limits: Limits{CallTimeout: budgetTimeout},
	})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	defer func() { _ = inst.Close(context.Background()) }()
	start := time.Now()
	_, err = inst.HandleEvents(context.Background(), nil)
	if err == nil {
		t.Fatalf("1000 fills of 64 MiB returned successfully after %s", time.Since(start))
	}
	if !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("error = %v, want ErrCallTimeout", err)
	}
	started, finished := markers(t, inst)
	if !started {
		t.Fatal("handle_events never started")
	}
	if finished {
		t.Fatalf("all fills ran (%s); the call was stopped only at its return", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("budget took %s to fire", elapsed)
	}
}

// A memory.fill of a constant length is charged its length rather than
// checked, but a body of many such fills still stops at the budget: each is
// charged before it runs. Charged only at the start of the body, the fills
// would run to its end, 2.5 GiB of them over all of linear memory, before a
// check. (A check before every fill, as for lengths that are not constant,
// stops it too, at a higher cost for short fills.)
func TestCallBudgetStopsConstantLengthFills(t *testing.T) {
	const pages = 1024 // 64 MiB, the default limit
	// Fill 2^20-1 bytes, the longest length charged rather than checked,
	// at each MiB of memory but the first in turn.
	var work []byte
	for i := range 2500 {
		work = appendS32(append(work, opI32Const), int32(1+i%63)<<20)
		work = append(work, opI32Const, 0, opI32Const, 0xff, 0xff, 0x3f, opPrefixMisc, 11, 0)
	}
	inst, err := Instantiate(context.Background(), Config{
		Name:   "constant-fills",
		Module: plugin(pages, 1, work, []byte{0, opEnd}),
		Ops:    &recordingOps{},
	})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	defer func() { _ = inst.Close(context.Background()) }()
	// Only the call below is bounded this tightly: a loaded machine needs
	// longer than this to set up 64 MiB of memory.
	inst.limits.CallTimeout = 50 * time.Millisecond
	start := time.Now()
	_, err = inst.HandleEvents(context.Background(), nil)
	if err == nil {
		t.Fatalf("2,500 fills of 1 MiB returned successfully after %s", time.Since(start))
	}
	if !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("error = %v, want ErrCallTimeout", err)
	}
	started, finished := markers(t, inst)
	if !started {
		t.Fatal("handle_events never started")
	}
	if finished {
		t.Fatalf("all fills ran (%s); the call was stopped only at its return", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("budget took %s to fire", elapsed)
	}
}

// A host function may do work that grows with its arguments, in Go, and
// wazero does not check for the end of the budget when it returns. Charged
// only by the guest bytes left after it, 300 calls of random_get filling
// 15 MiB each ran to their end, 7.6 seconds past a budget of 200
// milliseconds. A check after every call of an imported function stops the
// guest after the call that is running.
func TestCallBudgetStopsHostCalls(t *testing.T) {
	inst := mustInstantiate(t, "hostcalls", Config{
		Limits: Limits{CallTimeout: budgetTimeout},
	})
	start := time.Now()
	_, err := inst.HandleEvents(context.Background(), nil)
	if err == nil {
		t.Fatalf("300 host calls returned successfully after %s", time.Since(start))
	}
	if !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("error = %v, want ErrCallTimeout", err)
	}
	started, finished := markers(t, inst)
	if !started {
		t.Fatal("handle_events never started")
	}
	if finished {
		t.Fatalf("every host call ran (%s); the call was stopped only at its return", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("budget took %s to fire", elapsed)
	}
}

// A function reached through a table is charged as the module's own code,
// with no check after the call, so a module may not put an imported
// function in a table or take a reference to one.
func TestImportedFunctionsStayOutOfTables(t *testing.T) {
	types := wasmSection(sectionType, 1, 0x60, 0, 0)
	imports := wasmSection(sectionImport, 1, 1, 'm', 1, 'f', importFunc, 0)
	funcs := wasmSection(sectionFunction, 1, 0)
	table := wasmSection(sectionTable, 1, refTypeFuncref, limitsMinOnly, 2)
	codeOf := func(ins ...byte) []byte {
		body := append([]byte{0}, ins...)
		body = append(body, opEnd)
		return wasmSection(sectionCode, append(appendU32([]byte{1}, uint32(len(body))), body...)...)
	}
	for name, bin := range map[string][]byte{
		"element index": wasmModule(types, imports, funcs, table, wasmSection(sectionElement, 1, 0, opI32Const, 0, opEnd, 1, 0), codeOf()),
		"element expr":  wasmModule(types, imports, funcs, table, wasmSection(sectionElement, 1, 4, opI32Const, 0, opEnd, 1, opRefFunc, 0, opEnd), codeOf()),
		"ref.func":      wasmModule(types, imports, funcs, codeOf(opRefFunc, 0, 0x1a)),
		"global init":   wasmModule(types, imports, funcs, wasmSection(sectionGlobal, 1, refTypeFuncref, 0, opRefFunc, 0, opEnd), codeOf()),
	} {
		_, err := boundModule(bin)
		if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), "imported function 0") {
			t.Errorf("%s: error = %v, want an admission error naming imported function 0", name, err)
		}
	}
	// The module's own function, 1, may go in a table.
	own := wasmModule(types, imports, funcs, table, wasmSection(sectionElement, 1, 0, opI32Const, 0, opEnd, 1, 1), codeOf())
	if _, err := boundModule(own); err != nil {
		t.Errorf("a table of the module's own function: %v", err)
	}
}

// The pass appends a global (the counter), a function (refuel) and its
// type. A module that names any of them, which wazero would have refused
// before they were added, is refused: a guest that could set the counter
// would never be checked, and a guest that could call refuel could do so
// in place of the charges.
func TestGuestCannotNameWhatThePassAdds(t *testing.T) {
	// One type, () -> (), one function, one table, no global: the counter
	// is global 0, refuel function 1 and its type 1.
	types := wasmSection(sectionType, 1, 0x60, 0, 0)
	funcs := wasmSection(sectionFunction, 1, 0)
	table := wasmSection(sectionTable, 1, refTypeFuncref, limitsMinOnly, 1)
	codeOf := func(ins ...byte) []byte {
		body := append([]byte{0}, ins...)
		body = append(body, opEnd)
		return wasmSection(sectionCode, append(appendU32([]byte{1}, uint32(len(body))), body...)...)
	}
	export := func(kind, idx byte) []byte {
		return wasmSection(sectionExport, 1, 1, 'x', kind, idx)
	}
	refused := map[string][]byte{
		"global.get":      wasmModule(types, funcs, codeOf(opGlobalGet, 0, 0x1a)),
		"global.set":      wasmModule(types, funcs, codeOf(opI32Const, 0, opGlobalSet, 0)),
		"call":            wasmModule(types, funcs, codeOf(opCall, 1)),
		"ref.func":        wasmModule(types, funcs, codeOf(opRefFunc, 1, 0x1a)),
		"call_indirect":   wasmModule(types, funcs, table, codeOf(opI32Const, 0, opCallIndirect, 1, 0)),
		"block type":      wasmModule(types, funcs, codeOf(opBlock, 1, opEnd)),
		"function type":   wasmModule(types, wasmSection(sectionFunction, 1, 1), codeOf()),
		"import type":     wasmModule(types, wasmSection(sectionImport, 1, 1, 'm', 1, 'f', importFunc, 1)),
		"export global":   wasmModule(types, funcs, export(importGlobal, 0), codeOf()),
		"export function": wasmModule(types, funcs, export(importFunc, 1), codeOf()),
		"start":           wasmModule(types, funcs, wasmSection(sectionStart, 1), codeOf()),
		"element index":   wasmModule(types, funcs, table, wasmSection(sectionElement, 1, 0, opI32Const, 0, opEnd, 1, 1), codeOf()),
		"element expr":    wasmModule(types, funcs, table, wasmSection(sectionElement, 1, 4, opI32Const, 0, opEnd, 1, opRefFunc, 1, opEnd), codeOf()),
		"global init":     wasmModule(types, funcs, wasmSection(sectionGlobal, 1, 0x7f, 0, opGlobalGet, 0, opEnd), codeOf()),
	}
	for name, bin := range refused {
		if _, err := boundModule(bin); !errors.Is(err, ErrAdmission) {
			t.Errorf("%s: error = %v, want ErrAdmission", name, err)
		}
	}
	// The same names one lower are the module's own and are accepted, and
	// so is a module that declares a global of its own, which the counter
	// follows.
	accepted := map[string][]byte{
		"call":          wasmModule(types, funcs, codeOf(opCall, 0)),
		"call_indirect": wasmModule(types, funcs, table, codeOf(opI32Const, 0, opCallIndirect, 0, 0)),
		"block type":    wasmModule(types, funcs, codeOf(opBlock, 0, opEnd)),
		"export":        wasmModule(types, funcs, export(importFunc, 0), codeOf()),
		"element":       wasmModule(types, funcs, table, wasmSection(sectionElement, 1, 0, opI32Const, 0, opEnd, 1, 0), codeOf()),
		"own global":    wasmModule(types, funcs, wasmSection(sectionGlobal, 1, 0x7f, 1, opI32Const, 0, opEnd), codeOf(opGlobalGet, 0, 0x1a)),
	}
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer func() { _ = rt.Close(ctx) }()
	for name, bin := range accepted {
		bounded, err := boundModule(bin)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, err := rt.CompileModule(ctx, bounded); err != nil {
			t.Errorf("%s: compile the bounded module: %v", name, err)
		}
	}
}

// A charge takes about 20 bytes and follows every call, which may take
// two, so the pass refuses a module it would make more than
// MaxRewriteGrowth times larger: wazero takes memory and time to compile
// in proportion to the module it compiles.
func TestRewriteGrowthIsBounded(t *testing.T) {
	// Functions of 4,000 calls each, within the limit on blocks.
	module := func(functions int) []byte {
		types := wasmSection(sectionType, 1, 0x60, 0, 0)
		funcs := appendU32(nil, uint32(functions))
		funcs = append(funcs, make([]byte, functions)...)
		body := append([]byte{0}, bytes.Repeat([]byte{opCall, 0}, 4000)...)
		body = append(body, opEnd)
		code := appendU32(nil, uint32(functions))
		for range functions {
			code = append(appendU32(code, uint32(len(body))), body...)
		}
		return wasmModule(types, wasmSection(sectionFunction, funcs...), wasmSection(sectionCode, code...))
	}
	_, err := boundModule(module(20))
	want := fmt.Sprintf("more than %d times", MaxRewriteGrowth)
	if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), want) {
		t.Fatalf("160 KB of calls: error = %v, want an admission error with %q", err, want)
	}
	// One such function stays within the slack.
	if _, err := boundModule(module(1)); err != nil {
		t.Fatalf("8 KB of calls: %v", err)
	}
}

// testFuel is where a module of one function and no globals keeps the
// counter (global 0) and the refuel function (function 1).
var testFuel = fuelSites{global: 0, refuel: 1}

// testScan is the scan of such a module, with one type.
func testScan() *moduleScan {
	return &moduleScan{typeValues: []uint32{0}, functions: 1}
}

// charge is the code a charge of fuel inserts.
func charge(fuel uint64) []byte { return testFuel.appendCharge(nil, fuel) }

func join(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// A function is charged at its start the fuel of its whole body, and after
// every call the fuel of the rest of it. A memory.copy or memory.fill of a
// constant length is charged its length's fuel before it, and
// memory.grow, the other bulk and table instructions and a bulk
// instruction of a length that is not constant get a check before them.
// Other instructions are left alone, and the body is otherwise copied byte
// for byte.
func TestChargesAndChecksArePlaced(t *testing.T) {
	check := []byte{0x03, 0x40, 0x0b}    // loop (empty) end
	plain := []byte{opI32Const, 0, 0x1a} // i32.const 0, drop: fuel 3
	end := []byte{opEnd}                 // fuel 1
	locals := []byte{1, 2, 0x7f}         // two i32 locals
	bulk := map[string][]byte{
		"memory.grow": {opMemoryGrow, 0},
		"memory.init": {opPrefixMisc, 8, 0, 0},
		"memory.copy": {opPrefixMisc, 10, 0, 0},
		"memory.fill": {opPrefixMisc, 11, 0},
		"table.init":  {opPrefixMisc, 12, 0, 0},
		"table.copy":  {opPrefixMisc, 14, 0, 0},
		"table.grow":  {opPrefixMisc, 15, 0},
		"table.fill":  {opPrefixMisc, 17, 0},
	}
	unchecked := map[string][]byte{
		"data.drop":  {opPrefixMisc, 9, 0},
		"elem.drop":  {opPrefixMisc, 13, 0},
		"table.size": {opPrefixMisc, 16, 0},
		// i32x4.dot_i16x8_s: wazero reads the sub-opcode as one byte and
		// the 0x01 after it as nop.
		"simd 0xba": {opPrefixVec, 0xba, 0x01},
	}
	place := func(name string, body, want []byte) {
		t.Helper()
		got, err := testScan().boundBody(body)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			return
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s:\n got % x\nwant % x", name, got, want)
		}
	}
	// The length of these is not a constant: a drop comes before them.
	for name, ins := range bulk {
		fuel := uint64(3 + len(ins) + 3 + 1)
		place(name, join(locals, plain, ins, plain, end),
			join(locals, charge(fuel), plain, check, ins, plain, end))
	}
	for name, ins := range unchecked {
		fuel := uint64(3 + len(ins) + 1)
		place(name, join(locals, plain, ins, end), join(locals, charge(fuel), plain, ins, end))
	}
	// A call is followed by a charge of what is left of the body.
	for name, ins := range map[string][]byte{
		"call":          {opCall, 0},
		"call_indirect": {opCallIndirect, 0, 0},
	} {
		fuel := uint64(3 + len(ins) + 3 + 1)
		place(name, join(locals, plain, ins, plain, end),
			join(locals, charge(fuel), plain, ins, charge(3+1), plain, end))
	}
	// A memory.fill or memory.copy of a constant length is charged its
	// length, one for every 16 bytes and one more, and the rest of the
	// body; a second one is charged again.
	operands := []byte{opI32Const, 0, opI32Const, 0}
	fill := []byte{opPrefixMisc, 11, 0}
	n32 := []byte{opI32Const, 32}
	place("constant fills", join(locals, operands, n32, fill, operands, n32, fill, end),
		join(locals, charge(2*(4+2+3)+1), operands, n32, charge(3+4+2+3+1+3), fill,
			operands, n32, charge(3+1+3), fill, end))
	// A length past maxFuelBulkBytes, or negative, gets a check.
	for name, n := range map[string][]byte{
		"2^20":    {opI32Const, 0x80, 0x80, 0xc0, 0x00},
		"-1":      {opI32Const, 0x7f},
		"5 bytes": {opI32Const, 0x80, 0x80, 0x80, 0x80, 0x00},
	} {
		fuel := uint64(len(operands) + len(n) + 3 + 1)
		place("fill of "+name, join(locals, operands, n, fill, end),
			join(locals, charge(fuel), operands, n, check, fill, end))
	}
	// A load or store weighs fuelPerMemoryAccess more than its bytes.
	load := []byte{0x28, 2, 0} // i32.load
	place("i32.load", join(locals, plain[:2], load, plain[2:], end),
		join(locals, charge(2+3+fuelPerMemoryAccess+1+1), plain[:2], load, plain[2:], end))
	// ref.func, which wazero runs in Go, gets a check before it.
	refFunc := []byte{opRefFunc, 0, 0x1a}
	place("ref.func", join(locals, refFunc, end),
		join(locals, charge(2+1+1), check, refFunc, end))
	// A call of an imported function (here function 0, with refuel at 2)
	// is followed by a check, not a charge.
	importScan := &moduleScan{typeValues: []uint32{0}, funcImports: 1, functions: 1}
	body := join(locals, plain, []byte{opCall, 0}, plain, end)
	want := join(locals, fuelSites{global: 0, refuel: 2}.appendCharge(nil, 3+2+3+1), plain,
		[]byte{opCall, 0}, check, plain, end)
	if got, err := importScan.boundBody(body); err != nil || !bytes.Equal(got, want) {
		t.Errorf("call of an import:\n got % x (%v)\nwant % x", got, err, want)
	}
	// A body that starts with a loop is checked at its head and not
	// charged at its start.
	place("loop first", join(locals, check, plain, end), join(locals, check, plain, end))
	// The encoding of a charge, written out by hand: global 0, fuel 200,
	// refuel at function 1.
	want = []byte{
		opGlobalGet, 0, opI32Const, 0xc8, 0x01, opI32Sub, opGlobalSet, 0,
		opGlobalGet, 0, opI32Const, 0, opI32LtS, opIf, blockTypeEmpty, opCall, 1, opEnd,
	}
	if got := charge(200); !bytes.Equal(got, want) {
		t.Errorf("charge(200): got % x, want % x", got, want)
	}
	// A charge above FuelPerCheck takes the counter below zero whatever it
	// holds, so it is written as FuelPerCheck+1.
	if got, want := charge(FuelPerCheck+100), charge(FuelPerCheck+1); !bytes.Equal(got, want) {
		t.Errorf("a charge past FuelPerCheck: got % x, want % x", got, want)
	}
}

// repeatedBody is a module of one function with no parameters or locals,
// a table and a memory, whose body repeats seq n times.
func repeatedBody(seq []byte, n int) []byte {
	types := wasmSection(sectionType, 1, 0x60, 0, 0)
	body := []byte{0}
	for range n {
		body = append(body, seq...)
	}
	body = append(body, opEnd)
	code := appendU32([]byte{1}, uint32(len(body)))
	code = append(code, body...)
	return wasmModule(types, wasmSection(sectionFunction, 1, 0),
		wasmSection(sectionTable, 1, refTypeFuncref, limitsMinOnly, 1),
		wasmSection(sectionMemory, 1, limitsMinOnly, 1),
		wasmSection(sectionCode, code...))
}

// wazero's compiler takes time that grows with the square of the blocks,
// loops and ifs in one function, and memory that grows with the mutable
// globals times its calls, so a function may hold at most
// MaxFunctionBlocks, counting each charge of the counter, an if with a
// call in it, twice, and a check before a bulk instruction once.
func TestTooManyBlocksInAFunctionAreRefused(t *testing.T) {
	want := fmt.Sprintf("more than %d blocks, loops and ifs", MaxFunctionBlocks)
	zeros := []byte{opI32Const, 0, opI32Const, 0}
	nops := bytes.Repeat([]byte{0x01}, 20)
	for name, tt := range map[string]struct {
		seq    []byte
		weight int
	}{
		"blocks": {[]byte{opBlock, blockTypeEmpty, opEnd}, 1},
		"loops":  {[]byte{opLoop, blockTypeEmpty, opEnd}, 1},
		"ifs":    {[]byte{opI32Const, 0, opIf, blockTypeEmpty, opEnd}, 1},
		// The nops keep the charges within MaxRewriteGrowth.
		"calls": {join([]byte{opCall, 0}, nops), chargeBlocks},
		// A charge follows each call_indirect, a check precedes each
		// memory.grow and each memory.fill of a length that is not
		// constant, and a charge each memory.fill of a constant one.
		"call_indirects":        {join([]byte{opI32Const, 0, opCallIndirect, 0, 0}, nops), chargeBlocks},
		"memory.grows":          {[]byte{opI32Const, 0, opMemoryGrow, 0, 0x1a}, 1},
		"memory.fills":          {join(zeros, []byte{opI32Const, 0, 0x45, opPrefixMisc, 11, 0}), 1},
		"constant memory.fills": {join(zeros, []byte{opI32Const, 0, opPrefixMisc, 11, 0}), chargeBlocks},
	} {
		// A body that does not start with a loop is charged at its start.
		start := chargeBlocks
		if tt.seq[0] == opLoop {
			start = 0
		}
		fits := (MaxFunctionBlocks - start) / tt.weight
		_, err := boundModule(repeatedBody(tt.seq, fits+1))
		if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want an admission error with %q", name, err, want)
		}
		if _, err := boundModule(repeatedBody(tt.seq, fits)); err != nil {
			t.Errorf("%s: a function at the limit was refused: %v", name, err)
		}
	}
	// A block and a call, with the charge after it, make three.
	mixed := join([]byte{opBlock, blockTypeEmpty, opEnd, opCall, 0}, nops)
	if _, err := boundModule(repeatedBody(mixed, MaxFunctionBlocks/3)); !errors.Is(err, ErrAdmission) {
		t.Errorf("blocks and calls over the limit together: error = %v, want ErrAdmission", err)
	}
}

// A loop whose type is a function type makes wazero's compiler keep a value
// for each of the type's parameters at the loop's head, so a block counts
// its type's parameters and results toward MaxFunctionBlocks. Without that,
// a function of 9,998 nested loops of 1,000 parameters each passed
// admission, and one of 3,000 such loops took 3.6 seconds and 391 MiB to
// compile.
func TestMultiValueBlocksCountTheirTypesValues(t *testing.T) {
	const params = 1000
	module := func(loops int) []byte {
		types := []byte{2, 0x60, 0, 0, 0x60}
		types = appendU32(types, params)
		types = append(types, bytes.Repeat([]byte{0x7f}, params)...)
		types = append(types, 0)
		body := []byte{0}
		body = append(body, bytes.Repeat([]byte{opI32Const, 0}, params)...)
		body = append(body, bytes.Repeat([]byte{opLoop, 1}, loops)...)
		// The innermost loop branches back to its head, leaving nothing.
		body = append(body, 0x0c, 0)
		body = append(body, bytes.Repeat([]byte{opEnd}, loops+1)...)
		code := appendU32([]byte{1}, uint32(len(body)))
		code = append(code, body...)
		return wasmModule(wasmSection(sectionType, types...),
			wasmSection(sectionFunction, 1, 0), wasmSection(sectionCode, code...))
	}
	// The charge at the start and each loop with its type's 1,000 values.
	over := (MaxFunctionBlocks - chargeBlocks) / (params + 1)
	_, err := boundModule(module(over + 1))
	want := fmt.Sprintf("more than %d blocks, loops and ifs", MaxFunctionBlocks)
	if !errors.Is(err, ErrAdmission) || !strings.Contains(err.Error(), want) {
		t.Fatalf("%d loops of %d parameters: error = %v, want an admission error with %q", over+1, params, err, want)
	}
	bounded, err := boundModule(module(over))
	if err != nil {
		t.Fatalf("%d loops of %d parameters were refused: %v", over, params, err)
	}
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer func() { _ = rt.Close(ctx) }()
	if _, err := rt.CompileModule(ctx, bounded); err != nil {
		t.Fatalf("compile the module at the limit: %v", err)
	}
}

// A block type is a signed 33-bit LEB128 value, read to the same byte as
// wazero reads it, so that a check is never put inside one. Padded
// encodings of a valid type are accepted, as wazero accepts them. A fifth
// byte that still has its continuation bit set, which wazero reads as the
// last, is refused.
func TestBlockTypesDecodeAsWazeroDoes(t *testing.T) {
	tests := []struct {
		in   []byte
		size int // bytes read; 0 for a refusal
	}{
		{[]byte{0x40}, 1},             // empty
		{[]byte{0xc0, 0x7f}, 2},       // empty, padded
		{[]byte{0x7f}, 1},             // i32
		{[]byte{0x7b}, 1},             // v128
		{[]byte{0x70}, 1},             // funcref
		{[]byte{0xff, 0xff, 0x7f}, 3}, // i32, padded
		{[]byte{0x00}, 1},             // type 0
		{[]byte{0x3f}, 1},             // type 63
		{[]byte{0x80, 0x01}, 2},       // type 128
		{[]byte{0x80, 0x80, 0x80, 0x80, 0x0f}, 5},
		{[]byte{0x69}, 0},                         // exnref
		{[]byte{0x63}, 0},                         // a typed reference
		{[]byte{0x41}, 0},                         // -63 names nothing
		{[]byte{0x80, 0x80, 0x80, 0x80, 0x80}, 0}, // wazero: type 0
	}
	for _, tt := range tests {
		r := &wasmReader{b: append(append([]byte(nil), tt.in...), opEnd)}
		err := r.blockType()
		switch {
		case tt.size == 0 && err == nil:
			t.Errorf("% x: accepted, want a refusal", tt.in)
		case tt.size != 0 && err != nil:
			t.Errorf("% x: %v", tt.in, err)
		case tt.size != 0 && r.off != tt.size:
			t.Errorf("% x: read %d bytes, want %d", tt.in, r.off, tt.size)
		}
	}
	// wazero runs a module with a padded empty block, checks and all.
	padded := []byte{0x02, 0xc0, 0x7f, opEnd}
	inst, err := Instantiate(context.Background(), Config{
		Name: "padded", Module: straightLine(1, 1, padded, 2), Ops: &recordingOps{},
	})
	if err != nil {
		t.Fatalf("instantiate a padded block type: %v", err)
	}
	defer func() { _ = inst.Close(context.Background()) }()
	if _, err := inst.HandleEvents(context.Background(), []byte("x")); err != nil {
		t.Fatalf("handle_events: %v", err)
	}
}

// Each instruction is read to its last immediate byte, as wazero reads it,
// so that a check is placed between instructions and never inside one.
// Indices take two bytes or more, some of them padded as Go's linker pads
// call targets, so a decoder that skipped too little would stop short.
func TestInstructionImmediatesAreConsumed(t *testing.T) {
	idx := []byte{0x80, 0x01}   // 128 in two bytes
	align := []byte{0x82, 0x00} // alignment 2 (4 bytes), padded
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	sixteen := make([]byte, 16)
	tests := []struct {
		name  string
		ins   []byte
		check bool
	}{
		{"block", []byte{0x02, 0x40}, false},
		{"br_table", cat([]byte{0x0e, 0x02}, idx, idx, idx), false},
		{"call", cat([]byte{0x10}, idx), false},
		{"call, padded", []byte{0x10, 0xc0, 0x00}, false},
		{"call, padded to five bytes", []byte{0x10, 0x80, 0x80, 0x80, 0x80, 0x00}, false},
		{"call_indirect", cat([]byte{0x11}, idx, idx), false},
		{"select t", []byte{0x1c, 0x01, 0x7f}, false},
		{"local.get", cat([]byte{0x20}, idx), false},
		{"table.get", cat([]byte{0x25}, idx), false},
		{"i32.load", cat([]byte{0x28}, align, idx), false},
		{"memory.size", []byte{0x3f, 0x00}, false},
		{"memory.grow", []byte{opMemoryGrow, 0x00}, true},
		{"i32.const", []byte{opI32Const, 0x80, 0x80, 0x80, 0x80, 0x00}, false},
		{"i64.const", cat([]byte{opI64Const}, bytes.Repeat([]byte{0x80}, 9), []byte{0x00}), false},
		{"f32.const", cat([]byte{opF32Const}, sixteen[:4]), false},
		{"f64.const", cat([]byte{opF64Const}, sixteen[:8]), false},
		{"ref.null", []byte{opRefNull, refTypeFuncref}, false},
		{"ref.func", cat([]byte{opRefFunc}, idx), false},
		{"i32.trunc_sat_f32_s", []byte{opPrefixMisc, 0x00}, false},
		{"memory.init", cat([]byte{opPrefixMisc, 8}, idx, []byte{0}), true},
		{"data.drop", cat([]byte{opPrefixMisc, 9}, idx), false},
		{"memory.copy", []byte{opPrefixMisc, 10, 0, 0}, true},
		{"memory.fill", []byte{opPrefixMisc, 11, 0}, true},
		{"table.init", cat([]byte{opPrefixMisc, 12}, idx, idx), true},
		{"elem.drop", cat([]byte{opPrefixMisc, 13}, idx), false},
		{"table.copy", cat([]byte{opPrefixMisc, 14}, idx, idx), true},
		{"table.grow", cat([]byte{opPrefixMisc, 15}, idx), true},
		{"table.size", cat([]byte{opPrefixMisc, 16}, idx), false},
		{"table.fill", cat([]byte{opPrefixMisc, 17}, idx), true},
		{"misc opcode in two bytes", []byte{opPrefixMisc, 0x8b, 0x00, 0x00}, true}, // memory.fill
		{"v128.load", cat([]byte{opPrefixVec, 0x00}, align, idx), false},
		{"v128.const", cat([]byte{opPrefixVec, 0x0c}, sixteen), false},
		{"i8x16.shuffle", cat([]byte{opPrefixVec, 0x0d}, sixteen), false},
		{"i8x16.extract_lane_s", []byte{opPrefixVec, 0x15, 0x0f}, false},
		{"v128.load8_lane", cat([]byte{opPrefixVec, 0x54}, []byte{0x80, 0x00}, idx, []byte{0x0f}), false},
		{"v128.load32_zero", cat([]byte{opPrefixVec, 0x5c}, align, idx), false},
		// wazero reads the 0x01 that ends this LEB128 sub-opcode as nop.
		{"i32x4.dot_i16x8_s", []byte{opPrefixVec, 0xba}, false},
	}
	for _, tt := range tests {
		r := &wasmReader{b: append(append([]byte(nil), tt.ins...), opEnd)}
		check, err := r.instruction()
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if r.off != len(tt.ins) {
			t.Errorf("%s: read %d bytes, want %d", tt.name, r.off, len(tt.ins))
		}
		if check != tt.check {
			t.Errorf("%s: check = %v, want %v", tt.name, check, tt.check)
		}
	}
}
