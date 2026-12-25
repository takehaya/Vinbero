package bpf

import (
	"bytes"
	"cmp"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// testSection is one section of a crafted ELF. size overrides the size the
// header declares; align defaults to 8. symbol and symbols override the name
// and the number of its symbols; local makes them static, and symbolOther
// sets their visibility.
type testSection struct {
	name  string
	typ   elf.SectionType
	flags elf.SectionFlag
	data  []byte
	size  uint64
	align uint64

	symbol      string
	symbols     int
	symbolValue uint64
	symbolSize  uint64
	local       bool
	symbolOther elf.SymVis
}

// buildELF writes a little-endian BPF ELF with the given sections, plus an
// empty symbol table. Each section gets one global object symbol at offset 0
// named "sym_<section>", because the parser skips data sections without one.
// Equal names share one string. The symbol of a section with code is a
// function.
func buildELF(t *testing.T, sections ...testSection) []byte {
	t.Helper()
	strtab := []byte{0}
	offsets := map[string]uint32{}
	addString := func(s string) uint32 {
		if off, ok := offsets[s]; ok {
			return off
		}
		offsets[s] = uint32(len(strtab))
		strtab = append(append(strtab, s...), 0)
		return offsets[s]
	}
	symtab := make([]byte, elf.Sym64Size)
	for i, s := range sections {
		typ := elf.STT_OBJECT
		if s.flags&elf.SHF_EXECINSTR != 0 {
			typ = elf.STT_FUNC
		}
		bind := elf.STB_GLOBAL
		if s.local {
			bind = elf.STB_LOCAL
		}
		var buf bytes.Buffer
		mustWrite(t, &buf, elf.Sym64{
			Name: addString(cmp.Or(s.symbol, "sym_"+s.name)), Shndx: uint16(i + 1),
			Info: elf.ST_INFO(bind, typ), Other: uint8(s.symbolOther), Value: s.symbolValue, Size: s.symbolSize,
		})
		symtab = append(symtab, bytes.Repeat(buf.Bytes(), max(s.symbols, 1))...)
	}
	strIndex := uint32(len(sections) + 2)
	sections = append(sections, testSection{name: ".symtab", typ: elf.SHT_SYMTAB, data: symtab},
		testSection{name: ".strtab", typ: elf.SHT_STRTAB})

	var body bytes.Buffer
	headers := make([]elf.Section64, 1, len(sections)+1)
	for i, s := range sections {
		name := addString(s.name)
		if i == len(sections)-1 {
			s.data = strtab
		}
		h := elf.Section64{Name: name, Type: uint32(s.typ), Flags: uint64(s.flags),
			Off: uint64(64 + body.Len()), Size: uint64(len(s.data)), Addralign: 8}
		if s.size != 0 {
			h.Size = s.size
		}
		if s.align != 0 {
			h.Addralign = s.align
		}
		if s.typ == elf.SHT_SYMTAB {
			h.Link, h.Entsize = strIndex, elf.Sym64Size
		}
		body.Write(s.data)
		headers = append(headers, h)
	}
	var out bytes.Buffer
	hdr := elf.Header64{Type: uint16(elf.ET_REL), Machine: uint16(elf.EM_BPF), Version: 1, Ehsize: 64,
		Shoff: uint64(64 + body.Len()), Shentsize: 64, Shnum: uint16(len(headers)), Shstrndx: uint16(strIndex)}
	copy(hdr.Ident[:], "\x7fELF\x02\x01\x01")
	mustWrite(t, &out, hdr)
	out.Write(body.Bytes())
	mustWrite(t, &out, headers)
	return out.Bytes()
}

func mustWrite(t *testing.T, buf *bytes.Buffer, v any) {
	t.Helper()
	if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
		t.Fatal(err)
	}
}

func btfSection(t *testing.T, types ...btf.Type) testSection {
	t.Helper()
	b, err := btf.NewBuilder(types)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, &btf.MarshalOptions{Order: binary.LittleEndian})
	if err != nil {
		t.Fatal(err)
	}
	return testSection{name: ".BTF", typ: elf.SHT_PROGBITS, data: raw}
}

// appendBTFStrings appends strs to the string table of a .BTF section, which
// the builder writes last, and returns their offsets.
func appendBTFStrings(t *testing.T, sec testSection, strs ...string) (testSection, []uint32) {
	t.Helper()
	raw := bytes.Clone(sec.data)
	hdrLen, strOff, strLen := binary.LittleEndian.Uint32(raw[4:]), binary.LittleEndian.Uint32(raw[16:]), binary.LittleEndian.Uint32(raw[20:])
	if int(hdrLen+strOff+strLen) != len(raw) {
		t.Fatal("the string table is not at the end of .BTF")
	}
	offsets := make([]uint32, len(strs))
	for i, str := range strs {
		offsets[i] = strLen
		raw = append(append(raw, str...), 0)
		strLen += uint32(len(str)) + 1
	}
	binary.LittleEndian.PutUint32(raw[20:], strLen)
	sec.data = raw
	return sec, offsets
}

// coreReloExt is a .BTF.ext with empty func_info and line_info parts and count
// CO-RE relocations in the section named at secName, each with the access
// string at access.
func coreReloExt(t *testing.T, count int, secName, access uint32) testSection {
	t.Helper()
	var buf bytes.Buffer
	mustWrite(t, &buf, []uint32{0x0001eb9f, 32, 0, 4, 4, 4, 8, uint32(12 + 16*count), 8, 16, 16, secName, uint32(count)})
	for i := range count {
		mustWrite(t, &buf, []uint32{uint32(8 * i), 1, access, 0})
	}
	return testSection{name: ".BTF.ext", typ: elf.SHT_PROGBITS, data: buf.Bytes()}
}

// funcInfoExt is a .BTF.ext whose func_info part has count headers, each
// naming the section at secName and followed by one record.
func funcInfoExt(t *testing.T, count int, secName uint32) testSection {
	t.Helper()
	var buf bytes.Buffer
	funcInfos := uint32(4 + 16*count)
	mustWrite(t, &buf, []uint32{0x0001eb9f, 32, 0, funcInfos, funcInfos, 4, funcInfos + 4, 0, 8})
	for range count {
		mustWrite(t, &buf, []uint32{secName, 1, 0, 1})
	}
	mustWrite(t, &buf, []uint32{16})
	return testSection{name: ".BTF.ext", typ: elf.SHT_PROGBITS, data: buf.Bytes()}
}

// progArray is the BTF of a PROG_ARRAY whose .values start at valuesAt and
// whose variable takes size bytes.
func progArray(name string, valuesAt, size uint32) btf.VarSecinfo {
	u32 := &btf.Int{Name: "u32", Size: 4}
	proto := &btf.Pointer{Target: &btf.FuncProto{Return: &btf.Void{}}}
	def := &btf.Struct{Size: 8, Members: []btf.Member{
		{Name: "type", Type: &btf.Pointer{Target: &btf.Array{Index: u32, Type: u32, Nelems: 3}}},
		{Name: "values", Type: &btf.Array{Index: u32, Type: proto}, Offset: btf.Bits(valuesAt * 8)},
	}}
	return btf.VarSecinfo{Type: &btf.Var{Name: name, Type: def, Linkage: btf.GlobalVar}, Size: size}
}

func mapsDatasec(size uint32, vars ...btf.VarSecinfo) *btf.Datasec {
	return &btf.Datasec{Name: ".maps", Size: size, Vars: vars}
}

// lineInfoExt is a .BTF.ext with an empty func_info part and one line_info
// block that declares count records and holds held.
func lineInfoExt(t *testing.T, count, held uint32) testSection {
	t.Helper()
	var buf bytes.Buffer
	mustWrite(t, &buf, []uint32{0x0001eb9f, 32, 0, 4, 4, 12 + 16*held, 0, 0, 8, 16, 1, count})
	buf.Write(make([]byte, 16*held))
	return testSection{name: ".BTF.ext", typ: elf.SHT_PROGBITS, data: buf.Bytes()}
}

// typedefChain returns a raw .BTF of n typedefs, each of the next. The first
// is named .kconfig, which the loader looks up and thereby decodes the chain;
// the others have no name, as more of one name are refused.
func typedefChain(t *testing.T, n int) testSection {
	t.Helper()
	const kindInt, kindTypedef = 1 << 24, 8 << 24
	types := make([]uint32, 0, 3*n+4)
	for i := range n {
		name := uint32(0)
		if i == 0 {
			name = 1
		}
		types = append(types, name, kindTypedef, uint32(i+2))
	}
	types = append(types, 1, kindInt, 4, 32)
	size := uint32(4 * len(types))
	var buf bytes.Buffer
	mustWrite(t, &buf, []uint32{0x0001eb9f, 24, 0, size, size, 10})
	mustWrite(t, &buf, types)
	buf.WriteString("\x00.kconfig\x00")
	return testSection{name: ".BTF", typ: elf.SHT_PROGBITS, data: buf.Bytes()}
}

// Every ELF here is small and is refused, with the reason named, before the
// parser sees it. Parsed without the checks, most of them allocate from
// hundreds of MiB to tens of GiB or panic; the parser refuses a few itself,
// such as two .maps.
func TestLoadPluginCollectionSpec_RefusesDeclaredSizes(t *testing.T) {
	const huge = 1 << 28
	anyBTF := btfSection(t, &btf.Int{Name: "u32", Size: 4})
	maps := func(vars ...btf.VarSecinfo) []testSection {
		return []testSection{btfSection(t, mapsDatasec(64, vars...)),
			{name: ".maps", typ: elf.SHT_PROGBITS, data: make([]byte, 64)}}
	}
	inner := progArray("inner", huge, 64).Type.(*btf.Var).Type
	nested := progArray("outer", 8, 64)
	outer := nested.Type.(*btf.Var).Type.(*btf.Struct).Members
	outer[0].Type.(*btf.Pointer).Target.(*btf.Array).Nelems = uint32(ebpf.ArrayOfMaps)
	outer[1].Type.(*btf.Array).Type = &btf.Pointer{Target: inner}
	misaligned := maps(progArray("m", 8, 64))
	misaligned[1].align = 1 << 32
	u8 := &btf.Int{Name: "u8", Size: 1}
	half := btf.VarSecinfo{Type: &btf.Var{Name: "CONFIG_Y", Linkage: btf.ExternVar,
		Type: &btf.Array{Index: &btf.Int{Name: "u32", Size: 4}, Type: u8, Nelems: 1 << 31}}}
	bigInt := &btf.Array{Index: &btf.Int{Name: "u32", Size: 4}, Type: &btf.Int{Name: "u8", Size: 1}, Nelems: huge}

	cases := []struct {
		name     string
		sections []testSection
		want     string
	}{
		{"bss", []testSection{{name: ".bss", typ: elf.SHT_NOBITS, size: huge}}, `section ".bss" declares`},
		{"many data sections", []testSection{{name: ".bss", typ: elf.SHT_NOBITS, size: 10 << 20},
			{name: ".data.x", typ: elf.SHT_NOBITS, size: 10 << 20}}, `section ".data.x" declares`},
		{"code", []testSection{{name: "xdp", typ: elf.SHT_PROGBITS, flags: elf.SHF_EXECINSTR, size: huge}},
			`section "xdp" declares`},
		{"compressed code", []testSection{{name: "xdp", typ: elf.SHT_PROGBITS, data: make([]byte, 24),
			flags: elf.SHF_EXECINSTR | elf.SHF_COMPRESSED}}, "compressed"},
		{"compressed map definitions", []testSection{{name: ".maps", typ: elf.SHT_PROGBITS, data: make([]byte, 24),
			flags: elf.SHF_COMPRESSED}}, "compressed"},
		{"two .maps", []testSection{{name: ".maps", typ: elf.SHT_PROGBITS}, {name: ".maps", typ: elf.SHT_PROGBITS}},
			"more than one section .maps"},
		{"legacy compressed section", []testSection{{name: ".zdebug_str", typ: elf.SHT_STRTAB}}, "compressed"},
		{"map values", maps(progArray("m", 8, huge)), "larger than section .maps"},
		{"map values of many maps", maps(progArray("a", 8, 48), progArray("b", 8, 48)), "larger than section .maps"},
		{"map values past the definition", maps(progArray("m", huge, 64)), "values start at"},
		{"inner map values past the definition", maps(nested), "values start at"},
		{"map alignment", misaligned, "alignment"},
		{"line info", []testSection{anyBTF, lineInfoExt(t, huge, 0)}, "line info records"},
		{"kconfig", []testSection{btfSection(t, &btf.Datasec{Name: ".kconfig",
			Vars: []btf.VarSecinfo{{Type: &btf.Var{Name: "CONFIG_X", Type: bigInt, Linkage: btf.ExternVar}}}})},
			".kconfig variables declare"},
		{"many kconfig variables", []testSection{btfSection(t, &btf.Datasec{Name: ".kconfig",
			Vars: slices.Repeat([]btf.VarSecinfo{{Type: &btf.Var{Name: "C", Type: u8, Linkage: btf.ExternVar}}}, maxPluginKconfigVars+1)})},
			".kconfig has 1025 variables"},
		{"kconfig name", []testSection{btfSection(t, &btf.Datasec{Name: ".kconfig",
			Vars: []btf.VarSecinfo{{Type: &btf.Var{Name: strings.Repeat("C", maxPluginKconfigName+1), Type: u8, Linkage: btf.ExternVar}}}})},
			"has a name of 513 bytes"},
		{"kconfig sizes that wrap", []testSection{btfSection(t, &btf.Datasec{Name: ".kconfig",
			Vars: []btf.VarSecinfo{half, half}})}, "does not fit in the 0 bytes of .kconfig"},
		{"variable past its section", []testSection{{name: ".data", typ: elf.SHT_PROGBITS, data: make([]byte, 8),
			symbolValue: 4, symbolSize: 8}}, "does not fit in section"},
		{"variable whose end wraps", []testSection{{name: ".data", typ: elf.SHT_PROGBITS, data: make([]byte, 8),
			symbolValue: 1<<64 - 4, symbolSize: 4}}, "does not fit in section"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := buildELF(t, c.sections...)
			if len(raw) > 16<<10 {
				t.Fatalf("the crafted ELF is %d bytes; it is meant to be small", len(raw))
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := LoadPluginCollectionSpec(raw)
			runtime.ReadMemStats(&after)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got error %v, want one containing %q", err, c.want)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
				t.Errorf("refusing a %d byte ELF allocated %d bytes", len(raw), got)
			}
		})
	}
}

// A chain of nested types overflows the goroutine stack of the BTF decoder,
// which no recover catches, from about 3 MiB of BTF on.
func TestLoadPluginCollectionSpec_BTFSize(t *testing.T) {
	_, err := LoadPluginCollectionSpec(buildELF(t, typedefChain(t, 300000)))
	if err == nil || !strings.Contains(err.Error(), "section .BTF is") {
		t.Errorf("3.6 MiB of nested types: got error %v", err)
	}
	chain := typedefChain(t, (maxPluginBTFSize-100)/12)
	if _, err := LoadPluginCollectionSpec(buildELF(t, chain)); err != nil {
		t.Errorf("nested types within the limit: %v", err)
	}
}

func TestLoadPluginCollectionSpec_MapsSize(t *testing.T) {
	_, err := LoadPluginCollectionSpec(buildELF(t,
		testSection{name: ".maps", typ: elf.SHT_PROGBITS, data: make([]byte, maxPluginMapsSize+1)}))
	if err == nil || !strings.Contains(err.Error(), "section .maps is") {
		t.Errorf("got error %v", err)
	}
}

// The headers debug/elf would act on before the loader can look at its result.
func TestLoadPluginCollectionSpec_Headers(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(raw []byte)
	}{
		{"32-bit", "not a 64-bit ELF", func(raw []byte) { raw[elf.EI_CLASS] = byte(elf.ELFCLASS32) }},
		{"too many sections", "more than 512 sections", func(raw []byte) { binary.LittleEndian.PutUint16(raw[60:], 513) }},
		{"section count elsewhere", "more than 512 sections", func(raw []byte) { clear(raw[60:62]) }},
		{"compressed section names", "section names are compressed", func(raw []byte) {
			table := binary.LittleEndian.Uint64(raw[40:]) + 64*uint64(binary.LittleEndian.Uint16(raw[62:]))
			binary.LittleEndian.PutUint64(raw[table+8:], uint64(elf.SHF_COMPRESSED))
		}},
	} {
		raw := buildELF(t, testSection{name: "license", typ: elf.SHT_PROGBITS, data: []byte("GPL\x00")})
		c.change(raw)
		if _, err := LoadPluginCollectionSpec(raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got error %v", c.name, err)
		}
	}
}

func TestLoadPluginCollectionSpec_FileSize(t *testing.T) {
	_, err := LoadPluginCollectionSpec(make([]byte, MaxPluginELFSize+1))
	if err == nil || !strings.Contains(err.Error(), "the limit is") {
		t.Errorf("got error %v", err)
	}
}

// An ELF of a few hundred KiB can refer to one long string, one long function
// or one large type thousands of times, and each reference is a copy.
func TestLoadPluginCollectionSpec_RefusesCopies(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	long := strings.Repeat("a", 80<<10)
	sameName := slices.Repeat([]testSection{{name: long, typ: elf.SHT_PROGBITS, symbol: "s"}}, maxPluginSections-10)
	members := func(name string) []btf.Member { return slices.Repeat([]btf.Member{{Name: name, Type: u32}}, 9000) }
	v := btf.VarSecinfo{Size: 4, Type: &btf.Var{Name: "v", Linkage: btf.GlobalVar,
		Type: &btf.Struct{Name: "s", Size: 4, Members: members("m")}}}
	datasec := &btf.Datasec{Name: ".data", Size: 4, Vars: slices.Repeat([]btf.VarSecinfo{v}, 400)}
	// Functions that share a prototype, each with its own tags.
	proto := &btf.FuncProto{Return: &btf.Void{}, Params: slices.Repeat([]btf.FuncParam{{Type: u32}}, 8000)}
	functions := make([]btf.Type, 1000)
	for i := range functions {
		functions[i] = &btf.Func{Name: ".kconfig", Type: proto, Tags: []string{"tag"}}
	}
	// The symbols of code all point at its start, where the parser makes a
	// single program. The budget charges each program symbol a copy of all the
	// code, which is what programs that each call one large function cost.
	code := func(size, symbols int) testSection {
		return testSection{name: "xdp", typ: elf.SHT_PROGBITS, flags: elf.SHF_EXECINSTR, data: make([]byte, size), symbols: symbols}
	}
	// Relocations said to run past the end of .BTF.ext.
	unreadableRelos := append(coreReloExt(t, 1, 0, 0).data, make([]byte, 64<<10)...)
	binary.LittleEndian.PutUint32(unreadableRelos[28:], 128<<10)
	longAccess, accessOffsets := appendBTFStrings(t, btfSection(t, u32), "xdp", strings.Repeat("0:", 8<<10)+"0")
	longSecName, secNameOffsets := appendBTFStrings(t, btfSection(t, u32), long)
	for _, c := range []struct {
		name, want string
		sections   []testSection
	}{
		{"section names", "section names: ", sameName},
		{"symbol names", "symbol names: ", []testSection{{name: ".data.x", typ: elf.SHT_PROGBITS, symbol: long, symbols: 9000}}},
		{"type names", "type names: ", []testSection{btfSection(t, &btf.Struct{Name: "s", Members: members(long)})}},
		{"access strings that cannot be read", "CO-RE access strings: ", []testSection{btfSection(t, &btf.Int{Name: long[:16<<10], Size: 4}),
			{name: ".BTF.ext", typ: elf.SHT_PROGBITS, data: unreadableRelos}}},
		{"access strings of relocations", "CO-RE access strings: ", []testSection{longAccess,
			coreReloExt(t, 1000, accessOffsets[0], accessOffsets[1])}},
		{"section names of func info", "ext info section names: ", []testSection{longSecName,
			funcInfoExt(t, 4000, secNameOffsets[0])}},
		{"programs", "programs: ", []testSection{code(1<<20, 50)}},
		{"variables", "variables: ", []testSection{btfSection(t, datasec),
			{name: ".data", typ: elf.SHT_PROGBITS, data: make([]byte, 4), symbol: "v", symbolSize: 4}}},
		{"parameter tags", "types: ", []testSection{btfSection(t, functions...)}},
		{"two kinds together", "programs: ", []testSection{code(1<<20, 30),
			{name: ".data.x", typ: elf.SHT_PROGBITS, symbol: long[:8<<10], symbols: 1500}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := buildELF(t, c.sections...)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := LoadPluginCollectionSpec(raw)
			runtime.ReadMemStats(&after)
			if err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Fatalf("got error %.200v, want one about %s", err, c.want)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > 32<<20 {
				t.Errorf("refusing a %d byte ELF allocated %d bytes", len(raw), got)
			}
		})
	}
}

// For each relocation, and for each call within a section, the parser looks
// up the name of a symbol, and for a load of an undefined symbol compares it
// with every .kconfig name. Long names and many relocations or calls held it
// for minutes.
func TestLoadPluginCollectionSpec_RefusesRelocatedNames(t *testing.T) {
	u8 := &btf.Int{Name: "u8", Size: 1}
	// Room for 65536 relocations; the checks do not read them.
	relocations := testSection{name: ".rel.xdp", typ: elf.SHT_REL, data: make([]byte, 1<<20)}
	kconfig := btfSection(t, &btf.Datasec{Name: ".kconfig", Vars: slices.Repeat([]btf.VarSecinfo{{Type: &btf.Var{
		Name: strings.Repeat("C", maxPluginKconfigName), Type: u8, Linkage: btf.ExternVar}}}, maxPluginKconfigVars)})
	longSymbol := testSection{name: ".data.x", typ: elf.SHT_PROGBITS, symbol: strings.Repeat("s", 80<<10)}
	// Room for 131072 instructions, each of which could call a function.
	code := testSection{name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_EXECINSTR, data: make([]byte, 1<<20)}
	for _, c := range []struct {
		name, want string
		sections   []testSection
	}{
		{"kconfig names", ".kconfig variable names: 65536 lookups", []testSection{kconfig, relocations}},
		{"symbol names", "symbol names: 65536 lookups", []testSection{longSymbol, relocations}},
		{"symbol names called", "symbol names: 131072 lookups", []testSection{longSymbol, code}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := LoadPluginCollectionSpec(buildELF(t, c.sections...))
			if err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Fatalf("got error %.200v, want one starting with %q", err, c.want)
			}
		})
	}
	// The same names with few relocations are taken.
	for _, sections := range [][]testSection{{kconfig}, {longSymbol}} {
		if err := checkPluginELF(buildELF(t, sections...)); err != nil {
			t.Error(err)
		}
	}
}

// The string table of .BTF also holds the source lines of the line info, which
// the parser copies once each. Only the strings the types and the CO-RE
// relocations refer to are counted for each reference.
func TestLoadPluginCollectionSpec_CountsReferredStrings(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	members := slices.Repeat([]btf.Member{{Name: "m", Type: u32}}, 9000)
	types, offsets := appendBTFStrings(t, btfSection(t, &btf.Struct{Name: "s", Size: 4, Members: members}),
		"xdp", "0:1", "// "+strings.Repeat("a", 64<<10))
	if _, err := LoadPluginCollectionSpec(buildELF(t, types)); err != nil {
		t.Fatal(err)
	}
	f, err := elf.NewFile(bytes.NewReader(buildELF(t, types, coreReloExt(t, 1000, offsets[0], offsets[1]))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkPluginTypes(f, &copyBudget{left: maxPluginCopiedSize}, nil); err != nil {
		t.Error(err)
	}
}

// The parser makes no variable of a static, hidden or compiler-internal
// symbol and copies no types for it, however often BTF lists it.
func TestLoadPluginCollectionSpec_SkippedVariablesCostNothing(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	members := slices.Repeat([]btf.Member{{Name: "m", Type: u32}}, 9000)
	for _, c := range []struct {
		name string
		sec  testSection
	}{
		{"static", testSection{symbol: "v", local: true}},
		{"hidden", testSection{symbol: "v", symbolOther: elf.STV_HIDDEN}},
		{"internal", testSection{symbol: ".v"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := btf.VarSecinfo{Size: 4, Type: &btf.Var{Name: c.sec.symbol, Linkage: btf.StaticVar,
				Type: &btf.Struct{Name: "s", Size: 4, Members: members}}}
			datasec := &btf.Datasec{Name: ".data", Size: 4, Vars: slices.Repeat([]btf.VarSecinfo{v}, 400)}
			data := c.sec
			data.name, data.typ, data.data, data.symbolSize = ".data", elf.SHT_PROGBITS, make([]byte, 4), 4
			if _, err := LoadPluginCollectionSpec(buildELF(t, btfSection(t, datasec), data)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A data section whose Datasec the BTF library cannot look up is loaded
// without BTF by the parser, and so is taken here.
func TestLoadPluginCollectionSpec_DatasecNotLookedUp(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	v := btf.VarSecinfo{Size: 4, Type: &btf.Var{Name: "v", Type: u32, Linkage: btf.GlobalVar}}
	twice := btfSection(t, &btf.Datasec{Name: ".data", Size: 4, Vars: []btf.VarSecinfo{v}},
		&btf.Datasec{Name: ".data", Size: 4, Vars: []btf.VarSecinfo{v}})
	data := testSection{name: ".data", typ: elf.SHT_PROGBITS, data: make([]byte, 4), symbol: "v", symbolSize: 4}
	raw := buildELF(t, twice, data)
	if _, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw)); err != nil {
		t.Fatalf("the parser refuses the ELF: %v", err)
	}
	if _, err := LoadPluginCollectionSpec(raw); err != nil {
		t.Error(err)
	}
}

// Each half of "two kinds together" passes on its own.
func TestLoadPluginCollectionSpec_CopiesWithinBudget(t *testing.T) {
	for _, sec := range []testSection{
		{name: ".data.x", typ: elf.SHT_PROGBITS, symbol: strings.Repeat("a", 8<<10), symbols: 1500},
		{name: "xdp", typ: elf.SHT_PROGBITS, flags: elf.SHF_EXECINSTR, data: make([]byte, 1<<20), symbols: 30},
	} {
		f, err := elf.NewFile(bytes.NewReader(buildELF(t, sec)))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := checkPluginSymbols(f, &copyBudget{left: maxPluginCopiedSize}, 0); err != nil {
			t.Error(err)
		}
	}
}

// ELF lets a section have alignment 0. The parser only divides by the
// alignment of .maps for a .values array, so a .maps without one parses.
func TestLoadPluginCollectionSpec_MapsWithoutAlignment(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	def := &btf.Struct{Size: 8, Members: []btf.Member{
		{Name: "type", Type: &btf.Pointer{Target: &btf.Array{Index: u32, Type: u32, Nelems: 2}}}}}
	maps := testSection{name: ".maps", typ: elf.SHT_PROGBITS, data: make([]byte, 8), align: 1 << 32}
	raw := buildELF(t, btfSection(t, mapsDatasec(8, btf.VarSecinfo{
		Type: &btf.Var{Name: "m", Type: def, Linkage: btf.GlobalVar}, Size: 8})), maps)
	spec, err := LoadPluginCollectionSpec(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Maps["m"] == nil {
		t.Errorf("maps: %v", spec.Maps)
	}
}

// What a plugin may declare still parses: .bss, a PROG_ARRAY with empty
// .values slots, line info that is there and compressed debug information.
func TestLoadPluginCollectionSpec_Accepts(t *testing.T) {
	raw := buildELF(t,
		btfSection(t, mapsDatasec(64, progArray("m", 8, 64))),
		lineInfoExt(t, 2, 2),
		testSection{name: ".maps", typ: elf.SHT_PROGBITS, data: make([]byte, 64)},
		testSection{name: ".bss", typ: elf.SHT_NOBITS, size: 1 << 20},
		testSection{name: ".debug_str", typ: elf.SHT_PROGBITS, flags: elf.SHF_COMPRESSED, data: make([]byte, 24)},
		testSection{name: ".zdebug_str", typ: elf.SHT_PROGBITS, data: []byte("ZLIB\x7f\xff\xff\xff\xff\xff\xff\xff")})
	spec, err := LoadPluginCollectionSpec(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Maps["m"] == nil || spec.Maps[".bss"] == nil || spec.Maps[".bss"].ValueSize != 1<<20 {
		t.Errorf("maps: %v", spec.Maps)
	}
}

// sharedNameTypes returns n distinct types whose names, flavours aside, are
// all name: the type itself, then flavours of it.
func sharedNameTypes(name string, n int) []btf.Type {
	types := []btf.Type{&btf.Int{Name: name, Size: 4}}
	for i := 1; i < n; i++ {
		types = append(types, &btf.Int{Name: fmt.Sprintf("%s___%d", name, i), Size: uint32(1 + i%8)})
	}
	return types
}

// The BTF library looks a type up among every type of its name, dropping the
// flavours one by one, so each lookup costs the square of their number; the
// parser looks up the name of each section, .kconfig, .ksyms and .maps, and
// the validator <program>_aux. More types of one of these names than a
// compiler makes are refused, flavours and identical names alike. Other names
// are not looked up, and clang gives every bpf_printk in a function f a static
// "f.____fmt.N", all "f._" up to the last "___".
func TestLoadPluginCollectionSpec_SharedTypeNames(t *testing.T) {
	refused := func(what string, sections ...testSection) {
		t.Helper()
		if _, err := LoadPluginCollectionSpec(buildELF(t, sections...)); err == nil || !strings.Contains(err.Error(), "share the name") {
			t.Errorf("%s: got error %v", what, err)
		}
	}
	accepted := func(what string, sections ...testSection) {
		t.Helper()
		if _, err := LoadPluginCollectionSpec(buildELF(t, sections...)); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	over := maxPluginSharedTypeName + 1
	refused("flavours of .kconfig", btfSection(t, sharedNameTypes(".kconfig", over)...))
	same := make([]btf.Type, 0, over)
	for i := range over {
		same = append(same, &btf.Int{Name: "x", Size: uint32(1 + i%8)})
	}
	section := testSection{name: "x", typ: elf.SHT_PROGBITS, data: make([]byte, 8)}
	refused("types named as a section", btfSection(t, same...), section)
	program := testSection{name: "xdp", typ: elf.SHT_PROGBITS, flags: elf.SHF_EXECINSTR, data: make([]byte, 8), symbol: "p"}
	refused("flavours of a program's _aux", btfSection(t, sharedNameTypes("p_aux", over)...), program)
	// The library looks ___p_aux up as it is, and indexes ___p_aux___N under it.
	underscored := program
	underscored.symbol = "___p"
	flavours := []btf.Type{}
	for i := range over {
		flavours = append(flavours, &btf.Int{Name: fmt.Sprintf("___p_aux___%d", i), Size: 1})
	}
	refused("flavours of the _aux of a program named ___p", btfSection(t, flavours...), underscored)

	accepted("types of a name nothing looks up", btfSection(t, same...))
	fmts := []btf.Type{}
	for i := range 2 * over {
		fmts = append(fmts, &btf.Int{Name: fmt.Sprintf("p.____fmt.%d", i), Size: 1})
	}
	accepted("bpf_printk formats", btfSection(t, fmts...), program)
	within := append(sharedNameTypes(".kconfig", maxPluginSharedTypeName), sharedNameTypes("x", maxPluginSharedTypeName)...)
	accepted("as many as the limit", btfSection(t, within...), section)
}
