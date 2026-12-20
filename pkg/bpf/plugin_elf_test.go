package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// testSection is one section of a crafted ELF. size overrides the size the
// header declares; align defaults to 8.
type testSection struct {
	name  string
	typ   elf.SectionType
	flags elf.SectionFlag
	data  []byte
	size  uint64
	align uint64
}

// buildELF writes a little-endian BPF ELF with the given sections, plus an
// empty symbol table. Each section gets one global object symbol at offset 0
// named "sym_<section>", because the parser skips data sections without one.
func buildELF(t *testing.T, sections ...testSection) []byte {
	t.Helper()
	strtab := []byte{0}
	addString := func(s string) uint32 {
		off := uint32(len(strtab))
		strtab = append(append(strtab, s...), 0)
		return off
	}
	symtab := make([]byte, elf.Sym64Size)
	for i, s := range sections {
		var buf bytes.Buffer
		mustWrite(t, &buf, elf.Sym64{
			Name: addString("sym_" + s.name), Shndx: uint16(i + 1),
			Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_OBJECT),
		})
		symtab = append(symtab, buf.Bytes()...)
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
// block that declares count records and holds none.
func lineInfoExt(t *testing.T, count uint32) testSection {
	t.Helper()
	var buf bytes.Buffer
	mustWrite(t, &buf, []uint32{0x0001eb9f, 24, 0, 4, 4, 12, 8, 16, 1, count})
	return testSection{name: ".BTF.ext", typ: elf.SHT_PROGBITS, data: buf.Bytes()}
}

// typedefChain returns a raw .BTF of n typedefs, each naming the next.
func typedefChain(t *testing.T, n int) testSection {
	t.Helper()
	const kindInt, kindTypedef = 1 << 24, 8 << 24
	types := make([]uint32, 0, 3*n+4)
	for i := range n {
		types = append(types, 1, kindTypedef, uint32(i+2))
	}
	types = append(types, 1, kindInt, 4, 32)
	size := uint32(4 * len(types))
	var buf bytes.Buffer
	mustWrite(t, &buf, []uint32{0x0001eb9f, 24, 0, size, size, 3})
	mustWrite(t, &buf, types)
	buf.WriteString("\x00a\x00")
	return testSection{name: ".BTF", typ: elf.SHT_PROGBITS, data: buf.Bytes()}
}

// Every ELF here is small and declares something large. Parsed without the
// checks, they allocate from hundreds of MiB to tens of GiB or panic.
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
		{"legacy compressed section", []testSection{{name: ".zdebug_str", typ: elf.SHT_STRTAB}}, "compressed"},
		{"map values", maps(progArray("m", 8, huge)), "larger than section .maps"},
		{"map values of many maps", maps(progArray("a", 8, 48), progArray("b", 8, 48)), "larger than section .maps"},
		{"map values past the definition", maps(progArray("m", huge, 64)), "values start at"},
		{"inner map values past the definition", maps(nested), "values start at"},
		{"map alignment", misaligned, "alignment"},
		{"line info", []testSection{anyBTF, lineInfoExt(t, huge)}, "line info records"},
		{"kconfig", []testSection{btfSection(t, &btf.Datasec{Name: ".kconfig",
			Vars: []btf.VarSecinfo{{Type: &btf.Var{Name: "CONFIG_X", Type: bigInt, Linkage: btf.ExternVar}}}})},
			".kconfig variables declare"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := buildELF(t, c.sections...)
			if len(raw) > 4096 {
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

func TestLoadPluginCollectionSpec_FileSize(t *testing.T) {
	_, err := LoadPluginCollectionSpec(make([]byte, MaxPluginELFSize+1))
	if err == nil || !strings.Contains(err.Error(), "the limit is") {
		t.Errorf("got error %v", err)
	}
}

// What a plugin may declare still parses: .bss, a PROG_ARRAY with empty
// .values slots and line info that is there.
func TestLoadPluginCollectionSpec_Accepts(t *testing.T) {
	ext := lineInfoExt(t, 1)
	ext.data = append(ext.data, make([]byte, 16)...)
	binary.LittleEndian.PutUint32(ext.data[20:], 12+16)
	raw := buildELF(t,
		btfSection(t, mapsDatasec(64, progArray("m", 8, 64))),
		testSection{name: ".maps", typ: elf.SHT_PROGBITS, data: make([]byte, 64)},
		testSection{name: ".bss", typ: elf.SHT_NOBITS, size: 1 << 20})
	spec, err := LoadPluginCollectionSpec(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Maps["m"] == nil || spec.Maps[".bss"] == nil || spec.Maps[".bss"].ValueSize != 1<<20 {
		t.Errorf("maps: %v", spec.Maps)
	}
	f, err := elf.NewFile(bytes.NewReader(buildELF(t, ext)))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPluginLineInfo(f); err != nil {
		t.Errorf("line info that is there: %v", err)
	}
}

// The compiled data plane is larger than any plugin, in every dimension the
// loader limits.
func TestLoadPluginCollectionSpec_DataPlaneObject(t *testing.T) {
	objects, err := filepath.Glob("bpf_bpfe[bl].o")
	if err != nil || len(objects) == 0 {
		t.Fatalf("objects %v: %v", objects, err)
	}
	for _, object := range objects {
		raw, err := os.ReadFile(object)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPluginCollectionSpec(raw); err != nil {
			t.Errorf("%s: %v", object, err)
		}
	}
}
