package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// Limits on a plugin ELF. The parser allocates what the headers and the BTF
// declare before anything else looks at the plugin, and a refused allocation
// ends the process, so the declared sizes are checked first. The sample
// plugins are below 100 KiB with 18 KiB of BTF; the whole vinbero data plane
// is 3 MiB with 90 KiB of BTF.
const (
	// MaxPluginELFSize bounds the ELF file itself.
	MaxPluginELFSize = 4 << 20
	// maxPluginDeclaredSize bounds the sum of the sizes the section headers
	// declare (for .bss, memory the file does not hold), and the size of
	// .kconfig.
	maxPluginDeclaredSize = 16 << 20
	// maxPluginBTFSize bounds .BTF. The BTF decoder recurses once per nested
	// type, and a chain of a few MiB overflows the goroutine stack.
	maxPluginBTFSize = 512 << 10
	// maxPluginMapsSize bounds .maps. The parser allocates 32 bytes for each
	// aligned slot of a .values array.
	maxPluginMapsSize = 1 << 20
	// maxPluginCopiedSize bounds what the parser copies once per reference:
	// a name for each section, symbol or type that points to it, the called
	// functions for each program, the types of a variable for each variable.
	// Without it an ELF within the other limits costs the square of its size.
	// The samples stay below 2 MiB, the vinbero data plane at 211 MiB.
	maxPluginCopiedSize = 256 << 20
)

// LoadPluginCollectionSpec parses a plugin ELF the caller does not trust. An
// ELF whose declared sizes are out of proportion is refused before
// cilium/ebpf allocates them, and a panic of the parser is returned as an
// error.
func LoadPluginCollectionSpec(raw []byte) (spec *ebpf.CollectionSpec, err error) {
	defer func() {
		if r := recover(); r != nil {
			spec, err = nil, fmt.Errorf("malformed ELF: parser panicked: %v", r)
		}
	}()
	if err := checkPluginELF(raw); err != nil {
		return nil, err
	}
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
}

func checkPluginELF(raw []byte) error {
	if len(raw) > MaxPluginELFSize {
		return fmt.Errorf("ELF is %d bytes, the limit is %d", len(raw), MaxPluginELFSize)
	}
	if err := checkPluginSectionNames(raw); err != nil {
		return err
	}
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if err := checkPluginSections(f); err != nil {
		return err
	}
	if err := checkPluginCopies(f); err != nil {
		return err
	}
	if err := checkPluginLineInfo(f); err != nil {
		return err
	}
	types, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if errors.Is(err, btf.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load BTF: %w", err)
	}
	if err := checkPluginMapDefs(f, types); err != nil {
		return err
	}
	return checkPluginKconfig(types)
}

// checkCopied refuses count copies of size bytes of what.
func checkCopied(what string, count, size int) error {
	if size != 0 && count > maxPluginCopiedSize/size {
		return fmt.Errorf("%s: %d references to %d bytes, the limit is %d bytes in all", what, count, size, maxPluginCopiedSize)
	}
	return nil
}

// longestString returns the length of the longest string in a table of
// NUL-terminated strings.
func longestString(table []byte) int {
	longest := 0
	for s := range bytes.SplitSeq(table, []byte{0}) {
		longest = max(longest, len(s))
	}
	return longest
}

// checkPluginSectionNames bounds the section names. debug/elf copies one per
// section when it opens the file, so the headers are read by hand here. What
// is out of range is left for debug/elf to report.
func checkPluginSectionNames(raw []byte) error {
	if !bytes.HasPrefix(raw, []byte(elf.ELFMAG)) || len(raw) < elf.EI_NIDENT {
		return nil
	}
	if elf.Class(raw[elf.EI_CLASS]) != elf.ELFCLASS64 {
		return fmt.Errorf("not a 64-bit ELF")
	}
	var order binary.ByteOrder = binary.LittleEndian
	if elf.Data(raw[elf.EI_DATA]) == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	var hdr elf.Header64
	if _, err := binary.Decode(raw, order, &hdr); err != nil {
		return nil
	}
	if hdr.Shoff != 0 && hdr.Shnum == 0 {
		return fmt.Errorf("the section count is missing or above 65279")
	}
	at := hdr.Shoff + uint64(hdr.Shstrndx)*uint64(hdr.Shentsize)
	var names elf.Section64
	if _, err := binary.Decode(raw[min(at, uint64(len(raw))):], order, &names); err != nil {
		return nil
	}
	if elf.SectionFlag(names.Flags)&elf.SHF_COMPRESSED != 0 {
		return fmt.Errorf("the section names are compressed, which is not supported")
	}
	table := raw[min(names.Off, uint64(len(raw))):]
	table = table[:min(names.Size, uint64(len(table)))]
	return checkCopied("section names", int(hdr.Shnum), longestString(table))
}

// checkPluginCopies bounds the names of symbols and types, and the code and
// types the parser copies for each function and variable.
func checkPluginCopies(f *elf.File) error {
	symtab := f.SectionByType(elf.SHT_SYMTAB)
	if symtab == nil {
		return nil // the parser refuses the ELF
	}
	if int(symtab.Link) >= len(f.Sections) || f.Sections[symtab.Link].Type != elf.SHT_STRTAB {
		return fmt.Errorf("the symbol table has no string table")
	}
	names, err := f.Sections[symtab.Link].Data()
	if err != nil {
		return fmt.Errorf("read the symbol names: %w", err)
	}
	if err := checkCopied("symbol names", int(symtab.Size/elf.Sym64Size), longestString(names)); err != nil {
		return err
	}
	symbols, err := f.Symbols()
	if err != nil {
		return fmt.Errorf("read the symbols: %w", err)
	}
	named := 0
	for _, sym := range symbols {
		if definesCodeOrData(sym) {
			named++
		}
	}
	copied := 0
	for _, sec := range f.Sections {
		if sec.Flags&elf.SHF_EXECINSTR != 0 {
			copied += int(sec.Size)
		}
		if sec.Name != ".BTF" {
			continue
		}
		copied += int(sec.Size)
		if err := checkPluginTypeNames(f, sec); err != nil {
			return err
		}
	}
	return checkCopied("functions and variables", named, copied)
}

// checkPluginTypeNames bounds the strings of .BTF, which the types and the
// CO-RE relocations in .BTF.ext refer to. A type, member or enum value takes
// 8 bytes or more. A relocation takes 16, and its access string grows up to
// four times when it is parsed.
func checkPluginTypeNames(f *elf.File, sec *elf.Section) error {
	types, err := sec.Data()
	if err != nil {
		return fmt.Errorf("read .BTF: %w", err)
	}
	longest := longestString(types)
	if err := checkCopied("type names", len(types)/8, longest); err != nil {
		return err
	}
	if ext := f.Section(".BTF.ext"); ext != nil {
		return checkCopied("CO-RE access strings", int(ext.Size/4), longest)
	}
	return nil
}

// definesCodeOrData reports whether the parser may make a program or a
// variable of sym. It skips the labels clang leaves at basic blocks.
func definesCodeOrData(sym elf.Symbol) bool {
	switch elf.ST_TYPE(sym.Info) {
	case elf.STT_SECTION, elf.STT_FILE:
		return false
	case elf.STT_NOTYPE:
		return elf.ST_BIND(sym.Info) != elf.STB_LOCAL || !strings.HasPrefix(sym.Name, "LBB")
	}
	return true
}

// checkPluginSections bounds the sizes the section headers declare.
func checkPluginSections(f *elf.File) error {
	var total uint64
	for _, sec := range f.Sections {
		// The total never exceeds the limit, so the subtraction cannot wrap.
		if sec.Size > maxPluginDeclaredSize-total {
			return fmt.Errorf("section %q declares %d bytes; all sections together may declare at most %d",
				sec.Name, sec.Size, maxPluginDeclaredSize)
		}
		total += sec.Size
		if sec.Name == ".BTF" && sec.Size > maxPluginBTFSize {
			return fmt.Errorf("section .BTF is %d bytes, the limit is %d", sec.Size, maxPluginBTFSize)
		}
		if sec.Name == ".maps" && sec.Size > maxPluginMapsSize {
			return fmt.Errorf("section .maps is %d bytes, the limit is %d", sec.Size, maxPluginMapsSize)
		}
		// The size counted above is not the one that matters for these: code
		// is decompressed to the end of the stream whatever size is declared,
		// and the size of a .zdebug section is only read when it is opened.
		// The parser never opens compressed debug information.
		compressed := sec.Flags&elf.SHF_COMPRESSED != 0 || strings.HasPrefix(sec.Name, ".zdebug")
		if compressed && (sec.Type != elf.SHT_PROGBITS || sec.Flags&elf.SHF_EXECINSTR != 0) {
			return fmt.Errorf("section %q is compressed, which is not supported", sec.Name)
		}
	}
	return nil
}

// checkPluginLineInfo checks the record counts in the line_info part of
// .BTF.ext against the bytes that follow them: the parser allocates the
// records before it reads them. The other parts are read record by record. A
// truncated header is left for the parser to report.
func checkPluginLineInfo(f *elf.File) error {
	sec := f.Section(".BTF.ext")
	if sec == nil || sec.ReaderAt == nil {
		return nil
	}
	// The parser reads through ReaderAt, which ignores the section type.
	ext, err := io.ReadAll(io.NewSectionReader(sec.ReaderAt, 0, int64(sec.Size)))
	if err != nil {
		return fmt.Errorf("read .BTF.ext: %w", err)
	}
	var hdr struct {
		Magic                    uint16
		Version, Flags           uint8
		HdrLen                   uint32
		FuncInfoOff, FuncInfoLen uint32
		LineInfoOff, LineInfoLen uint32
	}
	if _, err := binary.Decode(ext, f.ByteOrder, &hdr); err != nil {
		return nil
	}
	// The parser adds these as uint32 too, so a wrapped sum is the same here.
	start := min(uint64(hdr.HdrLen+hdr.LineInfoOff), uint64(len(ext)))
	info := ext[start:]
	info = info[:min(uint64(hdr.LineInfoLen), uint64(len(info)))]
	if len(info) < 4 {
		return nil
	}
	recordSize := uint64(f.ByteOrder.Uint32(info))
	info = info[4:]
	for len(info) >= 8 {
		count := f.ByteOrder.Uint32(info[4:])
		info = info[8:]
		size := uint64(count) * recordSize
		if size > uint64(len(info)) {
			return fmt.Errorf(".BTF.ext declares %d line info records, more than it holds", count)
		}
		info = info[size:]
	}
	return nil
}

// checkPluginMapDefs checks that the map definitions fit in .maps: the parser
// sizes a .values array from the BTF alone.
func checkPluginMapDefs(f *elf.File, types *btf.Spec) error {
	sec := f.Section(".maps")
	if sec == nil {
		return nil
	}
	if uint32(sec.Addralign) == 0 {
		return fmt.Errorf("section .maps has alignment %d", sec.Addralign)
	}
	var defs *btf.Datasec
	if err := types.TypeByName(".maps", &defs); err != nil {
		return fmt.Errorf("find .maps in BTF: %w", err)
	}
	left := sec.Size
	for _, v := range defs.Vars {
		if uint64(v.Size) > left {
			return fmt.Errorf("the map definitions in BTF are larger than section .maps (%d bytes)", sec.Size)
		}
		left -= uint64(v.Size)
		va, ok := v.Type.(*btf.Var)
		if !ok {
			continue
		}
		def, ok := btf.UnderlyingType(va.Type).(*btf.Struct)
		if !ok {
			continue
		}
		if err := checkValuesOffset(def, v.Size, true); err != nil {
			return fmt.Errorf("map %s: %w", va.Name, err)
		}
	}
	return nil
}

// checkValuesOffset checks that the .values array of a map definition starts
// inside the definition; the parser takes what lies between that start and
// the end of the definition as its length, which would wrap otherwise. The
// definition of an inner map is measured against the same variable.
func checkValuesOffset(def *btf.Struct, size uint32, outer bool) error {
	for _, m := range def.Members {
		if m.Name != "values" {
			continue
		}
		if m.Offset.Bytes() > size {
			return fmt.Errorf("values start at byte %d of a %d byte definition", m.Offset.Bytes(), size)
		}
		if inner := valuesMapDef(m.Type); outer && inner != nil {
			return checkValuesOffset(inner, size, false)
		}
	}
	return nil
}

// valuesMapDef returns the inner map definition a .values member points to,
// or nil when it holds something else.
func valuesMapDef(t btf.Type) *btf.Struct {
	arr, ok := t.(*btf.Array)
	if !ok {
		return nil
	}
	ptr, ok := arr.Type.(*btf.Pointer)
	if !ok {
		return nil
	}
	def, _ := ptr.Target.(*btf.Struct)
	return def
}

// checkPluginKconfig bounds .kconfig. It has no section: the BTF library lays
// the variables out from their types, and the loader allocates the result. The
// layout is computed in 32 bits, so each variable must also end inside it.
func checkPluginKconfig(types *btf.Spec) error {
	var kconfig *btf.Datasec
	err := types.TypeByName(".kconfig", &kconfig)
	if errors.Is(err, btf.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find .kconfig in BTF: %w", err)
	}
	if kconfig.Size > maxPluginDeclaredSize {
		return fmt.Errorf(".kconfig variables declare %d bytes, the limit is %d", kconfig.Size, maxPluginDeclaredSize)
	}
	for _, v := range kconfig.Vars {
		size, err := btf.Sizeof(v.Type.(*btf.Var).Type)
		if err != nil {
			return fmt.Errorf("size of a .kconfig variable: %w", err)
		}
		if size > int(kconfig.Size) || uint64(v.Offset)+uint64(size) > uint64(kconfig.Size) {
			return fmt.Errorf(".kconfig variable %s does not fit in the %d bytes of .kconfig", v.Type.TypeName(), kconfig.Size)
		}
	}
	return nil
}
